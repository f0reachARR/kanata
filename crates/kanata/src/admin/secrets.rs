//! The state of secret values, and dropping cached ones.

use super::*;

pub(super) async fn list_secrets(State(app): State<Arc<App>>) -> Response {
    let snapshot = app.snapshot();
    let status = app.secrets.status();
    let health = app.secrets.health().await;
    let source_errors: BTreeMap<String, String> = app
        .source_errors
        .lock()
        .expect("lock")
        .iter()
        .cloned()
        .collect();
    let config = &snapshot.config;
    let used_by = |name: &str| {
        let profiles: Vec<&String> = config
            .profiles
            .iter()
            .filter(|(_, p)| {
                p.secrets
                    .values()
                    .any(|a| a.0.iter().any(|e| e.secret == name))
            })
            .map(|(n, _)| n)
            .collect();
        let clients: Vec<&String> = snapshot
            .clients
            .iter()
            .filter(|c| {
                c.effective
                    .slots
                    .iter()
                    .any(|s| s.assignment.iter().any(|e| e.secret == name))
            })
            .map(|c| &c.name)
            .collect();
        json!({ "profiles": profiles, "clients": clients })
    };
    let time = |t: Option<std::time::SystemTime>| t.map(crate::log::rfc3339);
    let secrets: Vec<Value> = config
        .secrets
        .iter()
        .map(|(name, secret)| {
            let s = status.get(name).cloned().unwrap_or_default();
            json!({
                "name": name,
                "source": secret.source,
                "ref": secret.reference,
                "last_success": time(s.last_success),
                "last_error": s.last_error,
                "last_error_at": time(s.last_error_at),
                "cached_until": time(s.cached_until),
                "fetches": s.fetches,
                "cache_hits": s.cache_hits,
                "used_by": used_by(name),
            })
        })
        .collect();
    let sources: Vec<Value> = config
        .secret_sources
        .iter()
        .map(|(name, source)| {
            json!({
                "name": name,
                "type": source.kind.as_str(),
                "healthy": health.get(name).copied().flatten(),
                "error": source_errors.get(name),
            })
        })
        .collect();
    Json(json!({ "node": app.node, "secrets": secrets, "sources": sources })).into_response()
}

pub(super) async fn refresh_secret(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    UrlPath(name): UrlPath<String>,
) -> Response {
    if !app.snapshot().config.secrets.contains_key(&name) {
        return error(StatusCode::NOT_FOUND, format!("no secret named {name:?}"));
    }
    // Through the store, so that every proxy sharing it drops the value.
    match app
        .store
        .post(kanata_store::Event::RefreshSecret(name.clone()))
        .await
    {
        Ok(seq) => {
            tracing::info!(actor = %peer.actor(), secret = %name, "refresh requested");
            Json(json!({ "refreshed": name, "sequence": seq })).into_response()
        }
        Err(e) => error(StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
    }
}
