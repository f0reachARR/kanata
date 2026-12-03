//! Configuration history, rollback, and the nodes sharing the store.

use super::config::change;
use super::*;

#[derive(Deserialize)]
pub(super) struct HistoryQuery {
    #[serde(default = "default_history")]
    limit: usize,
}

fn default_history() -> usize {
    20
}

pub(super) async fn history(
    State(app): State<Arc<App>>,
    Query(q): Query<HistoryQuery>,
) -> Response {
    match app.store.history(q.limit).await {
        Ok(list) => Json(json!({
            "history": list.iter().map(|c| json!({
                "generation": c.generation,
                "at": crate::log::rfc3339(std::time::UNIX_EPOCH + std::time::Duration::from_secs(c.at.max(0) as u64)),
                "actor": c.actor,
                "change": c.change,
                "kept": !c.config.is_empty(),
            })).collect::<Vec<_>>()
        }))
        .into_response(),
        Err(e) => error(StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
    }
}

pub(super) async fn history_version(
    State(app): State<Arc<App>>,
    UrlPath(generation): UrlPath<u64>,
) -> Response {
    match app.store.version(generation).await {
        Ok(Some(c)) => match serde_json::from_str::<Value>(&c.config) {
            Ok(v) => Json(v).into_response(),
            Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        },
        Ok(None) => error(StatusCode::NOT_FOUND, "that version is not kept"),
        Err(e) => error(StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
    }
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RollbackInput {
    generation: u64,
}

/// Applies a past configuration as a new generation.
pub(super) async fn rollback(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Query(q): Query<ChangeQuery>,
    headers: HeaderMap,
    Json(input): Json<RollbackInput>,
) -> Response {
    let expected = match if_match(&headers) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let old = match app.store.version(input.generation).await {
        Ok(Some(c)) => c,
        Ok(None) => return error(StatusCode::NOT_FOUND, "that version is not kept"),
        Err(e) => return error(StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
    };
    let config = match Config::from_json(old.config.as_bytes()) {
        Ok(c) => c,
        Err(e) => return invalid(e),
    };
    change(
        &app,
        config,
        expected,
        &peer.actor(),
        &format!("rollback to {}", input.generation),
        q.dry_run,
    )
    .await
}

pub(super) async fn nodes(State(app): State<Arc<App>>) -> Response {
    match app.store.nodes().await {
        Ok(list) => Json(json!({
            "generation": app.generation(),
            "nodes": list.iter().map(|n| json!({
                "node": n.node,
                "generation": n.generation,
                "at": crate::log::rfc3339(std::time::UNIX_EPOCH + std::time::Duration::from_secs(n.at.max(0) as u64)),
            })).collect::<Vec<_>>(),
        }))
        .into_response(),
        Err(e) => error(StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
    }
}
