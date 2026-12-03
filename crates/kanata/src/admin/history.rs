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

pub(super) async fn history(State(app): State<Arc<App>>, Query(q): Query<HistoryQuery>) -> Answer {
    let list = app.store.history(q.limit).await.map_err(unavailable)?;
    Ok(Json(json!({
        "history": list.iter().map(|c| json!({
            "generation": c.generation,
            "at": unix_time(c.at),
            "actor": c.actor,
            "change": c.change,
            "kept": !c.config.is_empty(),
        })).collect::<Vec<_>>()
    }))
    .into_response())
}

/// Seconds since 1970 in RFC 3339.
fn unix_time(at: i64) -> String {
    crate::log::rfc3339(std::time::UNIX_EPOCH + std::time::Duration::from_secs(at.max(0) as u64))
}

pub(super) async fn history_version(
    State(app): State<Arc<App>>,
    UrlPath(generation): UrlPath<u64>,
) -> Answer {
    let c = kept_version(&app, generation).await?;
    let v = serde_json::from_str::<Value>(&c.config)
        .map_err(|e| error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(v).into_response())
}

async fn kept_version(app: &App, generation: u64) -> Result<kanata_store::Committed, Response> {
    app.store
        .version(generation)
        .await
        .map_err(unavailable)?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "that version is not kept"))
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
) -> Answer {
    let expected = if_match(&headers)?;
    let old = kept_version(&app, input.generation).await?;
    let config = Config::from_json(old.config.as_bytes()).map_err(invalid)?;
    Ok(change(
        &app,
        config,
        expected,
        &peer.actor(),
        &format!("rollback to {}", input.generation),
        q.dry_run,
    )
    .await)
}

pub(super) async fn nodes(State(app): State<Arc<App>>) -> Answer {
    let list = app.store.nodes().await.map_err(unavailable)?;
    Ok(Json(json!({
        "generation": app.generation(),
        "nodes": list.iter().map(|n| json!({
            "node": n.node,
            "generation": n.generation,
            "at": unix_time(n.at),
        })).collect::<Vec<_>>(),
    }))
    .into_response())
}
