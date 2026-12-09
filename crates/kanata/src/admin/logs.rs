//! Recent request and audit log lines.

use super::*;

#[derive(Deserialize)]
pub(super) struct LogQuery {
    client: Option<String>,
    decision: Option<String>,
    #[serde(default = "default_limit")]
    limit: usize,
    #[serde(default)]
    follow: bool,
}

fn default_limit() -> usize {
    100
}

pub(super) async fn logs(State(app): State<Arc<App>>, Query(q): Query<LogQuery>) -> Response {
    // Subscribed before reading the recent records, so that none falls in between; those seen
    // twice are skipped by `seq`.
    let rx = q.follow.then(|| app.logger.subscribe());
    let recent = app
        .logger
        .recent(q.client.as_deref(), q.decision.as_deref(), q.limit);
    let mut lines = String::new();
    for r in &recent {
        if let Ok(line) = serde_json::to_string(&**r) {
            lines.push_str(&line);
            lines.push('\n');
        }
    }
    let headers = [(header::CONTENT_TYPE, "application/x-ndjson")];
    let Some(rx) = rx else {
        return (headers, lines).into_response();
    };
    let last = recent.last().map_or(0, |r| r.seq);
    let first =
        futures_util::stream::once(
            async move { Ok::<_, Infallible>(axum::body::Bytes::from(lines)) },
        );
    let rest = futures_util::stream::unfold(rx, move |mut rx| {
        let client = q.client.clone();
        let decision = q.decision.clone();
        async move {
            loop {
                match rx.recv().await {
                    Ok(r) => {
                        let client_ok = client.as_deref().is_none_or(|c| r.client() == Some(c));
                        let decision_ok =
                            decision.as_deref().is_none_or(|d| r.event.decision() == d);
                        if r.seq <= last || !client_ok || !decision_ok {
                            continue;
                        }
                        let mut line = serde_json::to_string(&*r).unwrap_or_default();
                        line.push('\n');
                        return Some((Ok(axum::body::Bytes::from(line)), rx));
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => return None,
                }
            }
        }
    });
    let stream = futures_util::StreamExt::chain(first, rest);
    (headers, Body::from_stream(stream)).into_response()
}

#[derive(Deserialize)]
pub(super) struct DenialQuery {
    #[serde(default)]
    after: u64,
    #[serde(default = "default_limit")]
    limit: usize,
    /// Seconds to wait for a denial when there is none after `after` yet (at most 60).
    #[serde(default)]
    wait: u64,
}

/// Refusals kept in the store, after a cursor (`log.denials`).
pub(super) async fn denials(State(app): State<Arc<App>>, Query(q): Query<DenialQuery>) -> Response {
    if !app.logger.keeps_denials() {
        return error(
            StatusCode::NOT_FOUND,
            "denials are not kept (log.denials = 0)",
        );
    }
    let wait = (q.wait > 0).then(|| std::time::Duration::from_secs(q.wait.min(60)));
    let page = match app
        .store
        .denials(q.after, q.limit.clamp(1, 1000), wait)
        .await
    {
        Ok(page) => page,
        Err(e) => return unavailable(e),
    };
    let next = page.records.last().map_or(q.after, |d| d.seq);
    let records: Vec<Value> = page
        .records
        .into_iter()
        .map(|d| {
            json!({
                "seq": d.seq,
                "at_ms": d.at_ms,
                "client": (!d.client.is_empty()).then_some(d.client),
                "record": serde_json::from_str::<Value>(&d.record).unwrap_or(Value::Null),
            })
        })
        .collect();
    Json(json!({
        "store": page.store,
        "oldest": page.oldest,
        "next": next,
        "records": records,
    }))
    .into_response()
}
