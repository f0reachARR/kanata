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
