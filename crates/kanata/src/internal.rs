//! The proxy's own host names: the CA, the client's placeholders, and forwarding to other servers
//! (for features outside the proxy, like chloe's requests to people).

use std::sync::Arc;
use std::time::Instant;

use http::{HeaderValue, Request, Response};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use kanata_policy::{BlockReason, ClientMatch, Effective};

use crate::body;
use crate::handler::bytes_response;
use crate::log::RequestRecord;
use crate::proxy::ConnCtx;
use crate::settings::Forward;
use crate::state::now_unix;
use crate::upstream::Body;

/// The header with the client's name on forwarded requests. A value sent by the client is removed.
pub const CLIENT_HEADER: &str = "x-proxy-client";

/// The client of the connection, or why it is refused.
fn current(ctx: &ConnCtx) -> Result<(String, Arc<Effective>), BlockReason> {
    if let Some(blocked) = &ctx.blocked {
        return Err(blocked.reason);
    }
    let snapshot = ctx.app.snapshot();
    let matched = snapshot.client_for(ctx.source, now_unix());
    match &matched {
        ClientMatch::Client(_) if matched.name() == ctx.client.as_deref() => {
            match (matched.name(), matched.effective()) {
                (Some(name), Some(e)) => Ok((name.to_string(), e.clone())),
                _ => Err(BlockReason::ClientUnknown),
            }
        }
        ClientMatch::Expired(_) => Err(BlockReason::ClientExpired),
        _ => Err(BlockReason::ClientUnknown),
    }
}

pub async fn handle(
    ctx: &ConnCtx,
    req: Request<Incoming>,
    mut record: RequestRecord,
    started: Instant,
) -> Response<Body> {
    let app = &ctx.app;
    record.decision = "internal".into();
    record.phase = "finished";
    let path = req.uri().path().to_string();
    let response = match (req.method().as_str(), path.as_str()) {
        ("GET", "/ca.pem") => {
            bytes_response("application/x-pem-file", app.ca.published_pem.clone())
        }
        ("GET", "/v1/whoami") => match current(ctx) {
            Ok((client, effective)) => body::json(
                200,
                &serde_json::json!({
                    "client": client,
                    "profile": effective.profile,
                    "generation": app.generation(),
                    "source": ctx.source.to_string(),
                }),
            ),
            Err(reason) => refused(&mut record, reason),
        },
        ("GET", "/v1/placeholders") => match current(ctx) {
            Ok((client, effective)) => match app.placeholders_for(&client, &effective).await {
                Ok(list) => {
                    // One entry per field; `field` only for slots with fields.
                    let items: Vec<serde_json::Value> = effective
                        .slots
                        .iter()
                        .flat_map(|slot| {
                            list.iter()
                                .filter(|p| p.slot == slot.key && effective.is_current(p))
                                .map(|p| {
                                    let mut item = serde_json::json!({
                                        "slot": slot.key,
                                        "ruleset": slot.ruleset,
                                        "name": slot.slot,
                                        "placeholder": p.value,
                                        "hints": slot.hints,
                                    });
                                    if !p.field.is_empty() {
                                        item["field"] = p.field.clone().into();
                                    }
                                    item
                                })
                        })
                        .collect();
                    body::json(200, &serde_json::json!({ "placeholders": items }))
                }
                Err(error) => {
                    record.error = Some(error.to_string());
                    body::json(
                        503,
                        &serde_json::json!({ "error": "the store is not available" }),
                    )
                }
            },
            Err(reason) => refused(&mut record, reason),
        },
        _ => body::json(404, &serde_json::json!({ "error": "no such endpoint" })),
    };
    record.status = Some(response.status().as_u16());
    record.duration_ms = Some(started.elapsed().as_millis() as u64);
    app.logger.request(record);
    response
}

/// The refusal for a connection whose client cannot use the proxy's endpoints.
fn refused(record: &mut RequestRecord, reason: BlockReason) -> Response<Body> {
    record.phase = "blocked";
    record.decision = "blocked".into();
    record.reason = Some(reason.as_str().into());
    let mut response = body::json(
        reason.status(),
        &serde_json::json!({ "error": "blocked by kanata", "reason": reason.as_str() }),
    );
    response
        .headers_mut()
        .insert("x-kanata-reason", HeaderValue::from_static(reason.as_str()));
    response
}

/// Forwards a request to the server configured for an internal host name, with the client's name.
pub async fn forward(
    ctx: &ConnCtx,
    req: Request<Incoming>,
    target: &Forward,
    mut record: RequestRecord,
    started: Instant,
) -> Response<Body> {
    let app = &ctx.app;
    record.decision = "internal".into();
    record.phase = "finished";
    let (client, _) = match current(ctx) {
        Ok(c) => c,
        Err(reason) => {
            let response = refused(&mut record, reason);
            record.status = Some(response.status().as_u16());
            record.duration_ms = Some(started.elapsed().as_millis() as u64);
            app.logger.request(record);
            return response;
        }
    };
    let (mut parts, incoming) = req.into_parts();
    // Remove anything the target might read as the client header (servers that turn `_` into
    // `-` or ignore case would otherwise see the client's own value).
    let spoofed: Vec<http::HeaderName> = parts
        .headers
        .keys()
        .filter(|n| n.as_str().replace('_', "-") == CLIENT_HEADER)
        .cloned()
        .collect();
    for name in spoofed {
        parts.headers.remove(name);
    }
    // HTTP/2 requests carry no Host header; HTTP/1.1 targets need one.
    if let Ok(v) = HeaderValue::from_str(&target.host) {
        parts.headers.insert(http::header::HOST, v);
    }
    if let Ok(v) = HeaderValue::from_str(&client) {
        parts.headers.insert(CLIENT_HEADER, v);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        parts.headers.remove(name);
    }
    let pq = parts
        .uri
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .to_string();
    parts.uri = match pq.parse() {
        Ok(u) => u,
        Err(_) => return body::json(400, &serde_json::json!({ "error": "invalid path" })),
    };
    parts.version = http::Version::HTTP_11;
    let request = Request::from_parts(parts, body::incoming(incoming));
    let result = async {
        if let Some(path) = target.to.strip_prefix("unix:") {
            let stream = tokio::net::UnixStream::connect(path).await?;
            send(stream, request).await
        } else {
            let addr = target
                .to
                .trim_start_matches("http://")
                .trim_end_matches('/');
            let stream = tokio::net::TcpStream::connect(addr).await?;
            send(stream, request).await
        }
    }
    .await;
    let response = match result {
        Ok(r) => {
            let (parts, incoming) = r.into_parts();
            Response::from_parts(parts, body::incoming(incoming))
        }
        Err(error) => {
            record.error = Some(error.to_string());
            body::json(
                502,
                &serde_json::json!({ "error": "the forward target is not reachable" }),
            )
        }
    };
    record.status = Some(response.status().as_u16());
    record.duration_ms = Some(started.elapsed().as_millis() as u64);
    app.logger.request(record);
    response
}

async fn send<S>(stream: S, request: Request<Body>) -> std::io::Result<Response<Incoming>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(std::io::Error::other)?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender
        .send_request(request)
        .await
        .map_err(std::io::Error::other)
}
