//! Handling one decrypted (or plain) HTTP request.

use std::sync::Arc;
use std::time::Instant;

use http::{HeaderName, HeaderValue, Request, Response};
use hyper::body::Incoming;
use hyper::upgrade::OnUpgrade;
use kanata_policy::config::RewriteKind;
use kanata_policy::eval::{self, BlockReason, Blocked, Body as BodyView, Head, Parts, Plan};
use kanata_policy::host::normalize_host;
use kanata_policy::path::query_keys;
use kanata_policy::{ClientMatch, Config, Effective, Snapshot};
use kanata_secrets::HttpAnswer;

use crate::body::{self, ReadBody};
use crate::log::RequestRecord;
use crate::proxy::ConnCtx;
use crate::rewrite;
use crate::state::{App, now_unix};
use crate::upstream::{Body, UpstreamError};
use kanata_policy::eval::OpenConnection;

use crate::rewrite::HOP_BY_HOP;

mod respond;
mod values;

pub use respond::{broker_response, bytes_response};

use respond::{answered, error_response, refuse, rewrite_failed, rewritten};
use values::{Stop, fetch_values, field_refs};

/// Response headers in which a reflected real value is turned back into the placeholder.
const REFLECTING_HEADERS: &[&str] = &["location", "content-location", "link", "refresh"];

/// A request as a sign rule's broker wants it sent: path and query, headers, body.
type SignedRequest = (String, Vec<(String, Vec<u8>)>, Vec<u8>);

pub async fn handle(ctx: Arc<ConnCtx>, mut req: Request<Incoming>) -> Response<Body> {
    let app = ctx.app.clone();
    let started = Instant::now();
    let host_raw = req
        .uri()
        .authority()
        .map(|a| a.to_string())
        .or_else(|| {
            req.headers()
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        })
        .unwrap_or_default();
    let host = normalize_host(&host_raw);
    let method = req.method().as_str().to_string();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .to_string();
    let snapshot = app.snapshot();
    let mut record = RequestRecord {
        phase: "blocked",
        client: ctx.client.clone(),
        source: ctx.source.to_string(),
        generation: snapshot.generation,
        host: host.clone(),
        port: ctx.port,
        tls: ctx.tls,
        sni: ctx.sni.clone(),
        method: method.clone(),
        path: path_and_query.split('?').next().unwrap_or("/").to_string(),
        query_keys: query_keys(&path_and_query),
        http_version: format!("{:?}", req.version()),
        decision: "blocked".into(),
        request_bytes: req
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok()),
        ..Default::default()
    };

    let internal = app.settings.is_internal_host(&host);
    // Checked for every request: a kept-alive connection may outlive a usable configuration.
    // Only the CA certificate is served without one (it does not depend on the client).
    if !app.config_ok() && !(internal && req.uri().path() == "/ca.pem") {
        return refuse(
            &ctx,
            record,
            Blocked::new(BlockReason::StoreUnavailable),
            None,
            started,
        );
    }
    // Accepted while the configuration was not usable, which it is again: what was decided for
    // the connection is stale. The proxy closes such connections when it recovers; one that
    // registered too late is told to close here.
    if ctx.outage.is_some_and(|r| r != app.recoveries()) {
        let mut response = refuse(
            &ctx,
            record,
            Blocked::new(BlockReason::StoreUnavailable),
            None,
            started,
        );
        // HTTP/2 has no such header; those connections are closed by the recovery.
        if req.version() < http::Version::HTTP_2 {
            response.headers_mut().insert(
                http::header::CONNECTION,
                http::HeaderValue::from_static("close"),
            );
        }
        return response;
    }

    // The proxy's own names.
    if let Some(forward) = app.settings.forward.iter().find(|f| f.host == host) {
        let forward = forward.clone();
        return crate::internal::forward(&ctx, req, &forward, record, started).await;
    }
    if internal {
        return crate::internal::handle(&ctx, req, record, started).await;
    }
    if let Some(blocked) = &ctx.blocked {
        return refuse(&ctx, record, blocked.clone(), None, started);
    }
    let effective = match client_effective(&ctx, &snapshot) {
        Ok(e) => e,
        Err(reason) => return refuse(&ctx, record, Blocked::new(reason), None, started),
    };
    let client = ctx.client.clone().unwrap_or_default();
    record.profile = Some(effective.profile.clone());

    let headers: Vec<(String, Vec<u8>)> = req
        .headers()
        .iter()
        .map(|(n, v)| (n.as_str().to_string(), v.as_bytes().to_vec()))
        .collect();
    let head = Head {
        host: &host_raw,
        sni: ctx.sni.as_deref(),
        tls: ctx.tls,
        port: ctx.port,
        dns_name: ctx.dns_name.as_deref(),
        method: &method,
        path_and_query: &path_and_query,
        headers: &headers,
    };
    let verdict = match effective.check(&head) {
        Ok(v) => v,
        Err(blocked) => return refuse(&ctx, record, blocked, effective.hint.as_deref(), started),
    };
    record.rule = verdict.rule.map(|r| r.id.clone());
    record.ruleset = verdict.rule.map(|r| r.ruleset.clone());
    if let Some(m) = &verdict.monitored {
        record.decision = "monitored".into();
        record.reason = Some(m.reason.as_str().into());
        record.rule = m.rule.clone();
    } else {
        record.decision = "allowed".into();
    }

    // Only WebSocket may take a connection over. Other upgrades (h2c, ...) would carry the
    // following requests past the rules, so their headers are not forwarded.
    let upgrade = req.method() == http::Method::GET && is_websocket(req.headers());
    let downstream_upgrade = upgrade.then(|| hyper::upgrade::on(&mut req));
    let (parts, incoming) = req.into_parts();
    let (read, passthrough) = match read_body(&app, &effective, incoming).await {
        Ok(r) => r,
        Err(error) => {
            record.error = Some(format!("read the request body: {error}"));
            let status = match error {
                body::ReadError::Stalled => 408,
                body::ReadError::Body(_) => 400,
            };
            return error_response(
                &ctx,
                record,
                status,
                "cannot read the request body",
                started,
            );
        }
    };
    let view = match &read {
        Some(ReadBody::Empty) => BodyView::Empty,
        Some(ReadBody::Complete(b, _)) => BodyView::Complete(b),
        Some(ReadBody::TooLarge(..)) => BodyView::TooLarge,
        None => BodyView::Skipped,
    };
    record.body_scanned = matches!(view, BodyView::Complete(_) | BodyView::Empty);
    let placeholders = if effective.slots.is_empty() {
        Arc::new(vec![])
    } else {
        match app.placeholders_for(&client, &effective).await {
            Ok(p) => p,
            Err(error) => {
                record.error = Some(error.to_string());
                return refuse(
                    &ctx,
                    record,
                    Blocked::new(BlockReason::StoreUnavailable),
                    None,
                    started,
                );
            }
        }
    };
    let plan = match effective.plan(&head, &verdict, view, &placeholders) {
        Ok(p) => p,
        Err(blocked) => return refuse(&ctx, record, blocked, effective.hint.as_deref(), started),
    };
    let head_only = parts.method == http::Method::HEAD;
    // Owned by a rewrite rule: the broker rewrites it; never sent as it is.
    let mut signed = None;
    if let Some(planned) = &plan.rewrite {
        let rw = effective.rewrite(planned);
        let secret = &snapshot.config.secrets[&planned.secret];
        record.rule = Some(rw.id.clone());
        record.decision = "rewritten".into();
        let owned = rewrite::Owned {
            source: secret.source.clone(),
            reference: secret.reference.clone(),
            client: client.clone(),
            rule: rw.name.clone(),
            kind: match rw.kind {
                RewriteKind::Exchange => kanata_secrets::RewriteKind::Exchange,
                RewriteKind::Sign => kanata_secrets::RewriteKind::Sign,
            },
            placeholders: rewrite::Owned::placeholders_of(&effective, &rw.slot, &placeholders),
            host: host.clone(),
            allow_private: verdict.allow_private(),
            method: method.clone(),
            path_and_query: path_and_query.clone(),
            headers: headers.clone(),
            body: match &read {
                Some(ReadBody::Complete(b, _)) => b.to_vec(),
                _ => Vec::new(),
            },
        };
        match rewrite_owned(&ctx, record, rw.kind, owned, head_only, started).await {
            Ok((r, s)) => {
                record = r;
                signed = Some(s);
            }
            Err(response) => return response,
        }
    }
    record.key_notes = plan
        .key_notes
        .iter()
        .map(|n| format!("{}:{}:{}", n.inject, n.key, n.reason))
        .collect();

    // Fetch the real values and write them.
    let values = match fetch_values(
        &ctx,
        &snapshot.config,
        &effective,
        &client,
        &plan,
        &placeholders,
        &mut record,
    )
    .await
    {
        Ok(v) => v,
        Err(Stop::Refuse(reason, error)) => {
            record.error = Some(error);
            return refuse(&ctx, record, Blocked::new(reason), None, started);
        }
        Err(Stop::Answer(answer)) => {
            return answered(&ctx, record, &answer, head_only, started);
        }
    };
    let mut headers = headers;
    let mut path_and_query = path_and_query;
    let mut body_bytes: Option<Vec<u8>> = match (&read, plan.touches_body()) {
        (Some(ReadBody::Complete(b, _)), true) => Some(b.to_vec()),
        _ => None,
    };
    // A sign rule's request as the broker wants it sent; failures from here on are the
    // rewrite's.
    let signing = signed.is_some();
    if let Some((p, h, b)) = signed {
        path_and_query = p;
        headers = h;
        body_bytes = Some(b);
    }
    let refs = match field_refs(&values, &plan.items) {
        Ok(r) => r,
        Err(error) => {
            record.error = Some(error);
            return refuse(
                &ctx,
                record,
                Blocked::new(BlockReason::SecretUnavailable),
                None,
                started,
            );
        }
    };
    let reflections = match eval::apply(
        &effective,
        &plan,
        Parts {
            headers: &mut headers,
            path_and_query: &mut path_and_query,
            body: body_bytes.as_mut(),
        },
        &refs,
    ) {
        Ok(r) => r,
        Err(eval::ApplyError::InvalidValue(secret)) => {
            record.error = Some(format!("the value of {secret} cannot be sent"));
            return refuse(
                &ctx,
                record,
                Blocked::new(BlockReason::SecretUnavailable),
                None,
                started,
            );
        }
    };
    drop(values);

    // The request to the upstream.
    let mut builder = upstream_request(
        &ctx,
        &parts.method,
        &path_and_query,
        &headers,
        upgrade,
        body_bytes.is_some(),
        &host,
    );
    let upstream_body = match (body_bytes, read, passthrough) {
        (Some(changed), _, _) => {
            builder = builder.header(http::header::CONTENT_LENGTH, changed.len());
            body::full(changed)
        }
        (None, Some(ReadBody::Complete(b, trailers)), _) => body::with_trailers(b, trailers),
        (None, Some(ReadBody::TooLarge(prefix, rest)), _) => body::prefixed(prefix, rest),
        (None, Some(ReadBody::Empty), _) => body::empty(),
        (None, None, Some(incoming)) => body::incoming(incoming),
        (None, None, None) => body::empty(),
    };
    // The upstream's deadline starts once the request body has been sent: a long upload is not
    // the upstream being slow.
    let (sent_tx, sent_rx) = tokio::sync::oneshot::channel();
    let upstream_body = body::notify_on_end(upstream_body, sent_tx);
    let upstream_req = match builder.body(upstream_body) {
        Ok(r) => r,
        Err(error) if signing => {
            let failure = rewrite::Failure::failed(format!("the broker's request: {error}"));
            return rewrite_failed(&ctx, record, failure, started);
        }
        Err(error) => {
            record.error = Some(error.to_string());
            return error_response(&ctx, record, 400, "invalid request", started);
        }
    };
    let response = send_upstream(
        &ctx,
        &host,
        verdict.allow_private(),
        upgrade,
        upstream_req,
        sent_rx,
    )
    .await;
    let mut response = match response {
        Ok(r) => r,
        Err(error) => return upstream_failed(&ctx, record, error, &host, signing, started),
    };
    let status = response.status().as_u16();
    record.status = Some(status);
    refresh_refused(&app, &snapshot.config, &effective, &plan, &client, status);
    scrub_reflected_headers(response.headers_mut(), &reflections);
    drop(reflections);
    app.metrics
        .request(&record.decision, record.reason.as_deref());

    if status == 101 && !(downstream_upgrade.is_some() && is_websocket(response.headers())) {
        record.error = Some("the upstream switched to a protocol that is not allowed".into());
        return error_response(&ctx, record, 502, "upstream switched protocols", started);
    }
    if status == 101
        && let Some(downstream) = downstream_upgrade
    {
        return relay_upgrade(&ctx, record, response, downstream, &host, &method, started);
    }

    record.phase = "started";
    app.logger.request(record.clone());
    let (parts, incoming) = response.into_parts();
    let mut out = Response::from_parts(
        parts,
        crate::body::Logged::wrap(incoming, app.logger.clone(), record, started),
    );
    for name in HOP_BY_HOP {
        out.headers_mut().remove(*name);
    }
    out
}

/// The client's effective rules. The client is found again for every request: the
/// configuration may have changed.
fn client_effective(ctx: &ConnCtx, snapshot: &Snapshot) -> Result<Arc<Effective>, BlockReason> {
    let matched = snapshot.client_for(ctx.source, now_unix());
    match (&matched, matched.name()) {
        (ClientMatch::Client(_), name) if name == ctx.client.as_deref() => {
            Ok(matched.effective().expect("effective").clone())
        }
        (ClientMatch::Expired(_), _) => Err(BlockReason::ClientExpired),
        _ => Err(BlockReason::ClientUnknown),
    }
}

/// The body is read up to the limit when it has to be inspected; otherwise it is passed on as
/// it comes.
async fn read_body(
    app: &App,
    effective: &Effective,
    incoming: Incoming,
) -> Result<(Option<ReadBody>, Option<Incoming>), body::ReadError> {
    if !effective.needs_body() {
        return Ok((None, Some(incoming)));
    }
    let read = body::read_limited(
        incoming,
        app.settings.limits.body_scan,
        app.settings.limits.body_idle.0,
        app.settings.limits.idle_timeout.0,
    )
    .await?;
    Ok((Some(read), None))
}

/// Hands a request owned by a rewrite rule to the broker. An exchange ends with a response for
/// the client, and so does a sign the broker answers itself (both `Err`); otherwise a sign gives
/// back the record and the request to send.
// Ends early with a ready-made response, like the handlers of the admin API.
#[allow(clippy::result_large_err)]
async fn rewrite_owned(
    ctx: &Arc<ConnCtx>,
    record: RequestRecord,
    kind: RewriteKind,
    owned: rewrite::Owned,
    head_only: bool,
    started: Instant,
) -> Result<(RequestRecord, SignedRequest), Response<Body>> {
    let app = &ctx.app;
    match kind {
        RewriteKind::Exchange => {
            let guard = match app
                .secrets
                .lock_exchange(
                    &owned.source,
                    &owned.reference,
                    &owned.client,
                    app.settings.limits.upstream_timeout.0,
                )
                .await
            {
                Ok(g) => g,
                Err(e) => {
                    return Err(rewrite_failed(
                        ctx,
                        record,
                        rewrite::Failure::from_fetch(e),
                        started,
                    ));
                }
            };
            // Recorded by the task when the client went away before the end.
            let abandoned = {
                let ctx = ctx.clone();
                let mut record = record.clone();
                move |result: Result<HttpAnswer, rewrite::Failure>| {
                    record.error = Some("the client went away".into());
                    match result {
                        Ok(answer) => {
                            rewritten(&ctx, record, &answer, head_only, started);
                        }
                        Err(mut failure) => {
                            failure.error = format!("{} (the client went away)", failure.error);
                            rewrite_failed(&ctx, record, failure, started);
                        }
                    }
                }
            };
            Err(
                match rewrite::exchange(app.clone(), owned, guard, abandoned).await {
                    Ok(answer) => rewritten(ctx, record, &answer, head_only, started),
                    Err(failure) => rewrite_failed(ctx, record, failure, started),
                },
            )
        }
        RewriteKind::Sign => match rewrite::sign(app, &owned).await {
            Ok(rewrite::Signed::Answer(answer)) => {
                Err(rewritten(ctx, record, &answer, head_only, started))
            }
            Ok(rewrite::Signed::Send {
                path_and_query,
                headers,
                body,
            }) => Ok((record, (path_and_query, headers, body))),
            Err(failure) => Err(rewrite_failed(ctx, record, failure, started)),
        },
    }
}

/// The head of the request to the upstream, from the client's headers.
fn upstream_request(
    ctx: &ConnCtx,
    method: &http::Method,
    path_and_query: &str,
    headers: &[(String, Vec<u8>)],
    upgrade: bool,
    body_changed: bool,
    host: &str,
) -> http::request::Builder {
    let mut builder = Request::builder()
        .method(method.clone())
        .uri(path_and_query);
    for (name, value) in headers {
        let lower = name.as_str();
        // `te: trailers` is end-to-end in practice (gRPC needs it); other `te` values are not.
        let te_trailers = lower == "te" && value.trim_ascii().eq_ignore_ascii_case(b"trailers");
        if HOP_BY_HOP.contains(&lower)
            && !te_trailers
            && !(upgrade && (lower == "upgrade" || lower == "connection"))
        {
            continue;
        }
        if lower == "content-length" && body_changed {
            continue;
        }
        // The Host sent upstream is always the name that was decided on (an absolute-form request
        // line could otherwise name one host while Host routes to another behind the same CDN).
        if lower == "host" {
            continue;
        }
        let (Ok(n), Ok(v)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_bytes(value),
        ) else {
            continue;
        };
        builder = builder.header(n, v);
    }
    builder.header(http::header::HOST, upstream_host(host, ctx.port, ctx.tls))
}

/// Sends the request upstream. The deadline starts when `sent` fires (the request body has been
/// sent); a body that never ends (a stream) never starts it.
async fn send_upstream(
    ctx: &ConnCtx,
    host: &str,
    allow_private: bool,
    upgrade: bool,
    request: Request<Body>,
    sent: tokio::sync::oneshot::Receiver<()>,
) -> Result<Response<Incoming>, UpstreamError> {
    let app = &ctx.app;
    let upstream_started = Instant::now();
    let send = ctx.pool.send(
        &app.upstream,
        host,
        ctx.port,
        ctx.tls,
        allow_private,
        upgrade,
        request,
    );
    let limit = app.settings.limits.upstream_timeout.0;
    let response = tokio::select! {
        r = send => r,
        _ = async {
            // A body that never ends (a stream) never starts the deadline.
            if sent.await.is_err() {
                std::future::pending::<()>().await;
            }
            tokio::time::sleep(limit).await;
        } => Err(UpstreamError::Timeout),
    };
    if response.is_ok() {
        app.metrics.upstream(upstream_started.elapsed());
    }
    response
}

/// Answers a request the upstream did not answer. For a sign rule's request, the failure is the
/// rewrite's.
fn upstream_failed(
    ctx: &ConnCtx,
    mut record: RequestRecord,
    error: UpstreamError,
    host: &str,
    signing: bool,
    started: Instant,
) -> Response<Body> {
    match error {
        UpstreamError::Timeout if signing => {
            let failure = rewrite::Failure {
                reason: BlockReason::RewriteFailed,
                status: 504,
                error: "the upstream did not answer in time".into(),
            };
            rewrite_failed(ctx, record, failure, started)
        }
        UpstreamError::Timeout => {
            record.error = Some("the upstream did not answer in time".into());
            error_response(ctx, record, 504, "upstream timed out", started)
        }
        UpstreamError::Private(ip) => {
            record.error = Some(format!("{host} resolves to {ip}"));
            refuse(
                ctx,
                record,
                Blocked::new(BlockReason::PrivateAddress),
                None,
                started,
            )
        }
        error if signing => {
            let failure = rewrite::Failure::failed(format!("upstream: {error}"));
            rewrite_failed(ctx, record, failure, started)
        }
        error => {
            record.error = Some(error.to_string());
            error_response(ctx, record, 502, "upstream request failed", started)
        }
    }
}

/// Drops the cached values of the plan whose inject rule refreshes on this upstream status.
fn refresh_refused(
    app: &App,
    config: &Config,
    effective: &Effective,
    plan: &Plan,
    client: &str,
    status: u16,
) {
    for item in &plan.items {
        if effective.inject(item).refresh_on_status.contains(&status)
            && app.secrets.refresh_on_status(
                &config.secrets[&item.secret].source,
                &item.secret,
                client,
            )
        {
            tracing::info!(secret = %item.secret, status, "dropped the cached value after the upstream refused it");
        }
    }
}

/// Real values reflected in response headers go back to placeholders.
fn scrub_reflected_headers(headers: &mut http::HeaderMap, reflections: &[eval::Reflection]) {
    if reflections.is_empty() {
        return;
    }
    for name in REFLECTING_HEADERS {
        let values: Vec<HeaderValue> = headers.get_all(*name).iter().cloned().collect();
        if values.is_empty() {
            continue;
        }
        let replaced: Vec<HeaderValue> = values
            .iter()
            .map(|v| {
                eval::scrub_reflection(v.as_bytes(), reflections)
                    .and_then(|b| HeaderValue::from_bytes(&b).ok())
                    .unwrap_or_else(|| v.clone())
            })
            .collect();
        headers.remove(*name);
        for v in replaced {
            headers.append(*name, v);
        }
    }
}

/// An upgrade (WebSocket) the upstream agreed to: relays both sides.
fn relay_upgrade(
    ctx: &ConnCtx,
    mut record: RequestRecord,
    mut response: Response<Incoming>,
    downstream: OnUpgrade,
    host: &str,
    method: &str,
    started: Instant,
) -> Response<Body> {
    let app = &ctx.app;
    record.phase = "started";
    record.upgrade = response
        .headers()
        .get(http::header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    app.logger.request(record.clone());
    let upstream_upgrade = hyper::upgrade::on(&mut response);
    let app2 = app.clone();
    let source = ctx.source;
    let kind = OpenConnection::WebSocket {
        host: host.to_string(),
        port: ctx.port,
        tls: ctx.tls,
        method: method.to_string(),
        path: record.path.clone(),
    };
    tokio::spawn(async move {
        // Registered first and checked again: a configuration applied since the decision
        // closes it.
        let guard = app2.conns.register(record.client.clone(), source, kind);
        if !app2.conns.recheck(&guard, &app2.snapshot(), now_unix()) {
            return;
        }
        let both = async { (downstream.await, upstream_upgrade.await) };
        let upgraded = tokio::select! {
            r = both => r,
            _ = guard.cancel.cancelled() => return,
        };
        let (Ok(down), Ok(up)) = upgraded else {
            return;
        };
        let mut down = hyper_util::rt::TokioIo::new(down);
        let mut up = hyper_util::rt::TokioIo::new(up);
        let result = tokio::select! {
            r = tokio::io::copy_bidirectional(&mut down, &mut up) => r.err().map(|e| e.to_string()),
            _ = guard.cancel.cancelled() => Some("closed by a configuration change".into()),
        };
        record.phase = "finished";
        record.error = result;
        record.duration_ms = Some(started.elapsed().as_millis() as u64);
        app2.logger.request(record);
    });
    let (parts, _) = response.into_parts();
    Response::from_parts(parts, body::empty())
}

/// The Host sent upstream: the name the rules decided on, with the port the connection goes to
/// unless it is the default for the scheme.
fn upstream_host(host: &str, port: u16, tls: bool) -> String {
    let name = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if port == if tls { 443 } else { 80 } {
        name
    } else {
        format!("{name}:{port}")
    }
}

/// Whether the `upgrade` header asks for WebSocket (and nothing else).
fn is_websocket(headers: &http::HeaderMap) -> bool {
    let mut values = headers.get_all(http::header::UPGRADE).iter();
    match (values.next(), values.next()) {
        (Some(v), None) => v
            .to_str()
            .is_ok_and(|v| v.trim().eq_ignore_ascii_case("websocket")),
        _ => false,
    }
}
