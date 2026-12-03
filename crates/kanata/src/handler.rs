//! Handling one decrypted (or plain) HTTP request.

use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use http::{HeaderName, HeaderValue, Request, Response};
use hyper::body::Incoming;
use kanata_policy::config::RewriteKind;
use kanata_policy::eval::Placeholder;
use kanata_policy::eval::{self, BlockReason, Blocked, Body as BodyView, Head, Parts, Plan};
use kanata_policy::host::normalize_host;
use kanata_policy::path::query_keys;
use kanata_policy::{ClientMatch, Config, Effective};
use kanata_secrets::{HttpAnswer, Outcome, ResolveRequest, Value};

use crate::body::{self, ReadBody};
use crate::log::{Audit, Injected, RequestRecord};
use crate::proxy::ConnCtx;
use crate::rewrite;
use crate::state::conns::ConnKind;
use crate::state::now_unix;
use crate::upstream::{Body, UpstreamError};

use crate::rewrite::{BROKER_DROPPED, HOP_BY_HOP};

/// Response headers in which a reflected real value is turned back into the placeholder.
const REFLECTING_HEADERS: &[&str] = &["location", "content-location", "link", "refresh"];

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
    // The client is found again for every request: the configuration may have changed.
    let matched = snapshot.client_for(ctx.source, now_unix());
    let effective: Arc<Effective> = match (&matched, matched.name()) {
        (ClientMatch::Client(_), name) if name == ctx.client.as_deref() => {
            matched.effective().expect("effective").clone()
        }
        (ClientMatch::Expired(_), _) => {
            return refuse(
                &ctx,
                record,
                Blocked::new(BlockReason::ClientExpired),
                None,
                started,
            );
        }
        _ => {
            return refuse(
                &ctx,
                record,
                Blocked::new(BlockReason::ClientUnknown),
                None,
                started,
            );
        }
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

    // The body is read up to the limit when it has to be inspected.
    // Only WebSocket may take a connection over. Other upgrades (h2c, ...) would carry the
    // following requests past the rules, so their headers are not forwarded.
    let upgrade = req.method() == http::Method::GET && is_websocket(req.headers());
    let downstream_upgrade = upgrade.then(|| hyper::upgrade::on(&mut req));
    let (parts, incoming) = req.into_parts();
    let (read, passthrough) = if effective.needs_body() {
        match body::read_limited(
            incoming,
            app.settings.limits.body_scan,
            app.settings.limits.body_idle.0,
            app.settings.limits.idle_timeout.0,
        )
        .await
        {
            Ok(r) => (Some(r), None),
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
        }
    } else {
        (None, Some(incoming))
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
        let head_only = parts.method == http::Method::HEAD;
        match rw.kind {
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
                        return rewrite_failed(
                            &ctx,
                            record,
                            rewrite::Failure::from_fetch(e),
                            started,
                        );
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
                return match rewrite::exchange(app.clone(), owned, guard, abandoned).await {
                    Ok(answer) => rewritten(&ctx, record, &answer, head_only, started),
                    Err(failure) => rewrite_failed(&ctx, record, failure, started),
                };
            }
            RewriteKind::Sign => match rewrite::sign(&app, &owned).await {
                Ok(rewrite::Signed::Answer(answer)) => {
                    return rewritten(&ctx, record, &answer, head_only, started);
                }
                Ok(rewrite::Signed::Send {
                    path_and_query,
                    headers,
                    body,
                }) => signed = Some((path_and_query, headers, body)),
                Err(failure) => return rewrite_failed(&ctx, record, failure, started),
            },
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
            let head_only = parts.method == http::Method::HEAD;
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
    // The field each item writes: `value` (or the only field) for slots without fields.
    let refs: Vec<Option<&[u8]>> = values
        .iter()
        .zip(&plan.items)
        .map(|(v, item)| {
            v.as_ref().and_then(|v| match item.field.as_str() {
                "" => v.primary(),
                field => v.fields.get(field).map(|b| b.expose()),
            })
        })
        .collect();
    if let Some(item) = values
        .iter()
        .zip(&refs)
        .zip(&plan.items)
        .find(|((v, r), _)| v.is_some() && r.is_none())
        .map(|(_, item)| item)
    {
        record.error = Some(match item.field.as_str() {
            "" => "the value has no `value` field".to_string(),
            field => format!("the value has no field {field:?}"),
        });
        return refuse(
            &ctx,
            record,
            Blocked::new(BlockReason::SecretUnavailable),
            None,
            started,
        );
    }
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
    let mut builder = Request::builder()
        .method(parts.method.clone())
        .uri(path_and_query.as_str());
    for (name, value) in &headers {
        let lower = name.as_str();
        // `te: trailers` is end-to-end in practice (gRPC needs it); other `te` values are not.
        let te_trailers = lower == "te" && value.trim_ascii().eq_ignore_ascii_case(b"trailers");
        if HOP_BY_HOP.contains(&lower)
            && !te_trailers
            && !(upgrade && (lower == "upgrade" || lower == "connection"))
        {
            continue;
        }
        if lower == "content-length" && body_bytes.is_some() {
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
    builder = builder.header(http::header::HOST, upstream_host(&host, ctx.port, ctx.tls));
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
    let upstream_started = Instant::now();
    let send = ctx.pool.send(
        &app.upstream,
        &host,
        ctx.port,
        ctx.tls,
        verdict.allow_private(),
        upgrade,
        upstream_req,
    );
    let limit = app.settings.limits.upstream_timeout.0;
    let response = tokio::select! {
        r = send => r,
        _ = async {
            // A body that never ends (a stream) never starts the deadline.
            if sent_rx.await.is_err() {
                std::future::pending::<()>().await;
            }
            tokio::time::sleep(limit).await;
        } => Err(UpstreamError::Timeout),
    };
    let mut response = match response {
        Ok(r) => r,
        Err(UpstreamError::Timeout) if signing => {
            let failure = rewrite::Failure {
                reason: BlockReason::RewriteFailed,
                status: 504,
                error: "the upstream did not answer in time".into(),
            };
            return rewrite_failed(&ctx, record, failure, started);
        }
        Err(UpstreamError::Timeout) => {
            record.error = Some("the upstream did not answer in time".into());
            return error_response(&ctx, record, 504, "upstream timed out", started);
        }
        Err(UpstreamError::Private(ip)) => {
            record.error = Some(format!("{host} resolves to {ip}"));
            return refuse(
                &ctx,
                record,
                Blocked::new(BlockReason::PrivateAddress),
                None,
                started,
            );
        }
        Err(error) if signing => {
            let failure = rewrite::Failure::failed(format!("upstream: {error}"));
            return rewrite_failed(&ctx, record, failure, started);
        }
        Err(error) => {
            record.error = Some(error.to_string());
            return error_response(&ctx, record, 502, "upstream request failed", started);
        }
    };
    app.metrics.upstream(upstream_started.elapsed());
    let status = response.status().as_u16();
    record.status = Some(status);
    for item in &plan.items {
        if effective.inject(item).refresh_on_status.contains(&status)
            && app.secrets.refresh_on_status(
                &snapshot.config.secrets[&item.secret].source,
                &item.secret,
                &client,
            )
        {
            tracing::info!(secret = %item.secret, status, "dropped the cached value after the upstream refused it");
        }
    }
    // Real values reflected in response headers go back to placeholders.
    if !reflections.is_empty() {
        for name in REFLECTING_HEADERS {
            let values: Vec<HeaderValue> =
                response.headers().get_all(*name).iter().cloned().collect();
            if values.is_empty() {
                continue;
            }
            let replaced: Vec<HeaderValue> = values
                .iter()
                .map(|v| {
                    eval::scrub_reflection(v.as_bytes(), &reflections)
                        .and_then(|b| HeaderValue::from_bytes(&b).ok())
                        .unwrap_or_else(|| v.clone())
                })
                .collect();
            response.headers_mut().remove(*name);
            for v in replaced {
                response.headers_mut().append(*name, v);
            }
        }
    }
    drop(reflections);
    app.metrics
        .request(&record.decision, record.reason.as_deref());

    if status == 101 && !(downstream_upgrade.is_some() && is_websocket(response.headers())) {
        record.error = Some("the upstream switched to a protocol that is not allowed".into());
        return error_response(&ctx, record, 502, "upstream switched protocols", started);
    }
    // An upgrade (WebSocket): relay both sides once the upstream agreed.
    if status == 101
        && let Some(downstream) = downstream_upgrade
    {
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
        let kind = ConnKind::WebSocket {
            host: host.clone(),
            port: ctx.port,
            tls: ctx.tls,
            method: method.clone(),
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
        return Response::from_parts(parts, body::empty());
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

/// Why a request is not sent after fetching its values.
enum Stop {
    Refuse(BlockReason, String),
    /// A source answered with a response for the client.
    Answer(Arc<HttpAnswer>),
}

/// Fetches the values of a plan. `None` means the source has no value (nothing is injected).
async fn fetch_values(
    ctx: &ConnCtx,
    config: &Config,
    effective: &Effective,
    client: &str,
    plan: &Plan,
    placeholders: &[Placeholder],
    record: &mut RequestRecord,
) -> Result<Vec<Option<Arc<Value>>>, Stop> {
    let app = &ctx.app;
    let requests: Vec<(String, ResolveRequest)> = plan
        .items
        .iter()
        .map(|item| {
            let secret = &config.secrets[&item.secret];
            let inject = effective.inject(item);
            let slot = item.slot.split_once('.').map_or("", |(_, s)| s);
            (
                secret.source.clone(),
                ResolveRequest {
                    secret: item.secret.clone(),
                    reference: secret.reference.clone(),
                    field: secret.field.clone(),
                    client: client.to_string(),
                    profile: effective.profile.clone(),
                    ruleset: inject.ruleset.clone(),
                    slot: slot.to_string(),
                    keys: item.keys.clone(),
                    placeholders: crate::rewrite::Owned::placeholders_of(
                        effective,
                        &item.slot,
                        placeholders,
                    ),
                },
            )
        })
        .collect();
    let started = Instant::now();
    let results = futures_util::future::join_all(
        requests
            .iter()
            .map(|(source, request)| app.secrets.get(source, request)),
    )
    .await;
    let mut values = Vec::with_capacity(results.len());
    let mut failure = None;
    let mut answer = None;
    for ((item, (source, _)), result) in plan.items.iter().zip(&requests).zip(results) {
        let mut injected = Injected {
            rule: item.inject.clone(),
            slot: item.slot.clone(),
            secret: item.secret.clone(),
            entry: item.entry,
            keys: item.key_names.clone(),
            key_values: item.logged_keys.clone(),
            ..Default::default()
        };
        match result {
            Ok(fetched) => {
                injected.from_cache = fetched.from_cache;
                app.metrics.secret(
                    source,
                    if fetched.from_cache {
                        "cached"
                    } else {
                        "fetched"
                    },
                    started.elapsed(),
                );
                app.logger.audit(Audit::Secret {
                    client: client.to_string(),
                    secret: item.secret.clone(),
                    source: source.clone(),
                    from_cache: fetched.from_cache,
                    error: None,
                });
                match fetched.outcome {
                    Outcome::Value(v) => values.push(Some(v)),
                    Outcome::NoValue(reason) => {
                        injected.skipped = Some("no-value".into());
                        injected.reason = (!reason.is_empty()).then_some(reason);
                        values.push(None);
                    }
                    Outcome::Respond(response) => {
                        injected.skipped = Some("answered".into());
                        // The first in rule order is the answer.
                        answer.get_or_insert(response);
                        values.push(None);
                    }
                }
            }
            Err(error) => {
                app.metrics.secret(source, "failed", started.elapsed());
                app.logger.audit(Audit::Secret {
                    client: client.to_string(),
                    secret: item.secret.clone(),
                    source: source.clone(),
                    from_cache: false,
                    error: Some(error.to_string()),
                });
                let reason = match error {
                    kanata_secrets::FetchError::RateLimited => BlockReason::RateLimited,
                    _ => BlockReason::SecretUnavailable,
                };
                failure.get_or_insert((reason, format!("{}: {error}", item.secret)));
                values.push(None);
            }
        }
        record.injected.push(injected);
    }
    // Nothing is sent either way; a broker's answer tells the client more than a refusal.
    match (answer, failure) {
        (Some(answer), _) => Err(Stop::Answer(answer)),
        (None, Some((reason, error))) => Err(Stop::Refuse(reason, error)),
        (None, None) => Ok(values),
    }
}

/// A response made from a broker's answer. Hop-by-hop and framing headers are kanata's; a
/// response to `HEAD`, or with status 204 or 304, has no body.
pub fn broker_response(answer: &HttpAnswer, head_only: bool) -> Response<Body> {
    let mut builder = Response::builder().status(answer.status);
    for (name, value) in &answer.headers {
        let lower = name.as_str();
        if HOP_BY_HOP.contains(&lower) || BROKER_DROPPED.contains(&lower) {
            continue;
        }
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_bytes(value),
        ) {
            builder = builder.header(name, value);
        }
    }
    let empty = head_only || matches!(answer.status, 204 | 304);
    builder
        .body(if empty {
            body::empty()
        } else {
            body::full(answer.body.clone())
        })
        .expect("checked by the provider")
}

/// Answers the client with the broker's response to an owned request.
fn rewritten(
    ctx: &ConnCtx,
    mut record: RequestRecord,
    answer: &HttpAnswer,
    head_only: bool,
    started: Instant,
) -> Response<Body> {
    record.phase = "finished";
    record.status = Some(answer.status);
    record.duration_ms = Some(started.elapsed().as_millis() as u64);
    ctx.app.metrics.request("rewritten", None);
    ctx.app.logger.request(record);
    broker_response(answer, head_only)
}

/// Answers an owned request whose rewrite failed. The broker's message is logged only.
fn rewrite_failed(
    ctx: &ConnCtx,
    mut record: RequestRecord,
    failure: rewrite::Failure,
    started: Instant,
) -> Response<Body> {
    record.error = Some(failure.error);
    let rule = record.rule.clone();
    refuse_with_status(
        ctx,
        record,
        Blocked {
            reason: failure.reason,
            rule,
        },
        None,
        started,
        failure.status,
    )
}

/// Answers the client with a source's response instead of sending the request.
fn answered(
    ctx: &ConnCtx,
    mut record: RequestRecord,
    answer: &HttpAnswer,
    head_only: bool,
    started: Instant,
) -> Response<Body> {
    record.phase = "finished";
    record.decision = "answered".into();
    record.status = Some(answer.status);
    record.duration_ms = Some(started.elapsed().as_millis() as u64);
    ctx.app.metrics.request("answered", None);
    ctx.app.logger.request(record);
    broker_response(answer, head_only)
}

/// Answers a refused request with its reason.
fn refuse(
    ctx: &ConnCtx,
    record: RequestRecord,
    blocked: Blocked,
    hint: Option<&str>,
    started: Instant,
) -> Response<Body> {
    let status = blocked.reason.status();
    refuse_with_status(ctx, record, blocked, hint, started, status)
}

/// [`refuse`] with a status other than the reason's own.
fn refuse_with_status(
    ctx: &ConnCtx,
    mut record: RequestRecord,
    blocked: Blocked,
    hint: Option<&str>,
    started: Instant,
    status: u16,
) -> Response<Body> {
    let app = &ctx.app;
    record.phase = "blocked";
    record.decision = "blocked".into();
    record.reason = Some(blocked.reason.as_str().into());
    if blocked.rule.is_some() {
        record.rule = blocked.rule.clone();
    }
    record.status = Some(status);
    record.duration_ms = Some(started.elapsed().as_millis() as u64);
    app.metrics
        .request("blocked", Some(blocked.reason.as_str()));
    let mut body = serde_json::json!({
        "error": "blocked by kanata",
        "reason": blocked.reason.as_str(),
        "host": record.host,
    });
    if let Some(rule) = &blocked.rule {
        body["rule"] = rule.clone().into();
    }
    if let Some(hint) = hint
        && matches!(
            blocked.reason,
            BlockReason::NotAllowed | BlockReason::PathDenied
        )
    {
        body["hint"] = hint.replace("{host}", &record.host).into();
    }
    app.logger.request(record);
    let mut response = body::json(status, &body);
    if let Ok(v) = HeaderValue::from_str(blocked.reason.as_str()) {
        response.headers_mut().insert("x-kanata-reason", v);
    }
    response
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

fn error_response(
    ctx: &ConnCtx,
    mut record: RequestRecord,
    status: u16,
    message: &str,
    started: Instant,
) -> Response<Body> {
    record.phase = "finished";
    record.status = Some(status);
    record.duration_ms = Some(started.elapsed().as_millis() as u64);
    ctx.app.metrics.request(&record.decision, Some("error"));
    ctx.app.logger.request(record);
    body::json(status, &serde_json::json!({ "error": message }))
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

/// Used by the internal host handlers.
pub fn bytes_response(content_type: &str, bytes: impl Into<Bytes>) -> Response<Body> {
    Response::builder()
        .header(http::header::CONTENT_TYPE, content_type)
        .body(body::full(bytes))
        .expect("response")
}
