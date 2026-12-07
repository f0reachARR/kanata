//! Sending a request upstream and answering with its response.

use super::*;

/// Sends the request upstream and answers with its response (or relays an upgrade).
pub(super) async fn send(
    ctx: &ConnCtx,
    p: Planned,
    w: Written,
    mut record: RequestRecord,
    started: Instant,
) -> Response<Body> {
    let app = &ctx.app;
    let upgrade = p.upgrade();
    let mut builder = upstream_request(
        &p.parts.method,
        &w.path_and_query,
        &w.headers,
        upgrade,
        w.body.is_some(),
        (&p.host, p.port, p.tls),
    );
    if let Some(assertion) = &w.assertion {
        builder = builder.header(crate::assertion::HEADER, assertion);
    }
    let upstream_body = match (w.body, p.body) {
        (Some(changed), _) => {
            builder = builder.header(http::header::CONTENT_LENGTH, changed.len());
            body::full(changed)
        }
        (None, RequestBody::Read(ReadBody::Complete(b, trailers))) => {
            body::with_trailers(b, trailers)
        }
        (None, RequestBody::Read(ReadBody::TooLarge(prefix, rest))) => body::prefixed(prefix, rest),
        (None, RequestBody::Read(ReadBody::Empty)) => body::empty(),
        (None, RequestBody::Unread(incoming)) => body::incoming(incoming),
    };
    // The upstream's deadline starts once the request body has been sent: a long upload is not
    // the upstream being slow.
    let (sent_tx, sent_rx) = tokio::sync::oneshot::channel();
    let upstream_body = body::notify_on_end(upstream_body, sent_tx);
    let upstream_req = match builder.body(upstream_body) {
        Ok(r) => r,
        Err(error) if w.signing || w.brokered => {
            let failure = rewrite::Failure::failed(format!("the broker's request: {error}"));
            return rewrite_failed(ctx, record, failure, started);
        }
        Err(error) => {
            record.error = Some(error.to_string());
            return error_response(ctx, record, 400, "invalid request", started);
        }
    };
    let response = send_upstream(
        ctx,
        (&p.host, p.port, p.tls),
        p.allow_private,
        upgrade,
        upstream_req,
        sent_rx,
    )
    .await;
    let mut response = match response {
        Ok(r) => r,
        Err(error) => return upstream_failed(ctx, record, error, &p.host, w.signing, started),
    };
    let status = response.status().as_u16();
    record.status = Some(status);
    refresh_refused(
        app,
        &p.snapshot.config,
        &p.effective,
        &p.plan,
        &p.client,
        status,
    );
    scrub_reflected_headers(response.headers_mut(), &w.reflections);
    drop(w.reflections);
    app.metrics
        .request(record.decision, record.reason.map(Into::into));

    if status == 101 && !(p.downstream_upgrade.is_some() && is_websocket(response.headers())) {
        record.error = Some("the upstream switched to a protocol that is not allowed".into());
        return error_response(ctx, record, 502, "upstream switched protocols", started);
    }
    if status == 101
        && let Some(downstream) = p.downstream_upgrade
    {
        return relay_upgrade(
            ctx, record, response, downstream, &p.host, &p.method, started,
        );
    }

    record.phase = RequestPhase::Started;
    app.logger.request(record.clone());
    // A captured body is logged once, in the first record.
    record.body = None;
    let (parts, incoming) = response.into_parts();
    let mut out = Response::from_parts(
        parts,
        crate::body::Logged::wrap(incoming, app.logger.clone(), record, started),
    );
    crate::rewrite::strip_hop_by_hop(out.headers_mut());
    out
}

/// The head of the request to the upstream, from the client's headers.
pub(super) fn upstream_request(
    method: &http::Method,
    path_and_query: &str,
    headers: &[(String, Vec<u8>)],
    upgrade: bool,
    body_changed: bool,
    (host, port, tls): (&str, u16, bool),
) -> http::request::Builder {
    let mut builder = Request::builder()
        .method(method.clone())
        .uri(path_and_query);
    for (name, value) in forwarded_headers(headers, upgrade, body_changed) {
        builder = builder.header(name, value);
    }
    builder.header(http::header::HOST, upstream_host(host, port, tls))
}

/// Sends the request upstream. The deadline starts when `sent` fires (the request body has been
/// sent); a body that never ends (a stream) never starts it.
pub(super) async fn send_upstream(
    ctx: &ConnCtx,
    (host, port, tls): (&str, u16, bool),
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
        port,
        tls,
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
pub(super) fn upstream_failed(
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
pub(super) fn refresh_refused(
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

/// An upgrade (WebSocket) the upstream agreed to: relays both sides.
pub(super) fn relay_upgrade(
    ctx: &ConnCtx,
    mut record: RequestRecord,
    mut response: Response<Incoming>,
    downstream: OnUpgrade,
    host: &str,
    method: &str,
    started: Instant,
) -> Response<Body> {
    let app = &ctx.app;
    record.phase = RequestPhase::Started;
    record.upgrade = response
        .headers()
        .get(http::header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    app.logger.request(record.clone());
    record.body = None;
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
        // Every way out is logged as finished, with why it ended early.
        let result = async {
            if !app2.conns.recheck(&guard, &app2.snapshot(), now_unix()) {
                return Some("the configuration changed".to_string());
            }
            let both = async { (downstream.await, upstream_upgrade.await) };
            let upgraded = tokio::select! {
                r = both => r,
                _ = guard.cancel.cancelled() => {
                    return Some("closed by a configuration change".into());
                }
            };
            let (down, up) = match upgraded {
                (Ok(down), Ok(up)) => (down, up),
                (Err(e), _) => return Some(format!("client upgrade failed: {e}")),
                (_, Err(e)) => return Some(format!("upstream upgrade failed: {e}")),
            };
            let mut down = hyper_util::rt::TokioIo::new(down);
            let mut up = hyper_util::rt::TokioIo::new(up);
            tokio::select! {
                r = tokio::io::copy_bidirectional(&mut down, &mut up) => r.err().map(|e| e.to_string()),
                _ = guard.cancel.cancelled() => Some("closed by a configuration change".into()),
            }
        }
        .await;
        record.phase = RequestPhase::Finished;
        record.error = result;
        record.duration_ms = Some(started.elapsed().as_millis() as u64);
        app2.logger.request(record);
    });
    let (parts, _) = response.into_parts();
    Response::from_parts(parts, body::empty())
}
