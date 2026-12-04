//! Handling one decrypted (or plain) HTTP request.

use std::sync::Arc;
use std::time::Instant;

use http::{Request, Response};
use hyper::body::Incoming;
use hyper::upgrade::OnUpgrade;
use kanata_policy::config::RewriteKind;
use kanata_policy::eval::{self, BlockReason, Blocked, Body as BodyView, Head, Placeholder, Plan};
use kanata_policy::host::normalize_host;
use kanata_policy::path::query_keys;
use kanata_policy::{Config, Effective, Snapshot};
use kanata_secrets::HttpAnswer;

use crate::body::{self, ReadBody};
use crate::log::{Decision, RequestPhase, RequestRecord};
use crate::proxy::ConnCtx;
use crate::rewrite;
use crate::state::{App, now_unix};
use crate::upstream::{Body, UpstreamError};
use kanata_policy::eval::OpenConnection;

mod headers;
mod owned;
mod respond;
mod upstream;
mod values;

pub use respond::{broker_response, bytes_response};

use headers::{forwarded_headers, is_websocket, scrub_reflected_headers, upstream_host};
use owned::rewrite_owned;
use respond::{error_response, refuse, rewrite_failed, rewritten};
use upstream::send;
use values::write_values;

/// A request the rules allow, with its plan: ready to have its values written and be sent.
struct Planned {
    snapshot: Arc<Snapshot>,
    effective: Arc<Effective>,
    client: String,
    /// Normalized.
    host: String,
    method: String,
    path_and_query: String,
    headers: Vec<(String, Vec<u8>)>,
    parts: http::request::Parts,
    body: RequestBody,
    placeholders: Arc<Vec<Placeholder>>,
    plan: Plan,
    allow_private: bool,
    /// A WebSocket upgrade, which may take the connection over.
    downstream_upgrade: Option<OnUpgrade>,
}

impl Planned {
    /// Whether the request is a WebSocket upgrade.
    fn upgrade(&self) -> bool {
        self.downstream_upgrade.is_some()
    }
}

/// The request body: read for inspection, or passed on as it comes.
enum RequestBody {
    Read(ReadBody),
    Unread(Incoming),
}

impl RequestBody {
    /// The whole body, when it was read completely.
    fn complete(&self) -> Option<&bytes::Bytes> {
        match self {
            Self::Read(ReadBody::Complete(b, _)) => Some(b),
            Self::Read(ReadBody::Empty | ReadBody::TooLarge(..)) | Self::Unread(_) => None,
        }
    }
}

/// The request to send, with the real values written.
struct Written {
    headers: Vec<(String, Vec<u8>)>,
    path_and_query: String,
    /// The body when it changed.
    body: Option<Vec<u8>>,
    reflections: Vec<eval::Reflection>,
    /// A sign rule's request as the broker wants it sent: failures from here on are the
    /// rewrite's.
    signing: bool,
}

pub async fn handle(ctx: Arc<ConnCtx>, req: Request<Incoming>) -> Response<Body> {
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
    let mut record = request_record(&ctx, &req, snapshot.generation, &host, &path_and_query);

    let mut req = match answer_early(&ctx, req, record, &host, started).await {
        Ok((req, r)) => {
            record = r;
            req
        }
        Err(response) => return response,
    };
    // The client is found again for every request: the configuration may have changed.
    let effective = match snapshot.rules_for(ctx.source, ctx.client.as_deref(), now_unix()) {
        Ok(e) => e.clone(),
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
        record.decision = Decision::Monitored;
        record.reason = Some(m.reason);
        record.rule = m.rule.clone();
    } else {
        record.decision = Decision::Allowed;
    }

    // Only WebSocket may take a connection over. Other upgrades (h2c, ...) would carry the
    // following requests past the rules, so their headers are not forwarded.
    let upgrade = req.method() == http::Method::GET && is_websocket(req.headers());
    let downstream_upgrade = upgrade.then(|| hyper::upgrade::on(&mut req));
    let (parts, incoming) = req.into_parts();
    let body = match read_body(&app, &effective, incoming).await {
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
    let view = match &body {
        RequestBody::Read(ReadBody::Empty) => BodyView::Empty,
        RequestBody::Read(ReadBody::Complete(b, _)) => BodyView::Complete(b),
        RequestBody::Read(ReadBody::TooLarge(..)) => BodyView::TooLarge,
        RequestBody::Unread(_) => BodyView::Skipped,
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
    let allow_private = verdict.allow_private();
    let planned = Planned {
        snapshot,
        effective,
        client,
        host,
        method,
        path_and_query,
        headers,
        parts,
        body,
        placeholders,
        plan,
        allow_private,
        downstream_upgrade,
    };
    forward(&ctx, planned, record, started).await
}

/// Answers a request without the rules when it must be: the configuration is not usable, the
/// connection was decided while it was not, the proxy's own names, or a connection refused when
/// it was accepted. Otherwise gives the request and its record back.
// Ends early with a ready-made response, like the handlers of the admin API.
#[allow(clippy::result_large_err)]
async fn answer_early(
    ctx: &Arc<ConnCtx>,
    req: Request<Incoming>,
    record: RequestRecord,
    host: &str,
    started: Instant,
) -> Result<(Request<Incoming>, RequestRecord), Response<Body>> {
    let app = &ctx.app;
    let internal = app.settings.is_internal_host(host);
    // Checked for every request: a kept-alive connection may outlive a usable configuration.
    // Only the CA certificate is served without one (it does not depend on the client).
    if !app.config_ok() && !(internal && req.uri().path() == "/ca.pem") {
        return Err(refuse(
            ctx,
            record,
            Blocked::new(BlockReason::StoreUnavailable),
            None,
            started,
        ));
    }
    // Accepted while the configuration was not usable, which it is again: what was decided for
    // the connection is stale. The proxy closes such connections when it recovers; one that
    // registered too late is told to close here.
    if ctx.outage.is_some_and(|r| r != app.recoveries()) {
        let mut response = refuse(
            ctx,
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
        return Err(response);
    }

    // The proxy's own names.
    if let Some(forward) = app.settings.forward.iter().find(|f| f.host == *host) {
        let forward = forward.clone();
        return Err(crate::internal::forward(ctx, req, &forward, record, started).await);
    }
    if internal {
        return Err(crate::internal::handle(ctx, req, record, started).await);
    }
    if let Some(blocked) = &ctx.blocked {
        let transient = blocked.reason == BlockReason::StoreUnavailable;
        let mut response = refuse(ctx, record, blocked.clone(), None, started);
        // The store failed while admitting the connection (looking up a fake address, say): a
        // new connection may succeed, so this one is not kept for later requests.
        if transient && req.version() < http::Version::HTTP_2 {
            response.headers_mut().insert(
                http::header::CONNECTION,
                http::HeaderValue::from_static("close"),
            );
        }
        return Err(response);
    }
    Ok((req, record))
}

/// The log record of a request, before anything is decided.
fn request_record(
    ctx: &ConnCtx,
    req: &Request<Incoming>,
    generation: u64,
    host: &str,
    path_and_query: &str,
) -> RequestRecord {
    RequestRecord {
        phase: RequestPhase::Blocked,
        client: ctx.client.clone(),
        source: ctx.source.to_string(),
        generation,
        host: host.to_string(),
        port: ctx.port,
        tls: ctx.tls,
        sni: ctx.sni.clone(),
        method: req.method().as_str().to_string(),
        path: path_and_query.split('?').next().unwrap_or("/").to_string(),
        query_keys: query_keys(path_and_query),
        http_version: format!("{:?}", req.version()),
        decision: Decision::Blocked,
        request_bytes: req
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok()),
        ..Default::default()
    }
}

/// Sends a planned request: to the broker when a rewrite rule owns it, otherwise upstream with
/// its values written (a sign rule's request as the broker signed it).
async fn forward(
    ctx: &Arc<ConnCtx>,
    mut p: Planned,
    mut record: RequestRecord,
    started: Instant,
) -> Response<Body> {
    let head_only = p.parts.method == http::Method::HEAD;
    // Owned by a rewrite rule: the broker rewrites it; never sent as it is.
    let mut signed = None;
    if let Some(planned) = &p.plan.rewrite {
        let rw = p.effective.rewrite(planned);
        let secret = &p.snapshot.config.secrets[&planned.secret];
        record.rule = Some(rw.id.clone());
        record.decision = Decision::Rewritten;
        let owned = rewrite::Owned {
            source: secret.source.clone(),
            reference: secret.reference.clone(),
            client: p.client.clone(),
            rule: rw.name.clone(),
            kind: match rw.kind {
                RewriteKind::Exchange => kanata_secrets::RewriteKind::Exchange,
                RewriteKind::Sign => kanata_secrets::RewriteKind::Sign,
            },
            placeholders: rewrite::Owned::placeholders_of(&p.effective, &rw.slot, &p.placeholders),
            host: p.host.clone(),
            allow_private: p.allow_private,
            method: p.method.clone(),
            path_and_query: p.path_and_query.clone(),
            headers: p.headers.clone(),
            body: p.body.complete().map(|b| b.to_vec()).unwrap_or_default(),
        };
        match rewrite_owned(ctx, record, rw.kind, owned, head_only, started).await {
            Ok((r, s)) => {
                record = r;
                signed = Some(s);
            }
            Err(response) => return response,
        }
    }
    record.key_notes = p
        .plan
        .key_notes
        .iter()
        .map(|n| format!("{}:{}:{}", n.inject, n.key, n.reason))
        .collect();
    let written = match write_values(ctx, &mut p, signed, record, head_only, started).await {
        Ok((r, w)) => {
            record = r;
            w
        }
        Err(response) => return response,
    };
    send(ctx, p, written, record, started).await
}

/// The body is read up to the limit when it has to be inspected; otherwise it is passed on as
/// it comes.
async fn read_body(
    app: &App,
    effective: &Effective,
    incoming: Incoming,
) -> Result<RequestBody, body::ReadError> {
    if !effective.needs_body() {
        return Ok(RequestBody::Unread(incoming));
    }
    let read = body::read_limited(
        incoming,
        app.settings.limits.body_scan,
        app.settings.limits.body_idle.0,
        app.settings.limits.idle_timeout.0,
    )
    .await?;
    Ok(RequestBody::Read(read))
}
