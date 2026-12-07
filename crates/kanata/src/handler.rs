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

mod broker;
pub(crate) mod headers;
mod owned;
mod respond;
mod upstream;
mod values;

pub use respond::{broker_response, bytes_response};

use headers::{forwarded_headers, is_websocket, scrub_reflected_headers, upstream_host};
use owned::rewrite_owned;
use respond::{answered, error_response, refuse, responded, rewrite_failed, rewritten};
use upstream::send;
use values::write_values;

/// A request the rules allow, with its plan: ready to have its values written and be sent.
struct Planned {
    snapshot: Arc<Snapshot>,
    effective: Arc<Effective>,
    client: String,
    /// Where the request is sent (a route's target for a routed request). The host is
    /// normalized; the path and query are those sent.
    host: String,
    port: u16,
    tls: bool,
    method: String,
    path_and_query: String,
    headers: Vec<(String, Vec<u8>)>,
    parts: http::request::Parts,
    body: RequestBody,
    placeholders: Arc<Vec<Placeholder>>,
    plan: Plan,
    allow_private: bool,
    /// For a routed request: the routed rule and its route.
    route: Option<(String, kanata_policy::route::CompiledRoute)>,
    /// The broker rule that gets the request after its values are written.
    broker: Option<kanata_policy::compile::CompiledBroker>,
    /// Where the client sent the request: scheme, host and port.
    origin: String,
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
    /// Changed by a broker rule: a request that cannot be built is the broker's failure (the
    /// upstream's own failures stay the upstream's).
    brokered: bool,
    /// The assertion for a routed request whose route asks for one.
    assertion: Option<String>,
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
    record.rules = verdict.matched.iter().map(|r| r.id.clone()).collect();
    if let Some(m) = &verdict.monitored {
        record.decision = Decision::Monitored;
        record.reason = Some(m.reason);
        record.rule = m.rule.clone();
    } else {
        record.decision = Decision::Allowed;
    }
    // A fixed response: nothing is read or sent.
    if let Some(respond) = verdict.respond.and_then(|r| r.respond.as_ref()) {
        let head_only = req.method() == http::Method::HEAD;
        return responded(&ctx, record, respond, head_only, started);
    }
    // Header changes apply before planning, so that placeholders are checked and values written
    // in the request that is sent; rules matched the request as the client sent it.
    // Whether the body as the client sent it is encoded (before `Connection` can name the header
    // away), for logging it.
    let encoded = headers
        .iter()
        .any(|(n, v)| n == "content-encoding" && !v.trim_ascii().eq_ignore_ascii_case(b"identity"));
    let mut headers = headers.clone();
    headers::drop_connection_named(&mut headers);
    // Header lists of restrict rules filter what the client sent, before anything is written.
    record.stripped_headers = effective.strip_headers(&verdict, &head, &mut headers);
    eval::apply_changes(&verdict, &mut headers);
    let head = Head {
        headers: &headers,
        ..head
    };

    // Only WebSocket may take a connection over. Other upgrades (h2c, ...) would carry the
    // following requests past the rules, so their headers are not forwarded. Routed requests
    // are not upgraded either (not supported yet).
    let upgrade =
        req.method() == http::Method::GET && is_websocket(req.headers()) && verdict.route.is_none();
    let downstream_upgrade = upgrade.then(|| hyper::upgrade::on(&mut req));
    let (parts, incoming) = req.into_parts();
    let capture = verdict.log_body();
    let (body, capture_only) = match read_body(&app, &effective, capture, incoming).await {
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
    // A body read only to be logged is not inspected: planning sees it as not read.
    let view = match &body {
        _ if capture_only => BodyView::Skipped,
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
    if capture {
        let max = app.settings.log.body_max.min(app.settings.limits.body_scan);
        record.body = captured(max, encoded, &body, &placeholders);
    }
    let plan = match effective.plan(&head, &verdict, view, &placeholders) {
        Ok(p) => p,
        Err(blocked) => return refuse(&ctx, record, blocked, effective.hint.as_deref(), started),
    };
    let allow_private = verdict.allow_private();
    let route = verdict
        .route
        .and_then(|r| verdict.rule.map(|rule| (rule.id.clone(), r.clone())));
    let origin = origin(&host, ctx.port, ctx.tls);
    let broker = effective.broker_for(&verdict, &head).cloned();
    let to = verdict.destination(&head);
    if verdict.route.is_some() {
        record.routed_to = Some(format!("{}:{}", to.host, to.port));
    }
    let (host, port, tls, path_and_query) =
        (to.host, to.port, to.tls, to.path_and_query.into_owned());
    let planned = Planned {
        snapshot,
        effective,
        client,
        host,
        port,
        tls,
        method,
        path_and_query,
        headers,
        parts,
        body,
        placeholders,
        plan,
        allow_private,
        route,
        broker,
        origin,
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
    let mut written = match write_values(ctx, &mut p, signed, record, head_only, started).await {
        Ok((r, w)) => {
            record = r;
            w
        }
        Err(response) => return response,
    };
    let inj = carried_locations(&p, &record);
    if let Some(broker) = p.broker.clone() {
        record.broker = Some(broker.id.clone());
        match broker::run(&ctx.app, &broker, &p, &mut written).await {
            Ok(broker::Brokered::Send) => {}
            Ok(broker::Brokered::Answer(answer)) => {
                return answered(ctx, record, &answer, head_only, started);
            }
            Err(failure) => return rewrite_failed(ctx, record, failure, started),
        }
    }
    written.assertion = assertion(ctx, &p, &record, &written, inj);
    send(ctx, p, written, record, started).await
}

/// The plan items carried through a route (`via_routes`) whose values were written.
fn carried_items<'p>(p: &'p Planned, record: &RequestRecord) -> Vec<&'p eval::PlanItem> {
    p.plan
        .items
        .iter()
        .zip(&record.injected)
        .filter(|(item, injected)| item.carried && injected.skipped.is_none())
        .map(|(item, _)| item)
        .collect()
}

/// Where the values carried through a route are in the written request (for the assertion's
/// `inj`).
fn carried_locations(p: &Planned, record: &RequestRecord) -> Vec<String> {
    let mut inj: Vec<String> = carried_items(p, record)
        .iter()
        .map(|item| match &item.target {
            // The inject rule's header: positions in the written headers move when a header
            // is set.
            eval::Target::Header { .. } => format!(
                "header:{}",
                p.effective.injects[item.inject_index]
                    .header
                    .as_deref()
                    .unwrap_or_default()
            ),
            eval::Target::SetHeader { name } => format!("header:{name}"),
            eval::Target::Query { param } => format!("query:{param}"),
            eval::Target::BodyForm { param } | eval::Target::BodyJson { param } => {
                format!("body:{param}")
            }
        })
        .collect();
    inj.sort();
    inj.dedup();
    inj
}

/// `scheme://host[:port]` of where the client sent a request.
fn origin(host: &str, port: u16, tls: bool) -> String {
    let scheme = if tls { "https" } else { "http" };
    if port == if tls { 443 } else { 80 } {
        format!("{scheme}://{host}")
    } else {
        format!("{scheme}://{host}:{port}")
    }
}

/// The assertion of a routed request whose route asks for one, from what was actually written:
/// the origin's credentials carried through the route (by secret name; broker values also by
/// client and keys) and where they are, and the URL sent without its query, which may hold an
/// injected value. Values written for the target itself are between kanata and the target.
fn assertion(
    ctx: &ConnCtx,
    p: &Planned,
    record: &RequestRecord,
    w: &Written,
    inj: Vec<String>,
) -> Option<String> {
    let (rule, route) = p.route.as_ref().filter(|(_, r)| r.assertion)?;
    let config = &p.snapshot.config;
    let carried = carried_items(p, record);
    let parts: Vec<crate::assertion::ScopePart<'_>> = carried
        .iter()
        .map(|item| {
            let per_client = config.secrets.get(&item.secret).is_some_and(|s| {
                config
                    .secret_sources
                    .get(&s.source)
                    .is_some_and(|src| src.kind == kanata_policy::config::SourceType::Grpc)
            });
            crate::assertion::ScopePart {
                secret: &item.secret,
                per_client: per_client.then_some((p.client.as_str(), &item.keys)),
            }
        })
        .collect();
    let assertions = &ctx.app.assertions;
    let now = now_unix();
    let path = w.path_and_query.split('?').next().unwrap_or("/");
    let claims = crate::assertion::Claims {
        iss: assertions.issuer().to_string(),
        aud: rule.clone(),
        sub: p.client.clone(),
        origin: p.origin.clone(),
        scope: assertions.scope(rule, &parts),
        inj,
        htm: p.method.clone(),
        htu: format!("https://{}{path}", route.authority()),
        iat: now,
        exp: now + crate::assertion::LIFETIME,
        jti: assertions.jti(),
    };
    Some(assertions.sign(&claims))
}

/// The body is read up to the limit when it has to be inspected; otherwise only up to
/// `log.body_max` when it is to be logged (and then it is not inspected: the second value), and
/// otherwise it is passed on as it comes.
async fn read_body(
    app: &App,
    effective: &Effective,
    capture: bool,
    incoming: Incoming,
) -> Result<(RequestBody, bool), body::ReadError> {
    let limits = &app.settings.limits;
    let (limit, capture_only) = if effective.needs_body() {
        (limits.body_scan, false)
    } else if capture {
        (app.settings.log.body_max.min(limits.body_scan), true)
    } else {
        return Ok((RequestBody::Unread(incoming), false));
    };
    // A body too large to be read is still read in part when it is to be logged.
    let prefix = if capture {
        app.settings.log.body_max.min(limit)
    } else {
        0
    };
    let read = body::read_limited(
        incoming,
        limit,
        prefix,
        limits.body_idle.0,
        limits.idle_timeout.0,
    )
    .await?;
    Ok((RequestBody::Read(read), capture_only))
}

/// The body the client sent, for the log: what was read of it, with placeholders masked. A
/// compressed body is not captured.
fn captured(
    max: usize,
    encoded: bool,
    body: &RequestBody,
    placeholders: &[eval::Placeholder],
) -> Option<crate::log::CapturedBody> {
    use crate::log::CapturedBody;
    if encoded {
        return Some(CapturedBody::skipped("compressed"));
    }
    match body {
        RequestBody::Read(ReadBody::Complete(b, _)) => {
            Some(CapturedBody::capture(b, false, max, placeholders))
        }
        RequestBody::Read(ReadBody::TooLarge(prefix, _)) => {
            // Enough of what was read for `max` bytes of output (markers may be shorter than the
            // placeholders they replace), not all of it.
            let longest = placeholders
                .iter()
                .map(|p| p.value.len())
                .max()
                .unwrap_or(0);
            let need = max.saturating_mul(4).saturating_add(longest);
            let total: usize = prefix.iter().map(|c| c.len()).sum();
            let mut read = Vec::with_capacity(need.min(total));
            for chunk in prefix {
                if read.len() >= need {
                    break;
                }
                read.extend_from_slice(&chunk[..chunk.len().min(need - read.len())]);
            }
            Some(CapturedBody::capture(&read, true, max, placeholders))
        }
        RequestBody::Read(ReadBody::Empty) | RequestBody::Unread(_) => None,
    }
}
