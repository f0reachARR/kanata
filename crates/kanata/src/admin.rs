//! The admin API, on a Unix socket (mode 600) that clients cannot reach.
//!
//! The configuration file and the API share one schema (TOML for files, JSON here). Every change
//! is validated by the proxy and applied as one snapshot; `ETag` is the generation and `If-Match`
//! makes a change conditional. `?dry_run=true` returns the validation and the affected clients
//! without applying.

// Handlers return early with ready-made responses.
#![allow(clippy::result_large_err)]

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::path::Path;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::connect_info::{self, ConnectInfo};
use axum::extract::{Path as UrlPath, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use kanata_policy::compile::{canonical_ip, diff_warnings};
use kanata_policy::eval::{Body as BodyView, Connection, Head, Placeholder};
use kanata_policy::{ClientMatch, Config, compile};
use kanata_store::PlaceholderKey;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::net::UnixListener;

use crate::settings::ConfigMode;
use crate::state::{App, CommitError, now_unix};

/// The resource kinds, as they appear in paths and in the configuration.
const KINDS: &[&str] = &[
    "secret_sources",
    "secrets",
    "rulesets",
    "profiles",
    "clients",
];

/// Features this proxy understands, for callers to check before sending configuration.
const CAPABILITIES: &[&str] = &[
    "api-v1",
    "rules.ports",
    "rules.tunnel",
    "dns.fake-ip",
    "dns.resolve",
    "rules.passthrough",
    "rules.on_unscannable",
    "inject.header",
    "inject.query",
    "inject.body",
    "inject.mode-set",
    "inject.basic-password",
    "inject.keys",
    "inject.plaintext",
    "inject.refresh_on_status",
    "profiles.monitor",
    "clients.expires_at",
    "sources.env",
    "sources.file",
    "sources.aws-ssm",
    "sources.aws-secretsmanager",
    "sources.grpc",
    "sources.1password-connect",
    "dry-run",
    "validate",
    "evaluate",
    "effective",
    "history",
    "openapi",
    "admin.mtls",
];

/// Who called: the peer of the Unix socket, or the certificate of a mutual TLS caller.
#[derive(Clone, Debug, Default)]
pub struct Peer {
    pub uid: Option<u32>,
    pub pid: Option<i32>,
    /// The name in the caller's certificate (common name, or the first DNS name).
    pub cert: Option<String>,
}

impl connect_info::Connected<axum::serve::IncomingStream<'_, UnixListener>> for Peer {
    fn connect_info(stream: axum::serve::IncomingStream<'_, UnixListener>) -> Self {
        let cred = stream.io().peer_cred().ok();
        Self {
            uid: cred.as_ref().map(|c| c.uid()),
            pid: cred.and_then(|c| c.pid()),
            cert: None,
        }
    }
}

impl connect_info::Connected<axum::serve::IncomingStream<'_, TlsListener>> for Peer {
    fn connect_info(stream: axum::serve::IncomingStream<'_, TlsListener>) -> Self {
        let cert = stream
            .io()
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|chain| chain.first())
            .and_then(|der| certificate_name(der.as_ref()));
        Self {
            cert: Some(cert.unwrap_or_else(|| "unnamed".into())),
            ..Default::default()
        }
    }
}

/// The name of a certificate: its common name, or its first DNS name.
fn certificate_name(der: &[u8]) -> Option<String> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    if let Some(cn) = cert.subject().iter_common_name().next()
        && let Ok(cn) = cn.as_str()
    {
        return Some(cn.to_string());
    }
    let san = cert.subject_alternative_name().ok()??;
    san.value.general_names.iter().find_map(|n| match n {
        x509_parser::extensions::GeneralName::DNSName(d) => Some(d.to_string()),
        _ => None,
    })
}

impl Peer {
    fn actor(&self) -> String {
        if let Some(cert) = &self.cert {
            return format!("cert:{cert}");
        }
        match (self.uid, self.pid) {
            (Some(uid), Some(pid)) => format!("unix:uid={uid},pid={pid}"),
            (Some(uid), None) => format!("unix:uid={uid}"),
            _ => "unix".into(),
        }
    }
}

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/v1/capabilities", get(capabilities))
        .route("/v1/config", get(get_config).put(put_config))
        .route(
            "/v1/openapi.json",
            get(|| async { Json(crate::openapi::document()) }),
        )
        .route(
            "/v1/schema",
            get(|| async { Json(kanata_policy::config::schema()) }),
        )
        .route("/v1/validate", post(validate))
        .route("/v1/evaluate", post(evaluate))
        .route("/v1/history", get(history))
        .route("/v1/history/{generation}", get(history_version))
        .route("/v1/rollback", post(rollback))
        .route("/v1/nodes", get(nodes))
        .route("/v1/clients/{name}/effective", get(effective))
        .route(
            "/v1/placeholders",
            get(list_placeholders).post(register_placeholder),
        )
        .route("/v1/secrets", get(list_secrets))
        .route("/v1/secrets/{name}/refresh", post(refresh_secret))
        .route("/v1/logs", get(logs))
        .route("/v1/{kind}", get(list_resources))
        .route(
            "/v1/{kind}/{name}",
            get(get_resource).put(put_resource).delete(delete_resource),
        )
        .merge(crate::health::routes())
}

/// Serves the admin API on a Unix socket readable only by the owner.
pub async fn serve(app: Arc<App>, path: &Path) -> anyhow::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let _ = std::fs::remove_file(path);
    // The socket is created inside a private directory, made mode 600, and only then moved into
    // place, so that it is never reachable with looser permissions.
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    let parent = path.parent().unwrap_or(Path::new("."));
    let private = parent.join(format!(".kanata-admin-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&private);
    std::fs::DirBuilder::new().mode(0o700).create(&private)?;
    let staged = private.join("admin.sock");
    let listener = UnixListener::bind(&staged);
    let result = listener.and_then(|l| {
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o600))?;
        std::fs::rename(&staged, path)?;
        Ok(l)
    });
    let _ = std::fs::remove_dir_all(&private);
    let listener = result?;
    tracing::info!(socket = %path.display(), "serving the admin API");
    let router = routes().with_state(app);
    tokio::spawn(async move {
        if let Err(error) = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<Peer>(),
        )
        .await
        {
            tracing::error!("the admin API stopped: {error}");
        }
    });
    Ok(())
}

/// Accepted mutual TLS connections. Handshakes run in their own tasks (with a deadline), so a slow
/// caller does not hold up others.
pub struct TlsListener {
    rx: tokio::sync::mpsc::Receiver<(
        tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
        std::net::SocketAddr,
    )>,
    local: std::net::SocketAddr,
}

impl axum::serve::Listener for TlsListener {
    type Io = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;
    type Addr = std::net::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.rx.recv().await {
            Some(accepted) => accepted,
            // The acceptor stopped: never return.
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(self.local)
    }
}

/// The server TLS configuration of the admin API: client certificates signed by `client_ca`
/// are required.
fn admin_tls(settings: &crate::settings::Admin) -> anyhow::Result<rustls::ServerConfig> {
    use rustls::pki_types::pem::PemObject as _;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let read = |p: &Option<std::path::PathBuf>| p.clone().expect("checked by settings");
    let (cert, key, ca) = (
        read(&settings.tls_cert),
        read(&settings.tls_key),
        read(&settings.client_ca),
    );
    let chain = CertificateDer::pem_file_iter(&cert)
        .and_then(|i| i.collect::<Result<Vec<_>, _>>())
        .map_err(|e| anyhow::anyhow!("{}: {e}", cert.display()))?;
    let key = PrivateKeyDer::from_pem_file(&key)
        .map_err(|e| anyhow::anyhow!("{}: {e}", key.display()))?;
    let mut roots = rustls::RootCertStore::empty();
    for c in
        CertificateDer::pem_file_iter(&ca).map_err(|e| anyhow::anyhow!("{}: {e}", ca.display()))?
    {
        roots.add(c.map_err(|e| anyhow::anyhow!("{}: {e}", ca.display()))?)?;
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .map_err(|e| anyhow::anyhow!("admin.client_ca: {e}"))?;
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

/// Serves the admin API over TCP with mutual TLS. Returns the bound address.
pub async fn serve_tls(
    app: Arc<App>,
    addr: std::net::SocketAddr,
) -> anyhow::Result<std::net::SocketAddr> {
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(admin_tls(&app.settings.admin)?));
    let tcp = tokio::net::TcpListener::bind(addr).await?;
    let local = tcp.local_addr()?;
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    let deadline = app.settings.limits.handshake_timeout.0;
    tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = tcp.accept().await else {
                continue;
            };
            let (acceptor, tx) = (acceptor.clone(), tx.clone());
            tokio::spawn(async move {
                match tokio::time::timeout(deadline, acceptor.accept(stream)).await {
                    Ok(Ok(tls)) => {
                        let _ = tx.send((tls, peer)).await;
                    }
                    Ok(Err(e)) => tracing::info!(%peer, "admin TLS handshake refused: {e}"),
                    Err(_) => tracing::info!(%peer, "admin TLS handshake timed out"),
                }
            });
        }
    });
    tracing::info!(addr = %local, "serving the admin API over mutual TLS");
    let router = routes().with_state(app);
    let listener = TlsListener { rx, local };
    tokio::spawn(async move {
        if let Err(error) = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<Peer>(),
        )
        .await
        {
            tracing::error!("the admin API over TLS stopped: {error}");
        }
    });
    Ok(local)
}

fn error(status: StatusCode, message: impl Into<String>) -> Response {
    (status, Json(json!({ "error": message.into() }))).into_response()
}

fn with_etag(mut response: Response, generation: u64) -> Response {
    if let Ok(v) = HeaderValue::from_str(&format!("\"{generation}\"")) {
        response.headers_mut().insert(header::ETAG, v);
    }
    response
}

/// The generation in `If-Match` (`"12"` or `12`).
fn if_match(headers: &HeaderMap) -> Result<Option<u64>, Response> {
    let Some(v) = headers.get(header::IF_MATCH) else {
        return Ok(None);
    };
    let text = v
        .to_str()
        .unwrap_or_default()
        .trim()
        .trim_start_matches("W/")
        .trim_matches('"');
    text.parse()
        .map(Some)
        .map_err(|_| error(StatusCode::BAD_REQUEST, "If-Match must be a generation"))
}

#[derive(Deserialize, Default)]
struct ChangeQuery {
    #[serde(default)]
    dry_run: bool,
}

async fn capabilities(State(app): State<Arc<App>>) -> Json<Value> {
    Json(json!({
        "api_versions": [kanata_policy::config::API_VERSION],
        "features": CAPABILITIES,
        "mode": app.settings.mode,
        "dns_mode": app.settings.dns.mode,
        "interception": app.settings.listen.interception,
        "internal_host": app.settings.internal_host,
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

/// The configuration to read and change: the one in use, or the store's while that is not usable.
async fn base_config(app: &App) -> Result<(u64, Arc<Config>), Response> {
    let base = app
        .base()
        .await
        .map_err(|e| error(StatusCode::SERVICE_UNAVAILABLE, e))?;
    match base.config {
        Some(c) => Ok((base.generation, c)),
        None => Err(with_etag(
            error(
                StatusCode::CONFLICT,
                "the stored configuration cannot be read; replace it with PUT /v1/config or a rollback",
            ),
            base.generation,
        )),
    }
}

async fn get_config(State(app): State<Arc<App>>) -> Response {
    match base_config(&app).await {
        Ok((generation, config)) => with_etag(Json(&*config).into_response(), generation),
        Err(r) => r,
    }
}

/// Applies a whole configuration (or validates it with `dry_run`).
async fn change(
    app: &App,
    config: Config,
    expected: Option<u64>,
    actor: &str,
    what: &str,
    dry_run: bool,
) -> Response {
    if app.settings.mode == ConfigMode::Static && !dry_run {
        return error(
            StatusCode::CONFLICT,
            "the proxy runs in static mode: change the configuration file instead",
        );
    }
    // Without If-Match, App::commit uses the generation of the configuration it compares with.
    match app.commit(config, expected, actor, what, dry_run).await {
        Ok(result) => {
            let generation = result.generation;
            with_etag(Json(result).into_response(), generation)
        }
        Err(CommitError::Invalid(report)) => (StatusCode::UNPROCESSABLE_ENTITY, Json(report)).into_response(),
        Err(CommitError::Conflict { current }) => with_etag(
            (
                StatusCode::PRECONDITION_FAILED,
                Json(json!({ "error": "the configuration changed; read it again", "generation": current })),
            )
                .into_response(),
            current,
        ),
        Err(CommitError::ReadOnly) => error(StatusCode::CONFLICT, "read-only"),
        Err(CommitError::Store(e)) => error(StatusCode::SERVICE_UNAVAILABLE, e),
    }
}

async fn put_config(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Query(q): Query<ChangeQuery>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let expected = match if_match(&headers) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let config = match Config::from_json(&body) {
        Ok(c) => c,
        Err(e) => return invalid(e),
    };
    change(
        &app,
        config,
        expected,
        &peer.actor(),
        "PUT /v1/config",
        q.dry_run,
    )
    .await
}

/// A configuration that cannot even be read is reported like a validation error.
fn invalid(message: String) -> Response {
    (
        StatusCode::UNPROCESSABLE_ENTITY,
        Json(json!({
            "errors": [{ "code": "invalid-config", "message": message }],
            "warnings": [],
        })),
    )
        .into_response()
}

fn kind_ok(kind: &str) -> Result<(), Response> {
    if KINDS.contains(&kind) {
        Ok(())
    } else {
        Err(error(
            StatusCode::NOT_FOUND,
            format!("no resource kind {kind:?}"),
        ))
    }
}

/// A resource of the configuration as JSON.
fn resource(config: &Config, kind: &str, name: &str) -> Option<Value> {
    let value = serde_json::to_value(config).ok()?;
    if kind == "clients" {
        value
            .get("clients")?
            .as_array()?
            .iter()
            .find(|c| c["name"] == name)
            .cloned()
    } else {
        value.get(kind)?.get(name).cloned()
    }
}

/// Replaces (or with `None` removes) one resource.
fn with_resource(
    config: &Config,
    kind: &str,
    name: &str,
    new: Option<Value>,
) -> Result<Config, String> {
    let mut value = serde_json::to_value(config).map_err(|e| e.to_string())?;
    let obj = value.as_object_mut().expect("object");
    if kind == "clients" {
        let list = obj.entry("clients").or_insert_with(|| json!([]));
        let list = list.as_array_mut().expect("array");
        let pos = list.iter().position(|c| c["name"] == name);
        match (new, pos) {
            (Some(mut v), pos) => {
                let Some(fields) = v.as_object_mut() else {
                    return Err("a client is a JSON object".into());
                };
                fields.insert("name".into(), name.into());
                match pos {
                    Some(i) => list[i] = v,
                    None => list.push(v),
                }
            }
            (None, Some(i)) => {
                list.remove(i);
            }
            (None, None) => {}
        }
    } else {
        let map = obj.entry(kind).or_insert_with(|| json!({}));
        let map = map.as_object_mut().expect("object");
        match new {
            Some(v) => {
                map.insert(name.to_string(), v);
            }
            None => {
                map.remove(name);
            }
        }
    }
    serde_json::from_value(value).map_err(|e| e.to_string())
}

async fn list_resources(State(app): State<Arc<App>>, UrlPath(kind): UrlPath<String>) -> Response {
    if let Err(r) = kind_ok(&kind) {
        return r;
    }
    let (generation, config) = match base_config(&app).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let value = serde_json::to_value(&*config).unwrap_or_default();
    let empty = if kind == "clients" {
        json!([])
    } else {
        json!({})
    };
    with_etag(
        Json(value.get(&kind).cloned().unwrap_or(empty)).into_response(),
        generation,
    )
}

async fn get_resource(
    State(app): State<Arc<App>>,
    UrlPath((kind, name)): UrlPath<(String, String)>,
) -> Response {
    if let Err(r) = kind_ok(&kind) {
        return r;
    }
    let (generation, config) = match base_config(&app).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    match resource(&config, &kind, &name) {
        Some(v) => with_etag(Json(v).into_response(), generation),
        None => error(StatusCode::NOT_FOUND, format!("no {kind} named {name:?}")),
    }
}

async fn put_resource(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    UrlPath((kind, name)): UrlPath<(String, String)>,
    Query(q): Query<ChangeQuery>,
    headers: HeaderMap,
    Json(value): Json<Value>,
) -> Response {
    if let Err(r) = kind_ok(&kind) {
        return r;
    }
    let expected = match if_match(&headers) {
        Ok(e) => e,
        Err(r) => return r,
    };
    if kind == "clients" && value.get("name").is_some_and(|n| n != name.as_str()) {
        return error(
            StatusCode::BAD_REQUEST,
            "the name in the body differs from the path",
        );
    }
    let (generation, current) = match base_config(&app).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let config = match with_resource(&current, &kind, &name, Some(value)) {
        Ok(c) => c,
        Err(e) => return invalid(e),
    };
    let expected = expected.or(Some(generation));
    change(
        &app,
        config,
        expected,
        &peer.actor(),
        &format!("PUT /v1/{kind}/{name}"),
        q.dry_run,
    )
    .await
}

async fn delete_resource(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    UrlPath((kind, name)): UrlPath<(String, String)>,
    Query(q): Query<ChangeQuery>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = kind_ok(&kind) {
        return r;
    }
    let expected = match if_match(&headers) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let (generation, current) = match base_config(&app).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    if resource(&current, &kind, &name).is_none() {
        return error(StatusCode::NOT_FOUND, format!("no {kind} named {name:?}"));
    }
    let config = match with_resource(&current, &kind, &name, None) {
        Ok(c) => c,
        Err(e) => return invalid(e),
    };
    let expected = expected.or(Some(generation));
    change(
        &app,
        config,
        expected,
        &peer.actor(),
        &format!("DELETE /v1/{kind}/{name}"),
        q.dry_run,
    )
    .await
}

/// `POST /v1/validate`: a whole configuration, or one resource change against the current one.
#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ValidateInput {
    #[serde(default)]
    config: Option<Value>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    name: Option<String>,
    /// The new resource; `null` (or absent) with `kind` and `name` validates deleting it.
    #[serde(default)]
    resource: Option<Value>,
}

async fn validate(State(app): State<Arc<App>>, Json(input): Json<ValidateInput>) -> Response {
    let base = match app.base().await {
        Ok(b) => b,
        Err(e) => return error(StatusCode::SERVICE_UNAVAILABLE, e),
    };
    let empty = Config::default();
    let current = base.config.as_deref().unwrap_or(&empty);
    let config = match (input.config, input.kind, input.name) {
        (Some(config), None, None) => match serde_json::from_value::<Config>(config) {
            Ok(c) => c,
            Err(e) => return invalid(e.to_string()),
        },
        (None, Some(kind), Some(name)) => {
            if let Err(r) = kind_ok(&kind) {
                return r;
            }
            if base.config.is_none() {
                return error(
                    StatusCode::CONFLICT,
                    "the stored configuration cannot be read; validate a whole configuration",
                );
            }
            match with_resource(current, &kind, &name, input.resource) {
                Ok(c) => c,
                Err(e) => return invalid(e),
            }
        }
        _ => {
            return error(
                StatusCode::BAD_REQUEST,
                "send either config, or kind and name (and resource)",
            );
        }
    };
    let (snapshot, mut report) = compile(&config, &app.policy_settings);
    diff_warnings(current, &config, &mut report);
    let affected = snapshot.map(|s| base.affected(&s)).unwrap_or_default();
    let status = if report.is_ok() {
        StatusCode::OK
    } else {
        StatusCode::UNPROCESSABLE_ENTITY
    };
    (
        status,
        Json(json!({
            "errors": report.errors,
            "warnings": report.warnings,
            "affected_clients": affected,
        })),
    )
        .into_response()
}

/// `POST /v1/evaluate`: what would happen to a request. Accepts a request log line as is.
#[derive(Deserialize, Default, schemars::JsonSchema)]
#[serde(default)]
pub struct EvalInput {
    client: Option<String>,
    source: Option<String>,
    host: String,
    port: Option<u16>,
    tls: Option<bool>,
    sni: Option<String>,
    method: Option<String>,
    path: Option<String>,
    /// Header names, or names and values (values may contain placeholders).
    headers: Option<Value>,
    body: Option<String>,
    /// Evaluate against this configuration instead of the current one.
    config: Option<Value>,
}

async fn evaluate(State(app): State<Arc<App>>, Json(input): Json<EvalInput>) -> Response {
    let current = app.snapshot();
    let snapshot = match input.config {
        Some(config) => {
            let config: Config = match serde_json::from_value(config) {
                Ok(c) => c,
                Err(e) => return invalid(e.to_string()),
            };
            match compile(&config, &app.policy_settings) {
                (Some(s), _) => Arc::new(s),
                (None, report) => {
                    return (StatusCode::UNPROCESSABLE_ENTITY, Json(report)).into_response();
                }
            }
        }
        None => current,
    };
    let now = now_unix();
    let matched = match (&input.client, &input.source) {
        (Some(name), _) => match snapshot.client(name) {
            Some(c) if c.expires_at.is_some_and(|t| t <= now) => ClientMatch::Expired(c),
            Some(c) => ClientMatch::Client(c),
            None => return error(StatusCode::NOT_FOUND, format!("no client named {name:?}")),
        },
        (None, Some(source)) => match source.parse() {
            Ok(ip) => snapshot.client_for(canonical_ip(ip), now),
            Err(_) => return error(StatusCode::BAD_REQUEST, "source must be an IP address"),
        },
        (None, None) => return error(StatusCode::BAD_REQUEST, "give client or source"),
    };
    let client = matched.name().map(str::to_string);
    let Some(effective) = matched.effective().cloned() else {
        let reason = if matches!(matched, ClientMatch::Expired(_)) {
            "client-expired"
        } else {
            "client-unknown"
        };
        return Json(json!({ "client": client, "decision": "blocked", "reason": reason }))
            .into_response();
    };
    let port = input.port.unwrap_or(443);
    let tls = input.tls.unwrap_or(port != 80);
    let host = kanata_policy::host::normalize_host(&input.host);
    let method = input.method.unwrap_or_else(|| "GET".into());
    let path = input.path.unwrap_or_else(|| "/".into());
    let headers: Vec<(String, Vec<u8>)> = match input.headers {
        Some(Value::Array(names)) => names
            .iter()
            .filter_map(|n| n.as_str())
            .map(|n| (n.to_ascii_lowercase(), vec![]))
            .collect(),
        Some(Value::Object(map)) => map
            .iter()
            .map(|(n, v)| {
                (
                    n.to_ascii_lowercase(),
                    v.as_str().unwrap_or_default().as_bytes().to_vec(),
                )
            })
            .collect(),
        _ => vec![],
    };
    let mut out = json!({
        "client": client,
        "profile": effective.profile,
        "mode": effective.mode,
        "generation": snapshot.generation,
    });
    let connection = effective.connection(Some(&host), port);
    out["connection"] = match &connection {
        Connection::Http => json!({ "kind": "http" }),
        Connection::Passthrough(r) => json!({ "kind": "passthrough", "rule": r.id }),
        Connection::Tunnel(r) => json!({ "kind": "tunnel", "rule": r.id }),
        Connection::Blocked(b) => json!({ "kind": "blocked", "reason": b.reason }),
    };
    match connection {
        Connection::Passthrough(r) | Connection::Tunnel(r) => {
            out["decision"] = "allowed".into();
            out["rule"] = serde_json::to_value(r).unwrap_or_default();
            return Json(out).into_response();
        }
        Connection::Blocked(b) => {
            out["decision"] = "blocked".into();
            out["reason"] = b.reason.as_str().into();
            return Json(out).into_response();
        }
        Connection::Http => {}
    }
    let sni = input.sni.or_else(|| tls.then(|| host.clone()));
    let head = Head {
        host: &host,
        sni: sni.as_deref(),
        tls,
        port,
        dns_name: None,
        method: &method,
        path_and_query: &path,
        headers: &headers,
    };
    let verdict = match effective.check(&head) {
        Ok(v) => v,
        Err(b) => {
            out["decision"] = "blocked".into();
            out["reason"] = b.reason.as_str().into();
            out["rule"] = b.rule.into();
            return Json(out).into_response();
        }
    };
    out["decision"] = if verdict.monitored.is_some() {
        "monitored"
    } else {
        "allowed"
    }
    .into();
    if let Some(m) = &verdict.monitored {
        out["reason"] = m.reason.as_str().into();
    }
    if let Some(rule) = verdict.rule {
        out["rule"] = serde_json::to_value(rule).unwrap_or_default();
    }
    // Inject rules whose conditions fit, whether or not a placeholder is present.
    let readings = kanata_policy::path::readings(&path).unwrap_or_default();
    let query = kanata_policy::path::query_pairs(&path);
    let candidates: Vec<&str> = effective
        .injects
        .iter()
        .filter(|i| {
            !readings.is_empty()
                && readings.iter().all(|p| {
                    i.matches(
                        &host,
                        port,
                        tls,
                        &method.to_ascii_uppercase(),
                        p,
                        query.as_deref(),
                    )
                })
        })
        .map(|i| i.id.as_str())
        .collect();
    out["candidates"] = json!(candidates);
    // The placeholders already issued to the client (none are created by evaluation).
    let placeholders: Vec<Placeholder> = match &client {
        Some(c) => app
            .store
            .placeholders(Some(c))
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|(k, v)| Placeholder {
                slot: k.slot,
                field: k.field,
                value: v,
            })
            .collect(),
        None => vec![],
    };
    let body = input.body.as_deref().map(str::as_bytes);
    let view = match body {
        Some([]) => BodyView::Empty,
        Some(b) => BodyView::Complete(b),
        None => BodyView::Empty,
    };
    match effective.plan(&head, &verdict, view, &placeholders) {
        Ok(plan) => {
            if plan.rewrite.is_some() {
                out["decision"] = "rewritten".into();
            }
            out["plan"] = serde_json::to_value(&plan).unwrap_or_default();
            // Key values are shown to the caller of the admin API (not logged).
            out["keys"] = plan
                .items
                .iter()
                .map(|i| (i.inject.clone(), json!(i.keys)))
                .collect::<serde_json::Map<_, _>>()
                .into();
        }
        Err(b) => {
            out["decision"] = "blocked".into();
            out["reason"] = b.reason.as_str().into();
            out["rule"] = b.rule.into();
        }
    }
    Json(out).into_response()
}

async fn effective(State(app): State<Arc<App>>, UrlPath(name): UrlPath<String>) -> Response {
    let snapshot = app.snapshot();
    match snapshot.effective_for(&name) {
        Some(e) => {
            let client = snapshot.client(&name);
            with_etag(
                Json(json!({
                    "client": name,
                    "source": client.map(|c| &c.source),
                    "expires_at": client.and_then(|c| c.expires_at),
                    "generation": snapshot.generation,
                    "effective": e,
                }))
                .into_response(),
                snapshot.generation,
            )
        }
        None => error(StatusCode::NOT_FOUND, format!("no client named {name:?}")),
    }
}

#[derive(Deserialize)]
struct ClientQuery {
    client: Option<String>,
}

async fn list_placeholders(State(app): State<Arc<App>>, Query(q): Query<ClientQuery>) -> Response {
    let snapshot = app.snapshot();
    // Issue missing placeholders of the asked client first (never for an expired client, whose
    // placeholders were dropped).
    let expired = |name: &str| {
        snapshot
            .client(name)
            .is_some_and(|c| c.expires_at.is_some_and(|t| t <= now_unix()))
    };
    if let Some(name) = &q.client
        && !expired(name)
        && let Some(e) = snapshot.effective_for(name)
        && let Err(e) = app.placeholders_for(name, e).await
    {
        return error(StatusCode::SERVICE_UNAVAILABLE, e.to_string());
    }
    let list = match app.store.placeholders(q.client.as_deref()).await {
        Ok(l) => l,
        Err(e) => return error(StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
    };
    let items: Vec<Value> = list
        .into_iter()
        .map(|(key, value)| {
            let hints = snapshot.effective_for(&key.client).and_then(|e| {
                e.slots
                    .iter()
                    .find(|s| s.key == key.slot)
                    .and_then(|s| s.hints.clone())
            });
            let mut item = json!({
                "client": key.client,
                "slot": key.slot,
                "placeholder": value,
                "hints": hints,
            });
            // Only for slots with fields, as `POST /v1/placeholders` takes it.
            if !key.field.is_empty() {
                item["field"] = key.field.into();
            }
            item
        })
        .collect();
    Json(json!({ "placeholders": items })).into_response()
}

/// Registers an already issued placeholder (taking over from another system).
#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegisterInput {
    client: String,
    slot: String,
    #[serde(default)]
    field: String,
    placeholder: String,
}

async fn register_placeholder(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Json(input): Json<RegisterInput>,
) -> Response {
    let snapshot = app.snapshot();
    // Only for a client that exists now: placeholders of removed and expired clients are dropped,
    // and a value registered for a name nobody uses would go to whoever is created with it.
    match snapshot.client(&input.client) {
        None => {
            return error(
                StatusCode::NOT_FOUND,
                format!("no client {:?}", input.client),
            );
        }
        Some(c) if c.expires_at.is_some_and(|t| t <= now_unix()) => {
            return error(
                StatusCode::CONFLICT,
                format!("client {:?} has expired", input.client),
            );
        }
        Some(_) => {}
    }
    let Some((ruleset, slot)) = input.slot.split_once('.') else {
        return error(StatusCode::BAD_REQUEST, "slot must be <ruleset>.<slot>");
    };
    let Some(slot) = snapshot
        .config
        .rulesets
        .get(ruleset)
        .and_then(|r| r.slots.get(slot))
    else {
        return error(StatusCode::NOT_FOUND, format!("no slot {}", input.slot));
    };
    // `field` is empty for a slot without fields, and one of its fields otherwise.
    let Some(format) = slot
        .formats()
        .into_iter()
        .find(|(f, _)| *f == input.field)
        .map(|(_, p)| p.to_string())
    else {
        return error(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("slot {} has no field {:?}", input.slot, input.field),
        );
    };
    if let Err(message) = check_registered(&format, &input.placeholder) {
        return error(StatusCode::UNPROCESSABLE_ENTITY, message);
    }
    // No placeholder may contain another, or be contained in another.
    if let Ok(all) = app.store.placeholders(None).await
        && let Some((other, _)) = all.iter().find(|(k, v)| {
            !(k.client == input.client && k.slot == input.slot && k.field == input.field)
                && (v.contains(&input.placeholder) || input.placeholder.contains(v.as_str()))
        })
    {
        return error(
            StatusCode::CONFLICT,
            format!("the placeholder overlaps one of client {:?}", other.client),
        );
    }
    let key = PlaceholderKey {
        client: input.client.clone(),
        slot: input.slot.clone(),
        field: input.field.clone(),
    };
    match app
        .store
        .placeholder_register(&key, &input.placeholder)
        .await
    {
        Ok(()) => {
            app.placeholders.forget(&input.client);
            tracing::info!(actor = %peer.actor(), client = %input.client, slot = %input.slot, "registered a placeholder");
            Json(json!({ "registered": true })).into_response()
        }
        Err(kanata_store::Error::Exists) => error(
            StatusCode::CONFLICT,
            "another placeholder is registered for the slot",
        ),
        Err(kanata_store::Error::Duplicate) => {
            error(StatusCode::CONFLICT, "the placeholder is already used")
        }
        Err(e) => error(StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
    }
}

/// A registered placeholder must fit the slot's format with at least 16 random characters.
fn check_registered(format: &str, value: &str) -> Result<(), String> {
    let (prefix, suffix) = format.split_once("{id}").ok_or("the slot has no {id}")?;
    let id = value
        .strip_prefix(prefix)
        .and_then(|v| v.strip_suffix(suffix))
        .ok_or_else(|| format!("the placeholder does not fit {format:?}"))?;
    if id.len() < 16 {
        return Err("the random part must be at least 16 characters".into());
    }
    if !id.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("the placeholder must be printable ASCII without spaces".into());
    }
    Ok(())
}

async fn list_secrets(State(app): State<Arc<App>>) -> Response {
    let snapshot = app.snapshot();
    let status = app.secrets.status();
    let health = app.secrets.health().await;
    let source_errors: BTreeMap<String, String> = app
        .source_errors
        .lock()
        .expect("lock")
        .iter()
        .cloned()
        .collect();
    let config = &snapshot.config;
    let used_by = |name: &str| {
        let profiles: Vec<&String> = config
            .profiles
            .iter()
            .filter(|(_, p)| {
                p.secrets
                    .values()
                    .any(|a| a.0.iter().any(|e| e.secret == name))
            })
            .map(|(n, _)| n)
            .collect();
        let clients: Vec<&String> = snapshot
            .clients
            .iter()
            .filter(|c| {
                c.effective
                    .slots
                    .iter()
                    .any(|s| s.assignment.iter().any(|e| e.secret == name))
            })
            .map(|c| &c.name)
            .collect();
        json!({ "profiles": profiles, "clients": clients })
    };
    let time = |t: Option<std::time::SystemTime>| t.map(crate::log::rfc3339);
    let secrets: Vec<Value> = config
        .secrets
        .iter()
        .map(|(name, secret)| {
            let s = status.get(name).cloned().unwrap_or_default();
            json!({
                "name": name,
                "source": secret.source,
                "ref": secret.reference,
                "last_success": time(s.last_success),
                "last_error": s.last_error,
                "last_error_at": time(s.last_error_at),
                "cached_until": time(s.cached_until),
                "fetches": s.fetches,
                "cache_hits": s.cache_hits,
                "used_by": used_by(name),
            })
        })
        .collect();
    let sources: Vec<Value> = config
        .secret_sources
        .iter()
        .map(|(name, source)| {
            json!({
                "name": name,
                "type": source.kind.as_str(),
                "healthy": health.get(name).copied().flatten(),
                "error": source_errors.get(name),
            })
        })
        .collect();
    Json(json!({ "node": app.node, "secrets": secrets, "sources": sources })).into_response()
}

async fn refresh_secret(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    UrlPath(name): UrlPath<String>,
) -> Response {
    if !app.snapshot().config.secrets.contains_key(&name) {
        return error(StatusCode::NOT_FOUND, format!("no secret named {name:?}"));
    }
    // Through the store, so that every proxy sharing it drops the value.
    match app
        .store
        .post(kanata_store::Event::RefreshSecret(name.clone()))
        .await
    {
        Ok(seq) => {
            tracing::info!(actor = %peer.actor(), secret = %name, "refresh requested");
            Json(json!({ "refreshed": name, "sequence": seq })).into_response()
        }
        Err(e) => error(StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
    }
}

#[derive(Deserialize)]
struct LogQuery {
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

async fn logs(State(app): State<Arc<App>>, Query(q): Query<LogQuery>) -> Response {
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
    if !q.follow {
        return (headers, lines).into_response();
    }
    let rx = app.logger.subscribe();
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
struct HistoryQuery {
    #[serde(default = "default_history")]
    limit: usize,
}

fn default_history() -> usize {
    20
}

async fn history(State(app): State<Arc<App>>, Query(q): Query<HistoryQuery>) -> Response {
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

async fn history_version(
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
async fn rollback(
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

async fn nodes(State(app): State<Arc<App>>) -> Response {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_registered_placeholders() {
        assert!(check_registered("sk-{id}", "sk-0123456789abcdef").is_ok());
        assert!(check_registered("sk-{id}", "sk-short").is_err());
        assert!(check_registered("sk-{id}", "pk-0123456789abcdef").is_err());
        assert!(check_registered("{id}.x", "0123456789abcdef.x").is_ok());
    }
}
