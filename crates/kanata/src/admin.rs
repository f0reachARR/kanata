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
use kanata_policy::compile::diff_warnings;
use kanata_policy::eval::{BlockReason, Body as BodyView, Connection, Head, Placeholder};
use kanata_policy::{ClientMatch, Config, compile};
use kanata_store::PlaceholderKey;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::net::UnixListener;

use crate::settings::ConfigMode;
use crate::state::{App, CommitError, now_unix};

crate::log::labels! {
    /// The resource kinds, as they appear in paths and in the configuration.
    pub enum ResourceKind {
        SecretSources = "secret_sources",
        Secrets = "secrets",
        Rulesets = "rulesets",
        Profiles = "profiles",
        Clients = "clients",
    }
}

/// The resources of one kind in a configuration (as JSON) by name. Clients are a list with a
/// `name` field; the other kinds are maps.
pub fn resources(config: &Value, kind: ResourceKind) -> serde_json::Map<String, Value> {
    match config.get(kind.as_str()) {
        Some(Value::Array(list)) => list
            .iter()
            .map(|c| {
                (
                    c["name"].as_str().unwrap_or_default().to_string(),
                    c.clone(),
                )
            })
            .collect(),
        Some(Value::Object(map)) => map.clone(),
        _ => serde_json::Map::new(),
    }
}

/// Features this proxy understands, for callers to check before sending configuration.
const CAPABILITIES: &[&str] = &[
    "api-v1",
    "rules.stacked",
    "rules.ports",
    "rules.route",
    "deny.unless",
    "restrict",
    "relay.passthrough",
    "relay.tunnel",
    "dns.fake-ip",
    "dns.resolve",
    "allow.on_unscannable",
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
    "reach",
    "assertions",
    "history",
    "openapi",
    "admin.mtls",
    "denials",
    "private.own",
    "warnings.inject-overlap",
    "warnings.rewrite-overlap",
    "reach.target",
];

mod config;
mod evaluate;
mod history;
mod listen;
mod logs;
mod placeholders;
mod secrets;

pub use evaluate::{EvalInput, ValidateInput};
pub use history::RollbackInput;
pub use listen::{Peer, TlsListener, serve, serve_tls};
pub use placeholders::RegisterInput;

use config::{delete_resource, get_config, get_resource, list_resources, put_config, put_resource};
use evaluate::{assertion_keys, effective, evaluate, reach, validate};
use history::{history, history_version, nodes, rollback};
use logs::{denials, logs};
use placeholders::{list_placeholders, register_placeholder};
use secrets::{list_secrets, refresh_secret};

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
        .route("/v1/clients/{name}/reach", get(reach))
        .route("/v1/assertion-keys", get(assertion_keys))
        .route(
            "/v1/placeholders",
            get(list_placeholders).post(register_placeholder),
        )
        .route("/v1/secrets", get(list_secrets))
        .route("/v1/secrets/{name}/refresh", post(refresh_secret))
        .route("/v1/logs", get(logs))
        .route("/v1/denials", get(denials))
        .route("/v1/{kind}", get(list_resources))
        .route(
            "/v1/{kind}/{name}",
            get(get_resource).put(put_resource).delete(delete_resource),
        )
        .merge(crate::health::routes())
}

/// What a handler answers: `Err` holds a ready-made error response, so that `?` returns it.
type Answer = Result<Response, Response>;

fn error(status: StatusCode, message: impl Into<String>) -> Response {
    (status, Json(json!({ "error": message.into() }))).into_response()
}

/// The store (or another part the request needs) cannot be used now.
fn unavailable(e: impl ToString) -> Response {
    error(StatusCode::SERVICE_UNAVAILABLE, e.to_string())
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

fn parse_kind(kind: &str) -> Result<ResourceKind, Response> {
    ResourceKind::parse(kind)
        .ok_or_else(|| error(StatusCode::NOT_FOUND, format!("no resource kind {kind:?}")))
}
