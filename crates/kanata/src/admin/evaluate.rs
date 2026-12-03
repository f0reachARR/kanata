//! Validation, evaluation and effective rules: what a configuration would do, without changing it.

use kanata_policy::Effective;

use super::config::with_resource;
use super::*;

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

pub(super) async fn validate(
    State(app): State<Arc<App>>,
    Json(input): Json<ValidateInput>,
) -> Response {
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

pub(super) async fn evaluate(
    State(app): State<Arc<App>>,
    Json(mut input): Json<EvalInput>,
) -> Response {
    let current = app.snapshot();
    let snapshot = match input.config.take() {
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
        (Some(name), _) => match snapshot.client_named(name, now) {
            ClientMatch::Unknown => {
                return error(StatusCode::NOT_FOUND, format!("no client named {name:?}"));
            }
            m => m,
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
    let request = EvalRequest::new(input);
    Json(evaluation(
        &effective,
        client,
        snapshot.generation,
        &request,
        &placeholders,
    ))
    .into_response()
}

/// A request to evaluate, with the defaults filled in.
struct EvalRequest {
    /// Normalized.
    host: String,
    port: u16,
    tls: bool,
    sni: Option<String>,
    method: String,
    path: String,
    headers: Vec<(String, Vec<u8>)>,
    body: Option<String>,
}

impl EvalRequest {
    fn new(input: EvalInput) -> Self {
        let port = input.port.unwrap_or(443);
        let tls = input.tls.unwrap_or(port != 80);
        let host = kanata_policy::host::normalize_host(&input.host);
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
        EvalRequest {
            sni: input.sni.or_else(|| tls.then(|| host.clone())),
            host,
            port,
            tls,
            method: input.method.unwrap_or_else(|| "GET".into()),
            path: input.path.unwrap_or_else(|| "/".into()),
            headers,
            body: input.body,
        }
    }
}

/// What would happen to a request of a client with these effective rules: the connection-level
/// decision, then the rules, the inject rules that fit and the plan.
fn evaluation(
    effective: &Effective,
    client: Option<String>,
    generation: u64,
    req: &EvalRequest,
    placeholders: &[Placeholder],
) -> Value {
    let mut out = json!({
        "client": client,
        "profile": effective.profile,
        "mode": effective.mode,
        "generation": generation,
    });
    let connection = effective.connection(Some(&req.host), req.port);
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
            return out;
        }
        Connection::Blocked(b) => {
            out["decision"] = "blocked".into();
            out["reason"] = b.reason.as_str().into();
            return out;
        }
        Connection::Http => {}
    }
    let head = Head {
        host: &req.host,
        sni: req.sni.as_deref(),
        tls: req.tls,
        port: req.port,
        dns_name: None,
        method: &req.method,
        path_and_query: &req.path,
        headers: &req.headers,
    };
    let verdict = match effective.check(&head) {
        Ok(v) => v,
        Err(b) => {
            out["decision"] = "blocked".into();
            out["reason"] = b.reason.as_str().into();
            out["rule"] = b.rule.into();
            return out;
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
    let candidates =
        effective.inject_candidates(&req.host, req.port, req.tls, &req.method, &req.path);
    out["candidates"] = json!(candidates);
    let view = match req.body.as_deref().map(str::as_bytes) {
        Some([]) => BodyView::Empty,
        Some(b) => BodyView::Complete(b),
        None => BodyView::Empty,
    };
    match effective.plan(&head, &verdict, view, placeholders) {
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
    out
}

pub(super) async fn effective(
    State(app): State<Arc<App>>,
    UrlPath(name): UrlPath<String>,
) -> Response {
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

#[cfg(test)]
mod tests {
    use kanata_policy::Snapshot;

    use super::*;

    const CONFIG: &str = r#"
api_version = "v1"
[secret_sources.env]
type = "env"
[secrets.k]
source = "env"
ref = "KANATA_K"
[rulesets.r]
[[rulesets.r.rules]]
hosts = ["a.example"]
paths = ["/api/**"]
action = "allow"
[[rulesets.r.rules]]
hosts = ["p.example"]
action = "passthrough"
[[rulesets.r.rules]]
hosts = ["b.example"]
action = "allow"
[rulesets.r.slots.key]
placeholder = "k-{id}"
[[rulesets.r.inject]]
slot = "key"
hosts = ["a.example"]
paths = ["/api/**"]
header = "x-key"
allow = false
[profiles.p]
rulesets = ["r"]
secrets = { "r.key" = "k" }
[[clients]]
name = "c"
source = "10.0.0.1"
profile = "p"
"#;

    fn snapshot() -> Snapshot {
        let settings = kanata_policy::Settings {
            env_refs: vec!["KANATA_".into()],
            ..Default::default()
        };
        let (snap, report) = compile(&Config::from_toml(CONFIG).unwrap(), &settings);
        assert!(report.is_ok(), "{:#?}", report.errors);
        snap.unwrap()
    }

    fn evaluate(request: Value) -> Value {
        let snapshot = snapshot();
        let effective = snapshot.effective_for("c").unwrap();
        let placeholders = [Placeholder {
            slot: "r.key".into(),
            field: String::new(),
            value: "k-abc".into(),
        }];
        let input: EvalInput = serde_json::from_value(request).unwrap();
        evaluation(
            effective,
            Some("c".into()),
            7,
            &EvalRequest::new(input),
            &placeholders,
        )
    }

    #[test]
    fn connections_are_decided_first() {
        let out = evaluate(json!({ "host": "P.example." }));
        assert_eq!(
            out["connection"],
            json!({ "kind": "passthrough", "rule": "r/rules/1" })
        );
        assert_eq!(out["decision"], "allowed");
        assert_eq!(out["rule"]["id"], "r/rules/1");
        let out = evaluate(json!({ "host": "a.example", "port": 8080 }));
        assert_eq!(out["connection"]["kind"], "blocked");
        assert_eq!(out["decision"], "blocked");
        assert_eq!(out["reason"], "not-allowed");
        assert_eq!(out["generation"], 7);
    }

    #[test]
    fn planned_requests_show_candidates_and_plan() {
        let out = evaluate(json!({
            "host": "a.example",
            "path": "/api/x",
            "headers": { "X-Key": "k-abc" },
        }));
        assert_eq!(out["decision"], "allowed", "{out}");
        assert_eq!(out["connection"]["kind"], "http");
        assert_eq!(out["rule"]["id"], "r/rules/0");
        assert_eq!(out["candidates"], json!(["r/inject/0"]));
        assert_eq!(out["plan"]["items"][0]["secret"], "k");
        assert_eq!(out["keys"], json!({ "r/inject/0": {} }));
        // Header names alone: nothing to replace.
        let out = evaluate(json!({ "host": "a.example", "path": "/api/x", "headers": ["x-key"] }));
        assert_eq!(out["plan"], json!({ "items": [] }));
    }

    #[test]
    fn blocked_requests_say_why() {
        let out = evaluate(json!({ "host": "a.example", "path": "/other" }));
        assert_eq!(out["decision"], "blocked");
        assert_eq!(out["reason"], "not-allowed");
        assert!(out.get("candidates").is_none());
        // A placeholder sent to a host no inject rule of its slot goes to.
        let out = evaluate(json!({ "host": "b.example", "headers": { "x-other": "k-abc" } }));
        assert_eq!(out["reason"], "placeholder-to-unbound-host", "{out}");
        assert_eq!(out["rule"], "r/inject/0");
        assert_eq!(out["decision"], "blocked", "{out}");
    }
}
