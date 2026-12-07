//! Validation, evaluation and effective rules: what a configuration would do, without changing it.

use kanata_policy::Effective;

use crate::log::Decision;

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
) -> Answer {
    let base = app.base().await.map_err(unavailable)?;
    let empty = Config::default();
    let current = base.config().map_or(&empty, |c| &**c);
    let config = match (input.config, input.kind, input.name) {
        (Some(config), None, None) => {
            serde_json::from_value::<Config>(config).map_err(|e| invalid(e.to_string()))?
        }
        (None, Some(kind), Some(name)) => {
            let kind = parse_kind(&kind)?;
            if base.config().is_none() {
                return Err(error(
                    StatusCode::CONFLICT,
                    "the stored configuration cannot be read; validate a whole configuration",
                ));
            }
            with_resource(current, kind, &name, input.resource).map_err(invalid)?
        }
        _ => {
            return Err(error(
                StatusCode::BAD_REQUEST,
                "send either config, or kind and name (and resource)",
            ));
        }
    };
    let (snapshot, mut report) = compile(&config, &app.policy_settings);
    diff_warnings(current, &config, &mut report);
    let (affected, growth) = snapshot
        .map(|s| {
            (
                base.affected(&s),
                base.reach_growth(&s, &app.policy_settings),
            )
        })
        .unwrap_or_default();
    let status = if report.is_ok() {
        StatusCode::OK
    } else {
        StatusCode::UNPROCESSABLE_ENTITY
    };
    Ok((
        status,
        Json(json!({
            "errors": report.errors,
            "warnings": report.warnings,
            "affected_clients": affected,
            "reach_growth": growth,
        })),
    )
        .into_response())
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
) -> Answer {
    let snapshot = match input.config.take() {
        Some(config) => {
            let config: Config =
                serde_json::from_value(config).map_err(|e| invalid(e.to_string()))?;
            match compile(&config, &app.policy_settings) {
                (Some(s), _) => Arc::new(s),
                (None, report) => {
                    return Err((StatusCode::UNPROCESSABLE_ENTITY, Json(report)).into_response());
                }
            }
        }
        None => app.snapshot(),
    };
    let now = now_unix();
    let matched = match (&input.client, &input.source) {
        (Some(name), _) => match snapshot.client_named(name, now) {
            ClientMatch::Unknown => {
                return Err(error(
                    StatusCode::NOT_FOUND,
                    format!("no client named {name:?}"),
                ));
            }
            m => m,
        },
        (None, Some(source)) => {
            let ip = source
                .parse()
                .map_err(|_| error(StatusCode::BAD_REQUEST, "source must be an IP address"))?;
            snapshot.client_for(ip, now)
        }
        (None, None) => return Err(error(StatusCode::BAD_REQUEST, "give client or source")),
    };
    let client = matched.name().map(str::to_string);
    let Some(effective) = matched.effective().cloned() else {
        let reason = if matches!(matched, ClientMatch::Expired(_)) {
            BlockReason::ClientExpired
        } else {
            BlockReason::ClientUnknown
        };
        let blocked = json!({ "client": client, "decision": Decision::Blocked, "reason": reason });
        return Ok(Json(blocked).into_response());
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
    Ok(Json(evaluation(
        &effective,
        client,
        snapshot.generation,
        &request,
        &placeholders,
    ))
    .into_response())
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
            out["decision"] = json!(Decision::Allowed);
            out["rule"] = serde_json::to_value(r).unwrap_or_default();
            return out;
        }
        Connection::Blocked(b) => {
            out["decision"] = json!(Decision::Blocked);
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
            out["decision"] = json!(Decision::Blocked);
            out["reason"] = b.reason.as_str().into();
            out["rule"] = b.rule.into();
            return out;
        }
    };
    out["decision"] = json!(if verdict.monitored.is_some() {
        Decision::Monitored
    } else {
        Decision::Allowed
    });
    if let Some(m) = &verdict.monitored {
        out["reason"] = m.reason.as_str().into();
    }
    if let Some(rule) = verdict.rule {
        out["rule"] = serde_json::to_value(rule).unwrap_or_default();
    }
    out["matched"] = verdict
        .matched
        .iter()
        .map(|r| r.id.as_str())
        .collect::<Vec<_>>()
        .into();
    if let Some(rule) = verdict.respond {
        out["respond"] = json!({ "rule": rule.id, "response": rule.respond });
        out["decision"] = json!(Decision::Responded);
        return out;
    }
    if !verdict.changes.is_empty() {
        out["changes"] = verdict
            .changes
            .iter()
            .map(|r| json!({ "rule": r.id, "headers": r.headers }))
            .collect::<Vec<_>>()
            .into();
    }
    let mut changed = req.headers.clone();
    // As the proxy does: headers named in `Connection` go first.
    crate::handler::headers::drop_connection_named(&mut changed);
    let stripped = effective.strip_headers(&verdict, &head, &mut changed);
    if !stripped.is_empty() {
        out["stripped_headers"] = json!(stripped);
    }
    kanata_policy::eval::apply_changes(&verdict, &mut changed);
    let head = Head {
        headers: &changed,
        ..head
    };
    // A routed request is sent to the route's target, and injection is decided for it.
    let to = verdict.destination(&head);
    if let Some(route) = verdict.route {
        out["route"] = json!({
            "to": route.to,
            "host": to.host,
            "port": to.port,
            "tls": to.tls,
            "path": to.path_and_query.split('?').next().unwrap_or("/"),
        });
    }
    // Inject rules whose conditions fit, whether or not a placeholder is present.
    let candidates =
        effective.inject_candidates(&to.host, to.port, to.tls, &req.method, &to.path_and_query);
    out["candidates"] = json!(candidates);
    let view = match req.body.as_deref().map(str::as_bytes) {
        Some([]) => BodyView::Empty,
        Some(b) => BodyView::Complete(b),
        None => BodyView::Empty,
    };
    match effective.plan(&head, &verdict, view, placeholders) {
        Ok(plan) => {
            if plan.rewrite.is_some() {
                out["decision"] = json!(Decision::Rewritten);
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
            out["decision"] = json!(Decision::Blocked);
            out["reason"] = b.reason.as_str().into();
            out["rule"] = b.rule.into();
        }
    }
    out
}

/// `GET /v1/assertion-keys`: the public keys route targets verify assertions with (a JWKS).
pub(super) async fn assertion_keys(State(app): State<Arc<App>>) -> Answer {
    Ok(Json(app.assertions.jwks().clone()).into_response())
}

/// `GET /v1/clients/{name}/reach`: where each of the client's secrets may be written.
pub(super) async fn reach(State(app): State<Arc<App>>, UrlPath(name): UrlPath<String>) -> Answer {
    let snapshot = app.snapshot();
    let client = snapshot
        .client(&name)
        .ok_or_else(|| error(StatusCode::NOT_FOUND, format!("no client named {name:?}")))?;
    Ok(with_etag(
        Json(json!({
            "client": name,
            "generation": snapshot.generation,
            "reach": client.effective.reach(),
        }))
        .into_response(),
        snapshot.generation,
    ))
}

pub(super) async fn effective(
    State(app): State<Arc<App>>,
    UrlPath(name): UrlPath<String>,
) -> Answer {
    let snapshot = app.snapshot();
    let client = snapshot
        .client(&name)
        .ok_or_else(|| error(StatusCode::NOT_FOUND, format!("no client named {name:?}")))?;
    Ok(with_etag(
        Json(json!({
            "client": name,
            "source": client.source,
            "expires_at": client.expires_at,
            "generation": snapshot.generation,
            "effective": client.effective,
        }))
        .into_response(),
        snapshot.generation,
    ))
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
[[rulesets.r.allow]]
hosts = ["a.example"]
paths = ["/api/**"]
[[rulesets.r.relay]]
hosts = ["p.example"]
mode = "passthrough"
[[rulesets.r.allow]]
hosts = ["b.example"]
[[rulesets.r.allow]]
hosts = ["c.example"]
[[rulesets.r.restrict]]
hosts = ["c.example"]
headers = ["accept"]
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
            json!({ "kind": "passthrough", "rule": "r/relay/0" })
        );
        assert_eq!(out["decision"], "allowed");
        assert_eq!(out["rule"]["id"], "r/relay/0");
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
        assert_eq!(out["rule"]["id"], "r/allow/0");
        assert_eq!(out["candidates"], json!(["r/inject/0"]));
        assert_eq!(out["plan"]["items"][0]["secret"], "k");
        assert_eq!(out["keys"], json!({ "r/inject/0": {} }));
        // Header names alone: nothing to replace.
        let out = evaluate(json!({ "host": "a.example", "path": "/api/x", "headers": ["x-key"] }));
        assert_eq!(out["plan"], json!({ "items": [] }));
    }

    /// Headers a restrict rule's list removes are shown, and are gone before placeholders are
    /// checked (a placeholder in a removed header never leaves).
    #[test]
    fn shows_stripped_headers() {
        let out = evaluate(json!({
            "host": "c.example",
            "headers": { "accept": "*/*", "cookie": "a=b", "x-other": "k-abc" },
        }));
        assert_eq!(
            out["stripped_headers"],
            json!(["cookie", "x-other"]),
            "{out}"
        );
        assert_eq!(out["decision"], "allowed", "{out}");
        let out = evaluate(json!({ "host": "b.example", "headers": { "cookie": "a=b" } }));
        assert!(out.get("stripped_headers").is_none(), "{out}");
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
