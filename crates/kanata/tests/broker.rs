//! The proxy with an external broker (`grpc` source), in-process, against a test upstream.

mod common;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use common::{send, start_upstream};
use kanata::server::{self, Running};
use kanata_secrets::grpc::pb;

const TOKEN: &str = "real-broker-token-5678";

/// Tokens a broker stores for a client, bound to the placeholders it returned.
#[derive(Debug, Clone)]
struct Login {
    placeholders: HashMap<String, String>,
    access: String,
    refresh: String,
}

/// A broker that answers by `ref`, records what it was asked, and plays an OAuth broker for
/// `session`: it stores the tokens of a login or refresh and hands the client placeholders.
#[derive(Default, Clone)]
struct Broker {
    seen: Arc<Mutex<Vec<pb::Target>>>,
    logins: Arc<Mutex<HashMap<String, Login>>>,
    /// The bodies the upstream token endpoint received (as the IdP saw them).
    received: Arc<Mutex<Vec<String>>>,
}

fn form(body: &[u8]) -> HashMap<String, String> {
    String::from_utf8_lossy(body)
        .split('&')
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn answer(status: u32, body: serde_json::Value) -> pb::RewriteResponse {
    pb::RewriteResponse {
        state: vec![],
        message: Some(pb::rewrite_response::Message::Response(pb::HttpResponse {
            status,
            headers: vec![pb::Header {
                name: "content-type".into(),
                value: b"application/json".to_vec(),
            }],
            body: body.to_string().into_bytes(),
        })),
    }
}

impl Broker {
    fn exchange_request(
        &self,
        target: &pb::Target,
        request: pb::HttpRequest,
    ) -> pb::RewriteResponse {
        // Only the exact endpoint, as the broker knows it; anything else is refused.
        if !request.url.ends_with("/oauth/token") || request.method != "POST" {
            return answer(400, serde_json::json!({"error": "unknown endpoint"}));
        }
        let fields = form(&request.body);
        let code = fields.get("code").cloned().unwrap_or_default();
        // An answer with neither a request nor a response (an invalid answer).
        if code.starts_with("fail-request") {
            return pb::RewriteResponse {
                state: vec![],
                message: None,
            };
        }
        if code.starts_with("bad-path") {
            return pb::RewriteResponse {
                state: b"exchange".to_vec(),
                message: Some(pb::rewrite_response::Message::Request(pb::HttpRequest {
                    method: request.method,
                    url: request.url.replace("/oauth/token", "/oauth/other"),
                    headers: vec![],
                    body: request.body,
                    body_omitted: false,
                })),
            };
        }
        let body = match fields.get("grant_type").map(String::as_str) {
            Some("authorization_code") => format!("grant_type=authorization_code&code={code}"),
            Some("refresh_token") => {
                let logins = self.logins.lock().unwrap();
                let Some(login) = logins
                    .get(&target.client)
                    .filter(|l| l.placeholders == target.placeholders)
                    .filter(|l| {
                        Some(&l.placeholders["refresh_token"]) == fields.get("refresh_token")
                    })
                else {
                    return answer(400, serde_json::json!({"error": "invalid_grant"}));
                };
                format!("grant_type=refresh_token&refresh_token={}", login.refresh)
            }
            _ => return answer(400, serde_json::json!({"error": "unsupported_grant_type"})),
        };
        pb::RewriteResponse {
            state: b"exchange".to_vec(),
            message: Some(pb::rewrite_response::Message::Request(pb::HttpRequest {
                method: request.method,
                url: request.url,
                headers: vec![pb::Header {
                    name: "content-type".into(),
                    value: b"application/x-www-form-urlencoded".to_vec(),
                }],
                body: body.into_bytes(),
                body_omitted: false,
            })),
        }
    }

    fn exchange_response(
        &self,
        target: &pb::Target,
        response: pb::HttpResponse,
    ) -> pb::RewriteResponse {
        let issued: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
        // Fails after the IdP issued tokens.
        if issued["received"]
            .as_str()
            .unwrap()
            .contains("fail-response")
        {
            return pb::RewriteResponse {
                state: vec![],
                message: None,
            };
        }
        self.received
            .lock()
            .unwrap()
            .push(issued["received"].as_str().unwrap().to_string());
        self.logins.lock().unwrap().insert(
            target.client.clone(),
            Login {
                placeholders: target.placeholders.clone(),
                access: issued["access_token"].as_str().unwrap().to_string(),
                refresh: issued["refresh_token"].as_str().unwrap().to_string(),
            },
        );
        answer(
            200,
            serde_json::json!({
                "access_token": target.placeholders["access_token"],
                "refresh_token": target.placeholders["refresh_token"],
                "token_type": "Bearer",
                "expires_in": issued["expires_in"],
            }),
        )
    }

    /// A sign rule: adds a signature header and a query parameter.
    fn sign(request: pb::HttpRequest) -> pb::RewriteResponse {
        if request.url.contains("/signed/refuse") {
            return answer(403, serde_json::json!({"error": "not this one"}));
        }
        let mut headers = request.headers;
        headers.push(pb::Header {
            name: "x-signature".into(),
            value: b"signed-by-broker".to_vec(),
        });
        // A query that cannot be sent.
        if request.url.contains("/signed/bad-query") {
            return pb::RewriteResponse {
                state: vec![],
                message: Some(pb::rewrite_response::Message::Request(pb::HttpRequest {
                    url: format!("{}?a b", request.url),
                    headers,
                    ..request
                })),
            };
        }
        let url = if request.url.contains('?') {
            format!("{}&sig=1", request.url)
        } else {
            format!("{}?sig=1", request.url)
        };
        pb::RewriteResponse {
            state: vec![],
            message: Some(pb::rewrite_response::Message::Request(pb::HttpRequest {
                url,
                headers,
                ..request
            })),
        }
    }
}

impl Broker {
    /// A broker rule: signs with the value it is given; misbehaves on request.
    fn transform(call: pb::RewriteRequest) -> pb::RewriteResponse {
        assert!(call.rule == "hmac" || call.rule == "down", "{}", call.rule);
        let Some(pb::rewrite_request::Message::Request(mut request)) = call.message else {
            panic!("a broker rule gets a request");
        };
        let key = call
            .values
            .get("key")
            .map(|v| String::from_utf8(v.fields["value"].clone()).unwrap())
            .unwrap_or_default();
        if request.url.contains("/answer") {
            return answer(403, serde_json::json!({ "error": "not signed" }));
        }
        if request.url.contains("/tamper") {
            request.url = request.url.replace("/tamper", "/elsewhere");
        }
        if request.url.contains("/query") {
            request.url.push_str("?added=1");
        }
        // The value as the broker got it: kanata had injected the client's token already.
        let auth = request
            .headers
            .iter()
            .find(|h| h.name == "authorization")
            .map(|h| String::from_utf8(h.value.clone()).unwrap())
            .unwrap_or_default();
        request.headers.push(pb::Header {
            name: "x-signature".into(),
            value: format!("sig({key}|{auth})").into_bytes(),
        });
        pb::RewriteResponse {
            state: vec![],
            message: Some(pb::rewrite_response::Message::Request(request)),
        }
    }
}

#[tonic::async_trait]
impl pb::broker_server::Broker for Broker {
    async fn resolve(
        &self,
        request: tonic::Request<pb::Target>,
    ) -> Result<tonic::Response<pb::Resolution>, tonic::Status> {
        let target = request.into_inner();
        self.seen.lock().unwrap().push(target.clone());
        let resolution = match target.r#ref.as_str() {
            "token" => pb::Resolution {
                value: Some(pb::Value {
                    fields: HashMap::from([("value".to_string(), TOKEN.as_bytes().to_vec())]),
                    expires_at: None,
                }),
                ..Default::default()
            },
            // A slot with fields: only the field inject rules use is returned; the stored
            // login's token when there is one for these placeholders.
            "session" => {
                let login = self
                    .logins
                    .lock()
                    .unwrap()
                    .get(&target.client)
                    .filter(|l| l.placeholders == target.placeholders)
                    .map(|l| l.access.clone());
                let access = login.unwrap_or_else(|| {
                    format!("real-access-for-{}", target.placeholders["access_token"])
                });
                pb::Resolution {
                    value: Some(pb::Value {
                        fields: HashMap::from([("access_token".to_string(), access.into_bytes())]),
                        expires_at: None,
                    }),
                    ..Default::default()
                }
            }
            "expired" => pb::Resolution {
                response: Some(pb::HttpResponse {
                    status: 401,
                    headers: vec![
                        pb::Header {
                            name: "WWW-Authenticate".into(),
                            value: b"Bearer error=\"invalid_token\"".to_vec(),
                        },
                        // Framing headers are kanata's.
                        pb::Header {
                            name: "content-length".into(),
                            value: b"999".to_vec(),
                        },
                    ],
                    body: b"{\"error\":\"invalid_token\"}".to_vec(),
                }),
                ..Default::default()
            },
            _ => pb::Resolution {
                reason: "unknown ref".into(),
                ..Default::default()
            },
        };
        Ok(tonic::Response::new(resolution))
    }

    async fn rewrite(
        &self,
        request: tonic::Request<pb::RewriteRequest>,
    ) -> Result<tonic::Response<pb::RewriteResponse>, tonic::Status> {
        let call = request.into_inner();
        if call.kind == pb::Kind::Transform as i32 {
            return Ok(tonic::Response::new(Self::transform(call)));
        }
        let target = call.target.unwrap_or_default();
        if target.r#ref != "session" {
            return Err(tonic::Status::unimplemented("no rewrite"));
        }
        let answer = match (call.rule.as_str(), call.message) {
            ("token", Some(pb::rewrite_request::Message::Request(r))) => {
                assert_eq!(call.kind, pb::Kind::Exchange as i32);
                // Slow enough for the client to go away meanwhile.
                if form(&r.body)
                    .get("code")
                    .is_some_and(|c| c.starts_with("slow"))
                {
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                }
                self.exchange_request(&target, r)
            }
            ("token", Some(pb::rewrite_request::Message::Response(r))) => {
                assert_eq!(call.state, b"exchange");
                self.exchange_response(&target, r)
            }
            ("signed", Some(pb::rewrite_request::Message::Request(r))) => {
                assert_eq!(call.kind, pb::Kind::Sign as i32);
                Self::sign(r)
            }
            _ => return Err(tonic::Status::invalid_argument("unexpected")),
        };
        Ok(tonic::Response::new(answer))
    }
}

fn serve(broker: Broker, path: &Path) {
    let listener = tokio::net::UnixListener::bind(path).unwrap();
    let incoming = futures_util::stream::unfold(listener, |l| async move {
        let r = l.accept().await.map(|(s, _)| s);
        Some((r, l))
    });
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(pb::broker_server::BrokerServer::new(broker))
            .serve_with_incoming(incoming),
    );
}

struct Env {
    running: Running,
    dir: tempfile::TempDir,
    broker: Broker,
}

impl Env {
    fn ca(&self) -> PathBuf {
        self.dir.path().join("state/ca.pem")
    }

    async fn placeholders(&self) -> Vec<serde_json::Value> {
        common::placeholders(self.running.http[0]).await
    }

    async fn placeholder(&self, slot: &str) -> String {
        common::placeholder(self.running.http[0], slot).await
    }
}

const CONFIG: &str = r#"
api_version = "v1"

[secret_sources.broker]
type = "grpc"
endpoint = "unix:BROKER"

[secrets.token]
source = "broker"
ref = "token"

[secrets.expired]
source = "broker"
ref = "expired"

[rulesets.api.slots.token]
placeholder = "tok-{id}"
[[rulesets.api.inject]]
slot = "token"
hosts = ["localhost"]
paths = ["/api/**"]
header = "authorization"
allow_private = true

[rulesets.old.slots.token]
placeholder = "old-{id}"
[[rulesets.old.inject]]
slot = "token"
hosts = ["localhost"]
paths = ["/old/**"]
header = "authorization"
allow_private = true

[secrets.session]
source = "broker"
ref = "session"

[rulesets.oauth.slots.session]
fields = { access_token = "at-{id}", refresh_token = "rt-{id}" }
[[rulesets.oauth.inject]]
slot = "session"
field = "access_token"
hosts = ["localhost"]
paths = ["/v2/**"]
header = "authorization"
allow_private = true
[[rulesets.oauth.rewrite]]
name = "token"
kind = "exchange"
slot = "session"
hosts = ["localhost"]
paths = ["/oauth/token"]
allow_private = true
[[rulesets.oauth.rewrite]]
name = "signed"
kind = "sign"
slot = "session"
hosts = ["localhost"]
paths = ["/signed/**"]
allow_private = true

[secrets.signing]
source = "broker"
ref = "token"

[rulesets.hmac.slots.key]
placeholder = "hk-{id}"
[[rulesets.hmac.allow]]
hosts = ["localhost"]
paths = ["/brokered/**"]
allow_private = true
[[rulesets.hmac.allow]]
name = "via"
hosts = ["routed.test"]
route = { to = "https://localhost/brokered/routed", allow_private = true, assertion = true }
[rulesets.hmac.slots.carry]
placeholder = "carry-{id}"
[[rulesets.hmac.inject]]
slot = "carry"
hosts = ["routed.test"]
header = "x-carry"
via_routes = true
[[rulesets.hmac.broker]]
name = "hmac"
source = "broker"
slots = ["key"]
hosts = ["localhost"]
paths = ["/brokered/**"]
[[rulesets.hmac.allow]]
name = "down"
hosts = ["down.test"]
route = { to = "https://127.0.0.1:1", allow_private = true }
[[rulesets.hmac.broker]]
name = "down"
source = "broker"
slots = ["key"]
hosts = ["127.0.0.1"]
ports = [1]

[profiles.p]
rulesets = ["api", "old", "oauth", "hmac"]
[profiles.p.secrets]
"hmac.key" = "signing"
"hmac.carry" = "token"
"api.token" = "token"
"old.token" = "expired"
"oauth.session" = "session"

[[clients]]
name = "me"
source = "127.0.0.1/32"
profile = "p"
"#;

async fn start() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path()).await;
    let socket = dir.path().join("broker.sock");
    let broker = Broker::default();
    serve(broker.clone(), &socket);
    let settings = common::settings(
        dir.path(),
        &CONFIG.replace("BROKER", &socket.display().to_string()),
        &format!(
            r#"
mode = "static"
[listen]
http = ["127.0.0.1:0"]
https = ["127.0.0.1:0"]
interception = "none"
[admin]
socket = "{{dir}}/admin.sock"
[private]
allow = ["127.0.0.0/8"]
[upstream]
ca = ["{cert}"]
connect_to = ["localhost:443={tls}"]
[log]
file = "{{dir}}/requests.jsonl"
"#,
            cert = upstream.cert.display(),
            tls = upstream.tls,
        ),
    );
    let running = server::start(settings).await.unwrap();
    Env {
        running,
        dir,
        broker,
    }
}

#[tokio::test]
async fn injects_what_the_broker_resolves() {
    let env = start().await;
    let ph = env.placeholder("api.token").await;
    let reply = send(
        env.running.https[0],
        Some(&env.ca()),
        "localhost",
        "GET",
        "/api/x",
        &[("authorization", &format!("Bearer {ph}"))],
        "",
    )
    .await;
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert_eq!(
        reply.body["headers"]["authorization"],
        format!("Bearer {TOKEN}")
    );
    // The broker gets the ref, the client and its placeholder; no configuration names.
    let seen = env.broker.seen.lock().unwrap().clone();
    let target = seen.iter().find(|t| t.r#ref == "token").unwrap();
    assert_eq!(target.client, "me");
    assert_eq!(target.placeholders["value"], ph);
}

#[tokio::test]
async fn answers_with_the_broker_response() {
    let env = start().await;
    let ph = env.placeholder("old.token").await;
    let reply = send(
        env.running.https[0],
        Some(&env.ca()),
        "localhost",
        "GET",
        "/old/x",
        &[("authorization", &format!("Bearer {ph}"))],
        "",
    )
    .await;
    // Not sent upstream: the broker's 401 is the answer.
    assert_eq!(reply.status, 401);
    assert_eq!(
        reply.headers["www-authenticate"],
        "Bearer error=\"invalid_token\""
    );
    assert_eq!(reply.body["error"], "invalid_token");
    assert!(reply.body.get("headers").is_none(), "{:?}", reply.body);
    let log = std::fs::read_to_string(env.dir.path().join("requests.jsonl")).unwrap();
    assert!(log.contains("\"decision\":\"answered\""), "{log}");
}

#[tokio::test]
async fn injects_one_field_of_a_slot() {
    let env = start().await;
    let list = env.placeholders().await;
    let field = |name: &str| {
        list.iter()
            .find(|p| p["slot"] == "oauth.session" && p["field"] == name)
            .unwrap()["placeholder"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let (access, refresh) = (field("access_token"), field("refresh_token"));
    assert!(access.starts_with("at-") && refresh.starts_with("rt-"));
    // Slots without fields keep their entry without `field`.
    assert!(
        list.iter()
            .find(|p| p["slot"] == "api.token")
            .unwrap()
            .get("field")
            .is_none()
    );
    let reply = send(
        env.running.https[0],
        Some(&env.ca()),
        "localhost",
        "GET",
        "/v2/x",
        &[("authorization", &format!("Bearer {access}"))],
        "",
    )
    .await;
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert_eq!(
        reply.body["headers"]["authorization"],
        format!("Bearer real-access-for-{access}")
    );
    // The broker got both placeholders of the slot.
    let seen = env.broker.seen.lock().unwrap().clone();
    let target = seen.iter().find(|t| t.r#ref == "session").unwrap();
    assert_eq!(target.placeholders["access_token"], access);
    assert_eq!(target.placeholders["refresh_token"], refresh);
    // The refresh token's placeholder has no inject rule: it is not sent anywhere.
    let reply = send(
        env.running.https[0],
        Some(&env.ca()),
        "localhost",
        "GET",
        "/v2/x",
        &[("authorization", &format!("Bearer {refresh}"))],
        "",
    )
    .await;
    assert_eq!(reply.status, 403);
    assert_eq!(reply.body["reason"], "placeholder-to-unbound-host");
}

impl Env {
    async fn https(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> common::Reply {
        send(
            self.running.https[0],
            Some(&self.ca()),
            "localhost",
            method,
            path,
            headers,
            body,
        )
        .await
    }

    async fn field(&self, name: &str) -> String {
        self.placeholders()
            .await
            .iter()
            .find(|p| p["slot"] == "oauth.session" && p["field"] == name)
            .unwrap()["placeholder"]
            .as_str()
            .unwrap()
            .to_string()
    }
}

const FORM: (&str, &str) = ("content-type", "application/x-www-form-urlencoded");

/// A client logs in and refreshes by itself, and only ever holds placeholders.
#[tokio::test]
async fn exchanges_tokens_for_placeholders() {
    let env = start().await;
    let (access, refresh) = (
        env.field("access_token").await,
        env.field("refresh_token").await,
    );

    // Login: the response carries the client's placeholders, not the issued tokens.
    let reply = env
        .https(
            "POST",
            "/oauth/token",
            &[FORM],
            "grant_type=authorization_code&code=abc",
        )
        .await;
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert_eq!(reply.body["access_token"], access);
    assert_eq!(reply.body["refresh_token"], refresh);
    assert!(!reply.body.to_string().contains("real-"), "{}", reply.body);
    let issued = env.broker.logins.lock().unwrap()["me"].clone();

    // API calls get the stored access token.
    let reply = env
        .https(
            "GET",
            "/v2/x",
            &[("authorization", &format!("Bearer {access}"))],
            "",
        )
        .await;
    assert_eq!(
        reply.body["headers"]["authorization"],
        format!("Bearer {}", issued.access)
    );

    // Refresh: the IdP gets the real refresh token; the rotated tokens are stored, and the
    // next API call uses the new access token (the cached one was dropped).
    let reply = env
        .https(
            "POST",
            "/oauth/token",
            &[FORM],
            &format!("grant_type=refresh_token&refresh_token={refresh}"),
        )
        .await;
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert_eq!(reply.body["refresh_token"], refresh);
    let received = env.broker.received.lock().unwrap().clone();
    assert_eq!(
        received.last().unwrap(),
        &format!("grant_type=refresh_token&refresh_token={}", issued.refresh)
    );
    let rotated = env.broker.logins.lock().unwrap()["me"].clone();
    assert_ne!(rotated.access, issued.access);
    let reply = env
        .https(
            "GET",
            "/v2/x",
            &[("authorization", &format!("Bearer {access}"))],
            "",
        )
        .await;
    assert_eq!(
        reply.body["headers"]["authorization"],
        format!("Bearer {}", rotated.access)
    );

    // The refresh token's placeholder may go to the token endpoint only.
    let reply = env
        .https(
            "POST",
            "/v2/x",
            &[FORM],
            &format!("refresh_token={refresh}"),
        )
        .await;
    assert_eq!(reply.body["reason"], "placeholder-to-unbound-host");

    let log = std::fs::read_to_string(env.dir.path().join("requests.jsonl")).unwrap();
    assert!(log.contains("\"decision\":\"rewritten\""), "{log}");
    assert!(!log.contains("real-access") && !log.contains("real-refresh"));
}

/// Owned requests the broker does not recognize, or that cannot be rewritten, never reach the
/// upstream as they are.
#[tokio::test]
async fn owned_requests_are_never_sent_as_they_are() {
    let env = start().await;
    // Another spelling of the endpoint: owned, refused by the broker.
    let reply = env
        .https(
            "POST",
            "/oauth/%74oken",
            &[FORM],
            "grant_type=authorization_code&code=spelled-1",
        )
        .await;
    assert_eq!(reply.status, 400, "{:?}", reply.body);
    assert_eq!(token_hits("spelled-1"), 0);
    // Another method: owned too.
    let reply = env.https("GET", "/oauth/token", &[], "").await;
    assert_eq!(reply.status, 400, "{:?}", reply.body);
    // A compressed body cannot be rewritten.
    let reply = env
        .https(
            "POST",
            "/oauth/token",
            &[FORM, ("content-encoding", "gzip")],
            "code=gzipped-1",
        )
        .await;
    assert_eq!(reply.status, 403);
    assert_eq!(reply.body["reason"], "rewrite-required");
    assert_eq!(token_hits("gzipped-1"), 0);
    // Spellings an upstream may read as the endpoint are refused before the broker.
    for (path, code) in [
        ("/oauth%2Ftoken", "slash-1"),
        ("/oauth/token%20", "space-1"),
        ("/oauth/token.", "dot-1"),
    ] {
        let reply = env
            .https(
                "POST",
                path,
                &[FORM],
                &format!("grant_type=authorization_code&code={code}"),
            )
            .await;
        // Traffic rules decide first: no rule here allows these paths but the derived one.
        assert_eq!(reply.status, 403, "{path}: {:?}", reply.body);
        assert_eq!(reply.body["reason"], "not-allowed");
        assert_eq!(token_hits(code), 0);
    }
}

/// An exchange whose client went away still completes, so that rotated tokens reach the broker,
/// and is recorded.
#[tokio::test]
async fn exchanges_outlive_their_clients() {
    let env = start().await;
    let gone = tokio::time::timeout(
        std::time::Duration::from_millis(100),
        env.https(
            "POST",
            "/oauth/token",
            &[FORM],
            "grant_type=authorization_code&code=slow-1",
        ),
    )
    .await;
    assert!(gone.is_err(), "the exchange answered too early");
    let log = env.dir.path().join("requests.jsonl");
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        if std::fs::read_to_string(&log)
            .unwrap_or_default()
            .contains("the client went away")
        {
            break;
        }
    }
    let received = env.broker.received.lock().unwrap().clone();
    assert!(
        received.iter().any(|r| r.contains("code=slow-1")),
        "{received:?}"
    );
    let log = std::fs::read_to_string(&log).unwrap();
    assert!(log.contains("the client went away"), "{log}");
    assert!(!log.contains("real-access") && !log.contains("real-refresh"));
}

/// A sign rule: the broker's request is sent and the response comes back as it is.
#[tokio::test]
async fn signs_requests() {
    let env = start().await;
    let reply = env.https("POST", "/signed/a?x=1", &[], "payload").await;
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert_eq!(reply.body["headers"]["x-signature"], "signed-by-broker");
    assert!(
        reply.body["uri"]
            .as_str()
            .unwrap()
            .ends_with("/signed/a?x=1&sig=1")
    );
    assert_eq!(reply.body["body"], "payload");
    // The broker may refuse.
    let reply = env.https("GET", "/signed/refuse", &[], "").await;
    assert_eq!(reply.status, 403);
    assert_eq!(reply.body["error"], "not this one");
    // `te: trailers` goes on (gRPC needs it).
    let reply = env
        .https("POST", "/signed/te", &[("te", "trailers")], "x")
        .await;
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert_eq!(reply.body["headers"]["te"], "trailers", "{:?}", reply.body);
    // A request the broker made that cannot be sent is the rewrite's failure.
    let reply = env.https("GET", "/signed/bad-query", &[], "").await;
    assert_eq!(reply.status, 502, "{:?}", reply.body);
    assert_eq!(reply.body["reason"], "rewrite-failed");
}

fn token_hits(code: &str) -> usize {
    common::TOKEN_HITS
        .lock()
        .unwrap()
        .iter()
        .filter(|b| b.contains(code))
        .count()
}

/// Whatever goes wrong in an exchange, the client never gets the upstream's response, and the
/// request is never sent unrewritten.
#[tokio::test]
async fn exchanges_fail_closed() {
    let env = start().await;
    let login = |code: &'static str| {
        let env = &env;
        async move {
            env.https(
                "POST",
                "/oauth/token",
                &[FORM],
                &format!("grant_type=authorization_code&code={code}"),
            )
            .await
        }
    };
    // The request step fails: nothing reaches the upstream.
    let reply = login("fail-request-1").await;
    assert_eq!(reply.status, 502, "{:?}", reply.body);
    assert_eq!(reply.body["reason"], "rewrite-failed");
    assert_eq!(token_hits("fail-request-1"), 0);
    // The broker changes the path: refused before sending.
    let reply = login("bad-path-1").await;
    assert_eq!(reply.status, 502, "{:?}", reply.body);
    assert_eq!(token_hits("bad-path-1"), 0);
    // The response step fails after the IdP issued tokens: they do not reach the client.
    let reply = login("fail-response-1").await;
    assert_eq!(reply.status, 502, "{:?}", reply.body);
    assert_eq!(token_hits("fail-response-1"), 1);
    assert!(!reply.body.to_string().contains("real-"), "{}", reply.body);
    // A compressed response from the IdP is refused.
    let reply = login("compress-1").await;
    assert_eq!(reply.status, 502, "{:?}", reply.body);
    assert_eq!(token_hits("compress-1"), 1);
    assert!(!reply.body.to_string().contains("real-"), "{}", reply.body);
}

/// Two refreshes at once run one after the other: the second uses the rotated refresh token.
#[tokio::test]
async fn concurrent_refreshes_are_serialized() {
    let env = start().await;
    let refresh = env.field("refresh_token").await;
    let reply = env
        .https(
            "POST",
            "/oauth/token",
            &[FORM],
            "grant_type=authorization_code&code=abc",
        )
        .await;
    assert_eq!(reply.status, 200);
    let body = format!("grant_type=refresh_token&refresh_token={refresh}");
    let (a, b) = tokio::join!(
        env.https("POST", "/oauth/token", &[FORM], &body),
        env.https("POST", "/oauth/token", &[FORM], &body),
    );
    assert_eq!(
        (a.status, b.status),
        (200, 200),
        "{:?} {:?}",
        a.body,
        b.body
    );
    let received = env.broker.received.lock().unwrap().clone();
    let sent: Vec<&String> = received.iter().rev().take(2).collect();
    assert_ne!(
        sent[0], sent[1],
        "both refreshes sent the same refresh token"
    );
}

#[tokio::test]
async fn broker_rules_get_values_and_change_what_they_may() {
    let env = start().await;
    let reply = env.https("POST", "/brokered/a?x=1", &[], "payload").await;
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    // The broker got the slot's real value.
    assert_eq!(
        reply.body["headers"]["x-signature"],
        format!("sig({TOKEN}|)")
    );
    assert!(
        reply.body["uri"]
            .as_str()
            .unwrap()
            .ends_with("/brokered/a?x=1")
    );
    assert_eq!(reply.body["body"], "payload");
    // Naming the broker's header in `Connection` does not strip it.
    let reply = env
        .https("POST", "/brokered/a", &[("connection", "x-signature")], "p")
        .await;
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert_eq!(
        reply.body["headers"]["x-signature"],
        format!("sig({TOKEN}|)")
    );
    // The broker may answer instead.
    let reply = env.https("GET", "/brokered/answer", &[], "").await;
    assert_eq!(reply.status, 403);
    assert_eq!(reply.body["error"], "not signed");
    // The path never changes; the query only when the rule lets it.
    for path in ["/brokered/tamper", "/brokered/query"] {
        let reply = env.https("GET", path, &[], "").await;
        assert_eq!(reply.status, 502, "{path}: {:?}", reply.body);
        assert_eq!(reply.body["reason"], "rewrite-failed");
    }
    // The upstream's failures stay the upstream's.
    let reply = common::send(
        env.running.https[0],
        Some(&env.ca()),
        "down.test",
        "GET",
        "/x",
        &[],
        "",
    )
    .await;
    assert_eq!(reply.status, 502, "{:?}", reply.body);
    assert_ne!(reply.body["reason"], "rewrite-failed");
    let log = std::fs::read_to_string(env.dir.path().join("requests.jsonl")).unwrap();
    assert!(log.contains("\"broker\":\"hmac/broker/hmac\""));
    assert!(!log.contains(TOKEN));
}

/// A routed request with an assertion, a value carried through the route and a broker rule on
/// the target: the broker sees the carried value, and the assertion still names where it is.
#[tokio::test]
async fn brokers_and_assertions_meet_on_route_targets() {
    let env = start().await;
    let carry = env.placeholder("hmac.carry").await;
    let reply = common::send(
        env.running.https[0],
        Some(&env.ca()),
        "routed.test",
        "GET",
        "/pkg",
        &[("x-carry", &carry), ("a-first", "1")],
        "",
    )
    .await;
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert_eq!(reply.body["headers"]["x-carry"], TOKEN);
    assert!(
        reply.body["headers"]["x-signature"]
            .as_str()
            .unwrap()
            .starts_with("sig(")
    );
    let keys = kanata::assertion::Assertions::load(
        &Default::default(),
        &env.dir.path().join("state"),
        "proxy.internal",
    )
    .unwrap();
    let claims = kanata::assertion::verify(
        keys.jwks(),
        reply.body["headers"]["x-kanata-assertion"]
            .as_str()
            .unwrap(),
        &kanata::assertion::Expect {
            aud: "hmac/allow/via",
            htm: "GET",
            htu: "https://localhost/brokered/routed/pkg",
            now: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64,
        },
    )
    .unwrap();
    assert_eq!(claims.inj, ["header:x-carry"]);
    assert!(claims.scope.is_some());
}
