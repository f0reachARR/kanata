//! The proxy with an external broker (`grpc` source), in-process, against a test upstream.

mod common;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use common::{send, start_upstream};
use kanata::server::{self, Running};
use kanata::settings::Settings;
use kanata_secrets::grpc::pb;

const TOKEN: &str = "real-broker-token-5678";

/// A broker that answers by `ref` and records the targets it was asked about.
#[derive(Default, Clone)]
struct Broker {
    seen: Arc<Mutex<Vec<pb::Target>>>,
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
            // A slot with fields: only the field inject rules use is returned.
            "session" => pb::Resolution {
                value: Some(pb::Value {
                    fields: HashMap::from([(
                        "access_token".to_string(),
                        format!("real-access-for-{}", target.placeholders["access_token"])
                            .into_bytes(),
                    )]),
                    expires_at: None,
                }),
                ..Default::default()
            },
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
        _: tonic::Request<pb::RewriteRequest>,
    ) -> Result<tonic::Response<pb::RewriteResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("no rewrite"))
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
        let reply = send(
            self.running.http[0],
            None,
            "proxy.internal",
            "GET",
            "/v1/placeholders",
            &[],
            "",
        )
        .await;
        reply.body["placeholders"].as_array().unwrap().clone()
    }

    async fn placeholder(&self, slot: &str) -> String {
        let reply = send(
            self.running.http[0],
            None,
            "proxy.internal",
            "GET",
            "/v1/placeholders",
            &[],
            "",
        )
        .await;
        reply.body["placeholders"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["slot"] == slot)
            .unwrap()["placeholder"]
            .as_str()
            .unwrap()
            .to_string()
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

[profiles.p]
rulesets = ["api", "old", "oauth"]
[profiles.p.secrets]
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
    let config = dir.path().join("config.toml");
    std::fs::write(
        &config,
        CONFIG.replace("BROKER", &socket.display().to_string()),
    )
    .unwrap();
    let settings: Settings = toml::from_str(&format!(
        r#"
state_dir = "{state}"
mode = "static"
config_file = "{config}"
[listen]
http = ["127.0.0.1:0"]
https = ["127.0.0.1:0"]
interception = "none"
[admin]
socket = "{dir}/admin.sock"
[private]
allow = ["127.0.0.0/8"]
[upstream]
ca = ["{cert}"]
connect_to = ["localhost:443={tls}"]
[log]
file = "{dir}/requests.jsonl"
"#,
        state = dir.path().join("state").display(),
        config = config.display(),
        dir = dir.path().display(),
        cert = upstream.cert.display(),
        tls = upstream.tls,
    ))
    .unwrap();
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
