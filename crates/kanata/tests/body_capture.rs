//! Request bodies written into the request log by allow rules with `log_body`, for a client
//! without slots: the body is read only to be logged, up to `log.body_max`.

mod common;

use kanata::cli::AdminClient;
use kanata::server;

const CONFIG: &str = r#"
api_version = "v1"

[rulesets.llm]
[[rulesets.llm.allow]]
hosts = ["localhost"]
paths = ["/logged/**"]
allow_private = true
log_body = true
[[rulesets.llm.allow]]
hosts = ["localhost"]
allow_private = true

[profiles.p]
rulesets = ["llm"]

[[clients]]
name = "me"
source = "127.0.0.1/32"
profile = "p"
"#;

struct Env {
    running: server::Running,
    admin: AdminClient,
    dir: tempfile::TempDir,
}

async fn start() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let upstream = common::start_upstream(dir.path()).await;
    let settings = common::settings(
        dir.path(),
        CONFIG,
        &format!(
            r#"
mode = "static"
[listen]
http = ["127.0.0.1:0"]
https = []
interception = "none"
[admin]
socket = "{{dir}}/admin.sock"
[private]
allow = ["127.0.0.0/8"]
[upstream]
connect_to = ["localhost:80={plain}"]
[log]
file = "{{dir}}/requests.jsonl"
body_max = 16
"#,
            plain = upstream.plain,
        ),
    );
    let running = server::start(settings).await.unwrap();
    let admin = AdminClient::new(dir.path().join("admin.sock"));
    Env {
        running,
        admin,
        dir,
    }
}

impl Env {
    async fn post(&self, path: &str, headers: &[(&str, &str)], body: &str) -> common::Reply {
        common::send(
            self.running.http[0],
            None,
            "localhost",
            "POST",
            path,
            headers,
            body,
        )
        .await
    }

    /// The request records of the log file whose path is `path`.
    fn records(&self, path: &str) -> Vec<serde_json::Value> {
        std::fs::read_to_string(self.dir.path().join("requests.jsonl"))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
            .filter(|r| r["path"] == path)
            .collect()
    }
}

#[tokio::test]
async fn logs_bodies_of_matching_allows_only() {
    let env = start().await;
    let reply = env.post("/logged/short", &[], r#"{"q":"hi"}"#).await;
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert_eq!(reply.body["body"], r#"{"q":"hi"}"#);
    let records = env.records("/logged/short");
    assert_eq!(records[0]["phase"], "started");
    assert_eq!(records[0]["body"]["text"], r#"{"q":"hi"}"#);
    assert_eq!(records[0]["body"]["bytes"], 10);
    assert!(records[0]["body"].get("truncated").is_none());
    // Only the first record of the request has it.
    assert_eq!(records[1]["phase"], "finished");
    assert!(records[1].get("body").is_none(), "{}", records[1]);

    // Longer than log.body_max: the start is logged, the whole body is sent.
    let long = "abcdefghijklmnopqrstuvwxyz".repeat(4);
    let reply = env.post("/logged/long", &[], &long).await;
    assert_eq!(reply.body["body"], long);
    let records = env.records("/logged/long");
    assert_eq!(records[0]["body"]["text"], "abcdefghijklmnop");
    assert_eq!(records[0]["body"]["truncated"], true);
    // Read only to be logged: not inspected.
    assert_eq!(records[0]["body_scanned"], false);

    // Compressed bodies are not logged.
    env.post("/logged/gzip", &[("content-encoding", "gzip")], "xx")
        .await;
    let records = env.records("/logged/gzip");
    assert_eq!(records[0]["body"]["skipped"], "compressed");
    // Also when `Connection` names the header away, and not for `identity`.
    env.post(
        "/logged/named",
        &[
            ("content-encoding", "gzip"),
            ("connection", "content-encoding"),
        ],
        "xx",
    )
    .await;
    assert_eq!(
        env.records("/logged/named")[0]["body"]["skipped"],
        "compressed"
    );
    env.post(
        "/logged/identity",
        &[("content-encoding", "identity")],
        "plain",
    )
    .await;
    assert_eq!(env.records("/logged/identity")[0]["body"]["text"], "plain");

    // Other paths are not logged.
    env.post("/other", &[], "secret-ish").await;
    assert!(env.records("/other")[0].get("body").is_none());

    // Records kept in memory (GET /v1/logs) leave the bytes out.
    let reply = env.admin.get("/v1/logs?client=me").await.unwrap();
    let text = reply.body.as_str().unwrap();
    assert!(text.contains("\"path\":\"/logged/short\""), "{text}");
    assert!(!text.contains("\\\"q\\\""), "{text}");
    assert!(!text.contains("abcdefghijklmnop"), "{text}");
}
