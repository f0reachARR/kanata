//! The admin API in managed mode.

mod common;

use kanata::cli::AdminClient;
use kanata::server;
use kanata::settings::Settings;
use serde_json::json;

const CONFIG: &str = r#"
api_version = "v1"

[rulesets.guard]
[[rulesets.guard.rules]]
name = "local"
hosts = ["localhost"]
action = "allow"
allow_private = true

[profiles.p]
rulesets = ["guard"]

[[clients]]
name = "me"
source = "127.0.0.1/32"
profile = "p"
"#;

struct Env {
    running: server::Running,
    admin: AdminClient,
    _dir: tempfile::TempDir,
}

async fn start(mode: &str) -> Env {
    start_with(mode, "").await
}

async fn start_with(mode: &str, extra: &str) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let upstream = common::start_upstream(dir.path()).await;
    let config = dir.path().join("config.toml");
    std::fs::write(&config, CONFIG).unwrap();
    let socket = dir.path().join("admin.sock");
    let settings: Settings = toml::from_str(&format!(
        r#"
state_dir = "{dir}/state"
mode = "{mode}"
config_file = "{config}"
[listen]
http = ["127.0.0.1:0"]
https = []
interception = "none"
[admin]
socket = "{socket}"
[private]
allow = ["127.0.0.0/8"]
[upstream]
connect_to = ["localhost:80={plain}"]
[log]
file = "{dir}/requests.jsonl"
audit = "{dir}/audit.jsonl"
{extra}
"#,
        extra = extra.replace("{dir}", &dir.path().display().to_string()),
        dir = dir.path().display(),
        config = config.display(),
        socket = socket.display(),
        plain = upstream.plain,
    ))
    .unwrap();
    let running = server::start(settings).await.unwrap();
    Env {
        running,
        admin: AdminClient::new(socket),
        _dir: dir,
    }
}

#[tokio::test]
async fn changes_resources_with_versions() {
    let env = start("managed").await;
    let admin = &env.admin;
    let config = admin.get("/v1/config").await.unwrap();
    let generation: u64 = config.etag.clone().unwrap().parse().unwrap();
    assert!(generation > 0);
    assert_eq!(
        config.body["rulesets"]["guard"]["rules"][0]["name"],
        "local"
    );

    // Plain HTTP to localhost goes through.
    let http = env.running.http[0];
    let reply = common::send(http, None, "localhost", "GET", "/", &[], "").await;
    assert_eq!(reply.status, 200);

    // A dry run validates and lists affected clients without applying.
    let deny = json!({ "rules": [{ "hosts": ["localhost"], "action": "deny" }] });
    let reply = admin
        .request(
            "PUT",
            "/v1/rulesets/guard?dry_run=true",
            &[],
            Some(deny.clone()),
        )
        .await
        .unwrap();
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert_eq!(reply.body["dry_run"], true);
    assert_eq!(reply.body["affected_clients"], json!(["me"]));
    assert_eq!(
        common::send(http, None, "localhost", "GET", "/", &[], "")
            .await
            .status,
        200
    );

    // A stale If-Match is refused.
    let stale = [("if-match", format!("\"{}\"", generation - 1))];
    let reply = admin
        .request("PUT", "/v1/rulesets/guard", &stale, Some(deny.clone()))
        .await
        .unwrap();
    assert_eq!(reply.status, 412);

    // Applying switches the next request to the new rules.
    let current = [("if-match", format!("\"{generation}\""))];
    let reply = admin
        .request("PUT", "/v1/rulesets/guard", &current, Some(deny))
        .await
        .unwrap();
    assert_eq!(reply.status, 200, "{}", reply.body);
    let new_generation = reply.body["generation"].as_u64().unwrap();
    assert!(new_generation > generation);
    let reply = common::send(http, None, "localhost", "GET", "/", &[], "").await;
    assert_eq!(reply.body["reason"], "path-denied");

    // Invalid changes are refused with the errors and change nothing.
    let reply = admin
        .request(
            "PUT",
            "/v1/profiles/p",
            &[],
            Some(json!({ "rulesets": ["nope"] })),
        )
        .await
        .unwrap();
    assert_eq!(reply.status, 422);
    assert_eq!(reply.body["errors"][0]["code"], "unknown-reference");
    let reply = admin
        .request(
            "PUT",
            "/v1/profiles/p",
            &[],
            Some(json!({ "rulesets": ["guard"], "bogus": 1 })),
        )
        .await
        .unwrap();
    assert_eq!(reply.status, 422);

    // Rolling back applies the old content as a new generation.
    let reply = admin
        .request(
            "POST",
            "/v1/rollback",
            &[],
            Some(json!({ "generation": generation })),
        )
        .await
        .unwrap();
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert!(reply.body["generation"].as_u64().unwrap() > new_generation);
    assert_eq!(
        common::send(http, None, "localhost", "GET", "/", &[], "")
            .await
            .status,
        200
    );
    let history = admin.get("/v1/history").await.unwrap();
    assert_eq!(history.body["history"].as_array().unwrap().len(), 3);
    assert!(
        history.body["history"][0]["change"]
            .as_str()
            .unwrap()
            .starts_with("rollback")
    );
}

#[tokio::test]
async fn validates_evaluates_and_shows_effective_rules() {
    let env = start("managed").await;
    let admin = &env.admin;
    let reply = admin
        .request(
            "POST",
            "/v1/validate",
            &[],
            Some(json!({ "kind": "clients", "name": "me", "resource": null })),
        )
        .await
        .unwrap();
    assert_eq!(reply.status, 200);
    assert_eq!(reply.body["affected_clients"], json!(["me"]));

    let reply = admin
        .request(
            "POST",
            "/v1/evaluate",
            &[],
            Some(json!({ "source": "127.0.0.1", "host": "localhost", "port": 443, "path": "/x" })),
        )
        .await
        .unwrap();
    assert_eq!(reply.body["decision"], "allowed", "{}", reply.body);
    assert_eq!(reply.body["rule"]["id"], "guard/rules/local");
    let reply = admin
        .request(
            "POST",
            "/v1/evaluate",
            &[],
            Some(json!({ "client": "me", "host": "example.com", "method": "POST", "path": "/" })),
        )
        .await
        .unwrap();
    assert_eq!(reply.body["reason"], "not-allowed");

    let reply = admin.get("/v1/clients/me/effective").await.unwrap();
    assert_eq!(
        reply.body["effective"]["rules"][0]["id"],
        "guard/rules/local"
    );
    let reply = admin.get("/v1/capabilities").await.unwrap();
    assert!(
        reply.body["features"]
            .as_array()
            .unwrap()
            .contains(&json!("dry-run"))
    );

    // Logs record requests per client.
    common::send(env.running.http[0], None, "localhost", "GET", "/", &[], "").await;
    let reply = admin.get("/v1/logs?client=me").await.unwrap();
    let text = reply.body.as_str().unwrap().to_string();
    assert!(text.contains("\"host\":\"localhost\""), "{text}");
}

#[tokio::test]
async fn static_mode_refuses_changes() {
    let env = start("static").await;
    let reply = env
        .admin
        .request("DELETE", "/v1/clients/me", &[], None)
        .await
        .unwrap();
    assert_eq!(reply.status, 409);
    // Dry runs still work.
    let reply = env
        .admin
        .request("DELETE", "/v1/clients/me?dry_run=true", &[], None)
        .await
        .unwrap();
    assert_eq!(reply.status, 200);
}

#[tokio::test]
async fn expired_clients_are_refused() {
    let env = start("managed").await;
    let http = env.running.http[0];
    let expires =
        kanata::log::rfc3339(std::time::SystemTime::now() + std::time::Duration::from_secs(2));
    let reply = env
        .admin
        .request(
            "PUT",
            "/v1/clients/me",
            &[],
            Some(json!({ "source": "127.0.0.1/32", "profile": "p", "expires_at": expires })),
        )
        .await
        .unwrap();
    assert_eq!(reply.status, 200, "{}", reply.body);
    let reply = common::send(http, None, "localhost", "GET", "/", &[], "").await;
    assert_eq!(reply.status, 200);
    tokio::time::sleep(std::time::Duration::from_millis(3200)).await;
    // The client stays with its range, and everything from it is refused.
    let reply = common::send(http, None, "localhost", "GET", "/", &[], "").await;
    assert_eq!(reply.body["reason"], "client-expired");
    let reply = common::send(http, None, "proxy.internal", "GET", "/v1/whoami", &[], "").await;
    assert_eq!(reply.status, 403);
}

/// A source that does not answer does not hold up a change: it is applied with a warning.
#[tokio::test]
async fn slow_sources_do_not_block_changes() {
    let env = start_with("managed", "[secrets]\nfile_refs = [\"{dir}/\"]").await;
    let fifo = env._dir.path().join("stuck");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let admin = &env.admin;
    let reply = admin
        .request(
            "PUT",
            "/v1/secret_sources/files",
            &[],
            Some(json!({ "type": "file" })),
        )
        .await
        .unwrap();
    assert_eq!(reply.status, 200, "{}", reply.body);
    let started = std::time::Instant::now();
    let reply = admin
        .request(
            "PUT",
            "/v1/secrets/stuck",
            &[],
            Some(json!({ "source": "files", "ref": fifo.display().to_string() })),
        )
        .await
        .unwrap();
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    let warnings = reply.body["report"]["warnings"].as_array().unwrap();
    assert!(
        warnings.iter().any(|w| w["code"] == "secret-unreadable"),
        "{warnings:?}"
    );
    // Unchanged secrets are not probed again.
    let started = std::time::Instant::now();
    let reply = admin
        .request(
            "PUT",
            "/v1/profiles/q",
            &[],
            Some(json!({ "rulesets": [] })),
        )
        .await
        .unwrap();
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
    // Let the blocked read finish so that the runtime can shut down.
    std::fs::write(&fifo, "x\n").unwrap();
}
