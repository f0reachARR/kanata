//! Refusals kept in the store and read after a cursor (`GET /v1/denials`): numbered, kept across
//! restarts, without header or query values.

mod common;

use kanata::cli::AdminClient;
use kanata::server;

const CONFIG: &str = r#"
api_version = "v1"

[rulesets.web]
[[rulesets.web.allow]]
hosts = ["localhost"]
paths = ["/ok"]
allow_private = true

[profiles.p]
rulesets = ["web"]

[[clients]]
name = "me"
source = "127.0.0.1/32"
profile = "p"
"#;

async fn start(dir: &std::path::Path, rest: &str) -> (server::Running, AdminClient) {
    let upstream = common::start_upstream(dir).await;
    let settings = common::settings(
        dir,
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
{rest}
"#,
            plain = upstream.plain,
        ),
    );
    let running = server::start(settings).await.unwrap();
    let admin = AdminClient::new(dir.join("admin.sock"));
    (running, admin)
}

async fn get(running: &server::Running, path: &str, headers: &[(&str, &str)]) -> u16 {
    common::send(running.http[0], None, "localhost", "GET", path, headers, "")
        .await
        .status
}

/// Polls until `n` denials after `after` are kept (they are written in batches).
async fn denials(admin: &AdminClient, after: u64, n: usize) -> serde_json::Value {
    for _ in 0..100 {
        let reply = admin
            .get(&format!("/v1/denials?after={after}"))
            .await
            .unwrap();
        assert_eq!(reply.status, 200, "{}", reply.body);
        if reply.body["records"].as_array().unwrap().len() >= n {
            return reply.body;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("{n} denials after {after} were not kept");
}

#[tokio::test]
async fn refusals_are_numbered_kept_and_read_after_a_cursor() {
    let dir = tempfile::tempdir().unwrap();
    let (running, admin) = start(dir.path(), "").await;
    assert_eq!(get(&running, "/ok", &[]).await, 200);
    assert_eq!(
        get(
            &running,
            "/no?token=query-value-xyz",
            &[("authorization", "Bearer header-value-abc")]
        )
        .await,
        403
    );
    assert_eq!(get(&running, "/no/again", &[]).await, 403);
    let page = denials(&admin, 0, 2).await;
    let records = page["records"].as_array().unwrap();
    // Only refusals: the allowed request is not there.
    assert_eq!(records.len(), 2, "{page}");
    assert_eq!(records[0]["client"], "me");
    assert_eq!(records[0]["record"]["path"], "/no");
    assert_eq!(records[0]["record"]["decision"], "blocked");
    assert_eq!(records[0]["record"]["reason"], "not-allowed");
    assert_eq!(records[1]["record"]["path"], "/no/again");
    // Header and query values are not kept.
    let text = page.to_string();
    assert!(!text.contains("header-value-abc"), "{text}");
    assert!(!text.contains("query-value-xyz"), "{text}");
    let first = records[0]["seq"].as_u64().unwrap();
    assert_eq!(records[1]["seq"].as_u64().unwrap(), first + 1);
    assert_eq!(page["oldest"].as_u64().unwrap(), first);
    let next = page["next"].as_u64().unwrap();
    assert_eq!(next, first + 1);
    let store = page["store"].as_str().unwrap().to_string();

    // Nothing new after the cursor: an empty page, after waiting.
    let reply = admin
        .get(&format!("/v1/denials?after={next}&wait=1"))
        .await
        .unwrap();
    assert!(reply.body["records"].as_array().unwrap().is_empty());
    assert_eq!(reply.body["next"].as_u64().unwrap(), next);

    // A reader waiting at the end gets the next refusal.
    let waiting = {
        let admin = AdminClient::new(dir.path().join("admin.sock"));
        tokio::spawn(async move {
            admin
                .get(&format!("/v1/denials?after={next}&wait=10"))
                .await
                .unwrap()
        })
    };
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(get(&running, "/no/third", &[]).await, 403);
    let reply = waiting.await.unwrap();
    assert_eq!(reply.body["records"][0]["record"]["path"], "/no/third");

    // After a restart: the same store, numbers go on.
    drop(running);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let (running, admin) = start(dir.path(), "").await;
    assert_eq!(get(&running, "/no/fourth", &[]).await, 403);
    let page = denials(&admin, next + 1, 1).await;
    assert_eq!(page["store"], store.as_str());
    assert_eq!(page["records"][0]["seq"].as_u64().unwrap(), next + 2);
    assert_eq!(page["records"][0]["record"]["path"], "/no/fourth");
}

#[tokio::test]
async fn the_limits_drop_the_oldest_and_say_so() {
    let dir = tempfile::tempdir().unwrap();
    let (running, admin) = start(dir.path(), "denials = 3\ndenials_per_client = 2").await;
    for i in 0..4 {
        assert_eq!(get(&running, &format!("/no/{i}"), &[]).await, 403);
        // One batch each, so that the limits apply between them.
        denials(&admin, i, 1).await;
    }
    let page = denials(&admin, 0, 2).await;
    let paths: Vec<_> = page["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["record"]["path"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(paths, ["/no/2", "/no/3"]);
    // A reader at 0 sees that the oldest kept is past its cursor: records were dropped.
    assert!(page["oldest"].as_u64().unwrap() > 1);
}

#[tokio::test]
async fn not_kept_when_turned_off() {
    let dir = tempfile::tempdir().unwrap();
    let (_running, admin) = start(dir.path(), "denials = 0").await;
    let reply = admin.get("/v1/denials").await.unwrap();
    assert_eq!(reply.status, 404);
}

#[tokio::test]
async fn long_paths_are_cut_and_gaps_show_what_the_limits_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let (running, admin) = start(dir.path(), "denials = 10\ndenials_per_client = 2").await;
    let long = format!("/{}", "x".repeat(5000));
    assert_eq!(get(&running, &long, &[]).await, 403);
    let page = denials(&admin, 0, 1).await;
    let path = page["records"][0]["record"]["path"].as_str().unwrap();
    assert!(
        path.len() <= 1024 + '…'.len_utf8() && path.ends_with('…'),
        "{}",
        path.len()
    );
    for i in 0..3 {
        assert_eq!(get(&running, &format!("/no/{i}"), &[]).await, 403);
        denials(&admin, i + 1, 1).await;
    }
    // Per client, the oldest went: the reader at 0 sees numbers start after a gap.
    let page = denials(&admin, 0, 2).await;
    let seqs: Vec<u64> = page["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["seq"].as_u64().unwrap())
        .collect();
    assert_eq!(seqs, [3, 4], "{page}");
}
