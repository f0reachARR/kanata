//! The admin API in managed mode.

mod common;

use kanata::cli::AdminClient;
use kanata::server;
use kanata::settings::Settings;
use serde_json::json;

const CONFIG: &str = r#"
api_version = "v1"

[rulesets.guard]
[[rulesets.guard.allow]]
name = "local"
hosts = ["localhost"]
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
    start_in(tempfile::tempdir().unwrap(), mode, "", extra).await
}

/// `admin_extra` goes into the `[admin]` table; `{dir}` is the temporary directory.
async fn start_in(dir: tempfile::TempDir, mode: &str, admin_extra: &str, extra: &str) -> Env {
    let upstream = common::start_upstream(dir.path()).await;
    let socket = dir.path().join("admin.sock");
    let settings = common::settings(
        dir.path(),
        CONFIG,
        &format!(
            r#"
mode = "{mode}"
[listen]
http = ["127.0.0.1:0"]
https = []
interception = "none"
[admin]
socket = "{{dir}}/admin.sock"
{admin_extra}
[private]
allow = ["127.0.0.0/8"]
[upstream]
connect_to = ["localhost:80={plain}"]
[log]
file = "{{dir}}/requests.jsonl"
audit = "{{dir}}/audit.jsonl"
{extra}
"#,
            plain = upstream.plain,
        ),
    );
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
        config.body["rulesets"]["guard"]["allow"][0]["name"],
        "local"
    );

    // Plain HTTP to localhost goes through.
    let http = env.running.http[0];
    let reply = common::send(http, None, "localhost", "GET", "/", &[], "").await;
    assert_eq!(reply.status, 200);

    // A dry run validates and lists affected clients without applying.
    let deny = json!({ "deny": [{ "hosts": ["localhost"] }] });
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
    // Also in a dry run, which answers as the change would.
    let reply = admin
        .request(
            "PUT",
            "/v1/rulesets/guard?dry_run=true",
            &stale,
            Some(deny.clone()),
        )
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
    // A client that is not an object is invalid.
    for (method, path, body) in [
        ("PUT", "/v1/clients/me", json!("x")),
        (
            "POST",
            "/v1/validate",
            json!({ "kind": "clients", "name": "me", "resource": [1] }),
        ),
    ] {
        let reply = admin.request(method, path, &[], Some(body)).await.unwrap();
        assert_eq!(reply.status, 422, "{path}: {}", reply.body);
    }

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
    assert_eq!(reply.body["rule"]["id"], "guard/allow/local");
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
        "guard/allow/local"
    );
    // The reach: no secrets yet; a configuration that injects one says where it would go.
    let reply = admin.get("/v1/clients/me/reach").await.unwrap();
    assert_eq!(reply.body["reach"]["secrets"], json!([]), "{}", reply.body);
    let config = json!({
        "api_version": "v1",
        "secret_sources": { "b": { "type": "grpc", "endpoint": "unix:/nonexistent/broker.sock" } },
        "secrets": { "k": { "source": "b", "ref": "key" } },
        "rulesets": {
            "guard": { "allow": [{ "name": "local", "hosts": ["localhost"], "allow_private": true }] },
            "api": {
                "slots": { "key": { "placeholder": "k-{id}" } },
                "inject": [{ "slot": "key", "hosts": ["api.example.com"], "header": "x-api-key" }]
            }
        },
        "profiles": { "p": { "rulesets": ["guard", "api"], "secrets": { "api.key": "k" } } },
        "clients": [{ "name": "me", "source": "127.0.0.1/32", "profile": "p" }]
    });
    let reply = admin
        .request(
            "POST",
            "/v1/validate",
            &[],
            Some(json!({ "config": config })),
        )
        .await
        .unwrap();
    assert_eq!(
        reply.body["reach_growth"][0]["secret"], "k",
        "{}",
        reply.body
    );
    assert_eq!(
        reply.body["reach_growth"][0]["added"][0]["hosts"],
        json!(["api.example.com"])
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
    let env = start_with("managed", "[secrets]\nenv_refs = [\"KANATA_\"]").await;
    let http = env.running.http[0];
    // A slot, so that the client holds a placeholder.
    for (path, body) in [
        ("/v1/secret_sources/env", json!({ "type": "env" })),
        (
            "/v1/secrets/k",
            json!({ "source": "env", "ref": "KANATA_EXPIRY" }),
        ),
        (
            "/v1/rulesets/key",
            json!({
                "slots": { "k": { "placeholder": "k-{id}" } },
                "inject": [{ "slot": "k", "hosts": ["localhost"], "header": "x-k" }],
            }),
        ),
        (
            "/v1/profiles/p",
            json!({ "rulesets": ["guard", "key"], "secrets": { "key.k": "k" } }),
        ),
    ] {
        let reply = env
            .admin
            .request("PUT", path, &[], Some(body))
            .await
            .unwrap();
        assert_eq!(reply.status, 200, "{path}: {}", reply.body);
    }
    let reply = env.admin.get("/v1/placeholders?client=me").await.unwrap();
    assert_eq!(reply.body["placeholders"].as_array().unwrap().len(), 1);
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
    // The admin API does not issue placeholders to it either.
    let reply = env.admin.get("/v1/placeholders?client=me").await.unwrap();
    assert_eq!(reply.status, 200);
    assert_eq!(reply.body["placeholders"], json!([]));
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

/// A client removed and added again is a new client, even when both changes are applied
/// together: its placeholders are issued again.
#[tokio::test]
async fn recreated_clients_get_new_placeholders() {
    let env = start_with("managed", "[secrets]\nenv_refs = [\"KANATA_\"]").await;
    let admin = &env.admin;
    for (path, body) in [
        ("/v1/secret_sources/env", json!({ "type": "env" })),
        (
            "/v1/secrets/k",
            json!({ "source": "env", "ref": "KANATA_RECREATE" }),
        ),
        (
            "/v1/rulesets/key",
            json!({
                "slots": { "k": { "placeholder": "k-{id}" } },
                "inject": [{ "slot": "k", "hosts": ["localhost"], "header": "x-k" }],
            }),
        ),
        (
            "/v1/profiles/p",
            json!({ "rulesets": ["guard", "key"], "secrets": { "key.k": "k" } }),
        ),
    ] {
        let reply = admin.request("PUT", path, &[], Some(body)).await.unwrap();
        assert_eq!(reply.status, 200, "{path}: {}", reply.body);
    }
    let http = env.running.http[0];
    let placeholder = || async {
        let reply = common::send(
            http,
            None,
            "proxy.internal",
            "GET",
            "/v1/placeholders",
            &[],
            "",
        )
        .await;
        reply.body["placeholders"][0]["placeholder"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let first = placeholder().await;

    // Two commits straight to the store, so that the proxy may see them at once.
    let app = &env.running.app;
    let current = app.store.current().await.unwrap().unwrap();
    let with: kanata_policy::Config =
        kanata_policy::Config::from_json(current.config.as_bytes()).unwrap();
    let mut without = with.clone();
    without.clients.clear();
    let g1 = app
        .store
        .commit(
            current.generation,
            kanata_store::NewCommit {
                config: serde_json::to_string(&without).unwrap(),
                purge_clients: vec!["me".into()],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let g2 = app
        .store
        .commit(
            g1,
            kanata_store::NewCommit {
                config: serde_json::to_string(&with).unwrap(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    app.wait_applied(g2).await;
    assert_ne!(placeholder().await, first);
}

/// Placeholders are registered only for clients that exist and have not expired.
#[tokio::test]
async fn registers_placeholders_for_existing_clients() {
    let env = start_with("managed", "[secrets]\nenv_refs = [\"KANATA_\"]").await;
    let admin = &env.admin;
    for (path, body) in [
        ("/v1/secret_sources/env", json!({ "type": "env" })),
        (
            "/v1/secrets/k",
            json!({ "source": "env", "ref": "KANATA_REGISTER" }),
        ),
        (
            "/v1/rulesets/key",
            json!({
                "slots": { "k": { "placeholder": "k-{id}" } },
                "inject": [{ "slot": "k", "hosts": ["localhost"], "header": "x-k" }],
            }),
        ),
        (
            "/v1/profiles/p",
            json!({ "rulesets": ["guard", "key"], "secrets": { "key.k": "k" } }),
        ),
        (
            "/v1/clients/old",
            json!({ "name": "old", "source": "10.9.0.1", "profile": "p",
                    "expires_at": "2000-01-01T00:00:00Z" }),
        ),
    ] {
        let reply = admin.request("PUT", path, &[], Some(body)).await.unwrap();
        assert_eq!(reply.status, 200, "{path}: {}", reply.body);
    }
    let register = |client: &str, field: &str, value: &str| {
        let body =
            json!({ "client": client, "slot": "key.k", "field": field, "placeholder": value });
        async move {
            admin
                .request("POST", "/v1/placeholders", &[], Some(body))
                .await
                .unwrap()
        }
    };
    let reply = register("nobody", "", "k-abcdefghijklmnopqrstuvwx").await;
    assert_eq!(reply.status, 404, "{}", reply.body);
    let reply = register("old", "", "k-abcdefghijklmnopqrstuvwx").await;
    assert_eq!(reply.status, 409, "{}", reply.body);
    let reply = register("me", "user", "k-abcdefghijklmnopqrstuvwx").await;
    assert_eq!(reply.status, 422, "{}", reply.body);
    let reply = register("me", "", "k-abcdefghijklmnopqrstuvwx").await;
    assert_eq!(reply.status, 200, "{}", reply.body);
}

/// When the stored configuration cannot be used, requests on open connections are refused too.
#[tokio::test]
async fn unusable_configuration_stops_open_connections() {
    use tokio::io::AsyncWriteExt as _;
    let env = start("managed").await;
    let mut conn = tokio::net::TcpStream::connect(env.running.http[0])
        .await
        .unwrap();
    let request = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    conn.write_all(request).await.unwrap();
    let first = read_once(&mut conn).await;
    assert!(first.starts_with("HTTP/1.1 200"), "{first}");

    // A configuration the proxy cannot compile, written straight to the store.
    let app = &env.running.app;
    let current = app.store.current().await.unwrap().unwrap();
    let broken = current
        .config
        .replace("\"profile\":\"p\"", "\"profile\":\"missing\"");
    assert_ne!(broken, current.config);
    let g = app
        .store
        .commit(
            current.generation,
            kanata_store::NewCommit {
                config: broken,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    // The proxy does not apply it; wait until it has seen it.
    for _ in 0..50 {
        if !app.config_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(!app.config_ok(), "generation {g} was not seen");
    conn.write_all(request).await.unwrap();
    let second = read_once(&mut conn).await;
    // Either refused on this connection, or the connection was closed.
    assert!(
        second.is_empty() || second.contains("store-unavailable"),
        "{second}"
    );
    // The proxy's own endpoints are refused too, except the CA certificate.
    let http = env.running.http[0];
    let get = |path: &'static str| common::send(http, None, "proxy.internal", "GET", path, &[], "");
    let reply = get("/v1/placeholders").await;
    assert_eq!(reply.status, 503, "{}", reply.body);
    assert_eq!(reply.body["reason"], "store-unavailable");
    assert_eq!(get("/ca.pem").await.status, 200);
}

/// While the stored configuration cannot be used, the admin API reads and changes the stored one,
/// so that it can be repaired resource by resource or rolled back, and nothing else is lost.
#[tokio::test]
async fn repairs_an_unusable_stored_configuration() {
    let env = start("managed").await;
    let admin = &env.admin;
    let app = &env.running.app;
    let current = app.store.current().await.unwrap().unwrap();
    let good = current.generation;
    let broken = current
        .config
        .replace("\"profile\":\"p\"", "\"profile\":\"missing\"");
    let g = app
        .store
        .commit(
            good,
            kanata_store::NewCommit {
                config: broken,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    for _ in 0..50 {
        if !app.config_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(!app.config_ok());
    // The stored configuration, with its generation.
    let reply = admin.get("/v1/config").await.unwrap();
    assert_eq!(
        reply.body["clients"][0]["profile"], "missing",
        "{}",
        reply.body
    );
    assert_eq!(reply.etag.as_deref(), Some(g.to_string().as_str()));
    // A dry-run rollback is based on the stored generation, not the stale one in use.
    let reply = admin
        .request(
            "POST",
            "/v1/rollback?dry_run=true",
            &[],
            Some(json!({ "generation": good })),
        )
        .await
        .unwrap();
    assert_eq!(reply.status, 200, "{}", reply.body);
    // Adding the missing profile repairs it and keeps everything else.
    let reply = admin
        .request(
            "PUT",
            "/v1/profiles/missing",
            &[],
            Some(json!({ "rulesets": ["guard"] })),
        )
        .await
        .unwrap();
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert!(app.config_ok());
    let config = app.snapshot().config.clone();
    assert_eq!(config.clients.len(), 1);
    assert!(config.rulesets.contains_key("guard"));
    assert!(config.profiles.contains_key("p"));
}

/// Replacing a stored configuration that cannot be read purges the clients the new one does not
/// keep at the same addresses, as any other change would.
#[tokio::test]
async fn replacing_an_unreadable_configuration_purges_clients() {
    let env = start("managed").await;
    let app = &env.running.app;
    let current = app.store.current().await.unwrap().unwrap();
    let mut value: serde_json::Value = serde_json::from_str(&current.config).unwrap();
    // Read by a newer version: a field this one does not know.
    value["future"] = json!(true);
    value["clients"] = json!([
        { "name": "me", "source": "127.0.0.1/32", "profile": "p" },
        { "name": "moved", "source": "10.9.0.1/32", "profile": "p" },
        { "name": "gone", "source": "10.9.0.2/32", "profile": "p" },
    ]);
    let g = app
        .store
        .commit(
            current.generation,
            kanata_store::NewCommit {
                config: value.to_string(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    for client in ["me", "moved", "gone"] {
        let key = kanata_store::PlaceholderKey {
            client: client.into(),
            slot: "key.k".into(),
            field: String::new(),
        };
        app.store
            .placeholder_get_or_create(&key, &format!("k-{client}-0123456789abcdef"))
            .await
            .unwrap();
    }
    for _ in 0..50 {
        if !app.config_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(!app.config_ok());
    let mut config: serde_json::Value = serde_json::from_str(&current.config).unwrap();
    config["clients"] = json!([
        { "name": "me", "source": "127.0.0.1/32", "profile": "p" },
        { "name": "moved", "source": "10.9.0.9/32", "profile": "p" },
    ]);
    let reply = env
        .admin
        .request(
            "PUT",
            "/v1/config",
            &[("if-match", format!("\"{g}\""))],
            Some(config),
        )
        .await
        .unwrap();
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert_eq!(app.store.clients_with_state().await.unwrap(), ["me"]);
}

/// A client that loses one of its ranges is purged: all its connections close, including those
/// from the ranges it keeps.
#[tokio::test]
async fn removing_a_range_closes_the_clients_connections() {
    use tokio::io::AsyncWriteExt as _;
    let env = start("managed").await;
    let admin = &env.admin;
    let reply = admin
        .request(
            "PUT",
            "/v1/clients/me",
            &[],
            Some(json!({ "name": "me", "source": ["127.0.0.1", "10.9.9.9"], "profile": "p" })),
        )
        .await
        .unwrap();
    assert_eq!(reply.status, 200, "{}", reply.body);
    let mut conn = tokio::net::TcpStream::connect(env.running.http[0])
        .await
        .unwrap();
    let request = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    conn.write_all(request).await.unwrap();
    let first = read_once(&mut conn).await;
    assert!(first.starts_with("HTTP/1.1 200"), "{first}");
    let reply = admin
        .request(
            "PUT",
            "/v1/clients/me",
            &[],
            Some(json!({ "name": "me", "source": "127.0.0.1", "profile": "p" })),
        )
        .await
        .unwrap();
    assert_eq!(reply.status, 200, "{}", reply.body);
    let _ = conn.write_all(request).await;
    let second = read_once(&mut conn).await;
    assert!(second.is_empty(), "{second}");
}

/// A connection opened while the configuration is unusable is not refused for good once it is
/// usable again: it is closed, so that the client reconnects and is decided afresh.
#[tokio::test]
async fn connections_opened_during_an_outage_do_not_stay_refused() {
    use tokio::io::AsyncWriteExt as _;
    let env = start("managed").await;
    let app = &env.running.app;
    let current = app.store.current().await.unwrap().unwrap();
    let broken = current
        .config
        .replace("\"profile\":\"p\"", "\"profile\":\"missing\"");
    let g = app
        .store
        .commit(
            current.generation,
            kanata_store::NewCommit {
                config: broken,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    for _ in 0..50 {
        if !app.config_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(!app.config_ok());
    // Opened during the outage.
    let mut conn = tokio::net::TcpStream::connect(env.running.http[0])
        .await
        .unwrap();
    let request = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    conn.write_all(request).await.unwrap();
    let first = read_once(&mut conn).await;
    assert!(first.contains("store-unavailable"), "{first}");
    // Repaired.
    let fixed = app
        .store
        .commit(
            g,
            kanata_store::NewCommit {
                config: current.config.clone(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    app.wait_applied(fixed).await;
    assert!(app.config_ok());
    // The old connection is closed (or, at most, told to close); a new one works.
    let _ = conn.write_all(request).await;
    let second = read_once(&mut conn).await;
    assert!(
        second.is_empty() || second.to_ascii_lowercase().contains("connection: close"),
        "{second}"
    );
    let mut conn = tokio::net::TcpStream::connect(env.running.http[0])
        .await
        .unwrap();
    conn.write_all(request).await.unwrap();
    let third = read_once(&mut conn).await;
    assert!(third.starts_with("HTTP/1.1 200"), "{third}");
}

async fn read_once(conn: &mut tokio::net::TcpStream) -> String {
    use tokio::io::AsyncReadExt as _;
    let mut buf = vec![0u8; 8192];
    let n = conn.read(&mut buf).await.unwrap_or(0);
    String::from_utf8_lossy(&buf[..n]).to_string()
}

/// Writes a CA, a server certificate for 127.0.0.1 and a client certificate named `ops`.
fn write_certificates(dir: &std::path::Path) {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(vec![]).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.distinguished_name.push(DnType::CommonName, "admin CA");
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca, ca_key);
    std::fs::write(dir.join("ca.pem"), ca_cert.pem()).unwrap();
    let server_key = KeyPair::generate().unwrap();
    let server = CertificateParams::new(vec!["127.0.0.1".into(), "localhost".into()])
        .unwrap()
        .signed_by(&server_key, &issuer)
        .unwrap();
    std::fs::write(dir.join("server.pem"), server.pem()).unwrap();
    std::fs::write(dir.join("server.key"), server_key.serialize_pem()).unwrap();
    let client_key = KeyPair::generate().unwrap();
    let mut client = CertificateParams::new(vec![]).unwrap();
    client.distinguished_name.push(DnType::CommonName, "ops");
    let client = client.signed_by(&client_key, &issuer).unwrap();
    std::fs::write(dir.join("client.pem"), client.pem()).unwrap();
    std::fs::write(dir.join("client.key"), client_key.serialize_pem()).unwrap();
    // Not signed by the CA.
    let other_key = KeyPair::generate().unwrap();
    let mut other = CertificateParams::new(vec![]).unwrap();
    other
        .distinguished_name
        .push(DnType::CommonName, "intruder");
    let other = other.self_signed(&other_key).unwrap();
    std::fs::write(dir.join("other.pem"), other.pem()).unwrap();
    std::fs::write(dir.join("other.key"), other_key.serialize_pem()).unwrap();
}

/// The admin API over mutual TLS: callers need a certificate of the client CA, and changes are
/// recorded with its name.
#[tokio::test]
async fn serves_the_admin_api_over_mutual_tls() {
    let dir = tempfile::tempdir().unwrap();
    write_certificates(dir.path());
    let env = start_in(
        dir,
        "managed",
        "listen = \"127.0.0.1:0\"\ntls_cert = \"{dir}/server.pem\"\ntls_key = \"{dir}/server.key\"\nclient_ca = \"{dir}/ca.pem\"",
        "",
    )
    .await;
    let d = env._dir.path();
    let url = format!("https://{}", env.running.admin_tls.unwrap());
    let ops = AdminClient::tls(
        &url,
        &d.join("ca.pem"),
        &d.join("client.pem"),
        &d.join("client.key"),
    )
    .unwrap();
    let reply = ops.get("/v1/capabilities").await.unwrap();
    assert_eq!(reply.status, 200, "{}", reply.body);
    let reply = ops
        .request(
            "PUT",
            "/v1/profiles/q",
            &[],
            Some(json!({ "rulesets": [] })),
        )
        .await
        .unwrap();
    assert_eq!(reply.status, 200, "{}", reply.body);
    let history = ops.get("/v1/history?limit=1").await.unwrap();
    assert_eq!(history.body["history"][0]["actor"], "cert:ops");

    // A certificate of another CA is refused during the handshake.
    let intruder = AdminClient::tls(
        &url,
        &d.join("ca.pem"),
        &d.join("other.pem"),
        &d.join("other.key"),
    )
    .unwrap();
    assert!(intruder.get("/v1/capabilities").await.is_err());
    // No certificate at all.
    let tcp = tokio::net::TcpStream::connect(env.running.admin_tls.unwrap())
        .await
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    use rustls::pki_types::pem::PemObject as _;
    for c in rustls::pki_types::CertificateDer::pem_file_iter(d.join("ca.pem")).unwrap() {
        roots.add(c.unwrap()).unwrap();
    }
    let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let result = async {
        let mut tls = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config))
            .connect("127.0.0.1".try_into().unwrap(), tcp)
            .await?;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        tls.write_all(b"GET /v1/capabilities HTTP/1.1\r\nHost: x\r\n\r\n")
            .await?;
        let mut buf = [0u8; 64];
        let n = tls.read(&mut buf).await?;
        Ok::<_, std::io::Error>(n)
    }
    .await;
    assert!(matches!(result, Err(_) | Ok(0)), "{result:?}");
}

/// In static mode an unchanged file is validated again with the current settings: a file that
/// no longer validates stops startup.
#[tokio::test]
async fn static_mode_validates_an_unchanged_file() {
    let dir = tempfile::tempdir().unwrap();
    let config = format!(
        "{CONFIG}\n[secret_sources.env]\ntype = \"env\"\n[secrets.s]\nsource = \"env\"\nref = \"OTHER_X\"\n"
    );
    let settings = |n: u8, env_refs: &str| -> Settings {
        common::settings(
            dir.path(),
            &config,
            &format!(
                r#"
mode = "static"
[listen]
http = ["127.0.0.1:0"]
interception = "none"
[admin]
socket = "{{dir}}/admin{n}.sock"
[secrets]
env_refs = ["{env_refs}"]
"#
            ),
        )
    };
    let first = server::start(settings(1, "OTHER_")).await.unwrap();
    drop(first);
    let error = server::start(settings(2, "KANATA_"))
        .await
        .err()
        .expect("started with a file that does not validate");
    assert!(error.to_string().contains("is not valid"), "{error:#}");
}

/// `default_profile` is gone: settings naming it are refused, and the state that its clients
/// (`~<address>`) left in the store is dropped at start.
#[tokio::test]
async fn drops_former_default_clients() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(&config, CONFIG).unwrap();
    let text = |extra: &str| {
        format!(
            r#"
state_dir = "{dir}/state"
mode = "static"
config_file = "{config}"
{extra}
[listen]
http = ["127.0.0.1:0"]
interception = "none"
[admin]
socket = "{dir}/admin.sock"
"#,
            dir = dir.path().display(),
            config = config.display(),
        )
    };
    let error = toml::from_str::<Settings>(&text("default_profile = \"p\"")).unwrap_err();
    assert!(error.to_string().contains("default_profile"), "{error}");

    let settings: Settings = toml::from_str(&text("")).unwrap();
    std::fs::create_dir_all(&settings.state_dir).unwrap();
    {
        let store = kanata_store::SqliteStore::open(&settings.store_path()).unwrap();
        for client in ["~127.0.0.2", "me"] {
            let key = kanata_store::PlaceholderKey {
                client: client.into(),
                slot: "r.s".into(),
                field: String::new(),
            };
            kanata_store::Store::placeholder_get_or_create(&store, &key, &format!("ph-{client}"))
                .await
                .unwrap();
        }
    }
    let running = server::start(settings).await.unwrap();
    assert_eq!(
        running.app.store.clients_with_state().await.unwrap(),
        ["me"]
    );
}
