//! Runs the proxy in-process against a test upstream.
#![allow(unsafe_code)]

mod common;

use std::path::PathBuf;

use common::{send, start_upstream};
use kanata::server::{self, Running};

const REAL: &str = "real-secret-value-1234";

struct Env {
    running: Running,
    dir: tempfile::TempDir,
}

impl Env {
    fn ca(&self) -> PathBuf {
        self.dir.path().join("state/ca.pem")
    }

    fn https(&self) -> std::net::SocketAddr {
        self.running.https[0]
    }

    fn http(&self) -> std::net::SocketAddr {
        self.running.http[0]
    }

    async fn placeholder(&self, slot: &str) -> String {
        common::placeholder(self.http(), slot).await
    }
}

const CONFIG: &str = r#"
api_version = "v1"

[secret_sources.env]
type = "env"
cache_ttl = "0s"

[secrets.key]
source = "env"
ref = "KANATA_TEST_KEY"

[secrets.missing]
source = "env"
ref = "KANATA_TEST_MISSING"

[rulesets.guard]
[[rulesets.guard.deny]]
hosts = ["localhost"]
paths = ["/protected/**"]
[[rulesets.guard.allow]]
hosts = ["127.0.0.1"]
allow_private = true

[rulesets.api.slots.key]
placeholder = "test-{id}"
hints = { env = ["API_KEY"] }
[[rulesets.api.inject]]
slot = "key"
hosts = ["localhost"]
header = "x-api-key"
allow_private = true
refresh_on_status = [401]

[rulesets.broken.slots.key]
placeholder = "broken-{id}"
[[rulesets.broken.inject]]
slot = "key"
hosts = ["localhost"]
header = "x-broken"
allow_private = true

[rulesets.routes]
[[rulesets.routes.allow]]
name = "via-cache"
hosts = ["registry.test"]
route = { to = "https://localhost/cache", allow_private = true, assertion = true }
[[rulesets.routes.allow]]
name = "plain"
hosts = ["plain.test"]
route = { to = "http://127.0.0.1/mirror", allow_private = true }
headers = { set = { "x-team" = "a" }, remove = ["cookie"] }
[[rulesets.routes.allow]]
name = "stripped"
hosts = ["strip.test"]
route = { to = "http://127.0.0.1/strip", allow_private = true }
headers = { set = { "x-team" = "a" } }
[[rulesets.routes.allow]]
name = "logged"
hosts = ["logged.test"]
route = { to = "http://127.0.0.1/logged", allow_private = true }
log_body = true
[[rulesets.routes.restrict]]
hosts = ["strip.test"]
headers = ["accept", "x-keep-*"]
[[rulesets.routes.allow]]
hosts = ["old.test"]
respond = { status = 301, headers = { location = "https://registry.test/" }, body = "moved" }
[[rulesets.routes.allow]]
name = "public-only"
hosts = ["public.test"]
route = { to = "https://localhost/cache" }

[rulesets.carry.slots.key]
placeholder = "carry-{id}"
[[rulesets.carry.inject]]
slot = "key"
hosts = ["registry.test"]
header = "x-carry"
via_routes = true

[rulesets.setter.slots.key]
placeholder = "setter-{id}"
[[rulesets.setter.inject]]
slot = "key"
hosts = ["localhost"]
paths = ["/cache/set/**"]
header = "x-cache-auth"
mode = "set"
allow_private = true

[profiles.p]
rulesets = ["guard", "api", "broken", "routes", "carry", "setter"]
hint = "ask for {host}"
[profiles.p.secrets]
"api.key" = "key"
"broken.key" = "missing"
"carry.key" = "key"
"setter.key" = "key"

[[clients]]
name = "me"
source = "127.0.0.1/32"
profile = "p"
"#;

async fn start() -> Env {
    // SAFETY of the test: the variable is only read by the proxy in this process.
    unsafe { std::env::set_var("KANATA_TEST_KEY", REAL) };
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path()).await;
    let settings = common::settings(
        dir.path(),
        CONFIG,
        &format!(
            r#"
mode = "static"
[listen]
http = ["127.0.0.1:0"]
https = ["127.0.0.1:0"]
interception = "none"
[admin]
socket = "{{dir}}/admin.sock"
metrics = "127.0.0.1:0"
[private]
allow = ["127.0.0.0/8"]
[secrets]
env_refs = ["KANATA_TEST_"]
[upstream]
ca = ["{cert}"]
connect_to = ["localhost:443={tls}", "localhost:80={plain}", "127.0.0.1:80={plain}"]
[limits]
handshake_timeout = "1s"
idle_timeout = "4s"
upstream_timeout = "1s"
[log]
file = "{{dir}}/requests.jsonl"
audit = "{{dir}}/audit.jsonl"
"#,
            cert = upstream.cert.display(),
            tls = upstream.tls,
            plain = upstream.plain,
        ),
    );
    let running = server::start(settings).await.unwrap();
    Env { running, dir }
}

#[tokio::test]
async fn proxies_and_injects() {
    let env = start().await;
    let ca = env.ca();
    let ph = env.placeholder("api.key").await;
    assert!(ph.starts_with("test-"));

    // The placeholder is replaced on its host.
    let reply = send(
        env.https(),
        Some(&ca),
        "localhost",
        "GET",
        "/hello?x=1",
        &[("x-api-key", &ph)],
        "",
    )
    .await;
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert_eq!(reply.body["headers"]["x-api-key"], REAL);
    // The upstream speaks HTTP/2 here, so it sees the absolute form.
    assert!(
        reply.body["uri"]
            .as_str()
            .unwrap()
            .ends_with("localhost/hello?x=1")
    );

    // A reflected value in a redirect goes back to the placeholder.
    let reply = send(
        env.https(),
        Some(&ca),
        "localhost",
        "GET",
        "/redirect",
        &[("x-api-key", &ph)],
        "",
    )
    .await;
    let location = reply.headers["location"].to_str().unwrap();
    assert!(
        location.contains(&ph) && !location.contains(REAL),
        "{location}"
    );

    // Requests without a placeholder are passed as is.
    let reply = send(
        env.https(),
        Some(&ca),
        "localhost",
        "POST",
        "/echo",
        &[],
        "hello",
    )
    .await;
    assert_eq!(reply.status, 200);
    assert_eq!(reply.body["body"], "hello");

    // The Host sent upstream is the name the rules decided on, without the default port.
    let reply = send(env.http(), None, "127.0.0.1:80", "GET", "/echo", &[], "").await;
    assert_eq!(reply.status, 200);
    assert_eq!(reply.body["headers"]["host"], "127.0.0.1");

    // Logs never contain the real value.
    let log = std::fs::read_to_string(env.dir.path().join("requests.jsonl")).unwrap();
    assert!(log.contains("\"client\":\"me\""));
    assert!(log.contains("api/inject/0"));
    assert!(!log.contains(REAL));
    let audit = std::fs::read_to_string(env.dir.path().join("audit.jsonl")).unwrap();
    assert!(audit.contains("\"secret\":\"key\""));
    assert!(!audit.contains(REAL));
}

#[tokio::test]
async fn sends_routed_requests_to_their_target() {
    let env = start().await;
    let ca = env.ca();

    // Sent to the target with the prefix, verified by the target's name.
    let reply = send(
        env.https(),
        Some(&ca),
        "registry.test",
        "GET",
        "/pkg?x=1",
        &[],
        "",
    )
    .await;
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    let uri = reply.body["uri"].as_str().unwrap();
    assert!(uri.ends_with("localhost/cache/pkg?x=1"), "{uri}");

    // Injection is decided for the target: an inject rule naming it applies.
    let ph = env.placeholder("api.key").await;
    let reply = send(
        env.https(),
        Some(&ca),
        "registry.test",
        "GET",
        "/pkg",
        &[("x-api-key", &ph)],
        "",
    )
    .await;
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert_eq!(reply.body["headers"]["x-api-key"], REAL);

    // An inject rule for the host the client named, with `via_routes`, goes to the target.
    let carry = env.placeholder("carry.key").await;
    let reply = send(
        env.https(),
        Some(&ca),
        "registry.test",
        "GET",
        "/pkg",
        &[("x-carry", &carry)],
        "",
    )
    .await;
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert_eq!(reply.body["headers"]["x-carry"], REAL);

    // The assertion names the client, the route and the URL sent; a scope only when kanata
    // injected something.
    let keys = kanata::assertion::Assertions::load(
        &Default::default(),
        &env.dir.path().join("state"),
        "proxy.internal",
    )
    .unwrap();
    let verify = |reply: &common::Reply, path: &str| {
        let token = reply.body["headers"]["x-kanata-assertion"]
            .as_str()
            .unwrap();
        kanata::assertion::verify(
            keys.jwks(),
            token,
            &kanata::assertion::Expect {
                aud: "routes/allow/via-cache",
                htm: "GET",
                htu: &format!("https://localhost/cache{path}"),
                now: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs() as i64,
            },
        )
        .unwrap()
    };
    let claims = verify(&reply, "/pkg");
    assert_eq!(claims.sub, "me");
    assert_eq!(claims.origin, "https://registry.test");
    assert!(claims.scope.is_some());
    assert_eq!(claims.inj, ["header:x-carry"]);
    // A header set for the target moves the others: `inj` still names the carried one.
    let reply = send(
        env.https(),
        Some(&ca),
        "registry.test",
        "GET",
        "/set/x",
        &[
            ("x-cache-auth", "dummy"),
            ("x-carry", &carry),
            ("cookie", "own"),
        ],
        "",
    )
    .await;
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert_eq!(reply.body["headers"]["x-cache-auth"], REAL);
    assert_eq!(verify(&reply, "/set/x").inj, ["header:x-carry"]);
    // A value injected for the target itself is not the origin's: no scope.
    let reply = send(
        env.https(),
        Some(&ca),
        "registry.test",
        "GET",
        "/pkg",
        &[("x-api-key", &ph)],
        "",
    )
    .await;
    assert_eq!(reply.body["headers"]["x-api-key"], REAL);
    let claims = verify(&reply, "/pkg");
    assert!(claims.scope.is_none() && claims.inj.is_empty());
    let reply = send(
        env.https(),
        Some(&ca),
        "registry.test",
        "GET",
        "/pkg?x=1",
        &[("x-kanata-assertion", "forged")],
        "",
    )
    .await;
    assert!(verify(&reply, "/pkg").scope.is_none());

    // A client never sends its own assertion, routed or not.
    let reply = send(
        env.http(),
        None,
        "plain.test",
        "GET",
        "/echo",
        &[("x-kanata-assertion", "forged")],
        "",
    )
    .await;
    assert!(reply.body["headers"].get("x-kanata-assertion").is_none());
    let reply = send(
        env.https(),
        Some(&ca),
        "localhost",
        "GET",
        "/echo",
        &[("x-kanata-assertion", "forged")],
        "",
    )
    .await;
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert!(reply.body["headers"].get("x-kanata-assertion").is_none());

    // An upgrade is not forwarded through a route: the target gets a plain request.
    let reply = send(
        env.https(),
        Some(&ca),
        "registry.test",
        "GET",
        "/ws",
        &[("connection", "upgrade"), ("upgrade", "websocket")],
        "",
    )
    .await;
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert!(reply.body["headers"].get("upgrade").is_none());

    // A rule's fixed response answers without sending anything.
    let reply = send(env.http(), None, "old.test", "GET", "/x", &[], "").await;
    assert_eq!(reply.status, 301);
    assert_eq!(reply.headers["location"], "https://registry.test/");
    assert_eq!(reply.body, "moved");

    // Header changes of the matching rule apply before the request is sent.
    let reply = send(
        env.http(),
        None,
        "plain.test",
        "GET",
        "/echo",
        &[("cookie", "a=b"), ("x-team", "client")],
        "",
    )
    .await;
    assert_eq!(reply.body["headers"]["x-team"], "a");
    assert!(reply.body["headers"].get("cookie").is_none());
    // Naming a set header in `Connection` does not drop it; the named header is still dropped.
    let reply = send(
        env.http(),
        None,
        "plain.test",
        "GET",
        "/echo",
        &[("connection", "x-team, x-hop"), ("x-hop", "1")],
        "",
    )
    .await;
    assert_eq!(reply.body["headers"]["x-team"], "a", "{:?}", reply.body);
    assert!(reply.body["headers"].get("x-hop").is_none());

    // A plain HTTP target gets its own name in Host.
    let reply = send(env.http(), None, "plain.test", "GET", "/echo", &[], "").await;
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert_eq!(reply.body["uri"], "/mirror/echo");
    assert_eq!(reply.body["headers"]["host"], "127.0.0.1");

    // The address checked is the target's, as its route allows.
    let reply = send(
        env.https(),
        Some(&ca),
        "public.test",
        "GET",
        "/pkg",
        &[],
        "",
    )
    .await;
    assert_eq!(reply.status, 403, "{:?}", reply.body);
    assert_eq!(reply.headers["x-kanata-reason"], "private-address");

    let log = std::fs::read_to_string(env.dir.path().join("requests.jsonl")).unwrap();
    assert!(log.contains("\"routed_to\":\"localhost:443\""), "{log}");
    assert!(log.contains("\"routed_to\":\"127.0.0.1:80\""), "{log}");
    assert!(!log.contains(REAL));
}

#[tokio::test]
async fn blocks_with_reasons() {
    let env = start().await;
    let ca = env.ca();
    let reason = |r: &common::Reply| r.body["reason"].as_str().unwrap_or_default().to_string();

    let reply = send(
        env.https(),
        Some(&ca),
        "localhost",
        "GET",
        "/protected/x",
        &[],
        "",
    )
    .await;
    assert_eq!(
        (reply.status, reason(&reply).as_str()),
        (403, "path-denied")
    );
    assert_eq!(reply.headers["x-kanata-reason"], "path-denied");

    let reply = send(env.http(), None, "example.com", "GET", "/", &[], "").await;
    assert_eq!(
        (reply.status, reason(&reply).as_str()),
        (403, "not-allowed")
    );
    assert_eq!(reply.body["hint"], "ask for example.com");

    // Plain HTTP to the inject host is not allowed: injection is TLS only.
    let ph = env.placeholder("api.key").await;
    let reply = send(
        env.http(),
        None,
        "localhost",
        "GET",
        "/",
        &[("x-api-key", &ph)],
        "",
    )
    .await;
    assert_eq!(reason(&reply), "not-allowed");

    // A placeholder to a host where it is not injected.
    let reply = send(
        env.http(),
        None,
        "127.0.0.1",
        "GET",
        "/",
        &[("x-api-key", &ph)],
        "",
    )
    .await;
    assert_eq!(
        (reply.status, reason(&reply).as_str()),
        (403, "placeholder-to-unbound-host")
    );
    let reply = send(env.http(), None, "127.0.0.1", "GET", "/", &[], "").await;
    assert_eq!(reply.status, 200, "{:?}", reply.body);

    // A secret that cannot be fetched stops the request.
    let broken = env.placeholder("broken.key").await;
    let reply = send(
        env.https(),
        Some(&ca),
        "localhost",
        "GET",
        "/",
        &[("x-broken", &broken)],
        "",
    )
    .await;
    assert_eq!(
        (reply.status, reason(&reply).as_str()),
        (503, "secret-unavailable")
    );

    // The SNI and the Host must agree.
    let reply = send(env.https(), Some(&ca), "localhost", "GET", "/", &[], "").await;
    assert_eq!(reply.status, 200);
}

#[tokio::test]
async fn serves_internal_endpoints_and_metrics() {
    let env = start().await;
    let reply = send(
        env.http(),
        None,
        "proxy.internal",
        "GET",
        "/v1/whoami",
        &[],
        "",
    )
    .await;
    assert_eq!(reply.body["client"], "me");
    assert_eq!(reply.body["profile"], "p");
    let reply = send(
        env.http(),
        None,
        "proxy.internal",
        "GET",
        "/ca.pem",
        &[],
        "",
    )
    .await;
    assert!(reply.body.as_str().unwrap().contains("BEGIN CERTIFICATE"));
    let metrics = env.running.metrics.unwrap();
    let reply = send(metrics, None, "x", "GET", "/readyz", &[], "").await;
    assert_eq!(reply.status, 200);
    let reply = send(metrics, None, "x", "GET", "/metrics", &[], "").await;
    assert!(reply.body.as_str().unwrap().contains("kanata_generation"));
}

/// An absolute-form request line decides the host; a different Host header is not forwarded.
#[tokio::test]
async fn host_follows_the_decided_name() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let env = start().await;
    let mut conn = tokio::net::TcpStream::connect(env.http()).await.unwrap();
    conn.write_all(
        b"GET http://127.0.0.1/x HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let mut out = String::new();
    conn.read_to_string(&mut out).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    assert!(out.contains("\"host\":\"127.0.0.1\""), "{out}");
    assert!(!out.contains("evil.example"), "{out}");
}

/// Upgraded connections are relayed, and closed when a new configuration no longer allows them.
#[tokio::test]
async fn relays_upgrades_until_the_rules_change() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let env = start().await;
    let mut conn = tokio::net::TcpStream::connect(env.http()).await.unwrap();
    conn.write_all(
        b"GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n",
    )
    .await
    .unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut b = [0u8; 1];
        conn.read_exact(&mut b).await.unwrap();
        head.push(b[0]);
    }
    assert!(
        head.starts_with(b"HTTP/1.1 101"),
        "{}",
        String::from_utf8_lossy(&head)
    );
    conn.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    conn.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");
    // A quiet upgraded connection is not an idle HTTP connection (idle_timeout is 4s here).
    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    conn.write_all(b"pong").await.unwrap();
    conn.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"pong");

    // Remove the rule that allowed 127.0.0.1: the upgraded connection is closed.
    let config = env.dir.path().join("config.toml");
    let text = std::fs::read_to_string(&config).unwrap();
    std::fs::write(
        &config,
        text.replace("hosts = [\"127.0.0.1\"]", "hosts = [\"127.0.0.2\"]"),
    )
    .unwrap();
    kanata::source::reload(&env.running.app).await;
    let closed = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut b = [0u8; 1];
        conn.read(&mut b).await
    })
    .await
    .expect("the connection was not closed");
    assert!(matches!(closed, Ok(0) | Err(_)));
}

/// Bodies over the inspection limit from a client holding placeholders are streamed whole, with
/// and without a known length.
#[tokio::test]
async fn streams_bodies_over_the_limit() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let env = start().await;
    let body = "a".repeat(2 * 1024 * 1024 + 123);
    for chunked in [false, true] {
        let mut conn = tokio::net::TcpStream::connect(env.http()).await.unwrap();
        let mut request =
            String::from("POST /upload HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
        if chunked {
            request.push_str("Transfer-Encoding: chunked\r\n\r\n");
            for part in body.as_bytes().chunks(300_000) {
                request.push_str(&format!(
                    "{:x}\r\n{}\r\n",
                    part.len(),
                    std::str::from_utf8(part).unwrap()
                ));
            }
            request.push_str("0\r\n\r\n");
        } else {
            request.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
        }
        let writer = tokio::spawn(async move {
            conn.write_all(request.as_bytes()).await.unwrap();
            let mut out = Vec::new();
            conn.read_to_end(&mut out).await.unwrap();
            out
        });
        let out = writer.await.unwrap();
        let text = String::from_utf8_lossy(&out);
        assert!(
            text.starts_with("HTTP/1.1 200"),
            "chunked={chunked}: {}",
            &text[..text.len().min(300)]
        );
        let json_start = text.find("\r\n\r\n").unwrap() + 4;
        let reply: serde_json::Value =
            serde_json::from_str(&text[json_start..]).unwrap_or_default();
        assert_eq!(
            reply["body"].as_str().map(str::len),
            Some(body.len()),
            "chunked={chunked}"
        );
    }
    let log = std::fs::read_to_string(env.dir.path().join("requests.jsonl")).unwrap();
    assert!(log.contains("\"path\":\"/upload\""));
}

/// Upgrades other than WebSocket are not forwarded: the request is handled as plain HTTP.
#[tokio::test]
async fn refuses_other_upgrades() {
    let env = start().await;
    let reply = common::send(
        env.http(),
        None,
        "127.0.0.1",
        "GET",
        "/x",
        &[("connection", "upgrade"), ("upgrade", "h2c")],
        "",
    )
    .await;
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert!(
        reply.body["headers"].get("upgrade").is_none(),
        "{:?}",
        reply.body
    );
}

/// `te: trailers` and request trailers reach the upstream (gRPC needs both), also when the body
/// was read for inspection.
#[tokio::test]
async fn keeps_te_trailers_and_request_trailers() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let env = start().await;
    let mut conn = tokio::net::TcpStream::connect(env.http()).await.unwrap();
    conn.write_all(
        b"POST /rpc HTTP/1.1\r\nHost: 127.0.0.1\r\nTE: trailers\r\nTrailer: x-check\r\n\
          Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
          5\r\nhello\r\n0\r\nx-check: done\r\n\r\n",
    )
    .await
    .unwrap();
    let mut out = String::new();
    conn.read_to_string(&mut out).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    let json: serde_json::Value =
        serde_json::from_str(&out[out.find("\r\n\r\n").unwrap() + 4..]).unwrap();
    assert_eq!(json["headers"]["te"], "trailers", "{json}");
    assert_eq!(json["body"], "hello");
    assert_eq!(json["trailers"]["x-check"], "done", "{json}");
}

/// A streaming request body that pauses is forwarded without waiting for its end.
#[tokio::test]
async fn forwards_streaming_bodies_that_pause() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let env = start().await;
    let mut conn = tokio::net::TcpStream::connect(env.http()).await.unwrap();
    // The client holds placeholders, so the body would be read for inspection.
    conn.write_all(
        b"POST /early HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
    )
    .await
    .unwrap();
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(std::time::Duration::from_secs(5), conn.read(&mut buf))
        .await
        .expect("the request waited for the end of the body")
        .unwrap();
    let out = String::from_utf8_lossy(&buf[..n]);
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
}

/// Slow clients and slow upstreams are cut off.
#[tokio::test]
async fn times_out_slow_peers() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let env = start().await;
    // A request head that never ends (idle_timeout is 4s here).
    let mut conn = tokio::net::TcpStream::connect(env.http()).await.unwrap();
    conn.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n")
        .await
        .unwrap();
    let mut buf = vec![0u8; 1024];
    let n = tokio::time::timeout(std::time::Duration::from_secs(8), conn.read(&mut buf))
        .await
        .expect("the connection stayed open")
        .unwrap_or(0);
    let out = String::from_utf8_lossy(&buf[..n]);
    assert!(n == 0 || out.starts_with("HTTP/1.1 408"), "{out}");
    // A body with a length that stops arriving (the body is read to look for placeholders).
    let mut conn = tokio::net::TcpStream::connect(env.http()).await.unwrap();
    conn.write_all(b"POST /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 100\r\n\r\nabc")
        .await
        .unwrap();
    let n = tokio::time::timeout(std::time::Duration::from_secs(8), conn.read(&mut buf))
        .await
        .expect("the connection stayed open")
        .unwrap_or(0);
    let out = String::from_utf8_lossy(&buf[..n]);
    assert!(out.starts_with("HTTP/1.1 408"), "{out}");
    // A TLS handshake that never ends.
    let mut conn = tokio::net::TcpStream::connect(env.https()).await.unwrap();
    // A ClientHello needs more than this.
    conn.write_all(&[0x16, 0x03, 0x01, 0x02, 0x00])
        .await
        .unwrap();
    let n = tokio::time::timeout(std::time::Duration::from_secs(15), conn.read(&mut buf))
        .await
        .expect("the TLS connection stayed open")
        .unwrap_or(0);
    assert_eq!(n, 0);
    // An upstream that does not answer in time.
    let reply = send(env.http(), None, "127.0.0.1", "GET", "/slow", &[], "").await;
    assert_eq!(reply.status, 504);
}

/// Forwarded internal requests carry the client's name, never one the client wrote.
#[tokio::test]
async fn forwards_internal_hosts_with_the_client_name() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path()).await;
    // SAFETY of the test: the variable is only read by the proxy in this process.
    unsafe { std::env::set_var("KANATA_TEST_KEY", REAL) };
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
[secrets]
env_refs = ["KANATA_TEST_"]
[[forward]]
host = "ask.internal"
to = "http://{plain}"
[log]
file = "{{dir}}/requests.jsonl"
audit = "{{dir}}/audit.jsonl"
"#,
            plain = upstream.plain,
        ),
    );
    let running = server::start(settings).await.unwrap();
    let reply = send(
        running.http[0],
        None,
        "ask.internal",
        "GET",
        "/v1/asks",
        &[
            ("x-proxy-client", "admin"),
            ("x_proxy_client", "admin"),
            ("proxy-authorization", "Basic c2VjcmV0"),
            ("connection", "x-forwarded-user"),
            ("x-forwarded-user", "admin"),
        ],
        "",
    )
    .await;
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert_eq!(reply.body["headers"]["x-proxy-client"], "me");
    assert!(
        reply.body["headers"].get("x_proxy_client").is_none(),
        "{:?}",
        reply.body
    );
    assert_eq!(reply.body["headers"]["host"], "ask.internal");
    // Hop-by-hop headers are the proxy's, not the target's.
    for name in ["proxy-authorization", "x-forwarded-user"] {
        assert!(
            reply.body["headers"].get(name).is_none(),
            "{name}: {:?}",
            reply.body
        );
    }
}

/// A kept-alive connection that waits between requests is not cut by the request-head deadline.
#[tokio::test]
async fn keeps_idle_connections_open_between_requests() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let env = start().await;
    let mut conn = tokio::net::TcpStream::connect(env.http()).await.unwrap();
    let request = b"GET /a HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    let mut buf = vec![0u8; 8192];
    conn.write_all(request).await.unwrap();
    let n = conn.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"));
    // Longer than limits.handshake_timeout (1s here), shorter than idle_timeout (4s).
    tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
    conn.write_all(request).await.unwrap();
    let n = conn.read(&mut buf).await.unwrap_or(0);
    assert!(
        String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"),
        "closed while idle"
    );
}

/// An HTTP/2 connection with nothing in flight for idle_timeout is closed; one whose response is
/// still streaming is not.
#[tokio::test]
async fn closes_idle_http2_connections() {
    use http_body_util::{BodyExt as _, Empty};
    let env = start().await;
    let tcp = tokio::net::TcpStream::connect(env.http()).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        hyper_util::rt::TokioIo::new(tcp),
    )
    .await
    .unwrap();
    let conn = tokio::spawn(conn);
    // Streams for 6s, longer than idle_timeout (4s here).
    let request = http::Request::get("http://127.0.0.1/drip")
        .body(Empty::<bytes::Bytes>::new())
        .unwrap();
    let response = sender.send_request(request).await.unwrap();
    assert_eq!(response.status(), 200);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"drip drip drip drip drip drip ");
    // Then idle.
    tokio::time::timeout(std::time::Duration::from_secs(8), conn)
        .await
        .expect("the idle HTTP/2 connection stayed open")
        .unwrap()
        .unwrap();
}

/// The upstream's deadline starts after the request body: a slow upload is not cut off.
#[tokio::test]
async fn slow_uploads_are_not_upstream_timeouts() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let env = start().await;
    let mut conn = tokio::net::TcpStream::connect(env.http()).await.unwrap();
    // upstream_timeout is 1s here; the body takes about 2.5s.
    conn.write_all(b"POST /up HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    for _ in 0..5 {
        conn.write_all(b"1\r\na\r\n").await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    conn.write_all(b"0\r\n\r\n").await.unwrap();
    let mut out = String::new();
    conn.read_to_string(&mut out).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
}

/// A body with a length that pauses is still read whole and inspected.
#[tokio::test]
async fn inspects_bodies_with_a_length_that_pause() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let env = start().await;
    let ph = env.placeholder("api.key").await;
    let body = format!("{{\"key\":\"{ph}\"}}");
    let mut conn = tokio::net::TcpStream::connect(env.http()).await.unwrap();
    conn.write_all(
        format!(
            "POST /x HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let (a, b) = body.split_at(5);
    conn.write_all(a.as_bytes()).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    conn.write_all(b.as_bytes()).await.unwrap();
    let mut out = String::new();
    conn.read_to_string(&mut out).await.unwrap();
    // 127.0.0.1 is not where the placeholder is injected.
    assert!(out.contains("placeholder-to-unbound-host"), "{out}");
}

/// A restrict rule's header list removes the other headers the client sent; headers set by
/// rules are kept, and the record names what was removed.
#[tokio::test]
async fn removes_headers_a_restrict_rule_does_not_keep() {
    let env = start().await;
    let reply = send(
        env.http(),
        None,
        "strip.test",
        "GET",
        "/echo",
        &[
            ("accept", "*/*"),
            ("x-keep-me", "1"),
            ("cookie", "a=b"),
            ("x-forwarded-for", "10.0.0.9"),
            ("x-team", "client"),
        ],
        "",
    )
    .await;
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    let headers = &reply.body["headers"];
    assert_eq!(headers["accept"], "*/*");
    assert_eq!(headers["x-keep-me"], "1");
    assert_eq!(headers["x-team"], "a");
    assert!(headers.get("cookie").is_none(), "{headers}");
    assert!(headers.get("x-forwarded-for").is_none(), "{headers}");
    let log = std::fs::read_to_string(env.dir.path().join("requests.jsonl")).unwrap();
    let record = log
        .lines()
        .find(|l| l.contains("strip.test"))
        .expect("a record");
    assert!(
        record.contains(r#""stripped_headers":["cookie","x-forwarded-for","x-team"]"#),
        "{record}"
    );
}

/// A client holding placeholders: the logged body is the one read for inspection, with its
/// placeholders masked, also when the request is then refused.
#[tokio::test]
async fn logs_bodies_with_placeholders_masked() {
    let env = start().await;
    let placeholder = env.placeholder("api.key").await;
    let reply = send(
        env.http(),
        None,
        "logged.test",
        "POST",
        "/v1/messages",
        &[("content-type", "application/json")],
        &format!(r#"{{"key":"{placeholder}","q":"hi"}}"#),
    )
    .await;
    // The placeholder is not bound to logged.test.
    assert_eq!(reply.status, 403, "{:?}", reply.body);
    let log = std::fs::read_to_string(env.dir.path().join("requests.jsonl")).unwrap();
    let record: serde_json::Value = log
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .find(|r| r["host"] == "logged.test")
        .expect("a record");
    assert_eq!(record["decision"], "blocked");
    assert_eq!(
        record["body"]["text"],
        r#"{"key":"<placeholder:api.key>","q":"hi"}"#
    );
    assert!(!log.contains(&placeholder), "{log}");
}
