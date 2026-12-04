//! Connections relayed without decrypting, decided by SNI: tunnel rules need fake-ip, but a
//! connection to an address outside the fake range is still named by its SNI.

mod common;

use std::sync::Arc;

use kanata::server;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const CONFIG: &str = r#"
api_version = "v1"

[rulesets.r]
[[rulesets.r.rules]]
hosts = ["tun.example"]
ports = [443]
action = "tunnel"
allow_private = true
[[rulesets.r.rules]]
hosts = ["pass.example"]
action = "passthrough"
allow_private = true

[profiles.p]
rulesets = ["r"]

[[clients]]
name = "me"
source = "127.0.0.1/32"
profile = "p"
"#;

/// The first bytes of a TLS handshake for `name`.
fn client_hello(name: &str) -> Vec<u8> {
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    let mut conn =
        rustls::ClientConnection::new(Arc::new(config), name.to_string().try_into().unwrap())
            .unwrap();
    let mut hello = Vec::new();
    conn.write_tls(&mut hello).unwrap();
    hello
}

/// A connection whose SNI names a `tunnel` or `passthrough` rule is relayed as is, and stays
/// open: the check against the current configuration expects the same kind of relay.
#[tokio::test]
async fn relays_by_sni() {
    let dir = tempfile::tempdir().unwrap();
    // An echo server standing in for the destination.
    let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = echo.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    let settings = common::settings(
        dir.path(),
        CONFIG,
        &format!(
            r#"
mode = "static"
[listen]
https = ["127.0.0.1:0"]
interception = "none"
[dns]
mode = "fake-ip"
listen = ["127.0.0.1:0"]
range = "127.100.0.0/16"
[admin]
socket = "{{dir}}/admin.sock"
[private]
allow = ["127.0.0.1/32"]
[upstream]
connect_to = ["tun.example:443={echo}", "pass.example:443={echo}"]
[log]
file = "{{dir}}/requests.jsonl"
"#,
            echo = echo_addr,
        ),
    );
    let running = server::start(settings).await.unwrap();

    for (name, kind) in [("tun.example", "tunnel"), ("pass.example", "passthrough")] {
        let hello = client_hello(name);
        let mut conn = tokio::net::TcpStream::connect(running.https[0])
            .await
            .unwrap();
        conn.write_all(&hello).await.unwrap();
        let mut back = vec![0u8; hello.len()];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            conn.read_exact(&mut back),
        )
        .await
        .unwrap()
        .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(back, hello, "{name}");
        conn.write_all(b"more").await.unwrap();
        let mut more = [0u8; 4];
        conn.read_exact(&mut more).await.unwrap();
        assert_eq!(&more, b"more");
        drop(conn);

        let log = std::fs::read_to_string(dir.path().join("requests.jsonl")).unwrap();
        let open = log
            .lines()
            .find(|l| l.contains(name) && l.contains("\"phase\":\"open\""))
            .unwrap_or_else(|| panic!("no log for {name}:\n{log}"));
        assert!(open.contains(&format!("\"kind\":\"{kind}\"")), "{open}");
        assert!(open.contains("\"decision\":\"allowed\""), "{open}");
    }
}
