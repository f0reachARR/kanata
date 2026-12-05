//! fake-ip DNS, connections named by fake addresses, and tunnels.
//!
//! The fake range is inside 127.0.0.0/8, so that connections to fake addresses reach the proxy's
//! listeners (bound to 0.0.0.0) without any interception.

mod common;

use std::net::{IpAddr, SocketAddr};

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, RecordType};
use kanata::server;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const CONFIG: &str = r#"
api_version = "v1"

[rulesets.r]
[[rulesets.r.rules]]
hosts = ["ssh.example"]
ports = [443]
action = "tunnel"
allow_private = true
[[rulesets.r.rules]]
hosts = ["web.example", "other.example"]
action = "allow"
allow_private = true

[profiles.p]
rulesets = ["r"]

[[clients]]
name = "me"
source = "127.0.0.1/32"
profile = "p"
"#;

async fn resolve(dns: SocketAddr, name: &str, qtype: RecordType) -> Message {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut query = Message::new(7, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = true;
    query
        .queries
        .push(Query::query(Name::from_ascii(name).unwrap(), qtype));
    socket.send_to(&query.to_vec().unwrap(), dns).await.unwrap();
    let mut buf = vec![0u8; 1500];
    let (n, _) = socket.recv_from(&mut buf).await.unwrap();
    Message::from_vec(&buf[..n]).unwrap()
}

fn address(answer: &Message) -> IpAddr {
    match &answer.answers[0].data {
        RData::A(a) => IpAddr::V4(a.0),
        other => panic!("{other:?}"),
    }
}

/// Starts a TLS handshake with `sni` (none when `None`) and checks that the proxy closes the
/// connection instead of answering it.
async fn tls_closed(at: SocketAddr, sni: Option<&str>) {
    let tcp = tokio::net::TcpStream::connect(at).await.unwrap();
    let mut config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    config.enable_sni = sni.is_some();
    let name = sni.unwrap_or("unsent.example").to_string();
    let handshake = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config))
        .connect(name.try_into().unwrap(), tcp)
        .await;
    let error = handshake.expect_err("the handshake must not complete");
    assert_eq!(
        error.kind(),
        std::io::ErrorKind::UnexpectedEof,
        "closed, not answered: {error}"
    );
}

#[tokio::test]
async fn names_connections_by_fake_addresses() {
    let dir = tempfile::tempdir().unwrap();
    let upstream = common::start_upstream(dir.path()).await;
    // A TCP echo server standing in for SSH.
    let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = echo.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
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
http = ["0.0.0.0:0"]
https = ["0.0.0.0:0"]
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
connect_to = ["ssh.example:443={echo}", "web.example:80={plain}", "other.example:80={plain}"]
[log]
file = "{{dir}}/requests.jsonl"
audit = "{{dir}}/audit.jsonl"
"#,
            echo = echo_addr,
            plain = upstream.plain,
        ),
    );
    let running = server::start(settings).await.unwrap();
    let dns = running.dns[0];

    // Names get stable fake addresses; other types get empty answers.
    let ssh = address(&resolve(dns, "ssh.example.", RecordType::A).await);
    assert!(ssh.to_string().starts_with("127.100."));
    assert_eq!(
        address(&resolve(dns, "ssh.example.", RecordType::A).await),
        ssh
    );
    let empty = resolve(dns, "ssh.example.", RecordType::AAAA).await;
    assert!(empty.answers.is_empty());
    let https = resolve(dns, "ssh.example.", RecordType::HTTPS).await;
    assert!(https.answers.is_empty());

    // Only queries with exactly one question are answered (a second name would go unchecked).
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut query = Message::new(8, MessageType::Query, OpCode::Query);
    for name in ["web.example.", "data.attacker.example."] {
        query
            .queries
            .push(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    }
    socket.send_to(&query.to_vec().unwrap(), dns).await.unwrap();
    let mut buf = vec![0u8; 1500];
    let (n, _) = socket.recv_from(&mut buf).await.unwrap();
    let reply = Message::from_vec(&buf[..n]).unwrap();
    assert_eq!(reply.metadata.response_code, ResponseCode::FormErr);
    assert!(reply.answers.is_empty());

    // A tunnel: bytes are relayed as is to the name behind the fake address.
    let mut conn = tokio::net::TcpStream::connect((ssh, running.https[0].port()))
        .await
        .unwrap();
    conn.write_all(b"SSH-2.0-test\r\n").await.unwrap();
    let mut buf = [0u8; 14];
    conn.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"SSH-2.0-test\r\n");
    drop(conn);

    // HTTP to a fake address must use the name it was given for.
    let web = address(&resolve(dns, "web.example.", RecordType::A).await);
    let at = SocketAddr::new(web, running.http[0].port());
    let reply = common::send(at, None, "web.example", "GET", "/", &[], "").await;
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    let reply = common::send(at, None, "other.example", "GET", "/", &[], "").await;
    assert_eq!(reply.body["reason"], "dns-host-mismatch");

    // TLS naming another host in the SNI: closed after the ClientHello, with both names logged.
    let at = SocketAddr::new(web, running.https[0].port());
    tls_closed(at, Some("other.example")).await;
    let log = std::fs::read_to_string(dir.path().join("requests.jsonl")).unwrap();
    let record = log
        .lines()
        .find(|l| l.contains("\"sni\":\"other.example\""))
        .unwrap_or_else(|| panic!("no record of the mismatch:\n{log}"));
    assert!(record.contains("\"kind\":\"blocked\""), "{record}");
    assert!(record.contains("\"host\":\"web.example\""), "{record}");
    assert!(
        record.contains("\"reason\":\"dns-host-mismatch\""),
        "{record}"
    );

    // TLS without SNI: no certificate to answer with, so closed too.
    tls_closed(at, None).await;
    let log = std::fs::read_to_string(dir.path().join("requests.jsonl")).unwrap();
    let record = log
        .lines()
        .find(|l| l.contains("\"reason\":\"no-sni\""))
        .unwrap_or_else(|| panic!("no record of the missing SNI:\n{log}"));
    assert!(record.contains("\"kind\":\"blocked\""), "{record}");
    assert!(record.contains("\"host\":\"web.example\""), "{record}");

    // An address of the range that was never given out.
    let unknown = SocketAddr::new("127.100.200.200".parse().unwrap(), running.http[0].port());
    let reply = common::send(unknown, None, "web.example", "GET", "/", &[], "").await;
    assert_eq!(reply.body["reason"], "direct-ip");

    let log = std::fs::read_to_string(dir.path().join("requests.jsonl")).unwrap();
    assert!(log.contains("\"event\":\"dns\""));
    assert!(log.contains("\"kind\":\"tunnel\""));
}

/// Queries from sources that are no client are logged at most at one client's query rate.
#[tokio::test]
async fn limits_logs_of_unknown_sources() {
    let dir = tempfile::tempdir().unwrap();
    let settings = common::settings(
        dir.path(),
        CONFIG,
        r#"
mode = "static"
[listen]
http = ["127.0.0.1:0"]
interception = "none"
[dns]
mode = "fake-ip"
listen = ["127.0.0.1:0"]
range = "127.100.0.0/16"
rate_per_client = 2.0
[admin]
socket = "{dir}/admin.sock"
[log]
file = "{dir}/requests.jsonl"
"#,
    );
    let running = server::start(settings).await.unwrap();
    let dns = running.dns[0];
    // 127.0.0.2 and 127.0.0.3 are no clients; they share one limit.
    let socket = tokio::net::UdpSocket::bind("127.0.0.2:0").await.unwrap();
    let other = tokio::net::UdpSocket::bind("127.0.0.3:0").await.unwrap();
    let mut query = Message::new(7, MessageType::Query, OpCode::Query);
    query.queries.push(Query::query(
        Name::from_ascii("web.example.").unwrap(),
        RecordType::A,
    ));
    let query = query.to_vec().unwrap();
    for _ in 0..50 {
        socket.send_to(&query, dns).await.unwrap();
        other.send_to(&query, dns).await.unwrap();
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let log = std::fs::read_to_string(dir.path().join("requests.jsonl")).unwrap_or_default();
    let refused = log.lines().filter(|l| l.contains("\"refused\"")).count();
    // The burst is twice the rate.
    assert!(
        (1..=5).contains(&refused),
        "{refused} refused queries logged"
    );
}
