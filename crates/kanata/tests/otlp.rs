//! Log records exported to an OpenTelemetry collector (`[log.otlp]`), over gRPC and
//! HTTP/protobuf, against collectors in the test.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use kanata::cli::AdminClient;
use kanata::server;
use opentelemetry_proto::tonic::collector::logs::v1::logs_service_server::{
    LogsService, LogsServiceServer,
};
use opentelemetry_proto::tonic::collector::logs::v1::{
    ExportLogsServiceRequest, ExportLogsServiceResponse,
};
use opentelemetry_proto::tonic::common::v1::{AnyValue, any_value};
use opentelemetry_proto::tonic::logs::v1::LogRecord;

const CONFIG: &str = r#"
api_version = "v1"

[rulesets.r]
[[rulesets.r.allow]]
hosts = ["localhost"]
allow_private = true
log_body = true
[[rulesets.r.deny]]
hosts = ["localhost"]
paths = ["/denied"]

[profiles.p]
rulesets = ["r"]

[[clients]]
name = "me"
source = "127.0.0.1/32"
profile = "p"
"#;

/// What a collector received: the requests' resources' `service.name`, the records, and the
/// `authorization` header of the last export.
#[derive(Default, Clone)]
struct Received {
    services: Arc<Mutex<Vec<String>>>,
    records: Arc<Mutex<Vec<LogRecord>>>,
    authorization: Arc<Mutex<Option<String>>>,
}

impl Received {
    fn take(&self, request: ExportLogsServiceRequest, authorization: Option<String>) {
        *self.authorization.lock().unwrap() = authorization;
        for rl in request.resource_logs {
            if let Some(resource) = rl.resource {
                for kv in resource.attributes {
                    if kv.key == "service.name" {
                        self.services.lock().unwrap().push(text(kv.value.as_ref()));
                    }
                }
            }
            for sl in rl.scope_logs {
                self.records.lock().unwrap().extend(sl.log_records);
            }
        }
    }

    /// Waits for a record whose `kanata.path` is `path`.
    async fn record(&self, path: &str) -> LogRecord {
        for _ in 0..100 {
            if let Some(r) = self
                .records
                .lock()
                .unwrap()
                .iter()
                .find(|r| attribute(r, "kanata.path").as_deref() == Some(path))
            {
                return r.clone();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("no record for {path}");
    }
}

fn text(value: Option<&AnyValue>) -> String {
    match value.and_then(|v| v.value.as_ref()) {
        Some(any_value::Value::StringValue(s)) => s.clone(),
        Some(any_value::Value::IntValue(i)) => i.to_string(),
        other => format!("{other:?}"),
    }
}

fn attribute(record: &LogRecord, key: &str) -> Option<String> {
    record
        .attributes
        .iter()
        .find(|a| a.key == key)
        .map(|a| text(a.value.as_ref()))
}

#[tonic::async_trait]
impl LogsService for Received {
    async fn export(
        &self,
        request: tonic::Request<ExportLogsServiceRequest>,
    ) -> Result<tonic::Response<ExportLogsServiceResponse>, tonic::Status> {
        let authorization = request
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        self.take(request.into_inner(), authorization);
        Ok(tonic::Response::new(ExportLogsServiceResponse::default()))
    }
}

/// A self-signed certificate for `localhost`: (certificate PEM, key PEM).
fn localhost_cert() -> (String, String) {
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    (cert.pem(), key.serialize_pem())
}

async fn grpc_collector(received: Received) -> std::net::SocketAddr {
    grpc_collector_tls(received, None).await
}

async fn grpc_collector_tls(
    received: Received,
    tls: Option<(String, String)>,
) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let service = LogsServiceServer::new(received);
    match tls.map(|(cert, key)| acceptor(&cert, &key, vec![b"h2".to_vec()])) {
        None => {
            let incoming = futures_util::stream::unfold(listener, |l| async move {
                let r = l.accept().await.map(|(s, _)| s);
                Some((r, l))
            });
            tokio::spawn(
                tonic::transport::Server::builder()
                    .add_service(service)
                    .serve_with_incoming(incoming),
            );
        }
        // TLS with an explicit provider, so that the proxy's own choice is what is tested.
        Some(acceptor) => {
            let incoming =
                futures_util::stream::unfold((listener, acceptor), |(l, acceptor)| async move {
                    let r = match l.accept().await {
                        Ok((s, _)) => acceptor.accept(s).await,
                        Err(e) => Err(e),
                    };
                    Some((r, (l, acceptor)))
                });
            tokio::spawn(
                tonic::transport::Server::builder()
                    .add_service(service)
                    .serve_with_incoming(incoming),
            );
        }
    }
    addr
}

/// A TLS acceptor for `cert` with the ring provider.
fn acceptor(cert: &str, key: &str, alpn: Vec<Vec<u8>>) -> tokio_rustls::TlsAcceptor {
    use rustls::pki_types::pem::PemObject as _;
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![rustls::pki_types::CertificateDer::from_pem_slice(cert.as_bytes()).unwrap()],
        rustls::pki_types::PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap(),
    )
    .unwrap();
    config.alpn_protocols = alpn;
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
}

async fn http_collector(received: Received) -> std::net::SocketAddr {
    http_collector_tls(received, None).await
}

async fn http_collector_tls(
    received: Received,
    tls: Option<(String, String)>,
) -> std::net::SocketAddr {
    let acceptor = tls.map(|(cert, key)| acceptor(&cert, &key, vec![b"http/1.1".to_vec()]));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let received = received.clone();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                match acceptor {
                    Some(acceptor) => {
                        if let Ok(stream) = acceptor.accept(stream).await {
                            serve_http(stream, received).await;
                        }
                    }
                    None => serve_http(stream, received).await,
                }
            });
        }
    });
    addr
}

async fn serve_http<S>(stream: S, received: Received)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    use http_body_util::BodyExt as _;
    use prost::Message as _;
    let service = hyper::service::service_fn(move |req: hyper::Request<_>| {
        let received = received.clone();
        async move {
            assert_eq!(req.uri().path(), "/v1/logs");
            assert_eq!(req.headers()["content-type"], "application/x-protobuf");
            let authorization = req
                .headers()
                .get("authorization")
                .map(|v| v.to_str().unwrap().to_string());
            let body: hyper::body::Incoming = req.into_body();
            let bytes = body.collect().await.unwrap().to_bytes();
            received.take(
                ExportLogsServiceRequest::decode(bytes).unwrap(),
                authorization,
            );
            Ok::<_, std::convert::Infallible>(hyper::Response::new(http_body_util::Full::new(
                bytes::Bytes::new(),
            )))
        }
    });
    let _ = hyper::server::conn::http1::Builder::new()
        .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
        .await;
}

struct Env {
    running: server::Running,
    admin: AdminClient,
    _dir: tempfile::TempDir,
}

async fn start(otlp: &str) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let upstream = common::start_upstream(dir.path()).await;
    std::fs::write(dir.path().join("otlp-token"), "Bearer collector-token\n").unwrap();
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
audit = "{{dir}}/audit.jsonl"
[log.otlp]
{otlp}
headers = {{ authorization = {{ file = "{{dir}}/otlp-token" }} }}
service_name = "kanata-test"
"#,
            plain = upstream.plain,
        ),
    );
    let running = server::start(settings).await.unwrap();
    let admin = AdminClient::new(dir.path().join("admin.sock"));
    Env {
        running,
        admin,
        _dir: dir,
    }
}

impl Env {
    async fn send(&self, path: &str, body: &str) -> common::Reply {
        common::send(
            self.running.http[0],
            None,
            "localhost",
            "POST",
            path,
            &[],
            body,
        )
        .await
    }

    async fn metric(&self, name: &str) -> u64 {
        let reply = self.admin.get("/metrics").await.unwrap();
        let text = reply.body.as_str().unwrap_or_default().to_string();
        text.lines()
            .find_map(|l| l.strip_prefix(&format!("{name} ")))
            .unwrap_or_else(|| panic!("no {name} in {text}"))
            .parse()
            .unwrap()
    }
}

async fn exports(env: &Env, received: &Received) {
    assert_eq!(env.send("/allowed", "hello").await.status, 200);
    assert_eq!(env.send("/denied", "").await.status, 403);
    let allowed = received.record("/allowed").await;
    assert_eq!(text(allowed.body.as_ref()), "request");
    assert_eq!(allowed.severity_text, "INFO");
    assert_eq!(
        attribute(&allowed, "kanata.host").as_deref(),
        Some("localhost")
    );
    assert_eq!(
        attribute(&allowed, "server.address").as_deref(),
        Some("localhost")
    );
    assert_eq!(attribute(&allowed, "kanata.client").as_deref(), Some("me"));
    // Captured bodies are exported like the log file has them.
    let body = attribute(&allowed, "kanata.body").unwrap();
    assert!(body.contains("hello"), "{body}");
    let denied = received.record("/denied").await;
    assert_eq!(denied.severity_text, "WARN");
    assert_eq!(
        attribute(&denied, "kanata.reason").as_deref(),
        Some("path-denied")
    );
    assert!(
        received
            .services
            .lock()
            .unwrap()
            .iter()
            .all(|s| s == "kanata-test")
    );
    assert_eq!(
        received.authorization.lock().unwrap().as_deref(),
        Some("Bearer collector-token")
    );
    // Counted once the collector has answered.
    let mut exported = 0;
    for _ in 0..100 {
        exported = env.metric("kanata_otlp_exported_total").await;
        if exported >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(exported >= 2, "{exported}");
    assert_eq!(env.metric("kanata_otlp_failed_total").await, 0);
}

#[tokio::test]
async fn exports_over_grpc() {
    let received = Received::default();
    let addr = grpc_collector(received.clone()).await;
    let env = start(&format!("endpoint = \"http://{addr}\"")).await;
    exports(&env, &received).await;
}

#[tokio::test]
async fn exports_over_http() {
    let received = Received::default();
    let addr = http_collector(received.clone()).await;
    let env = start(&format!(
        "endpoint = \"http://{addr}\"\nprotocol = \"http/protobuf\""
    ))
    .await;
    exports(&env, &received).await;
}

/// A collector that cannot be reached costs only the export: requests go on, failures are
/// counted.
#[tokio::test]
async fn counts_failed_exports() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let env = start(&format!(
        "endpoint = \"http://{addr}\"\nprotocol = \"http/protobuf\""
    ))
    .await;
    assert_eq!(env.send("/allowed", "").await.status, 200);
    for _ in 0..100 {
        if env.metric("kanata_otlp_failed_total").await > 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("no failed export counted");
}

/// An `https://` collector with a certificate from `ca`, over both protocols.
#[tokio::test]
async fn exports_over_tls() {
    let (cert, key) = localhost_cert();
    let dir = tempfile::tempdir().unwrap();
    let ca = dir.path().join("collector.pem");
    std::fs::write(&ca, &cert).unwrap();
    let received = Received::default();
    let addr = grpc_collector_tls(received.clone(), Some((cert.clone(), key.clone()))).await;
    let env = start(&format!(
        "endpoint = \"https://localhost:{}\"\nca = \"{}\"",
        addr.port(),
        ca.display()
    ))
    .await;
    exports(&env, &received).await;

    let received = Received::default();
    let addr = http_collector_tls(received.clone(), Some((cert, key))).await;
    let env = start(&format!(
        "endpoint = \"https://localhost:{}\"\nprotocol = \"http/protobuf\"\nca = \"{}\"",
        addr.port(),
        ca.display()
    ))
    .await;
    exports(&env, &received).await;
}

/// A collector that does not answer holds the export; records beyond the queue are dropped and
/// counted, and requests are not held up.
#[tokio::test]
async fn drops_records_beyond_the_queue() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });
    let env = start(&format!(
        "endpoint = \"http://{addr}\"\nprotocol = \"http/protobuf\"\nqueue = 1"
    ))
    .await;
    assert_eq!(env.send("/allowed", "").await.status, 200);
    // Once the first batch is being sent, nothing takes records off the queue.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    for _ in 0..4 {
        assert_eq!(env.send("/allowed", "").await.status, 200);
    }
    assert!(env.metric("kanata_otlp_dropped_total").await > 0);
}
