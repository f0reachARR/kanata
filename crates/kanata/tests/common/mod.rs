//! A test upstream server and a client that talks to the proxy.

#![allow(dead_code)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};

/// The bodies the test token endpoint (`/oauth/token`) received, in this process.
pub static TOKEN_HITS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// An upstream that echoes what it received as JSON.
pub struct Upstream {
    pub plain: SocketAddr,
    pub tls: SocketAddr,
    pub cert: PathBuf,
}

type Out = http_body_util::combinators::BoxBody<Bytes, std::convert::Infallible>;

fn full(bytes: impl Into<Bytes>) -> Out {
    Full::new(bytes.into()).boxed()
}

async fn echo(mut req: Request<Incoming>) -> Result<Response<Out>, std::convert::Infallible> {
    if req.uri().path() == "/slow" {
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    }
    // Answers before reading the body (like a streaming server).
    if req.uri().path() == "/early" {
        return Ok(Response::new(full(Bytes::from_static(b"\"early\""))));
    }
    // A response body that streams six chunks, one per second.
    if req.uri().path() == "/drip" {
        let chunks = futures_util::stream::unfold(0u8, |i| async move {
            if i == 6 {
                return None;
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            Some((
                Ok::<_, std::convert::Infallible>(hyper::body::Frame::data(Bytes::from_static(
                    b"drip ",
                ))),
                i + 1,
            ))
        });
        return Ok(Response::new(
            http_body_util::StreamBody::new(chunks).boxed(),
        ));
    }
    // An upgrade echoes raw bytes back.
    if let Some(proto) = req.headers().get("upgrade").cloned() {
        let upgrade = hyper::upgrade::on(&mut req);
        tokio::spawn(async move {
            if let Ok(io) = upgrade.await {
                let mut io = TokioIo::new(io);
                let (mut r, mut w) = tokio::io::split(&mut io);
                let _ = tokio::io::copy(&mut r, &mut w).await;
            }
        });
        return Ok(Response::builder()
            .status(101)
            .header("connection", "upgrade")
            .header("upgrade", proto)
            .body(full(Bytes::new()))
            .unwrap());
    }
    // A token endpoint: new tokens on every call (rotation), and what it received.
    if req.uri().path() == "/oauth/token" {
        static ISSUED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = ISSUED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let body = req
            .into_body()
            .collect()
            .await
            .map(|c| c.to_bytes())
            .unwrap_or_default();
        let text = String::from_utf8_lossy(&body).to_string();
        TOKEN_HITS.lock().unwrap().push(text.clone());
        // Claims a compressed body when asked to (a server that ignores accept-encoding).
        let encoding = if text.contains("compress") {
            "gzip"
        } else {
            "identity"
        };
        return Ok(Response::builder()
            .header("content-type", "application/json")
            .header("content-encoding", encoding)
            .body(full(
                serde_json::json!({
                    "access_token": format!("real-access-{n}"),
                    "refresh_token": format!("real-refresh-{n}"),
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "received": String::from_utf8_lossy(&body),
                })
                .to_string(),
            ))
            .unwrap());
    }
    let method = req.method().to_string();
    let uri = req.uri().to_string();
    let path = req.uri().path().to_string();
    let headers: serde_json::Map<String, serde_json::Value> = req
        .headers()
        .iter()
        .map(|(n, v)| (n.to_string(), String::from_utf8_lossy(v.as_bytes()).into()))
        .collect();
    let collected = req.into_body().collect().await.ok();
    let trailers: serde_json::Map<String, serde_json::Value> = collected
        .as_ref()
        .and_then(|c| c.trailers())
        .map(|t| {
            t.iter()
                .map(|(n, v)| (n.to_string(), String::from_utf8_lossy(v.as_bytes()).into()))
                .collect()
        })
        .unwrap_or_default();
    let body = collected.map(|c| c.to_bytes()).unwrap_or_default();
    let mut response = Response::new(full(Bytes::from(
        serde_json::json!({
            "method": method,
            "uri": uri,
            "headers": headers,
            "body": String::from_utf8_lossy(&body),
            "trailers": trailers,
        })
        .to_string(),
    )));
    if let Some(code) = path.strip_prefix("/status/") {
        *response.status_mut() = code.parse().unwrap();
    }
    if path == "/redirect"
        && let Some(v) = headers.get("x-api-key").and_then(|v| v.as_str())
    {
        response.headers_mut().insert(
            "location",
            format!("https://localhost/next?key={v}").parse().unwrap(),
        );
    }
    Ok(response)
}

pub async fn start_upstream(dir: &Path) -> Upstream {
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let cert_path = dir.join("upstream.pem");
    std::fs::write(&cert_path, cert.pem()).unwrap();

    let plain = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let plain_addr = plain.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = plain.accept().await.unwrap();
            tokio::spawn(async move {
                let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    .serve_connection_with_upgrades(
                        TokioIo::new(stream),
                        hyper::service::service_fn(echo),
                    )
                    .await;
            });
        }
    });

    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from(cert.der().to_vec())],
        PrivateKeyDer::from_pem_slice(key.serialize_pem().as_bytes()).unwrap(),
    )
    .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let tls = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = tls.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = tls.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(stream) = acceptor.accept(stream).await else {
                    return;
                };
                let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), hyper::service::service_fn(echo))
                    .await;
            });
        }
    });
    Upstream {
        plain: plain_addr,
        tls: tls_addr,
        cert: cert_path,
    }
}

pub struct Reply {
    pub status: u16,
    pub headers: http::HeaderMap,
    pub body: serde_json::Value,
}

/// Sends one request to the proxy. With `ca`, the connection is TLS with `host` as SNI.
pub async fn send(
    proxy: SocketAddr,
    ca: Option<&Path>,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> Reply {
    let body = Full::new(Bytes::from(body.to_string()));
    send_body(proxy, ca, host, method, path, headers, body).await
}

/// [`send`] with any body, for example one of unknown length (sent chunked).
#[allow(dead_code)]
pub async fn send_chunks(
    proxy: SocketAddr,
    ca: Option<&Path>,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    chunks: Vec<String>,
) -> Reply {
    let frames = futures_util::stream::iter(
        chunks
            .into_iter()
            .map(|c| Ok::<_, std::convert::Infallible>(hyper::body::Frame::data(Bytes::from(c)))),
    );
    let body = http_body_util::StreamBody::new(frames);
    send_body(proxy, ca, host, method, path, headers, body).await
}

async fn send_body<B>(
    proxy: SocketAddr,
    ca: Option<&Path>,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: B,
) -> Reply
where
    B: hyper::body::Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let tcp = tokio::net::TcpStream::connect(proxy).await.unwrap();
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("host", host);
    for (n, v) in headers {
        builder = builder.header(*n, *v);
    }
    let request = builder.body(body).unwrap();
    let response = match ca {
        Some(ca) => {
            let mut roots = rustls::RootCertStore::empty();
            for c in CertificateDer::pem_file_iter(ca).unwrap() {
                roots.add(c.unwrap()).unwrap();
            }
            let config = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
            let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
                .connect(ServerName::try_from(host.to_string()).unwrap(), tcp)
                .await
                .unwrap();
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
                .await
                .unwrap();
            tokio::spawn(conn);
            sender.send_request(request).await.unwrap()
        }
        None => {
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                .await
                .unwrap();
            tokio::spawn(conn);
            sender.send_request(request).await.unwrap()
        }
    };
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body =
        serde_json::from_slice(&bytes).unwrap_or_else(|_| String::from_utf8_lossy(&bytes).into());
    Reply {
        status,
        headers,
        body,
    }
}

/// The placeholders the proxy lists to the client at `proxy`'s address.
pub async fn placeholders(proxy: SocketAddr) -> Vec<serde_json::Value> {
    let reply = send(
        proxy,
        None,
        "proxy.internal",
        "GET",
        "/v1/placeholders",
        &[],
        "",
    )
    .await;
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    reply.body["placeholders"].as_array().unwrap().clone()
}

/// The placeholder of `slot` (`<ruleset>.<slot>`).
pub async fn placeholder(proxy: SocketAddr, slot: &str) -> String {
    placeholders(proxy)
        .await
        .iter()
        .find(|p| p["slot"] == slot)
        .unwrap()["placeholder"]
        .as_str()
        .unwrap()
        .to_string()
}

/// Settings with the state in `dir/state` and the configuration file `dir/config.toml`, which
/// gets `config`. `rest` is the remaining settings (top-level keys first, then tables); `{dir}`
/// in it is the directory.
pub fn settings(dir: &Path, config: &str, rest: &str) -> kanata::settings::Settings {
    let dir = dir.display().to_string();
    std::fs::write(format!("{dir}/config.toml"), config).unwrap();
    let text = format!(
        "state_dir = \"{dir}/state\"\nconfig_file = \"{dir}/config.toml\"\n{}",
        rest.replace("{dir}", &dir)
    );
    toml::from_str(&text).unwrap_or_else(|e| panic!("{e}\n{text}"))
}
