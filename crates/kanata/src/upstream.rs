//! Connecting to upstreams.
//!
//! Names are resolved by the proxy, every address is checked, and the connection goes to the
//! checked address (it is never resolved again). Internal addresses (loopback, link-local,
//! private, the proxy's own and the `fake-ip` range) are refused unless allowed. Upstream
//! connections are never shared between clients: they are pooled per downstream connection.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use ipnet::IpNet;
use rustls::ClientConfig;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::settings::Settings;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type Body = BoxBody<Bytes, BoxError>;

#[derive(Debug, thiserror::Error)]
pub enum UpstreamError {
    #[error("{0} is an internal address")]
    Private(IpAddr),
    #[error("cannot resolve {0}")]
    Resolve(String),
    #[error("cannot connect: {0}")]
    Connect(String),
    #[error("TLS: {0}")]
    Tls(String),
    #[error("HTTP: {0}")]
    Http(String),
    #[error("timed out")]
    Timeout,
}

/// What kind of internal address an address is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressClass {
    Public,
    /// RFC 1918, ULA, shared address space: allowed by `allow_private` rules.
    Private,
    /// Loopback, link-local, unspecified, the proxy's own, reserved: allowed only by
    /// `allow_private` rules and ranges listed in the settings.
    Special,
    /// The `fake-ip` range: never.
    Forbidden,
}

pub struct AddressPolicy {
    allow: Vec<IpNet>,
    own: Vec<IpAddr>,
    fake: Vec<IpNet>,
}

/// The IPv4 address an IPv6 address stands for, when it embeds one.
fn embedded_v4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return Some(v4);
    }
    let s = v6.segments();
    let o = v6.octets();
    let last = Ipv4Addr::new(o[12], o[13], o[14], o[15]);
    // NAT64: the well-known prefix 64:ff9b::/96 and local-use 64:ff9b:1::/48 (as a /96).
    if s[0] == 0x64 && s[1] == 0xff9b && (s[2..6] == [0, 0, 0, 0] || s[2] == 1) {
        return Some(last);
    }
    // 6to4: 2002:AABB:CCDD::/48 carries AA.BB.CC.DD.
    if s[0] == 0x2002 {
        return Some(Ipv4Addr::new(o[2], o[3], o[4], o[5]));
    }
    // IPv4-compatible (deprecated) ::a.b.c.d.
    if s[..6] == [0, 0, 0, 0, 0, 0] && !v6.is_loopback() && !v6.is_unspecified() {
        return Some(last);
    }
    None
}

/// Internal ranges, checked in order (the first match decides).
static RANGES: std::sync::LazyLock<Vec<(IpNet, AddressClass)>> = std::sync::LazyLock::new(|| {
    use AddressClass::{Private, Special};
    [
        // Metadata endpoints inside otherwise private ranges.
        ("100.100.100.200/32", Special),
        ("fd00:ec2::/32", Special),
        ("0.0.0.0/8", Special),
        ("127.0.0.0/8", Special),
        ("169.254.0.0/16", Special),
        ("192.0.0.0/24", Special),
        ("192.0.2.0/24", Special),
        ("198.18.0.0/15", Special),
        ("198.51.100.0/24", Special),
        ("203.0.113.0/24", Special),
        ("224.0.0.0/3", Special),
        ("10.0.0.0/8", Private),
        ("172.16.0.0/12", Private),
        ("192.168.0.0/16", Private),
        ("100.64.0.0/10", Private),
        ("::/128", Special),
        ("::1/128", Special),
        ("100::/64", Special),
        ("2001::/32", Special),
        ("2001:db8::/32", Special),
        ("fe80::/10", Special),
        ("fec0::/10", Special),
        ("ff00::/8", Special),
        ("fc00::/7", Private),
    ]
    .into_iter()
    .map(|(net, class)| (net.parse().expect("range"), class))
    .collect()
});

impl AddressPolicy {
    pub fn new(settings: &Settings) -> Self {
        let mut fake = vec![settings.dns.range];
        fake.extend(settings.dns.range6);
        Self {
            allow: settings.private.allow.clone(),
            own: own_addresses(),
            fake,
        }
    }

    pub fn classify(&self, ip: IpAddr) -> AddressClass {
        let ip = match ip {
            IpAddr::V6(v6) => embedded_v4(v6).map(IpAddr::V4).unwrap_or(ip),
            v4 => v4,
        };
        if self.fake.iter().any(|n| n.contains(&ip)) {
            return AddressClass::Forbidden;
        }
        if self.own.contains(&ip) {
            return AddressClass::Special;
        }
        RANGES
            .iter()
            .find(|(net, _)| net.contains(&ip))
            .map_or(AddressClass::Public, |(_, class)| *class)
    }

    /// Whether the address may be connected to.
    pub fn allowed(&self, ip: IpAddr, allow_private: bool) -> bool {
        match self.classify(ip) {
            AddressClass::Public => true,
            AddressClass::Private => allow_private,
            AddressClass::Special => allow_private && self.allow.iter().any(|n| n.contains(&ip)),
            AddressClass::Forbidden => false,
        }
    }
}

/// The addresses of the proxy host's interfaces.
fn own_addresses() -> Vec<IpAddr> {
    let Ok(addrs) = nix::ifaddrs::getifaddrs() else {
        return vec![];
    };
    addrs
        .filter_map(|ifa| {
            let addr = ifa.address?;
            if let Some(v4) = addr.as_sockaddr_in() {
                Some(IpAddr::V4(v4.ip()))
            } else {
                addr.as_sockaddr_in6().map(|v6| IpAddr::V6(v6.ip()))
            }
        })
        .collect()
}

pub struct Upstream {
    pub addresses: AddressPolicy,
    tls_auto: Arc<ClientConfig>,
    tls_h1: Arc<ClientConfig>,
    connect_timeout: Duration,
    proxy: Option<String>,
    connect_to: Vec<((String, u16), SocketAddr)>,
}

/// A connection to an upstream: plain or TLS.
pub enum Stream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl Stream {
    pub fn alpn_h2(&self) -> bool {
        match self {
            Self::Plain(_) => false,
            Self::Tls(t) => t.get_ref().1.alpn_protocol() == Some(b"h2"),
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => std::pin::Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => std::pin::Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => std::pin::Pin::new(s).poll_flush(cx),
            Self::Tls(s) => std::pin::Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => std::pin::Pin::new(s).poll_shutdown(cx),
        }
    }
}

fn tls_config(roots: &rustls::RootCertStore, alpn: &[&[u8]]) -> Arc<ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Arc::new(config)
}

impl Upstream {
    pub fn new(settings: &Settings) -> anyhow::Result<Self> {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for path in &settings.upstream.ca {
            for cert in CertificateDer::pem_file_iter(path)
                .map_err(|e| anyhow::anyhow!("read {}: {e}", path.display()))?
            {
                roots
                    .add(cert.map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?)
                    .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
            }
        }
        if let Some(proxy) = &settings.upstream.proxy
            && !proxy.starts_with("http://")
        {
            anyhow::bail!("upstream.proxy must be http://host:port");
        }
        let mut connect_to = Vec::new();
        for entry in &settings.upstream.connect_to {
            let parsed = entry.split_once('=').and_then(|(from, to)| {
                let (host, port) = from.rsplit_once(':')?;
                Some((
                    (host.to_ascii_lowercase(), port.parse().ok()?),
                    to.parse().ok()?,
                ))
            });
            connect_to.push(parsed.ok_or_else(|| {
                anyhow::anyhow!("upstream.connect_to {entry:?} must be host:port=ip:port")
            })?);
        }
        Ok(Self {
            connect_to,
            addresses: AddressPolicy::new(settings),
            tls_auto: tls_config(&roots, &[b"h2", b"http/1.1"]),
            tls_h1: tls_config(&roots, &[b"http/1.1"]),
            connect_timeout: settings.limits.connect_timeout.0,
            proxy: settings.upstream.proxy.clone(),
        })
    }

    /// Resolves `host`, checks the addresses and connects to the first allowed one.
    pub async fn connect_tcp(
        &self,
        host: &str,
        port: u16,
        allow_private: bool,
    ) -> Result<TcpStream, UpstreamError> {
        let mapped = self
            .connect_to
            .iter()
            .find(|((h, p), _)| h == host && *p == port)
            .map(|(_, to)| *to);
        let addrs: Vec<SocketAddr> = match host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
        {
            _ if mapped.is_some() => mapped.into_iter().collect(),
            Ok(ip) => vec![SocketAddr::new(ip, port)],
            Err(_) => {
                tokio::time::timeout(self.connect_timeout, tokio::net::lookup_host((host, port)))
                    .await
                    .map_err(|_| UpstreamError::Resolve(host.to_string()))?
                    .map_err(|_| UpstreamError::Resolve(host.to_string()))?
                    .collect()
            }
        };
        if addrs.is_empty() {
            return Err(UpstreamError::Resolve(host.to_string()));
        }
        let allowed: Vec<SocketAddr> = addrs
            .iter()
            .copied()
            .filter(|a| self.addresses.allowed(a.ip(), allow_private))
            .collect();
        if allowed.is_empty() {
            return Err(UpstreamError::Private(addrs[0].ip()));
        }
        let mut last = None;
        for addr in allowed {
            let attempt = async {
                match &self.proxy {
                    None => TcpStream::connect(addr).await,
                    Some(proxy) => connect_via_proxy(proxy, addr).await,
                }
            };
            match tokio::time::timeout(self.connect_timeout, attempt).await {
                Ok(Ok(stream)) => {
                    let _ = stream.set_nodelay(true);
                    return Ok(stream);
                }
                Ok(Err(e)) => last = Some(e.to_string()),
                Err(_) => last = Some("timed out".into()),
            }
        }
        Err(UpstreamError::Connect(last.unwrap_or_default()))
    }

    /// Connects and, for `tls`, completes the TLS handshake with `host` as the server name.
    pub async fn connect(
        &self,
        host: &str,
        port: u16,
        tls: bool,
        allow_private: bool,
        h1_only: bool,
    ) -> Result<Stream, UpstreamError> {
        let tcp = self.connect_tcp(host, port, allow_private).await?;
        if !tls {
            return Ok(Stream::Plain(tcp));
        }
        let config = if h1_only {
            &self.tls_h1
        } else {
            &self.tls_auto
        };
        let name = ServerName::try_from(
            host.trim_start_matches('[')
                .trim_end_matches(']')
                .to_string(),
        )
        .map_err(|e| UpstreamError::Tls(e.to_string()))?;
        let stream = tokio::time::timeout(
            self.connect_timeout,
            TlsConnector::from(config.clone()).connect(name, tcp),
        )
        .await
        .map_err(|_| UpstreamError::Tls("handshake timed out".into()))?
        .map_err(|e| UpstreamError::Tls(e.to_string()))?;
        Ok(Stream::Tls(Box::new(stream)))
    }
}

/// Asks an HTTP proxy to connect to an address with `CONNECT`.
async fn connect_via_proxy(proxy: &str, addr: SocketAddr) -> std::io::Result<TcpStream> {
    let proxy_addr = proxy.trim_start_matches("http://").trim_end_matches('/');
    let mut stream = TcpStream::connect(proxy_addr).await?;
    let target = addr.to_string();
    stream
        .write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
        .await?;
    let mut buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    // Read the response head byte by byte so that nothing after it is consumed.
    while !buf.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).await? == 0 || buf.len() > 8192 {
            return Err(std::io::Error::other(
                "the upstream proxy closed the connection",
            ));
        }
        buf.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&buf);
    let ok = head
        .split_whitespace()
        .nth(1)
        .is_some_and(|code| code.starts_with('2'));
    if !ok {
        return Err(std::io::Error::other(format!(
            "the upstream proxy refused: {}",
            head.lines().next().unwrap_or_default()
        )));
    }
    Ok(stream)
}

/// A sender for requests on one upstream connection.
pub enum Sender {
    H1(http1::SendRequest<Body>),
    H2(http2::SendRequest<Body>),
}

#[derive(Clone, PartialEq, Eq)]
struct PoolKey {
    host: String,
    port: u16,
    tls: bool,
    allow_private: bool,
}

/// Upstream connections of one downstream connection. HTTP/1.1 connections are taken out while
/// in use; HTTP/2 connections are shared.
#[derive(Default)]
pub struct Pool {
    idle: Mutex<Vec<(PoolKey, Sender)>>,
}

impl Pool {
    fn take(&self, key: &PoolKey) -> Option<Sender> {
        let mut idle = self.idle.lock().expect("lock");
        idle.retain(|(_, s)| match s {
            Sender::H1(s) => !s.is_closed(),
            Sender::H2(s) => !s.is_closed(),
        });
        let index = idle.iter().position(|(k, s)| {
            k == key
                && match s {
                    Sender::H1(s) => s.is_ready(),
                    Sender::H2(s) => s.is_ready(),
                }
        })?;
        match &idle[index].1 {
            Sender::H2(s) => Some(Sender::H2(s.clone())),
            Sender::H1(_) => Some(idle.swap_remove(index).1),
        }
    }

    fn put(&self, key: PoolKey, sender: Sender) {
        let mut idle = self.idle.lock().expect("lock");
        if let Sender::H2(_) = sender
            && idle
                .iter()
                .any(|(k, s)| *k == key && matches!(s, Sender::H2(_)))
        {
            return;
        }
        if idle.len() < 32 {
            idle.push((key, sender));
        }
    }

    /// Sends a request upstream. `upgrade` uses a fresh HTTP/1.1 connection that the upgrade
    /// takes over.
    #[allow(clippy::too_many_arguments)]
    pub async fn send(
        &self,
        upstream: &Upstream,
        host: &str,
        port: u16,
        tls: bool,
        allow_private: bool,
        upgrade: bool,
        mut request: http::Request<Body>,
    ) -> Result<http::Response<hyper::body::Incoming>, UpstreamError> {
        let key = PoolKey {
            host: host.to_string(),
            port,
            tls,
            allow_private,
        };
        let sender = match (!upgrade).then(|| self.take(&key)).flatten() {
            Some(s) => s,
            None => {
                let stream = upstream
                    .connect(host, port, tls, allow_private, upgrade)
                    .await?;
                if stream.alpn_h2() {
                    let (sender, conn) = http2::Builder::new(TokioExecutor::new())
                        .handshake(TokioIo::new(stream))
                        .await
                        .map_err(|e| UpstreamError::Http(e.to_string()))?;
                    tokio::spawn(async move {
                        let _ = conn.await;
                    });
                    Sender::H2(sender)
                } else {
                    let (sender, conn) = http1::Builder::new()
                        .handshake(TokioIo::new(stream))
                        .await
                        .map_err(|e| UpstreamError::Http(e.to_string()))?;
                    tokio::spawn(async move {
                        let _ = conn.with_upgrades().await;
                    });
                    Sender::H1(sender)
                }
            }
        };
        let pq = request
            .uri()
            .path_and_query()
            .map_or("/", |p| p.as_str())
            .to_string();
        match sender {
            Sender::H2(mut s) => {
                // HTTP/2 takes the authority from the URI.
                let authority = if (tls && port == 443) || (!tls && port == 80) {
                    host.to_string()
                } else {
                    format!("{host}:{port}")
                };
                let scheme = if tls { "https" } else { "http" };
                *request.uri_mut() = format!("{scheme}://{authority}{pq}")
                    .parse()
                    .map_err(|e: http::uri::InvalidUri| UpstreamError::Http(e.to_string()))?;
                request.headers_mut().remove(http::header::HOST);
                *request.version_mut() = http::Version::HTTP_2;
                let response = s.send_request(request).await;
                self.put(key, Sender::H2(s));
                response.map_err(|e| UpstreamError::Http(e.to_string()))
            }
            Sender::H1(mut s) => {
                *request.uri_mut() = pq
                    .parse()
                    .map_err(|e: http::uri::InvalidUri| UpstreamError::Http(e.to_string()))?;
                *request.version_mut() = http::Version::HTTP_11;
                let response = s.send_request(request).await;
                if !upgrade {
                    self.put(key, Sender::H1(s));
                }
                response.map_err(|e| UpstreamError::Http(e.to_string()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(allow: &[&str]) -> AddressPolicy {
        AddressPolicy {
            allow: allow.iter().map(|a| a.parse().unwrap()).collect(),
            own: vec!["192.0.2.10".parse().unwrap()],
            fake: vec!["198.18.0.0/15".parse().unwrap()],
        }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn classifies_addresses() {
        let p = policy(&[]);
        assert_eq!(p.classify(ip("8.8.8.8")), AddressClass::Public);
        assert_eq!(p.classify(ip("10.1.2.3")), AddressClass::Private);
        assert_eq!(p.classify(ip("100.64.0.1")), AddressClass::Private);
        assert_eq!(p.classify(ip("fd00::1")), AddressClass::Private);
        assert_eq!(p.classify(ip("169.254.169.254")), AddressClass::Special);
        assert_eq!(p.classify(ip("127.0.0.1")), AddressClass::Special);
        assert_eq!(p.classify(ip("0.1.2.3")), AddressClass::Special);
        assert_eq!(p.classify(ip("fe80::1")), AddressClass::Special);
        assert_eq!(p.classify(ip("192.0.2.10")), AddressClass::Special);
        assert_eq!(p.classify(ip("198.18.0.5")), AddressClass::Forbidden);
        // Embedded IPv4 is checked as IPv4.
        assert_eq!(
            p.classify(ip("::ffff:169.254.169.254")),
            AddressClass::Special
        );
        assert_eq!(p.classify(ip("64:ff9b::a9fe:a9fe")), AddressClass::Special);
        assert_eq!(p.classify(ip("64:ff9b::808:808")), AddressClass::Public);
        // Metadata endpoints are never merely private.
        assert_eq!(p.classify(ip("fd00:ec2::254")), AddressClass::Special);
        assert_eq!(p.classify(ip("100.100.100.200")), AddressClass::Special);
        assert_eq!(p.classify(ip("fd12::1")), AddressClass::Private);
        // Other ways of embedding IPv4.
        assert_eq!(
            p.classify(ip("64:ff9b:1::a9fe:a9fe")),
            AddressClass::Special
        );
        assert_eq!(p.classify(ip("2002:a9fe:a9fe::1")), AddressClass::Special);
        assert_eq!(p.classify(ip("2002:0a00:0001::1")), AddressClass::Private);
        assert_eq!(p.classify(ip("2002:0808:0808::1")), AddressClass::Public);
        assert_eq!(p.classify(ip("::a9fe:a9fe")), AddressClass::Special);
        assert_eq!(p.classify(ip("2001:0:4136:e378::1")), AddressClass::Special);
        // Reserved IPv4 ranges.
        assert_eq!(p.classify(ip("192.0.0.170")), AddressClass::Special);
        assert_eq!(p.classify(ip("203.0.113.9")), AddressClass::Special);
        assert_eq!(p.classify(ip("2606:4700::1111")), AddressClass::Public);
    }

    #[test]
    fn allows_by_rule_and_settings() {
        let p = policy(&["169.254.170.2/32"]);
        assert!(p.allowed(ip("8.8.8.8"), false));
        assert!(!p.allowed(ip("10.0.0.1"), false));
        assert!(p.allowed(ip("10.0.0.1"), true));
        assert!(!p.allowed(ip("169.254.169.254"), true));
        assert!(p.allowed(ip("169.254.170.2"), true));
        assert!(!p.allowed(ip("169.254.170.2"), false));
        assert!(!p.allowed(ip("198.18.0.1"), true));
    }
}
