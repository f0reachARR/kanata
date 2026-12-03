//! Accepting client connections.
//!
//! For each connection: find the client from the source address, the destination name from
//! `fake-ip`, and the destination port from the interception. Then, before reading anything,
//! relay `tunnel` connections; otherwise read the first bytes. TLS is either relayed without
//! decrypting (`passthrough`, decided by SNI) or decrypted with a certificate for the SNI; plain
//! bytes are read as HTTP. Connections that are refused are still answered over HTTP when
//! possible so that the client sees the reason.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use anyhow::{Context as _, Result};
use bytes::{Buf as _, Bytes};
use hyper_util::rt::{TokioExecutor, TokioIo};
use kanata_policy::ClientMatch;
use kanata_policy::compile::canonical_ip;
use kanata_policy::eval::{BlockReason, Blocked, Connection};
use kanata_policy::host::normalize_host;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

use crate::log::ConnectionRecord;
use crate::settings::Interception;
use crate::state::conns::ConnKind;
use crate::state::{App, now_unix};
use crate::upstream::Pool;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenerKind {
    /// Plain HTTP; the clients' port 80 unless the interception tells otherwise.
    Http,
    /// TLS; the clients' port 443 unless the interception tells otherwise.
    Https,
    /// Any port, from the interception.
    Transparent,
}

/// What is known about a downstream connection; shared by its requests.
pub struct ConnCtx {
    pub app: Arc<App>,
    pub source: IpAddr,
    /// The client at connection time.
    pub client: Option<String>,
    pub port: u16,
    pub tls: bool,
    pub sni: Option<String>,
    /// The name of the destination address (`fake-ip`).
    pub dns_name: Option<String>,
    /// Refused at connection time: every request is answered with this.
    pub blocked: Option<Blocked>,
    /// Accepted while the configuration was not usable: the recovery count then. Once it has
    /// changed, the decisions above are stale and the connection must be closed.
    pub outage: Option<u64>,
    pub pool: Pool,
}

/// Binds a listener; with `TPROXY` the socket is made transparent.
pub async fn bind(addr: SocketAddr, interception: Interception) -> Result<TcpListener> {
    let socket = match addr {
        SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
        SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
    };
    socket.set_reuseaddr(true)?;
    if interception == Interception::Tproxy {
        nix::sys::socket::setsockopt(&socket, nix::sys::socket::sockopt::IpTransparent, &true)
            .context("set IP_TRANSPARENT (needs CAP_NET_ADMIN)")?;
    }
    socket.bind(addr).with_context(|| format!("bind {addr}"))?;
    Ok(socket.listen(1024)?)
}

pub async fn serve(app: Arc<App>, listener: TcpListener, kind: ListenerKind) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let app = app.clone();
                tokio::spawn(async move {
                    if let Err(error) = handle(app, stream, peer, kind).await {
                        tracing::debug!(%peer, "connection ended: {error:#}");
                    }
                });
            }
            Err(error) => {
                tracing::warn!("accept failed: {error}");
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        }
    }
}

/// The original destination of a redirected connection.
fn original_dst(stream: &TcpStream) -> Option<SocketAddr> {
    use nix::sys::socket::{getsockopt, sockopt};
    if let Ok(v4) = getsockopt(stream, sockopt::OriginalDst) {
        let ip = Ipv4Addr::from(u32::from_be(v4.sin_addr.s_addr));
        return Some(SocketAddr::new(IpAddr::V4(ip), u16::from_be(v4.sin_port)));
    }
    if let Ok(v6) = getsockopt(stream, sockopt::Ip6tOriginalDst) {
        let ip = Ipv6Addr::from(v6.sin6_addr.s6_addr);
        return Some(SocketAddr::new(IpAddr::V6(ip), u16::from_be(v6.sin6_port)));
    }
    None
}

async fn handle(
    app: Arc<App>,
    stream: TcpStream,
    peer: SocketAddr,
    kind: ListenerKind,
) -> Result<()> {
    let _ = stream.set_nodelay(true);
    let source = canonical_ip(peer.ip());
    let local = stream.local_addr()?;
    let interception = app.settings.listen.interception;
    let (dst, intercepted) = match interception {
        Interception::Redirect => match original_dst(&stream) {
            Some(d) if d != local => (d, true),
            _ => (local, false),
        },
        Interception::Tproxy => (local, true),
        Interception::None => (local, false),
    };
    let port = match (kind, intercepted) {
        (_, true) | (ListenerKind::Transparent, _) => dst.port(),
        (ListenerKind::Http, false) => 80,
        (ListenerKind::Https, false) => 443,
    };
    let dst_ip = canonical_ip(dst.ip());

    // Read before the state, so that a recovery in between is seen as one.
    let recoveries = app.recoveries();
    let snapshot = app.snapshot();
    let mut blocked = None;
    let mut outage = None;
    if !app.config_ok() {
        blocked = Some(Blocked::new(BlockReason::StoreUnavailable));
        outage = Some(recoveries);
    }
    let matched = snapshot.client_for(source, now_unix());
    let client = matched.name().map(str::to_string);
    let effective = match &matched {
        ClientMatch::Unknown => {
            blocked.get_or_insert(Blocked::new(BlockReason::ClientUnknown));
            None
        }
        ClientMatch::Expired(_) => {
            blocked.get_or_insert(Blocked::new(BlockReason::ClientExpired));
            None
        }
        m => m.effective().cloned(),
    };

    // The destination's name from fake-ip.
    let mut dns_name = None;
    if let (Some(fake), Some(name)) = (&app.fake_ip, &client) {
        if fake.contains(dst_ip) {
            match fake.lookup(name, dst_ip).await {
                Some(n) => dns_name = Some(n),
                None => {
                    blocked.get_or_insert(Blocked::new(BlockReason::DirectIp));
                }
            }
        } else if intercepted {
            // In fake-ip mode clients only learn fake addresses; a real one is a direct connection.
            blocked.get_or_insert(Blocked::new(BlockReason::DirectIp));
        }
    }
    drop(snapshot);

    let record = |kind: &'static str, host: Option<&str>, blocked: &Blocked| ConnectionRecord {
        phase: "open",
        kind,
        client: client.clone(),
        source: source.to_string(),
        generation: app.generation(),
        host: host.map(str::to_string),
        port,
        decision: "blocked".into(),
        reason: Some(blocked.reason.as_str().into()),
        rule: blocked.rule.clone(),
        ..Default::default()
    };

    // A connection-level decision by the fake-ip name, before reading anything.
    if blocked.is_none()
        && let Some(effective) = &effective
    {
        match effective.connection(dns_name.as_deref(), port) {
            Connection::Tunnel(rule) => {
                let host = dns_name.clone().expect("tunnels need a name");
                return relay(
                    app.clone(),
                    stream,
                    Bytes::new(),
                    RelayTarget {
                        client: client.clone(),
                        source,
                        host,
                        port,
                        rule: rule.id.clone(),
                        allow_private: rule.allow_private,
                        kind: "tunnel",
                    },
                )
                .await;
            }
            Connection::Blocked(b) if port != 80 && port != 443 => {
                app.metrics.request("blocked", Some(b.reason.as_str()));
                app.logger
                    .connection(record("blocked", dns_name.as_deref(), &b));
                return Ok(());
            }
            _ => {}
        }
    } else if let Some(b) = &blocked
        && port != 80
        && port != 443
        && kind == ListenerKind::Transparent
    {
        // Nothing can be answered on other ports.
        app.metrics.request("blocked", Some(b.reason.as_str()));
        app.logger
            .connection(record("blocked", dns_name.as_deref(), b));
        return Ok(());
    }

    // Read the first bytes: TLS or not.
    let timeout = app.settings.limits.handshake_timeout.0;
    let mut stream = stream;
    let mut buf = Vec::with_capacity(2048);
    let first = tokio::time::timeout(timeout, read_more(&mut stream, &mut buf))
        .await
        .context("no data")??;
    if first == 0 {
        return Ok(());
    }
    let is_tls = buf[0] == 0x16;
    let mut sni = None;
    if is_tls {
        sni = tokio::time::timeout(timeout, read_client_hello(&mut stream, &mut buf))
            .await
            .context("TLS handshake timed out")??;
        if blocked.is_none()
            && let (Some(effective), Some(name)) = (&effective, &sni)
        {
            let name = normalize_host(name);
            let mismatch = dns_name
                .as_deref()
                .is_some_and(|d| normalize_host(d) != name);
            if !mismatch {
                match effective.connection(Some(&name), port) {
                    Connection::Passthrough(rule) | Connection::Tunnel(rule) => {
                        return relay(
                            app.clone(),
                            stream,
                            Bytes::from(buf),
                            RelayTarget {
                                client: client.clone(),
                                source,
                                host: name,
                                port,
                                rule: rule.id.clone(),
                                allow_private: rule.allow_private,
                                kind: "passthrough",
                            },
                        )
                        .await;
                    }
                    Connection::Blocked(b) if port != 443 => {
                        app.metrics.request("blocked", Some(b.reason.as_str()));
                        app.logger.connection(record("blocked", Some(&name), &b));
                        return Ok(());
                    }
                    _ => {}
                }
            }
        }
    }

    let ctx = Arc::new(ConnCtx {
        app: app.clone(),
        source,
        client: client.clone(),
        port,
        tls: is_tls,
        sni: sni.clone(),
        dns_name,
        blocked,
        outage,
        pool: Pool::default(),
    });
    let guard = app.conns.register(client, source, ConnKind::Http);
    // Accepted while the configuration was not usable, and it recovered before the connection
    // was registered: the recovery could not close it, so it is closed here.
    if outage.is_some_and(|r| r != app.recoveries()) {
        return Ok(());
    }
    let io = Prefixed::new(Bytes::from(buf), stream);
    let activity = Arc::new(Activity::new());
    let service = {
        let ctx = ctx.clone();
        let activity = activity.clone();
        hyper::service::service_fn(move |req| {
            let ctx = ctx.clone();
            // In flight from the request until its response body ends.
            let active = Active::start(activity.clone());
            async move {
                let response = crate::handler::handle(ctx, req).await;
                Ok::<_, std::convert::Infallible>(response.map(|b| crate::body::holding(b, active)))
            }
        })
    };
    let idle = app.settings.limits.idle_timeout.0;
    // Serves a connection until it ends or is cancelled. A connection with no request in flight
    // for `idle` is shut down gracefully: HTTP/1 has its own deadline for the next request head,
    // but an HTTP/2 connection answering keep-alive pings would otherwise stay open forever.
    macro_rules! serve {
        ($conn:expr) => {{
            let mut conn = std::pin::pin!($conn);
            let mut closing = false;
            loop {
                tokio::select! {
                    r = conn.as_mut() => break r.map_err(|e| anyhow::anyhow!("{e}"))?,
                    _ = guard.cancel.cancelled() => break,
                    _ = activity.idle_for(idle), if !closing => {
                        conn.as_mut().graceful_shutdown();
                        closing = true;
                    }
                }
            }
        }};
    }
    let mut builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
    // A request head must arrive in time. hyper starts this deadline as soon as a kept-alive
    // connection waits for its next request, so it also closes idle connections.
    builder
        .http1()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(app.settings.limits.idle_timeout.0);
    builder
        .http2()
        .timer(hyper_util::rt::TokioTimer::new())
        .keep_alive_interval(Some(std::time::Duration::from_secs(30)))
        .keep_alive_timeout(timeout);
    if is_tls {
        let tls = tokio::time::timeout(
            timeout,
            tokio_rustls::TlsAcceptor::from(app.tls_server_config()).accept(io),
        )
        .await
        .context("TLS handshake timed out")?
        .context("TLS handshake")?;
        let conn = builder.serve_connection_with_upgrades(TokioIo::new(tls), service);
        serve!(conn);
    } else {
        let conn = builder.serve_connection_with_upgrades(TokioIo::new(io), service);
        serve!(conn);
    }
    Ok(())
}

/// Requests in flight on a connection, and when the last one ended.
struct Activity {
    in_flight: std::sync::atomic::AtomicUsize,
    last: std::sync::Mutex<Instant>,
    changed: tokio::sync::Notify,
}

impl Activity {
    fn new() -> Self {
        Self {
            in_flight: std::sync::atomic::AtomicUsize::new(0),
            last: std::sync::Mutex::new(Instant::now()),
            changed: tokio::sync::Notify::new(),
        }
    }

    /// Returns once no request has been in flight for `idle`.
    async fn idle_for(&self, idle: std::time::Duration) {
        loop {
            let changed = self.changed.notified();
            let mut changed = std::pin::pin!(changed);
            changed.as_mut().enable();
            if self.in_flight.load(std::sync::atomic::Ordering::SeqCst) > 0 {
                changed.await;
                continue;
            }
            let since = self.last.lock().expect("lock").elapsed();
            if since >= idle {
                return;
            }
            tokio::select! {
                _ = tokio::time::sleep(idle - since) => {}
                _ = changed => {}
            }
        }
    }
}

/// One request in flight; ends when dropped.
struct Active(Arc<Activity>);

impl Active {
    fn start(activity: Arc<Activity>) -> Self {
        activity
            .in_flight
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        activity.changed.notify_waiters();
        Self(activity)
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        *self.0.last.lock().expect("lock") = Instant::now();
        self.0
            .in_flight
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        self.0.changed.notify_waiters();
    }
}

async fn read_more(stream: &mut TcpStream, buf: &mut Vec<u8>) -> std::io::Result<usize> {
    let mut chunk = [0u8; 4096];
    let n = stream.read(&mut chunk).await?;
    buf.extend_from_slice(&chunk[..n]);
    Ok(n)
}

/// Reads until the ClientHello is complete and returns its SNI. Everything read stays in `buf`.
async fn read_client_hello(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Result<Option<String>> {
    let mut acceptor = rustls::server::Acceptor::default();
    let mut fed = 0;
    loop {
        let mut rest = &buf[fed..];
        while !rest.is_empty() {
            acceptor
                .read_tls(&mut rest)
                .context("read the ClientHello")?;
        }
        fed = buf.len();
        match acceptor.accept() {
            Ok(Some(accepted)) => {
                return Ok(accepted.client_hello().server_name().map(str::to_string));
            }
            Ok(None) => {}
            Err((error, _)) => return Err(anyhow::anyhow!("invalid ClientHello: {error}")),
        }
        if buf.len() > 64 * 1024 {
            anyhow::bail!("the ClientHello is too large");
        }
        if read_more(stream, buf).await? == 0 {
            anyhow::bail!("closed during the ClientHello");
        }
    }
}

struct RelayTarget {
    client: Option<String>,
    source: IpAddr,
    host: String,
    port: u16,
    rule: String,
    allow_private: bool,
    kind: &'static str,
}

/// Relays a connection without looking at it (`passthrough`, `tunnel`).
async fn relay(
    app: Arc<App>,
    mut stream: TcpStream,
    prefix: Bytes,
    target: RelayTarget,
) -> Result<()> {
    let started = Instant::now();
    let mut record = ConnectionRecord {
        phase: "open",
        kind: target.kind,
        client: target.client.clone(),
        source: target.source.to_string(),
        generation: app.generation(),
        host: Some(target.host.clone()),
        port: target.port,
        decision: "allowed".into(),
        rule: Some(target.rule.clone()),
        ..Default::default()
    };
    // Registered before connecting, and checked again against the current snapshot: a
    // configuration applied since the decision (or while connecting) closes it.
    let kind = if target.kind == "tunnel" {
        ConnKind::Tunnel {
            host: target.host.clone(),
            port: target.port,
        }
    } else {
        ConnKind::Passthrough {
            host: target.host.clone(),
            port: target.port,
        }
    };
    let guard = app
        .conns
        .register(target.client.clone(), target.source, kind);
    if !app.conns.recheck(&guard, &app.snapshot(), now_unix()) {
        record.decision = "blocked".into();
        record.error = Some("the configuration changed".into());
        app.logger.connection(record);
        return Ok(());
    }
    let connect = app
        .upstream
        .connect_tcp(&target.host, target.port, target.allow_private);
    let connected = tokio::select! {
        r = connect => r,
        _ = guard.cancel.cancelled() => {
            record.decision = "blocked".into();
            record.error = Some("closed by a configuration change".into());
            app.logger.connection(record);
            return Ok(());
        }
    };
    let upstream = match connected {
        Ok(u) => u,
        Err(error) => {
            let reason = match error {
                crate::upstream::UpstreamError::Private(_) => {
                    record.decision = "blocked".into();
                    record.reason = Some(BlockReason::PrivateAddress.as_str().into());
                    Some(BlockReason::PrivateAddress)
                }
                _ => None,
            };
            app.metrics
                .request(&record.decision, reason.map(|r| r.as_str()));
            record.error = Some(error.to_string());
            app.logger.connection(record);
            return Ok(());
        }
    };
    app.metrics.request("allowed", None);
    app.logger.connection(record.clone());
    let mut upstream = upstream;
    let mut sent = 0u64;
    let result = async {
        if !prefix.is_empty() {
            tokio::io::AsyncWriteExt::write_all(&mut upstream, &prefix).await?;
            sent = prefix.len() as u64;
        }
        tokio::io::copy_bidirectional(&mut stream, &mut upstream).await
    };
    let (error, bytes) = tokio::select! {
        r = result => match r {
            Ok((up, down)) => (None, Some((up, down))),
            Err(e) => (Some(e.to_string()), None),
        },
        _ = guard.cancel.cancelled() => (Some("closed by a configuration change".into()), None),
    };
    record.phase = "close";
    if let Some((up, down)) = bytes {
        record.sent_bytes = Some(sent + up);
        record.received_bytes = Some(down);
    }
    record.duration_ms = Some(started.elapsed().as_millis() as u64);
    record.error = error;
    app.logger.connection(record);
    Ok(())
}

/// A stream that first returns bytes already read.
pub struct Prefixed<S> {
    prefix: Bytes,
    inner: S,
}

impl<S> Prefixed<S> {
    pub fn new(prefix: Bytes, inner: S) -> Self {
        Self { prefix, inner }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if !this.prefix.is_empty() {
            let n = this.prefix.len().min(buf.remaining());
            buf.put_slice(&this.prefix[..n]);
            this.prefix.advance(n);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
