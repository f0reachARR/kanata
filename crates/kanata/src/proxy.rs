//! Accepting client connections.
//!
//! For each connection: find the client from the source address, the destination name from
//! `fake-ip`, and the destination port from the interception. Then, before reading anything,
//! relay `tunnel` connections; otherwise read the first bytes. TLS is either relayed without
//! decrypting (`passthrough`, decided by SNI) or decrypted with a certificate for the SNI; plain
//! bytes are read as HTTP. Connections that are refused are still answered over HTTP when
//! possible so that the client sees the reason; TLS without SNI, or with an SNI that is not the
//! fake-ip name, is closed after the ClientHello.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use anyhow::{Context as _, Result};
use bytes::Bytes;
use kanata_policy::eval::{BlockReason, Blocked, Connection};
use kanata_policy::host::normalize_host;
use kanata_policy::{ClientMatch, Effective};
use tokio::net::{TcpListener, TcpStream};

use crate::log::{ConnectionKind, ConnectionPhase, ConnectionRecord, Decision};
use crate::settings::Interception;
use crate::state::{App, now_unix};
use crate::upstream::Pool;

mod http;
mod relay;
mod sniff;

pub use sniff::Prefixed;

use http::serve_http;
use relay::{RelayKind, RelayTarget, relay};
use sniff::{read_client_hello, read_more};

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

/// Where a connection was going, as far as the listener and the interception tell.
struct Destination {
    ip: IpAddr,
    port: u16,
    /// Redirected or taken over by the interception (not addressed to the proxy itself).
    intercepted: bool,
}

fn destination(app: &App, stream: &TcpStream, kind: ListenerKind) -> Result<Destination> {
    let local = stream.local_addr()?;
    let (dst, intercepted) = match app.settings.listen.interception {
        Interception::Redirect => match original_dst(stream) {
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
    Ok(Destination {
        ip: dst.ip().to_canonical(),
        port,
        intercepted,
    })
}

/// What is decided about a connection before reading anything: who the client is, the
/// destination's name from fake-ip, and whether it is refused.
struct Admission {
    client: Option<String>,
    effective: Option<Arc<Effective>>,
    dns_name: Option<String>,
    blocked: Option<Blocked>,
    /// Accepted while the configuration was not usable: the recovery count then.
    outage: Option<u64>,
}

async fn admit(app: &App, source: IpAddr, dst: &Destination) -> Admission {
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
        if fake.contains(dst.ip) {
            match fake.lookup(name, dst.ip).await {
                Ok(Some(n)) => dns_name = Some(n),
                Ok(None) => {
                    blocked.get_or_insert(Blocked::new(BlockReason::DirectIp));
                }
                // Not a direct connection: the name is not known now.
                Err(error) => {
                    tracing::warn!(client = %name, ip = %dst.ip, "fake-ip lookup failed: {error}");
                    blocked.get_or_insert(Blocked::new(BlockReason::StoreUnavailable));
                }
            }
        } else if dst.intercepted {
            // In fake-ip mode clients only learn fake addresses; a real one is a direct connection.
            blocked.get_or_insert(Blocked::new(BlockReason::DirectIp));
        }
    }
    drop(snapshot);
    Admission {
        client,
        effective,
        dns_name,
        blocked,
        outage,
    }
}

async fn handle(
    app: Arc<App>,
    stream: TcpStream,
    peer: SocketAddr,
    kind: ListenerKind,
) -> Result<()> {
    let _ = stream.set_nodelay(true);
    let source = peer.ip().to_canonical();
    let dst = destination(&app, &stream, kind)?;
    let port = dst.port;
    let Admission {
        client,
        effective,
        dns_name,
        blocked,
        outage,
    } = admit(&app, source, &dst).await;

    // A connection refused before anything is read.
    let refused = |host: Option<&str>, blocked: &Blocked| ConnectionRecord {
        phase: ConnectionPhase::Open,
        kind: ConnectionKind::Blocked,
        client: client.clone(),
        source: source.to_string(),
        generation: app.generation(),
        host: host.map(str::to_string),
        port,
        decision: Decision::Blocked,
        reason: Some(blocked.reason),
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
                        kind: RelayKind::Tunnel,
                    },
                )
                .await;
            }
            Connection::Blocked(b) if port != 80 && port != 443 => {
                app.metrics
                    .request(Decision::Blocked, Some(b.reason.into()));
                app.logger.connection(refused(dns_name.as_deref(), &b));
                return Ok(());
            }
            // Decided once the SNI or the request is read.
            Connection::Http | Connection::Passthrough(_) | Connection::Blocked(_) => {}
        }
    } else if let Some(b) = &blocked
        && port != 80
        && port != 443
        && kind == ListenerKind::Transparent
    {
        // Nothing can be answered on other ports.
        app.metrics
            .request(Decision::Blocked, Some(b.reason.into()));
        app.logger.connection(refused(dns_name.as_deref(), b));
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
        // Without SNI there is no name to issue a certificate for, so a refusal could not be
        // answered over HTTP to a client that checks it: close, on every port.
        if sni.is_none() {
            let b = blocked
                .clone()
                .unwrap_or_else(|| Blocked::new(BlockReason::NoSni));
            app.metrics
                .request(Decision::Blocked, Some(b.reason.into()));
            app.logger.connection(refused(dns_name.as_deref(), &b));
            return Ok(());
        }
        if blocked.is_none()
            && let (Some(effective), Some(name)) = (&effective, &sni)
        {
            let name = normalize_host(name);
            // The SNI names another host than the one the fake address was given for. No request
            // could pass on this connection (Host must match both), so it is closed without
            // decrypting, on every port. The record keeps both names for the operator.
            if let Some(dns) = dns_name.as_deref()
                && normalize_host(dns) != name
            {
                let b = Blocked::new(BlockReason::DnsHostMismatch);
                app.metrics
                    .request(Decision::Blocked, Some(b.reason.into()));
                app.logger.connection(ConnectionRecord {
                    sni: Some(name),
                    ..refused(Some(dns), &b)
                });
                return Ok(());
            }
            let relayed = match effective.connection(Some(&name), port) {
                Connection::Passthrough(rule) => Some((RelayKind::Passthrough, rule)),
                Connection::Tunnel(rule) => Some((RelayKind::Tunnel, rule)),
                Connection::Blocked(b) if port != 443 => {
                    app.metrics
                        .request(Decision::Blocked, Some(b.reason.into()));
                    app.logger.connection(refused(Some(&name), &b));
                    return Ok(());
                }
                Connection::Http | Connection::Blocked(_) => None,
            };
            if let Some((kind, rule)) = relayed {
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
                        kind,
                    },
                )
                .await;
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
    serve_http(ctx, stream, buf).await
}
