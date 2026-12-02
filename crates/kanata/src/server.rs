//! Starting the proxy.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use kanata_store::SqliteStore;

use crate::proxy::ListenerKind;
use crate::settings::{ConfigMode, Settings};
use crate::state::App;
use crate::{admin, ca, dns, health, log, proxy, source, upstream};

/// A started proxy and the addresses it listens on.
pub struct Running {
    pub app: Arc<App>,
    pub http: Vec<SocketAddr>,
    pub https: Vec<SocketAddr>,
    pub transparent: Vec<SocketAddr>,
    pub metrics: Option<SocketAddr>,
    pub dns: Vec<SocketAddr>,
    /// The admin API over mutual TLS.
    pub admin_tls: Option<SocketAddr>,
}

/// Opens the store, loads the configuration, binds the listeners and starts serving.
pub async fn start(settings: Settings) -> Result<Running> {
    if !settings.listen.proxy_protocol_from.is_empty() {
        anyhow::bail!("listen.proxy_protocol_from is not supported yet");
    }
    std::fs::create_dir_all(&settings.state_dir)
        .with_context(|| format!("create {}", settings.state_dir.display()))?;
    let store: Arc<dyn kanata_store::Store> = Arc::new(SqliteStore::open(&settings.store_path())?);
    let ca = Arc::new(ca::Ca::load(&settings.ca, &settings.state_dir)?);
    let logger = Arc::new(log::Logger::open(
        settings.log.file.as_ref(),
        settings.log.audit.as_ref(),
        settings.log.memory,
    )?);
    let upstream = upstream::Upstream::new(&settings)?;
    let fake_ip = (settings.dns.mode == kanata_policy::DnsMode::FakeIp).then(|| {
        Arc::new(dns::FakeIp::new(
            settings.dns.range,
            settings.dns.range6,
            settings.dns.max_per_client,
            store.clone(),
        ))
    });
    let app = App::new(settings, store, ca, logger, upstream, fake_ip);
    app.load().await?;
    tokio::spawn(app.clone().watch_store());
    source::startup(&app).await?;

    tokio::spawn(app.clone().expire_clients());
    if app.settings.default_profile.is_some() {
        tokio::spawn(app.clone().release_defaults());
    }
    if app.settings.mode == ConfigMode::Static {
        tokio::spawn(source::watch_file(app.clone()));
    }

    let listen = app.settings.listen.clone();
    let mut bound: [Vec<SocketAddr>; 3] = Default::default();
    for (i, (addrs, kind)) in [
        (&listen.http, ListenerKind::Http),
        (&listen.https, ListenerKind::Https),
        (&listen.transparent, ListenerKind::Transparent),
    ]
    .into_iter()
    .enumerate()
    {
        for addr in addrs {
            let listener = proxy::bind(*addr, listen.interception).await?;
            let local = listener.local_addr()?;
            tracing::info!(addr = %local, ?kind, "listening");
            bound[i].push(local);
            tokio::spawn(proxy::serve(app.clone(), listener, kind));
        }
    }
    for warning in app.settings.warnings() {
        tracing::warn!("{warning}");
    }
    let mut metrics = None;
    if let Some(addr) = app.settings.admin.metrics {
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .with_context(|| format!("bind {addr}"))?;
        metrics = Some(listener.local_addr()?);
        tracing::info!(%addr, "serving health checks and metrics");
        tokio::spawn(health::serve(app.clone(), listener));
    }
    let mut dns_addrs = Vec::new();
    if app.settings.dns.mode != kanata_policy::DnsMode::Off {
        if let Some(fake) = &app.fake_ip {
            tokio::spawn(fake.clone().flush_loop());
        }
        for addr in &app.settings.dns.listen {
            let (udp, tcp) = bind_dns(*addr).await?;
            let local = udp.local_addr()?;
            tracing::info!(addr = %local, mode = ?app.settings.dns.mode, "serving DNS");
            dns_addrs.push(local);
            tokio::spawn(dns::serve_udp(app.clone(), udp));
            tokio::spawn(dns::serve_tcp(app.clone(), tcp));
        }
    }
    admin::serve(app.clone(), &app.settings.admin.socket).await?;
    let admin_tls = match app.settings.admin.listen {
        Some(addr) => Some(admin::serve_tls(app.clone(), addr).await?),
        None => None,
    };
    app.set_ready();
    let [http, https, transparent] = bound;
    Ok(Running {
        app,
        http,
        https,
        transparent,
        metrics,
        dns: dns_addrs,
        admin_tls,
    })
}

/// Binds DNS over UDP and TCP on the same address. With port 0, the port the system picks for UDP
/// may be taken for TCP: another pair is tried.
async fn bind_dns(
    addr: std::net::SocketAddr,
) -> Result<(tokio::net::UdpSocket, tokio::net::TcpListener)> {
    let mut attempts = 0;
    loop {
        let udp = tokio::net::UdpSocket::bind(addr)
            .await
            .with_context(|| format!("bind DNS {addr}"))?;
        let local = udp.local_addr()?;
        match tokio::net::TcpListener::bind(local).await {
            Ok(tcp) => return Ok((udp, tcp)),
            Err(e) if addr.port() == 0 && attempts < 10 => {
                tracing::debug!(%local, "port taken for TCP, trying another: {e}");
                attempts += 1;
            }
            Err(e) => return Err(e).with_context(|| format!("bind DNS {local}/tcp")),
        }
    }
}
