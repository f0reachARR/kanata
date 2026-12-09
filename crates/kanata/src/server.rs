//! Starting the proxy.

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use kanata_store::SqliteStore;
use tokio::task::{Id, JoinSet};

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
    /// The tasks that serve and keep the state current; dropping them stops the proxy.
    pub tasks: Tasks,
}

/// Tasks that run as long as the proxy does. None of them is meant to end: one that does (a
/// panic, a listener that failed) leaves the proxy serving stale state or nothing at all.
#[derive(Default)]
pub struct Tasks {
    set: JoinSet<()>,
    names: HashMap<Id, &'static str>,
}

impl Tasks {
    pub fn spawn(&mut self, name: &'static str, task: impl Future<Output = ()> + Send + 'static) {
        let handle = self.set.spawn(task);
        self.names.insert(handle.id(), name);
    }

    /// Waits until one of the tasks ends, and says which and how. Never returns while all run;
    /// without tasks, never returns either.
    pub async fn stopped(&mut self) -> anyhow::Error {
        let Some(ended) = self.set.join_next_with_id().await else {
            return std::future::pending().await;
        };
        let (id, how) = match ended {
            Ok((id, ())) => (id, "ended".to_string()),
            Err(error) if error.is_panic() => (error.id(), "panicked".to_string()),
            Err(error) => (error.id(), format!("stopped: {error}")),
        };
        let name = self.names.remove(&id).unwrap_or("a task");
        anyhow::anyhow!("{name} {how}")
    }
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
    let mut logger = log::Logger::open(
        settings.log.file.as_ref(),
        settings.log.audit.as_ref(),
        settings.log.memory,
    )?;
    let mut otlp_task = None;
    if let Some(otlp) = &settings.log.otlp {
        let (otlp, task) = crate::otlp::Otlp::start(otlp).context("log.otlp")?;
        logger = logger.with_otlp(otlp);
        otlp_task = Some(task);
    }
    let mut denials_task = None;
    if settings.log.denials > 0 {
        let (denials, task) = crate::denials::Denials::start(
            store.clone(),
            kanata_store::DenialLimits {
                total: settings.log.denials,
                per_client: settings.log.denials_per_client.max(1),
            },
            4096,
        );
        logger = logger.with_denials(denials);
        denials_task = Some(task);
    }
    let logger = Arc::new(logger);
    let upstream = upstream::Upstream::new(&settings)?;
    let fake_ip = (settings.dns.mode == kanata_policy::DnsMode::FakeIp).then(|| {
        Arc::new(dns::FakeIp::new(
            settings.dns.range,
            settings.dns.range6,
            settings.dns.max_per_client,
            store.clone(),
        ))
    });
    let assertions = Arc::new(crate::assertion::Assertions::load(
        &settings.assertion,
        &settings.state_dir,
        &settings.internal_host,
    )?);
    let app = App::new(settings, store, ca, logger, upstream, fake_ip, assertions);
    app.load().await?;
    app.purge_former_default_clients().await?;
    let mut tasks = Tasks::default();
    if let Some(task) = otlp_task {
        tasks.spawn("exporting logs over OTLP", task);
    }
    if let Some(task) = denials_task {
        tasks.spawn("keeping denials", task);
    }
    tasks.spawn("watching the store", app.clone().watch_store());
    source::startup(&app).await?;

    tasks.spawn("expiring clients", app.clone().expire_clients());
    if app.settings.mode == ConfigMode::Static && app.settings.config_file.is_some() {
        tasks.spawn(
            "watching the configuration file",
            source::watch_file(app.clone()),
        );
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
            tasks.spawn(
                "a proxy listener",
                proxy::serve(app.clone(), listener, kind),
            );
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
        tasks.spawn("the health server", health::serve(app.clone(), listener));
    }
    let mut dns_addrs = Vec::new();
    if app.settings.dns.mode != kanata_policy::DnsMode::Off {
        if let Some(fake) = &app.fake_ip {
            tasks.spawn("writing fake-ip uses", fake.clone().flush_loop());
        }
        let limiter = Arc::new(dns::RateLimiter::default());
        for addr in &app.settings.dns.listen {
            let (udp, tcp) = bind_dns(*addr).await?;
            let local = udp.local_addr()?;
            tracing::info!(addr = %local, mode = ?app.settings.dns.mode, "serving DNS");
            dns_addrs.push(local);
            tasks.spawn(
                "a DNS listener (UDP)",
                dns::serve_udp(app.clone(), udp, limiter.clone()),
            );
            tasks.spawn(
                "a DNS listener (TCP)",
                dns::serve_tcp(app.clone(), tcp, limiter.clone()),
            );
        }
    }
    admin::serve(app.clone(), &app.settings.admin.socket, &mut tasks).await?;
    let admin_tls = match app.settings.admin.listen {
        Some(addr) => Some(admin::serve_tls(app.clone(), addr, &mut tasks).await?),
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
        tasks,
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A task that ends, by panicking or returning, is reported by name.
    #[tokio::test]
    async fn reports_the_task_that_stopped() {
        let mut tasks = Tasks::default();
        tasks.spawn("forever", std::future::pending());
        tasks.spawn("panics", async { panic!("boom") });
        assert_eq!(tasks.stopped().await.to_string(), "panics panicked");
        tasks.spawn("returns", async {});
        assert_eq!(tasks.stopped().await.to_string(), "returns ended");
        // The last one runs on: nothing more is reported.
        let waited = tokio::time::timeout(std::time::Duration::from_millis(50), tasks.stopped());
        assert!(waited.await.is_err());
    }
}
