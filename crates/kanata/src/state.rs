//! The running proxy's state: the current snapshot, the store, secrets, placeholders and open
//! connections.
//!
//! Every change goes through the store. [`App::watch_store`] receives the store's events (including
//! the changes this process made) and switches the snapshot atomically: requests in flight finish
//! with the snapshot they started with, and the next request uses the new one.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Result;
use arc_swap::ArcSwap;
use kanata_policy::compile::{affected_clients, diff_warnings, purged_clients};
use kanata_policy::eval::Placeholder;
use kanata_policy::{Config, Effective, Report, Snapshot, compile};
use kanata_secrets::{BuildContext, Configurator, Secrets};
use kanata_store::{Event, NewCommit, Store};
use tokio::sync::watch;

use crate::ca::Ca;
use crate::log::{Audit, Logger};
use crate::metrics::Metrics;
use crate::settings::Settings;
use crate::upstream::Upstream;

mod apply;
mod commit;
pub mod conns;
pub mod placeholders;

pub use commit::{Base, BaseConfig, CommitError, CommitResult};

use conns::Registry;
use placeholders::Placeholders;

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default()
}

pub struct App {
    pub settings: Settings,
    pub policy_settings: kanata_policy::Settings,
    pub store: Arc<dyn Store>,
    pub secrets: Secrets,
    configurator: Configurator,
    build_ctx: BuildContext,
    snapshot: ArcSwap<Snapshot>,
    /// False when the stored configuration cannot be used: every request is then refused with
    /// `store-unavailable`.
    config_ok: AtomicBool,
    /// Counts the times the configuration became usable again. A connection accepted while it
    /// was not usable compares this to know it was decided against a configuration that may not
    /// hold.
    recoveries: AtomicU64,
    /// The listeners are up.
    listening: AtomicBool,
    /// The last sequence number seen from the store.
    seen: AtomicU64,
    applied: watch::Sender<u64>,
    pub ca: Arc<Ca>,
    tls_server: Arc<rustls::ServerConfig>,
    pub logger: Arc<Logger>,
    pub placeholders: Placeholders,
    pub conns: Registry,
    /// Exchanges in progress: they finish even if their client goes away, and shutdown waits
    /// for them.
    pub rewrites: tokio_util::task::TaskTracker,
    pub upstream: Upstream,
    pub fake_ip: Option<Arc<crate::dns::FakeIp>>,
    /// Keys of the assertions added to routed requests.
    pub assertions: Arc<crate::assertion::Assertions>,
    pub metrics: Metrics,
    pub node: String,
    /// Errors of the last application (for `/readyz` and the admin API).
    pub source_errors: Mutex<Vec<(String, String)>>,
}
impl App {
    pub fn new(
        settings: Settings,
        store: Arc<dyn Store>,
        ca: Arc<Ca>,
        logger: Arc<Logger>,
        upstream: Upstream,
        fake_ip: Option<Arc<crate::dns::FakeIp>>,
        assertions: Arc<crate::assertion::Assertions>,
    ) -> Arc<Self> {
        let policy_settings = settings.policy_settings();
        let node = settings.node_name();
        let build_ctx = BuildContext {
            file_base: None,
            file_refs: settings.secrets.file_refs.iter().map(Into::into).collect(),
            body_limit: settings.limits.body_scan,
        };
        let mut tls_server = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(crate::ca::Resolver(ca.clone())));
        tls_server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let secrets = Secrets::new(settings.limits.secrets());
        Arc::new(Self {
            settings,
            policy_settings,
            store,
            secrets,
            configurator: Configurator::default(),
            build_ctx,
            snapshot: ArcSwap::from_pointee(Snapshot::empty()),
            config_ok: AtomicBool::new(false),
            recoveries: AtomicU64::new(0),
            listening: AtomicBool::new(false),
            seen: AtomicU64::new(0),
            applied: watch::Sender::new(0),
            ca,
            tls_server: Arc::new(tls_server),
            logger,
            placeholders: Placeholders::default(),
            conns: Registry::default(),
            rewrites: tokio_util::task::TaskTracker::new(),
            upstream,
            fake_ip,
            assertions,
            metrics: Metrics::default(),
            node,
            source_errors: Mutex::default(),
        })
    }

    pub fn tls_server_config(&self) -> Arc<rustls::ServerConfig> {
        self.tls_server.clone()
    }

    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.snapshot.load_full()
    }

    pub fn config_ok(&self) -> bool {
        self.config_ok.load(Ordering::SeqCst)
    }

    /// How many times the configuration became usable again (read before `config_ok`).
    pub fn recoveries(&self) -> u64 {
        self.recoveries.load(Ordering::SeqCst)
    }

    /// The configuration cannot be used: refuse everything and close open connections, which
    /// were allowed by a configuration that may no longer hold.
    fn fail_config(&self) {
        self.config_ok.store(false, Ordering::SeqCst);
        let closed = self.conns.cancel_all();
        if closed > 0 {
            tracing::warn!(
                connections = closed,
                "closed connections: the configuration is not usable"
            );
        }
    }

    pub fn set_ready(&self) {
        self.listening.store(true, Ordering::Release);
    }

    pub fn is_ready(&self) -> bool {
        self.listening.load(Ordering::Acquire) && self.config_ok()
    }

    pub fn generation(&self) -> u64 {
        self.snapshot.load().generation
    }

    /// The placeholders of a client, issuing missing ones.
    pub async fn placeholders_for(
        &self,
        client: &str,
        effective: &Effective,
    ) -> Result<Arc<Vec<Placeholder>>> {
        self.placeholders
            .get(self.store.as_ref(), client, effective)
            .await
    }
}
