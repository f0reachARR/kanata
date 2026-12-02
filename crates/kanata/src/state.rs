//! The running proxy's state: the current snapshot, the store, secrets, placeholders and open
//! connections.
//!
//! Every change goes through the store. [`App::watch_store`] receives the store's events (including
//! the changes this process made) and switches the snapshot atomically: requests in flight finish
//! with the snapshot they started with, and the next request uses the new one.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::Result;
use arc_swap::ArcSwap;
use kanata_policy::compile::{affected_clients, diff_warnings, purged_clients};
use kanata_policy::eval::{Connection, Head, Placeholder};
use kanata_policy::{ClientMatch, Config, Effective, Report, Snapshot, compile};
use kanata_secrets::{BuildContext, Configurator, Secrets};
use kanata_store::{Event, NewCommit, PlaceholderKey, Store};
use rand::Rng as _;
use rand::distr::Alphanumeric;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::ca::Ca;
use crate::log::{Audit, Logger};
use crate::metrics::Metrics;
use crate::settings::Settings;
use crate::upstream::Upstream;

/// How long a `default_profile` client is idle before its state is released.
pub const DEFAULT_CLIENT_IDLE: Duration = Duration::from_secs(24 * 3600);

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
    pub upstream: Upstream,
    pub fake_ip: Option<Arc<crate::dns::FakeIp>>,
    pub metrics: Metrics,
    pub node: String,
    /// Errors of the last application (for `/readyz` and the admin API).
    pub source_errors: Mutex<Vec<(String, String)>>,
}

/// Why a change was refused.
#[derive(Debug)]
pub enum CommitError {
    /// Validation found errors.
    Invalid(Report),
    /// `If-Match` did not match.
    Conflict {
        current: u64,
    },
    /// Static mode: the API does not change the configuration.
    ReadOnly,
    Store(String),
}

/// The configuration changes are made against, and the generation it has.
pub struct Base {
    pub generation: u64,
    /// `None` when the stored configuration cannot even be read as a configuration.
    pub config: Option<Arc<Config>>,
    /// The compiled form, when it is the one in use.
    pub snapshot: Option<Arc<Snapshot>>,
    /// The stored text, when it cannot be read as a configuration.
    pub unreadable: Option<String>,
}

impl Base {
    /// Clients whose configuration differs in `new`.
    pub fn affected(&self, new: &Snapshot) -> Vec<String> {
        match (&self.snapshot, &self.config) {
            (Some(s), _) => affected_clients(s, new),
            // The stored configuration is not in use: every client of either may change.
            (None, config) => {
                let mut all: Vec<String> = config
                    .iter()
                    .flat_map(|c| c.clients.iter())
                    .chain(&new.config.clients)
                    .map(|c| c.name.clone())
                    .collect();
                all.sort();
                all.dedup();
                all
            }
        }
    }
}

/// The result of a (possibly dry-run) change.
#[derive(Debug, serde::Serialize, schemars::JsonSchema)]
pub struct CommitResult {
    pub generation: u64,
    pub report: Report,
    pub affected_clients: Vec<String>,
    pub dry_run: bool,
}

impl App {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        settings: Settings,
        store: Arc<dyn Store>,
        ca: Arc<Ca>,
        logger: Arc<Logger>,
        upstream: Upstream,
        fake_ip: Option<Arc<crate::dns::FakeIp>>,
    ) -> Arc<Self> {
        let policy_settings = settings.policy_settings();
        let node = settings.node_name();
        let build_ctx = BuildContext {
            file_base: None,
            file_refs: settings.secrets.file_refs.iter().map(Into::into).collect(),
        };
        let mut tls_server = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(crate::ca::Resolver(ca.clone())));
        tls_server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Arc::new(Self {
            settings,
            policy_settings,
            store,
            secrets: Secrets::default(),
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
            upstream,
            fake_ip,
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

    /// Loads the configuration in the store (at startup).
    pub async fn load(&self) -> Result<()> {
        let latest = self.store.current().await?;
        self.seen.store(
            latest.as_ref().map_or(0, |c| c.generation),
            Ordering::Release,
        );
        self.apply_current().await;
        Ok(())
    }

    /// Compiles and switches to the store's current configuration.
    async fn apply_current(&self) {
        match self.store.current().await {
            Ok(Some(c)) => self.apply_committed(c).await,
            Ok(None) => {
                // Nothing committed yet: an empty configuration blocks everything.
                self.switch(Snapshot::empty()).await;
            }
            Err(error) => {
                tracing::error!("cannot read the store: {error}");
                self.fail_config();
            }
        }
    }

    /// Switches to one generation. Generations are applied one by one, in order: a client removed
    /// in one and added again in the next must lose its connections and placeholders in between.
    async fn apply_generation(&self, generation: u64) {
        match self.store.version(generation).await {
            Ok(Some(c)) => self.apply_committed(c).await,
            // No longer kept (or unreadable): the latest one.
            _ => self.apply_current().await,
        }
    }

    async fn apply_committed(&self, committed: kanata_store::Committed) {
        let config = match Config::from_json(committed.config.as_bytes()) {
            Ok(c) => c,
            Err(error) => {
                tracing::error!(
                    generation = committed.generation,
                    "cannot read the stored configuration: {error}"
                );
                self.fail_config();
                return;
            }
        };
        let (snapshot, report) = compile(&config, &self.policy_settings);
        let Some(mut snapshot) = snapshot else {
            tracing::error!(
                generation = committed.generation,
                "the stored configuration is not valid with these settings: {:?}",
                report.errors.iter().map(|e| &e.message).collect::<Vec<_>>()
            );
            self.fail_config();
            return;
        };
        snapshot.generation = committed.generation;
        self.switch(snapshot).await;
    }

    async fn switch(&self, snapshot: Snapshot) {
        let new = Arc::new(snapshot);
        let old = self.snapshot.swap(new.clone());
        if !self.config_ok.swap(true, Ordering::SeqCst) {
            self.recoveries.fetch_add(1, Ordering::SeqCst);
            // Connections accepted meanwhile were decided without a usable configuration (an
            // empty one after a restart): close them so that their clients reconnect.
            let closed = self.conns.cancel_all();
            if closed > 0 {
                tracing::info!(
                    connections = closed,
                    "closed connections opened while the configuration was not usable"
                );
            }
        }
        let generation = new.generation;
        tracing::info!(
            generation,
            clients = new.clients.len(),
            "applied the configuration"
        );

        // Secret sources.
        let errors = self
            .configurator
            .apply(&self.secrets, &new.config.secret_sources, &self.build_ctx)
            .await;
        for (name, error) in &errors {
            tracing::error!(source = %name, "cannot set up the secret source: {error}");
        }
        *self.source_errors.lock().expect("lock") = errors;
        // Clients that changed or went away.
        for client in affected_clients(&old, &new) {
            self.secrets.drop_client(&client);
        }
        // Clients removed or that lost a range: their placeholders are gone, and so are all their
        // connections (not only those from the removed range), like a client created afresh.
        for client in purged_clients(&old.config, &new.config) {
            self.placeholders.forget(&client);
            self.logger.forget(&client);
            if let Some(f) = &self.fake_ip {
                f.forget(&client);
            }
            let closed = self.conns.cancel_client(&client);
            if closed > 0 {
                tracing::info!(
                    generation,
                    client = %client,
                    connections = closed,
                    "closed the connections of a removed or re-addressed client"
                );
            }
        }
        // Connections that the new configuration no longer allows.
        let cut = self.conns.reevaluate(&new, now_unix());
        if cut > 0 {
            tracing::info!(
                generation,
                connections = cut,
                "closed connections the configuration no longer allows"
            );
        }
        if let Err(error) = self.store.report_applied(&self.node, generation).await {
            tracing::warn!("cannot report the applied generation: {error}");
        }
        self.metrics.generation.store(generation, Ordering::Relaxed);
        self.applied.send_replace(generation);
    }

    /// Follows the store's events forever.
    pub async fn watch_store(self: Arc<Self>) {
        // When watching started failing, to say how long the configuration may have been stale.
        let mut failing_since: Option<Instant> = None;
        loop {
            let after = self.seen.load(Ordering::Acquire);
            // While the configuration is not usable (a store error, for example), try again
            // every few seconds instead of waiting for the next change.
            let watched = if self.config_ok() {
                self.store.watch(after).await
            } else {
                match tokio::time::timeout(Duration::from_secs(5), self.store.watch(after)).await {
                    Ok(r) => r,
                    Err(_) => {
                        self.apply_current().await;
                        continue;
                    }
                }
            };
            match watched {
                Ok(events) => {
                    if let Some(since) = failing_since.take() {
                        tracing::info!(
                            failed_for_s = since.elapsed().as_secs(),
                            "watching the store works again"
                        );
                    }
                    for (seq, event) in events {
                        match event {
                            Event::Config => self.apply_generation(seq).await,
                            Event::RefreshSecret(name) => {
                                tracing::info!(secret = %name, "dropping the cached value");
                                self.secrets.refresh(&name);
                            }
                        }
                        self.seen.fetch_max(seq, Ordering::AcqRel);
                    }
                }
                Err(error) => {
                    // The configuration in use is kept: changes made meanwhile are not seen.
                    let since = *failing_since.get_or_insert_with(Instant::now);
                    tracing::error!(
                        generation = self.generation(),
                        failing_for_s = since.elapsed().as_secs(),
                        "watching the store failed; still using generation {}, which may be \
                         stale: {error}",
                        self.generation()
                    );
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        }
    }

    /// Releases the state of `default_profile` clients (`~<ip>`) idle for `idle`: their recent
    /// log records, placeholders, fake-ip addresses and limits. Each source address is its own
    /// client, so this state would otherwise grow with every address seen. Returns them.
    pub async fn release_idle_defaults(&self, idle: Duration) -> Vec<String> {
        let known = match self.store.clients_with_state().await {
            Ok(names) => names,
            Err(e) => {
                tracing::warn!("cannot list the clients with state: {e}");
                vec![]
            }
        };
        let mut released = vec![];
        for name in self.conns.idle_defaults(idle, &known) {
            if let Err(e) = self.store.purge_client(&name).await {
                tracing::warn!(client = %name, "cannot release an idle client: {e}");
                // Tried again on the next round.
                self.conns.touch(&name);
                continue;
            }
            self.placeholders.forget(&name);
            self.logger.forget(&name);
            self.secrets.drop_client(&name);
            if let Some(f) = &self.fake_ip {
                f.forget(&name);
            }
            released.push(name);
        }
        if !released.is_empty() {
            tracing::info!(clients = released.len(), "released idle default clients");
        }
        released
    }

    /// Releases idle `default_profile` clients, periodically.
    pub async fn release_defaults(self: Arc<Self>) {
        let mut tick = tokio::time::interval(Duration::from_secs(600));
        loop {
            tick.tick().await;
            self.release_idle_defaults(DEFAULT_CLIENT_IDLE).await;
        }
    }

    /// Closes connections of clients that expired, periodically.
    pub async fn expire_clients(self: Arc<Self>) {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        // Expired clients already purged, with the expiry they were purged for.
        let mut purged: HashMap<String, i64> = HashMap::new();
        loop {
            tick.tick().await;
            let snapshot = self.snapshot();
            let now = now_unix();
            let expired: Vec<(String, i64)> = snapshot
                .clients
                .iter()
                .filter_map(|c| {
                    c.expires_at
                        .filter(|t| *t <= now)
                        .map(|t| (c.name.clone(), t))
                })
                .collect();
            if expired.is_empty() {
                purged.clear();
                continue;
            }
            self.conns.reevaluate(&snapshot, now);
            // An expired client keeps its range but loses its placeholders and fake-ip addresses.
            for (name, at) in &expired {
                if purged.get(name) == Some(at) {
                    continue;
                }
                match self.store.purge_client(name).await {
                    Ok(()) => {
                        tracing::info!(client = %name, "the client expired");
                        self.placeholders.forget(name);
                        self.secrets.drop_client(name);
                        if let Some(f) = &self.fake_ip {
                            f.forget(name);
                        }
                        purged.insert(name.clone(), *at);
                    }
                    Err(e) => tracing::warn!(client = %name, "cannot purge an expired client: {e}"),
                }
            }
            purged.retain(|n, _| expired.iter().any(|(e, _)| e == n));
        }
    }

    /// Validates a configuration and, unless `dry_run`, commits it when the current generation
    /// is `expected` (any generation when `None`). Waits until this process applied it.
    pub async fn commit(
        &self,
        config: Config,
        expected: Option<u64>,
        actor: &str,
        change: &str,
        dry_run: bool,
    ) -> Result<CommitResult, CommitError> {
        let current = self.base().await.map_err(CommitError::Store)?;
        // A dry run answers as the change would: a stale If-Match fails here too.
        if dry_run
            && let Some(expected) = expected
            && expected != current.generation
        {
            return Err(CommitError::Conflict {
                current: current.generation,
            });
        }
        let empty = Config::default();
        let old = current.config.as_deref().unwrap_or(&empty);
        let (snapshot, mut report) = compile(&config, &self.policy_settings);
        diff_warnings(
            old,
            &config,
            self.policy_settings.default_profile.as_deref(),
            &mut report,
        );
        let Some(snapshot) = snapshot else {
            return Err(CommitError::Invalid(report));
        };
        // Warn about references that cannot be read now (the change is applied anyway).
        if !dry_run {
            self.check_sources(old, &config, &mut report).await;
        }
        let affected = current.affected(&snapshot);
        if dry_run {
            return Ok(CommitResult {
                generation: current.generation,
                report,
                affected_clients: affected,
                dry_run: true,
            });
        }
        // Without If-Match, the change is made against the configuration it was computed from.
        let base = expected.unwrap_or(current.generation);
        let purge_clients = match &current.unreadable {
            None => purged_clients(old, &config),
            Some(text) => self
                .purged_from_unreadable(text, &config)
                .await
                .map_err(CommitError::Store)?,
        };
        let json = serde_json::to_string(&config).map_err(|e| CommitError::Store(e.to_string()))?;
        let generation = self
            .store
            .commit(
                base,
                NewCommit {
                    config: json,
                    actor: actor.to_string(),
                    change: change.to_string(),
                    purge_clients,
                },
            )
            .await
            .map_err(|e| match e {
                kanata_store::Error::Conflict { current } => CommitError::Conflict { current },
                other => CommitError::Store(other.to_string()),
            })?;
        self.logger.audit(Audit::Config {
            actor: actor.to_string(),
            change: change.to_string(),
            generation,
        });
        self.wait_applied(generation).await;
        Ok(CommitResult {
            generation,
            report,
            affected_clients: affected,
            dry_run: false,
        })
    }

    /// The clients to purge when replacing a stored configuration that cannot be read: every
    /// client with state that the new configuration does not keep at the same addresses. The
    /// old clients' names and sources are read leniently from the text; a client whose old
    /// source cannot be read is purged.
    async fn purged_from_unreadable(
        &self,
        text: &str,
        new: &Config,
    ) -> Result<Vec<String>, String> {
        let mut old: HashMap<String, Option<kanata_policy::Sources>> = HashMap::new();
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(text)
            && let Some(clients) = value.get("clients").and_then(|c| c.as_array())
        {
            for c in clients {
                if let Some(name) = c.get("name").and_then(|n| n.as_str()) {
                    let source = c
                        .get("source")
                        .and_then(|s| serde_json::from_value(s.clone()).ok());
                    old.insert(name.to_string(), source);
                }
            }
        }
        let mut names: Vec<String> = self
            .store
            .clients_with_state()
            .await
            .map_err(|e| e.to_string())?;
        names.extend(old.keys().cloned());
        names.sort();
        names.dedup();
        Ok(names
            .into_iter()
            // A default client (`~<ip>`) is its address: its state stays its own.
            .filter(|name| !name.starts_with('~'))
            .filter(|name| {
                let kept = match (new.client(name), old.get(name)) {
                    (Some(n), Some(Some(before))) => n.source.includes(before),
                    _ => false,
                };
                !kept
            })
            .collect())
    }

    /// The configuration changes are made against: the one in use, or, while it is not usable
    /// (stale, or empty after a restart), the store's, so that it can be repaired.
    pub async fn base(&self) -> Result<Base, String> {
        let snapshot = self.snapshot();
        if self.config_ok() {
            return Ok(Base {
                generation: snapshot.generation,
                config: Some(snapshot.config.clone()),
                snapshot: Some(snapshot),
                unreadable: None,
            });
        }
        match self.store.current().await {
            Ok(Some(c)) => {
                let config = Config::from_json(c.config.as_bytes()).ok().map(Arc::new);
                Ok(Base {
                    generation: c.generation,
                    unreadable: config.is_none().then_some(c.config),
                    config,
                    snapshot: None,
                })
            }
            Ok(None) => Ok(Base {
                generation: 0,
                config: Some(Arc::new(Config::default())),
                snapshot: None,
                unreadable: None,
            }),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Waits until this process applied `generation` (or a later one).
    pub async fn wait_applied(&self, generation: u64) {
        let mut rx = self.applied.subscribe();
        let _ =
            tokio::time::timeout(Duration::from_secs(10), rx.wait_for(|g| *g >= generation)).await;
    }

    /// Tries to read the secret references that are new or changed and adds a warning for those
    /// that fail. Probes run concurrently under a short deadline: a source that is down must not
    /// hold up the change (it is applied anyway).
    async fn check_sources(&self, old: &Config, config: &Config, report: &mut Report) {
        const DEADLINE: Duration = Duration::from_secs(2);
        let changed: Vec<(&String, &kanata_policy::config::Secret)> = config
            .secrets
            .iter()
            .filter(|(name, secret)| {
                old.secrets.get(*name) != Some(secret)
                    || old.secret_sources.get(&secret.source)
                        != config.secret_sources.get(&secret.source)
            })
            // Brokers answer per client; they are not probed.
            .filter(|(_, secret)| {
                config
                    .secret_sources
                    .get(&secret.source)
                    .is_some_and(|s| s.kind != kanata_policy::config::SourceType::Grpc)
            })
            .collect();
        if changed.is_empty() {
            return;
        }
        let sources: std::collections::BTreeMap<String, kanata_policy::config::SecretSource> =
            changed
                .iter()
                .filter_map(|(_, s)| {
                    Some((
                        s.source.clone(),
                        config.secret_sources.get(&s.source)?.clone(),
                    ))
                })
                .collect();
        let probe = Secrets::default();
        let configurator = Configurator::default();
        match tokio::time::timeout(
            DEADLINE,
            configurator.apply(&probe, &sources, &self.build_ctx),
        )
        .await
        {
            Ok(errors) => {
                for (name, error) in errors {
                    report.warn(
                        kanata_policy::Issue::new("source-unavailable", error)
                            .resource(format!("secret_sources.{name}")),
                    );
                }
            }
            Err(_) => {
                report.warn(kanata_policy::Issue::new(
                    "source-unavailable",
                    "the secret sources could not be set up in time to check the references",
                ));
                return;
            }
        }
        let probes = changed.iter().map(|(name, secret)| {
            let request = kanata_secrets::ResolveRequest {
                secret: (*name).clone(),
                reference: secret.reference.clone(),
                field: secret.field.clone(),
                client: String::new(),
                profile: String::new(),
                ruleset: String::new(),
                slot: String::new(),
                keys: Default::default(),
            };
            let probe = &probe;
            async move {
                let result =
                    tokio::time::timeout(DEADLINE, probe.get(&secret.source, &request)).await;
                (*name, result)
            }
        });
        for (name, result) in futures_util::future::join_all(probes).await {
            let error = match result {
                Ok(Ok(_)) => continue,
                Ok(Err(error)) => error.to_string(),
                Err(_) => "no answer in time".to_string(),
            };
            report.warn(
                kanata_policy::Issue::new(
                    "secret-unreadable",
                    format!("secret {name:?} cannot be read now: {error}"),
                )
                .resource(format!("secrets.{name}")),
            );
        }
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

/// Issued placeholders, copied from the store.
#[derive(Default)]
pub struct Placeholders {
    map: RwLock<HashMap<String, Arc<Vec<Placeholder>>>>,
}

fn random_id() -> String {
    rand::rng()
        .sample_iter(Alphanumeric)
        .take(24)
        .map(char::from)
        .collect()
}

impl Placeholders {
    async fn get(
        &self,
        store: &dyn Store,
        client: &str,
        effective: &Effective,
    ) -> Result<Arc<Vec<Placeholder>>> {
        if let Some(list) = self.map.read().expect("lock").get(client)
            && effective
                .slots
                .iter()
                .all(|s| list.iter().any(|p| p.slot == s.key))
        {
            return Ok(list.clone());
        }
        let mut list: Vec<Placeholder> = self
            .map
            .read()
            .expect("lock")
            .get(client)
            .map(|l| l.as_ref().clone())
            .unwrap_or_default();
        for slot in &effective.slots {
            if list.iter().any(|p| p.slot == slot.key) {
                continue;
            }
            let key = PlaceholderKey {
                client: client.to_string(),
                slot: slot.key.clone(),
                field: String::new(),
            };
            let mut attempts = 0;
            let value = loop {
                let candidate = slot.placeholder.replacen("{id}", &random_id(), 1);
                match store.placeholder_get_or_create(&key, &candidate).await {
                    Ok(v) => break v,
                    Err(kanata_store::Error::Duplicate) if attempts < 5 => attempts += 1,
                    Err(e) => return Err(e.into()),
                }
            };
            list.push(Placeholder {
                slot: slot.key.clone(),
                value,
            });
        }
        let list = Arc::new(list);
        self.map
            .write()
            .expect("lock")
            .insert(client.to_string(), list.clone());
        Ok(list)
    }

    pub fn forget(&self, client: &str) {
        self.map.write().expect("lock").remove(client);
    }
}

/// What an open connection is, to decide whether a new configuration still allows it.
#[derive(Debug, Clone)]
pub enum ConnKind {
    /// HTTP over a kept-alive connection: each request is checked on its own; only the client
    /// matters here.
    Http,
    Passthrough {
        host: String,
        port: u16,
    },
    Tunnel {
        host: String,
        port: u16,
    },
    WebSocket {
        host: String,
        port: u16,
        tls: bool,
        method: String,
        path: String,
    },
}

struct ConnEntry {
    client: Option<String>,
    source: IpAddr,
    kind: ConnKind,
    cancel: CancellationToken,
}

/// Open connections.
#[derive(Default)]
pub struct Registry {
    next: AtomicU64,
    conns: Mutex<HashMap<u64, ConnEntry>>,
    /// When `default_profile` clients (`~<ip>`) were last active, to release their state.
    defaults_seen: Mutex<HashMap<String, Instant>>,
}

/// Removes the connection from the registry when dropped.
pub struct ConnGuard<'a> {
    registry: &'a Registry,
    id: u64,
    pub cancel: CancellationToken,
}

impl Drop for ConnGuard<'_> {
    fn drop(&mut self) {
        let entry = self.registry.conns.lock().expect("lock").remove(&self.id);
        if let Some(client) = entry.and_then(|e| e.client) {
            self.registry.touch(&client);
        }
    }
}

impl Registry {
    pub fn register(
        &self,
        client: Option<String>,
        source: IpAddr,
        kind: ConnKind,
    ) -> ConnGuard<'_> {
        if let Some(client) = &client {
            self.touch(client);
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let cancel = CancellationToken::new();
        self.conns.lock().expect("lock").insert(
            id,
            ConnEntry {
                client,
                source,
                kind,
                cancel: cancel.clone(),
            },
        );
        ConnGuard {
            registry: self,
            id,
            cancel,
        }
    }

    /// Notes that a client was active (only `default_profile` clients are tracked).
    pub fn touch(&self, client: &str) {
        if client.starts_with('~') {
            self.defaults_seen
                .lock()
                .expect("lock")
                .insert(client.to_string(), Instant::now());
        }
    }

    /// `default_profile` clients with no open connection and no activity for `idle`, forgotten
    /// here. `known` are other such clients (with state in the store): they are tracked from now.
    pub fn idle_defaults(&self, idle: Duration, known: &[String]) -> Vec<String> {
        let now = Instant::now();
        let conns = self.conns.lock().expect("lock");
        let mut seen = self.defaults_seen.lock().expect("lock");
        for name in known {
            if name.starts_with('~') {
                seen.entry(name.clone()).or_insert(now);
            }
        }
        let open = |name: &str| conns.values().any(|c| c.client.as_deref() == Some(name));
        let idle: Vec<String> = seen
            .iter()
            .filter(|(name, at)| now.duration_since(**at) >= idle && !open(name))
            .map(|(name, _)| name.clone())
            .collect();
        for name in &idle {
            seen.remove(name);
        }
        idle
    }

    /// Cancels every connection. Returns how many.
    pub fn cancel_all(&self) -> usize {
        let conns = self.conns.lock().expect("lock");
        conns
            .values()
            .filter(|c| !c.cancel.is_cancelled())
            .for_each(|c| c.cancel.cancel());
        conns.len()
    }

    pub fn count(&self) -> usize {
        self.conns.lock().expect("lock").len()
    }

    pub fn count_by_kind(&self) -> HashMap<&'static str, usize> {
        let mut out = HashMap::new();
        for c in self.conns.lock().expect("lock").values() {
            let kind = match c.kind {
                ConnKind::Http => "http",
                ConnKind::Passthrough { .. } => "passthrough",
                ConnKind::Tunnel { .. } => "tunnel",
                ConnKind::WebSocket { .. } => "websocket",
            };
            *out.entry(kind).or_default() += 1;
        }
        out
    }

    /// Cancels every connection of a client. Returns how many.
    pub fn cancel_client(&self, client: &str) -> usize {
        let conns = self.conns.lock().expect("lock");
        let mut cut = 0;
        for c in conns.values() {
            if !c.cancel.is_cancelled() && c.client.as_deref() == Some(client) {
                c.cancel.cancel();
                cut += 1;
            }
        }
        cut
    }

    /// Cancels the connections the snapshot no longer allows. Returns how many.
    pub fn reevaluate(&self, snapshot: &Snapshot, now: i64) -> usize {
        let conns = self.conns.lock().expect("lock");
        let mut cut = 0;
        for c in conns.values() {
            if c.cancel.is_cancelled() {
                continue;
            }
            if !entry_allowed(c, snapshot, now) {
                c.cancel.cancel();
                cut += 1;
            }
        }
        cut
    }

    /// Checks one connection against the current snapshot, cancelling it when it is no longer
    /// allowed. Connections registered after a decision call this, so that a configuration
    /// applied in between is not missed. Returns whether it is still allowed.
    pub fn recheck(&self, guard: &ConnGuard<'_>, snapshot: &Snapshot, now: i64) -> bool {
        let conns = self.conns.lock().expect("lock");
        let allowed = conns
            .get(&guard.id)
            .is_some_and(|c| !c.cancel.is_cancelled() && entry_allowed(c, snapshot, now));
        if !allowed {
            guard.cancel.cancel();
        }
        allowed
    }
}

fn entry_allowed(c: &ConnEntry, snapshot: &Snapshot, now: i64) -> bool {
    let m = snapshot.client_for(c.source, now);
    match (&m, &c.client) {
        (ClientMatch::Client(_) | ClientMatch::Default { .. }, Some(name))
            if m.name() == Some(name) =>
        {
            still_allowed(m.effective().expect("effective"), &c.kind)
        }
        _ => false,
    }
}

fn still_allowed(effective: &Effective, kind: &ConnKind) -> bool {
    match kind {
        ConnKind::Http => true,
        ConnKind::Passthrough { host, port } => {
            matches!(
                effective.connection(Some(host), *port),
                Connection::Passthrough(_)
            )
        }
        ConnKind::Tunnel { host, port } => {
            matches!(
                effective.connection(Some(host), *port),
                Connection::Tunnel(_)
            )
        }
        ConnKind::WebSocket {
            host,
            port,
            tls,
            method,
            path,
        } => effective
            .check(&Head {
                host,
                sni: tls.then_some(host.as_str()),
                tls: *tls,
                port: *port,
                dns_name: None,
                method,
                path_and_query: path,
                headers: &[],
            })
            .is_ok(),
    }
}
