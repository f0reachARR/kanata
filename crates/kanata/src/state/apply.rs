//! Following the store and switching to each configuration it holds.

use super::*;

impl App {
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

        self.apply_sources(&new).await;
        self.drop_client_state(&old, &new);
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

    /// Sets up the secret sources of a new configuration; the errors are kept for `/readyz`.
    async fn apply_sources(&self, new: &Snapshot) {
        let errors = self
            .configurator
            .apply(&self.secrets, &new.config.secret_sources, &self.build_ctx)
            .await;
        for (name, error) in &errors {
            tracing::error!(source = %name, "cannot set up the secret source: {error}");
        }
        *self.source_errors.lock().expect("lock") = errors;
    }

    /// Drops what clients that changed or went away held: cached values, and for clients removed
    /// or re-addressed, placeholders, fake-ip names and connections.
    fn drop_client_state(&self, old: &Snapshot, new: &Snapshot) {
        let generation = new.generation;
        // Clients that changed or went away.
        for client in affected_clients(old, new) {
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

    /// Drops the state that `default_profile` clients (`~<address>`, removed) left in the store:
    /// their placeholders and fake-ip addresses. Returns them.
    pub async fn purge_former_default_clients(&self) -> Result<Vec<String>> {
        let mut purged = vec![];
        for name in self.store.clients_with_state().await? {
            if name.starts_with('~') {
                self.store.purge_client(&name).await?;
                purged.push(name);
            }
        }
        if !purged.is_empty() {
            tracing::info!(
                clients = purged.len(),
                "dropped the state of former default clients"
            );
        }
        Ok(purged)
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
}
