//! Validating and committing changes to the configuration.

use std::collections::BTreeMap;

use kanata_policy::compile::{changed_secrets, purged_from_text};
use kanata_policy::config::{Secret, SecretSource};
use kanata_policy::reach::{ReachGrowth, reach_growth};

use super::*;

/// How long probing the secret references of a change may take: a source that is down must not
/// hold up the change (it is applied anyway).
const PROBE_DEADLINE: Duration = Duration::from_secs(2);

/// Why a change was refused.
#[derive(Debug)]
pub enum CommitError {
    /// Validation found errors.
    Invalid(Report),
    /// `If-Match` did not match.
    Conflict {
        current: u64,
    },
    Store(String),
}

/// The configuration changes are made against, and the generation it has.
pub struct Base {
    pub generation: u64,
    pub config: BaseConfig,
}

/// Which configuration a [`Base`] has.
pub enum BaseConfig {
    /// The one in use, with its compiled form.
    InUse(Arc<Snapshot>),
    /// The store's, which is not in use.
    Stored(Arc<Config>),
    /// The store's text, which cannot even be read as a configuration.
    Unreadable(String),
}

impl Base {
    /// The configuration, unless it cannot be read.
    pub fn config(&self) -> Option<&Arc<Config>> {
        match &self.config {
            BaseConfig::InUse(snapshot) => Some(&snapshot.config),
            BaseConfig::Stored(config) => Some(config),
            BaseConfig::Unreadable(_) => None,
        }
    }

    /// Destinations that clients' secrets gain in `new` (all of them when the configuration in
    /// use is unknown).
    pub fn reach_growth(
        &self,
        new: &Snapshot,
        settings: &kanata_policy::Settings,
    ) -> Vec<ReachGrowth> {
        match &self.config {
            BaseConfig::InUse(s) => reach_growth(Some(s), new),
            BaseConfig::Stored(config) => {
                let (old, _) = kanata_policy::compile(config, settings);
                reach_growth(old.as_ref(), new)
            }
            BaseConfig::Unreadable(_) => reach_growth(None, new),
        }
    }

    /// Clients whose configuration differs in `new`.
    pub fn affected(&self, new: &Snapshot) -> Vec<String> {
        match &self.config {
            BaseConfig::InUse(s) => affected_clients(s, new),
            // The stored configuration is not in use: every client of either may change.
            BaseConfig::Stored(_) | BaseConfig::Unreadable(_) => {
                let mut all: Vec<String> = self
                    .config()
                    .into_iter()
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
    /// Destinations that clients' secrets gain with the change.
    pub reach_growth: Vec<ReachGrowth>,
    pub dry_run: bool,
}

impl App {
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
        let old = current.config().map_or(&empty, |c| &**c);
        let (snapshot, mut report) = compile(&config, &self.policy_settings);
        diff_warnings(old, &config, &mut report);
        let Some(snapshot) = snapshot else {
            return Err(CommitError::Invalid(report));
        };
        // Warn about references that cannot be read now (the change is applied anyway).
        if !dry_run {
            self.check_sources(old, &config, &mut report).await;
        }
        let affected = current.affected(&snapshot);
        let growth = current.reach_growth(&snapshot, &self.policy_settings);
        if dry_run {
            return Ok(CommitResult {
                generation: current.generation,
                report,
                affected_clients: affected,
                reach_growth: growth,
                dry_run: true,
            });
        }
        // Without If-Match, the change is made against the configuration it was computed from.
        let base = expected.unwrap_or(current.generation);
        let purge_clients = match &current.config {
            BaseConfig::InUse(_) | BaseConfig::Stored(_) => purged_clients(old, &config),
            BaseConfig::Unreadable(text) => self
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
            reach_growth: growth,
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
        let with_state = self
            .store
            .clients_with_state()
            .await
            .map_err(|e| e.to_string())?;
        Ok(purged_from_text(text, new, with_state))
    }

    /// The configuration changes are made against: the one in use, or, while it is not usable
    /// (stale, or empty after a restart), the store's, so that it can be repaired.
    pub async fn base(&self) -> Result<Base, String> {
        let snapshot = self.snapshot();
        if self.config_ok() {
            return Ok(Base {
                generation: snapshot.generation,
                config: BaseConfig::InUse(snapshot),
            });
        }
        match self.store.current().await {
            Ok(Some(c)) => {
                let config = match Config::from_json(c.config.as_bytes()) {
                    Ok(config) => BaseConfig::Stored(Arc::new(config)),
                    Err(_) => BaseConfig::Unreadable(c.config),
                };
                Ok(Base {
                    generation: c.generation,
                    config,
                })
            }
            Ok(None) => Ok(Base {
                generation: 0,
                config: BaseConfig::Stored(Arc::new(Config::default())),
            }),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Waits until this process applied `generation` (or a later one).
    pub async fn wait_applied(&self, generation: u64) {
        let mut rx = self.applied.subscribe();
        let waited =
            tokio::time::timeout(Duration::from_secs(10), rx.wait_for(|g| *g >= generation)).await;
        if !matches!(waited, Ok(Ok(_))) {
            // Committed all the same: the answer goes out, and the generation applies later.
            tracing::warn!(
                generation,
                applied = *self.applied.borrow(),
                "the committed configuration is not applied after 10 seconds"
            );
        }
    }

    /// Tries to read the secret references that are new or changed and adds a warning for those
    /// that fail. Probes run concurrently under a short deadline: a source that is down must not
    /// hold up the change (it is applied anyway).
    async fn check_sources(&self, old: &Config, config: &Config, report: &mut Report) {
        let changed = changed_secrets(old, config);
        if changed.is_empty() {
            return;
        }
        let Some(probe) = self.probe_sources(config, &changed, report).await else {
            return;
        };
        let probes = changed.iter().map(|(name, secret)| {
            let request = kanata_secrets::ResolveRequest {
                secret: (*name).clone(),
                reference: secret.reference.clone(),
                field: secret.field.clone(),
                ..Default::default()
            };
            let probe = &probe;
            async move {
                let result =
                    tokio::time::timeout(PROBE_DEADLINE, probe.get(&secret.source, &request)).await;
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
                    kanata_policy::IssueCode::SecretUnreadable,
                    format!("secret {name:?} cannot be read now: {error}"),
                )
                .resource(format!("secrets.{name}")),
            );
        }
    }

    /// Sets up, apart from the ones in use, the sources of the secrets to probe. `None` when
    /// they could not be set up in time.
    async fn probe_sources(
        &self,
        config: &Config,
        changed: &[(&String, &Secret)],
        report: &mut Report,
    ) -> Option<Secrets> {
        let sources: BTreeMap<String, SecretSource> = changed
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
            PROBE_DEADLINE,
            configurator.apply(&probe, &sources, &self.build_ctx),
        )
        .await
        {
            Ok(errors) => {
                for (name, error) in errors {
                    report.warn(
                        kanata_policy::Issue::new(
                            kanata_policy::IssueCode::SourceUnavailable,
                            error,
                        )
                        .resource(format!("secret_sources.{name}")),
                    );
                }
                Some(probe)
            }
            Err(_) => {
                report.warn(kanata_policy::Issue::new(
                    kanata_policy::IssueCode::SourceUnavailable,
                    "the secret sources could not be set up in time to check the references",
                ));
                None
            }
        }
    }
}
