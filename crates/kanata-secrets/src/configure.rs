//! Building providers from the configuration's secret sources.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kanata_policy::config::{SecretSource, SourceType};

use crate::{EnvProvider, FileProvider, Provider, Secrets, SourceSettings};

/// Proxy-wide inputs for building providers.
#[derive(Debug, Clone, Default)]
pub struct BuildContext {
    /// The base directory for relative `file` references.
    pub file_base: Option<std::path::PathBuf>,
}

/// The settings of a source from its configuration.
pub fn settings(source: &SecretSource) -> SourceSettings {
    let default_timeout = match source.kind {
        SourceType::Grpc => Duration::from_secs(2),
        _ => Duration::from_secs(5),
    };
    SourceSettings {
        ttl: source.cache_ttl.map_or(Duration::from_secs(300), |d| d.0),
        max_stale: source.max_stale.map(|d| d.0),
        timeout: source.timeout.map_or(default_timeout, |d| d.0),
    }
}

/// Builds one provider.
pub async fn build(source: &SecretSource, ctx: &BuildContext) -> Result<Arc<dyn Provider>, String> {
    match source.kind {
        SourceType::Env => Ok(Arc::new(EnvProvider)),
        SourceType::File => Ok(Arc::new(FileProvider {
            base: ctx.file_base.clone(),
        })),
        other => Err(format!(
            "{} sources are not supported by this build",
            other.as_str()
        )),
    }
}

/// Keeps the providers in line with the configuration, rebuilding only changed sources.
#[derive(Default)]
pub struct Configurator {
    current: Mutex<HashMap<String, SecretSource>>,
}

impl Configurator {
    /// Applies the sources. Returns the sources that could not be built (they are removed, and
    /// fetching from them fails).
    pub async fn apply(
        &self,
        secrets: &Secrets,
        sources: &BTreeMap<String, SecretSource>,
        ctx: &BuildContext,
    ) -> Vec<(String, String)> {
        let previous = self.current.lock().expect("lock").clone();
        let mut errors = Vec::new();
        for (name, source) in sources {
            if previous.get(name) == Some(source) {
                continue;
            }
            match build(source, ctx).await {
                Ok(provider) => secrets.set_source(name, provider, settings(source)),
                Err(error) => {
                    secrets.remove_source(name);
                    errors.push((name.clone(), error));
                }
            }
        }
        for name in previous.keys().filter(|n| !sources.contains_key(*n)) {
            secrets.remove_source(name);
        }
        let mut current = self.current.lock().expect("lock");
        *current = sources.clone().into_iter().collect();
        for (name, _) in &errors {
            current.remove(name);
        }
        errors
    }
}
