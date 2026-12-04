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
    /// Directories `file` sources and token files may read (checked again after resolving
    /// symbolic links). Empty means no limit (tests).
    pub file_refs: Vec<std::path::PathBuf>,
    /// The largest body handed to or taken from a broker (`limits.body_scan`); gRPC messages
    /// may be this much larger than tonic's default.
    pub body_limit: usize,
}

/// The settings of a source from its configuration.
pub fn settings(source: &SecretSource) -> SourceSettings {
    let defaults = SourceSettings::default();
    let default_timeout = match source.kind {
        SourceType::Grpc => Duration::from_secs(2),
        SourceType::AwsSsm
        | SourceType::AwsSecretsmanager
        | SourceType::OnePasswordConnect
        | SourceType::File
        | SourceType::Env => defaults.timeout,
    };
    SourceSettings {
        ttl: source.cache_ttl.map_or(defaults.ttl, |d| d.0),
        max_stale: source.max_stale.map(|d| d.0),
        timeout: source.timeout.map_or(default_timeout, |d| d.0),
        rewrite_timeout: source
            .rewrite_timeout
            .map_or(defaults.rewrite_timeout, |d| d.0),
    }
}

/// Builds one provider.
pub async fn build(source: &SecretSource, ctx: &BuildContext) -> Result<Arc<dyn Provider>, String> {
    match source.kind {
        SourceType::Env => Ok(Arc::new(EnvProvider)),
        SourceType::File => Ok(Arc::new(FileProvider {
            base: ctx.file_base.clone(),
            allowed: ctx.file_refs.clone(),
        })),
        SourceType::AwsSsm => {
            let config =
                crate::aws::sdk_config(source.region.as_deref(), source.assume_role.as_deref())
                    .await;
            Ok(Arc::new(crate::aws::SsmProvider::new(&config)))
        }
        SourceType::AwsSecretsmanager => {
            let config =
                crate::aws::sdk_config(source.region.as_deref(), source.assume_role.as_deref())
                    .await;
            Ok(Arc::new(crate::aws::SecretsManagerProvider::new(&config)))
        }
        SourceType::Grpc => {
            let endpoint = source
                .endpoint
                .as_deref()
                .ok_or("a grpc source needs endpoint")?;
            let tls = crate::grpc::TlsFiles {
                ca: source.ca.as_ref().map(Into::into),
                cert: source.cert.as_ref().map(Into::into),
                key: source.key.as_ref().map(Into::into),
            };
            let settings = settings(source);
            Ok(Arc::new(
                crate::grpc::GrpcProvider::new(
                    endpoint,
                    &tls,
                    settings.timeout,
                    settings.rewrite_timeout,
                )?
                .with_body_limit(ctx.body_limit),
            ))
        }
        SourceType::OnePasswordConnect => {
            let url = source
                .url
                .as_deref()
                .ok_or("a 1password-connect source needs url")?;
            let token = match (&source.token_env, &source.token_file) {
                (Some(var), _) => std::env::var(var)
                    .map_err(|_| format!("the environment variable {var} is not set"))?,
                (None, Some(file)) => crate::builtin::read_within(&ctx.file_refs, file.as_ref())
                    .and_then(|b| {
                        String::from_utf8(b).map_err(|_| "the token file is not text".into())
                    })
                    .map_err(|e| format!("read {file}: {e}"))?
                    .trim()
                    .to_string(),
                (None, None) => {
                    return Err("a 1password-connect source needs token_env or token_file".into());
                }
            };
            let ca = source.ca.as_ref().map(std::path::PathBuf::from);
            Ok(Arc::new(crate::onepassword::OnePasswordProvider::new(
                url,
                token,
                ca.as_deref(),
            )?))
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Every source type of the configuration can be built.
    #[tokio::test]
    async fn builds_every_source_type() {
        let dir = tempfile::tempdir().unwrap();
        let token = dir.path().join("token");
        std::fs::write(&token, "t\n").unwrap();
        let config = kanata_policy::Config::from_toml(&format!(
            r#"
api_version = "v1"
[secret_sources.ssm]
type = "aws-ssm"
region = "ap-northeast-1"
[secret_sources.sm]
type = "aws-secretsmanager"
region = "ap-northeast-1"
[secret_sources.broker]
type = "grpc"
endpoint = "unix:/nonexistent.sock"
[secret_sources.op]
type = "1password-connect"
url = "http://127.0.0.1:1"
token_file = "{}"
[secret_sources.file]
type = "file"
[secret_sources.env]
type = "env"
"#,
            token.display()
        ))
        .unwrap();
        let secrets = Secrets::default();
        let errors = Configurator::default()
            .apply(&secrets, &config.secret_sources, &BuildContext::default())
            .await;
        assert!(errors.is_empty(), "{errors:?}");
        let mut names = secrets.source_names();
        names.sort();
        assert_eq!(names, ["broker", "env", "file", "op", "sm", "ssm"]);
    }
}
