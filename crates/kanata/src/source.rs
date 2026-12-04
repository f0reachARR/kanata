//! Where the configuration comes from: the file in `static` mode, the admin API in `managed` mode.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use kanata_policy::Config;

use crate::settings::ConfigMode;
use crate::state::{App, CommitError};

/// Parses a configuration file: TOML, or JSON by extension (as the admin API exports it).
pub fn parse_config(path: &Path, text: &str) -> Result<Config> {
    let config = if path.extension().is_some_and(|e| e == "json") {
        Config::from_json(text.as_bytes())
    } else {
        Config::from_toml(text)
    };
    config.map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))
}

/// Reads the configuration file and commits it when it differs from the store's.
pub async fn sync_file(app: &App) -> Result<()> {
    let path = app
        .settings
        .config_file
        .as_ref()
        .context("no config_file")?;
    let text = tokio::fs::read_to_string(path)
        .await
        .with_context(|| format!("read {}", path.display()))?;
    let config = parse_config(path, &text)?;
    // An unchanged file is still validated: the settings it is checked against may have changed
    // since it was stored.
    let unchanged = app
        .store
        .current()
        .await?
        .is_some_and(|c| Config::from_json(c.config.as_bytes()).ok().as_ref() == Some(&config));
    match app
        .commit(
            config,
            None,
            "file",
            &format!("load {}", path.display()),
            unchanged,
        )
        .await
    {
        Ok(result) => {
            for w in &result.report.warnings {
                tracing::warn!(code = w.code.as_str(), "{}", w.message);
            }
            Ok(())
        }
        Err(CommitError::Invalid(report)) => {
            let errors: Vec<String> = report
                .errors
                .iter()
                .map(|e| format!("{}: {}", e.code, e.message))
                .collect();
            anyhow::bail!(
                "{} is not valid:\n  {}",
                path.display(),
                errors.join("\n  ")
            )
        }
        Err(other) => anyhow::bail!("cannot commit {}: {other:?}", path.display()),
    }
}

/// Prepares the configuration at startup.
pub async fn startup(app: &App) -> Result<()> {
    match app.settings.mode {
        ConfigMode::Static => sync_file(app).await,
        ConfigMode::Managed => {
            if app.store.current().await?.is_none() && app.settings.config_file.is_some() {
                sync_file(app).await?;
            }
            Ok(())
        }
    }
}

/// In `static` mode, reloads the file when it changes.
pub async fn watch_file(app: Arc<App>) {
    let Some(path) = app.settings.config_file.clone() else {
        return;
    };
    let modified = |p: &std::path::Path| std::fs::metadata(p).and_then(|m| m.modified()).ok();
    let mut last: Option<SystemTime> = modified(&path);
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    loop {
        tick.tick().await;
        let now = modified(&path);
        if now != last {
            last = now;
            reload(&app).await;
        }
    }
}

/// Reloads the file (on change or `SIGHUP`). A file that is not valid is reported and ignored.
pub async fn reload(app: &App) {
    if app.settings.mode != ConfigMode::Static {
        return;
    }
    if let Err(error) = sync_file(app).await {
        tracing::error!("keeping the current configuration: {error:#}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_toml_or_json_by_extension() {
        let toml = parse_config(Path::new("c.toml"), "api_version = \"v1\"\n").unwrap();
        let json = parse_config(Path::new("c.json"), r#"{"api_version": "v1"}"#).unwrap();
        assert_eq!(toml, json);
        assert!(parse_config(Path::new("c.toml"), r#"{"api_version": "v1"}"#).is_err());
    }
}
