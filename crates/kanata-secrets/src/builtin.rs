//! `env` and `file` sources, for development and simple setups. What they may read is limited by
//! the proxy settings (checked by validation).

use std::path::{Path, PathBuf};

use async_trait::async_trait;

use crate::{Answer, CacheHint, FetchError, Provider, ResolveRequest, Value};

/// Reads the proxy's environment variables.
pub struct EnvProvider;

#[async_trait]
impl Provider for EnvProvider {
    async fn resolve(&self, request: &ResolveRequest) -> Result<(Answer, CacheHint), FetchError> {
        match std::env::var_os(&request.reference) {
            Some(v) => Ok((
                Answer::Value(Value::single(v.into_encoded_bytes())),
                CacheHint::default(),
            )),
            None => Err(FetchError::NotFound),
        }
    }
}

/// Reads files. One trailing newline is removed.
pub struct FileProvider {
    /// Relative references are resolved against this directory.
    pub base: Option<PathBuf>,
    /// Directories the files must be in after resolving symbolic links (empty: no limit).
    pub allowed: Vec<PathBuf>,
}

/// `path` with symbolic links resolved, if it is inside one of `allowed`. Fails when `path`
/// cannot be resolved (it does not exist, say). The resolved path is the one to read, so that a
/// link changed after the check does not lead elsewhere.
fn resolve_within(allowed: &[PathBuf], path: &Path) -> std::io::Result<Option<PathBuf>> {
    let real = std::fs::canonicalize(path)?;
    let inside = allowed
        .iter()
        .any(|dir| std::fs::canonicalize(dir).is_ok_and(|dir| real.starts_with(dir)));
    Ok(inside.then_some(real))
}

/// Reads a file that, after resolving symbolic links, is inside one of `allowed` (any file when
/// empty).
pub fn read_within(allowed: &[PathBuf], path: &Path) -> Result<Vec<u8>, String> {
    let mut path = path.to_path_buf();
    if !allowed.is_empty() {
        path = resolve_within(allowed, &path)
            .map_err(|e| format!("{}: {e}", path.display()))?
            .ok_or_else(|| format!("{} leads outside the allowed directories", path.display()))?;
    }
    std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))
}

fn io_error(e: std::io::Error) -> FetchError {
    match e.kind() {
        std::io::ErrorKind::NotFound => FetchError::NotFound,
        std::io::ErrorKind::PermissionDenied => FetchError::Denied,
        _ => FetchError::Failed(e.to_string()),
    }
}

#[async_trait]
impl Provider for FileProvider {
    async fn resolve(&self, request: &ResolveRequest) -> Result<(Answer, CacheHint), FetchError> {
        let mut path = match &self.base {
            Some(base) => base.join(&request.reference),
            None => PathBuf::from(&request.reference),
        };
        if !self.allowed.is_empty() {
            let allowed = self.allowed.clone();
            path = tokio::task::spawn_blocking(move || resolve_within(&allowed, &path))
                .await
                .map_err(|e| FetchError::Failed(e.to_string()))?
                .map_err(io_error)?
                .ok_or(FetchError::Denied)?;
        }
        match tokio::fs::read(&path).await {
            Ok(mut bytes) => {
                if bytes.ends_with(b"\n") {
                    bytes.pop();
                    if bytes.ends_with(b"\r") {
                        bytes.pop();
                    }
                }
                Ok((Answer::Value(Value::single(bytes)), CacheHint::default()))
            }
            Err(e) => Err(io_error(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::request;

    #[tokio::test]
    async fn symbolic_links_cannot_leave_the_allowed_directories() {
        let dir = tempfile::tempdir().unwrap();
        let allowed = dir.path().join("secrets");
        std::fs::create_dir(&allowed).unwrap();
        std::fs::write(allowed.join("ok"), "value\n").unwrap();
        std::fs::write(dir.path().join("outside"), "private").unwrap();
        std::os::unix::fs::symlink(dir.path().join("outside"), allowed.join("link")).unwrap();
        let provider = FileProvider {
            base: None,
            allowed: vec![allowed.clone()],
        };
        let ok = provider
            .resolve(&request(allowed.join("ok").to_str().unwrap()))
            .await;
        assert!(matches!(ok, Ok((Answer::Value(_), _))));
        let link = provider
            .resolve(&request(allowed.join("link").to_str().unwrap()))
            .await;
        assert_eq!(link.unwrap_err(), FetchError::Denied);
        let missing = provider
            .resolve(&request(allowed.join("none").to_str().unwrap()))
            .await;
        assert_eq!(missing.unwrap_err(), FetchError::NotFound);
        assert!(read_within(std::slice::from_ref(&allowed), &allowed.join("link")).is_err());
    }
}
