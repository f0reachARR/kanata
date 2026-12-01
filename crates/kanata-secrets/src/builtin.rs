//! `env` and `file` sources, for development and simple setups. What they may read is limited by
//! the proxy settings (checked by validation).

use std::path::PathBuf;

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
}

#[async_trait]
impl Provider for FileProvider {
    async fn resolve(&self, request: &ResolveRequest) -> Result<(Answer, CacheHint), FetchError> {
        let path = match &self.base {
            Some(base) => base.join(&request.reference),
            None => PathBuf::from(&request.reference),
        };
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
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(FetchError::NotFound),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Err(FetchError::Denied),
            Err(e) => Err(FetchError::Failed(e.to_string())),
        }
    }
}
