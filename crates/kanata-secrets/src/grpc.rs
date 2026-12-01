//! The `grpc` source: an external broker decides which value to return (see
//! `proto/kanata/broker/v1/broker.proto`).
//!
//! The broker receives the secret's name and `ref`, the client, profile, ruleset, slot and the keys
//! taken out of the request, and nothing else. Answers are cached per whole request.

use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use hyper_util::rt::TokioIo;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};

use crate::{Answer, CacheHint, FetchError, Provider, ResolveRequest, SecretBytes, Value};

pub mod pb {
    tonic::include_proto!("kanata.broker.v1");
}

use pb::secret_broker_client::SecretBrokerClient;

pub struct GrpcProvider {
    channel: Channel,
    timeout: Duration,
}

/// Mutual TLS files for an `https://` endpoint.
#[derive(Debug, Clone, Default)]
pub struct TlsFiles {
    pub ca: Option<PathBuf>,
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
}

impl GrpcProvider {
    /// Connects lazily to `unix:<path>` or `https://<host>:<port>`.
    pub fn new(endpoint: &str, tls: &TlsFiles, timeout: Duration) -> Result<Self, String> {
        let channel = if let Some(path) = endpoint.strip_prefix("unix:") {
            let path = PathBuf::from(path);
            Endpoint::try_from("http://broker.invalid")
                .map_err(|e| e.to_string())?
                .connect_with_connector_lazy(UnixConnector(path))
        } else if endpoint.starts_with("https://") {
            let mut config = ClientTlsConfig::new();
            if let Some(ca) = &tls.ca {
                let pem = std::fs::read(ca).map_err(|e| format!("read {}: {e}", ca.display()))?;
                config = config.ca_certificate(Certificate::from_pem(pem));
            }
            match (&tls.cert, &tls.key) {
                (Some(cert), Some(key)) => {
                    let cert =
                        std::fs::read(cert).map_err(|e| format!("read {}: {e}", cert.display()))?;
                    let key =
                        std::fs::read(key).map_err(|e| format!("read {}: {e}", key.display()))?;
                    config = config.identity(Identity::from_pem(cert, key));
                }
                (None, None) => {}
                _ => return Err("cert and key must be given together".into()),
            }
            Endpoint::try_from(endpoint.to_string())
                .map_err(|e| e.to_string())?
                .tls_config(config)
                .map_err(|e| e.to_string())?
                .connect_lazy()
        } else {
            return Err("the endpoint must be unix:<path> or https://<host>:<port>".into());
        };
        Ok(Self { channel, timeout })
    }
}

#[derive(Clone)]
struct UnixConnector(PathBuf);

impl tower_service::Service<tonic::transport::Uri> for UnixConnector {
    type Response = TokioIo<tokio::net::UnixStream>;
    type Error = std::io::Error;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = std::io::Result<Self::Response>> + Send>,
    >;

    fn poll_ready(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: tonic::transport::Uri) -> Self::Future {
        let path = self.0.clone();
        Box::pin(async move { Ok(TokioIo::new(tokio::net::UnixStream::connect(path).await?)) })
    }
}

fn to_system_time(t: prost_types::Timestamp) -> Option<SystemTime> {
    let secs = u64::try_from(t.seconds).ok()?;
    let nanos = u32::try_from(t.nanos).ok()?;
    Some(SystemTime::UNIX_EPOCH + Duration::new(secs, nanos))
}

#[async_trait]
impl Provider for GrpcProvider {
    async fn resolve(&self, request: &ResolveRequest) -> Result<(Answer, CacheHint), FetchError> {
        let mut message = tonic::Request::new(pb::ResolveRequest {
            secret: request.secret.clone(),
            r#ref: request.reference.clone(),
            client: request.client.clone(),
            profile: request.profile.clone(),
            ruleset: request.ruleset.clone(),
            slot: request.slot.clone(),
            keys: request.keys.clone().into_iter().collect(),
        });
        message.set_timeout(self.timeout);
        let response = SecretBrokerClient::new(self.channel.clone())
            .resolve(message)
            .await
            .map_err(|status| match status.code() {
                tonic::Code::DeadlineExceeded => FetchError::Timeout,
                tonic::Code::NotFound => FetchError::NotFound,
                tonic::Code::PermissionDenied => FetchError::Denied,
                _ => FetchError::Failed(format!("{}: {}", status.code(), status.message())),
            })?
            .into_inner();
        let mut hint = CacheHint::default();
        match response.cache.and_then(|c| c.policy) {
            Some(pb::cache_policy::Policy::Ttl(d)) => {
                hint.ttl = Some(Duration::new(
                    d.seconds.max(0) as u64,
                    d.nanos.max(0) as u32,
                ));
            }
            Some(pb::cache_policy::Policy::NoStore(true)) => hint.no_store = true,
            _ => {}
        }
        match response.result {
            Some(pb::resolve_response::Result::Value(v)) => {
                if v.fields.is_empty() {
                    return Err(FetchError::Failed("the broker returned no fields".into()));
                }
                let value = Value {
                    fields: v
                        .fields
                        .into_iter()
                        .map(|(k, bytes)| (k, SecretBytes::new(bytes)))
                        .collect(),
                    expires_at: v.expires_at.and_then(to_system_time),
                };
                Ok((Answer::Value(value), hint))
            }
            Some(pb::resolve_response::Result::NoValue(n)) => Ok((Answer::NoValue(n.reason), hint)),
            None => Err(FetchError::Failed(
                "the broker returned an unknown answer".into(),
            )),
        }
    }

    fn per_request(&self) -> bool {
        true
    }

    async fn healthy(&self) -> Option<bool> {
        use tonic_health::pb::HealthCheckRequest;
        use tonic_health::pb::health_check_response::ServingStatus;
        use tonic_health::pb::health_client::HealthClient;
        let mut request = tonic::Request::new(HealthCheckRequest {
            service: String::new(),
        });
        request.set_timeout(self.timeout);
        match HealthClient::new(self.channel.clone()).check(request).await {
            Ok(r) => Some(r.into_inner().status == ServingStatus::Serving as i32),
            Err(_) => Some(false),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::{Outcome, Secrets, SourceSettings};

    struct Broker;

    #[tonic::async_trait]
    impl pb::secret_broker_server::SecretBroker for Broker {
        async fn resolve(
            &self,
            request: tonic::Request<pb::ResolveRequest>,
        ) -> Result<tonic::Response<pb::ResolveResponse>, tonic::Status> {
            let r = request.into_inner();
            let result = match (r.r#ref.as_str(), r.keys.get("app").map(String::as_str)) {
                ("kintone", Some(app)) => Some(pb::resolve_response::Result::Value(pb::Value {
                    fields: HashMap::from([(
                        "value".to_string(),
                        format!("token-{app}-{}", r.client).into_bytes(),
                    )]),
                    expires_at: None,
                })),
                ("kintone", None) => Some(pb::resolve_response::Result::NoValue(pb::NoValue {
                    reason: "no app".into(),
                })),
                ("unknown", _) => None,
                _ => return Err(tonic::Status::permission_denied("no")),
            };
            Ok(tonic::Response::new(pb::ResolveResponse {
                result,
                cache: None,
            }))
        }
    }

    fn request(reference: &str, app: Option<&str>) -> ResolveRequest {
        ResolveRequest {
            secret: "k".into(),
            reference: reference.into(),
            field: None,
            client: "ws-1".into(),
            profile: "p".into(),
            ruleset: "kintone".into(),
            slot: "token".into(),
            keys: app
                .map(|a| [("app".to_string(), a.to_string())].into())
                .unwrap_or_default(),
        }
    }

    #[tokio::test]
    async fn resolves_through_a_broker_on_a_unix_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("broker.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let (_reporter, health) = tonic_health::server::health_reporter();
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(health)
                .add_service(pb::secret_broker_server::SecretBrokerServer::new(Broker))
                .serve_with_incoming(tokio_stream_unix(listener)),
        );
        let provider = GrpcProvider::new(
            &format!("unix:{}", path.display()),
            &TlsFiles::default(),
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(provider.healthy().await, Some(true));
        let secrets = Secrets::default();
        secrets.set_source(
            "broker",
            std::sync::Arc::new(provider),
            SourceSettings::default(),
        );

        let value = |f: crate::Fetched| match f.outcome {
            Outcome::Value(v) => String::from_utf8(v.primary().unwrap().to_vec()).unwrap(),
            Outcome::NoValue(r) => format!("none:{r}"),
        };
        let a = secrets
            .get("broker", &request("kintone", Some("12")))
            .await
            .unwrap();
        assert_eq!(value(a), "token-12-ws-1");
        let b = secrets
            .get("broker", &request("kintone", Some("34")))
            .await
            .unwrap();
        assert_eq!(value(b), "token-34-ws-1");
        // Cached per request.
        assert!(
            secrets
                .get("broker", &request("kintone", Some("12")))
                .await
                .unwrap()
                .from_cache
        );
        let none = secrets
            .get("broker", &request("kintone", None))
            .await
            .unwrap();
        assert_eq!(value(none), "none:no app");
        assert!(matches!(
            secrets.get("broker", &request("unknown", None)).await,
            Err(FetchError::Failed(_))
        ));
        assert_eq!(
            secrets
                .get("broker", &request("other", None))
                .await
                .unwrap_err(),
            FetchError::Denied
        );
    }

    /// Accepted Unix connections as a stream for tonic.
    fn tokio_stream_unix(
        listener: tokio::net::UnixListener,
    ) -> impl futures_core::Stream<Item = std::io::Result<tokio::net::UnixStream>> {
        futures_util::stream::unfold(listener, |l| async move {
            let r = l.accept().await.map(|(s, _)| s);
            Some((r, l))
        })
    }
}
