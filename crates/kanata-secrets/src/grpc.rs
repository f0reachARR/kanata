//! The `grpc` source: an external broker decides which value to return (see
//! `proto/kanata/broker/v2/broker.proto` and `docs/design/broker-v2.md`).
//!
//! For `Resolve`, the broker receives the secret's `ref`, the client, the keys taken out of the
//! request and the client's placeholders for the slot, and nothing else. Answers are cached per
//! whole request (without the placeholders).

use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use hyper_util::rt::TokioIo;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};

use crate::{
    Answer, CacheHint, FetchError, HttpAnswer, HttpRequestMessage, Provider, ResolveRequest,
    RewriteAnswer, RewriteCall, RewriteKind, RewriteMessage, SecretBytes, Value,
};

pub mod pb {
    tonic::include_proto!("kanata.broker.v2");
}

use pb::broker_client::BrokerClient;

pub struct GrpcProvider {
    channel: Channel,
    timeout: Duration,
    rewrite_timeout: Duration,
    /// The largest gRPC message, either way: a body plus room for headers and `state`.
    max_message: usize,
}

/// The most a broker may keep in `state` between the steps of an exchange.
pub const MAX_STATE: usize = 64 * 1024;

/// tonic's default message limit.
const DEFAULT_MESSAGE: usize = 4 * 1024 * 1024;

/// Mutual TLS files for an `https://` endpoint.
#[derive(Debug, Clone, Default)]
pub struct TlsFiles {
    pub ca: Option<PathBuf>,
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
}

impl GrpcProvider {
    /// Connects lazily to `unix:<path>` or `https://<host>:<port>`.
    pub fn new(
        endpoint: &str,
        tls: &TlsFiles,
        timeout: Duration,
        rewrite_timeout: Duration,
    ) -> Result<Self, String> {
        let channel = if let Some(path) = endpoint.strip_prefix("unix:") {
            let path = PathBuf::from(path);
            Endpoint::try_from("http://broker.invalid")
                .map_err(|e| e.to_string())?
                .connect_with_connector_lazy(tower::service_fn(move |_: tonic::transport::Uri| {
                    let path = path.clone();
                    async move {
                        Ok::<_, std::io::Error>(TokioIo::new(
                            tokio::net::UnixStream::connect(path).await?,
                        ))
                    }
                }))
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
        Ok(Self {
            channel,
            timeout,
            rewrite_timeout,
            max_message: DEFAULT_MESSAGE,
        })
    }

    /// Lets messages carry bodies up to `limit` (with room for headers and `state`).
    pub fn with_body_limit(mut self, limit: usize) -> Self {
        self.max_message = DEFAULT_MESSAGE.max(limit.saturating_add(1024 * 1024));
        self
    }

    fn client(&self) -> BrokerClient<Channel> {
        BrokerClient::new(self.channel.clone())
            .max_decoding_message_size(self.max_message)
            .max_encoding_message_size(self.max_message)
    }
}

/// Maps a gRPC status to a fetch error. The message is the broker's and is logged.
fn fetch_error(status: tonic::Status) -> FetchError {
    match status.code() {
        tonic::Code::DeadlineExceeded => FetchError::Timeout,
        tonic::Code::NotFound => FetchError::NotFound,
        tonic::Code::PermissionDenied => FetchError::Denied,
        _ => FetchError::Failed(format!("{}: {}", status.code(), status.message())),
    }
}

fn to_duration(d: prost_types::Duration) -> Duration {
    Duration::new(d.seconds.max(0) as u64, d.nanos.max(0) as u32)
}

/// A broker's answer to a request, checked: a status in `statuses` and headers that are valid
/// HTTP.
pub fn http_answer(
    response: pb::HttpResponse,
    statuses: std::ops::RangeInclusive<u16>,
) -> Result<HttpAnswer, FetchError> {
    let status = u16::try_from(response.status)
        .ok()
        .filter(|s| statuses.contains(s))
        .ok_or_else(|| {
            FetchError::Failed(format!(
                "the broker answered with status {}, outside {}-{}",
                response.status,
                statuses.start(),
                statuses.end()
            ))
        })?;
    let headers = headers_in(response.headers)?;
    Ok(HttpAnswer {
        status,
        headers,
        body: response.body,
    })
}

fn headers_out(headers: &[(String, Vec<u8>)]) -> Vec<pb::Header> {
    headers
        .iter()
        .map(|(name, value)| pb::Header {
            name: name.clone(),
            value: value.clone(),
        })
        .collect()
}

/// Headers from a broker, checked: valid HTTP, names in lower case.
fn headers_in(headers: Vec<pb::Header>) -> Result<Vec<(String, Vec<u8>)>, FetchError> {
    let mut out = Vec::with_capacity(headers.len());
    for h in headers {
        if http::HeaderName::from_bytes(h.name.as_bytes()).is_err()
            || http::HeaderValue::from_bytes(&h.value).is_err()
        {
            return Err(FetchError::Failed(
                "the broker answered with an invalid header".into(),
            ));
        }
        out.push((h.name.to_ascii_lowercase(), h.value));
    }
    Ok(out)
}

/// A request from a broker, checked: headers that are valid HTTP.
fn request_in(request: pb::HttpRequest) -> Result<HttpRequestMessage, FetchError> {
    let headers = headers_in(request.headers)?;
    Ok(HttpRequestMessage {
        method: request.method,
        url: request.url,
        headers,
        body: request.body,
        // kanata decides whether a body was omitted, not the broker.
        body_omitted: false,
    })
}

#[async_trait]
impl Provider for GrpcProvider {
    async fn rewrite(&self, call: RewriteCall) -> Result<RewriteAnswer, FetchError> {
        let message = match call.message {
            RewriteMessage::Request(r) => pb::rewrite_request::Message::Request(pb::HttpRequest {
                headers: headers_out(&r.headers),
                method: r.method,
                url: r.url,
                body: r.body,
                body_omitted: r.body_omitted,
            }),
            RewriteMessage::Response(r) => {
                pb::rewrite_request::Message::Response(pb::HttpResponse {
                    status: u32::from(r.status),
                    headers: headers_out(&r.headers),
                    body: r.body,
                })
            }
        };
        let mut request = tonic::Request::new(pb::RewriteRequest {
            target: Some(pb::Target {
                r#ref: call.reference,
                client: call.client,
                keys: Default::default(),
                placeholders: call.placeholders.into_iter().collect(),
            }),
            rule: call.rule,
            kind: match call.kind {
                RewriteKind::Exchange => pb::Kind::Exchange,
                RewriteKind::Sign => pb::Kind::Sign,
                RewriteKind::Transform => pb::Kind::Transform,
            } as i32,
            state: call.state.to_vec(),
            message: Some(message),
            values: call
                .values
                .iter()
                .map(|(slot, value)| {
                    (
                        slot.clone(),
                        pb::Value {
                            fields: value
                                .fields
                                .iter()
                                .map(|(f, b)| (f.clone(), b.expose().to_vec()))
                                .collect(),
                            expires_at: None,
                        },
                    )
                })
                .collect(),
        });
        request.set_timeout(self.rewrite_timeout);
        let answer = self
            .client()
            .rewrite(request)
            .await
            .map_err(fetch_error)?
            .into_inner();
        let message = match answer.message {
            Some(pb::rewrite_response::Message::Request(r)) => {
                RewriteMessage::Request(request_in(r)?)
            }
            Some(pb::rewrite_response::Message::Response(r)) => {
                RewriteMessage::Response(http_answer(r, 200..=599)?)
            }
            None => {
                return Err(FetchError::Failed(
                    "the broker answered with neither a request nor a response".into(),
                ));
            }
        };
        let state = zeroize::Zeroizing::new(answer.state);
        if state.len() > MAX_STATE {
            return Err(FetchError::Failed(format!(
                "the broker's state is larger than {MAX_STATE} bytes"
            )));
        }
        Ok(RewriteAnswer { state, message })
    }

    async fn resolve(&self, request: &ResolveRequest) -> Result<(Answer, CacheHint), FetchError> {
        let mut message = tonic::Request::new(pb::Target {
            r#ref: request.reference.clone(),
            client: request.client.clone(),
            keys: request.keys.clone().into_iter().collect(),
            placeholders: request.placeholders.clone().into_iter().collect(),
        });
        message.set_timeout(self.timeout);
        let resolution = self
            .client()
            .resolve(message)
            .await
            .map_err(fetch_error)?
            .into_inner();
        let mut hint = CacheHint::default();
        match resolution.ttl.map(to_duration) {
            Some(d) if d.is_zero() => hint.no_store = true,
            Some(d) => hint.ttl = Some(d),
            None => {}
        }
        match (resolution.value, resolution.response) {
            (Some(_), Some(_)) => Err(FetchError::Failed(
                "the broker answered with both a value and a response".into(),
            )),
            (Some(v), None) => {
                if v.fields.is_empty() {
                    return Err(FetchError::Failed("the broker returned no fields".into()));
                }
                let value = Value {
                    fields: v
                        .fields
                        .into_iter()
                        .map(|(k, bytes)| (k, SecretBytes::new(bytes)))
                        .collect(),
                    // A time before 1970 has passed; one beyond what the system can hold never comes.
                    expires_at: v.expires_at.and_then(|t| SystemTime::try_from(t).ok()),
                };
                Ok((Answer::Value(value), hint))
            }
            (None, Some(response)) => {
                Ok((Answer::Respond(http_answer(response, 400..=599)?), hint))
            }
            (None, None) => Ok((Answer::NoValue(resolution.reason), hint)),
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

    fn header(name: &str, value: &str) -> pb::Header {
        pb::Header {
            name: name.into(),
            value: value.as_bytes().to_vec(),
        }
    }

    #[tonic::async_trait]
    impl pb::broker_server::Broker for Broker {
        async fn resolve(
            &self,
            request: tonic::Request<pb::Target>,
        ) -> Result<tonic::Response<pb::Resolution>, tonic::Status> {
            let t = request.into_inner();
            let value = |text: String| pb::Value {
                fields: HashMap::from([("value".to_string(), text.into_bytes())]),
                expires_at: None,
            };
            let response = |status: u32, headers: Vec<pb::Header>| pb::HttpResponse {
                status,
                headers,
                body: b"log in again".to_vec(),
            };
            let resolution = match (t.r#ref.as_str(), t.keys.get("app").map(String::as_str)) {
                ("kintone", Some(app)) => pb::Resolution {
                    value: Some(value(format!("token-{app}-{}", t.client))),
                    ..Default::default()
                },
                ("kintone", None) => pb::Resolution {
                    reason: "no app".into(),
                    ..Default::default()
                },
                // The placeholders reach the broker.
                ("bound", _) => pb::Resolution {
                    value: Some(value(format!(
                        "for-{}",
                        t.placeholders.get("value").cloned().unwrap_or_default()
                    ))),
                    ttl: Some(prost_types::Duration {
                        seconds: 0,
                        nanos: 0,
                    }),
                    ..Default::default()
                },
                ("expired", _) => pb::Resolution {
                    response: Some(response(
                        401,
                        vec![header("WWW-Authenticate", "Bearer error=\"invalid_token\"")],
                    )),
                    ..Default::default()
                },
                ("fake-success", _) => pb::Resolution {
                    response: Some(response(200, vec![])),
                    ..Default::default()
                },
                ("bad-header", _) => pb::Resolution {
                    response: Some(response(401, vec![header("bad header", "x")])),
                    ..Default::default()
                },
                ("both", _) => pb::Resolution {
                    value: Some(value("v".into())),
                    response: Some(response(401, vec![])),
                    ..Default::default()
                },
                // An expiry beyond what the system can hold, and one before 1970.
                ("far-future" | "before-1970", _) => pb::Resolution {
                    value: Some(pb::Value {
                        expires_at: Some(prost_types::Timestamp {
                            seconds: if t.r#ref == "far-future" {
                                i64::MAX
                            } else {
                                -86_400
                            },
                            // Carries into the seconds: past what SystemTime holds for the first.
                            nanos: if t.r#ref == "far-future" {
                                1_500_000_000
                            } else {
                                0
                            },
                        }),
                        ..value("v".into())
                    }),
                    ..Default::default()
                },
                ("no-fields", _) => pb::Resolution {
                    value: Some(pb::Value::default()),
                    ..Default::default()
                },
                _ => return Err(tonic::Status::permission_denied("no")),
            };
            Ok(tonic::Response::new(resolution))
        }

        async fn rewrite(
            &self,
            _: tonic::Request<pb::RewriteRequest>,
        ) -> Result<tonic::Response<pb::RewriteResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("no rewrite"))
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
            placeholders: [("value".to_string(), "ph-1".to_string())].into(),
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
                .add_service(pb::broker_server::BrokerServer::new(Broker))
                .serve_with_incoming(tokio_stream_unix(listener)),
        );
        let provider = GrpcProvider::new(
            &format!("unix:{}", path.display()),
            &TlsFiles::default(),
            Duration::from_secs(2),
            Duration::from_secs(10),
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
            Outcome::Respond(r) => format!("respond:{}", r.status),
        };
        let get = |reference: &'static str, app: Option<&'static str>| {
            let secrets = secrets.clone();
            async move { secrets.get("broker", &request(reference, app)).await }
        };
        assert_eq!(
            value(get("kintone", Some("12")).await.unwrap()),
            "token-12-ws-1"
        );
        assert_eq!(
            value(get("kintone", Some("34")).await.unwrap()),
            "token-34-ws-1"
        );
        // Cached per request.
        assert!(get("kintone", Some("12")).await.unwrap().from_cache);
        assert_eq!(value(get("kintone", None).await.unwrap()), "none:no app");
        // Placeholders are sent, and a zero ttl is not cached.
        assert_eq!(value(get("bound", None).await.unwrap()), "for-ph-1");
        assert!(!get("bound", None).await.unwrap().from_cache);
        // A response in place of a value, cached like no value; its headers are kept.
        let expired = get("expired", None).await.unwrap();
        match &expired.outcome {
            Outcome::Respond(r) => {
                assert_eq!(r.status, 401);
                assert_eq!(r.headers[0].0, "www-authenticate");
                assert_eq!(r.body, b"log in again");
            }
            other => panic!("{other:?}"),
        }
        assert!(get("expired", None).await.unwrap().from_cache);
        // Invalid answers are failures.
        for reference in ["fake-success", "bad-header", "both", "no-fields"] {
            assert!(
                matches!(get(reference, None).await, Err(FetchError::Failed(_))),
                "{reference}"
            );
        }
        assert_eq!(value(get("far-future", None).await.unwrap()), "v");
        assert!(matches!(
            get("before-1970", None).await,
            Err(FetchError::Failed(_))
        ));
        assert_eq!(get("other", None).await.unwrap_err(), FetchError::Denied);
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
