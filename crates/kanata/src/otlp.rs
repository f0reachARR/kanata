//! Export of log records to an OpenTelemetry collector (OTLP, gRPC or HTTP/protobuf).
//!
//! Every record written to the request or audit log is also converted into an OTLP log record
//! with the same fields (as attributes prefixed `kanata.`). Records go through a bounded queue
//! and are sent in batches in the background: the request path never waits for the collector,
//! and when the queue is full records are dropped for OTLP only (the log files still have them).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context as _, Result};
use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::collector::logs::v1::logs_service_client::LogsServiceClient;
use opentelemetry_proto::tonic::common::v1::{
    AnyValue, ArrayValue, InstrumentationScope, KeyValue, KeyValueList, any_value,
};
use opentelemetry_proto::tonic::logs::v1::{LogRecord, ResourceLogs, ScopeLogs, SeverityNumber};
use opentelemetry_proto::tonic::resource::v1::Resource;
use tokio::sync::mpsc;

use crate::settings::{Otlp as Settings, OtlpProtocol, ValueFrom};

/// Records sent in one export at most.
const BATCH: usize = 512;
/// Encoded bytes of the records of one export at most: below the 4 MiB that collectors commonly
/// accept per gRPC message, with logged bodies of 16 KiB.
const BATCH_BYTES: usize = 3 << 20;
/// How long records wait to be sent with others.
const FLUSH: Duration = Duration::from_secs(1);
/// One export, connecting included.
const EXPORT_TIMEOUT: Duration = Duration::from_secs(10);
/// Export failures are logged at most this often.
const REPORT_EVERY: Duration = Duration::from_secs(60);

/// Counts, for `/metrics`.
#[derive(Debug, Default)]
pub struct Counters {
    pub exported: AtomicU64,
    pub failed: AtomicU64,
    pub dropped: AtomicU64,
}

/// The sending side: cheap to call from the request path.
pub struct Otlp {
    tx: mpsc::Sender<LogRecord>,
    pub counters: Arc<Counters>,
}

enum Exporter {
    Grpc {
        client: LogsServiceClient<tonic::transport::Channel>,
        headers: Vec<(
            tonic::metadata::AsciiMetadataKey,
            tonic::metadata::AsciiMetadataValue,
        )>,
    },
    Http {
        client: reqwest::Client,
        url: String,
        headers: reqwest::header::HeaderMap,
    },
}

impl Otlp {
    /// Reads the header values, prepares the client and starts sending in the background.
    pub fn start(settings: &Settings) -> Result<Self> {
        let mut headers = Vec::new();
        for (name, from) in &settings.headers {
            let value = match from {
                ValueFrom::Env(var) => std::env::var(var)
                    .with_context(|| format!("log.otlp.headers.{name}: read ${var}"))?,
                ValueFrom::File(path) => std::fs::read_to_string(path)
                    .with_context(|| format!("log.otlp.headers.{name}: read {}", path.display()))?
                    .trim_end()
                    .to_string(),
            };
            headers.push((name.to_ascii_lowercase(), value));
        }
        let ca = settings
            .ca
            .as_ref()
            .map(|p| std::fs::read(p).with_context(|| format!("read {}", p.display())))
            .transpose()?;
        let exporter = match settings.protocol {
            OtlpProtocol::Grpc => {
                let mut endpoint =
                    tonic::transport::Endpoint::from_shared(settings.endpoint.clone())
                        .context("log.otlp.endpoint")?
                        .connect_timeout(EXPORT_TIMEOUT)
                        .timeout(EXPORT_TIMEOUT);
                if settings.endpoint.starts_with("https://") {
                    let mut tls = tonic::transport::ClientTlsConfig::new().with_webpki_roots();
                    if let Some(pem) = &ca {
                        tls = tls.ca_certificate(tonic::transport::Certificate::from_pem(pem));
                    }
                    endpoint = endpoint.tls_config(tls).context("log.otlp TLS")?;
                }
                let headers = headers
                    .iter()
                    .map(|(n, v)| {
                        Ok((
                            n.parse().with_context(|| format!("header name {n:?}"))?,
                            v.parse()
                                .with_context(|| format!("the value of header {n:?}"))?,
                        ))
                    })
                    .collect::<Result<_>>()?;
                Exporter::Grpc {
                    client: LogsServiceClient::new(endpoint.connect_lazy()),
                    headers,
                }
            }
            OtlpProtocol::HttpProtobuf => {
                let mut builder = reqwest::Client::builder()
                    .timeout(EXPORT_TIMEOUT)
                    .redirect(reqwest::redirect::Policy::none())
                    // Directly, like the gRPC client: not through HTTP(S)_PROXY.
                    .no_proxy();
                if let Some(pem) = &ca {
                    builder = builder.add_root_certificate(
                        reqwest::Certificate::from_pem(pem).context("log.otlp.ca")?,
                    );
                }
                let mut map = reqwest::header::HeaderMap::new();
                for (n, v) in &headers {
                    map.insert(
                        reqwest::header::HeaderName::from_bytes(n.as_bytes())
                            .with_context(|| format!("header name {n:?}"))?,
                        v.parse()
                            .with_context(|| format!("the value of header {n:?}"))?,
                    );
                }
                Exporter::Http {
                    client: builder.build().context("log.otlp HTTP client")?,
                    url: http_url(&settings.endpoint),
                    headers: map,
                }
            }
        };
        let resource = Resource {
            attributes: std::iter::once(("service.name", settings.service_name.as_str()))
                .chain(
                    settings
                        .resource
                        .iter()
                        .map(|(k, v)| (k.as_str(), v.as_str())),
                )
                .map(|(k, v)| KeyValue {
                    key: k.to_string(),
                    value: Some(string(v)),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        let (tx, rx) = mpsc::channel(settings.queue);
        let counters = Arc::new(Counters::default());
        tokio::spawn(run(exporter, resource, rx, counters.clone()));
        Ok(Self { tx, counters })
    }

    /// Queues a record; drops it (and counts it) when the queue is full.
    pub fn send(&self, record: LogRecord) {
        if self.tx.try_send(record).is_err() {
            self.counters.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The counters as Prometheus text.
    pub fn render(&self, out: &mut String) {
        use std::fmt::Write as _;
        for (name, value) in [
            ("kanata_otlp_exported_total", &self.counters.exported),
            ("kanata_otlp_failed_total", &self.counters.failed),
            ("kanata_otlp_dropped_total", &self.counters.dropped),
        ] {
            let _ = writeln!(out, "# TYPE {name} counter");
            let _ = writeln!(out, "{name} {}", value.load(Ordering::Relaxed));
        }
    }
}

/// `/v1/logs` on an endpoint without a path.
fn http_url(endpoint: &str) -> String {
    let rest = endpoint.split_once("://").map_or(endpoint, |(_, r)| r);
    if rest.trim_end_matches('/').contains('/') {
        endpoint.to_string()
    } else {
        format!("{}/v1/logs", endpoint.trim_end_matches('/'))
    }
}

async fn run(
    mut exporter: Exporter,
    resource: Resource,
    mut rx: mpsc::Receiver<LogRecord>,
    counters: Arc<Counters>,
) {
    use prost::Message as _;
    let mut reported: Option<Instant> = None;
    // A record that did not fit the previous batch starts the next one.
    let mut next: Option<LogRecord> = None;
    loop {
        let first = match next.take() {
            Some(record) => record,
            None => match rx.recv().await {
                Some(record) => record,
                None => break,
            },
        };
        let mut size = first.encoded_len();
        let mut batch = vec![first];
        let deadline = tokio::time::Instant::now() + FLUSH;
        while batch.len() < BATCH {
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(Some(record)) => {
                    size += record.encoded_len();
                    if size > BATCH_BYTES {
                        next = Some(record);
                        break;
                    }
                    batch.push(record);
                }
                _ => break,
            }
        }
        let n = batch.len() as u64;
        let request = ExportLogsServiceRequest {
            resource_logs: vec![ResourceLogs {
                resource: Some(resource.clone()),
                scope_logs: vec![ScopeLogs {
                    scope: Some(InstrumentationScope {
                        name: "kanata".into(),
                        version: env!("CARGO_PKG_VERSION").into(),
                        ..Default::default()
                    }),
                    log_records: batch,
                    ..Default::default()
                }],
                ..Default::default()
            }],
        };
        match export(&mut exporter, request).await {
            Ok(()) => {
                counters.exported.fetch_add(n, Ordering::Relaxed);
            }
            Err(error) => {
                counters.failed.fetch_add(n, Ordering::Relaxed);
                if reported.is_none_or(|t| t.elapsed() >= REPORT_EVERY) {
                    reported = Some(Instant::now());
                    tracing::warn!("cannot export logs to the OTLP collector: {error:#}");
                }
            }
        }
    }
}

async fn export(exporter: &mut Exporter, request: ExportLogsServiceRequest) -> Result<()> {
    match exporter {
        Exporter::Grpc { client, headers } => {
            let mut request = tonic::Request::new(request);
            for (n, v) in headers.iter() {
                request.metadata_mut().insert(n.clone(), v.clone());
            }
            client
                .export(request)
                .await
                .map_err(|s| anyhow::anyhow!("{}: {}", s.code(), s.message()))?;
        }
        Exporter::Http {
            client,
            url,
            headers,
        } => {
            use prost::Message as _;
            let response = client
                .post(url.as_str())
                .headers(headers.clone())
                .header("content-type", "application/x-protobuf")
                .body(request.encode_to_vec())
                .send()
                .await?;
            if !response.status().is_success() {
                anyhow::bail!("the collector answered {}", response.status());
            }
        }
    }
    Ok(())
}

fn string(s: &str) -> AnyValue {
    AnyValue {
        value: Some(any_value::Value::StringValue(s.to_string())),
    }
}

/// A JSON value as an OTLP value.
fn any(value: &serde_json::Value) -> Option<AnyValue> {
    use any_value::Value;
    let value = match value {
        serde_json::Value::Null => return None,
        serde_json::Value::Bool(b) => Value::BoolValue(*b),
        serde_json::Value::Number(n) => match n.as_i64() {
            Some(i) => Value::IntValue(i),
            None => Value::DoubleValue(n.as_f64().unwrap_or_default()),
        },
        serde_json::Value::String(s) => Value::StringValue(s.clone()),
        serde_json::Value::Array(items) => Value::ArrayValue(ArrayValue {
            values: items.iter().filter_map(any).collect(),
        }),
        serde_json::Value::Object(map) => Value::KvlistValue(KeyValueList {
            values: map
                .iter()
                .filter_map(|(k, v)| {
                    Some(KeyValue {
                        key: k.clone(),
                        value: Some(any(v)?),
                        ..Default::default()
                    })
                })
                .collect(),
        }),
    };
    Some(AnyValue { value: Some(value) })
}

/// Fields that also get their semantic-convention names.
const CONVENTIONS: &[(&str, &str)] = &[
    ("method", "http.request.method"),
    ("host", "server.address"),
    ("port", "server.port"),
    ("status", "http.response.status_code"),
    ("source", "client.address"),
];

/// A log record from a JSON log line: the event name as the body, each field as an attribute
/// named `kanata.<field>` (plus a few semantic-convention names), `WARN` for refusals and
/// failures.
pub fn record(line: &serde_json::Value) -> LogRecord {
    let empty = serde_json::Map::new();
    let fields = line.as_object().unwrap_or(&empty);
    let event = fields
        .get("event")
        .and_then(|e| e.as_str())
        .unwrap_or("log");
    let warn = fields.get("decision").and_then(|d| d.as_str()) == Some("blocked")
        || fields.get("error").is_some_and(|e| !e.is_null());
    let mut attributes: Vec<KeyValue> = fields
        .iter()
        .filter(|(k, _)| k.as_str() != "event" && k.as_str() != "ts")
        .filter_map(|(k, v)| {
            Some(KeyValue {
                key: format!("kanata.{k}"),
                value: Some(any(v)?),
                ..Default::default()
            })
        })
        .collect();
    for (field, name) in CONVENTIONS {
        if let Some(value) = fields.get(*field).and_then(any) {
            attributes.push(KeyValue {
                key: (*name).to_string(),
                value: Some(value),
                ..Default::default()
            });
        }
    }
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or_default();
    let (severity, text) = if warn {
        (SeverityNumber::Warn, "WARN")
    } else {
        (SeverityNumber::Info, "INFO")
    };
    LogRecord {
        time_unix_nano: now,
        observed_time_unix_nano: now,
        severity_number: severity as i32,
        severity_text: text.into(),
        body: Some(string(event)),
        attributes,
        event_name: format!("kanata.{event}"),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_lines() {
        let line = serde_json::json!({
            "seq": 3, "ts": "x", "event": "request", "host": "api.example", "port": 443,
            "method": "POST", "decision": "blocked", "rules": ["a", "b"],
            "body": { "text": "hi", "bytes": 2 }, "reason": null,
        });
        let r = record(&line);
        assert_eq!(r.severity_text, "WARN");
        assert_eq!(r.body, Some(string("request")));
        let get = |k: &str| {
            r.attributes
                .iter()
                .find(|a| a.key == k)
                .map(|a| a.value.clone())
        };
        assert_eq!(get("kanata.host").flatten(), Some(string("api.example")));
        assert_eq!(get("server.address").flatten(), Some(string("api.example")));
        assert!(get("kanata.reason").is_none());
        assert!(get("kanata.ts").is_none());
        assert!(matches!(
            get("kanata.body").flatten().and_then(|v| v.value),
            Some(any_value::Value::KvlistValue(_))
        ));
        let ok = record(&serde_json::json!({ "event": "dns", "decision": "answered" }));
        assert_eq!(ok.severity_text, "INFO");
    }

    #[test]
    fn appends_the_logs_path() {
        assert_eq!(http_url("http://c:4318"), "http://c:4318/v1/logs");
        assert_eq!(http_url("https://c:4318/"), "https://c:4318/v1/logs");
        assert_eq!(http_url("https://c/otlp/v1/logs"), "https://c/otlp/v1/logs");
    }
}
