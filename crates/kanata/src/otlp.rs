//! Export of log records to an OpenTelemetry collector (OTLP, gRPC or HTTP/protobuf).
//!
//! Every line written to the request or audit log is also queued, as it is, and converted in
//! the background into an OTLP log record with the same fields (as attributes prefixed
//! `kanata.`), then sent in batches. The request path only copies the line: it never waits for
//! the collector, and when the queue is full (by records or bytes) lines are dropped for OTLP
//! only (the log files still have them).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context as _, Result};
use opentelemetry_proto::tonic::collector::logs::v1::logs_service_client::LogsServiceClient;
use opentelemetry_proto::tonic::collector::logs::v1::{
    ExportLogsPartialSuccess, ExportLogsServiceRequest, ExportLogsServiceResponse,
};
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
/// Bytes of lines waiting to be sent at most (with `queue` records at most).
const QUEUE_BYTES: usize = 64 << 20;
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
    tx: mpsc::Sender<Vec<u8>>,
    /// Bytes of the lines in the queue.
    queued: Arc<AtomicUsize>,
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
    /// Reads the header values and prepares the client; the second value sends in the
    /// background and runs as long as the proxy does.
    pub fn start(settings: &Settings) -> Result<(Self, impl Future<Output = ()> + Send + 'static)> {
        let mut headers = Vec::new();
        for (name, from) in &settings.headers {
            let value = match from {
                // Not `std::env::var`, whose error would show a value that is not UTF-8.
                ValueFrom::Env(var) => std::env::var_os(var)
                    .with_context(|| format!("log.otlp.headers.{name}: ${var} is not set"))?
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("log.otlp.headers.{name}: ${var} is not UTF-8"))?,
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
        if let Some(pem) = &ca {
            use rustls::pki_types::CertificateDer;
            use rustls::pki_types::pem::PemObject as _;
            if CertificateDer::pem_slice_iter(pem).next().is_none() {
                anyhow::bail!("log.otlp.ca holds no certificate");
            }
            if settings.endpoint.starts_with("http://") {
                tracing::warn!("log.otlp.ca is not used: the endpoint is http://");
            }
        }
        let exporter = match settings.protocol {
            OtlpProtocol::Grpc => {
                let mut endpoint =
                    tonic::transport::Endpoint::from_shared(settings.endpoint.clone())
                        .context("log.otlp.endpoint")?
                        .connect_timeout(EXPORT_TIMEOUT)
                        .timeout(EXPORT_TIMEOUT)
                        // A connection that died silently is noticed before the next export.
                        .http2_keep_alive_interval(Duration::from_secs(30))
                        .keep_alive_timeout(Duration::from_secs(10))
                        .tcp_keepalive(Some(Duration::from_secs(60)));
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
                let builder = reqwest::Client::builder()
                    .timeout(EXPORT_TIMEOUT)
                    .redirect(reqwest::redirect::Policy::none())
                    // Directly, like the gRPC client: not through HTTP(S)_PROXY.
                    .no_proxy()
                    // The same trust as the gRPC client: ring, webpki roots and `ca`.
                    .tls_backend_preconfigured(tls_config(ca.as_deref())?);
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
        let queued = Arc::new(AtomicUsize::new(0));
        let task = run(exporter, resource, rx, queued.clone(), counters.clone());
        Ok((
            Self {
                tx,
                queued,
                counters,
            },
            task,
        ))
    }

    /// Queues a log line (JSON, as written to a log); drops it (and counts it) when the queue
    /// is full.
    pub fn send(&self, line: &[u8]) {
        let n = line.len();
        // Room first, so that a dropped line is not copied.
        let permit = if self.queued.fetch_add(n, Ordering::Relaxed) + n > QUEUE_BYTES {
            None
        } else {
            self.tx.try_reserve().ok()
        };
        match permit {
            Some(permit) => permit.send(line.to_vec()),
            None => {
                self.queued.fetch_sub(n, Ordering::Relaxed);
                self.counters.dropped.fetch_add(1, Ordering::Relaxed);
            }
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

/// TLS for the HTTP exporter: ring, the webpki roots and `ca`, like the gRPC client.
fn tls_config(ca: Option<&[u8]>) -> Result<rustls::ClientConfig> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject as _;
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = ca {
        for cert in CertificateDer::pem_slice_iter(pem) {
            roots
                .add(cert.context("log.otlp.ca")?)
                .context("log.otlp.ca")?;
        }
    }
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .context("TLS versions")?
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

/// `/v1/logs` on an endpoint without a path (checked to be an absolute URL without a query).
fn http_url(endpoint: &str) -> String {
    match endpoint.parse::<http::Uri>() {
        Ok(uri) if matches!(uri.path(), "" | "/") => {
            format!("{}/v1/logs", endpoint.trim_end_matches('/'))
        }
        _ => endpoint.to_string(),
    }
}

/// Whether `endpoint` is an `http://` or `https://` URL with a host, no user info and no query.
pub fn has_path(endpoint: &str) -> bool {
    endpoint
        .parse::<http::Uri>()
        .is_ok_and(|uri| !matches!(uri.path(), "" | "/"))
}

/// Whether `endpoint` is valid (see [`has_path`] for gRPC, which uses no path).
pub fn valid_endpoint(endpoint: &str) -> bool {
    endpoint.parse::<http::Uri>().is_ok_and(|uri| {
        matches!(uri.scheme_str(), Some("http" | "https"))
            && uri.host().is_some_and(|h| !h.is_empty())
            && uri.query().is_none()
            // Credentials go in `headers`, not in a URL that may be logged.
            && !uri.authority().is_some_and(|a| a.as_str().contains('@'))
    })
}

async fn run(
    mut exporter: Exporter,
    resource: Resource,
    mut rx: mpsc::Receiver<Vec<u8>>,
    queued: Arc<AtomicUsize>,
    counters: Arc<Counters>,
) {
    use prost::Message as _;
    let mut reported: Option<Instant> = None;
    let mut report = |error: &str| {
        if reported.is_none_or(|t| t.elapsed() >= REPORT_EVERY) {
            reported = Some(Instant::now());
            tracing::warn!("cannot export logs to the OTLP collector: {error}");
        }
    };
    // Lines are converted here, off the request path.
    let convert = |line: Vec<u8>| {
        queued.fetch_sub(line.len(), Ordering::Relaxed);
        let converted = serde_json::from_slice::<serde_json::Value>(&line)
            .ok()
            .map(|value| record(&value));
        if converted.is_none() {
            counters.failed.fetch_add(1, Ordering::Relaxed);
        }
        converted
    };
    // A record that did not fit the previous batch starts the next one.
    let mut next: Option<LogRecord> = None;
    loop {
        let first = match next.take() {
            Some(record) => record,
            None => match rx.recv().await {
                Some(line) => match convert(line) {
                    Some(record) => record,
                    None => continue,
                },
                // Every sender is gone: the proxy is stopping.
                None => std::future::pending().await,
            },
        };
        let mut size = first.encoded_len();
        let mut batch = vec![first];
        let deadline = tokio::time::Instant::now() + FLUSH;
        while batch.len() < BATCH {
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(Some(line)) => {
                    let Some(record) = convert(line) else {
                        continue;
                    };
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
        // One limit for connecting and sending together.
        let exported = tokio::time::timeout(EXPORT_TIMEOUT, export(&mut exporter, request))
            .await
            .unwrap_or_else(|_| Err(anyhow::anyhow!("no answer within {EXPORT_TIMEOUT:?}")));
        match exported {
            Ok(partial) => {
                let rejected = partial
                    .as_ref()
                    .map_or(0, |p| p.rejected_log_records.clamp(0, n as i64) as u64);
                counters.exported.fetch_add(n - rejected, Ordering::Relaxed);
                counters.failed.fetch_add(rejected, Ordering::Relaxed);
                if rejected > 0 {
                    let message = partial.map(|p| cut(&p.error_message)).unwrap_or_default();
                    report(&format!(
                        "the collector rejected {rejected} records: {message}"
                    ));
                }
            }
            Err(error) => {
                counters.failed.fetch_add(n, Ordering::Relaxed);
                report(&format!("{error:#}"));
            }
        }
    }
}

/// Sends a batch; the collector's partial success, if it reported one.
async fn export(
    exporter: &mut Exporter,
    request: ExportLogsServiceRequest,
) -> Result<Option<ExportLogsPartialSuccess>> {
    match exporter {
        Exporter::Grpc { client, headers } => {
            let mut request = tonic::Request::new(request);
            for (n, v) in headers.iter() {
                request.metadata_mut().insert(n.clone(), v.clone());
            }
            let response = client
                .export(request)
                .await
                .map_err(|s| anyhow::anyhow!("{}: {}", s.code(), cut(s.message())))?;
            Ok(response.into_inner().partial_success)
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
            let status = response.status();
            let body = response.bytes().await.unwrap_or_default();
            if !status.is_success() {
                // The collector's reason, cut short (a Status message, or text).
                let reason = cut(&String::from_utf8_lossy(&body));
                anyhow::bail!("the collector answered {status}: {reason}");
            }
            Ok(ExportLogsServiceResponse::decode(body)
                .ok()
                .and_then(|r| r.partial_success))
        }
    }
}

/// Nanoseconds since the epoch of a log line's `ts` (`2026-12-07T01:02:03.456Z`, as
/// [`crate::log::rfc3339`] writes it).
fn unix_nanos(ts: &str) -> Option<u64> {
    let b = ts.as_bytes();
    if b.len() != 24
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[19] != b'.'
        || b[23] != b'Z'
    {
        return None;
    }
    let n = |r: std::ops::Range<usize>| ts.get(r)?.parse::<u32>().ok();
    let month = time::Month::try_from(u8::try_from(n(5..7)?).ok()?).ok()?;
    let date =
        time::Date::from_calendar_date(i32::try_from(n(0..4)?).ok()?, month, n(8..10)? as u8)
            .ok()?;
    let at = time::Time::from_hms_milli(
        n(11..13)? as u8,
        n(14..16)? as u8,
        n(17..19)? as u8,
        n(20..23)? as u16,
    )
    .ok()?;
    u64::try_from(
        time::PrimitiveDateTime::new(date, at)
            .assume_utc()
            .unix_timestamp_nanos(),
    )
    .ok()
}

/// A collector's message, cut short for the log.
fn cut(message: &str) -> String {
    message.chars().take(200).collect()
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
    // Only records about a client's traffic have these meanings (`source` of a secret audit
    // record is the secret source, say).
    let conventions = if matches!(event, "request" | "connection" | "dns") {
        CONVENTIONS
    } else {
        &[]
    };
    for (field, name) in conventions {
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
    // When it happened (the line's `ts`), not when it was converted, which may be much later.
    let at = fields
        .get("ts")
        .and_then(|t| t.as_str())
        .and_then(unix_nanos)
        .unwrap_or(now);
    let (severity, text) = if warn {
        (SeverityNumber::Warn, "WARN")
    } else {
        (SeverityNumber::Info, "INFO")
    };
    LogRecord {
        time_unix_nano: at,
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
        // A secret audit record's `source` is a secret source, not a client address.
        let audit = record(&serde_json::json!({ "event": "secret", "source": "prod-ssm" }));
        assert!(audit.attributes.iter().all(|a| a.key != "client.address"));
        assert!(audit.attributes.iter().any(|a| a.key == "kanata.source"));
    }

    #[test]
    fn records_carry_the_event_time() {
        let r = record(&serde_json::json!({ "event": "dns", "ts": "2026-12-07T01:02:03.456Z" }));
        assert_eq!(r.time_unix_nano, 1_796_605_323_456_000_000);
        assert!(r.observed_time_unix_nano > r.time_unix_nano);
        assert_eq!(unix_nanos("2026-12-07T01:02:03Z"), None);
        let line = crate::log::rfc3339(SystemTime::UNIX_EPOCH + Duration::from_millis(1234));
        assert_eq!(unix_nanos(&line), Some(1_234_000_000));
    }

    #[test]
    fn appends_the_logs_path() {
        assert_eq!(http_url("http://c:4318"), "http://c:4318/v1/logs");
        assert_eq!(http_url("https://c:4318/"), "https://c:4318/v1/logs");
        assert_eq!(http_url("https://c/otlp/v1/logs"), "https://c/otlp/v1/logs");
        assert!(valid_endpoint("https://c:4317"));
        assert!(!valid_endpoint("http://"));
        assert!(!valid_endpoint("https://c:4318?x=1"));
        assert!(!valid_endpoint("c:4317"));
        assert!(!valid_endpoint("https://user:pass@c:4318"));
        assert!(has_path("https://c:4317/prefix"));
        assert!(!has_path("https://c:4317/"));
    }
}
