//! Request and audit logs.
//!
//! Records are JSON Lines. Header values and query values are never logged, and bodies only
//! when an allow rule asks for them (`log_body`): the body as the client sent it, in the request
//! log (and its OTLP export) only. Recent records are also kept in memory per client for
//! `GET /v1/logs`, and streamed to followers, without captured bodies.

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use kanata_policy::eval::BlockReason;
use serde::Serialize;
use tokio::sync::broadcast;

pub(crate) use kanata_policy::labels;

labels! {
    /// Why an inject rule injected nothing.
    #[derive(Default)]
    pub enum Skipped {
        /// The source has no value for the client.
        #[default]
        NoValue = "no-value",
        /// A broker answered the request instead.
        Answered = "answered",
    }
}

labels! {
    /// Where a request is when it is logged.
    #[derive(Default)]
    pub enum RequestPhase {
        /// Refused before reaching the upstream (or answered by the proxy itself).
        #[default]
        Blocked = "blocked",
        /// The response head is on its way to the client; its body is still to come.
        Started = "started",
        Finished = "finished",
    }
}

labels! {
    /// What became of a request or connection.
    #[derive(Default)]
    pub enum Decision {
        #[default]
        Allowed = "allowed",
        Blocked = "blocked",
        /// The rules would block it, but the profile only monitors.
        Monitored = "monitored",
        /// For the proxy itself (its CA, a forwarded internal name).
        Internal = "internal",
        /// Owned by a rewrite rule and handled with the broker.
        Rewritten = "rewritten",
        /// A broker answered instead of the upstream.
        Answered = "answered",
        /// An allow rule's fixed response (`respond`) answered instead of the upstream.
        Responded = "responded",
    }
}

labels! {
    /// What a connection record is about.
    #[derive(Default)]
    pub enum ConnectionKind {
        /// TLS relayed without decrypting, chosen by SNI.
        #[default]
        Passthrough = "passthrough",
        /// Bytes relayed as is, chosen by the fake-ip name.
        Tunnel = "tunnel",
        /// Refused and closed without answering over HTTP.
        Blocked = "blocked",
    }
}

labels! {
    /// What became of a DNS query. The last two are only counted: such queries are not logged.
    #[derive(Default)]
    pub enum DnsDecision {
        Answered = "answered",
        /// No address to give (another record type, a name the client cannot reach).
        #[default]
        Empty = "empty",
        /// Not from a client.
        Refused = "refused",
        /// Asked of the upstream resolver (`resolve` mode).
        Forwarded = "forwarded",
        RateLimited = "rate-limited",
        StoreUnavailable = "store-unavailable",
    }
}

labels! {
    /// Where a relayed connection is when it is logged.
    #[derive(Default)]
    pub enum ConnectionPhase {
        #[default]
        Open = "open",
        Close = "close",
    }
}

/// One line of the request log.
#[derive(Debug, Clone, Serialize)]
pub struct Record {
    pub seq: u64,
    pub ts: String,
    #[serde(flatten)]
    pub event: Event,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event", rename_all = "kebab-case")]
pub enum Event {
    Request(Box<RequestRecord>),
    Connection(Box<ConnectionRecord>),
    Dns(Box<DnsRecord>),
}

impl Record {
    pub fn client(&self) -> Option<&str> {
        self.event.client()
    }
}

impl Event {
    fn client(&self) -> Option<&str> {
        match self {
            Self::Request(r) => r.client.as_deref(),
            Self::Connection(r) => r.client.as_deref(),
            Self::Dns(r) => r.client.as_deref(),
        }
    }

    pub fn decision(&self) -> &'static str {
        match self {
            Self::Request(r) => r.decision.as_str(),
            Self::Connection(r) => r.decision.as_str(),
            Self::Dns(r) => r.decision.as_str(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Injected {
    pub rule: String,
    pub slot: String,
    pub secret: String,
    /// The assignment entry that matched.
    pub entry: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<String>,
    /// Key values that matched a condition without `*`.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub key_values: std::collections::BTreeMap<String, String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub from_cache: bool,
    /// Why nothing was injected.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped: Option<Skipped>,
    /// The broker's reason for `no-value` (logged only, never sent to the client).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct RequestRecord {
    pub phase: RequestPhase,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    pub generation: u64,
    pub host: String,
    pub port: u16,
    pub tls: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    pub method: String,
    pub path: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub query_keys: Vec<String>,
    pub http_version: String,
    pub decision: Decision,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<BlockReason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ruleset: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// Every allow that matched an allowed request (`rule` is one of them).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub injected: Vec<Injected>,
    /// Keys that could not be taken out, as `rule:key:reason`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub key_notes: Vec<String>,
    /// The body the client sent, for allow rules with `log_body` (only in the first record of
    /// the request, and only in the request log).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<CapturedBody>,
    /// Headers the client sent that a restrict rule's header list removed (names only).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub stripped_headers: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_bytes: Option<u64>,
    pub body_scanned: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upgrade: Option<String>,
    /// The route's target (`host:port`) when the request was sent there instead.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub routed_to: Option<String>,
    /// The broker rule that got the request before it was sent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub broker: Option<String>,
}

/// A request body captured for the log (`log_body`), as the client sent it.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct CapturedBody {
    /// The captured bytes as text, when they are UTF-8 (placeholders masked).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// The captured bytes in base64, when they are not UTF-8.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base64: Option<String>,
    /// How many bytes were logged (after masking, so not always the body's bytes).
    pub bytes: usize,
    /// The body was longer than what was captured.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    /// Why nothing was captured (`compressed`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped: Option<&'static str>,
}

impl CapturedBody {
    /// Captures up to `max` bytes of `read` (what was read of the body; `more` when the body
    /// goes on beyond it), with each placeholder, as it is spelled (not percent-encoded or
    /// JSON-escaped), replaced by `<placeholder:slot[.field]>`.
    pub fn capture(
        read: &[u8],
        more: bool,
        max: usize,
        placeholders: &[kanata_policy::eval::Placeholder],
    ) -> Self {
        let markers: Vec<(&[u8], String)> = placeholders
            .iter()
            .filter(|p| !p.value.is_empty())
            .map(|p| {
                let marker = if p.field.is_empty() {
                    format!("<placeholder:{}>", p.slot)
                } else {
                    format!("<placeholder:{}.{}>", p.slot, p.field)
                };
                (p.value.as_bytes(), marker)
            })
            .collect();
        // One pass that stops once `max` bytes are written, so that what is logged is masked
        // whatever the markers' lengths.
        let mut out = Vec::with_capacity(max.min(read.len()));
        let mut i = 0;
        while i < read.len() && out.len() < max {
            let rest = &read[i..];
            if let Some((value, marker)) = markers.iter().find(|(v, _)| rest.starts_with(v)) {
                out.extend_from_slice(marker.as_bytes());
                i += value.len();
            } else if more
                && markers
                    .iter()
                    .any(|(v, _)| v.len() > rest.len() && v.starts_with(rest))
            {
                // The start of a placeholder cut by the end of what was read: left out.
                break;
            } else {
                out.push(read[i]);
                i += 1;
            }
        }
        let truncated = more || i < read.len() || out.len() > max;
        out.truncate(max);
        let text = match std::str::from_utf8(&out) {
            Ok(s) => Some(s.to_string()),
            // Cut in the middle of a character by the limit: the character is left out.
            Err(e) if truncated && e.error_len().is_none() => {
                out.truncate(e.valid_up_to());
                Some(String::from_utf8_lossy(&out).into_owned())
            }
            Err(_) => None,
        };
        let base64 = text.is_none().then(|| {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD.encode(&out)
        });
        Self {
            text,
            base64,
            bytes: out.len(),
            truncated,
            skipped: None,
        }
    }

    /// A body that was not captured, and why.
    pub fn skipped(why: &'static str) -> Self {
        Self {
            skipped: Some(why),
            ..Self::default()
        }
    }

    /// Without the captured bytes (for records kept in memory).
    fn without_bytes(&self) -> Self {
        Self {
            text: None,
            base64: None,
            ..self.clone()
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ConnectionRecord {
    pub phase: ConnectionPhase,
    pub kind: ConnectionKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    pub source: String,
    pub generation: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// The SNI, when it is not the host (a `dns-host-mismatch`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    pub port: u16,
    pub decision: Decision,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<BlockReason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sent_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub received_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct DnsRecord {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    pub source: String,
    pub name: String,
    pub qtype: String,
    pub decision: DnsDecision,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answer: Option<String>,
}

/// One line of the audit log.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event", rename_all = "kebab-case")]
pub enum Audit {
    /// A change through the admin API.
    Config {
        actor: String,
        change: String,
        generation: u64,
    },
    /// A secret was fetched (never the value).
    Secret {
        client: String,
        secret: String,
        source: String,
        from_cache: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
}

enum Target {
    Stdout,
    File(PathBuf, File),
}

struct Sink {
    target: Target,
    /// Writing failed last time: said once, and again when it works.
    failing: bool,
}

impl Sink {
    fn open(path: Option<&PathBuf>) -> std::io::Result<Self> {
        let target = match path {
            Some(p) => Target::File(
                p.clone(),
                File::options().create(true).append(true).open(p)?,
            ),
            None => Target::Stdout,
        };
        Ok(Self {
            target,
            failing: false,
        })
    }

    fn name(&self) -> String {
        match &self.target {
            Target::Stdout => "standard output".into(),
            Target::File(path, _) => path.display().to_string(),
        }
    }

    fn write_line(&mut self, line: &[u8]) {
        let written = match &mut self.target {
            Target::Stdout => std::io::stdout().lock().write_all(line),
            Target::File(_, f) => f.write_all(line),
        };
        match written {
            Err(error) if !self.failing => {
                self.failing = true;
                tracing::error!("cannot write the log to {}: {error}", self.name());
            }
            Ok(()) if self.failing => {
                self.failing = false;
                tracing::info!("writing the log to {} works again", self.name());
            }
            _ => {}
        }
    }

    fn reopen(&mut self) {
        if let Target::File(path, file) = &mut self.target {
            match File::options().create(true).append(true).open(&*path) {
                Ok(f) => *file = f,
                Err(error) => tracing::error!(
                    "cannot reopen {}, still writing to the old file: {error}",
                    path.display()
                ),
            }
        }
    }
}

pub struct Logger {
    requests: Mutex<Sink>,
    audit: Mutex<Sink>,
    memory: Mutex<HashMap<String, VecDeque<Arc<Record>>>>,
    per_client: usize,
    seq: AtomicU64,
    follow: broadcast::Sender<Arc<Record>>,
    /// Every record is also exported here (`log.otlp`).
    otlp: Option<crate::otlp::Otlp>,
    /// Refusals are also kept in the store (`log.denials`).
    denials: Option<crate::denials::Denials>,
}

/// The current time as RFC 3339 with milliseconds.
pub fn now_rfc3339() -> String {
    rfc3339(SystemTime::now())
}

pub fn rfc3339(t: SystemTime) -> String {
    let d = t.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs() as i64;
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    // Civil date from days (Howard Hinnant's algorithm).
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        d.subsec_millis()
    )
}

impl Logger {
    pub fn open(
        requests: Option<&PathBuf>,
        audit: Option<&PathBuf>,
        per_client: usize,
    ) -> std::io::Result<Self> {
        Ok(Self {
            requests: Mutex::new(Sink::open(requests)?),
            audit: Mutex::new(Sink::open(audit)?),
            memory: Mutex::default(),
            per_client,
            seq: AtomicU64::new(1),
            follow: broadcast::Sender::new(1024),
            otlp: None,
            denials: None,
        })
    }

    /// Exports every record to an OTLP collector as well.
    pub fn with_otlp(mut self, otlp: crate::otlp::Otlp) -> Self {
        self.otlp = Some(otlp);
        self
    }

    /// Keeps refusals in the store as well.
    pub fn with_denials(mut self, denials: crate::denials::Denials) -> Self {
        self.denials = Some(denials);
        self
    }

    /// Whether refusals are kept in the store.
    pub fn keeps_denials(&self) -> bool {
        self.denials.is_some()
    }

    /// The OTLP export and denial counters as Prometheus text.
    pub fn render_otlp(&self, out: &mut String) {
        if let Some(otlp) = &self.otlp {
            otlp.render(out);
        }
        if let Some(denials) = &self.denials {
            denials.render(out);
        }
    }

    /// Queues a line, as written to a log, for the OTLP collector (converted off this path).
    fn export(&self, line: &[u8]) {
        if let Some(otlp) = &self.otlp {
            otlp.send(line);
        }
    }

    /// A logger that keeps records in memory only (for tests).
    #[cfg(test)]
    pub fn memory_only(per_client: usize) -> Self {
        Self::open(
            Some(&PathBuf::from("/dev/null")),
            Some(&PathBuf::from("/dev/null")),
            per_client,
        )
        .expect("open /dev/null")
    }

    pub fn log(&self, event: Event) {
        let record = Arc::new(Record {
            seq: self.seq.fetch_add(1, Ordering::Relaxed),
            ts: now_rfc3339(),
            event,
        });
        if let Ok(mut line) = serde_json::to_vec(&*record) {
            self.export(&line);
            line.push(b'\n');
            self.requests.lock().expect("lock").write_line(&line);
        }
        // Captured bodies stay in the request log: not kept in memory nor streamed.
        let record = match &record.event {
            Event::Request(r) if r.body.is_some() => {
                let mut r = r.clone();
                r.body = r.body.as_ref().map(CapturedBody::without_bytes);
                Arc::new(Record {
                    seq: record.seq,
                    ts: record.ts.clone(),
                    event: Event::Request(r),
                })
            }
            _ => record,
        };
        if let Some(denials) = &self.denials {
            denials.offer(&record);
        }
        let client = record.event.client().unwrap_or("-").to_string();
        {
            let mut memory = self.memory.lock().expect("lock");
            let queue = memory.entry(client).or_default();
            if queue.len() >= self.per_client {
                queue.pop_front();
            }
            queue.push_back(record.clone());
        }
        let _ = self.follow.send(record);
    }

    pub fn request(&self, record: RequestRecord) {
        self.log(Event::Request(Box::new(record)));
    }

    pub fn connection(&self, record: ConnectionRecord) {
        self.log(Event::Connection(Box::new(record)));
    }

    pub fn audit(&self, audit: Audit) {
        #[derive(Serialize)]
        struct Line<'a> {
            ts: String,
            #[serde(flatten)]
            audit: &'a Audit,
        }
        if let Ok(mut line) = serde_json::to_vec(&Line {
            ts: now_rfc3339(),
            audit: &audit,
        }) {
            self.export(&line);
            line.push(b'\n');
            self.audit.lock().expect("lock").write_line(&line);
        }
    }

    /// Reopens the log files (after rotation).
    pub fn reopen(&self) {
        self.requests.lock().expect("lock").reopen();
        self.audit.lock().expect("lock").reopen();
    }

    /// Recent records, oldest first.
    pub fn recent(
        &self,
        client: Option<&str>,
        decision: Option<&str>,
        limit: usize,
    ) -> Vec<Arc<Record>> {
        let memory = self.memory.lock().expect("lock");
        let mut out: Vec<Arc<Record>> = memory
            .iter()
            .filter(|(c, _)| client.is_none_or(|want| want == c.as_str()))
            .flat_map(|(_, q)| q.iter().cloned())
            .filter(|r| decision.is_none_or(|d| r.event.decision() == d))
            .collect();
        out.sort_by_key(|r| r.seq);
        let skip = out.len().saturating_sub(limit);
        out.split_off(skip)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Arc<Record>> {
        self.follow.subscribe()
    }

    /// Forgets a removed client's records.
    pub fn forget(&self, client: &str) {
        self.memory.lock().expect("lock").remove(client);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logs_why_a_broker_gave_no_value() {
        let injected = Injected {
            skipped: Some(Skipped::NoValue),
            reason: Some("no token for this app".into()),
            ..Default::default()
        };
        let json = serde_json::to_value(&injected).unwrap();
        assert_eq!(json["skipped"], "no-value");
        assert_eq!(json["reason"], "no token for this app");
        let json = serde_json::to_value(Injected::default()).unwrap();
        assert!(json.get("reason").is_none());
    }

    /// The enums are written as the same text as before.
    #[test]
    fn writes_labels_as_text() {
        let json = |r: &Record| serde_json::to_value(r).unwrap();
        let request = Record {
            seq: 1,
            ts: String::new(),
            event: Event::Request(Box::new(RequestRecord {
                phase: RequestPhase::Finished,
                decision: Decision::Rewritten,
                reason: Some(BlockReason::RewriteFailed),
                ..Default::default()
            })),
        };
        assert_eq!(json(&request)["phase"], "finished");
        assert_eq!(json(&request)["decision"], "rewritten");
        assert_eq!(json(&request)["reason"], "rewrite-failed");
        let connection = Record {
            seq: 2,
            ts: String::new(),
            event: Event::Connection(Box::new(ConnectionRecord {
                phase: ConnectionPhase::Close,
                kind: ConnectionKind::Tunnel,
                ..Default::default()
            })),
        };
        assert_eq!(json(&connection)["phase"], "close");
        assert_eq!(json(&connection)["kind"], "tunnel");
    }

    #[test]
    fn formats_times() {
        assert_eq!(rfc3339(SystemTime::UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
        let t = SystemTime::UNIX_EPOCH + std::time::Duration::from_millis(1_796_083_200_250);
        assert_eq!(rfc3339(t), "2026-12-01T00:00:00.250Z");
        let t = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(951_782_400);
        assert_eq!(rfc3339(t), "2000-02-29T00:00:00.000Z");
    }

    #[test]
    fn keeps_recent_records_per_client() {
        let logger = Logger::memory_only(2);
        for (client, decision) in [
            ("a", Decision::Allowed),
            ("a", Decision::Blocked),
            ("b", Decision::Allowed),
            ("a", Decision::Allowed),
        ] {
            logger.request(RequestRecord {
                client: Some(client.into()),
                decision,
                ..Default::default()
            });
        }
        assert_eq!(logger.recent(Some("a"), None, 10).len(), 2);
        assert_eq!(logger.recent(None, Some("allowed"), 10).len(), 2);
        assert_eq!(logger.recent(None, None, 1)[0].seq, 4);
    }
}

#[cfg(test)]
mod capture_tests {
    use super::CapturedBody;
    use kanata_policy::eval::Placeholder;

    #[test]
    fn masks_cuts_and_encodes() {
        let placeholders = [
            Placeholder {
                slot: "api.key".into(),
                field: String::new(),
                value: "k-AAAA".into(),
            },
            Placeholder {
                slot: "oauth.session".into(),
                field: "access_token".into(),
                value: "at-BBBB".into(),
            },
        ];
        let c = CapturedBody::capture(
            b"{\"a\":\"k-AAAA\",\"b\":\"at-BBBB\"}",
            false,
            100,
            &placeholders,
        );
        assert_eq!(
            c.text.as_deref(),
            Some(
                "{\"a\":\"<placeholder:api.key>\",\"b\":\"<placeholder:oauth.session.access_token>\"}"
            )
        );
        assert!(!c.truncated);
        // Masked before cutting, so no part of a placeholder is left.
        let c = CapturedBody::capture(b"xx k-AAAA", false, 5, &placeholders);
        assert_eq!(c.text.as_deref(), Some("xx <p"));
        assert!(c.truncated);
        // A character cut by the limit is left out; bytes that are not UTF-8 go in base64.
        let c = CapturedBody::capture("aé".as_bytes(), false, 2, &[]);
        assert_eq!(c.text.as_deref(), Some("a"));
        assert_eq!(c.bytes, 1);
        // Not cut: a body ending in an incomplete character is not text.
        let c = CapturedBody::capture(&[b'a', 0xc3], false, 10, &[]);
        assert!(c.base64.is_some(), "{c:?}");
        // Markers shorter than the placeholders they replace pull later bytes in: still masked.
        let long = Placeholder {
            slot: "a.k".into(),
            field: String::new(),
            value: "sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUVWX".into(),
        };
        let body = format!("{0} {0} {0} {0}", long.value);
        for max in 1..body.len() {
            for read in [max, max + 10, max + 40, body.len()] {
                let read = read.min(body.len());
                let c = CapturedBody::capture(
                    &body.as_bytes()[..read],
                    read < body.len(),
                    max,
                    std::slice::from_ref(&long),
                );
                let text = c.text.unwrap();
                assert!(!text.contains("sk-ant-api03-ABC"), "{max}: {text}");
            }
        }
        let c = CapturedBody::capture(&[0xff, 0x00], true, 10, &[]);
        assert_eq!(c.base64.as_deref(), Some("/wA="));
        assert!(c.truncated);
        assert_eq!(c.bytes, 2);
    }
}
