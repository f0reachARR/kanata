//! Request and audit logs.
//!
//! Records are JSON Lines. Bodies, header values and query values are never logged. Recent
//! records are also kept in memory per client for `GET /v1/logs`, and streamed to followers.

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

/// An enum of the values a log field (or metric label) takes, each with its text: `as_str` and
/// the serialized form come from the one list.
macro_rules! labels {
    (
        $(#[$meta:meta])*
        pub enum $name:ident {
            $($(#[$vmeta:meta])* $variant:ident = $text:literal,)+
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
        pub enum $name {
            $($(#[$vmeta])* $variant,)+
        }

        impl $name {
            /// Every value, in declaration order.
            #[allow(dead_code, reason = "not every label set is listed")]
            pub const ALL: &[Self] = &[$(Self::$variant,)+];

            pub fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text,)+
                }
            }
        }

        impl ::serde::Serialize for $name {
            fn serialize<S: ::serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(self.as_str())
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}
pub(crate) use labels;

labels! {
    /// Why an inject rule injected nothing.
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
    }
}

labels! {
    /// What a connection record is about.
    pub enum ConnectionKind {
        /// TLS relayed without decrypting, chosen by SNI.
        #[default]
        Passthrough = "passthrough",
        /// Bytes relayed as is, chosen by the fake-ip name.
        Tunnel = "tunnel",
        /// Refused before reading anything (no HTTP to answer on).
        Blocked = "blocked",
    }
}

labels! {
    /// What became of a DNS query. The last two are only counted: such queries are not logged.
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
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub injected: Vec<Injected>,
    /// Keys that could not be taken out, as `rule:key:reason`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub key_notes: Vec<String>,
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
        })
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
            line.push(b'\n');
            self.requests.lock().expect("lock").write_line(&line);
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
