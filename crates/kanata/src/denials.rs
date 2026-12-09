//! Refused requests and connections, kept in the store and numbered, for callers that must not
//! miss any (`GET /v1/denials`). The request log and `GET /v1/logs` may drop records; these are
//! written in batches off the request path, and when the queue is full the number of records
//! that could not be kept is itself kept, so a reader always knows.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use kanata_store::{DenialLimits, NewDenial, Store};
use tokio::sync::mpsc;

use crate::log::{Decision, Event, Record};

/// Records written in one transaction at most.
const BATCH: usize = 256;
/// Longest string kept in a record (path, host, SNI, error, ...), in bytes.
const MAX_TEXT: usize = 1024;
/// Most items of a list kept in a record (query keys, rules, ...).
const MAX_ITEMS: usize = 32;

/// The record with long strings and lists cut, so that what a client sends bounds the store by
/// bytes too, not only by count. Cut strings end with `…`.
fn bounded(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(s) if s.len() > MAX_TEXT => {
            let mut end = MAX_TEXT;
            while !s.is_char_boundary(end) {
                end -= 1;
            }
            s.truncate(end);
            s.push('…');
        }
        serde_json::Value::Array(items) => {
            items.truncate(MAX_ITEMS);
            items.iter_mut().for_each(bounded);
        }
        serde_json::Value::Object(map) => map.values_mut().for_each(bounded),
        _ => {}
    }
}

#[derive(Default)]
struct Counters {
    kept: AtomicU64,
    /// Not kept: the queue was full, or the store failed.
    dropped: AtomicU64,
    /// Dropped since the last marker was kept.
    unreported: AtomicU64,
}

pub struct Denials {
    tx: mpsc::Sender<NewDenial>,
    counters: Arc<Counters>,
}

/// Whether a record is a refusal to keep: a request or connection the rules blocked (not one
/// only monitored).
fn is_denial(record: &Record) -> bool {
    match &record.event {
        Event::Request(r) => r.decision == Decision::Blocked,
        Event::Connection(c) => c.decision == Decision::Blocked,
        Event::Dns(_) => false,
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or_default()
}

impl Denials {
    /// The queue and the task that writes it to the store.
    pub fn start(
        store: Arc<dyn Store>,
        limits: DenialLimits,
        queue: usize,
    ) -> (Self, impl Future<Output = ()> + Send + 'static) {
        let (tx, rx) = mpsc::channel(queue.max(1));
        let counters = Arc::new(Counters::default());
        let task = write(store, limits, rx, counters.clone());
        (Self { tx, counters }, task)
    }

    /// Queues the record if it is a refusal. Never waits: a full queue counts it as dropped.
    /// The record is the one kept in memory (captured bodies already left out).
    pub fn offer(&self, record: &Record) {
        if !is_denial(record) {
            return;
        }
        let Ok(mut value) = serde_json::to_value(record) else {
            return;
        };
        bounded(&mut value);
        let json = value.to_string();
        let denial = NewDenial {
            at_ms: now_ms(),
            client: record.client().unwrap_or_default().to_string(),
            record: json,
        };
        if self.tx.try_send(denial).is_err() {
            self.counters.dropped.fetch_add(1, Ordering::Relaxed);
            self.counters.unreported.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The counters as Prometheus text.
    pub fn render(&self, out: &mut String) {
        use std::fmt::Write as _;
        for (name, value) in [
            ("kanata_denials_kept_total", &self.counters.kept),
            ("kanata_denials_dropped_total", &self.counters.dropped),
        ] {
            let _ = writeln!(out, "# TYPE {name} counter");
            let _ = writeln!(out, "{name} {}", value.load(Ordering::Relaxed));
        }
    }
}

/// The marker kept in place of records that were not: `{"event": "dropped", "count": n}`.
fn marker(count: u64) -> NewDenial {
    NewDenial {
        at_ms: now_ms(),
        client: String::new(),
        record: serde_json::json!({
            "ts": crate::log::now_rfc3339(),
            "event": "dropped",
            "count": count,
        })
        .to_string(),
    }
}

async fn write(
    store: Arc<dyn Store>,
    limits: DenialLimits,
    mut rx: mpsc::Receiver<NewDenial>,
    counters: Arc<Counters>,
) {
    let mut failing = false;
    loop {
        let mut batch = Vec::with_capacity(BATCH);
        // Wakes up for the next record, or now and then to report drops on their own.
        match tokio::time::timeout(Duration::from_secs(1), rx.recv()).await {
            Ok(Some(d)) => batch.push(d),
            Ok(None) => return,
            Err(_) => {}
        }
        while batch.len() < BATCH {
            match rx.try_recv() {
                Ok(d) => batch.push(d),
                Err(_) => break,
            }
        }
        let unreported = counters.unreported.swap(0, Ordering::Relaxed);
        if unreported > 0 {
            batch.insert(0, marker(unreported));
        }
        if batch.is_empty() {
            continue;
        }
        let n = batch.len() as u64 - u64::from(unreported > 0);
        match store.denials_append(batch, limits).await {
            Ok(()) => {
                counters.kept.fetch_add(n, Ordering::Relaxed);
                if failing {
                    failing = false;
                    tracing::info!("keeping denials in the store works again");
                }
            }
            Err(error) => {
                // Lost: counted, and reported by the next marker that is kept.
                counters.dropped.fetch_add(n, Ordering::Relaxed);
                counters
                    .unreported
                    .fetch_add(n + unreported, Ordering::Relaxed);
                if !failing {
                    failing = true;
                    tracing::error!("cannot keep denials in the store: {error}");
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log::{RequestPhase, RequestRecord};

    fn blocked(path: &str) -> Record {
        Record {
            seq: 1,
            ts: "t".into(),
            event: Event::Request(Box::new(RequestRecord {
                phase: RequestPhase::Blocked,
                client: Some("c".into()),
                path: path.into(),
                decision: Decision::Blocked,
                ..Default::default()
            })),
        }
    }

    #[tokio::test]
    async fn records_that_do_not_fit_are_counted_and_reported() {
        let store: Arc<dyn Store> = Arc::new(kanata_store::SqliteStore::memory().unwrap());
        let limits = DenialLimits {
            total: 100,
            per_client: 100,
        };
        let (denials, task) = Denials::start(store.clone(), limits, 1);
        // The writer is not running yet: one fits in the queue, two do not.
        for p in ["/a", "/b", "/c"] {
            denials.offer(&blocked(p));
        }
        // Allowed requests are not offered at all.
        let mut allowed = blocked("/ok");
        if let Event::Request(r) = &mut allowed.event {
            r.decision = Decision::Allowed;
        }
        denials.offer(&allowed);
        let writer = tokio::spawn(task);
        let mut page = store.denials(0, 10, None).await.unwrap();
        for _ in 0..100 {
            if page.records.len() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            page = store.denials(0, 10, None).await.unwrap();
        }
        writer.abort();
        let records: Vec<serde_json::Value> = page
            .records
            .iter()
            .map(|d| serde_json::from_str(&d.record).unwrap())
            .collect();
        assert_eq!(records.len(), 2, "{records:?}");
        assert_eq!(records[0]["event"], "dropped");
        assert_eq!(records[0]["count"], 2);
        assert_eq!(records[1]["path"], "/a");
        let mut out = String::new();
        denials.render(&mut out);
        assert!(out.contains("kanata_denials_dropped_total 2"), "{out}");
        assert!(out.contains("kanata_denials_kept_total 1"), "{out}");
    }
}
