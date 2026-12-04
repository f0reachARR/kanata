//! Prometheus metrics.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use kanata_policy::BlockReason;

use crate::log::{Decision, DnsDecision, labels};
use crate::state::conns::OpenKind;

labels! {
    /// How a secret was obtained for a request.
    #[derive(Default)]
    pub enum SecretFetch {
        #[default]
        Fetched = "fetched",
        Cached = "cached",
        Failed = "failed",
    }
}

/// The `reason` label of a counted request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RequestReason {
    Block(BlockReason),
    /// The proxy failed (reading the body, reaching the upstream, ...).
    Error,
}

impl RequestReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Block(reason) => reason.as_str(),
            Self::Error => "error",
        }
    }
}

impl From<BlockReason> for RequestReason {
    fn from(reason: BlockReason) -> Self {
        Self::Block(reason)
    }
}

/// Upper bounds of the latency histogram, in seconds.
const BUCKETS: &[f64] = &[0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0];

#[derive(Default)]
struct Histogram {
    counts: Vec<u64>,
    sum: f64,
    count: u64,
}

impl Histogram {
    fn observe(&mut self, seconds: f64) {
        if self.counts.is_empty() {
            self.counts = vec![0; BUCKETS.len()];
        }
        for (i, b) in BUCKETS.iter().enumerate() {
            if seconds <= *b {
                self.counts[i] += 1;
            }
        }
        self.sum += seconds;
        self.count += 1;
    }

    fn render(&self, out: &mut String, name: &str, labels: &str) {
        let sep = if labels.is_empty() { "" } else { "," };
        for (i, b) in BUCKETS.iter().enumerate() {
            let c = self.counts.get(i).copied().unwrap_or(0);
            let _ = writeln!(out, "{name}_bucket{{{labels}{sep}le=\"{b}\"}} {c}");
        }
        let _ = writeln!(
            out,
            "{name}_bucket{{{labels}{sep}le=\"+Inf\"}} {}",
            self.count
        );
        let _ = writeln!(out, "{name}_sum{{{labels}}} {}", self.sum);
        let _ = writeln!(out, "{name}_count{{{labels}}} {}", self.count);
    }
}

#[derive(Default)]
pub struct Metrics {
    pub generation: AtomicU64,
    /// (decision, reason) → count.
    requests: Mutex<BTreeMap<(Decision, Option<RequestReason>), u64>>,
    upstream_latency: Mutex<Histogram>,
    /// (source, result) → count.
    secret_fetches: Mutex<BTreeMap<String, BTreeMap<SecretFetch, u64>>>,
    secret_latency: Mutex<Histogram>,
    dns_queries: Mutex<BTreeMap<DnsDecision, u64>>,
}

impl Metrics {
    pub fn request(&self, decision: Decision, reason: Option<RequestReason>) {
        *self
            .requests
            .lock()
            .expect("lock")
            .entry((decision, reason))
            .or_default() += 1;
    }

    pub fn upstream(&self, latency: Duration) {
        self.upstream_latency
            .lock()
            .expect("lock")
            .observe(latency.as_secs_f64());
    }

    /// `result` is `fetched`, `cached` or `failed`.
    pub fn secret(&self, source: &str, result: SecretFetch, latency: Duration) {
        {
            let mut fetches = self.secret_fetches.lock().expect("lock");
            // The source's name is copied only the first time.
            let by_result = match fetches.get_mut(source) {
                Some(m) => m,
                None => fetches.entry(source.to_string()).or_default(),
            };
            *by_result.entry(result).or_default() += 1;
        }
        if result != SecretFetch::Cached {
            self.secret_latency
                .lock()
                .expect("lock")
                .observe(latency.as_secs_f64());
        }
    }

    pub fn dns(&self, result: DnsDecision) {
        *self
            .dns_queries
            .lock()
            .expect("lock")
            .entry(result)
            .or_default() += 1;
    }

    pub fn render(
        &self,
        clients: usize,
        connections: &std::collections::HashMap<OpenKind, usize>,
    ) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "# TYPE kanata_generation gauge");
        let _ = writeln!(
            out,
            "kanata_generation {}",
            self.generation.load(Ordering::Relaxed)
        );
        let _ = writeln!(out, "# TYPE kanata_clients gauge");
        let _ = writeln!(out, "kanata_clients {clients}");
        let _ = writeln!(out, "# TYPE kanata_connections gauge");
        for kind in OpenKind::ALL {
            let _ = writeln!(
                out,
                "kanata_connections{{kind=\"{kind}\"}} {}",
                connections.get(kind).copied().unwrap_or(0)
            );
        }
        let _ = writeln!(out, "# TYPE kanata_requests_total counter");
        for ((decision, reason), n) in self.requests.lock().expect("lock").iter() {
            let reason = reason.map_or("", RequestReason::as_str);
            let _ = writeln!(
                out,
                "kanata_requests_total{{decision=\"{decision}\",reason=\"{reason}\"}} {n}"
            );
        }
        let _ = writeln!(out, "# TYPE kanata_upstream_seconds histogram");
        self.upstream_latency
            .lock()
            .expect("lock")
            .render(&mut out, "kanata_upstream_seconds", "");
        let _ = writeln!(out, "# TYPE kanata_secret_fetches_total counter");
        for (source, by_result) in self.secret_fetches.lock().expect("lock").iter() {
            for (result, n) in by_result {
                let _ = writeln!(
                    out,
                    "kanata_secret_fetches_total{{source=\"{source}\",result=\"{result}\"}} {n}"
                );
            }
        }
        let _ = writeln!(out, "# TYPE kanata_secret_fetch_seconds histogram");
        self.secret_latency.lock().expect("lock").render(
            &mut out,
            "kanata_secret_fetch_seconds",
            "",
        );
        let _ = writeln!(out, "# TYPE kanata_dns_queries_total counter");
        for (result, n) in self.dns_queries.lock().expect("lock").iter() {
            let _ = writeln!(out, "kanata_dns_queries_total{{result=\"{result}\"}} {n}");
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Labels are written as text, the same as before they were enums.
    #[test]
    fn renders_labels_as_text() {
        let m = Metrics::default();
        m.request(Decision::Blocked, Some(BlockReason::NotAllowed.into()));
        m.request(Decision::Blocked, Some(BlockReason::NotAllowed.into()));
        m.request(Decision::Allowed, None);
        m.secret("vault", SecretFetch::Cached, Duration::ZERO);
        m.secret("vault", SecretFetch::Failed, Duration::ZERO);
        m.dns(DnsDecision::RateLimited);
        let connections = std::collections::HashMap::from([(OpenKind::WebSocket, 3)]);
        let out = m.render(0, &connections);
        for line in [
            "kanata_requests_total{decision=\"blocked\",reason=\"not-allowed\"} 2",
            "kanata_requests_total{decision=\"allowed\",reason=\"\"} 1",
            "kanata_secret_fetches_total{source=\"vault\",result=\"cached\"} 1",
            "kanata_secret_fetches_total{source=\"vault\",result=\"failed\"} 1",
            "kanata_dns_queries_total{result=\"rate-limited\"} 1",
            "kanata_connections{kind=\"websocket\"} 3",
            "kanata_connections{kind=\"http\"} 0",
        ] {
            assert!(out.lines().any(|l| l == line), "{line}\n{out}");
        }
        // Only fetches are timed, not cache hits.
        assert!(
            out.contains("kanata_secret_fetch_seconds_count{} 1"),
            "{out}"
        );
    }
}
