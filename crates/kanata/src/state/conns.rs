//! Open connections, closed when a new configuration no longer allows them.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use kanata_policy::Snapshot;
use kanata_policy::eval::OpenConnection;
use tokio_util::sync::CancellationToken;

struct ConnEntry {
    client: Option<String>,
    source: IpAddr,
    kind: OpenConnection,
    cancel: CancellationToken,
}

crate::log::labels! {
    /// The kinds of open connections, as counted in the metrics.
    #[derive(Default)]
    pub enum OpenKind {
        #[default]
        Http = "http",
        Passthrough = "passthrough",
        Tunnel = "tunnel",
        WebSocket = "websocket",
    }
}

impl OpenKind {
    fn of(conn: &OpenConnection) -> Self {
        match conn {
            OpenConnection::Http => Self::Http,
            OpenConnection::Passthrough { .. } => Self::Passthrough,
            OpenConnection::Tunnel { .. } => Self::Tunnel,
            OpenConnection::WebSocket { .. } => Self::WebSocket,
        }
    }
}

/// Open connections.
#[derive(Default)]
pub struct Registry {
    next: AtomicU64,
    conns: Mutex<HashMap<u64, ConnEntry>>,
}

/// Removes the connection from the registry when dropped.
pub struct ConnGuard<'a> {
    registry: &'a Registry,
    id: u64,
    pub cancel: CancellationToken,
}

impl Drop for ConnGuard<'_> {
    fn drop(&mut self) {
        self.registry.conns.lock().expect("lock").remove(&self.id);
    }
}

impl Registry {
    pub fn register(
        &self,
        client: Option<String>,
        source: IpAddr,
        kind: OpenConnection,
    ) -> ConnGuard<'_> {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let cancel = CancellationToken::new();
        self.conns.lock().expect("lock").insert(
            id,
            ConnEntry {
                client,
                source,
                kind,
                cancel: cancel.clone(),
            },
        );
        ConnGuard {
            registry: self,
            id,
            cancel,
        }
    }

    /// Cancels every connection. Returns how many were not cancelled already.
    pub fn cancel_all(&self) -> usize {
        let conns = self.conns.lock().expect("lock");
        conns
            .values()
            .filter(|c| !c.cancel.is_cancelled())
            .map(|c| c.cancel.cancel())
            .count()
    }

    pub fn count(&self) -> usize {
        self.conns.lock().expect("lock").len()
    }

    pub fn count_by_kind(&self) -> HashMap<OpenKind, usize> {
        let mut out = HashMap::new();
        for c in self.conns.lock().expect("lock").values() {
            *out.entry(OpenKind::of(&c.kind)).or_default() += 1;
        }
        out
    }

    /// Cancels every connection of a client. Returns how many.
    pub fn cancel_client(&self, client: &str) -> usize {
        let conns = self.conns.lock().expect("lock");
        let mut cut = 0;
        for c in conns.values() {
            if !c.cancel.is_cancelled() && c.client.as_deref() == Some(client) {
                c.cancel.cancel();
                cut += 1;
            }
        }
        cut
    }

    /// Cancels the connections the snapshot no longer allows. Returns how many.
    pub fn reevaluate(&self, snapshot: &Snapshot, now: i64) -> usize {
        let conns = self.conns.lock().expect("lock");
        let mut cut = 0;
        for c in conns.values() {
            if c.cancel.is_cancelled() {
                continue;
            }
            if !entry_allowed(c, snapshot, now) {
                c.cancel.cancel();
                cut += 1;
            }
        }
        cut
    }

    /// Checks one connection against the current snapshot, cancelling it when it is no longer
    /// allowed. Connections registered after a decision call this, so that a configuration
    /// applied in between is not missed. Returns whether it is still allowed.
    pub fn recheck(&self, guard: &ConnGuard<'_>, snapshot: &Snapshot, now: i64) -> bool {
        let conns = self.conns.lock().expect("lock");
        let allowed = conns
            .get(&guard.id)
            .is_some_and(|c| !c.cancel.is_cancelled() && entry_allowed(c, snapshot, now));
        if !allowed {
            guard.cancel.cancel();
        }
        allowed
    }
}

fn entry_allowed(c: &ConnEntry, snapshot: &Snapshot, now: i64) -> bool {
    snapshot.still_allows(c.source, c.client.as_deref(), &c.kind, now)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Connections already cancelled (and still closing) are not counted again.
    #[test]
    fn counts_only_newly_cancelled() {
        let registry = Registry::default();
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let _a = registry.register(None, ip, OpenConnection::Http);
        let _b = registry.register(None, ip, OpenConnection::Http);
        assert_eq!(registry.cancel_all(), 2);
        let _c = registry.register(None, ip, OpenConnection::Http);
        assert_eq!(registry.cancel_all(), 1);
        assert_eq!(registry.cancel_all(), 0);
    }
}
