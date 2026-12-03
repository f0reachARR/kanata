//! Open connections, and whether a new configuration still allows them.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use kanata_policy::eval::{Connection, Head};
use kanata_policy::{ClientMatch, Effective, Snapshot};
use tokio_util::sync::CancellationToken;

/// What an open connection is, to decide whether a new configuration still allows it.
#[derive(Debug, Clone)]
pub enum ConnKind {
    /// HTTP over a kept-alive connection: each request is checked on its own; only the client
    /// matters here.
    Http,
    Passthrough {
        host: String,
        port: u16,
    },
    Tunnel {
        host: String,
        port: u16,
    },
    WebSocket {
        host: String,
        port: u16,
        tls: bool,
        method: String,
        path: String,
    },
}

struct ConnEntry {
    client: Option<String>,
    source: IpAddr,
    kind: ConnKind,
    cancel: CancellationToken,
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
        kind: ConnKind,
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

    /// Cancels every connection. Returns how many.
    pub fn cancel_all(&self) -> usize {
        let conns = self.conns.lock().expect("lock");
        conns
            .values()
            .filter(|c| !c.cancel.is_cancelled())
            .for_each(|c| c.cancel.cancel());
        conns.len()
    }

    pub fn count(&self) -> usize {
        self.conns.lock().expect("lock").len()
    }

    pub fn count_by_kind(&self) -> HashMap<&'static str, usize> {
        let mut out = HashMap::new();
        for c in self.conns.lock().expect("lock").values() {
            let kind = match c.kind {
                ConnKind::Http => "http",
                ConnKind::Passthrough { .. } => "passthrough",
                ConnKind::Tunnel { .. } => "tunnel",
                ConnKind::WebSocket { .. } => "websocket",
            };
            *out.entry(kind).or_default() += 1;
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
    let m = snapshot.client_for(c.source, now);
    match (&m, &c.client) {
        (ClientMatch::Client(_), Some(name)) if m.name() == Some(name) => {
            still_allowed(m.effective().expect("effective"), &c.kind)
        }
        _ => false,
    }
}

fn still_allowed(effective: &Effective, kind: &ConnKind) -> bool {
    match kind {
        ConnKind::Http => true,
        ConnKind::Passthrough { host, port } => {
            matches!(
                effective.connection(Some(host), *port),
                Connection::Passthrough(_)
            )
        }
        ConnKind::Tunnel { host, port } => {
            matches!(
                effective.connection(Some(host), *port),
                Connection::Tunnel(_)
            )
        }
        ConnKind::WebSocket {
            host,
            port,
            tls,
            method,
            path,
        } => effective
            .check(&Head {
                host,
                sni: tls.then_some(host.as_str()),
                tls: *tls,
                port: *port,
                dns_name: None,
                method,
                path_and_query: path,
                // An upgrade: a rule that refuses upgrades (an exchange's) closes it.
                headers: &[("upgrade".to_string(), b"websocket".to_vec())],
            })
            .is_ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kanata_policy::{Config, compile};

    /// An open WebSocket is closed when an exchange rule comes to own its path (an exchange
    /// refuses upgrades), and kept under a sign rule.
    #[test]
    fn websockets_are_rechecked_as_upgrades() {
        let text = r#"
api_version = "v1"
[secret_sources.b]
type = "grpc"
endpoint = "unix:/run/broker.sock"
[secrets.s]
source = "b"
ref = "s"
[rulesets.r.slots.session]
placeholder = "s-{id}"
[[rulesets.r.rewrite]]
name = "token"
kind = "exchange"
slot = "session"
hosts = ["idp.example"]
[[rulesets.r.rewrite]]
name = "sign"
kind = "sign"
slot = "session"
hosts = ["sign.example"]
[profiles.p]
rulesets = ["r"]
secrets = { "r.session" = "s" }
[[clients]]
name = "c"
source = "10.0.0.1"
profile = "p"
"#;
        let (snap, report) = compile(
            &Config::from_toml(text).unwrap(),
            &kanata_policy::Settings::default(),
        );
        assert!(report.is_ok(), "{:#?}", report.errors);
        let snap = snap.unwrap();
        let effective = &snap.client("c").unwrap().effective;
        let ws = |host: &str| ConnKind::WebSocket {
            host: host.into(),
            port: 443,
            tls: true,
            method: "GET".into(),
            path: "/ws".into(),
        };
        assert!(!still_allowed(effective, &ws("idp.example")));
        assert!(still_allowed(effective, &ws("sign.example")));
    }
}
