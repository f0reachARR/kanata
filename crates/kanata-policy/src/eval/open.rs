//! Connections that stay open across configuration changes (passthrough, tunnels, WebSocket):
//! whether a new configuration still allows them.

use std::net::IpAddr;

use super::*;
use crate::compile::Snapshot;

/// What an open connection is, to decide whether a new configuration still allows it.
#[derive(Debug, Clone)]
pub enum OpenConnection {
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

impl Snapshot {
    /// Whether the connection of `client` from `source` is still allowed: the source still
    /// belongs to that client, which has not expired, and its rules still allow the connection.
    pub fn still_allows(
        &self,
        source: IpAddr,
        client: Option<&str>,
        conn: &OpenConnection,
        now_unix: i64,
    ) -> bool {
        self.rules_for(source, client, now_unix)
            .is_ok_and(|effective| effective.still_allows(conn))
    }
}

impl Effective {
    /// Whether these rules still allow a connection opened under earlier ones.
    pub fn still_allows(&self, conn: &OpenConnection) -> bool {
        let effective = self;
        match conn {
            OpenConnection::Http => true,
            OpenConnection::Passthrough { host, port } => {
                matches!(
                    effective.connection(Some(host), *port),
                    Connection::Passthrough(_)
                )
            }
            OpenConnection::Tunnel { host, port } => {
                matches!(
                    effective.connection(Some(host), *port),
                    Connection::Tunnel(_)
                )
            }
            OpenConnection::WebSocket {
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, Settings, compile};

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
        let (snap, report) = compile(&Config::from_toml(text).unwrap(), &Settings::default());
        assert!(report.is_ok(), "{:#?}", report.errors);
        let snap = snap.unwrap();
        let effective = &snap.client("c").unwrap().effective;
        let ws = |host: &str| OpenConnection::WebSocket {
            host: host.into(),
            port: 443,
            tls: true,
            method: "GET".into(),
            path: "/ws".into(),
        };
        assert!(!effective.still_allows(&ws("idp.example")));
        assert!(effective.still_allows(&ws("sign.example")));
    }

    /// A connection stays open only for its own client, before it expires, and while the rules
    /// still relay it the same way.
    #[test]
    fn connections_follow_their_client_and_rules() {
        let text = r#"
api_version = "v1"
[rulesets.r]
[[rulesets.r.rules]]
hosts = ["p.example"]
action = "passthrough"
[profiles.p]
rulesets = ["r"]
[[clients]]
name = "c"
source = "10.0.0.1"
profile = "p"
expires_at = "2030-01-01T00:00:00Z"
"#;
        let (snap, report) = compile(&Config::from_toml(text).unwrap(), &Settings::default());
        assert!(report.is_ok(), "{:#?}", report.errors);
        let snap = snap.unwrap();
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let now = 1_700_000_000;
        let expiry = 1_893_456_000;
        let pass = |host: &str| OpenConnection::Passthrough {
            host: host.into(),
            port: 443,
        };
        assert!(snap.still_allows(ip, Some("c"), &pass("p.example"), now));
        assert!(snap.still_allows(ip, Some("c"), &OpenConnection::Http, now));
        // Another client, or none, at the address.
        assert!(!snap.still_allows(ip, Some("d"), &OpenConnection::Http, now));
        assert!(!snap.still_allows(ip, None, &OpenConnection::Http, now));
        assert!(!snap.still_allows(
            "10.0.0.2".parse().unwrap(),
            Some("c"),
            &OpenConnection::Http,
            now
        ));
        // Expired.
        assert!(!snap.still_allows(ip, Some("c"), &OpenConnection::Http, expiry));
        assert_eq!(
            snap.rules_for(ip, Some("c"), expiry).unwrap_err(),
            BlockReason::ClientExpired
        );
        assert_eq!(
            snap.rules_for(ip, Some("d"), now).unwrap_err(),
            BlockReason::ClientUnknown
        );
        // Not relayed that way (any more).
        assert!(!snap.still_allows(ip, Some("c"), &pass("q.example"), now));
        let tunnel = OpenConnection::Tunnel {
            host: "p.example".into(),
            port: 443,
        };
        assert!(!snap.still_allows(ip, Some("c"), &tunnel, now));
    }
}
