//! Proxy-wide settings from the startup file. They cannot be changed through the admin API; a
//! restart applies them.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use ipnet::IpNet;
use kanata_policy::DnsMode;
use kanata_policy::config::DurationStr;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConfigMode {
    /// Changed through the admin API and kept in the store.
    #[default]
    Managed,
    /// The configuration file is the source of truth; reloaded on change or `SIGHUP`.
    Static,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Interception {
    /// No `REDIRECT` or `TPROXY`: clients reach the listeners directly (for example `fake-ip`
    /// addresses held by the proxy host). Only ports 80 and 443 are known.
    None,
    /// `REDIRECT` in the same host or namespace; the original destination is read from the socket.
    #[default]
    Redirect,
    /// `TPROXY`; the local address of the accepted socket is the original destination.
    Tproxy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    #[serde(default)]
    pub mode: ConfigMode,
    /// The resource configuration (TOML). In `static` mode it is the source of truth; in
    /// `managed` mode it is committed once when the store is empty.
    #[serde(default)]
    pub config_file: Option<PathBuf>,
    /// Where the store (SQLite) and generated CA live.
    pub state_dir: PathBuf,
    /// The name of this proxy in the store (several proxies may share one).
    #[serde(default)]
    pub node: Option<String>,
    #[serde(default = "default_internal_host")]
    pub internal_host: String,
    #[serde(default)]
    pub internal_host_aliases: Vec<String>,
    #[serde(default)]
    pub listen: Listen,
    #[serde(default)]
    pub admin: Admin,
    #[serde(default)]
    pub dns: Dns,
    #[serde(default)]
    pub ca: Ca,
    #[serde(default)]
    pub assertion: Assertion,
    #[serde(default)]
    pub upstream: Upstream,
    #[serde(default)]
    pub private: Private,
    #[serde(default)]
    pub secrets: SecretAccess,
    #[serde(default)]
    pub log: Log,
    #[serde(default)]
    pub limits: Limits,
    /// Internal host names whose requests are forwarded to another server.
    #[serde(default)]
    pub forward: Vec<Forward>,
}

fn default_internal_host() -> String {
    "proxy.internal".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listen {
    /// Plain HTTP (the clients' port 80).
    #[serde(default)]
    pub http: Vec<SocketAddr>,
    /// TLS (the clients' port 443).
    #[serde(default)]
    pub https: Vec<SocketAddr>,
    /// Any port: the original destination port comes from `REDIRECT` or `TPROXY`.
    #[serde(default)]
    pub transparent: Vec<SocketAddr>,
    #[serde(default)]
    pub interception: Interception,
    /// Accept PROXY protocol v2 from these addresses (a trusted L4 load balancer).
    #[serde(default)]
    pub proxy_protocol_from: Vec<IpNet>,
}

impl Default for Listen {
    fn default() -> Self {
        Self {
            http: vec!["0.0.0.0:8080".parse().expect("addr")],
            https: vec!["0.0.0.0:8443".parse().expect("addr")],
            transparent: vec![],
            interception: Interception::Redirect,
            proxy_protocol_from: vec![],
        }
    }
}

/// Where the admin API listens, and the CLI connects, by default.
pub const DEFAULT_ADMIN_SOCKET: &str = "/run/kanata/admin.sock";

/// The settings file the proxy reads by default.
pub const DEFAULT_SETTINGS: &str = "/etc/kanata/kanata.toml";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Admin {
    /// The admin API's Unix socket (mode 600).
    pub socket: PathBuf,
    /// Health checks and metrics (`/healthz`, `/readyz`, `/metrics`) over plain HTTP.
    pub metrics: Option<SocketAddr>,
    /// The admin API over TCP with mutual TLS (optional). Needs `tls_cert`, `tls_key` and
    /// `client_ca`; every caller must present a certificate signed by `client_ca`.
    pub listen: Option<SocketAddr>,
    /// The server certificate chain and key (PEM).
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    /// The CA certificates that sign callers' certificates (PEM).
    pub client_ca: Option<PathBuf>,
}

impl Default for Admin {
    fn default() -> Self {
        Self {
            socket: DEFAULT_ADMIN_SOCKET.into(),
            metrics: None,
            listen: None,
            tls_cert: None,
            tls_key: None,
            client_ca: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Dns {
    pub mode: DnsMode,
    pub listen: Vec<SocketAddr>,
    /// The `fake-ip` range for IPv4.
    pub range: IpNet,
    /// The `fake-ip` range for IPv6 (`AAAA` is answered only when set).
    pub range6: Option<IpNet>,
    pub ttl: u32,
    /// Assignments per client before old ones are reused.
    pub max_per_client: usize,
    /// Queries per second per client.
    pub rate_per_client: f64,
    /// For `resolve`: the upstream resolver.
    pub upstream: Option<SocketAddr>,
    /// For `resolve`: the address given for names the client cannot reach (the proxy's).
    pub answer: Option<std::net::IpAddr>,
}

impl Default for Dns {
    fn default() -> Self {
        Self {
            mode: DnsMode::Off,
            listen: vec![],
            range: "198.18.0.0/15".parse().expect("range"),
            range6: None,
            ttl: 60,
            max_per_client: 4096,
            rate_per_client: 100.0,
            upstream: None,
            answer: None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Ca {
    /// The CA certificate and key (PEM). Generated in the state directory when omitted.
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    /// Other CA certificates still published by `/ca.pem` (while moving to a new CA).
    pub publish: Vec<PathBuf>,
}

/// Assertions added to routed requests (`route.assertion`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Assertion {
    /// `iss` of the assertions (default: `internal_host`). Proxies sharing a cache may share it.
    pub issuer: Option<String>,
    /// The Ed25519 signing key (PKCS#8 PEM). Generated in the state directory when omitted.
    pub key: Option<PathBuf>,
    /// The key scopes are computed with (at least 32 bytes, base64). Generated in the state
    /// directory when omitted; proxies sharing a cache share it.
    pub scope_key: Option<PathBuf>,
    /// Public keys (JWK or JWKS files) published besides the current one, while rotating.
    pub publish: Vec<PathBuf>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Upstream {
    /// An HTTP proxy to reach upstreams through (`http://host:port`). Names are still resolved
    /// and checked by kanata, and the proxy is asked to connect to the checked address.
    pub proxy: Option<String>,
    /// Extra CA certificates (PEM files) trusted for upstream TLS.
    pub ca: Vec<PathBuf>,
    /// Connect to another address for a host and port, like curl's `--connect-to`
    /// (`"example.com:443=127.0.0.1:8443"`). For development and tests; the address is still
    /// checked.
    pub connect_to: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Private {
    /// Internal ranges that may be reached anyway (loopback, link-local and the proxy's own
    /// addresses are only reachable when listed here, and then only for `allow_private` rules).
    pub allow: Vec<IpNet>,
    /// Ranges that belong to the proxy host besides the addresses its interfaces have at start,
    /// for example the host side of a link created for each new VM. They are treated as the
    /// proxy's own addresses: reachable only when also listed in `allow`.
    pub own: Vec<IpNet>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecretAccess {
    /// Path prefixes `file` sources may read.
    pub file_refs: Vec<String>,
    /// Environment variable prefixes `env` sources may read.
    pub env_refs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Log {
    /// The request log (JSON Lines). Reopened on `SIGHUP`. Standard output when omitted.
    pub file: Option<PathBuf>,
    /// The audit log (admin changes, secret fetches). Standard output when omitted.
    pub audit: Option<PathBuf>,
    /// Recent records kept in memory per client for `GET /v1/logs`.
    pub memory: usize,
    /// Bytes of a request body captured by `log_body` (at most `limits.body_scan`).
    pub body_max: usize,
    /// Export every record to an OpenTelemetry collector as well.
    pub otlp: Option<Otlp>,
    /// Refused requests and connections kept in the store for `GET /v1/denials`, in total
    /// (0: not kept).
    pub denials: usize,
    /// At most this many of them per client (the oldest go first).
    pub denials_per_client: usize,
}

/// OTLP log export (`[log.otlp]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Otlp {
    /// `https://host:port` or `http://host:port` (for HTTP, `/v1/logs` is appended unless the
    /// URL already has a path).
    pub endpoint: String,
    #[serde(default)]
    pub protocol: OtlpProtocol,
    /// Headers sent with every export (authentication), each read from an environment variable
    /// or a file at start.
    #[serde(default)]
    pub headers: std::collections::BTreeMap<String, ValueFrom>,
    /// Extra CA certificates (PEM) for an `https://` endpoint.
    #[serde(default)]
    pub ca: Option<PathBuf>,
    #[serde(default = "default_service_name")]
    pub service_name: String,
    /// Resource attributes added to every record.
    #[serde(default)]
    pub resource: std::collections::BTreeMap<String, String>,
    /// Records waiting to be sent; beyond it, records are dropped for OTLP (and counted).
    #[serde(default = "default_otlp_queue")]
    pub queue: usize,
}

fn default_service_name() -> String {
    "kanata".into()
}

fn default_otlp_queue() -> usize {
    2048
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum OtlpProtocol {
    #[default]
    #[serde(rename = "grpc")]
    Grpc,
    #[serde(rename = "http/protobuf")]
    HttpProtobuf,
}

/// A value read at start, from an environment variable or a file (kept out of the settings).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "lowercase")]
pub enum ValueFrom {
    Env(String),
    File(PathBuf),
}

impl Default for Log {
    fn default() -> Self {
        Self {
            file: None,
            audit: None,
            memory: 1000,
            body_max: 16 * 1024,
            otlp: None,
            denials: 100_000,
            denials_per_client: 10_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    /// Bodies up to this size are read and inspected.
    pub body_scan: usize,
    /// A request body of unknown length read for inspection that pauses this long is forwarded
    /// uninspected (a streaming request).
    pub body_idle: DurationStr,
    /// How long a connection may wait for (or take to send) a request head; this also closes
    /// idle kept-alive connections.
    pub idle_timeout: DurationStr,
    /// How long the upstream may take to answer with a response head once the request body has
    /// been sent.
    pub upstream_timeout: DurationStr,
    /// How long the first bytes of a connection and the TLS handshake may take.
    pub handshake_timeout: DurationStr,
    /// Connecting to an upstream.
    pub connect_timeout: DurationStr,
    /// Per client: `sign` rewrites, and broker rules counted separately (they carry API
    /// traffic), per second.
    pub sign_rate: f64,
    /// Per client: the burst of `sign` rewrites and broker rules above `sign_rate`.
    pub sign_burst: u32,
    /// Per client: `sign` rewrites and broker rules at a time.
    pub sign_concurrency: usize,
    /// Per client: `exchange` rewrites, per second.
    pub exchange_rate: f64,
    /// Per client: the burst of `exchange` rewrites above `exchange_rate`.
    pub exchange_burst: u32,
    /// Per client: `exchange` rewrites at a time.
    pub exchange_concurrency: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            body_scan: 1 << 20,
            body_idle: DurationStr(Duration::from_millis(500)),
            upstream_timeout: DurationStr(Duration::from_secs(300)),
            idle_timeout: DurationStr(Duration::from_secs(300)),
            handshake_timeout: DurationStr(Duration::from_secs(10)),
            connect_timeout: DurationStr(Duration::from_secs(10)),
            sign_rate: 100.0,
            sign_burst: 200,
            sign_concurrency: 32,
            exchange_rate: 10.0,
            exchange_burst: 20,
            exchange_concurrency: 4,
        }
    }
}

impl Limits {
    /// The limits of the secret cache: the per-client rewrite limits from here, the rest at
    /// their defaults.
    pub fn secrets(&self) -> kanata_secrets::Limits {
        kanata_secrets::Limits {
            sign_rate: self.sign_rate,
            sign_burst: f64::from(self.sign_burst),
            sign_concurrency: self.sign_concurrency,
            exchange_rate: self.exchange_rate,
            exchange_burst: f64::from(self.exchange_burst),
            exchange_concurrency: self.exchange_concurrency,
            ..kanata_secrets::Limits::default()
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Forward {
    /// The internal host name (`ask.chloe.internal`).
    pub host: String,
    /// `unix:<path>` or `http://<host>:<port>`.
    pub to: String,
}

impl Settings {
    pub fn load(path: &Path) -> Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        let settings: Self =
            toml::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
        settings.check()?;
        Ok(settings)
    }

    fn check(&self) -> Result<()> {
        if self.mode == ConfigMode::Static && self.config_file.is_none() {
            anyhow::bail!("mode = \"static\" needs config_file");
        }
        for f in &self.forward {
            if !(f.to.starts_with("unix:") || f.to.starts_with("http://")) {
                anyhow::bail!("forward.to must be unix:<path> or http://<host>:<port>");
            }
        }
        if self.admin.listen.is_some()
            && (self.admin.tls_cert.is_none()
                || self.admin.tls_key.is_none()
                || self.admin.client_ca.is_none())
        {
            anyhow::bail!("admin.listen needs admin.tls_cert, admin.tls_key and admin.client_ca");
        }
        if self.dns.mode != DnsMode::Off && self.dns.listen.is_empty() {
            anyhow::bail!("dns.mode = \"fake-ip\" or \"resolve\" needs dns.listen");
        }
        if self.dns.mode == DnsMode::Resolve && self.dns.upstream.is_none() {
            anyhow::bail!("dns.mode = \"resolve\" needs dns.upstream");
        }
        // The first and last addresses are not given out: at least two must remain.
        if !matches!(self.dns.range, IpNet::V4(r) if r.prefix_len() <= 30) {
            anyhow::bail!("dns.range must be an IPv4 range of /30 or larger");
        }
        if let Some(range6) = self.dns.range6
            && !matches!(range6, IpNet::V6(r) if r.prefix_len() <= 126)
        {
            anyhow::bail!("dns.range6 must be an IPv6 range of /126 or larger");
        }
        if let Some(otlp) = &self.log.otlp {
            if !crate::otlp::valid_endpoint(&otlp.endpoint) {
                anyhow::bail!(
                    "log.otlp.endpoint must be an http:// or https:// URL with a host, no user \
                     info and no query"
                );
            }
            if otlp.protocol == OtlpProtocol::Grpc && crate::otlp::has_path(&otlp.endpoint) {
                anyhow::bail!("log.otlp.endpoint has a path, which gRPC does not use");
            }
            if otlp.queue == 0 {
                anyhow::bail!("log.otlp.queue must be 1 or more");
            }
        }
        let l = &self.limits;
        for (name, rate, burst, concurrency) in [
            ("sign", l.sign_rate, l.sign_burst, l.sign_concurrency),
            (
                "exchange",
                l.exchange_rate,
                l.exchange_burst,
                l.exchange_concurrency,
            ),
        ] {
            if !(rate.is_finite() && rate > 0.0) {
                anyhow::bail!("limits.{name}_rate must be a number above 0");
            }
            if burst == 0 || concurrency == 0 {
                anyhow::bail!(
                    "limits.{name}_burst and limits.{name}_concurrency must be 1 or more"
                );
            }
        }
        Ok(())
    }

    /// Settings that work but are probably a mistake, logged at start.
    pub fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        // Without interception there are no generated rules to keep clients from the plain-HTTP
        // metrics listener (admin.listen needs a client certificate anyway).
        if self.listen.interception == Interception::None
            && let Some(addr) = self.admin.metrics
            && addr.ip().is_unspecified()
        {
            out.push(format!(
                "admin.metrics listens on every interface ({addr}) and listen.interception is \
                 \"none\", so no generated rules keep clients from it: bind it to loopback or to \
                 an address of an interface clients cannot reach"
            ));
        }
        out
    }

    /// Whether `host` (normalized) is one of the proxy's own names.
    pub fn is_internal_host(&self, host: &str) -> bool {
        host == self.internal_host || self.internal_host_aliases.iter().any(|a| a == host)
    }

    /// The settings validation needs.
    pub fn policy_settings(&self) -> kanata_policy::Settings {
        kanata_policy::Settings {
            dns_mode: self.dns.mode,
            interception: self.listen.interception != Interception::None,
            file_refs: self.secrets.file_refs.clone(),
            env_refs: self.secrets.env_refs.clone(),
        }
    }

    pub fn store_path(&self) -> PathBuf {
        self.state_dir.join("kanata.db")
    }

    pub fn node_name(&self) -> String {
        self.node.clone().unwrap_or_else(|| {
            nix::unistd::gethostname()
                .ok()
                .and_then(|h| h.into_string().ok())
                .unwrap_or_else(|| "kanata".into())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// fake-ip ranges of the right family, with addresses to give out.
    #[test]
    fn checks_fake_ip_ranges() {
        let check = |dns: &str| {
            toml::from_str::<Settings>(&format!("state_dir = \"/x\"\n[dns]\n{dns}"))
                .unwrap()
                .check()
        };
        assert!(check("range = \"10.0.0.0/30\"").is_ok());
        assert!(check("range6 = \"fd00::/64\"").is_ok());
        for bad in [
            "range = \"fd00::/64\"",
            "range = \"10.0.0.1/32\"",
            "range = \"10.0.0.0/31\"",
            "range6 = \"10.0.0.0/8\"",
            "range6 = \"fd00::1/128\"",
        ] {
            assert!(check(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn parses_settings() {
        let s: Settings = toml::from_str(
            r#"
state_dir = "/var/lib/kanata"
mode = "static"
config_file = "/etc/kanata/config.toml"
internal_host_aliases = ["ca.chloe.internal"]
[listen]
http = ["0.0.0.0:80"]
https = ["0.0.0.0:443"]
interception = "none"
[dns]
mode = "fake-ip"
listen = ["0.0.0.0:53"]
[[forward]]
host = "ask.chloe.internal"
to = "unix:/run/chloe/ask.sock"
"#,
        )
        .unwrap();
        s.check().unwrap();
        assert!(s.is_internal_host("proxy.internal"));
        assert!(s.is_internal_host("ca.chloe.internal"));
        assert!(!s.policy_settings().interception);
        assert!(toml::from_str::<Settings>("state_dir = \"/x\"\nfoo = 1").is_err());
        // A table that sets some keys keeps the defaults of the others.
        assert_eq!(s.dns.ttl, 60);
        assert_eq!(s.dns.range, Dns::default().range);
        assert_eq!(s.admin.socket, Path::new(DEFAULT_ADMIN_SOCKET));
        let s: Settings = toml::from_str(
            "state_dir = \"/x\"\n[limits]\nbody_scan = 10\n[log]\nfile = \"/l\"\n[admin]\nmetrics = \"127.0.0.1:9\"",
        )
        .unwrap();
        assert_eq!(s.limits.body_scan, 10);
        assert_eq!(
            s.limits.connect_timeout.0,
            Limits::default().connect_timeout.0
        );
        assert_eq!(s.log.memory, 1000);
        assert_eq!(s.admin.socket, Path::new(DEFAULT_ADMIN_SOCKET));
    }

    #[test]
    fn otlp_settings() {
        let s: Settings = toml::from_str(
            "state_dir = \"/x\"\n[log.otlp]\nendpoint = \"https://otel:4317\"\n\
             headers = { authorization = { env = \"OTLP_AUTH\" } }",
        )
        .unwrap();
        s.check().unwrap();
        let otlp = s.log.otlp.unwrap();
        assert_eq!(otlp.protocol, OtlpProtocol::Grpc);
        assert_eq!(otlp.service_name, "kanata");
        assert_eq!(otlp.queue, 2048);
        assert!(matches!(&otlp.headers["authorization"], ValueFrom::Env(v) if v == "OTLP_AUTH"));
        for bad in [
            "otel:4317",
            "https://otel:4317/prefix",
            "https://u:p@otel:4317",
        ] {
            let s: Settings = toml::from_str(&format!(
                "state_dir = \"/x\"\n[log.otlp]\nendpoint = \"{bad}\""
            ))
            .unwrap();
            assert!(s.check().is_err(), "{bad}");
        }
        // A path is fine for HTTP.
        let s: Settings = toml::from_str(
            "state_dir = \"/x\"\n[log.otlp]\nendpoint = \"https://o/otlp\"\nprotocol = \"http/protobuf\"",
        )
        .unwrap();
        s.check().unwrap();
        assert!(
            toml::from_str::<Settings>(
                "state_dir = \"/x\"\n[log.otlp]\nendpoint = \"http://o\"\nprotocol = \"http/json\""
            )
            .is_err()
        );
    }

    #[test]
    fn rewrite_limits_are_settings() {
        let s: Settings = toml::from_str(
            "state_dir = \"/x\"\n[limits]\nsign_rate = 500.0\nsign_burst = 1000\nsign_concurrency = 64",
        )
        .unwrap();
        s.check().unwrap();
        let limits = s.limits.secrets();
        assert_eq!(limits.sign_rate, 500.0);
        assert_eq!(limits.sign_burst, 1000.0);
        assert_eq!(limits.sign_concurrency, 64);
        assert_eq!(limits.exchange_concurrency, 4);
        for bad in [
            "sign_rate = 0.0",
            "exchange_burst = 0",
            "sign_concurrency = 0",
        ] {
            let s: Settings =
                toml::from_str(&format!("state_dir = \"/x\"\n[limits]\n{bad}")).unwrap();
            assert!(s.check().is_err(), "{bad}");
        }
    }

    #[test]
    fn warns_about_open_metrics_without_interception() {
        let with = |interception: &str, metrics: &str| -> Vec<String> {
            toml::from_str::<Settings>(&format!(
                "state_dir = \"/x\"\n[listen]\ninterception = \"{interception}\"\n\
                 [admin]\nmetrics = \"{metrics}\""
            ))
            .unwrap()
            .warnings()
        };
        assert_eq!(with("none", "0.0.0.0:9090").len(), 1);
        assert_eq!(with("none", "[::]:9090").len(), 1);
        assert!(with("none", "127.0.0.1:9090").is_empty());
        assert!(with("none", "10.0.0.1:9090").is_empty());
        assert!(with("redirect", "0.0.0.0:9090").is_empty());
    }
}

#[cfg(test)]
mod examples {
    /// The examples are valid together.
    #[test]
    fn examples_are_valid() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples");
        let settings =
            super::Settings::load(std::path::Path::new(&format!("{root}/kanata.toml"))).unwrap();
        let mut text = std::fs::read_to_string(format!("{root}/config.toml")).unwrap();
        let mut rulesets: Vec<_> = std::fs::read_dir(format!("{root}/rulesets"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        rulesets.sort();
        for path in rulesets {
            text.push('\n');
            text.push_str(&std::fs::read_to_string(path).unwrap());
        }
        let config = kanata_policy::Config::from_toml(&text).unwrap();
        let (snapshot, report) = kanata_policy::compile(&config, &settings.policy_settings());
        assert!(report.is_ok(), "{:#?}", report.errors);
        let ws = snapshot.unwrap();
        let ws = &ws.client("ws-12").unwrap().effective;
        assert!(ws.rules.iter().any(|r| r.id == "anthropic/inject/0/allow"));
        // Only the openai and aws rulesets are unused.
        let unused: Vec<_> = report
            .warnings
            .iter()
            .filter(|w| w.code == kanata_policy::IssueCode::UnusedRuleset)
            .collect();
        assert_eq!(unused.len(), 2, "{unused:#?}");
    }
}
