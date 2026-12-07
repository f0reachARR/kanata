//! Turns a [`Config`] into a [`Snapshot`]: the effective rules of every client and profile, with
//! derived allow rules, after validating everything.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use ipnet::IpNet;
use serde::Serialize;

use crate::config::{
    Action, Assignment, AssignmentEntry, Config, InjectFormat, InjectIn, InjectMode, OnUnscannable,
    ProfileMode, RewriteKind, SourceType, Sources,
};
use crate::eval::BlockReason;
use crate::host::{list_covers, lists_overlap, valid_host_pattern};
use crate::issue::{Issue, IssueCode, Report};
use crate::path;
use crate::route::CompiledRoute;

mod diff;
mod effective;
mod rewrites;
mod validate;

pub use diff::{
    affected_clients, changed_secrets, diff_warnings, purged_clients, purged_from_text,
};
pub use validate::{file_allowed, valid_placeholder_format};

use effective::{build_effective, check_effective};
use rewrites::check_rewrites;
use validate::validate_resources;

/// Proxy-wide settings that validation depends on. They come from the startup file, not from the
/// configuration resources.
#[derive(Debug, Clone, Default)]
pub struct Settings {
    pub dns_mode: DnsMode,
    /// Whether connections are intercepted with `REDIRECT` or `TPROXY` (so that the original
    /// destination port is known).
    pub interception: bool,
    /// Path prefixes that `file` sources may read.
    pub file_refs: Vec<String>,
    /// Environment variable name prefixes that `env` sources may read.
    pub env_refs: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DnsMode {
    #[default]
    Off,
    FakeIp,
    Resolve,
}

/// Headers that inject rules may never write.
const FORBIDDEN_HEADERS: &[&str] = &[
    "host",
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "transfer-encoding",
    "te",
    "trailer",
    "upgrade",
    "content-length",
];

/// Headers allow rules may not set or remove: framing, routing, what only kanata writes, and
/// `content-encoding`, which decides whether kanata can read the body it checks.
const PROTECTED_HEADERS: &[&str] = &[
    "x-proxy-client",
    "x-kanata-assertion",
    "forwarded",
    "via",
    "content-encoding",
];

/// Headers a header allowlist never removes: framing, hop-by-hop and `content-encoding` (it
/// decides how kanata and the upstream read the body). `sec-websocket-*` is kept too (see
/// [`always_kept`]).
const ALWAYS_KEPT: &[&str] = &[
    "host",
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "transfer-encoding",
    "te",
    "trailer",
    "upgrade",
    "content-length",
    "content-encoding",
];

/// Whether a header allowlist always keeps `name` (lower case).
pub fn always_kept(name: &str) -> bool {
    ALWAYS_KEPT.contains(&name) || name.starts_with("sec-websocket-")
}

/// Whether a header allowlist entry (lower case; a trailing `*` is a prefix) keeps `name`.
pub fn keeps(entry: &str, name: &str) -> bool {
    match entry.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => entry == name,
    }
}

/// Whether a header value is a constant that is safe to send (visible ASCII, spaces and tabs).
fn valid_header_value(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b == b'\t' || (b' '..=b'~').contains(&b))
}

/// A traffic rule as evaluated, with where it came from.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CompiledRule {
    /// Stable id: `<ruleset>/<allow|deny|restrict|relay>/<name or index>`, or
    /// `<inject id>/allow` for derived rules.
    pub id: String,
    pub ruleset: String,
    /// The index in the ruleset's table of its kind (manual rules only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index: Option<usize>,
    /// The inject rules this rule was derived from (empty for manual rules).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub derived_from: Vec<String>,
    pub hosts: Vec<String>,
    /// Empty for a deny or restrict rule that applies on every port.
    pub ports: Vec<u16>,
    /// For restrict rules: the methods and paths allowed on the hosts.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    pub action: Action,
    /// Deny rules: the requests left alone (both lists must fit; empty fits all).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unless: Option<CompiledUnless>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub allow_private: bool,
    pub on_unscannable: OnUnscannable,
    /// Where the requests are sent instead of the host they name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route: Option<CompiledRoute>,
    /// Header changes (names lower case), applied in rule order before injection.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub headers: Option<crate::config::HeaderChanges>,
    /// A fixed response instead of sending the request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub respond: Option<crate::config::Respond>,
    /// Allow rules: the body the client sent is written into the request log.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub log_body: bool,
    /// Restrict rules: the client's headers kept on the hosts (lower case; a trailing `*` is a
    /// prefix). Other headers the client sent are removed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keep_headers: Option<Vec<String>>,
    /// An allow that a deny always overrides: it never takes effect.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub ineffective: bool,
    #[serde(skip)]
    pub path_patterns: Vec<Vec<String>>,
}

impl CompiledRule {
    pub fn is_derived(&self) -> bool {
        !self.derived_from.is_empty()
    }

    /// Whether the rule applies on `port`. Deny and restrict rules without ports apply on every
    /// port (their `ports` is empty).
    pub fn has_port(&self, port: u16) -> bool {
        self.ports.is_empty() || self.ports.contains(&port)
    }

    pub fn matches_host_port(&self, host: &str, port: u16) -> bool {
        self.has_port(port) && crate::host::host_matches(host, &self.hosts)
    }

    /// Whether the rule's conditions fit. `host` is normalized, `method` upper-case, `path`
    /// normalized. For a restrict rule this is a request it lets through.
    pub fn matches(&self, host: &str, port: u16, method: &str, path: &[String]) -> bool {
        self.matches_host_port(host, port)
            && method_fits(&self.methods, method)
            && path::matches_any(&self.path_patterns, path)
    }

    /// Whether the rule blocks the request: a deny that matches outside its `unless`, or a
    /// restrict on the request's host and port that does not name it.
    pub fn blocks(&self, host: &str, port: u16, method: &str, path: &[String]) -> bool {
        match self.action {
            Action::Deny => {
                self.matches(host, port, method, path)
                    && !self.unless.as_ref().is_some_and(|u| {
                        method_fits(&u.methods, method) && path::matches_any(&u.path_patterns, path)
                    })
            }
            Action::Restrict => {
                self.matches_host_port(host, port) && !self.matches(host, port, method, path)
            }
            Action::Allow | Action::Passthrough | Action::Tunnel => false,
        }
    }

    /// Whether every request this rule matches is matched by `other`.
    fn covered_by(&self, other: &CompiledRule) -> bool {
        list_covers(&other.hosts, &self.hosts)
            && (other.ports.is_empty()
                || (!self.ports.is_empty() && self.ports.iter().all(|p| other.ports.contains(p))))
            && (other.methods.is_empty()
                || (!self.methods.is_empty()
                    && self.methods.iter().all(|m| other.methods.contains(m))))
            && path::patterns_cover(&other.path_patterns, &self.path_patterns)
    }

    /// Whether some request may match both rules (errs towards `true`).
    fn may_overlap(&self, other: &CompiledRule) -> bool {
        self.overlaps(other)
            && (self.methods.is_empty()
                || other.methods.is_empty()
                || self.methods.iter().any(|m| other.methods.contains(m)))
            && path::pattern_sets_may_intersect(&self.path_patterns, &other.path_patterns)
    }

    fn overlaps(&self, other: &CompiledRule) -> bool {
        (self.ports.is_empty()
            || other.ports.is_empty()
            || self.ports.iter().any(|p| other.ports.contains(p)))
            && lists_overlap(&self.hosts, &other.hosts)
    }
}

/// The exception of a deny rule.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CompiledUnless {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(skip)]
    pub path_patterns: Vec<Vec<String>>,
}

/// Whether `method` (upper-case) fits a rule's methods: any when there are none.
fn method_fits(methods: &[String], method: &str) -> bool {
    methods.is_empty() || methods.iter().any(|m| m == method)
}

/// A key source of an inject rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(into = "String")]
pub enum KeySource {
    Query(String),
    BodyJson(String),
    Header(String),
    Host,
}

impl From<KeySource> for String {
    fn from(k: KeySource) -> String {
        match k {
            KeySource::Query(n) => format!("query.{n}"),
            KeySource::BodyJson(n) => format!("body_json.{n}"),
            KeySource::Header(n) => format!("header.{n}"),
            KeySource::Host => "host".into(),
        }
    }
}

impl KeySource {
    fn parse(text: &str) -> Option<Self> {
        if text == "host" {
            return Some(Self::Host);
        }
        let (kind, name) = text.split_once('.')?;
        if name.is_empty() {
            return None;
        }
        match kind {
            "query" => Some(Self::Query(name.into())),
            "body_json" => Some(Self::BodyJson(name.into())),
            "header" => Some(Self::Header(name.to_ascii_lowercase())),
            _ => None,
        }
    }
}

/// An active inject rule (its slot has an assignment).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CompiledInject {
    /// `<ruleset>/inject/<name or index>`.
    pub id: String,
    pub ruleset: String,
    pub index: usize,
    /// `<ruleset>.<slot>`.
    pub slot: String,
    /// The slot's field to inject (empty for slots without fields).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub field: String,
    pub hosts: Vec<String>,
    pub ports: Vec<u16>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub query: Vec<(String, String)>,
    #[serde(rename = "in")]
    pub location: InjectIn,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub param: Option<String>,
    pub format: InjectFormat,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    pub mode: InjectMode,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<(String, Vec<KeySource>)>,
    pub plaintext: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub via_routes: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub refresh_on_status: Vec<u16>,
    pub assignment: Vec<AssignmentEntry>,
    #[serde(skip)]
    pub path_patterns: Vec<Vec<String>>,
}

impl CompiledInject {
    /// Whether the request's destination and method/path/query fit this rule.
    pub fn matches(
        &self,
        host: &str,
        port: u16,
        tls: bool,
        method: &str,
        path: &[String],
        query: Option<&[(String, String)]>,
    ) -> bool {
        (tls || self.plaintext)
            && self.ports.contains(&port)
            && crate::host::host_matches(host, &self.hosts)
            && method_fits(&self.methods, method)
            && path::matches_any(&self.path_patterns, path)
            && (self.query.is_empty()
                || query.is_some_and(|pairs| path::query_matches(&self.query, pairs)))
    }

    /// Whether a request fits this rule in every reading of its path (and there is one).
    pub fn matches_all(
        &self,
        host: &str,
        port: u16,
        tls: bool,
        method: &str,
        readings: &[Vec<String>],
        query: Option<&[(String, String)]>,
    ) -> bool {
        !readings.is_empty()
            && readings
                .iter()
                .all(|path| self.matches(host, port, tls, method, path, query))
    }
}

/// A rewrite rule in effect for a client. It owns the requests to its hosts and paths.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CompiledRewrite {
    /// `<ruleset>/rewrite/<name>`.
    pub id: String,
    pub ruleset: String,
    pub name: String,
    pub kind: RewriteKind,
    /// `<ruleset>.<slot>`.
    pub slot: String,
    pub hosts: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// Empty when the slot has no secret: owned requests are then refused.
    pub assignment: Vec<AssignmentEntry>,
    #[serde(skip)]
    pub path_patterns: Vec<Vec<String>>,
}

impl CompiledRewrite {
    /// Whether the rule owns a request to `host` with this reading of the path.
    pub fn owns(&self, host: &str, reading: &[String]) -> bool {
        crate::host::host_matches(host, &self.hosts)
            && path::matches_any(&self.path_patterns, reading)
    }

    fn may_overlap(&self, other: &CompiledRewrite) -> bool {
        lists_overlap(&self.hosts, &other.hosts)
            && path::pattern_sets_may_intersect(&self.path_patterns, &other.path_patterns)
    }

    fn covered_by(&self, other: &CompiledRewrite) -> bool {
        list_covers(&other.hosts, &self.hosts)
            && path::patterns_cover(&other.path_patterns, &self.path_patterns)
    }
}

/// A broker rule in effect for a client: every slot is assigned one secret.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CompiledBroker {
    /// `<ruleset>/broker/<name>`.
    pub id: String,
    pub ruleset: String,
    pub name: String,
    /// The `grpc` source of the broker.
    pub source: String,
    /// (slot name in the ruleset, `<ruleset>.<slot>`, secret).
    pub slots: Vec<(String, String, String)>,
    pub hosts: Vec<String>,
    pub ports: Vec<u16>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    pub may_change: Vec<crate::config::BrokerChange>,
    pub body: crate::config::BrokerBody,
    /// The rule's slots issue placeholders, bound to its hosts.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub placeholders: bool,
    #[serde(skip)]
    pub path_patterns: Vec<Vec<String>>,
}

impl CompiledBroker {
    /// Whether a placeholder of `slot` (`<ruleset>.<slot>`) may go to `host` (normalized)
    /// because of this rule.
    pub fn binds(&self, slot: &str, host: &str) -> bool {
        self.placeholders
            && self.slots.iter().any(|(_, key, _)| key == slot)
            && crate::host::host_matches(host, &self.hosts)
    }

    /// Whether a request sent to `host` (normalized) on `port` over TLS fits the rule in every
    /// reading of its path.
    pub fn matches_all(&self, host: &str, port: u16, tls: bool, readings: &[Vec<String>]) -> bool {
        tls && self.ports.contains(&port)
            && crate::host::host_matches(host, &self.hosts)
            && !readings.is_empty()
            && readings
                .iter()
                .all(|r| path::matches_any(&self.path_patterns, r))
    }

    pub fn may(&self, change: crate::config::BrokerChange) -> bool {
        self.may_change.contains(&change)
    }

    pub(crate) fn may_overlap_hosts(&self, hosts: &[String], patterns: &[Vec<String>]) -> bool {
        lists_overlap(&self.hosts, hosts)
            && path::pattern_sets_may_intersect(&self.path_patterns, patterns)
    }
}

/// A slot in effect for a client: placeholders are issued for these.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ActiveSlot {
    /// `<ruleset>.<slot>`.
    pub key: String,
    pub ruleset: String,
    pub slot: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub placeholder: Option<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hints: Option<serde_json::Value>,
    pub assignment: Vec<AssignmentEntry>,
}

impl ActiveSlot {
    /// The placeholder formats by field (the empty field for a slot without fields).
    pub fn formats(&self) -> Vec<(&str, &str)> {
        crate::config::slot_formats(self.placeholder.as_deref(), &self.fields)
    }
}

/// What applies to one client.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Effective {
    pub profile: String,
    pub mode: ProfileMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    pub rulesets: Vec<String>,
    pub rules: Vec<CompiledRule>,
    pub injects: Vec<CompiledInject>,
    /// Rewrite rules, in order; also those whose slot has no assignment (they refuse).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rewrites: Vec<CompiledRewrite>,
    /// Broker rules whose slots are all assigned, in order.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub brokers: Vec<CompiledBroker>,
    pub slots: Vec<ActiveSlot>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CompiledClient {
    pub name: String,
    pub source: Sources,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    pub effective: Arc<Effective>,
}

/// The whole configuration, compiled. Switched atomically as one unit.
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub generation: u64,
    pub config: Arc<Config>,
    pub clients: Vec<CompiledClient>,
}

/// Who a source address belongs to.
#[derive(Debug, Clone)]
pub enum ClientMatch<'a> {
    Client(&'a CompiledClient),
    Expired(&'a CompiledClient),
    Unknown,
}

impl<'a> ClientMatch<'a> {
    fn of(client: Option<&'a CompiledClient>, now_unix: i64) -> Self {
        match client {
            Some(c) if c.expires_at.is_some_and(|t| t <= now_unix) => ClientMatch::Expired(c),
            Some(c) => ClientMatch::Client(c),
            None => ClientMatch::Unknown,
        }
    }

    pub fn name(&self) -> Option<&str> {
        match self {
            Self::Client(c) | Self::Expired(c) => Some(&c.name),
            Self::Unknown => None,
        }
    }

    pub fn effective(&self) -> Option<&Arc<Effective>> {
        match self {
            Self::Client(c) => Some(&c.effective),
            Self::Expired(_) | Self::Unknown => None,
        }
    }
}

impl Snapshot {
    /// An empty snapshot that blocks everything.
    pub fn empty() -> Self {
        Self {
            generation: 0,
            config: Arc::new(Config::default()),
            clients: vec![],
        }
    }

    /// Finds the client for a source address (an IPv4-mapped IPv6 address as IPv4): the longest
    /// matching range.
    pub fn client_for(&self, ip: IpAddr, now_unix: i64) -> ClientMatch<'_> {
        let ip = ip.to_canonical();
        let best = self
            .clients
            .iter()
            .filter_map(|c| Some((c, c.source.longest_match(&ip)?)))
            .max_by_key(|(_, len)| *len)
            .map(|(c, _)| c);
        ClientMatch::of(best, now_unix)
    }

    /// The rules of `client` for a request or connection from `source`, found again because the
    /// configuration may have changed: refused when the address now belongs to another client
    /// (or none), or the client expired.
    pub fn rules_for(
        &self,
        source: IpAddr,
        client: Option<&str>,
        now_unix: i64,
    ) -> Result<&Arc<Effective>, BlockReason> {
        match self.client_for(source, now_unix) {
            ClientMatch::Client(c) if Some(c.name.as_str()) == client => Ok(&c.effective),
            ClientMatch::Expired(_) => Err(BlockReason::ClientExpired),
            // Another client's address, or no client's.
            ClientMatch::Client(_) | ClientMatch::Unknown => Err(BlockReason::ClientUnknown),
        }
    }

    /// The client named `name`, which may have expired.
    pub fn client_named(&self, name: &str, now_unix: i64) -> ClientMatch<'_> {
        ClientMatch::of(self.client(name), now_unix)
    }

    pub fn client(&self, name: &str) -> Option<&CompiledClient> {
        self.clients.iter().find(|c| c.name == name)
    }

    /// The effective rules by client name.
    pub fn effective_for(&self, name: &str) -> Option<&Arc<Effective>> {
        self.client(name).map(|c| &c.effective)
    }
}

/// Validates and compiles a configuration. Errors prevent the snapshot from being produced.
pub fn compile(config: &Config, settings: &Settings) -> (Option<Snapshot>, Report) {
    let mut report = Report::default();
    validate_resources(config, settings, &mut report);
    if !report.is_ok() {
        return (None, report);
    }

    let mut clients = Vec::new();
    for client in &config.clients {
        let profile = &config.profiles[&client.profile];
        let mut rulesets = profile.rulesets.clone();
        rulesets.extend(client.rulesets.iter().cloned());
        let mut secrets = profile.secrets.clone();
        // A client's assignment replaces the profile's for that slot as a whole.
        secrets.extend(client.secrets.clone());
        let effective = build_effective(config, &client.profile, &rulesets, &secrets);
        check_effective(&effective, config, &mut report, Some(&client.name));
        clients.push(CompiledClient {
            name: client.name.clone(),
            source: client.source.clone(),
            expires_at: client.expires_at.as_ref().map(|t| t.unix),
            effective: Arc::new(effective),
        });
    }
    // Profiles that no client uses are still checked, so that problems show before a client is
    // added.
    for (name, profile) in &config.profiles {
        let used = config.clients.iter().any(|c| &c.profile == name);
        if !used {
            let effective = build_effective(config, name, &profile.rulesets, &profile.secrets);
            check_effective(&effective, config, &mut report, None);
        }
    }
    if !report.is_ok() {
        return (None, report);
    }
    let snapshot = Snapshot {
        generation: 0,
        config: Arc::new(config.clone()),
        clients,
    };
    (Some(snapshot), report)
}

/// The id of a manual rule or inject rule.
fn rule_id(ruleset: &str, kind: &str, name: Option<&str>, index: usize) -> String {
    match name {
        Some(name) => format!("{ruleset}/{kind}/{name}"),
        None => format!("{ruleset}/{kind}/{index}"),
    }
}

fn rule_ports(ports: &[u16]) -> Vec<u16> {
    if ports.is_empty() {
        vec![80, 443]
    } else {
        ports.to_vec()
    }
}

fn inject_ports(rule: &crate::config::InjectRule) -> Vec<u16> {
    match (rule.ports.is_empty(), rule.plaintext) {
        (true, false) => vec![443],
        (true, true) => vec![80, 443],
        (false, _) => rule.ports.clone(),
    }
}

#[cfg(test)]
mod tests;
