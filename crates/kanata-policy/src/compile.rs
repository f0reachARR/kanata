//! Turns a [`Config`] into a [`Snapshot`]: the effective rules of every client and profile, with
//! derived allow rules, after validating everything.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use ipnet::IpNet;
use serde::Serialize;

use crate::config::{
    Action, Assignment, AssignmentEntry, Config, InjectFormat, InjectIn, InjectMode, OnUnscannable,
    ProfileMode, RewriteKind, Rule, SourceType, Sources,
};
use crate::eval::BlockReason;
use crate::host::{host_pattern_covers, hosts_overlap, valid_host_pattern};
use crate::issue::{Issue, Report};
use crate::path;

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

/// A traffic rule as evaluated, with where it came from.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CompiledRule {
    /// Stable id: `<ruleset>/rules/<name or index>`, or `<inject id>/allow` for derived rules.
    pub id: String,
    pub ruleset: String,
    /// The index in the ruleset's `rules` (manual rules only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index: Option<usize>,
    /// The inject rules this rule was derived from (empty for manual rules).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub derived_from: Vec<String>,
    pub hosts: Vec<String>,
    pub ports: Vec<u16>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    pub action: Action,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub allow_private: bool,
    pub on_unscannable: OnUnscannable,
    /// Hidden by an earlier rule: it never matches.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub shadowed: bool,
    #[serde(skip)]
    pub path_patterns: Vec<Vec<String>>,
}

impl CompiledRule {
    pub fn is_derived(&self) -> bool {
        !self.derived_from.is_empty()
    }

    pub fn matches_host_port(&self, host: &str, port: u16) -> bool {
        self.ports.contains(&port) && crate::host::host_matches(host, &self.hosts)
    }

    /// `host` is normalized, `method` upper-case, `path` normalized.
    pub fn matches(&self, host: &str, port: u16, method: &str, path: &[String]) -> bool {
        self.matches_host_port(host, port)
            && (self.methods.is_empty() || self.methods.iter().any(|m| m == method))
            && path::matches_any(&self.path_patterns, path)
    }

    /// Whether every request this rule matches is matched by `earlier`.
    fn covered_by(&self, earlier: &CompiledRule) -> bool {
        self.hosts
            .iter()
            .all(|h| earlier.hosts.iter().any(|e| host_pattern_covers(e, h)))
            && self.ports.iter().all(|p| earlier.ports.contains(p))
            && (earlier.methods.is_empty()
                || (!self.methods.is_empty()
                    && self.methods.iter().all(|m| earlier.methods.contains(m))))
            && path::patterns_cover(&earlier.path_patterns, &self.path_patterns)
    }

    fn overlaps(&self, other: &CompiledRule) -> bool {
        self.ports.iter().any(|p| other.ports.contains(p))
            && self
                .hosts
                .iter()
                .any(|a| other.hosts.iter().any(|b| hosts_overlap(a, b)))
    }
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
            && (self.methods.is_empty() || self.methods.iter().any(|m| m == method))
            && path::matches_any(&self.path_patterns, path)
            && (self.query.is_empty()
                || query.is_some_and(|pairs| path::query_matches(&self.query, pairs)))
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
    /// Whether the rule owns a request to `host` with one of these path readings (any reading:
    /// missing the rule would send the request unrewritten).
    pub fn owns(&self, host: &str, readings: &[Vec<String>]) -> bool {
        crate::host::host_matches(host, &self.hosts)
            && readings
                .iter()
                .any(|p| path::matches_any(&self.path_patterns, p))
    }

    fn may_overlap(&self, other: &CompiledRewrite) -> bool {
        self.hosts
            .iter()
            .any(|a| other.hosts.iter().any(|b| hosts_overlap(a, b)))
            && path::pattern_sets_may_intersect(&self.path_patterns, &other.path_patterns)
    }

    fn covered_by(&self, other: &CompiledRewrite) -> bool {
        self.hosts
            .iter()
            .all(|h| other.hosts.iter().any(|o| host_pattern_covers(o, h)))
            && path::patterns_cover(&other.path_patterns, &self.path_patterns)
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
        match &self.placeholder {
            Some(format) => vec![("", format.as_str())],
            None => self
                .fields
                .iter()
                .map(|(f, p)| (f.as_str(), p.as_str()))
                .collect(),
        }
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
            _ => None,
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

    /// Finds the client for a source address: the longest matching range.
    pub fn client_for(&self, ip: IpAddr, now_unix: i64) -> ClientMatch<'_> {
        let ip = canonical_ip(ip);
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
            _ => Err(BlockReason::ClientUnknown),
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

/// IPv4-mapped IPv6 addresses are treated as IPv4.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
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
        check_effective(
            &effective,
            config,
            settings,
            &mut report,
            Some(&client.name),
        );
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
            check_effective(&effective, config, settings, &mut report, None);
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

fn rule_ports(rule: &Rule) -> Vec<u16> {
    if rule.ports.is_empty() {
        vec![80, 443]
    } else {
        rule.ports.clone()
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
