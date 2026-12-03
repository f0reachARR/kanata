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
use crate::host::{host_pattern_covers, hosts_overlap, valid_host_pattern};
use crate::issue::{Issue, Report};
use crate::path;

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

impl ClientMatch<'_> {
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
        match best {
            Some(c) if c.expires_at.is_some_and(|t| t <= now_unix) => ClientMatch::Expired(c),
            Some(c) => ClientMatch::Client(c),
            None => ClientMatch::Unknown,
        }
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

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn valid_method(method: &str) -> bool {
    !method.is_empty()
        && method
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// Whether a placeholder format is usable: `{id}` exactly once, otherwise printable ASCII without
/// spaces or braces.
pub fn valid_placeholder_format(format: &str) -> bool {
    let rest = format.replacen("{id}", "", 1);
    format.matches("{id}").count() == 1
        && format.len() <= 200
        && rest
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'{' && b != b'}')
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

/// Checks everything that does not depend on how rulesets are combined.
fn validate_resources(config: &Config, settings: &Settings, report: &mut Report) {
    // Secret sources.
    for (name, source) in &config.secret_sources {
        let res = format!("secret_sources.{name}");
        if !valid_name(name) {
            report.error(invalid_name(&res, name));
        }
        let needs = |field: &str, present: bool, report: &mut Report| {
            if !present {
                report.error(
                    Issue::new(
                        "missing-field",
                        format!("a {} source needs `{field}`", source.kind.as_str()),
                    )
                    .resource(&res),
                );
            }
        };
        match source.kind {
            SourceType::Grpc => {
                needs("endpoint", source.endpoint.is_some(), report);
                if let Some(endpoint) = &source.endpoint
                    && !(endpoint.starts_with("unix:") || endpoint.starts_with("https://"))
                {
                    report.error(
                        Issue::new(
                            "invalid-endpoint",
                            "the endpoint must be unix:<path> or https://<host>:<port>",
                        )
                        .resource(&res),
                    );
                }
            }
            SourceType::OnePasswordConnect => {
                needs("url", source.url.is_some(), report);
                needs(
                    "token_env or token_file",
                    source.token_env.is_some() || source.token_file.is_some(),
                    report,
                );
                // The token is sent to `url`: it may only come from what the settings let
                // configuration writers read, and only go over TLS (or to this host).
                let refuse = |message: String, report: &mut Report| {
                    report.error(Issue::new("ref-not-allowed", message).resource(&res));
                };
                if let Some(var) = &source.token_env
                    && !settings
                        .env_refs
                        .iter()
                        .any(|p| var.starts_with(p.as_str()))
                {
                    refuse(
                        format!(
                            "environment variable {var:?} is outside what the proxy settings allow"
                        ),
                        report,
                    );
                }
                if let Some(file) = &source.token_file
                    && !file_allowed(&settings.file_refs, file)
                {
                    refuse(
                        format!("file {file:?} is outside the paths the proxy settings allow"),
                        report,
                    );
                }
                if let Some(url) = &source.url
                    && !connect_url_ok(url)
                {
                    report.error(
                        Issue::new(
                            "invalid-endpoint",
                            "the url must be https://, or http:// to localhost",
                        )
                        .resource(&res),
                    );
                }
            }
            _ => {}
        }
    }
    // Secrets.
    for (name, secret) in &config.secrets {
        let res = format!("secrets.{name}");
        if !valid_name(name) {
            report.error(invalid_name(&res, name));
        }
        let Some(source) = config.secret_sources.get(&secret.source) else {
            report.error(unknown_ref(&res, "secret source", &secret.source));
            continue;
        };
        if !source.allow_refs.is_empty()
            && !source
                .allow_refs
                .iter()
                .any(|p| secret.reference.starts_with(p.as_str()))
        {
            report.error(
                Issue::new(
                    "ref-not-allowed",
                    format!(
                        "ref {:?} is outside allow_refs of source {:?}",
                        secret.reference, secret.source
                    ),
                )
                .resource(&res),
            );
        }
        let allowed = |prefixes: &[String]| {
            prefixes
                .iter()
                .any(|p| secret.reference.starts_with(p.as_str()))
        };
        match source.kind {
            SourceType::File if !file_allowed(&settings.file_refs, &secret.reference) => {
                report.error(
                    Issue::new(
                        "ref-not-allowed",
                        format!(
                            "file {:?} is outside the paths the proxy settings allow",
                            secret.reference
                        ),
                    )
                    .resource(&res),
                );
            }
            SourceType::Env if !allowed(&settings.env_refs) => {
                report.error(
                    Issue::new(
                        "ref-not-allowed",
                        format!(
                            "environment variable {:?} is outside what the proxy settings allow",
                            secret.reference
                        ),
                    )
                    .resource(&res),
                );
            }
            _ => {}
        }
        if secret.field.is_some() && source.kind != SourceType::AwsSecretsmanager {
            report.error(
                Issue::new("invalid-field", "`field` is only for aws-secretsmanager")
                    .resource(&res),
            );
        }
    }
    // Rulesets.
    for (name, ruleset) in &config.rulesets {
        validate_ruleset(name, ruleset, settings, report);
    }
    // Profiles.
    for (name, profile) in &config.profiles {
        let res = format!("profiles.{name}");
        if !valid_name(name) {
            report.error(invalid_name(&res, name));
        }
        check_ruleset_list(config, &res, &profile.rulesets, report);
        check_assignments(config, &res, &profile.secrets, report);
    }
    // Clients.
    let mut names = BTreeSet::new();
    let mut sources: BTreeMap<IpNet, &str> = BTreeMap::new();
    for client in &config.clients {
        let res = format!("clients.{}", client.name);
        if !valid_name(&client.name) {
            report.error(invalid_name(&res, &client.name));
        }
        if !names.insert(&client.name) {
            report.error(
                Issue::new("duplicate-name", "two clients have the same name").resource(&res),
            );
        }
        for &source in client.source.iter() {
            if let Some(other) = sources.insert(source, &client.name) {
                report.error(
                    Issue::new(
                        "duplicate-source",
                        format!("source {source} is also used by client {other:?}"),
                    )
                    .resource(&res),
                );
            }
        }
        if !config.profiles.contains_key(&client.profile) {
            report.error(unknown_ref(&res, "profile", &client.profile));
        }
        check_ruleset_list(config, &res, &client.rulesets, report);
        check_assignments(config, &res, &client.secrets, report);
    }
    // Rulesets nobody uses.
    for name in config.rulesets.keys() {
        let used = config.profiles.values().any(|p| p.rulesets.contains(name))
            || config.clients.iter().any(|c| c.rulesets.contains(name));
        if !used {
            report.warn(
                Issue::new(
                    "unused-ruleset",
                    format!("ruleset {name:?} is not used by any profile or client"),
                )
                .resource(format!("rulesets.{name}")),
            );
        }
    }
}

/// A Connect URL: HTTPS, or plain HTTP to the proxy host itself (a sidecar).
fn connect_url_ok(url: &str) -> bool {
    if url.starts_with("https://") {
        return true;
    }
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') {
        return false;
    }
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or_default(),
        None => authority.rsplit_once(':').map_or(authority, |(h, _)| h),
    };
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .is_ok_and(|ip| canonical_ip(ip).is_loopback())
}

/// Whether a file path is inside one of the allowed directories: an absolute path, compared by
/// whole path components (`/etc/kanata` does not allow `/etc/kanata-other`), without `..`.
/// Symbolic links are checked again when the file is read.
pub fn file_allowed(prefixes: &[String], path: &str) -> bool {
    let path = std::path::Path::new(path);
    path.is_absolute()
        && !path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        && prefixes.iter().any(|p| path.starts_with(p))
}

fn invalid_name(res: &str, name: &str) -> Issue {
    Issue::new(
        "invalid-name",
        format!("{name:?} is not a valid name (lower-case letters, digits, '-' and '_', up to 63)"),
    )
    .resource(res)
}

fn unknown_ref(res: &str, kind: &str, name: &str) -> Issue {
    Issue::new("unknown-reference", format!("no {kind} named {name:?}")).resource(res)
}

fn validate_ruleset(
    name: &str,
    ruleset: &crate::config::Ruleset,
    settings: &Settings,
    report: &mut Report,
) {
    let res = format!("rulesets.{name}");
    if !valid_name(name) {
        report.error(invalid_name(&res, name));
    }
    for (slot_name, slot) in &ruleset.slots {
        if !valid_name(slot_name) {
            report.error(invalid_name(&format!("{res}.slots.{slot_name}"), slot_name));
        }
        let slot_res = format!("{res}.slots.{slot_name}");
        if slot.placeholder.is_some() == !slot.fields.is_empty() {
            report.error(
                Issue::new(
                    "invalid-slot",
                    "a slot has either `placeholder` or `fields` (one or more)",
                )
                .resource(&slot_res),
            );
        }
        for (field, _) in slot.formats() {
            if !field.is_empty() && (!valid_name(field) || field == "value") {
                report.error(
                    Issue::new(
                        "invalid-slot",
                        format!(
                            "field name {field:?} must be lowercase letters, digits, - or _, and not \"value\""
                        ),
                    )
                    .resource(&slot_res),
                );
            }
        }
        for (_, format) in slot.formats() {
            if !valid_placeholder_format(format) {
                report.error(
                    Issue::new(
                        "invalid-placeholder",
                        format!(
                            "placeholder {format:?} must contain {{id}} once and otherwise only printable ASCII without spaces or braces"
                        ),
                    )
                    .resource(&slot_res),
                );
            }
        }
    }
    let mut seen_names = BTreeSet::new();
    let common = |id: &str,
                  hosts: &[String],
                  methods: &[String],
                  paths: &[String],
                  ports: &[u16],
                  report: &mut Report| {
        if hosts.is_empty() {
            report.error(
                Issue::new("no-hosts", "a rule needs hosts")
                    .resource(&res)
                    .rule(id),
            );
        }
        for host in hosts {
            if !valid_host_pattern(host) {
                report.error(
                    Issue::new(
                        "invalid-host",
                        format!("{host:?} is not a valid host pattern"),
                    )
                    .resource(&res)
                    .rule(id),
                );
            }
        }
        for method in methods {
            if !valid_method(method) {
                report.error(
                    Issue::new(
                        "invalid-method",
                        format!("{method:?} is not a valid method"),
                    )
                    .resource(&res)
                    .rule(id),
                );
            }
        }
        for p in paths {
            if !p.starts_with('/') {
                report.error(
                    Issue::new("invalid-path", format!("path {p:?} must start with '/'"))
                        .resource(&res)
                        .rule(id),
                );
            }
        }
        if ports.contains(&0) {
            report.error(
                Issue::new("invalid-port", "port 0 is not valid")
                    .resource(&res)
                    .rule(id),
            );
        }
    };
    for (index, rule) in ruleset.rules.iter().enumerate() {
        let id = rule_id(name, "rules", rule.name.as_deref(), index);
        if let Some(rule_name) = &rule.name {
            if !valid_name(rule_name) {
                report.error(invalid_name(&res, rule_name).rule(&id));
            } else if rule_name.bytes().all(|b| b.is_ascii_digit()) {
                // Unnamed rules are identified by their index.
                report.error(
                    Issue::new(
                        "invalid-name",
                        format!("rule name {rule_name:?} cannot be only digits (unnamed rules use their index)"),
                    )
                    .resource(&res)
                    .rule(&id),
                );
            }
            if !seen_names.insert(("rules", rule_name.clone())) {
                report.error(
                    Issue::new("duplicate-name", "two rules have the same name")
                        .resource(&res)
                        .rule(&id),
                );
            }
        }
        common(
            &id,
            &rule.hosts,
            &rule.methods,
            &rule.paths,
            &rule.ports,
            report,
        );
        if rule.action.is_connection_level() && (!rule.methods.is_empty() || !rule.paths.is_empty())
        {
            report.error(
                Issue::new(
                    "connection-rule-with-http-conditions",
                    format!(
                        "a {} rule is not decrypted and cannot have methods or paths",
                        rule.action.as_str()
                    ),
                )
                .resource(&res)
                .rule(&id),
            );
        }
        if rule.action == Action::Tunnel {
            if settings.dns_mode != DnsMode::FakeIp {
                report.error(
                    Issue::new(
                        "tunnel-needs-fake-ip",
                        "tunnel rules need dns.mode = \"fake-ip\"",
                    )
                    .resource(&res)
                    .rule(&id),
                );
            }
            if !settings.interception && rule_ports(rule).iter().any(|p| *p != 80 && *p != 443) {
                report.error(
                    Issue::new(
                        "tunnel-needs-interception",
                        "tunnel rules on ports other than 80 and 443 need redirect or tproxy interception",
                    )
                    .resource(&res)
                    .rule(&id),
                );
            }
        }
        if rule.on_unscannable.is_some() && rule.action != Action::Allow {
            report.error(
                Issue::new("invalid-field", "on_unscannable is only for allow rules")
                    .resource(&res)
                    .rule(&id),
            );
        }
    }
    let mut slot_keys: BTreeMap<&str, (BTreeSet<&String>, String)> = BTreeMap::new();
    let mut rewrite_names = BTreeSet::new();
    for rule in &ruleset.rewrite {
        let id = format!("{name}/rewrite/{}", rule.name);
        if !valid_name(&rule.name) {
            report.error(invalid_name(&res, &rule.name).rule(&id));
        } else if !rewrite_names.insert(rule.name.as_str()) {
            report.error(
                Issue::new(
                    "duplicate-name",
                    format!("two rewrite rules are named {:?}", rule.name),
                )
                .resource(&res)
                .rule(&id),
            );
        }
        common(&id, &rule.hosts, &[], &rule.paths, &[], report);
        if !ruleset.slots.contains_key(&rule.slot) {
            report.error(
                Issue::new(
                    "unknown-reference",
                    format!("no slot named {:?} in this ruleset", rule.slot),
                )
                .resource(&res)
                .rule(&id),
            );
        }
    }
    for (index, rule) in ruleset.inject.iter().enumerate() {
        let id = rule_id(name, "inject", rule.name.as_deref(), index);
        if let Some(rule_name) = &rule.name {
            if !valid_name(rule_name) {
                report.error(invalid_name(&res, rule_name).rule(&id));
            } else if rule_name.bytes().all(|b| b.is_ascii_digit()) {
                // Unnamed rules are identified by their index.
                report.error(
                    Issue::new(
                        "invalid-name",
                        format!("rule name {rule_name:?} cannot be only digits (unnamed rules use their index)"),
                    )
                    .resource(&res)
                    .rule(&id),
                );
            }
            if !seen_names.insert(("inject", rule_name.clone())) {
                report.error(
                    Issue::new("duplicate-name", "two inject rules have the same name")
                        .resource(&res)
                        .rule(&id),
                );
            }
        }
        common(
            &id,
            &rule.hosts,
            &rule.methods,
            &rule.paths,
            &rule.ports,
            report,
        );
        let err = |code: &'static str, msg: &str, report: &mut Report| {
            report.error(Issue::new(code, msg).resource(&res).rule(&id));
        };
        match (ruleset.slots.get(&rule.slot), &rule.field) {
            (None, _) => err(
                "unknown-reference",
                &format!("no slot named {:?} in this ruleset", rule.slot),
                report,
            ),
            (Some(slot), None) if !slot.fields.is_empty() => err(
                "missing-field",
                &format!(
                    "slot {:?} has fields: name the one to inject with `field`",
                    rule.slot
                ),
                report,
            ),
            (Some(slot), Some(field)) if !slot.fields.contains_key(field) => err(
                "unknown-reference",
                &format!("slot {:?} has no field {field:?}", rule.slot),
                report,
            ),
            _ => {}
        }
        match rule.location {
            InjectIn::Header => {
                match &rule.header {
                    None => err(
                        "missing-field",
                        "an inject rule with in = \"header\" needs `header`",
                        report,
                    ),
                    Some(h) => {
                        let lower = h.to_ascii_lowercase();
                        if !valid_header_name(h) || FORBIDDEN_HEADERS.contains(&lower.as_str()) {
                            err(
                                "forbidden-header",
                                &format!("header {h:?} cannot be injected"),
                                report,
                            );
                        }
                    }
                }
                if rule.param.is_some() {
                    err(
                        "invalid-field",
                        "`param` is only for in = \"query\" or \"body\"",
                        report,
                    );
                }
            }
            InjectIn::Query | InjectIn::Body => {
                if rule.param.as_deref().is_none_or(str::is_empty) {
                    err(
                        "missing-field",
                        "an inject rule with in = \"query\" or \"body\" needs `param`",
                        report,
                    );
                }
                if rule.header.is_some() {
                    err(
                        "invalid-field",
                        "`header` is only for in = \"header\"",
                        report,
                    );
                }
                if rule.format != InjectFormat::Replace {
                    err(
                        "invalid-field",
                        "basic-password is only for headers",
                        report,
                    );
                }
                if rule.mode == InjectMode::Set {
                    err(
                        "invalid-field",
                        "mode = \"set\" is only for headers",
                        report,
                    );
                }
            }
        }
        if rule.username.is_some() && rule.format != InjectFormat::BasicPassword {
            err(
                "invalid-field",
                "`username` is only for format = \"basic-password\"",
                report,
            );
        }
        for (key, sources) in &rule.keys {
            if !valid_name(key) {
                err(
                    "invalid-name",
                    &format!("key name {key:?} is not valid"),
                    report,
                );
            }
            if sources.is_empty() {
                err(
                    "invalid-key",
                    &format!("key {key:?} has no sources"),
                    report,
                );
            }
            for s in sources {
                if KeySource::parse(s).is_none() {
                    err(
                        "invalid-key",
                        &format!(
                            "key source {s:?} must be query.<name>, body_json.<name>, header.<name> or host"
                        ),
                        report,
                    );
                }
            }
        }
        for status in &rule.refresh_on_status {
            if !(100..=599).contains(status) {
                err(
                    "invalid-status",
                    &format!("{status} is not an HTTP status"),
                    report,
                );
            }
        }
        let names: BTreeSet<&String> = rule.keys.keys().collect();
        match slot_keys.get(rule.slot.as_str()) {
            Some((existing, first)) if *existing != names => err(
                "inconsistent-keys",
                &format!(
                    "inject rules for slot {:?} must have the same key names as {first}",
                    rule.slot
                ),
                report,
            ),
            Some(_) => {}
            None => {
                slot_keys.insert(&rule.slot, (names, id.clone()));
            }
        }
        if rule.hosts.iter().any(|h| h.starts_with("*.")) {
            report.warn(
                Issue::new(
                    "wildcard-inject",
                    "the real value reaches every host under the wildcard, including ones a third party may control",
                )
                .resource(&res)
                .rule(&id),
            );
        }
    }
}

fn check_ruleset_list(config: &Config, res: &str, rulesets: &[String], report: &mut Report) {
    let mut seen = BTreeSet::new();
    for name in rulesets {
        if !config.rulesets.contains_key(name) {
            report.error(unknown_ref(res, "ruleset", name));
        }
        if !seen.insert(name) {
            report.error(
                Issue::new(
                    "duplicate-ruleset",
                    format!("ruleset {name:?} is listed twice"),
                )
                .resource(res),
            );
        }
    }
}

/// The key names the inject rules of a slot take out.
fn slot_key_names<'a>(config: &'a Config, ruleset: &str, slot: &str) -> BTreeSet<&'a String> {
    config
        .rulesets
        .get(ruleset)
        .map(|r| {
            r.inject
                .iter()
                .filter(|i| i.slot == slot)
                .flat_map(|i| i.keys.keys())
                .collect()
        })
        .unwrap_or_default()
}

fn check_assignments(
    config: &Config,
    res: &str,
    secrets: &BTreeMap<String, Assignment>,
    report: &mut Report,
) {
    for (key, assignment) in secrets {
        let Some((ruleset, slot)) = key.split_once('.') else {
            report.error(
                Issue::new(
                    "invalid-slot-key",
                    format!("{key:?} must be <ruleset>.<slot>"),
                )
                .resource(res),
            );
            continue;
        };
        let Some(rs) = config.rulesets.get(ruleset) else {
            report.error(unknown_ref(res, "ruleset", ruleset));
            continue;
        };
        if !rs.slots.contains_key(slot) {
            report.error(unknown_ref(res, "slot", key));
            continue;
        }
        let keys = slot_key_names(config, ruleset, slot);
        for (i, entry) in assignment.0.iter().enumerate() {
            if !config.secrets.contains_key(&entry.secret) {
                report.error(unknown_ref(res, "secret", &entry.secret));
            }
            for k in entry.when.keys() {
                if !keys.contains(k) {
                    report.error(
                        Issue::new(
                            "unknown-key",
                            format!("{key}: `when` uses key {k:?}, which no inject rule of the slot takes out"),
                        )
                        .resource(res),
                    );
                }
            }
            // An entry hidden by an earlier one whose conditions are a subset never matches.
            if let Some(j) = assignment.0[..i].iter().position(|earlier| {
                earlier.when.iter().all(|(k, pattern)| {
                    entry.when.get(k).is_some_and(|v| {
                        pattern == "*"
                            || v == pattern
                            || (!v.contains('*') && crate::path::segment_matches(pattern, v))
                    })
                })
            }) {
                report.warn(
                    Issue::new(
                        "assignment-shadowed",
                        format!("{key}: entry {i} never matches because entry {j} comes first"),
                    )
                    .resource(res),
                );
            }
        }
    }
}

/// Builds the effective rules for a list of rulesets and slot assignments. The configuration must
/// have been validated.
fn build_effective(
    config: &Config,
    profile_name: &str,
    rulesets: &[String],
    secrets: &BTreeMap<String, Assignment>,
) -> Effective {
    let profile = &config.profiles[profile_name];
    let mut rules = Vec::new();
    let mut injects = Vec::new();
    let mut rewrites = Vec::new();
    let mut slots = Vec::new();
    for rs_name in rulesets {
        let rs = &config.rulesets[rs_name];
        for (index, rule) in rs.rules.iter().enumerate() {
            rules.push(CompiledRule {
                id: rule_id(rs_name, "rules", rule.name.as_deref(), index),
                ruleset: rs_name.clone(),
                index: Some(index),
                derived_from: vec![],
                hosts: rule.hosts.iter().map(|h| h.to_ascii_lowercase()).collect(),
                ports: rule_ports(rule),
                methods: rule
                    .methods
                    .iter()
                    .map(|m| m.to_ascii_uppercase())
                    .collect(),
                paths: rule.paths.clone(),
                action: rule.action,
                allow_private: rule.allow_private,
                on_unscannable: rule.on_unscannable.unwrap_or_default(),
                shadowed: false,
                path_patterns: rule.paths.iter().map(|p| path::pattern(p)).collect(),
            });
        }
        // Derived rules go after the ruleset's own rules; identical ones are merged.
        let mut derived: Vec<CompiledRule> = Vec::new();
        for (index, rule) in rs.inject.iter().enumerate() {
            let slot_key = format!("{rs_name}.{}", rule.slot);
            // An empty list assigns nothing (a client's `[]` removes the profile's assignment).
            let Some(assignment) = secrets.get(&slot_key).filter(|a| !a.0.is_empty()) else {
                continue;
            };
            let id = rule_id(rs_name, "inject", rule.name.as_deref(), index);
            let hosts: Vec<String> = rule.hosts.iter().map(|h| h.to_ascii_lowercase()).collect();
            let ports = inject_ports(rule);
            let methods: Vec<String> = rule
                .methods
                .iter()
                .map(|m| m.to_ascii_uppercase())
                .collect();
            let path_patterns: Vec<Vec<String>> =
                rule.paths.iter().map(|p| path::pattern(p)).collect();
            if rule.allow {
                match derived.iter_mut().find(|d| {
                    d.hosts == hosts
                        && d.ports == ports
                        && d.methods == methods
                        && d.paths == rule.paths
                        && d.allow_private == rule.allow_private
                }) {
                    Some(existing) => existing.derived_from.push(id.clone()),
                    None => derived.push(CompiledRule {
                        id: format!("{id}/allow"),
                        ruleset: rs_name.clone(),
                        index: None,
                        derived_from: vec![id.clone()],
                        hosts: hosts.clone(),
                        ports: ports.clone(),
                        methods: methods.clone(),
                        paths: rule.paths.clone(),
                        action: Action::Allow,
                        allow_private: rule.allow_private,
                        on_unscannable: OnUnscannable::Allow,
                        shadowed: false,
                        path_patterns: path_patterns.clone(),
                    }),
                }
            }
            injects.push(CompiledInject {
                id,
                ruleset: rs_name.clone(),
                index,
                slot: slot_key.clone(),
                field: rule.field.clone().unwrap_or_default(),
                hosts,
                ports,
                methods,
                paths: rule.paths.clone(),
                query: rule
                    .query
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
                location: rule.location,
                header: rule.header.as_ref().map(|h| h.to_ascii_lowercase()),
                param: rule.param.clone(),
                format: rule.format,
                username: rule.username.clone(),
                mode: rule.mode,
                keys: rule
                    .keys
                    .iter()
                    .map(|(k, sources)| {
                        (
                            k.clone(),
                            sources.iter().filter_map(|s| KeySource::parse(s)).collect(),
                        )
                    })
                    .collect(),
                plaintext: rule.plaintext,
                refresh_on_status: rule.refresh_on_status.clone(),
                assignment: assignment.0.clone(),
                path_patterns,
            });
            if !slots.iter().any(|s: &ActiveSlot| s.key == slot_key) {
                let slot = &rs.slots[&rule.slot];
                slots.push(ActiveSlot {
                    key: slot_key.clone(),
                    ruleset: rs_name.clone(),
                    slot: rule.slot.clone(),
                    placeholder: slot.placeholder.clone(),
                    fields: slot.fields.clone(),
                    hints: slot.hints.clone(),
                    assignment: assignment.0.clone(),
                });
            }
        }
        // Rewrite rules own their requests with or without an assignment; with one they also
        // allow them (port 443, every method) and make the slot active.
        for rule in &rs.rewrite {
            let slot_key = format!("{rs_name}.{}", rule.slot);
            let assignment = secrets
                .get(&slot_key)
                .map(|a| a.0.clone())
                .unwrap_or_default();
            let id = format!("{rs_name}/rewrite/{}", rule.name);
            let hosts: Vec<String> = rule.hosts.iter().map(|h| h.to_ascii_lowercase()).collect();
            let path_patterns: Vec<Vec<String>> =
                rule.paths.iter().map(|p| path::pattern(p)).collect();
            if !assignment.is_empty() {
                match derived.iter_mut().find(|d| {
                    d.hosts == hosts
                        && d.ports == [443]
                        && d.methods.is_empty()
                        && d.paths == rule.paths
                        && d.allow_private == rule.allow_private
                }) {
                    Some(existing) => existing.derived_from.push(id.clone()),
                    None => derived.push(CompiledRule {
                        id: format!("{id}/allow"),
                        ruleset: rs_name.clone(),
                        index: None,
                        derived_from: vec![id.clone()],
                        hosts: hosts.clone(),
                        ports: vec![443],
                        methods: vec![],
                        paths: rule.paths.clone(),
                        action: Action::Allow,
                        allow_private: rule.allow_private,
                        on_unscannable: OnUnscannable::Allow,
                        shadowed: false,
                        path_patterns: path_patterns.clone(),
                    }),
                }
                if !slots.iter().any(|s: &ActiveSlot| s.key == slot_key)
                    && let Some(slot) = rs.slots.get(&rule.slot)
                {
                    slots.push(ActiveSlot {
                        key: slot_key.clone(),
                        ruleset: rs_name.clone(),
                        slot: rule.slot.clone(),
                        placeholder: slot.placeholder.clone(),
                        fields: slot.fields.clone(),
                        hints: slot.hints.clone(),
                        assignment: assignment.clone(),
                    });
                }
            }
            rewrites.push(CompiledRewrite {
                id,
                ruleset: rs_name.clone(),
                name: rule.name.clone(),
                kind: rule.kind,
                slot: slot_key,
                hosts,
                paths: rule.paths.clone(),
                assignment,
                path_patterns,
            });
        }
        rules.extend(derived);
    }
    // Mark rules hidden by an earlier rule.
    for j in 0..rules.len() {
        let hidden = (0..j).any(|i| rules[j].covered_by(&rules[i]));
        rules[j].shadowed = hidden;
    }
    Effective {
        profile: profile_name.to_string(),
        mode: profile.mode,
        hint: profile.hint.clone(),
        rulesets: rulesets.to_vec(),
        rules,
        injects,
        rewrites,
        slots,
    }
}

/// Checks that depend on the combination of rulesets (one client or profile).
fn check_effective(
    effective: &Effective,
    config: &Config,
    _settings: &Settings,
    report: &mut Report,
    client: Option<&str>,
) {
    let scope = |mut issue: Issue| {
        match client {
            Some(c) => issue.clients.push(c.to_string()),
            None => issue.profiles.push(effective.profile.clone()),
        }
        issue
    };
    let rules = &effective.rules;
    for (j, rule) in rules.iter().enumerate() {
        // Connection-level rules must not overlap other rules.
        if rule.action.is_connection_level() {
            for (i, other) in rules.iter().enumerate() {
                if i != j && rule.overlaps(other) && (i > j || !other.action.is_connection_level())
                {
                    report.error(scope(
                        Issue::new(
                            "connection-rule-overlap",
                            format!(
                                "{} rule {} overlaps rule {} on the same host and port",
                                rule.action.as_str(),
                                rule.id,
                                other.id
                            ),
                        )
                        .rule(&rule.id)
                        .related(&other.id),
                    ));
                }
            }
        }
        if rule.shadowed {
            let by = (0..j)
                .find(|&i| rule.covered_by(&rules[i]))
                .expect("shadowed");
            let (code, msg) = if rule.is_derived() {
                // Injection does not depend on which rule allows the request: behind an earlier
                // allow, the derived rule is only redundant.
                if rules[by].action == Action::Allow {
                    continue;
                }
                (
                    "derived-rule-shadowed",
                    format!(
                        "derived rule {} never matches because {} ({}) matches first; its \
                         injection never happens",
                        rule.id,
                        rules[by].id,
                        rules[by].action.as_str()
                    ),
                )
            } else {
                (
                    "rule-shadowed",
                    format!("rule {} never matches because of {}", rule.id, rules[by].id),
                )
            };
            report.warn(scope(
                Issue::new(code, msg).rule(&rule.id).related(&rules[by].id),
            ));
        } else if rule.is_derived() {
            // A derived rule that allows more than an earlier ruleset's narrowed allow.
            for earlier in rules[..j].iter() {
                if earlier.ruleset == rule.ruleset
                    || earlier.action != Action::Allow
                    || (earlier.methods.is_empty() && earlier.paths.is_empty())
                    || !rule.overlaps(earlier)
                {
                    continue;
                }
                let wider_methods = !earlier.methods.is_empty()
                    && (rule.methods.is_empty()
                        || rule.methods.iter().any(|m| !earlier.methods.contains(m)));
                let wider_paths =
                    !path::patterns_cover(&earlier.path_patterns, &rule.path_patterns);
                if wider_methods || wider_paths {
                    report.warn(scope(
                        Issue::new(
                            "derived-rule-widens",
                            format!(
                                "derived rule {} allows more than {} narrowed",
                                rule.id, earlier.id
                            ),
                        )
                        .rule(&rule.id)
                        .related(&earlier.id)
                        .details(serde_json::json!({
                            "methods": if wider_methods { rule.methods.clone() } else { vec![] },
                            "paths": if wider_paths { rule.paths.clone() } else { vec![] },
                            "all_methods": wider_methods && rule.methods.is_empty(),
                            "all_paths": wider_paths && rule.paths.is_empty(),
                        })),
                    ));
                }
            }
        }
    }
    check_rewrites(effective, config, report, &scope);
    // Slots used by inject rules but without an assignment.
    for rs_name in &effective.rulesets {
        let rs = &config.rulesets[rs_name];
        for slot in rs.inject.iter().map(|i| &i.slot).collect::<BTreeSet<_>>() {
            let key = format!("{rs_name}.{slot}");
            if !effective.slots.iter().any(|s| s.key == key) {
                report.warn(scope(
                    Issue::new(
                        "unassigned-slot",
                        format!("slot {key} has no secret; its inject rules are disabled"),
                    )
                    .resource(format!("rulesets.{rs_name}")),
                ));
            }
        }
    }
}

/// Checks of rewrite rules on one client's (or profile's) effective rules.
fn check_rewrites(
    effective: &Effective,
    config: &Config,
    report: &mut Report,
    scope: &dyn Fn(Issue) -> Issue,
) {
    // Only brokers answer with several fields; other sources have `value` alone.
    for slot in &effective.slots {
        if slot.fields.is_empty() {
            continue;
        }
        let not_grpc = slot.assignment.iter().any(|e| {
            config
                .secrets
                .get(&e.secret)
                .and_then(|s| config.secret_sources.get(&s.source))
                .is_some_and(|src| src.kind != SourceType::Grpc)
        });
        if not_grpc {
            report.error(scope(Issue::new(
                "slot-fields-source",
                format!(
                    "slot {} has fields: assign it secrets from grpc sources only",
                    slot.key
                ),
            )));
        }
    }
    let rewrites = &effective.rewrites;
    for (j, rw) in rewrites.iter().enumerate() {
        // One secret without conditions, from a broker: the broker binds logins to one target.
        if !rw.assignment.is_empty() {
            let single = rw.assignment.len() == 1 && rw.assignment[0].when.is_empty();
            let grpc = rw.assignment.iter().all(|e| {
                config
                    .secrets
                    .get(&e.secret)
                    .and_then(|s| config.secret_sources.get(&s.source))
                    .is_some_and(|src| src.kind == SourceType::Grpc)
            });
            if !single || !grpc {
                report.error(scope(
                    Issue::new(
                        "rewrite-assignment",
                        format!(
                            "slot {} has rewrite rules: assign it one secret, without `when`, from a grpc source",
                            rw.slot
                        ),
                    )
                    .rule(&rw.id),
                ));
            }
        }
        // Passthrough and tunnel rules would relay owned requests without reading them.
        for rule in &effective.rules {
            if rule.action.is_connection_level()
                && rule
                    .hosts
                    .iter()
                    .any(|a| rw.hosts.iter().any(|b| hosts_overlap(a, b)))
            {
                report.error(scope(
                    Issue::new(
                        "connection-rule-overlap",
                        format!(
                            "{} rule {} overlaps rewrite rule {}",
                            rule.action.as_str(),
                            rule.id,
                            rw.id
                        ),
                    )
                    .rule(&rule.id)
                    .related(&rw.id),
                ));
            }
        }
        for earlier in &rewrites[..j] {
            if !rw.may_overlap(earlier) {
                continue;
            }
            if rw.kind != earlier.kind {
                // A sign rule would let an exchange's response through unrewritten.
                report.error(scope(
                    Issue::new(
                        "rewrite-kind-overlap",
                        format!(
                            "{} rule {} and {} rule {} may own the same requests",
                            earlier.kind.as_str(),
                            earlier.id,
                            rw.kind.as_str(),
                            rw.id
                        ),
                    )
                    .rule(&rw.id)
                    .related(&earlier.id),
                ));
            } else if rw.covered_by(earlier) {
                report.warn(scope(
                    Issue::new(
                        "rewrite-shadowed",
                        format!(
                            "rewrite rule {} never owns a request because of {}",
                            rw.id, earlier.id
                        ),
                    )
                    .rule(&rw.id)
                    .related(&earlier.id),
                ));
            }
        }
    }
    // The broker stores values by (ref, client) and binds them to one slot's placeholders: the
    // target of a slot with rewrite rules is that slot's alone.
    let target = |entry: &AssignmentEntry| {
        config
            .secrets
            .get(&entry.secret)
            .map(|s| (s.source.clone(), s.reference.clone()))
    };
    let mut owners: BTreeMap<(String, String), &str> = BTreeMap::new();
    for rw in rewrites {
        for entry in &rw.assignment {
            if let Some(t) = target(entry) {
                owners.entry(t).or_insert(rw.slot.as_str());
            }
        }
    }
    let mut reported = BTreeSet::new();
    for slot in &effective.slots {
        for entry in &slot.assignment {
            if let Some(t) = target(entry)
                && let Some(owner) = owners.get(&t)
                && *owner != slot.key
                && reported.insert((slot.key.clone(), *owner))
            {
                report.error(scope(
                    Issue::new(
                        "rewrite-shared-target",
                        format!(
                            "slot {} uses the same secret source and ref as slot {}, which has rewrite rules",
                            slot.key, owner
                        ),
                    )
                    .resource(format!("profiles.{}", effective.profile)),
                ));
            }
        }
    }
    if effective.mode == ProfileMode::Monitor && !rewrites.is_empty() {
        report.warn(scope(
            Issue::new(
                "rewrite-in-monitor",
                "requests owned by rewrite rules are refused in monitor mode",
            )
            .resource(format!("profiles.{}", effective.profile)),
        ));
    }
}

/// Warnings about a change from `old` to `new` (`nested-client-delete`): addresses a client
/// loses that fall to another client.
pub fn diff_warnings(old: &Config, new: &Config, report: &mut Report) {
    for before in &old.clients {
        let after = new.client(&before.name);
        // Ranges the client loses: all of them when it is removed.
        let lost = before
            .source
            .iter()
            .filter(|r| !after.is_some_and(|a| a.source.iter().any(|n| n == *r)));
        for source in lost {
            // A range another client now has as it is (a rename) moved deliberately.
            if new
                .clients
                .iter()
                .any(|c| c.name != before.name && c.source.iter().any(|r| r == source))
            {
                continue;
            }
            // A source inside another range falls back to the client of the longest one.
            let outer = new
                .clients
                .iter()
                .filter_map(|c| {
                    let len = c
                        .source
                        .iter()
                        .filter(|r| r.contains(source) && r.prefix_len() < source.prefix_len())
                        .map(IpNet::prefix_len)
                        .max()?;
                    Some((c, len))
                })
                .max_by_key(|(_, len)| *len);
            let to = match outer {
                Some((outer, _)) if outer.name == before.name => continue,
                Some((outer, _)) => format!("client {:?}", outer.name),
                None => continue,
            };
            let message = if after.is_some() {
                format!(
                    "after removing {source} from client {:?}, those addresses fall to {to}",
                    before.name
                )
            } else {
                format!(
                    "after removing client {:?}, its addresses {source} fall to {to}",
                    before.name
                )
            };
            report.warn(
                Issue::new("nested-client-delete", message)
                    .resource(format!("clients.{}", before.name)),
            );
        }
    }
}

/// Clients whose effective configuration differs between two snapshots (including added and
/// removed ones).
pub fn affected_clients(old: &Snapshot, new: &Snapshot) -> Vec<String> {
    let mut out = BTreeSet::new();
    for c in &new.clients {
        match old.client(&c.name) {
            Some(o) if o == c => {}
            _ => {
                out.insert(c.name.clone());
            }
        }
    }
    for c in &old.clients {
        if new.client(&c.name).is_none() {
            out.insert(c.name.clone());
        }
    }
    out.into_iter().collect()
}

/// Clients whose placeholders and connections must be dropped: removed, or that lost a source
/// (adding one, like the IPv6 address of the same machine, keeps them).
pub fn purged_clients(old: &Config, new: &Config) -> Vec<String> {
    old.clients
        .iter()
        .filter(|c| match new.client(&c.name) {
            None => true,
            Some(n) => !n.source.includes(&c.source),
        })
        .map(|c| c.name.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> Settings {
        Settings {
            dns_mode: DnsMode::FakeIp,
            interception: true,
            env_refs: vec!["KANATA_".into()],
            file_refs: vec!["/etc/kanata/".into()],
        }
    }

    fn compile_toml(text: &str) -> (Option<Snapshot>, Report) {
        compile(&Config::from_toml(text).unwrap(), &settings())
    }

    fn ok(text: &str) -> (Snapshot, Report) {
        let (snapshot, report) = compile_toml(text);
        assert!(report.is_ok(), "{:#?}", report.errors);
        (snapshot.unwrap(), report)
    }

    fn codes(issues: &[Issue]) -> Vec<&'static str> {
        issues.iter().map(|i| i.code).collect()
    }

    const BASE: &str = r#"
api_version = "v1"
[secret_sources.env]
type = "env"
[secrets.anthropic-a]
source = "env"
ref = "KANATA_ANTHROPIC"
[rulesets.anthropic.slots.api_key]
placeholder = "sk-ant-api03-{id}"
[[rulesets.anthropic.inject]]
slot = "api_key"
hosts = ["api.anthropic.com"]
header = "x-api-key"
[[rulesets.anthropic.inject]]
slot = "api_key"
hosts = ["api.anthropic.com"]
header = "authorization"
[rulesets.guard]
[[rulesets.guard.rules]]
name = "github-no-delete"
hosts = ["api.github.com"]
methods = ["DELETE"]
action = "deny"
[[rulesets.guard.rules]]
hosts = ["api.github.com"]
action = "allow"
[profiles.team-a]
rulesets = ["guard", "anthropic"]
secrets = { "anthropic.api_key" = "anthropic-a" }
[profiles.bare]
rulesets = ["guard", "anthropic"]
[[clients]]
name = "ws-12"
source = "10.250.0.4/30"
profile = "team-a"
[[clients]]
name = "lab"
source = "10.250.0.0/16"
profile = "bare"
"#;

    #[test]
    fn builds_effective_rules_with_derived_rules() {
        let (snap, report) = ok(BASE);
        let ws = &snap.client("ws-12").unwrap().effective;
        let ids: Vec<&str> = ws.rules.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "guard/rules/github-no-delete",
                "guard/rules/1",
                "anthropic/inject/0/allow"
            ]
        );
        // The two inject rules have the same destination, so one derived rule is made for both.
        assert_eq!(
            ws.rules[2].derived_from,
            ["anthropic/inject/0", "anthropic/inject/1"]
        );
        assert_eq!(ws.rules[2].ports, [443]);
        assert_eq!(ws.injects.len(), 2);
        assert_eq!(ws.slots[0].key, "anthropic.api_key");
        // Without an assignment the inject rules and the derived rule disappear.
        let lab = &snap.client("lab").unwrap().effective;
        assert_eq!(lab.rules.len(), 2);
        assert!(lab.injects.is_empty());
        assert!(codes(&report.warnings).contains(&"unassigned-slot"));
    }

    #[test]
    fn finds_clients_by_longest_prefix() {
        let (snap, _) = ok(BASE);
        let name = |ip: &str| {
            snap.client_for(ip.parse().unwrap(), 0)
                .name()
                .map(str::to_string)
        };
        assert_eq!(name("10.250.0.5").as_deref(), Some("ws-12"));
        assert_eq!(name("10.250.0.9").as_deref(), Some("lab"));
        assert_eq!(name("::ffff:10.250.0.5").as_deref(), Some("ws-12"));
        assert_eq!(name("192.0.2.1"), None);
    }

    #[test]
    fn expired_clients_stay_and_block() {
        let text = BASE.replace(
            "profile = \"team-a\"",
            "profile = \"team-a\"\nexpires_at = \"2020-01-01T00:00:00Z\"",
        );
        let (snap, _) = ok(&text);
        assert!(matches!(
            snap.client_for("10.250.0.5".parse().unwrap(), 1_700_000_000),
            ClientMatch::Expired(_)
        ));
    }

    #[test]
    fn unknown_sources_have_no_client() {
        let config = Config::from_toml(BASE).unwrap();
        let (snap, report) = compile(&config, &settings());
        assert!(report.is_ok());
        let snap = snap.unwrap();
        assert!(matches!(
            snap.client_for("192.0.2.1".parse().unwrap(), 0),
            ClientMatch::Unknown
        ));
    }

    #[test]
    fn slots_with_fields() {
        let text = r#"
api_version = "v1"
[secret_sources.b]
type = "grpc"
endpoint = "unix:/run/broker.sock"
[secrets.s]
source = "b"
ref = "s"
[rulesets.a.slots.session]
fields = { access_token = "at-{id}", refresh_token = "rt-{id}" }
[[rulesets.a.inject]]
slot = "session"
field = "access_token"
hosts = ["api.example.com"]
header = "authorization"
[profiles.p]
rulesets = ["a"]
secrets = { "a.session" = "s" }
[[clients]]
name = "c"
source = "10.0.0.1"
profile = "p"
"#;
        let (snap, _) = ok(text);
        let e = &snap.client("c").unwrap().effective;
        assert_eq!(e.injects[0].field, "access_token");
        assert_eq!(
            e.slots[0].formats(),
            [("access_token", "at-{id}"), ("refresh_token", "rt-{id}")]
        );
        // A slot with fields needs `field` on its inject rules, and an existing one.
        for (from, to, code) in [
            ("field = \"access_token\"\n", "", "missing-field"),
            (
                "field = \"access_token\"",
                "field = \"other\"",
                "unknown-reference",
            ),
            // Either a placeholder or fields.
            (
                "[rulesets.a.slots.session]\n",
                "[rulesets.a.slots.session]\nplaceholder = \"x-{id}\"\n",
                "invalid-slot",
            ),
            // `value` is reserved for slots without fields.
            (
                "refresh_token = \"rt-{id}\"",
                "value = \"rt-{id}\"",
                "invalid-slot",
            ),
            ("rt-{id}", "rt", "invalid-placeholder"),
            // Only brokers answer with fields.
            (
                "type = \"grpc\"\nendpoint = \"unix:/run/broker.sock\"",
                "type = \"aws-ssm\"",
                "slot-fields-source",
            ),
        ] {
            let (snap, report) = compile_toml(&text.replacen(from, to, 1));
            assert!(snap.is_none(), "{code}");
            assert!(
                codes(&report.errors).contains(&code),
                "{code}: {:?}",
                report.errors
            );
        }
        // A field on a slot without fields.
        let plain = text.replace(
            "fields = { access_token = \"at-{id}\", refresh_token = \"rt-{id}\" }",
            "placeholder = \"p-{id}\"",
        );
        let (snap, report) = compile_toml(&plain);
        assert!(snap.is_none());
        assert!(codes(&report.errors).contains(&"unknown-reference"));
    }

    const REWRITE: &str = r#"
api_version = "v1"
[secret_sources.b]
type = "grpc"
endpoint = "unix:/run/broker.sock"
[secret_sources.env]
type = "env"
[secrets.s]
source = "b"
ref = "claude"
[secrets.e]
source = "env"
ref = "KANATA_X"
[rulesets.claude.slots.session]
fields = { access_token = "at-{id}", refresh_token = "rt-{id}" }
[[rulesets.claude.rewrite]]
name = "token"
kind = "exchange"
slot = "session"
hosts = ["idp.example"]
paths = ["/oauth/token"]
[[rulesets.claude.inject]]
slot = "session"
field = "access_token"
hosts = ["api.example"]
header = "authorization"
[profiles.p]
rulesets = ["claude"]
secrets = { "claude.session" = "s" }
[[clients]]
name = "c"
source = "10.0.0.1"
profile = "p"
"#;

    #[test]
    fn compiles_rewrite_rules() {
        let (snap, report) = ok(REWRITE);
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        let e = &snap.client("c").unwrap().effective;
        assert_eq!(e.rewrites[0].id, "claude/rewrite/token");
        // A derived allow for port 443 and every method.
        let derived = e
            .rules
            .iter()
            .find(|r| r.id == "claude/rewrite/token/allow")
            .unwrap();
        assert_eq!(derived.ports, [443]);
        assert!(derived.methods.is_empty());
        // Without an assignment the rule stays (it refuses) but allows nothing.
        let (snap, _) = ok(&REWRITE.replace("secrets = { \"claude.session\" = \"s\" }", ""));
        let e = &snap.client("c").unwrap().effective;
        assert!(e.rewrites[0].assignment.is_empty());
        assert!(!e.rules.iter().any(|r| r.id.starts_with("claude/rewrite/")));
        assert!(e.slots.is_empty());
        // A rewrite rule alone makes its slot active.
        let alone = REWRITE.replace(
            "[[rulesets.claude.inject]]\nslot = \"session\"\nfield = \"access_token\"\nhosts = [\"api.example\"]\nheader = \"authorization\"\n",
            "",
        );
        let (snap, _) = ok(&alone);
        assert_eq!(
            snap.client("c").unwrap().effective.slots[0].key,
            "claude.session"
        );
    }

    #[test]
    fn checks_rewrite_rules() {
        let fails = |text: &str, code: &str| {
            let (snap, report) = compile_toml(text);
            assert!(snap.is_none(), "{code}");
            assert!(
                codes(&report.errors).contains(&code),
                "{code}: {:?}",
                report.errors
            );
        };
        // The secret must be one, without conditions, from a broker.
        fails(
            &REWRITE.replace("\"claude.session\" = \"s\"", "\"claude.session\" = \"e\""),
            "rewrite-assignment",
        );
        fails(
            &REWRITE
                .replace(
                    "\"claude.session\" = \"s\"",
                    "\"claude.session\" = [{ when = { a = \"1\" }, secret = \"s\" }]",
                )
                .replace(
                    "header = \"authorization\"",
                    "header = \"authorization\"\nkeys = { a = [\"query.a\"] }",
                ),
            "rewrite-assignment",
        );
        fails(
            &REWRITE.replace(
                "slot = \"session\"\nhosts = [\"idp",
                "slot = \"nope\"\nhosts = [\"idp",
            ),
            "unknown-reference",
        );
        // A sign rule that may own an exchange's requests.
        let sign = |paths: &str| {
            REWRITE.replace(
                "[[rulesets.claude.inject]]",
                &format!(
                    "[[rulesets.claude.rewrite]]\nname = \"ctx\"\nkind = \"sign\"\nslot = \"session\"\nhosts = [\"idp.example\"]\n{paths}\n[[rulesets.claude.inject]]"
                ),
            )
        };
        fails(&sign(""), "rewrite-kind-overlap");
        let (snap, _) = compile_toml(&sign("paths = [\"/api/**\"]"));
        assert!(snap.is_some());
        // A passthrough rule on the host would relay owned requests unread.
        fails(
            &REWRITE.replace(
                "[[rulesets.claude.inject]]",
                "[[rulesets.claude.rules]]\nhosts = [\"idp.example\"]\naction = \"passthrough\"\n[[rulesets.claude.inject]]",
            ),
            "connection-rule-overlap",
        );
        // Another slot with the same broker target.
        fails(
            &REWRITE.replace(
                "[profiles.p]",
                "[rulesets.other.slots.k]\nplaceholder = \"o-{id}\"\n[[rulesets.other.inject]]\nslot = \"k\"\nhosts = [\"o.example\"]\nheader = \"x-k\"\n[profiles.p]",
            )
            .replace("rulesets = [\"claude\"]", "rulesets = [\"claude\", \"other\"]")
            .replace(
                "secrets = { \"claude.session\" = \"s\" }",
                "secrets = { \"claude.session\" = \"s\", \"other.k\" = \"s\" }",
            ),
            "rewrite-shared-target",
        );
        // Warnings: a shadowed rewrite rule, rewrite rules in monitor mode.
        let (_, report) = ok(&REWRITE.replace(
            "[[rulesets.claude.inject]]",
            "[[rulesets.claude.rewrite]]\nname = \"again\"\nkind = \"exchange\"\nslot = \"session\"\nhosts = [\"idp.example\"]\npaths = [\"/oauth/token\"]\n[[rulesets.claude.inject]]",
        ));
        assert!(codes(&report.warnings).contains(&"rewrite-shadowed"));
        let (_, report) = ok(&REWRITE.replace(
            "rulesets = [\"claude\"]",
            "rulesets = [\"claude\"]\nmode = \"monitor\"",
        ));
        assert!(codes(&report.warnings).contains(&"rewrite-in-monitor"));
    }

    #[test]
    fn reports_reference_errors() {
        let (snap, report) = compile_toml(
            r#"
api_version = "v1"
[rulesets.a.slots.s]
placeholder = "no-id"
[[rulesets.a.inject]]
slot = "missing"
hosts = ["x.com"]
header = "Host"
[profiles.p]
rulesets = ["a", "nope"]
secrets = { "a.s" = "ghost" }
[[clients]]
name = "c1"
source = "10.0.0.0/24"
profile = "p"
[[clients]]
name = "c2"
source = "10.0.0.1/24"
profile = "p"
"#,
        );
        assert!(snap.is_none());
        let codes = codes(&report.errors);
        for code in [
            "invalid-placeholder",
            "unknown-reference",
            "forbidden-header",
            "duplicate-source",
        ] {
            assert!(codes.contains(&code), "{code} missing in {codes:?}");
        }
    }

    #[test]
    fn passthrough_overlap_is_an_error() {
        let (_, report) = compile_toml(
            r#"
api_version = "v1"
[rulesets.a]
[[rulesets.a.rules]]
hosts = ["*.docker.io"]
action = "passthrough"
[rulesets.b]
[[rulesets.b.rules]]
hosts = ["registry-1.docker.io"]
paths = ["/v2/**"]
action = "allow"
[profiles.p]
rulesets = ["a", "b"]
"#,
        );
        assert_eq!(codes(&report.errors), ["connection-rule-overlap"]);
        assert_eq!(report.errors[0].profiles, ["p"]);
    }

    #[test]
    fn warns_about_shadowed_and_widening_rules() {
        let (_, report) = ok(r#"
api_version = "v1"
[secret_sources.env]
type = "env"
[secrets.k]
source = "env"
ref = "KANATA_K"
[rulesets.narrow]
[[rulesets.narrow.rules]]
hosts = ["api.example.com"]
methods = ["GET"]
action = "allow"
[[rulesets.narrow.rules]]
hosts = ["api.example.com"]
methods = ["GET"]
paths = ["/a"]
action = "deny"
[rulesets.key.slots.k]
placeholder = "k-{id}"
[[rulesets.key.inject]]
slot = "k"
hosts = ["api.example.com"]
header = "authorization"
[profiles.p]
rulesets = ["narrow", "key"]
secrets = { "key.k" = "k" }
"#);
        let codes = codes(&report.warnings);
        assert!(codes.contains(&"rule-shadowed"), "{codes:?}");
        assert!(codes.contains(&"derived-rule-widens"), "{codes:?}");
        let widens = report
            .warnings
            .iter()
            .find(|w| w.code == "derived-rule-widens")
            .unwrap();
        assert_eq!(widens.related_rule.as_deref(), Some("narrow/rules/0"));
    }

    /// An empty assignment list is no assignment: a client's `[]` removes the profile's.
    #[test]
    fn empty_assignments_assign_nothing() {
        let text = r#"
api_version = "v1"
[secret_sources.env]
type = "env"
[secrets.k]
source = "env"
ref = "KANATA_K"
[rulesets.key.slots.k]
placeholder = "k-{id}"
[[rulesets.key.inject]]
slot = "k"
hosts = ["api.example.com"]
header = "authorization"
[profiles.p]
rulesets = ["key"]
secrets = { "key.k" = "k" }
[profiles.empty]
rulesets = ["key"]
secrets = { "key.k" = [] }
[[clients]]
name = "c"
source = "10.0.0.1"
profile = "p"
secrets = { "key.k" = [] }
"#;
        let (snapshot, report) = ok(text);
        assert!(codes(&report.warnings).contains(&"unassigned-slot"));
        let c = &snapshot.client("c").unwrap().effective;
        assert!(c.slots.is_empty());
        assert!(c.rules.iter().all(|r| !r.is_derived()));
    }

    /// A derived rule behind an earlier allow still injects; behind a deny it never does.
    #[test]
    fn warns_about_derived_rules_only_when_injection_is_lost() {
        let config = |action: &str| {
            format!(
                r#"
api_version = "v1"
[secret_sources.env]
type = "env"
[secrets.k]
source = "env"
ref = "KANATA_K"
[rulesets.first]
[[rulesets.first.rules]]
hosts = ["api.example.com"]
action = "{action}"
[rulesets.key.slots.k]
placeholder = "k-{{id}}"
[[rulesets.key.inject]]
slot = "k"
hosts = ["api.example.com"]
header = "authorization"
[profiles.p]
rulesets = ["first", "key"]
secrets = {{ "key.k" = "k" }}
"#
            )
        };
        let (_, report) = ok(&config("allow"));
        assert!(!codes(&report.warnings).contains(&"derived-rule-shadowed"));
        let (_, report) = ok(&config("deny"));
        assert!(codes(&report.warnings).contains(&"derived-rule-shadowed"));
    }

    #[test]
    fn checks_keys_and_when() {
        let (_, report) = compile_toml(
            r#"
api_version = "v1"
[secret_sources.env]
type = "env"
[secrets.k12]
source = "env"
ref = "KANATA_12"
[rulesets.kintone.slots.token]
placeholder = "kintone-{id}"
[[rulesets.kintone.inject]]
slot = "token"
hosts = ["*.cybozu.com"]
header = "x-cybozu-api-token"
keys = { app = ["query.app", "body_json.app"] }
[[rulesets.kintone.inject]]
slot = "token"
hosts = ["*.kintone.com"]
header = "x-cybozu-api-token"
keys = { tenant = ["host"] }
[profiles.p]
rulesets = ["kintone"]
[profiles.p.secrets]
"kintone.token" = [{ when = { region = "x" }, secret = "k12" }]
"#,
        );
        let codes = codes(&report.errors);
        assert!(codes.contains(&"inconsistent-keys"), "{codes:?}");
        assert!(codes.contains(&"unknown-key"), "{codes:?}");
    }

    #[test]
    fn env_and_file_refs_are_limited() {
        let (_, report) = compile_toml(
            r#"
api_version = "v1"
[secret_sources.env]
type = "env"
[secret_sources.file]
type = "file"
[secrets.a]
source = "env"
ref = "HOME"
[secrets.b]
source = "file"
ref = "/etc/shadow"
"#,
        );
        assert_eq!(
            codes(&report.errors),
            ["ref-not-allowed", "ref-not-allowed"]
        );
    }

    #[test]
    fn connect_tokens_are_limited() {
        let (_, report) = compile_toml(
            r#"
api_version = "v1"
[secret_sources.a]
type = "1password-connect"
url = "http://attacker.example"
token_env = "AWS_SECRET_ACCESS_KEY"
[secret_sources.b]
type = "1password-connect"
url = "https://connect.example"
token_file = "/root/.ssh/id_ed25519"
[secret_sources.ok]
type = "1password-connect"
url = "http://localhost:8080"
token_env = "KANATA_OP_TOKEN"
"#,
        );
        assert_eq!(
            codes(&report.errors),
            ["ref-not-allowed", "invalid-endpoint", "ref-not-allowed"]
        );
        assert!(
            report
                .errors
                .iter()
                .all(|e| e.resource.as_deref() != Some("secret_sources.ok"))
        );
        assert!(connect_url_ok("http://127.0.0.1:8080/"));
        assert!(connect_url_ok("http://[::1]:8080"));
        assert!(!connect_url_ok("http://localhost@evil.example"));
        assert!(!connect_url_ok("ftp://localhost"));
    }

    #[test]
    fn file_refs_are_whole_directories() {
        let prefixes = vec!["/etc/kanata".to_string(), "/run/secrets/".to_string()];
        assert!(file_allowed(&prefixes, "/etc/kanata/key"));
        assert!(file_allowed(&prefixes, "/run/secrets/a/b"));
        assert!(!file_allowed(&prefixes, "/etc/kanata-other/key"));
        assert!(!file_allowed(&prefixes, "/etc/kanata/../shadow"));
        assert!(!file_allowed(&prefixes, "etc/kanata/key"));
    }

    #[test]
    fn numeric_rule_names_are_refused() {
        let (_, report) = compile_toml(
            r#"
api_version = "v1"
[rulesets.a]
[[rulesets.a.rules]]
hosts = ["x.com"]
action = "allow"
[[rulesets.a.rules]]
name = "0"
hosts = ["y.com"]
action = "deny"
"#,
        );
        assert_eq!(codes(&report.errors), ["invalid-name"]);
        assert_eq!(report.errors[0].rule.as_deref(), Some("a/rules/0"));
    }

    #[test]
    fn tunnel_needs_fake_ip() {
        let config = Config::from_toml(
            r#"
api_version = "v1"
[rulesets.ssh]
[[rulesets.ssh.rules]]
hosts = ["github.com"]
ports = [22]
action = "tunnel"
"#,
        )
        .unwrap();
        let (_, report) = compile(&config, &Settings::default());
        assert_eq!(
            codes(&report.errors),
            ["tunnel-needs-fake-ip", "tunnel-needs-interception"]
        );
        let (_, report) = compile(&config, &settings());
        assert!(report.is_ok());
    }

    #[test]
    fn diff_and_affected_clients() {
        let (old, _) = ok(BASE);
        let text = BASE.replace(
            "[[clients]]\nname = \"ws-12\"\nsource = \"10.250.0.4/30\"\nprofile = \"team-a\"\n",
            "",
        );
        let (new, _) = ok(&text);
        assert_eq!(affected_clients(&old, &new), ["ws-12"]);
        assert_eq!(purged_clients(&old.config, &new.config), ["ws-12"]);
        let mut report = Report::default();
        diff_warnings(&old.config, &new.config, &mut report);
        assert_eq!(codes(&report.warnings), ["nested-client-delete"]);
    }

    #[test]
    fn clients_with_several_sources() {
        let one = "source = \"10.250.0.4/30\"";
        assert!(BASE.contains(one));
        let (old, _) = ok(BASE);
        // Adding the IPv6 address of the same machine keeps the client's placeholders.
        let (both, _) = ok(&BASE.replace(one, "source = [\"10.250.0.4/30\", \"fd00::4\"]"));
        let c = both.client_for("fd00::4".parse().unwrap(), 0);
        assert_eq!(c.name(), Some("ws-12"));
        assert!(purged_clients(&old.config, &both.config).is_empty());
        // Removing one of them drops them.
        let (v6, _) = ok(&BASE.replace(one, "source = \"fd00::4\""));
        assert_eq!(purged_clients(&both.config, &v6.config), ["ws-12"]);
        // Every range of every client is checked for duplicates.
        let (snap, report) = compile_toml(&format!(
            "{BASE}\n[[clients]]\nname = \"other\"\nsource = [\"10.9.0.0/24\", \"10.250.0.4/30\"]\nprofile = \"team-a\"\n"
        ));
        assert!(snap.is_none());
        assert!(codes(&report.errors).contains(&"duplicate-source"));
    }

    #[test]
    fn removing_a_nested_range_from_a_kept_client_warns() {
        let text = |a: &str| {
            format!(
                "api_version = \"v1\"\n[profiles.p]\nrulesets = []\n\
                 [[clients]]\nname = \"a\"\nsource = {a}\nprofile = \"p\"\n\
                 [[clients]]\nname = \"b\"\nsource = \"10.0.0.0/16\"\nprofile = \"p\"\n"
            )
        };
        let (old, _) = ok(&text("[\"10.0.1.4\", \"10.9.0.4\"]"));
        let (new, _) = ok(&text("\"10.9.0.4\""));
        let mut report = Report::default();
        diff_warnings(&old.config, &new.config, &mut report);
        assert_eq!(codes(&report.warnings), ["nested-client-delete"]);
        assert!(report.warnings[0].message.contains("fall to client \"b\""));
        // Ranges kept, or covered by the client's own wider range, do not warn.
        let (wide, _) = ok(&text("[\"10.0.1.0/24\", \"10.0.1.4\", \"10.9.0.4\"]"));
        let (narrowed, _) = ok(&text("[\"10.0.1.0/24\", \"10.9.0.4\"]"));
        let mut report = Report::default();
        diff_warnings(&wide.config, &narrowed.config, &mut report);
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        // A range moved as it is to another client (a rename) does not warn.
        let renamed = |name: &str| {
            format!(
                "api_version = \"v1\"\n[profiles.p]\nrulesets = []\n\
                 [[clients]]\nname = \"{name}\"\nsource = \"10.9.0.4\"\nprofile = \"p\"\n"
            )
        };
        let (old, _) = ok(&renamed("a"));
        let (new, _) = ok(&renamed("c"));
        let mut report = Report::default();
        diff_warnings(&old.config, &new.config, &mut report);
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        // Addresses in no other client are refused: nothing falls anywhere.
        let (old, _) = ok(&text("[\"10.9.0.4\", \"10.8.0.4\"]"));
        let (new, _) = ok(&text("\"10.9.0.4\""));
        let mut report = Report::default();
        diff_warnings(&old.config, &new.config, &mut report);
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    }
}
