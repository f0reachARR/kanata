//! The configuration schema: secret sources, secrets, rulesets, profiles and clients.
//!
//! The same schema is used by the configuration file (TOML) and the admin API (JSON). Unknown keys
//! and unknown `api_version`s are rejected so that an older proxy never reads a newer
//! configuration loosely.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use ipnet::IpNet;
use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The only API version this proxy understands.
pub const API_VERSION: &str = "v1";

/// The whole configuration (the five kinds of named resources).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub api_version: ApiVersion,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub secret_sources: BTreeMap<String, SecretSource>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub secrets: BTreeMap<String, Secret>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub rulesets: BTreeMap<String, Ruleset>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub profiles: BTreeMap<String, Profile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clients: Vec<Client>,
}

impl Config {
    pub fn from_toml(text: &str) -> Result<Self, String> {
        toml::from_str(text).map_err(|e| e.to_string())
    }

    pub fn from_json(text: &[u8]) -> Result<Self, String> {
        serde_json::from_slice(text).map_err(|e| e.to_string())
    }

    pub fn client(&self, name: &str) -> Option<&Client> {
        self.clients.iter().find(|c| c.name == name)
    }
}

/// `api_version`. Only [`API_VERSION`] is accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiVersion;

impl Default for ApiVersion {
    fn default() -> Self {
        Self
    }
}

impl Serialize for ApiVersion {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(API_VERSION)
    }
}

impl<'de> Deserialize<'de> for ApiVersion {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = String::deserialize(d)?;
        if v == API_VERSION {
            Ok(Self)
        } else {
            Err(serde::de::Error::custom(format!(
                "unsupported api_version {v:?} (this proxy supports {API_VERSION:?})"
            )))
        }
    }
}

impl JsonSchema for ApiVersion {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "ApiVersion".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({ "type": "string", "const": API_VERSION })
    }
}

impl JsonSchema for Assignment {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Assignment".into()
    }

    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        let entries = generator.subschema_for::<Vec<AssignmentEntry>>();
        json_schema!({
            "description": "A secret name, or entries `{ when, secret }` tried in order.",
            "oneOf": [{ "type": "string" }, entries],
        })
    }
}

impl JsonSchema for Timestamp {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Timestamp".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({ "type": "string", "format": "date-time" })
    }
}

impl JsonSchema for DurationStr {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Duration".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "string",
            "pattern": "^([0-9]+(ms|s|m|h|d))+$",
            "examples": ["30s", "5m", "1h30m"],
        })
    }
}

/// The JSON Schema of the configuration.
pub fn schema() -> serde_json::Value {
    serde_json::to_value(schemars::schema_for!(Config)).expect("schema")
}

/// Where secret values come from. Which keys are required depends on `type`; that is checked by
/// validation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretSource {
    #[serde(rename = "type")]
    pub kind: SourceType,
    /// `aws-ssm`, `aws-secretsmanager`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// `aws-ssm`, `aws-secretsmanager`: a role ARN to assume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assume_role: Option<String>,
    /// `grpc`: `unix:<path>` or `https://<host>:<port>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// `1password-connect`: the Connect server URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// `1password-connect`: the environment variable of the proxy holding the Connect token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_env: Option<String>,
    /// `1password-connect`: a file holding the Connect token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_file: Option<String>,
    /// `grpc` (mutual TLS), `1password-connect`: CA certificate file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<String>,
    /// `grpc`: client certificate and key files for mutual TLS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// Deadline of one fetch (default 2s for `grpc`, 5s otherwise).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<DurationStr>,
    /// `grpc`: deadline of one step of a rewrite (default 10s).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rewrite_timeout: Option<DurationStr>,
    /// How long a value is cached in memory (default 5m). `0s` disables the cache.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_ttl: Option<DurationStr>,
    /// How long an expired value may still be used when fetching fails (default: never).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_stale: Option<DurationStr>,
    /// Prefixes of `ref` that secrets of this source may use. Empty allows any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_refs: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SourceType {
    AwsSsm,
    AwsSecretsmanager,
    #[serde(rename = "1password-connect")]
    OnePasswordConnect,
    Grpc,
    File,
    Env,
}

impl SourceType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AwsSsm => "aws-ssm",
            Self::AwsSecretsmanager => "aws-secretsmanager",
            Self::OnePasswordConnect => "1password-connect",
            Self::Grpc => "grpc",
            Self::File => "file",
            Self::Env => "env",
        }
    }
}

/// A reference to one value (or a set of named fields) in a source. Holds no value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Secret {
    pub source: String,
    #[serde(rename = "ref")]
    pub reference: String,
    /// For `aws-secretsmanager`: the key to take out of a JSON secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// A reusable bundle of rules, inject rules and slots.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Ruleset {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub slots: BTreeMap<String, Slot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<Rule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inject: Vec<InjectRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rewrite: Vec<RewriteRule>,
}

/// What a rewrite rule is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum RewriteKind {
    /// Credential endpoints (token, revocation): the broker rewrites the request and the
    /// response; exchanges of one client and secret run one at a time.
    Exchange,
    /// The request only (signing, request context); the response is streamed as it is.
    Sign,
}

impl RewriteKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Exchange => "exchange",
            Self::Sign => "sign",
        }
    }
}

/// A rewrite rule: requests to its hosts and paths are handed to the broker of the slot's
/// secret, whatever their method or port, and are never sent as the client sent them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RewriteRule {
    /// Passed to the broker; the id is `<ruleset>/rewrite/<name>`.
    pub name: String,
    pub kind: RewriteKind,
    pub slot: String,
    pub hosts: Vec<String>,
    /// Empty means every path.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// Copied to the derived allow rule.
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_private: bool,
}

/// A frame for a secret: what the placeholder looks like and hints for the client side.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Slot {
    /// The placeholder format. `{id}` is replaced with random characters. Either this or
    /// `fields`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placeholder: Option<String>,
    /// Named fields, each with its own placeholder format (for values with several parts, such
    /// as an access and a refresh token). The names are a contract with `grpc` brokers.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, String>,
    /// Opaque hints returned to callers (environment variable names, file paths). The proxy does
    /// not interpret them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hints: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl Slot {
    /// The placeholder formats by field: one with the empty field name for a slot without
    /// fields.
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Deny,
    /// Relay TLS without decrypting it.
    Passthrough,
    /// Relay any TCP without looking at it (named by `fake-ip`).
    Tunnel,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Passthrough => "passthrough",
            Self::Tunnel => "tunnel",
        }
    }

    /// Whether the action is decided at connection time, before any HTTP is read.
    pub fn is_connection_level(self) -> bool {
        matches!(self, Self::Passthrough | Self::Tunnel)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum OnUnscannable {
    #[default]
    Allow,
    Block,
}

/// A traffic rule. Rules are evaluated in order and the first match decides.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub hosts: Vec<String>,
    /// Empty means 80 and 443.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    pub action: Action,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_private: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_unscannable: Option<OnUnscannable>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum InjectFormat {
    /// Replace the placeholder anywhere in the value.
    #[default]
    Replace,
    /// The value is HTTP Basic credentials and the password is the placeholder.
    BasicPassword,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum InjectIn {
    #[default]
    Header,
    Query,
    Body,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum InjectMode {
    /// Replace the placeholder the client sent.
    #[default]
    Replace,
    /// Set the header whatever the client sent (for clients that cannot hold a placeholder).
    Set,
}

/// An inject rule: where a slot's placeholder is replaced by the real value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InjectRule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub slot: String,
    /// The field of the slot to inject (required for slots with fields).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    pub hosts: Vec<String>,
    /// Empty means 443 (or 80 and 443 with `plaintext`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// Query conditions: key → value glob. All must hold.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub query: BTreeMap<String, String>,
    #[serde(default, rename = "in")]
    pub location: InjectIn,
    /// The header name (`in = "header"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    /// The query parameter or body key (`in = "query"` or `"body"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub param: Option<String>,
    #[serde(default)]
    pub format: InjectFormat,
    /// With `basic-password`, the user name to send along with the real password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default)]
    pub mode: InjectMode,
    /// Named keys taken from the request to choose the secret (`query.<name>`, `body_json.<name>`,
    /// `header.<name>`, `host`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub keys: BTreeMap<String, Vec<String>>,
    /// `false` stops the derived allow rule from being created.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub allow: bool,
    /// Also inject over plain HTTP.
    #[serde(default, skip_serializing_if = "is_false")]
    pub plaintext: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_private: bool,
    /// Drop the cached value when the upstream answers one of these statuses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refresh_on_status: Vec<u16>,
}

/// A profile: rulesets in order and the secrets assigned to their slots.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rulesets: Vec<String>,
    /// `<ruleset>.<slot>` → assignment.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub secrets: BTreeMap<String, Assignment>,
    #[serde(default)]
    pub mode: ProfileMode,
    /// A message added to blocked responses (for example how to ask for access).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ProfileMode {
    #[default]
    Enforce,
    /// Let requests the rules would block through and log them; no injection.
    Monitor,
}

/// The secrets for a slot: a list of `when` → secret, first match wins. A plain string is a list
/// of one entry without conditions.
#[derive(Debug, Clone, PartialEq)]
pub struct Assignment(pub Vec<AssignmentEntry>);

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AssignmentEntry {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub when: BTreeMap<String, String>,
    pub secret: String,
}

impl Serialize for Assignment {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self.0.as_slice() {
            [only] if only.when.is_empty() => s.serialize_str(&only.secret),
            entries => entries.serialize(s),
        }
    }
}

impl<'de> Deserialize<'de> for Assignment {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            One(String),
            Many(Vec<AssignmentEntry>),
        }
        match Repr::deserialize(d).map_err(|_| {
            serde::de::Error::custom(
                "expected a secret name or a list of { when = {...}, secret = \"...\" }",
            )
        })? {
            Repr::One(secret) => Ok(Self(vec![AssignmentEntry {
                when: BTreeMap::new(),
                secret,
            }])),
            Repr::Many(entries) => Ok(Self(entries)),
        }
    }
}

/// A client: a source address range and what it uses.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Client {
    pub name: String,
    /// An IP address or a CIDR range, or a list of them (the IPv4 and IPv6 addresses of one
    /// machine, for example).
    pub source: Sources,
    pub profile: String,
    /// Rulesets appended after the profile's.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rulesets: Vec<String>,
    /// Slot assignments that replace the profile's (per slot, as a whole).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub secrets: BTreeMap<String, Assignment>,
    /// RFC 3339 time after which every request from this client is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
}

/// The address ranges of a client: one or more, kept truncated (`10.0.0.5/24` is `10.0.0.0/24`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sources(Vec<IpNet>);

impl Sources {
    /// Panics when `ranges` is empty.
    pub fn new(ranges: Vec<IpNet>) -> Self {
        assert!(!ranges.is_empty(), "a client has at least one source");
        Self(ranges.into_iter().map(|r| r.trunc()).collect())
    }

    pub fn iter(&self) -> impl Iterator<Item = &IpNet> {
        self.0.iter()
    }

    /// The longest prefix among the ranges that contain `ip`.
    pub fn longest_match(&self, ip: &std::net::IpAddr) -> Option<u8> {
        self.0
            .iter()
            .filter(|r| r.contains(ip))
            .map(IpNet::prefix_len)
            .max()
    }

    /// Whether every range of `other` is also one of these.
    pub fn includes(&self, other: &Sources) -> bool {
        other.0.iter().all(|r| self.0.contains(r))
    }
}

impl From<IpNet> for Sources {
    fn from(range: IpNet) -> Self {
        Self::new(vec![range])
    }
}

impl std::fmt::Display for Sources {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let list: Vec<String> = self.0.iter().map(ToString::to_string).collect();
        f.write_str(&list.join(", "))
    }
}

impl Serialize for Sources {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        // One range is written as before, as a string.
        match self.0.as_slice() {
            [one] => one.serialize(s),
            many => many.serialize(s),
        }
    }
}

impl<'de> Deserialize<'de> for Sources {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            One(String),
            Many(Vec<String>),
        }
        let texts = match Repr::deserialize(d).map_err(|_| {
            serde::de::Error::custom(
                "source must be an IP address or CIDR range, or a list of them",
            )
        })? {
            Repr::One(t) => vec![t],
            Repr::Many(list) => list,
        };
        if texts.is_empty() {
            return Err(serde::de::Error::custom("source must not be an empty list"));
        }
        let ranges = texts
            .iter()
            .map(|t| address_or_range(t).map_err(serde::de::Error::custom))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self::new(ranges))
    }
}

impl JsonSchema for Sources {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Sources".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "description": "An IP address or a CIDR range, or a non-empty list of them.",
            "oneOf": [
                { "type": "string" },
                { "type": "array", "items": { "type": "string" }, "minItems": 1 },
            ],
        })
    }
}

/// Reads `10.0.0.1` as `10.0.0.1/32` (and an IPv6 address as `/128`), or a CIDR range.
fn address_or_range(text: &str) -> Result<IpNet, String> {
    text.parse::<IpNet>()
        .or_else(|_| text.parse::<std::net::IpAddr>().map(IpNet::from))
        .map_err(|_| format!("{text:?} is not an IP address or CIDR range"))
}

/// An RFC 3339 timestamp kept as text plus its Unix time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Timestamp {
    pub text: String,
    pub unix: i64,
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.text)
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        let unix = parse_rfc3339(&text)
            .ok_or_else(|| serde::de::Error::custom(format!("invalid RFC 3339 time {text:?}")))?;
        Ok(Self { text, unix })
    }
}

/// Parses `YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)` into Unix seconds.
pub fn parse_rfc3339(text: &str) -> Option<i64> {
    let b = text.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't' | b' ') {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let s = text.get(r)?;
        s.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| s.parse().ok())?
    };
    let (year, month, day) = (num(0..4)?, num(5..7)?, num(8..10)?);
    if b[13] != b':' || b[16] != b':' {
        return None;
    }
    let (hour, min, sec) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let mut rest = &text[19..];
    if let Some(frac) = rest.strip_prefix('.') {
        let digits = frac.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return None;
        }
        rest = &frac[digits..];
    }
    let offset = match rest {
        "Z" | "z" => 0,
        _ => {
            let sign = match rest.as_bytes().first()? {
                b'+' => 1,
                b'-' => -1,
                _ => return None,
            };
            let r = rest.as_bytes();
            if r.len() != 6 || r[3] != b':' {
                return None;
            }
            let h: i64 = rest[1..3].parse().ok()?;
            let m: i64 = rest[4..6].parse().ok()?;
            sign * (h * 3600 + m * 60)
        }
    };
    // Days from the civil date (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + hour * 3600 + min * 60 + sec - offset)
}

/// A duration written as text: `500ms`, `30s`, `5m`, `1h`, or combinations like `1h30m`; at most
/// [`DurationStr::MAX`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DurationStr(pub Duration);

impl DurationStr {
    /// The longest duration accepted (10 years): longer ones are certainly mistakes, and adding
    /// them to the current time could overflow.
    pub const MAX: Duration = Duration::from_secs(3650 * 86_400);

    pub fn parse(text: &str) -> Option<Self> {
        let mut total = Duration::ZERO;
        let mut rest = text.trim();
        if rest.is_empty() {
            return None;
        }
        while !rest.is_empty() {
            let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
            if digits == 0 {
                return None;
            }
            let n: u64 = rest[..digits].parse().ok()?;
            rest = &rest[digits..];
            let unit = rest.bytes().take_while(u8::is_ascii_alphabetic).count();
            let d = match &rest[..unit] {
                "ms" => Duration::from_millis(n),
                "s" => Duration::from_secs(n),
                "m" => Duration::from_secs(n.checked_mul(60)?),
                "h" => Duration::from_secs(n.checked_mul(3600)?),
                "d" => Duration::from_secs(n.checked_mul(86400)?),
                _ => return None,
            };
            rest = &rest[unit..];
            total = total.checked_add(d)?;
        }
        (total <= Self::MAX).then_some(Self(total))
    }
}

impl fmt::Display for DurationStr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ms = self.0.as_millis();
        if ms % 1000 != 0 {
            write!(f, "{ms}ms")
        } else {
            let s = ms / 1000;
            if s != 0 && s % 3600 == 0 {
                write!(f, "{}h", s / 3600)
            } else if s != 0 && s % 60 == 0 {
                write!(f, "{}m", s / 60)
            } else {
                write!(f, "{s}s")
            }
        }
    }
}

impl Serialize for DurationStr {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for DurationStr {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        Self::parse(&text).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "invalid duration {text:?} (for example 30s, 5m or 1h30m; at most 3650d)"
            ))
        })
    }
}

fn default_true() -> bool {
    true
}

fn is_true(v: &bool) -> bool {
    *v
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[cfg(test)]
mod tests {
    use super::*;

    pub const EXAMPLE: &str = r#"
api_version = "v1"

[secret_sources.prod-ssm]
type = "aws-ssm"
region = "ap-northeast-1"
cache_ttl = "5m"

[secrets.anthropic-team-a]
source = "prod-ssm"
ref = "/agents/team-a/anthropic_api_key"

[rulesets.anthropic]
description = "Anthropic API"

[rulesets.anthropic.slots.api_key]
placeholder = "sk-ant-api03-{id}"
hints = { env = ["ANTHROPIC_API_KEY"] }

[[rulesets.anthropic.inject]]
slot = "api_key"
hosts = ["api.anthropic.com"]
header = "x-api-key"

[rulesets.guard]
[[rulesets.guard.rules]]
name = "github-no-delete"
hosts = ["api.github.com"]
methods = ["DELETE"]
action = "deny"

[profiles.team-a]
rulesets = ["guard", "anthropic"]
secrets = { "anthropic.api_key" = "anthropic-team-a" }

[[clients]]
name = "ws-12"
source = "10.250.0.4/30"
profile = "team-a"
expires_at = "2026-12-01T00:00:00Z"
"#;

    #[test]
    fn parses_the_example() {
        let config = Config::from_toml(EXAMPLE).unwrap();
        assert_eq!(config.rulesets["anthropic"].inject[0].slot, "api_key");
        assert_eq!(
            config.profiles["team-a"].secrets["anthropic.api_key"].0[0].secret,
            "anthropic-team-a"
        );
        assert_eq!(
            config.clients[0].expires_at.as_ref().unwrap().unix,
            1_796_083_200
        );
        // JSON round trip keeps the content.
        let json = serde_json::to_vec(&config).unwrap();
        assert_eq!(Config::from_json(&json).unwrap(), config);
    }

    #[test]
    fn rejects_unknown_keys_and_versions() {
        let err = Config::from_toml("api_version = \"v2\"").unwrap_err();
        assert!(err.contains("unsupported api_version"), "{err}");
        let err = Config::from_toml("api_version = \"v1\"\nfoo = 1").unwrap_err();
        assert!(err.contains("unknown field"), "{err}");
        let err = Config::from_toml(
            "api_version = \"v1\"\n[rulesets.a]\n[[rulesets.a.rules]]\nhosts=[\"a\"]\naction=\"allow\"\nport=[1]",
        )
        .unwrap_err();
        assert!(err.contains("unknown field"), "{err}");
        assert!(Config::from_toml("").is_err());
    }

    #[test]
    fn parses_assignments() {
        let config = Config::from_toml(
            r#"
api_version = "v1"
[profiles.p.secrets]
"k.token" = [
  { when = { app = "12" }, secret = "a" },
  { secret = "b" },
]
"#,
        )
        .unwrap();
        let entries = &config.profiles["p"].secrets["k.token"].0;
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].when["app"], "12");
    }

    #[test]
    fn publishes_a_schema() {
        let schema = schema();
        assert_eq!(schema["additionalProperties"], false);
        assert_eq!(
            schema["properties"]["api_version"]["$ref"],
            "#/$defs/ApiVersion"
        );
        let rule = &schema["$defs"]["Rule"];
        assert_eq!(rule["additionalProperties"], false);
        assert!(
            rule["required"]
                .as_array()
                .unwrap()
                .contains(&"hosts".into())
        );
    }

    #[test]
    fn client_sources_may_be_addresses() {
        let config = Config::from_toml(
            r#"
api_version = "v1"
[[clients]]
name = "a"
source = "10.0.0.1"
profile = "p"
[[clients]]
name = "b"
source = "fd00::1"
profile = "p"
"#,
        )
        .unwrap();
        assert_eq!(config.clients[0].source.to_string(), "10.0.0.1/32");
        assert_eq!(config.clients[1].source.to_string(), "fd00::1/128");
        // A single range is written back as a string.
        let json = serde_json::to_value(&config.clients[0]).unwrap();
        assert_eq!(json["source"], "10.0.0.1/32");
        let err = Config::from_toml(
            "api_version = \"v1\"\n[[clients]]\nname = \"a\"\nsource = \"x\"\nprofile = \"p\"",
        )
        .unwrap_err();
        assert!(err.contains("not an IP address or CIDR range"), "{err}");
    }

    #[test]
    fn client_sources_may_be_lists() {
        let config = Config::from_toml(
            r#"
api_version = "v1"
[[clients]]
name = "a"
source = ["10.0.0.1", "fd00::1/64"]
profile = "p"
"#,
        )
        .unwrap();
        let source = &config.clients[0].source;
        assert_eq!(source.to_string(), "10.0.0.1/32, fd00::/64");
        assert_eq!(source.longest_match(&"fd00::5".parse().unwrap()), Some(64));
        assert_eq!(source.longest_match(&"10.0.0.2".parse().unwrap()), None);
        let json = serde_json::to_value(&config.clients[0]).unwrap();
        assert_eq!(
            json["source"],
            serde_json::json!(["10.0.0.1/32", "fd00::/64"])
        );
        for bad in ["[]", "[\"x\"]", "1"] {
            let text = format!(
                "api_version = \"v1\"\n[[clients]]\nname = \"a\"\nsource = {bad}\nprofile = \"p\""
            );
            assert!(Config::from_toml(&text).is_err(), "{bad}");
        }
    }

    #[test]
    fn durations() {
        assert_eq!(
            DurationStr::parse("5m").unwrap().0,
            Duration::from_secs(300)
        );
        assert_eq!(
            DurationStr::parse("1h30m").unwrap().0,
            Duration::from_secs(5400)
        );
        assert_eq!(DurationStr::parse("0s").unwrap().0, Duration::ZERO);
        assert_eq!(DurationStr::parse("250ms").unwrap().to_string(), "250ms");
        assert_eq!(DurationStr::parse("120s").unwrap().to_string(), "2m");
        assert!(DurationStr::parse("5").is_none());
        assert_eq!(DurationStr::parse("3650d").unwrap().0, DurationStr::MAX);
        assert!(DurationStr::parse("3651d").is_none());
        assert!(DurationStr::parse("18446744073709551615s").is_none());
        assert!(DurationStr::parse("m").is_none());
    }

    #[test]
    fn rfc3339() {
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_rfc3339("1970-01-01T09:00:00+09:00"), Some(0));
        assert_eq!(parse_rfc3339("2000-03-01T00:00:00.5Z"), Some(951_868_800));
        assert!(parse_rfc3339("2000-13-01T00:00:00Z").is_none());
        assert!(parse_rfc3339("yesterday").is_none());
    }
}

#[cfg(test)]
mod schema_file {
    /// The published schema must match the code (`kanata schema > docs/schema/config.schema.json`).
    #[test]
    fn published_schema_is_current() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/schema/config.schema.json"
        );
        let published: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(
            published,
            super::schema(),
            "run `cargo run -p kanata -- schema > docs/schema/config.schema.json`"
        );
    }
}
