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

mod values;

pub use values::{DurationStr, Sources, Timestamp, parse_rfc3339};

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

    /// The source of a secret, when both exist.
    pub fn source_of(&self, secret: &str) -> Option<&SecretSource> {
        self.secret_sources.get(&self.secrets.get(secret)?.source)
    }
}

/// `api_version`. Only [`API_VERSION`] is accepted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApiVersion;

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
    /// Requests these rules allow, unless a deny or restrict rule applies.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<AllowRule>,
    /// Requests these rules block, whatever allows them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny: Vec<DenyRule>,
    /// Hosts on which only some methods and paths are allowed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub restrict: Vec<RestrictRule>,
    /// Connections relayed without reading HTTP.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relay: Vec<RelayRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inject: Vec<InjectRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rewrite: Vec<RewriteRule>,
    /// Brokers that get the request as it will be sent, with the real values of some slots.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub broker: Vec<BrokerRule>,
}

/// A broker rule: requests sent to its hosts and paths over TLS go, after values are injected
/// and routes applied, to the broker of `source` with the real values of `slots`; the broker
/// returns the request to send (only `may_change` may differ) or a response for the client.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BrokerRule {
    /// Passed to the broker; the id is `<ruleset>/broker/<name>`.
    pub name: String,
    /// A `grpc` secret source: the broker.
    pub source: String,
    /// Slots of this ruleset whose values the broker gets (each assigned one secret without
    /// `when`).
    pub slots: Vec<String>,
    /// Where the request is sent (a route's target for a routed request).
    pub hosts: Vec<String>,
    /// Default 443.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// What the broker may change: `headers` (default), `query`, `body`. Method, scheme, host,
    /// port and path never change.
    #[serde(default = "default_may_change")]
    pub may_change: Vec<BrokerChange>,
    /// Whether the broker needs the whole body (`required`, the default: a body that cannot be
    /// read is refused) or gets it only when it was read (`if-read`: otherwise the body goes
    /// to the upstream as the client sent it, and the broker is told it was omitted).
    #[serde(default, skip_serializing_if = "is_default")]
    pub body: BrokerBody,
    /// Whether the rule's slots issue placeholders, which may then go to the rule's hosts.
    #[serde(default, skip_serializing_if = "is_default")]
    pub placeholders: bool,
}

fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

/// Whether a broker needs the whole request body.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum BrokerBody {
    /// The whole body; a body over `limits.body_scan` or still streaming is refused.
    #[default]
    Required,
    /// The whole body when it was read; otherwise none, and the body is sent as it came.
    IfRead,
}

fn default_may_change() -> Vec<BrokerChange> {
    vec![BrokerChange::Headers]
}

/// A part of a request a broker may change.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum BrokerChange {
    Headers,
    Query,
    Body,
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
        slot_formats(self.placeholder.as_deref(), &self.fields)
    }
}

/// The placeholder formats by field of a slot with either one `placeholder` or `fields`: the
/// placeholder under the empty field name, or every field.
pub(crate) fn slot_formats<'s>(
    placeholder: Option<&'s str>,
    fields: &'s BTreeMap<String, String>,
) -> Vec<(&'s str, &'s str)> {
    match placeholder {
        Some(format) => vec![("", format)],
        None => fields
            .iter()
            .map(|(f, p)| (f.as_str(), p.as_str()))
            .collect(),
    }
}

/// What a compiled rule does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Deny,
    /// Deny what its methods and paths do not name, on its hosts and ports.
    Restrict,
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
            Self::Restrict => "restrict",
            Self::Passthrough => "passthrough",
            Self::Tunnel => "tunnel",
        }
    }

    /// Whether the action is decided at connection time, before any HTTP is read.
    pub fn is_connection_level(self) -> bool {
        matches!(self, Self::Passthrough | Self::Tunnel)
    }

    /// Whether the action lets traffic through when it matches.
    pub fn grants(self) -> bool {
        matches!(self, Self::Allow | Self::Passthrough | Self::Tunnel)
    }
}

/// How a relay rule relays.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum RelayMode {
    /// Relay TLS without decrypting it.
    Passthrough,
    /// Relay any TCP without looking at it (named by `fake-ip`).
    Tunnel,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum OnUnscannable {
    #[default]
    Allow,
    Block,
}

/// Allows the requests it matches, unless a deny or restrict rule applies. Allows combine:
/// the order of rules does not matter.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AllowRule {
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
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_private: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_unscannable: Option<OnUnscannable>,
    /// Send the requests to another URL (the rule needs a `name`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<Route>,
    /// Headers to set or remove on the requests, before injection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers: Option<HeaderChanges>,
    /// Answer the requests with this response instead of sending them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub respond: Option<Respond>,
    /// Write the body the client sent (up to `log.body_max`, placeholders masked) into the
    /// request log. Never for requests a rewrite rule owns.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub log_body: bool,
}

/// Header changes of an allow rule: constants only.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HeaderChanges {
    /// Headers set to these values (replacing what the client sent).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub set: BTreeMap<String, String>,
    /// Headers removed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remove: Vec<String>,
}

/// A fixed response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Respond {
    /// 200 to 599.
    pub status: u16,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub body: String,
}

/// Blocks the requests it matches, except those `unless` names, whatever allows them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DenyRule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub hosts: Vec<String>,
    /// Empty means every port.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unless: Option<Unless>,
}

/// Requests a deny rule leaves alone: those that fit both lists (an empty list fits all).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Unless {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
}

/// On its hosts and ports, denies every request its methods and paths do not name.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RestrictRule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub hosts: Vec<String>,
    /// Empty means every port.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
    /// The methods allowed (empty: any).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    /// The paths allowed (empty: any).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// The client's request headers that may go to the hosts: names, or prefixes ending in `*`.
    /// Every other header the client sent is removed. Always kept: framing, hop-by-hop,
    /// `trailer`, `content-encoding`, `sec-websocket-*`, and what the client's inject rules for
    /// the host read (the header they write, their keys' headers, `content-type` for body keys or
    /// body injection).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers: Option<Vec<String>>,
}

/// Relays connections to its hosts and ports without reading HTTP. It must not overlap other
/// rules.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RelayRule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub hosts: Vec<String>,
    /// Empty means 80 and 443.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
    pub mode: RelayMode,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_private: bool,
}

/// Where a route sends requests: the request's path and query are appended to `to`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Route {
    /// `https://host[:port][/prefix]` (or `http://`).
    pub to: String,
    /// The target may be a private address (and ranges in `private.allow`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_private: bool,
    /// Add a signed assertion (`x-kanata-assertion`) naming the client and what was injected
    /// (needs an `https://` target).
    #[serde(default, skip_serializing_if = "is_false")]
    pub assertion: bool,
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
    /// Also inject into routed requests that fit this rule as the client sent them: the value
    /// goes to the route's target (over TLS unless `plaintext`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub via_routes: bool,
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
[[rulesets.guard.deny]]
name = "github-no-delete"
hosts = ["api.github.com"]
methods = ["DELETE"]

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
            "api_version = \"v1\"\n[rulesets.a]\n[[rulesets.a.allow]]\nhosts=[\"a\"]\nport=[1]",
        )
        .unwrap_err();
        assert!(err.contains("unknown field"), "{err}");
        // First-match rules are gone: an old configuration is refused, not read differently.
        let err = Config::from_toml(
            "api_version = \"v1\"\n[rulesets.a]\n[[rulesets.a.rules]]\nhosts=[\"a\"]\naction=\"allow\"",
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
        let rule = &schema["$defs"]["AllowRule"];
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
        assert_eq!(
            parse_rfc3339("2000-02-29T00:00:00.25-01:30"),
            Some(951_787_800)
        );
        // Signs inside the offset, offsets and days out of range.
        for text in [
            "1970-01-01T00:00:00+-5:00",
            "1970-01-01T00:00:00++5:00",
            "1970-01-01T00:00:00+99:99",
            "1970-01-01T00:00:00+05:60",
            "2001-02-29T00:00:00Z",
            "2000-02-31T00:00:00Z",
            "2000-04-31T00:00:00Z",
        ] {
            assert!(parse_rfc3339(text).is_none(), "{text}");
        }
    }

    /// `as_str` and the serialized form are written separately (the derives keep the variants'
    /// descriptions in the schema), so every variant is checked here.
    #[test]
    fn as_str_matches_serde() {
        fn check<T>(all: &[T], as_str: fn(T) -> &'static str)
        where
            T: Copy + PartialEq + std::fmt::Debug + Serialize + serde::de::DeserializeOwned,
        {
            for &v in all {
                assert_eq!(serde_json::to_value(v).unwrap(), as_str(v), "{v:?}");
                assert_eq!(serde_json::from_value::<T>(as_str(v).into()).unwrap(), v);
            }
        }
        // The matches fail to compile when a variant is added, until it is listed.
        let sources = [
            SourceType::AwsSsm,
            SourceType::AwsSecretsmanager,
            SourceType::OnePasswordConnect,
            SourceType::Grpc,
            SourceType::File,
            SourceType::Env,
        ];
        for t in sources {
            match t {
                SourceType::AwsSsm
                | SourceType::AwsSecretsmanager
                | SourceType::OnePasswordConnect
                | SourceType::Grpc
                | SourceType::File
                | SourceType::Env => {}
            }
        }
        check(&sources, SourceType::as_str);
        let kinds = [RewriteKind::Exchange, RewriteKind::Sign];
        for k in kinds {
            match k {
                RewriteKind::Exchange | RewriteKind::Sign => {}
            }
        }
        check(&kinds, RewriteKind::as_str);
        let actions = [
            Action::Allow,
            Action::Deny,
            Action::Restrict,
            Action::Passthrough,
            Action::Tunnel,
        ];
        for a in actions {
            match a {
                Action::Allow
                | Action::Deny
                | Action::Restrict
                | Action::Passthrough
                | Action::Tunnel => {}
            }
        }
        check(&actions, Action::as_str);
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
