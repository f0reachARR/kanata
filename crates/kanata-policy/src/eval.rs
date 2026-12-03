//! Evaluating requests against a client's effective rules.
//!
//! Evaluation happens in steps so that the body is only read when needed:
//!
//! 1. [`Effective::connection`] decides from the name and port, before any byte is read, whether
//!    a connection is relayed as is (`passthrough`, `tunnel`) or read as HTTP.
//! 2. [`Effective::check`] decides from the request head whether it is allowed.
//! 3. [`Effective::plan`] (after reading the body up to the limit) checks placeholders and decides
//!    which placeholders to replace with which secret. It never sees real values.
//! 4. [`apply`] writes the real values the caller fetched for the plan.

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::Serialize;

use crate::compile::{CompiledInject, CompiledRewrite, CompiledRule, Effective, KeySource};
use crate::config::{
    Action, InjectFormat, InjectIn, InjectMode, OnUnscannable, ProfileMode, RewriteKind,
};
use crate::host::normalize_host;
use crate::path;

/// Why a request or connection was stopped. The code is shown in logs and in responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum BlockReason {
    NotAllowed,
    PathDenied,
    BadPath,
    NoSni,
    SniHostMismatch,
    PlaceholderToUnboundHost,
    Unsignable,
    ClientUnknown,
    ClientExpired,
    PrivateAddress,
    DnsHostMismatch,
    DirectIp,
    UnscannableBody,
    SecretUnavailable,
    RateLimited,
    StoreUnavailable,
    /// A request owned by a rewrite rule that cannot be rewritten.
    RewriteRequired,
    /// The broker or the upstream failed during a rewrite.
    RewriteFailed,
    /// Too many exchanges of the same client and secret waiting.
    RewriteBusy,
}

impl BlockReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotAllowed => "not-allowed",
            Self::PathDenied => "path-denied",
            Self::BadPath => "bad-path",
            Self::NoSni => "no-sni",
            Self::SniHostMismatch => "sni-host-mismatch",
            Self::PlaceholderToUnboundHost => "placeholder-to-unbound-host",
            Self::Unsignable => "unsignable",
            Self::ClientUnknown => "client-unknown",
            Self::ClientExpired => "client-expired",
            Self::PrivateAddress => "private-address",
            Self::DnsHostMismatch => "dns-host-mismatch",
            Self::DirectIp => "direct-ip",
            Self::UnscannableBody => "unscannable-body",
            Self::SecretUnavailable => "secret-unavailable",
            Self::RateLimited => "rate-limited",
            Self::StoreUnavailable => "store-unavailable",
            Self::RewriteRequired => "rewrite-required",
            Self::RewriteFailed => "rewrite-failed",
            Self::RewriteBusy => "rewrite-busy",
        }
    }

    /// The HTTP status of the response.
    pub fn status(self) -> u16 {
        match self {
            Self::SecretUnavailable
            | Self::RateLimited
            | Self::StoreUnavailable
            | Self::RewriteBusy => 503,
            Self::RewriteFailed => 502,
            _ => 403,
        }
    }
}

impl std::fmt::Display for BlockReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Blocked {
    pub reason: BlockReason,
    /// The rule that decided, by id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
}

impl Blocked {
    pub fn new(reason: BlockReason) -> Self {
        Self { reason, rule: None }
    }

    fn by(reason: BlockReason, rule: &str) -> Self {
        Self {
            reason,
            rule: Some(rule.to_string()),
        }
    }
}

/// How a connection is handled, decided before reading it.
#[derive(Debug, Clone, PartialEq)]
pub enum Connection<'e> {
    /// Read it as HTTP (decrypting TLS).
    Http,
    /// Relay TLS without decrypting it.
    Passthrough(&'e CompiledRule),
    /// Relay TCP without looking at it.
    Tunnel(&'e CompiledRule),
    Blocked(Blocked),
}

/// What a request looks like.
#[derive(Debug, Clone, Copy)]
pub struct Head<'a> {
    /// The `Host` header (or the authority). May include a port.
    pub host: &'a str,
    /// The SNI of the TLS connection.
    pub sni: Option<&'a str>,
    pub tls: bool,
    /// The destination port the client connected to.
    pub port: u16,
    /// The name the destination address was assigned to by `fake-ip`.
    pub dns_name: Option<&'a str>,
    pub method: &'a str,
    pub path_and_query: &'a str,
    /// Header names in lower case.
    pub headers: &'a [(String, Vec<u8>)],
}

/// The result of [`Effective::check`].
#[derive(Debug, Clone, PartialEq)]
pub struct Verdict<'e> {
    /// The rule that allowed the request (`None` only in monitor mode when nothing matched).
    pub rule: Option<&'e CompiledRule>,
    /// In monitor mode: the reason the request would have been blocked.
    pub monitored: Option<Blocked>,
    /// The rewrite rule that owns the request: it goes to the broker, never as it is.
    pub rewrite: Option<&'e CompiledRewrite>,
}

impl Verdict<'_> {
    pub fn rule_id(&self) -> Option<&str> {
        self.rule.map(|r| r.id.as_str())
    }

    pub fn allow_private(&self) -> bool {
        self.rule.is_some_and(|r| r.allow_private)
    }
}

/// The request body as read for inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Body<'a> {
    /// No body.
    Empty,
    /// The whole body (within the limit).
    Complete(&'a [u8]),
    /// Larger than the limit: not inspected.
    TooLarge,
    /// Not read (the client holds no placeholder and nothing needs it).
    Skipped,
}

/// A placeholder issued to the client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Placeholder {
    /// `<ruleset>.<slot>`.
    pub slot: String,
    /// The slot's field (empty for slots without fields).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub field: String,
    pub value: String,
}

/// Where a value goes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "in", rename_all = "kebab-case")]
pub enum Target {
    /// Replace the placeholder in the `index`-th header.
    Header {
        index: usize,
    },
    /// Set the header whatever the client sent.
    SetHeader {
        name: String,
    },
    Query {
        param: String,
    },
    BodyForm {
        param: String,
    },
    BodyJson {
        param: String,
    },
}

/// One replacement in a plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlanItem {
    /// The inject rule id.
    pub inject: String,
    /// The index in [`Effective::injects`].
    #[serde(skip)]
    pub inject_index: usize,
    pub slot: String,
    /// The slot's field whose value is written (empty for slots without fields).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub field: String,
    /// The secret chosen by the assignment.
    pub secret: String,
    /// The index of the assignment entry that matched.
    pub entry: usize,
    /// All keys taken out of the request (passed to `grpc` sources; never logged as is).
    #[serde(skip)]
    pub keys: BTreeMap<String, String>,
    /// Keys whose values may be logged: those that matched a condition without `*`.
    pub logged_keys: BTreeMap<String, String>,
    /// The names of all keys taken out.
    pub key_names: Vec<String>,
    pub target: Target,
    #[serde(skip)]
    pub placeholder: String,
}

/// Why a key could not be taken out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyNote {
    pub inject: String,
    pub key: String,
    pub reason: &'static str,
}

/// Which placeholders to replace and with which secrets.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Plan {
    pub items: Vec<PlanItem>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub key_notes: Vec<KeyNote>,
    /// Inject rules that matched but chose no secret (no assignment entry matched).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unassigned: Vec<String>,
    /// The request is owned by a rewrite rule: it goes to the broker instead (no items).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rewrite: Option<PlannedRewrite>,
}

/// A request handed to the broker of a rewrite rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlannedRewrite {
    /// The rewrite rule id.
    pub rewrite: String,
    /// The index in [`Effective::rewrites`].
    #[serde(skip)]
    pub rewrite_index: usize,
    /// `<ruleset>.<slot>`.
    pub slot: String,
    /// The secret assigned to the slot.
    pub secret: String,
}

impl Plan {
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Whether the body is rewritten.
    pub fn touches_body(&self) -> bool {
        self.items
            .iter()
            .any(|i| matches!(i.target, Target::BodyForm { .. } | Target::BodyJson { .. }))
    }
}

/// The largest key value taken out of a request.
const KEY_MAX_CHARS: usize = 128;

fn header<'h>(headers: &'h [(String, Vec<u8>)], name: &str) -> Option<&'h [u8]> {
    headers
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_slice())
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Basic credentials in a header value.
fn basic_credentials(value: &[u8]) -> Option<(String, String)> {
    let value = std::str::from_utf8(value).ok()?;
    let (scheme, encoded) = value.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = String::from_utf8(BASE64.decode(encoded.trim()).ok()?).ok()?;
    let (user, password) = decoded.split_once(':')?;
    Some((user.to_string(), password.to_string()))
}

fn is_json_type(content_type: Option<&[u8]>) -> bool {
    let Some(ct) = content_type.and_then(|v| std::str::from_utf8(v).ok()) else {
        return false;
    };
    let mime = ct
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    mime == "application/json" || mime.ends_with("+json")
}

fn is_form_type(content_type: Option<&[u8]>) -> bool {
    content_type
        .and_then(|v| std::str::from_utf8(v).ok())
        .map(|ct| {
            ct.split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
        })
        .is_some_and(|m| m == "application/x-www-form-urlencoded")
}

impl Effective {
    /// Decides how to handle a connection to `host` (normalized; `None` when no name is known)
    /// on `port`.
    pub fn connection(&self, host: Option<&str>, port: u16) -> Connection<'_> {
        let Some(host) = host else {
            // Without a name only HTTP(S) can be read (SNI or Host gives the name).
            return if port == 80
                || port == 443
                || self
                    .rules
                    .iter()
                    .any(|r| r.ports.contains(&port) && !r.action.is_connection_level())
            {
                Connection::Http
            } else {
                Connection::Blocked(Blocked::new(BlockReason::DirectIp))
            };
        };
        match self.rules.iter().find(|r| r.matches_host_port(host, port)) {
            Some(r) if r.action == Action::Passthrough => Connection::Passthrough(r),
            Some(r) if r.action == Action::Tunnel => Connection::Tunnel(r),
            Some(_) => Connection::Http,
            // Ports 80 and 443 are read so that the block can be answered over HTTP.
            None if port == 80 || port == 443 => Connection::Http,
            None => Connection::Blocked(Blocked::new(BlockReason::NotAllowed)),
        }
    }

    /// Decides from the request head whether the request is allowed.
    pub fn check(&self, head: &Head<'_>) -> Result<Verdict<'_>, Blocked> {
        let host = normalize_host(head.host);
        if head.tls {
            match head.sni.map(normalize_host) {
                None => return Err(Blocked::new(BlockReason::NoSni)),
                Some(sni) if sni != host => {
                    return Err(Blocked::new(BlockReason::SniHostMismatch));
                }
                Some(_) => {}
            }
        }
        if let Some(name) = head.dns_name
            && normalize_host(name) != host
        {
            return Err(Blocked::new(BlockReason::DnsHostMismatch));
        }
        let Some(readings) = path::readings(head.path_and_query) else {
            return Err(Blocked::new(BlockReason::BadPath));
        };
        let method = head.method.to_ascii_uppercase();
        // A path owned only through an unusual spelling is refused below, once the traffic
        // rules have had their say.
        let (owner, misspelled) = match self.owner(&host, &readings, head.path_and_query) {
            Ok(owner) => (owner, false),
            Err(rw) => (Some(rw), true),
        };
        // TRACE would echo the injected (or rewritten) values back.
        if method == "TRACE"
            && let Some(rw) = owner
        {
            return Err(Blocked::by(BlockReason::RewriteRequired, &rw.id));
        }
        if method == "TRACE"
            && let Some(inject) = self
                .injects
                .iter()
                .find(|i| crate::host::host_matches(&host, &i.hosts))
        {
            return Err(Blocked::by(BlockReason::NotAllowed, &inject.id));
        }
        // Each reading of the path is decided on its own; the stricter outcome wins: a deny in
        // any reading, then no allow in some reading.
        let mut decided: Result<&CompiledRule, Blocked> =
            Err(Blocked::new(BlockReason::NotAllowed));
        for (i, path) in readings.iter().enumerate() {
            let this = match self
                .rules
                .iter()
                .find(|r| r.matches(&host, head.port, &method, path))
            {
                None => Err(Blocked::new(BlockReason::NotAllowed)),
                Some(r) if r.action == Action::Deny => {
                    Err(Blocked::by(BlockReason::PathDenied, &r.id))
                }
                // A tunnel on this port would have been relayed before reaching HTTP.
                Some(r) => Ok(r),
            };
            decided = match (i, decided, this) {
                (0, _, this) => this,
                (_, Err(d), _) if d.reason == BlockReason::PathDenied => Err(d),
                (_, _, Err(t)) if t.reason == BlockReason::PathDenied => Err(t),
                (_, Err(d), _) => Err(d),
                (_, Ok(_), Err(t)) => Err(t),
                // Allowed either way: the rule that blocks unscannable bodies, if one does.
                (_, Ok(a), Ok(b)) => Ok(if b.on_unscannable == OnUnscannable::Block {
                    b
                } else {
                    a
                }),
            };
        }
        if let Some(rw) = owner {
            let refuse = || Err(Blocked::by(BlockReason::RewriteRequired, &rw.id));
            // Monitor mode would neither rewrite nor inject consistently.
            if self.mode == ProfileMode::Monitor {
                return refuse();
            }
            // Traffic rules decide next: what they block stays blocked.
            let rule = decided?;
            if misspelled || rw.assignment.is_empty() {
                return refuse();
            }
            if !head.tls || head.port != 443 {
                return refuse();
            }
            // An upgrade would bypass the response step of an exchange.
            let upgrade = header(head.headers, "upgrade").is_some() || method == "CONNECT";
            if upgrade && rw.kind == RewriteKind::Exchange {
                return refuse();
            }
            return Ok(Verdict {
                rule: Some(rule),
                monitored: None,
                rewrite: Some(rw),
            });
        }
        match (decided, self.mode) {
            (Ok(rule), _) => Ok(Verdict {
                rule: Some(rule),
                monitored: None,
                rewrite: None,
            }),
            // Monitor relaxes the rules for ports 80 and 443 only; other ports stay enforced.
            (Err(blocked), ProfileMode::Monitor) if head.port == 80 || head.port == 443 => {
                Ok(Verdict {
                    rule: None,
                    monitored: Some(blocked),
                    rewrite: None,
                })
            }
            (Err(blocked), _) => Err(blocked),
        }
    }

    /// Whether a placeholder is one of a slot in effect, with its current shape (a slot that
    /// changed from `placeholder` to `fields`, or lost a field, leaves former ones behind).
    pub fn is_current(&self, placeholder: &Placeholder) -> bool {
        self.slots.iter().any(|s| {
            s.key == placeholder.slot && s.formats().iter().any(|(f, _)| *f == placeholder.field)
        })
    }

    /// The rewrite rule that owns a request: the first in order whose hosts and paths match,
    /// in any reading of the path. A path owned only through an unusual spelling is refused
    /// (`Err` with a rule that would own it):
    /// - readings of a path with `%2F` owned by different rules, or owned by an exchange rule in
    ///   one reading only (a sign rule owning one reading signs the request; the broker refuses
    ///   paths it does not know);
    /// - a path that another rule, or only a rule, owns when read loosely
    ///   ([`path::loose_reading`]: `%20`, `%3F`, a trailing dot, ...).
    pub fn owner(
        &self,
        host: &str,
        readings: &[Vec<String>],
        path_and_query: &str,
    ) -> Result<Option<&CompiledRewrite>, &CompiledRewrite> {
        let find = |reading: &[String]| {
            self.rewrites
                .iter()
                .find(|rw| rw.owns(host, std::slice::from_ref(&reading.to_vec())))
        };
        let owners: Vec<Option<&CompiledRewrite>> = readings.iter().map(|r| find(r)).collect();
        let first = owners.iter().flatten().next().copied();
        if let Some(rw) = first {
            for other in &owners {
                match other {
                    Some(o) if !std::ptr::eq(*o, rw) => return Err(rw),
                    None if rw.kind == RewriteKind::Exchange => return Err(rw),
                    _ => {}
                }
            }
        }
        match (first, find(&path::loose_reading(path_and_query))) {
            (Some(rw), Some(loose)) if !std::ptr::eq(rw, loose) => Err(loose),
            (None, Some(loose)) => Err(loose),
            (first, _) => Ok(first),
        }
    }

    /// Whether the body has to be read before [`Effective::plan`]: when the client holds
    /// placeholders (to check where they go), an inject rule reads or writes the body, or a
    /// rewrite rule hands it to the broker (an assigned rewrite rule makes its slot active).
    pub fn needs_body(&self) -> bool {
        !self.slots.is_empty()
    }

    /// The rewrite rule of a plan.
    pub fn rewrite(&self, planned: &PlannedRewrite) -> &CompiledRewrite {
        &self.rewrites[planned.rewrite_index]
    }

    /// Checks placeholders and plans the replacements.
    pub fn plan(
        &self,
        head: &Head<'_>,
        verdict: &Verdict<'_>,
        body: Body<'_>,
        placeholders: &[Placeholder],
    ) -> Result<Plan, Blocked> {
        let host = normalize_host(head.host);
        let readings = path::readings(head.path_and_query).unwrap_or_default();
        let method = head.method.to_ascii_uppercase();
        let query = path::query_pairs(head.path_and_query);
        let encoded = header(head.headers, "content-encoding").is_some();

        // Placeholders may only go to destinations of an inject rule of their slot.
        // Also look at decoded forms, so that encoding does not hide a placeholder: the URL
        // percent-decoded, JSON strings unescaped, form values decoded. Compressed bodies and
        // bodies over the limit cannot be looked at (see `on_unscannable`).
        let mut decoded_query: String = query
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|(k, v)| format!("{k}={v}&"))
            .collect();
        if let Some(p) = path::decode_component(
            head.path_and_query
                .split(['?', '#'])
                .next()
                .unwrap_or_default(),
        ) {
            decoded_query.push_str(&p);
        }
        let decoded_body: String = match body {
            Body::Complete(b) if !encoded => {
                decoded_strings(b, header(head.headers, "content-type"))
            }
            _ => String::new(),
        };
        for ph in placeholders {
            let needle = ph.value.as_bytes();
            let in_headers = head.headers.iter().any(|(_, v)| {
                contains_bytes(v, needle)
                    || basic_credentials(v)
                        .is_some_and(|(u, p)| u.contains(&ph.value) || p.contains(&ph.value))
            });
            let in_url =
                head.path_and_query.contains(&ph.value) || decoded_query.contains(&ph.value);
            let in_body = matches!(body, Body::Complete(b) if contains_bytes(b, needle))
                || decoded_body.contains(&ph.value);
            if !(in_headers || in_url || in_body) {
                continue;
            }
            // The owner's slot is bound to the requests it owns, every field of it.
            let owned = verdict.rewrite.is_some_and(|rw| rw.slot == ph.slot) && self.is_current(ph);
            let bound = owned
                || self.injects.iter().any(|i| {
                    i.slot == ph.slot
                        && i.field == ph.field
                        && crate::host::host_matches(&host, &i.hosts)
                });
            if !bound {
                let rule = self
                    .injects
                    .iter()
                    .find(|i| i.slot == ph.slot)
                    .map(|i| i.id.as_str());
                return Err(Blocked {
                    reason: BlockReason::PlaceholderToUnboundHost,
                    rule: rule.map(str::to_string),
                });
            }
        }
        // A body that cannot be inspected, from a client that holds placeholders.
        let unscannable =
            matches!(body, Body::TooLarge) || (encoded && !matches!(body, Body::Empty));
        if unscannable
            && !placeholders.is_empty()
            && let Some(rule) = verdict.rule
            && rule.on_unscannable == OnUnscannable::Block
        {
            return Err(Blocked::by(BlockReason::UnscannableBody, &rule.id));
        }

        // An owned request goes to the broker as a whole; inject rules do not apply.
        if let Some(rw) = verdict.rewrite {
            let refuse = || Err(Blocked::by(BlockReason::RewriteRequired, &rw.id));
            match body {
                Body::TooLarge | Body::Skipped => return refuse(),
                Body::Complete(_) if encoded && rw.kind == RewriteKind::Exchange => {
                    return refuse();
                }
                _ => {}
            }
            let index = self
                .rewrites
                .iter()
                .position(|r| std::ptr::eq(r, rw))
                .expect("a rewrite rule of this effective");
            return Ok(Plan {
                rewrite: Some(PlannedRewrite {
                    rewrite: rw.id.clone(),
                    rewrite_index: index,
                    slot: rw.slot.clone(),
                    secret: rw.assignment[0].secret.clone(),
                }),
                ..Default::default()
            });
        }
        let mut plan = Plan::default();
        // Monitor mode never injects.
        if verdict.monitored.is_some() || self.mode == ProfileMode::Monitor {
            return Ok(plan);
        }
        let body_bytes = match body {
            Body::Complete(b) if !encoded => Some(b),
            _ => None,
        };
        let content_type = header(head.headers, "content-type");
        // (header index, placeholder) pairs already planned; the first rule wins.
        let mut claimed: Vec<(usize, &str)> = Vec::new();
        let mut set_headers: Vec<&str> = Vec::new();
        let mut claimed_params: Vec<(u8, &str)> = Vec::new();
        for (inject_index, inject) in self.injects.iter().enumerate() {
            // Injected only when every reading of the path fits the rule.
            if readings.is_empty()
                || !readings.iter().all(|path| {
                    inject.matches(&host, head.port, head.tls, &method, path, query.as_deref())
                })
            {
                continue;
            }
            let Some(slot) = self.slots.iter().find(|s| s.key == inject.slot) else {
                continue;
            };
            let placeholder = placeholders
                .iter()
                .find(|p| p.slot == inject.slot && p.field == inject.field)
                .map(|p| p.value.as_str());
            let mut targets: Vec<Target> = Vec::new();
            match (inject.location, inject.mode) {
                (InjectIn::Header, InjectMode::Set) => {
                    let name = inject.header.as_deref().unwrap_or_default();
                    if !set_headers.contains(&name) {
                        set_headers.push(name);
                        targets.push(Target::SetHeader {
                            name: name.to_string(),
                        });
                    }
                }
                (InjectIn::Header, InjectMode::Replace) => {
                    let Some(ph) = placeholder else { continue };
                    let name = inject.header.as_deref().unwrap_or_default();
                    for (index, (n, value)) in head.headers.iter().enumerate() {
                        if n != name || claimed.contains(&(index, ph)) {
                            continue;
                        }
                        let found = match inject.format {
                            InjectFormat::Replace => contains_bytes(value, ph.as_bytes()),
                            InjectFormat::BasicPassword => {
                                basic_credentials(value).is_some_and(|(_, p)| p == ph)
                            }
                        };
                        if found {
                            claimed.push((index, ph));
                            targets.push(Target::Header { index });
                        }
                    }
                }
                (InjectIn::Query, _) => {
                    let Some(ph) = placeholder else { continue };
                    let param = inject.param.as_deref().unwrap_or_default();
                    let present = query
                        .as_deref()
                        .unwrap_or_default()
                        .iter()
                        .any(|(k, v)| k == param && v.contains(ph));
                    if present && !claimed_params.contains(&(0, param)) {
                        claimed_params.push((0, param));
                        targets.push(Target::Query {
                            param: param.to_string(),
                        });
                    }
                }
                (InjectIn::Body, _) => {
                    let Some(ph) = placeholder else { continue };
                    let param = inject.param.as_deref().unwrap_or_default();
                    let Some(bytes) = body_bytes else { continue };
                    if claimed_params.contains(&(1, param)) {
                        continue;
                    }
                    if is_form_type(content_type) {
                        let text = std::str::from_utf8(bytes).unwrap_or_default();
                        let pairs = path::form_pairs(text).unwrap_or_default();
                        if pairs.iter().any(|(k, v)| k == param && v.contains(ph)) {
                            claimed_params.push((1, param));
                            targets.push(Target::BodyForm {
                                param: param.to_string(),
                            });
                        }
                    } else if is_json_type(content_type)
                        && json_top_level(bytes, param)
                            .is_ok_and(|v| v.as_str().is_some_and(|s| s.contains(ph)))
                    {
                        claimed_params.push((1, param));
                        targets.push(Target::BodyJson {
                            param: param.to_string(),
                        });
                    }
                }
            }
            if targets.is_empty() {
                continue;
            }
            // Take the keys out and choose the secret.
            let mut keys = BTreeMap::new();
            for (name, sources) in &inject.keys {
                match extract_key(sources, head, &host, query.as_deref(), body, encoded) {
                    Ok(value) => {
                        keys.insert(name.clone(), value);
                    }
                    Err(reason) => plan.key_notes.push(KeyNote {
                        inject: inject.id.clone(),
                        key: name.clone(),
                        reason,
                    }),
                }
            }
            let chosen = slot.assignment.iter().enumerate().find(|(_, entry)| {
                entry.when.iter().all(|(k, pattern)| {
                    keys.get(k)
                        .is_some_and(|v| path::segment_matches(pattern, v))
                })
            });
            let Some((entry_index, entry)) = chosen else {
                plan.unassigned.push(inject.id.clone());
                continue;
            };
            let logged_keys: BTreeMap<String, String> = entry
                .when
                .iter()
                .filter(|(_, pattern)| !pattern.contains('*'))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            for target in targets {
                plan.items.push(PlanItem {
                    inject: inject.id.clone(),
                    inject_index,
                    slot: inject.slot.clone(),
                    field: inject.field.clone(),
                    secret: entry.secret.clone(),
                    entry: entry_index,
                    keys: keys.clone(),
                    logged_keys: logged_keys.clone(),
                    key_names: inject.keys.iter().map(|(k, _)| k.clone()).collect(),
                    target,
                    placeholder: placeholder.unwrap_or_default().to_string(),
                });
            }
        }
        Ok(plan)
    }

    /// The inject rule of a plan item.
    pub fn inject(&self, item: &PlanItem) -> &CompiledInject {
        &self.injects[item.inject_index]
    }
}

/// The decoded strings of a JSON or form body, joined (empty for other bodies).
fn decoded_strings(body: &[u8], content_type: Option<&[u8]>) -> String {
    fn walk(value: &serde_json::Value, out: &mut String) {
        match value {
            serde_json::Value::String(s) => {
                out.push_str(s);
                out.push('\n');
            }
            serde_json::Value::Array(items) => items.iter().for_each(|v| walk(v, out)),
            serde_json::Value::Object(map) => map.iter().for_each(|(k, v)| {
                out.push_str(k);
                out.push('\n');
                walk(v, out);
            }),
            _ => {}
        }
    }
    let mut out = String::new();
    if is_json_type(content_type) {
        if let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) {
            walk(&value, &mut out);
        }
    } else if is_form_type(content_type)
        && let Ok(text) = std::str::from_utf8(body)
    {
        for (k, v) in path::form_pairs(text).unwrap_or_default() {
            out.push_str(&k);
            out.push('=');
            out.push_str(&v);
            out.push('\n');
        }
    }
    out
}

/// Takes a key out of the request: the first source that yields a value.
fn extract_key(
    sources: &[KeySource],
    head: &Head<'_>,
    host: &str,
    query: Option<&[(String, String)]>,
    body: Body<'_>,
    encoded: bool,
) -> Result<String, &'static str> {
    let mut reason = "missing";
    for source in sources {
        let got: Result<String, &'static str> = match source {
            KeySource::Host => Ok(host.to_string()),
            KeySource::Query(name) => {
                let mut values = query
                    .unwrap_or_default()
                    .iter()
                    .filter(|(k, _)| k == name)
                    .map(|(_, v)| v);
                match values.next() {
                    None => Err("missing"),
                    Some(first) if values.all(|v| v == first) => Ok(first.clone()),
                    Some(_) => Err("duplicate-key"),
                }
            }
            KeySource::Header(name) => {
                let mut values = head.headers.iter().filter(|(n, _)| n == name);
                match (values.next(), values.next()) {
                    (Some((_, v)), None) => std::str::from_utf8(v)
                        .map(str::to_string)
                        .map_err(|_| "missing"),
                    (Some(_), Some(_)) => Err("duplicate-key"),
                    _ => Err("missing"),
                }
            }
            KeySource::BodyJson(name) => match body {
                Body::Empty | Body::Skipped => Err("no-body"),
                Body::TooLarge => Err("too-large"),
                Body::Complete(_) if encoded => Err("encoded"),
                Body::Complete(_) if !is_json_type(header(head.headers, "content-type")) => {
                    Err("not-json")
                }
                Body::Complete(bytes) => json_top_level(bytes, name).and_then(|v| match v {
                    serde_json::Value::String(s) => Ok(s),
                    serde_json::Value::Number(n) if n.is_i64() || n.is_u64() => Ok(n.to_string()),
                    _ => Err("missing"),
                }),
            },
        };
        match got {
            Ok(v) if v.chars().count() <= KEY_MAX_CHARS => return Ok(v),
            Ok(_) => reason = "missing",
            Err(r) => reason = r,
        }
    }
    Err(reason)
}

/// The value of a top-level key of a JSON object. Duplicate keys (after unescaping) are an error,
/// because servers disagree on which one wins.
pub fn json_top_level(body: &[u8], key: &str) -> Result<serde_json::Value, &'static str> {
    let raw = json_top_level_raw(body, key)?;
    serde_json::from_str(raw.get()).map_err(|_| "invalid-json")
}

/// Like [`json_top_level`], but the value as it is written in `body` (a slice of it).
fn json_top_level_raw<'b>(
    body: &'b [u8],
    key: &str,
) -> Result<&'b serde_json::value::RawValue, &'static str> {
    use serde::de::{Deserializer as _, IgnoredAny, MapAccess, Visitor};
    use serde_json::value::RawValue;

    struct Find<'k>(&'k str);

    impl<'de> Visitor<'de> for Find<'_> {
        type Value = Result<&'de RawValue, &'static str>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a JSON object")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut found = None;
            let mut duplicate = false;
            while let Some(k) = map.next_key::<String>()? {
                if k == self.0 {
                    if found.is_some() {
                        duplicate = true;
                        map.next_value::<IgnoredAny>()?;
                    } else {
                        found = Some(map.next_value::<&'de RawValue>()?);
                    }
                } else {
                    map.next_value::<IgnoredAny>()?;
                }
            }
            Ok(match (duplicate, found) {
                (true, _) => Err("duplicate-key"),
                (false, Some(v)) => Ok(v),
                (false, None) => Err("missing"),
            })
        }

        // Anything but an object at the top level.
        fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
            Ok(Err("invalid-json"))
        }
        fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
            Ok(Err("invalid-json"))
        }
        fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
            Ok(Err("invalid-json"))
        }
        fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
            Ok(Err("invalid-json"))
        }
        fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
            Ok(Err("invalid-json"))
        }
        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(Err("invalid-json"))
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            Ok(Err("invalid-json"))
        }
    }

    let mut de = serde_json::Deserializer::from_slice(body);
    let result = de.deserialize_any(Find(key)).map_err(|_| "invalid-json")?;
    de.end().map_err(|_| "invalid-json")?;
    result
}

/// The parts of a request that [`apply`] rewrites.
pub struct Parts<'a> {
    pub headers: &'a mut Vec<(String, Vec<u8>)>,
    pub path_and_query: &'a mut String,
    /// The body, when it was read completely.
    pub body: Option<&'a mut Vec<u8>>,
}

/// A real value that was written, with its placeholder, to undo reflections in the response.
pub struct Reflection {
    pub real: Vec<u8>,
    pub placeholder: String,
}

impl Drop for Reflection {
    fn drop(&mut self) {
        self.real.iter_mut().for_each(|b| *b = 0);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyError {
    /// The value cannot be put in a header (control characters).
    InvalidValue(String),
}

/// Writes real values. `values[i]` is the value for `plan.items[i]`; `None` means the source has no
/// value, and the placeholder is sent unchanged.
pub fn apply(
    effective: &Effective,
    plan: &Plan,
    parts: Parts<'_>,
    values: &[Option<&[u8]>],
) -> Result<Vec<Reflection>, ApplyError> {
    let Parts {
        headers,
        path_and_query,
        mut body,
    } = parts;
    let mut reflections = Vec::new();
    // Headers set regardless of the client are written last: they remove and append headers,
    // which would shift the positions the other items point at.
    let mut order: Vec<usize> = (0..plan.items.len().min(values.len())).collect();
    order.sort_by_key(|&i| matches!(plan.items[i].target, Target::SetHeader { .. }));
    for i in order {
        let (item, value) = (&plan.items[i], &values[i]);
        let Some(value) = value else { continue };
        let inject = effective.inject(item);
        let header_safe = !value.iter().any(|b| matches!(b, b'\r' | b'\n' | 0));
        match &item.target {
            Target::Header { index } => {
                if !header_safe {
                    return Err(ApplyError::InvalidValue(item.secret.clone()));
                }
                let current = &headers[*index].1;
                let new = match inject.format {
                    InjectFormat::Replace => {
                        replace_bytes(current, item.placeholder.as_bytes(), value)
                    }
                    InjectFormat::BasicPassword => {
                        let Some((user, _)) = basic_credentials(current) else {
                            continue;
                        };
                        let user = inject.username.clone().unwrap_or(user);
                        let mut raw = format!("{user}:").into_bytes();
                        raw.extend_from_slice(value);
                        let encoded = format!("Basic {}", BASE64.encode(&raw));
                        raw.iter_mut().for_each(|b| *b = 0);
                        encoded.into_bytes()
                    }
                };
                headers[*index].1 = new;
            }
            Target::SetHeader { name } => {
                if !header_safe {
                    return Err(ApplyError::InvalidValue(item.secret.clone()));
                }
                headers.retain(|(n, _)| n != name);
                let new = match inject.format {
                    InjectFormat::Replace => value.to_vec(),
                    InjectFormat::BasicPassword => {
                        let mut raw = format!("{}:", inject.username.clone().unwrap_or_default())
                            .into_bytes();
                        raw.extend_from_slice(value);
                        format!("Basic {}", BASE64.encode(&raw)).into_bytes()
                    }
                };
                headers.push((name.clone(), new));
            }
            Target::Query { param } => {
                let real = std::str::from_utf8(value)
                    .map_err(|_| ApplyError::InvalidValue(item.secret.clone()))?;
                *path_and_query = rewrite_query(path_and_query, param, &item.placeholder, real);
            }
            Target::BodyForm { param } => {
                let real = std::str::from_utf8(value)
                    .map_err(|_| ApplyError::InvalidValue(item.secret.clone()))?;
                if let Some(body) = body.as_deref_mut() {
                    let text = String::from_utf8_lossy(body).into_owned();
                    *body = rewrite_pairs(&text, param, &item.placeholder, real).into_bytes();
                }
            }
            Target::BodyJson { param } => {
                let real = std::str::from_utf8(value)
                    .map_err(|_| ApplyError::InvalidValue(item.secret.clone()))?;
                // Only the value's own bytes are replaced: the rest of the body is sent as written
                // (re-serializing would change numbers, escapes and duplicate keys).
                if let Some(body) = body.as_deref_mut()
                    && let Ok(raw) = json_top_level_raw(body, param)
                    && let Ok(serde_json::Value::String(s)) =
                        serde_json::from_str::<serde_json::Value>(raw.get())
                {
                    let start = raw.get().as_ptr() as usize - body.as_ptr() as usize;
                    let end = start + raw.get().len();
                    let new = serde_json::to_vec(&s.replace(&item.placeholder, real))
                        .expect("a string serializes");
                    body.splice(start..end, new);
                }
            }
        }
        if !item.placeholder.is_empty() || matches!(item.target, Target::SetHeader { .. }) {
            reflections.push(Reflection {
                real: value.to_vec(),
                placeholder: item.placeholder.clone(),
            });
        }
    }
    Ok(reflections)
}

/// Replaces a real value reflected in a response header by its placeholder.
pub fn scrub_reflection(value: &[u8], reflections: &[Reflection]) -> Option<Vec<u8>> {
    let mut out: Option<Vec<u8>> = None;
    for r in reflections {
        let current = out.as_deref().unwrap_or(value);
        if r.real.len() >= 4 && contains_bytes(current, &r.real) {
            out = Some(replace_bytes(current, &r.real, r.placeholder.as_bytes()));
        }
        // Also the percent-encoded form (in `location`).
        if let Ok(text) = std::str::from_utf8(&r.real) {
            let encoded = path::encode_component(text);
            let current = out.as_deref().unwrap_or(value);
            if encoded != text && contains_bytes(current, encoded.as_bytes()) {
                out = Some(replace_bytes(
                    current,
                    encoded.as_bytes(),
                    r.placeholder.as_bytes(),
                ));
            }
        }
    }
    out
}

fn replace_bytes(haystack: &[u8], needle: &[u8], with: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(haystack.len());
    let mut i = 0;
    while i < haystack.len() {
        if !needle.is_empty() && haystack[i..].starts_with(needle) {
            out.extend_from_slice(with);
            i += needle.len();
        } else {
            out.push(haystack[i]);
            i += 1;
        }
    }
    out
}

/// Rewrites the values of `param` in the query of `path_and_query`, keeping the other pairs as the
/// client wrote them.
fn rewrite_query(path_and_query: &str, param: &str, placeholder: &str, real: &str) -> String {
    let Some((path, rest)) = path_and_query.split_once('?') else {
        return path_and_query.to_string();
    };
    let (query, fragment) = match rest.split_once('#') {
        Some((q, f)) => (q, Some(f)),
        None => (rest, None),
    };
    let mut out = format!("{path}?{}", rewrite_pairs(query, param, placeholder, real));
    if let Some(f) = fragment {
        out.push('#');
        out.push_str(f);
    }
    out
}

/// Replaces the placeholder in the values of `param` in `&`-separated pairs (a query without
/// its `?` and fragment, or a form body), leaving the other pairs as written.
fn rewrite_pairs(text: &str, param: &str, placeholder: &str, real: &str) -> String {
    text.split('&')
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            match (path::decode_component(k), path::decode_component(v)) {
                (Some(key), Some(value)) if key == param && value.contains(placeholder) => {
                    format!(
                        "{k}={}",
                        path::encode_component(&value.replace(placeholder, real))
                    )
                }
                _ => pair.to_string(),
            }
        })
        .collect::<Vec<_>>()
        .join("&")
}

#[cfg(test)]
mod tests;
