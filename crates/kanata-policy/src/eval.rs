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

use crate::compile::{
    CompiledBroker, CompiledInject, CompiledRewrite, CompiledRule, Effective, KeySource,
};
use crate::config::{
    Action, InjectFormat, InjectIn, InjectMode, OnUnscannable, ProfileMode, RewriteKind,
};
use crate::host::normalize_host;
use crate::path;
use crate::route::CompiledRoute;
mod apply;
mod open;
mod plan;
mod read;

pub use apply::{ApplyError, Parts, Reflection, apply, scrub_reflection};
pub use open::OpenConnection;
pub use read::json_top_level;

use read::{
    basic_credentials, contains_bytes, decoded_strings, extract_key, header, is_form_type,
    is_json_type, json_top_level_raw,
};

crate::labels! {
    /// Why a request or connection was stopped. The code is shown in logs and in responses.
    pub enum BlockReason {
        NotAllowed = "not-allowed",
        PathDenied = "path-denied",
        BadPath = "bad-path",
        NoSni = "no-sni",
        SniHostMismatch = "sni-host-mismatch",
        PlaceholderToUnboundHost = "placeholder-to-unbound-host",
        Unsignable = "unsignable",
        ClientUnknown = "client-unknown",
        ClientExpired = "client-expired",
        PrivateAddress = "private-address",
        DnsHostMismatch = "dns-host-mismatch",
        DirectIp = "direct-ip",
        UnscannableBody = "unscannable-body",
        SecretUnavailable = "secret-unavailable",
        RateLimited = "rate-limited",
        StoreUnavailable = "store-unavailable",
        /// A request owned by a rewrite rule that cannot be rewritten.
        RewriteRequired = "rewrite-required",
        /// The broker or the upstream failed during a rewrite.
        RewriteFailed = "rewrite-failed",
        /// Too many exchanges of the same client and secret waiting.
        RewriteBusy = "rewrite-busy",
        /// Allows with different routes match the request.
        RouteConflict = "route-conflict",
    }
}

impl BlockReason {
    /// The HTTP status of the response.
    pub fn status(self) -> u16 {
        match self {
            Self::SecretUnavailable
            | Self::RateLimited
            | Self::StoreUnavailable
            | Self::RewriteBusy => 503,
            Self::RewriteFailed => 502,
            Self::NotAllowed
            | Self::PathDenied
            | Self::BadPath
            | Self::NoSni
            | Self::SniHostMismatch
            | Self::PlaceholderToUnboundHost
            | Self::Unsignable
            | Self::ClientUnknown
            | Self::ClientExpired
            | Self::PrivateAddress
            | Self::DnsHostMismatch
            | Self::DirectIp
            | Self::UnscannableBody
            | Self::RouteConflict
            | Self::RewriteRequired => 403,
        }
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

/// How one reading of a request's path is decided.
enum Reading<'e> {
    /// A deny or restrict rule blocks it.
    Denied(&'e CompiledRule),
    NotAllowed,
    /// The allows (and relays) that match, never empty.
    Allowed(Vec<&'e CompiledRule>),
}

/// An allowed request, over all readings of its path.
struct Decision<'e> {
    rule: &'e CompiledRule,
    matched: Vec<&'e CompiledRule>,
    /// Allows with header changes or a response that match in every reading, in rule order.
    changes: Vec<&'e CompiledRule>,
    respond: Option<&'e CompiledRule>,
    route: Option<&'e CompiledRoute>,
    allow_private: bool,
    unscannable: Option<&'e CompiledRule>,
}

/// The route of one reading: the routed allows must agree; allows without a route do not
/// count against one.
fn reading_route<'e>(allows: &[&'e CompiledRule]) -> Result<Option<&'e CompiledRule>, Blocked> {
    let mut routed = allows.iter().filter(|r| r.route.is_some());
    let first = routed.next().copied();
    if let Some(f) = first
        && let Some(other) = routed.find(|r| r.route != f.route)
    {
        return Err(Blocked::by(BlockReason::RouteConflict, &other.id));
    }
    Ok(first)
}

/// Combines the readings: a deny in any wins, then a reading that nothing allows; allowed
/// readings must be sent to the same place.
fn combine<'e>(outcomes: &[Reading<'e>]) -> Result<Decision<'e>, Blocked> {
    if let Some(Reading::Denied(r)) = outcomes.iter().find(|o| matches!(o, Reading::Denied(_))) {
        return Err(Blocked::by(BlockReason::PathDenied, &r.id));
    }
    let mut lists = Vec::new();
    for o in outcomes {
        match o {
            Reading::Allowed(list) => lists.push(list),
            Reading::NotAllowed | Reading::Denied(_) => {
                return Err(Blocked::new(BlockReason::NotAllowed));
            }
        }
    }
    let Some(first) = lists.first() else {
        return Err(Blocked::new(BlockReason::NotAllowed));
    };
    let route_rule = reading_route(first)?;
    for list in &lists[1..] {
        // Readings sent to different places would be read differently by each target.
        let other = reading_route(list)?;
        if other.map(|r| &r.route) != route_rule.map(|r| &r.route) {
            let rule = other.or(route_rule).unwrap_or(first[0]);
            return Err(Blocked::by(BlockReason::BadPath, &rule.id));
        }
    }
    let route = route_rule.and_then(|r| r.route.as_ref());
    // Internal addresses: the route's target decides; otherwise any allow of a reading grants
    // them for that reading, and every reading must.
    let allow_private = match route {
        Some(route) => route.allow_private,
        None => lists.iter().all(|l| l.iter().any(|r| r.allow_private)),
    };
    let mut matched: Vec<&CompiledRule> = Vec::new();
    for r in lists.iter().flat_map(|l| l.iter()) {
        if !matched.iter().any(|m| std::ptr::eq(*m, *r)) {
            matched.push(r);
        }
    }
    let unscannable = matched
        .iter()
        .find(|r| r.on_unscannable == OnUnscannable::Block)
        .copied();
    // Changes and responses apply only when their rule fits every reading.
    let everywhere = |r: &CompiledRule| lists.iter().all(|l| l.iter().any(|o| std::ptr::eq(*o, r)));
    let changes: Vec<&CompiledRule> = first
        .iter()
        .copied()
        .filter(|r| r.headers.is_some() && everywhere(r))
        .collect();
    // A response for some readings only would send the others upstream, to a host that may only
    // have been stubbed: refused like other paths read differently.
    if let Some(r) = matched
        .iter()
        .find(|r| r.respond.is_some() && !everywhere(r))
    {
        return Err(Blocked::by(BlockReason::BadPath, &r.id));
    }
    let respond = first
        .iter()
        .copied()
        .find(|r| r.respond.is_some() && everywhere(r));
    if let (Some(r), Some(_)) = (respond, route) {
        return Err(Blocked::by(BlockReason::RouteConflict, &r.id));
    }
    Ok(Decision {
        rule: respond.or(route_rule).unwrap_or(first[0]),
        matched,
        changes,
        respond,
        route,
        allow_private,
        unscannable,
    })
}

/// The result of [`Effective::check`].
#[derive(Debug, Clone, PartialEq)]
pub struct Verdict<'e> {
    /// The rule that allowed the request: the allow with the route, or the first matching
    /// allow (`None` only in monitor mode when nothing allowed).
    pub rule: Option<&'e CompiledRule>,
    /// Every allow that matched, in any reading of the path.
    pub matched: Vec<&'e CompiledRule>,
    /// In monitor mode: the reason the request would have been blocked.
    pub monitored: Option<Blocked>,
    /// The rewrite rule that owns the request: it goes to the broker, never as it is.
    pub rewrite: Option<&'e CompiledRewrite>,
    /// Where the request is sent instead of the host it names.
    pub route: Option<&'e CompiledRoute>,
    /// A matching allow that blocks bodies that cannot be scanned.
    pub unscannable: Option<&'e CompiledRule>,
    /// Allows whose header changes apply, in rule order (see [`apply_changes`]).
    pub changes: Vec<&'e CompiledRule>,
    /// An allow that answers the request with a fixed response instead of sending it.
    pub respond: Option<&'e CompiledRule>,
    /// Whether internal addresses may be reached: only when the rules of every reading of the
    /// path allow it, which may be more than `rule` says.
    allow_private: bool,
}

impl Verdict<'_> {
    /// Whether the body the client sent is written into the request log: a matching allow has
    /// `log_body`, and no rewrite rule owns the request.
    pub fn log_body(&self) -> bool {
        self.rewrite.is_none() && self.matched.iter().any(|r| r.log_body)
    }

    pub fn rule_id(&self) -> Option<&str> {
        self.rule.map(|r| r.id.as_str())
    }

    pub fn allow_private(&self) -> bool {
        self.allow_private
    }

    /// The destination as planning and injection see it: the route's target for a routed
    /// request, the request itself otherwise.
    pub fn destination<'h>(&self, head: &Head<'h>) -> Destination<'h> {
        match self.route {
            Some(route) => Destination {
                host: route.host.clone(),
                port: route.port,
                tls: route.tls,
                path_and_query: std::borrow::Cow::Owned(route.path_and_query(head.path_and_query)),
            },
            None => Destination {
                host: normalize_host(head.host),
                port: head.port,
                tls: head.tls,
                path_and_query: std::borrow::Cow::Borrowed(head.path_and_query),
            },
        }
    }
}

/// Applies the header changes of a verdict, in rule order: removals, then values set (replacing
/// every header of that name). Header names are lower case.
pub fn apply_changes(verdict: &Verdict<'_>, headers: &mut Vec<(String, Vec<u8>)>) {
    for rule in &verdict.changes {
        let Some(changes) = &rule.headers else {
            continue;
        };
        headers.retain(|(n, _)| !changes.remove.iter().any(|r| r.eq_ignore_ascii_case(n)));
        for (name, value) in &changes.set {
            headers.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
            headers.push((name.clone(), value.as_bytes().to_vec()));
        }
    }
}

impl Effective {
    /// Removes the headers the client sent that a restrict rule with a header list on the
    /// request's host and port does not keep (every such rule must keep a header for it to
    /// stay). Framing, hop-by-hop, `content-encoding`, `sec-websocket-*` and what the client's
    /// inject rules for the request's host (or its route's target) need (the header they write,
    /// the headers they take keys from, `content-type` for body keys or body injection) are
    /// always kept.
    /// Applies before header changes, so nothing kanata writes is removed. Returns the names
    /// removed, sorted, once each.
    pub fn strip_headers(
        &self,
        verdict: &Verdict<'_>,
        head: &Head<'_>,
        headers: &mut Vec<(String, Vec<u8>)>,
    ) -> Vec<String> {
        let host = normalize_host(head.host);
        let lists: Vec<&Vec<String>> = self
            .rules
            .iter()
            .filter(|r| r.action == Action::Restrict && r.matches_host_port(&host, head.port))
            .filter_map(|r| r.keep_headers.as_ref())
            .collect();
        if lists.is_empty() {
            return vec![];
        }
        let to = verdict.destination(head);
        // What the client's inject rules for this host (or the route's target) need: the
        // header they write, the headers they take keys from, and `content-type` to read a body
        // they take keys from or write into.
        let mut injected: Vec<&str> = Vec::new();
        for i in self.injects.iter().filter(|i| {
            crate::host::host_matches(&to.host, &i.hosts)
                || crate::host::host_matches(&host, &i.hosts)
        }) {
            if i.location == InjectIn::Header
                && let Some(header) = i.header.as_deref()
            {
                injected.push(header);
            }
            if i.location == InjectIn::Body {
                injected.push("content-type");
            }
            for source in i.keys.iter().flat_map(|(_, sources)| sources) {
                match source {
                    crate::compile::KeySource::Header(name) => injected.push(name),
                    crate::compile::KeySource::BodyJson(_) => injected.push("content-type"),
                    crate::compile::KeySource::Query(_) | crate::compile::KeySource::Host => {}
                }
            }
        }
        let mut removed = Vec::new();
        headers.retain(|(name, _)| {
            let kept = crate::compile::always_kept(name)
                || injected.iter().any(|h| h.eq_ignore_ascii_case(name))
                || lists
                    .iter()
                    .all(|l| l.iter().any(|e| crate::compile::keeps(e, name)));
            if !kept {
                removed.push(name.clone());
            }
            kept
        });
        removed.sort();
        removed.dedup();
        removed
    }
}

/// Where a request is sent: its host, port, whether over TLS, and its path and query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination<'h> {
    /// Normalized.
    pub host: String,
    pub port: u16,
    pub tls: bool,
    pub path_and_query: std::borrow::Cow<'h, str>,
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
    /// Written because the inject rule carries its value through the route (`via_routes`),
    /// not because it names the route's target.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub carried: bool,
}

/// Which rewrite rule owns a request.
#[derive(Debug, Clone, Copy)]
pub enum Owner<'a> {
    None,
    Rule(&'a CompiledRewrite),
    /// Owned only through an unusual spelling of the path: refused.
    Misspelled(&'a CompiledRewrite),
}

impl<'a> Owner<'a> {
    /// The rule that owns, or would own, the request.
    pub fn rule(self) -> Option<&'a CompiledRewrite> {
        match self {
            Self::None => None,
            Self::Rule(rw) | Self::Misspelled(rw) => Some(rw),
        }
    }
}

crate::labels! {
    /// Why a key could not be taken out.
    pub enum KeyFailure {
        /// No source had a value (or the value was too long or not text).
        Missing = "missing",
        /// The key appears more than once.
        DuplicateKey = "duplicate-key",
        NoBody = "no-body",
        /// The body is larger than the scan limit.
        TooLarge = "too-large",
        /// The body has a content encoding.
        Encoded = "encoded",
        /// The body is not of a JSON type.
        NotJson = "not-json",
        /// The body is not a JSON object.
        InvalidJson = "invalid-json",
    }
}

/// A key that could not be taken out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyNote {
    pub inject: String,
    pub key: String,
    pub reason: KeyFailure,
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
        // Only rules naming the port decide on the connection: a deny or restrict without
        // ports applies on every port, but only to requests (in `decide`).
        match self
            .rules
            .iter()
            .find(|r| r.ports.contains(&port) && crate::host::host_matches(host, &r.hosts))
        {
            Some(r) if r.action == Action::Passthrough => Connection::Passthrough(r),
            Some(r) if r.action == Action::Tunnel => Connection::Tunnel(r),
            Some(_) => Connection::Http,
            // Ports 80 and 443 are read so that the block can be answered over HTTP.
            None if port == 80 || port == 443 => Connection::Http,
            None => Connection::Blocked(Blocked::new(BlockReason::NotAllowed)),
        }
    }

    /// Decides one reading of a request: deny and restrict rules first, then the allows.
    fn decide(&self, host: &str, port: u16, method: &str, path: &[String]) -> Reading<'_> {
        if let Some(r) = self
            .rules
            .iter()
            .find(|r| r.blocks(host, port, method, path))
        {
            return Reading::Denied(r);
        }
        // A relay on this port would have been relayed before reaching HTTP.
        let allows: Vec<&CompiledRule> = self
            .rules
            .iter()
            .filter(|r| r.action.grants() && r.matches(host, port, method, path))
            .collect();
        if allows.is_empty() {
            Reading::NotAllowed
        } else {
            Reading::Allowed(allows)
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
        let owner = self.owner(&host, &readings, head.path_and_query);
        // TRACE would echo the injected (or rewritten) values back.
        if method == "TRACE"
            && let Some(rw) = owner.rule()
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
        let outcomes: Vec<Reading<'_>> = readings
            .iter()
            .map(|path| self.decide(&host, head.port, &method, path))
            .collect();
        let decided = combine(&outcomes);
        let (route, allow_private, unscannable) = match &decided {
            Ok(d) => (d.route, d.allow_private, d.unscannable),
            Err(_) => (None, false, None),
        };
        // TRACE would echo what a broker rule added (signatures, credentials) back: refused
        // where a broker rule may get the request, on the host named or a route's target.
        if method == "TRACE"
            && let Some(broker) = self.brokers.iter().find(|b| {
                crate::host::host_matches(&host, &b.hosts)
                    || route.is_some_and(|r| crate::host::host_matches(&r.host, &b.hosts))
            })
        {
            return Err(Blocked::by(BlockReason::NotAllowed, &broker.id));
        }
        let (changes, respond) = match &decided {
            Ok(d) => (d.changes.clone(), d.respond),
            Err(_) => (vec![], None),
        };
        let matched: Vec<&CompiledRule> = match &decided {
            Ok(d) => d.matched.clone(),
            Err(_) => vec![],
        };
        let decided: Result<&CompiledRule, Blocked> = decided.map(|d| d.rule);
        // Where to send the request is unclear: refused even in monitor mode, which would send
        // it to the host it names.
        if let Err(b) = &decided
            && matches!(b.reason, BlockReason::RouteConflict | BlockReason::BadPath)
        {
            return Err(b.clone());
        }
        // The path is appended to the route's prefix: one that does not start with `/` (`*`, or
        // an HTTP/2 `:path` without it) would reach a sibling of the prefix.
        if route.is_some()
            && !head.path_and_query.starts_with('/')
            && let Ok(rule) = decided
        {
            return Err(Blocked::by(BlockReason::BadPath, &rule.id));
        }
        // The address reached is the target's.
        if let Some(route) = route {
            // TRACE would echo what is injected for the target.
            if method == "TRACE"
                && let Some(inject) = self
                    .injects
                    .iter()
                    .find(|i| crate::host::host_matches(&route.host, &i.hosts))
            {
                return Err(Blocked::by(BlockReason::NotAllowed, &inject.id));
            }
        }
        if let Some(rw) = owner.rule() {
            let refuse = || Err(Blocked::by(BlockReason::RewriteRequired, &rw.id));
            // Validation keeps routes and responses off owned requests; never send one elsewhere
            // or answer it in the broker's place.
            if route.is_some() || respond.is_some() {
                return refuse();
            }
            // Monitor mode would neither rewrite nor inject consistently.
            if self.mode == ProfileMode::Monitor {
                return refuse();
            }
            // Traffic rules decide next: what they block stays blocked.
            let rule = decided?;
            if matches!(owner, Owner::Misspelled(_)) || rw.assignment.is_empty() {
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
                matched,
                monitored: None,
                rewrite: Some(rw),
                route: None,
                unscannable,
                changes,
                respond: None,
                allow_private,
            });
        }
        match (decided, self.mode) {
            (Ok(rule), _) => Ok(Verdict {
                rule: Some(rule),
                matched,
                monitored: None,
                rewrite: None,
                route,
                unscannable,
                changes,
                respond,
                allow_private,
            }),
            // Monitor relaxes the rules for ports 80 and 443 only; other ports stay enforced.
            (Err(blocked), ProfileMode::Monitor) if head.port == 80 || head.port == 443 => {
                Ok(Verdict {
                    rule: None,
                    matched: vec![],
                    monitored: Some(blocked),
                    rewrite: None,
                    route: None,
                    unscannable: None,
                    changes: vec![],
                    respond: None,
                    allow_private: false,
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
    /// ([`Owner::Misspelled`] with a rule that would own it):
    /// - readings of a path with `%2F` owned by different rules, or owned by an exchange rule in
    ///   one reading only (a sign rule owning one reading signs the request; the broker refuses
    ///   paths it does not know);
    /// - a path that another rule, or only a rule, owns when read loosely
    ///   ([`path::loose_reading`]: `%20`, `%3F`, a trailing dot, ...).
    pub fn owner(&self, host: &str, readings: &[Vec<String>], path_and_query: &str) -> Owner<'_> {
        let find = |reading: &[String]| self.rewrites.iter().find(|rw| rw.owns(host, reading));
        let owners: Vec<Option<&CompiledRewrite>> = readings.iter().map(|r| find(r)).collect();
        let first = owners.iter().flatten().next().copied();
        if let Some(rw) = first {
            for other in &owners {
                match other {
                    Some(o) if !std::ptr::eq(*o, rw) => return Owner::Misspelled(rw),
                    None if rw.kind == RewriteKind::Exchange => return Owner::Misspelled(rw),
                    _ => {}
                }
            }
        }
        match (first, find(&path::loose_reading(path_and_query))) {
            (Some(rw), Some(loose)) if !std::ptr::eq(rw, loose) => Owner::Misspelled(loose),
            (None, Some(loose)) => Owner::Misspelled(loose),
            (Some(rw), _) => Owner::Rule(rw),
            (None, None) => Owner::None,
        }
    }

    /// Whether the body has to be read before [`Effective::plan`]: when the client holds
    /// placeholders (to check where they go), an inject rule reads or writes the body, or a
    /// rewrite rule hands it to the broker (an assigned rewrite rule makes its slot active).
    pub fn needs_body(&self) -> bool {
        !self.slots.is_empty() || !self.brokers.is_empty()
    }

    /// The broker rule that gets a request after its values are written: the first whose hosts,
    /// ports and paths fit where it is sent, over TLS, in every reading of the path. None for
    /// requests owned by rewrite rules, answered by a rule, or in monitor mode (which injects
    /// nothing, so no broker gets values either).
    pub fn broker_for(&self, verdict: &Verdict<'_>, head: &Head<'_>) -> Option<&CompiledBroker> {
        if verdict.rewrite.is_some()
            || verdict.respond.is_some()
            || verdict.monitored.is_some()
            || self.mode == ProfileMode::Monitor
        {
            return None;
        }
        let to = verdict.destination(head);
        let readings = path::readings(&to.path_and_query)?;
        self.brokers
            .iter()
            .find(|b| b.matches_all(&to.host, to.port, to.tls, &readings))
    }

    /// The rewrite rule of a plan.
    pub fn rewrite(&self, planned: &PlannedRewrite) -> &CompiledRewrite {
        &self.rewrites[planned.rewrite_index]
    }

    /// The inject rule of a plan item.
    pub fn inject(&self, item: &PlanItem) -> &CompiledInject {
        &self.injects[item.inject_index]
    }

    /// The inject rules whose conditions fit a request, whether or not it holds a placeholder
    /// (for an operator evaluating a request). `host` is normalized; a path that cannot be read
    /// fits none.
    pub fn inject_candidates(
        &self,
        host: &str,
        port: u16,
        tls: bool,
        method: &str,
        path_and_query: &str,
    ) -> Vec<&str> {
        let readings = path::readings(path_and_query).unwrap_or_default();
        let query = path::query_pairs(path_and_query);
        let method = method.to_ascii_uppercase();
        self.injects
            .iter()
            .filter(|i| i.matches_all(host, port, tls, &method, &readings, query.as_deref()))
            .map(|i| i.id.as_str())
            .collect()
    }
}

#[cfg(test)]
mod tests;
