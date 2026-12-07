//! Fetching secret values from external stores.
//!
//! Every source implements one interface ([`Provider`]): it takes a [`ResolveRequest`] and
//! returns a value (named fields and an optional expiry), "no value", or a failure. Caching,
//! expiry, coalescing concurrent fetches, deadlines and status are done once, outside the
//! providers, by [`Secrets`]. Values live only in memory and are wiped when dropped.

pub mod aws;
mod builtin;
mod cache;
mod configure;
pub mod grpc;
pub mod onepassword;
#[cfg(test)]
mod testing;

use std::collections::BTreeMap;
use std::fmt;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use zeroize::Zeroizing;

pub use builtin::{EnvProvider, FileProvider};
pub use cache::{ExchangeGuard, Fetched, Limits, Outcome, SecretStatus, Secrets, SourceSettings};
pub use configure::{BuildContext, Configurator, build, settings};

/// Bytes of a secret value. It cannot be cloned or printed, and is wiped when dropped.
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes(..)")
    }
}

/// A value: named fields (`value` for slots without fields) and when it expires.
#[derive(Debug)]
pub struct Value {
    pub fields: BTreeMap<String, SecretBytes>,
    pub expires_at: Option<SystemTime>,
}

impl Value {
    /// A value with the single field `value`.
    pub fn single(bytes: Vec<u8>) -> Self {
        Self {
            fields: BTreeMap::from([("value".to_string(), SecretBytes::new(bytes))]),
            expires_at: None,
        }
    }

    /// The value of a slot without fields: the `value` field, or the only field.
    pub fn primary(&self) -> Option<&[u8]> {
        self.fields
            .get("value")
            .or_else(|| {
                (self.fields.len() == 1)
                    .then(|| self.fields.values().next())
                    .flatten()
            })
            .map(SecretBytes::expose)
    }
}

/// What a provider is asked. Mirrors the `ResolveRequest` message of the gRPC interface.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ResolveRequest {
    /// The secret's name.
    pub secret: String,
    /// The secret's `ref`.
    pub reference: String,
    /// For `aws-secretsmanager`: the key in a JSON secret.
    pub field: Option<String>,
    pub client: String,
    pub profile: String,
    pub ruleset: String,
    pub slot: String,
    /// Keys taken out of the request (missing ones are left out).
    pub keys: BTreeMap<String, String>,
    /// The client's placeholders for the slot, by field (`value` for slots without fields).
    /// Passed to brokers; not part of the cache key (they change only with a purge of the
    /// client, which drops its entries).
    pub placeholders: BTreeMap<String, String>,
}

/// An answer to send to the client instead of a value (from a broker). Bodies may carry real
/// tokens: `Debug` shows only their sizes.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpAnswer {
    pub status: u16,
    pub headers: Vec<(String, Vec<u8>)>,
    pub body: Vec<u8>,
}

/// How the answer may be cached (from the provider).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CacheHint {
    /// Cache for at most this long.
    pub ttl: Option<Duration>,
    /// Do not cache.
    pub no_store: bool,
}

/// What a rewrite rule is for (see `RewriteKind` in the configuration).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RewriteKind {
    Exchange,
    Sign,
    /// A broker rule: the request as it will be sent, with the values of its slots.
    Transform,
}

/// A request as handed to a broker, or as the broker wants it sent. `Debug` shows no header
/// values or body.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpRequestMessage {
    pub method: String,
    /// `https://host/path?query`.
    pub url: String,
    pub headers: Vec<(String, Vec<u8>)>,
    pub body: Vec<u8>,
    /// The body was not read and goes to the upstream as the client sent it (broker rules with
    /// `body = "if-read"`); `body` is empty.
    pub body_omitted: bool,
}

/// The message of a rewrite step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RewriteMessage {
    Request(HttpRequestMessage),
    Response(HttpAnswer),
}

/// One step of a rewrite: the request step (empty `state`) or an exchange's response step.
pub struct RewriteCall {
    pub reference: String,
    pub client: String,
    /// The client's placeholders for the slot, by field (`value` for slots without fields).
    pub placeholders: BTreeMap<String, String>,
    /// The rewrite rule's name.
    pub rule: String,
    pub kind: RewriteKind,
    /// What the request step returned, for the response step. Wiped when dropped.
    pub state: Zeroizing<Vec<u8>>,
    pub message: RewriteMessage,
    /// Broker rules only: slot name -> the client's value of the slot.
    pub values: BTreeMap<String, std::sync::Arc<Value>>,
}

/// A broker's answer to a rewrite step.
pub struct RewriteAnswer {
    pub state: Zeroizing<Vec<u8>>,
    pub message: RewriteMessage,
}

impl fmt::Debug for RewriteCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RewriteCall")
            .field("reference", &self.reference)
            .field("client", &self.client)
            .field("rule", &self.rule)
            .field("kind", &self.kind)
            .field("state_len", &self.state.len())
            .field("message", &self.message)
            .finish()
    }
}

impl fmt::Debug for RewriteAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RewriteAnswer")
            .field("state_len", &self.state.len())
            .field("message", &self.message)
            .finish()
    }
}

impl fmt::Debug for HttpAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpAnswer")
            .field("status", &self.status)
            .field(
                "headers",
                &self.headers.iter().map(|(n, _)| n).collect::<Vec<_>>(),
            )
            .field("body_len", &self.body.len())
            .finish()
    }
}

impl fmt::Debug for HttpRequestMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpRequestMessage")
            .field("method", &self.method)
            .field(
                "headers",
                &self.headers.iter().map(|(n, _)| n).collect::<Vec<_>>(),
            )
            .field("body_len", &self.body.len())
            .field("body_omitted", &self.body_omitted)
            .finish()
    }
}

/// A provider's answer.
#[derive(Debug)]
pub enum Answer {
    Value(Value),
    /// The source has no value: inject nothing (the placeholder goes upstream).
    NoValue(String),
    /// Answer the client with this instead of sending the request (status 400-599).
    Respond(HttpAnswer),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FetchError {
    #[error("not found")]
    NotFound,
    #[error("access denied")]
    Denied,
    #[error("timed out")]
    Timeout,
    #[error("rate limited")]
    RateLimited,
    #[error("too many waiting")]
    Busy,
    #[error("unknown secret source {0:?}")]
    UnknownSource(String),
    #[error("{0}")]
    Failed(String),
}

/// A source of secret values.
#[async_trait]
pub trait Provider: Send + Sync + 'static {
    async fn resolve(&self, request: &ResolveRequest) -> Result<(Answer, CacheHint), FetchError>;

    /// Whether answers depend on the whole request (client, keys...) rather than on the secret
    /// alone. Such answers are cached per request.
    fn per_request(&self) -> bool {
        false
    }

    /// Whether the source is reachable (`None` when the provider cannot tell).
    async fn healthy(&self) -> Option<bool> {
        None
    }

    /// One step of a rewrite. Only brokers rewrite.
    async fn rewrite(&self, _call: RewriteCall) -> Result<RewriteAnswer, FetchError> {
        Err(FetchError::Failed(
            "this source cannot rewrite requests".into(),
        ))
    }
}
