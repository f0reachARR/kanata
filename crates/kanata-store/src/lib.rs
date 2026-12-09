//! Where kanata keeps its state: the configuration and its history, issued placeholders, and
//! `fake-ip` assignments.
//!
//! Every write is conditional, so the same interface works when several proxies share one store:
//! callers never read and then write. Configuration changes and other events (such as dropping a
//! cached secret) share one sequence of numbers assigned by the store, and proxies learn about
//! changes with [`Store::watch`], including the ones they made themselves.
//!
//! The first implementation is SQLite in one file ([`SqliteStore`]).

mod sqlite;

use std::net::IpAddr;

use async_trait::async_trait;

pub use sqlite::SqliteStore;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The expected generation is not the current one.
    #[error("the configuration changed: the current generation is {current}")]
    Conflict { current: u64 },
    /// The value is already used (placeholders are unique across the proxy).
    #[error("the value is already used")]
    Duplicate,
    /// A different value is already registered for the key.
    #[error("a different value is already registered")]
    Exists,
    /// The client holds as many addresses of the family as allowed.
    #[error("the client has no address left")]
    Full,
    #[error("store error: {0}")]
    Backend(String),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// A configuration committed to the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Committed {
    pub generation: u64,
    /// The configuration as JSON.
    pub config: String,
    pub at: i64,
    pub actor: String,
    pub change: String,
}

/// A configuration to commit.
#[derive(Debug, Clone, Default)]
pub struct NewCommit {
    pub config: String,
    /// Who made the change (socket peer or certificate name).
    pub actor: String,
    /// What changed (`PUT /v1/rulesets/guard`, `rollback to 12`, ...).
    pub change: String,
    /// Clients whose placeholders and `fake-ip` assignments are dropped in the same transaction
    /// (removed clients and clients whose source changed).
    pub purge_clients: Vec<String>,
}

/// Something that happened, in the order of the store's sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A new configuration (its generation is the sequence number).
    Config,
    /// Drop the cached value of a secret.
    RefreshSecret(String),
}

/// What a placeholder is for.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlaceholderKey {
    pub client: String,
    /// `<ruleset>.<slot>`.
    pub slot: String,
    /// The field of the slot (empty for slots without fields).
    pub field: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeIp {
    pub name: String,
    pub addr: IpAddr,
    pub last_used: i64,
}

/// A refused request or connection to keep (its log record without bodies, as JSON).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewDenial {
    /// Milliseconds since the epoch.
    pub at_ms: i64,
    /// The client's name (empty for traffic from no client).
    pub client: String,
    pub record: String,
}

/// A kept denial, numbered by the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denial {
    pub seq: u64,
    pub at_ms: i64,
    pub client: String,
    pub record: String,
}

/// Denials after a cursor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denials {
    /// The store's identity: numbers start again in another store.
    pub store: String,
    /// The first number still kept (older ones were dropped by the limits); the next number to
    /// be assigned when nothing is kept.
    pub oldest: u64,
    pub records: Vec<Denial>,
}

/// How many denials to keep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DenialLimits {
    pub total: usize,
    pub per_client: usize,
}

/// How far each proxy has got (for several proxies sharing a store).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeStatus {
    pub node: String,
    pub generation: u64,
    pub at: i64,
}

#[async_trait]
pub trait Store: Send + Sync + 'static {
    /// The current configuration, if any was committed.
    async fn current(&self) -> Result<Option<Committed>>;

    /// Commits a configuration if the current generation is `expected` (`0` when nothing was
    /// committed yet). Returns the new generation.
    async fn commit(&self, expected: u64, commit: NewCommit) -> Result<u64>;

    /// A past configuration, if it is still kept.
    async fn version(&self, generation: u64) -> Result<Option<Committed>>;

    /// Past configurations, newest first. The `config` of old entries may be empty when the
    /// content is no longer kept.
    async fn history(&self, limit: usize) -> Result<Vec<Committed>>;

    /// Records an event other than a configuration change. Returns its sequence number.
    async fn post(&self, event: Event) -> Result<u64>;

    /// Waits for events after `after` and returns them in order.
    async fn watch(&self, after: u64) -> Result<Vec<(u64, Event)>>;

    /// Returns the placeholder for `key`, creating it with `candidate` if there is none. Fails
    /// with [`Error::Duplicate`] when `candidate` is used elsewhere; the caller makes another.
    async fn placeholder_get_or_create(
        &self,
        key: &PlaceholderKey,
        candidate: &str,
    ) -> Result<String>;

    /// Registers an already issued placeholder value (taking over from another system). Fails
    /// with [`Error::Exists`] when the key has another value, and [`Error::Duplicate`] when the
    /// value is used elsewhere.
    async fn placeholder_register(&self, key: &PlaceholderKey, value: &str) -> Result<()>;

    /// All placeholders, or a client's.
    async fn placeholders(&self, client: Option<&str>) -> Result<Vec<(PlaceholderKey, String)>>;

    /// Drops a client's placeholders and `fake-ip` assignments.
    async fn purge_client(&self, client: &str) -> Result<()>;

    /// The clients that have placeholders or `fake-ip` assignments.
    async fn clients_with_state(&self) -> Result<Vec<String>>;

    /// Returns the address for `(client, name)`, assigning `candidate` if there is none. Fails
    /// with [`Error::Duplicate`] when `candidate` is used by another name of the client, and with
    /// [`Error::Full`] when the client already has `limit` addresses of `candidate`'s family (the
    /// count and the insert are one transaction).
    async fn fake_ip_get_or_assign(
        &self,
        client: &str,
        name: &str,
        candidate: IpAddr,
        limit: usize,
        now: i64,
    ) -> Result<IpAddr>;

    /// Moves an address from `old_name` to `new_name` if it still belongs to `old_name`.
    async fn fake_ip_reassign(
        &self,
        client: &str,
        addr: IpAddr,
        old_name: &str,
        new_name: &str,
        now: i64,
    ) -> Result<bool>;

    /// The name an address of a client is assigned to.
    async fn fake_ip_lookup(&self, client: &str, addr: IpAddr) -> Result<Option<String>>;

    /// A client's assignments.
    async fn fake_ips(&self, client: &str) -> Result<Vec<FakeIp>>;

    /// Records when assignments were last used (written in batches).
    async fn fake_ip_touch(&self, uses: &[(String, IpAddr, i64)]) -> Result<()>;

    /// Records the generation a proxy applied.
    async fn report_applied(&self, node: &str, generation: u64) -> Result<()>;

    async fn nodes(&self) -> Result<Vec<NodeStatus>>;

    /// Keeps denials, numbered in order, and drops the oldest beyond `limits` (per client, then
    /// in total) in the same transaction.
    async fn denials_append(&self, batch: Vec<NewDenial>, limits: DenialLimits) -> Result<()>;

    /// Up to `limit` denials numbered after `after`, oldest first. With `wait`, waits that long
    /// for one when there is none yet.
    async fn denials(
        &self,
        after: u64,
        limit: usize,
        wait: Option<std::time::Duration>,
    ) -> Result<Denials>;
}
