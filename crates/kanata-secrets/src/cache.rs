//! The layer around providers: caching, expiry, coalescing, deadlines, limits and status.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime};

use tokio::sync::OnceCell;
use tokio::time::Instant;

use crate::{
    Answer, FetchError, HttpAnswer, Provider, ResolveRequest, RewriteAnswer, RewriteCall,
    RewriteKind, Value,
};

mod guards;

pub use guards::ExchangeGuard;

use guards::{Admission, FlightGuard, RewriteSlot, TargetLock, Waiter};

/// Per-source settings.
#[derive(Debug, Clone, PartialEq)]
pub struct SourceSettings {
    /// How long values are cached. Zero disables caching.
    pub ttl: Duration,
    /// How long after going stale a value may still be used when fetching fails.
    pub max_stale: Option<Duration>,
    /// The deadline of one fetch.
    pub timeout: Duration,
    /// The deadline of one step of a rewrite.
    pub rewrite_timeout: Duration,
}

impl Default for SourceSettings {
    fn default() -> Self {
        Self {
            ttl: Duration::from_secs(300),
            max_stale: None,
            timeout: Duration::from_secs(5),
            rewrite_timeout: Duration::from_secs(10),
        }
    }
}

/// Limits shared by all sources.
#[derive(Debug, Clone)]
pub struct Limits {
    /// How long "not found", "denied" and "no value" are cached.
    pub negative_ttl: Duration,
    /// The minimum interval between drops triggered by upstream statuses.
    pub refresh_interval: Duration,
    /// Values with an expiry are cached until this long before it.
    pub expiry_margin: Duration,
    /// For per-request sources: cached answers per client.
    pub entries_per_client: usize,
    /// For per-request sources: fetches per second per client (and the burst).
    pub rate_per_client: f64,
    pub burst_per_client: f64,
    /// For per-request sources: concurrent fetches per client.
    pub concurrency_per_client: usize,
    /// Exchanges per client: per second, burst and at a time.
    pub exchange_rate: f64,
    pub exchange_burst: f64,
    pub exchange_concurrency: usize,
    /// Sign rewrites per client (they carry API traffic): per second, burst and at a time.
    pub sign_rate: f64,
    pub sign_burst: f64,
    pub sign_concurrency: usize,
    /// Requests waiting for an exchange of the same client and secret.
    pub exchange_waiters: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            negative_ttl: Duration::from_secs(10),
            refresh_interval: Duration::from_secs(30),
            expiry_margin: Duration::from_secs(60),
            entries_per_client: 256,
            rate_per_client: 20.0,
            burst_per_client: 40.0,
            concurrency_per_client: 8,
            exchange_rate: 10.0,
            exchange_burst: 20.0,
            exchange_concurrency: 4,
            sign_rate: 100.0,
            sign_burst: 200.0,
            sign_concurrency: 32,
            exchange_waiters: 8,
        }
    }
}

/// The state of a secret, for `GET /v1/secrets`. Never includes the value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SecretStatus {
    pub last_success: Option<SystemTime>,
    pub last_error: Option<String>,
    pub last_error_at: Option<SystemTime>,
    pub cached_until: Option<SystemTime>,
    pub fetches: u64,
    pub cache_hits: u64,
}

/// What a fetch gave.
#[derive(Debug, Clone)]
pub enum Outcome {
    Value(Arc<Value>),
    NoValue(String),
    /// Answer the client with this instead of sending the request.
    Respond(Arc<HttpAnswer>),
}

#[derive(Debug, Clone)]
pub struct Fetched {
    pub outcome: Outcome,
    pub from_cache: bool,
}

struct Source {
    provider: Arc<dyn Provider>,
    settings: SourceSettings,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum CacheKey {
    /// Built-in sources: the value depends on the reference only. The secret's name is part of
    /// the key so that dropping one secret never misses an entry fetched under another name.
    Secret {
        secret: String,
        source: String,
        reference: String,
        field: Option<String>,
    },
    /// Per-request sources: the value depends on the whole request.
    Request {
        source: String,
        request: ResolveRequest,
    },
}

impl CacheKey {
    fn secret(&self) -> &str {
        match self {
            Self::Secret { secret, .. } => secret,
            Self::Request { request, .. } => &request.secret,
        }
    }

    fn source(&self) -> &str {
        match self {
            Self::Secret { source, .. } | Self::Request { source, .. } => source,
        }
    }

    fn reference(&self) -> &str {
        match self {
            Self::Secret { reference, .. } => reference,
            Self::Request { request, .. } => &request.reference,
        }
    }

    /// The client of a per-request answer.
    fn client(&self) -> Option<&str> {
        match self {
            Self::Secret { .. } => None,
            Self::Request { request, .. } => Some(&request.client),
        }
    }
}

#[derive(Debug, Clone)]
enum Cached {
    Value(Arc<Value>),
    NoValue(String),
    Respond(Arc<HttpAnswer>),
    Error(FetchError),
}

struct Entry {
    cached: Cached,
    client: Option<String>,
    stored: Instant,
    /// Served without fetching until then.
    fresh_until: Instant,
    /// Fetched again in the background after this.
    refresh_after: Instant,
    /// Never served after this (the value's own expiry).
    hard_until: Option<Instant>,
    /// Dropped from the cache after this: an hour after `fresh_until`, or longer when the
    /// source's `max_stale` is.
    keep_until: Instant,
}

struct Bucket {
    tokens: f64,
    at: Instant,
    running: usize,
}

/// One fetch shared by concurrent callers.
#[derive(Default)]
struct Flight {
    cell: OnceCell<Result<Cached, FetchError>>,
    /// Set (under the cache lock) when a drop covered the fetch's key: its answer is returned
    /// to the callers already waiting, but not stored.
    dropped: AtomicBool,
}

struct Inner {
    sources: RwLock<HashMap<String, Arc<Source>>>,
    cache: Mutex<HashMap<CacheKey, Entry>>,
    inflight: Mutex<HashMap<CacheKey, Arc<Flight>>>,
    status: Mutex<HashMap<String, SecretStatus>>,
    /// When a secret's values were last dropped, per secret, and per client for per-request
    /// sources.
    last_refresh: Mutex<HashMap<(String, Option<String>), Instant>>,
    buckets: Mutex<HashMap<String, Bucket>>,
    /// Rewrite limits, per client and kind.
    rewrite_buckets: Mutex<HashMap<(String, RewriteKind), Bucket>>,
    /// One exchange at a time per (source, ref, client).
    exchanges: Mutex<HashMap<(String, String, String), Arc<TargetLock>>>,
    limits: Limits,
}

/// The secret value cache in front of all sources.
#[derive(Clone)]
pub struct Secrets {
    inner: Arc<Inner>,
}

impl Default for Secrets {
    fn default() -> Self {
        Self::new(Limits::default())
    }
}

/// Longer than anything is kept: times further away are cut to this.
const FOREVER: Duration = Duration::from_secs(100 * 365 * 86_400);

/// `t + d`, with `d` cut to [`FOREVER`] so that it cannot overflow.
fn later(t: Instant, d: Duration) -> Instant {
    t + d.min(FOREVER)
}

fn to_instant(t: SystemTime) -> Instant {
    let now_sys = SystemTime::now();
    let now = Instant::now();
    match t.duration_since(now_sys) {
        Ok(ahead) => later(now, ahead),
        Err(e) => now.checked_sub(e.duration()).unwrap_or(now),
    }
}

fn to_system(t: Instant) -> SystemTime {
    let now = Instant::now();
    if t >= now {
        SystemTime::now() + (t - now)
    } else {
        SystemTime::now() - (now - t)
    }
}

impl Secrets {
    pub fn new(limits: Limits) -> Self {
        Self {
            inner: Arc::new(Inner {
                sources: RwLock::default(),
                cache: Mutex::default(),
                inflight: Mutex::default(),
                status: Mutex::default(),
                last_refresh: Mutex::default(),
                buckets: Mutex::default(),
                rewrite_buckets: Mutex::default(),
                exchanges: Mutex::default(),
                limits,
            }),
        }
    }

    /// Adds or replaces a source. Cached values of a replaced source are dropped.
    pub fn set_source(&self, name: &str, provider: Arc<dyn Provider>, settings: SourceSettings) {
        self.inner
            .sources
            .write()
            .expect("lock")
            .insert(name.to_string(), Arc::new(Source { provider, settings }));
        self.drop_source(name);
    }

    pub fn remove_source(&self, name: &str) {
        self.inner.sources.write().expect("lock").remove(name);
        self.drop_source(name);
    }

    pub fn source_names(&self) -> Vec<String> {
        self.inner
            .sources
            .read()
            .expect("lock")
            .keys()
            .cloned()
            .collect()
    }

    fn drop_source(&self, name: &str) {
        self.inner.drop_where(|k| k.source() == name);
    }

    /// Fetches a value through the cache.
    pub async fn get(&self, source: &str, request: &ResolveRequest) -> Result<Fetched, FetchError> {
        self.inner.clone().get(source, request).await
    }

    /// Drops the cached values of a secret (`POST /v1/secrets/{name}/refresh`).
    pub fn refresh(&self, secret: &str) {
        self.inner.drop_where(|k| k.secret() == secret);
        self.inner
            .last_refresh
            .lock()
            .expect("lock")
            .insert((secret.to_string(), None), Instant::now());
    }

    /// Drops the cached values of a secret because the upstream rejected it, at most once per
    /// [`Limits::refresh_interval`]. For per-request sources (brokers) only the client's values
    /// are dropped, and the interval is per client. Returns whether anything was dropped.
    pub fn refresh_on_status(&self, source: &str, secret: &str, client: &str) -> bool {
        let per_request = self
            .inner
            .sources
            .read()
            .expect("lock")
            .get(source)
            .is_some_and(|s| s.provider.per_request());
        let client = per_request.then(|| client.to_string());
        let now = Instant::now();
        {
            let mut last = self.inner.last_refresh.lock().expect("lock");
            let key = (secret.to_string(), client.clone());
            if let Some(at) = last.get(&key)
                && now.duration_since(*at) < self.inner.limits.refresh_interval
            {
                return false;
            }
            last.insert(key, now);
        }
        self.inner.drop_where(|k| {
            k.secret() == secret && (client.is_none() || k.client() == client.as_deref())
        });
        true
    }

    /// Drops what was cached for a client (its definition changed or it was removed).
    pub fn drop_client(&self, client: &str) {
        self.inner.drop_where(|k| k.client() == Some(client));
        self.inner.buckets.lock().expect("lock").remove(client);
        self.inner
            .rewrite_buckets
            .lock()
            .expect("lock")
            .retain(|(c, _), _| c != client);
        // Locks nobody holds (holders keep the mutex) or waits for (waiters keep the entry):
        // removing a held one would let a second exchange of the target start.
        self.inner
            .exchanges
            .lock()
            .expect("lock")
            .retain(|(_, _, c), lock| {
                c != client || Arc::strong_count(lock) > 1 || Arc::strong_count(&lock.mutex) > 1
            });
        self.inner
            .last_refresh
            .lock()
            .expect("lock")
            .retain(|(_, c), _| c.as_deref() != Some(client));
    }

    /// Drops a client's answers for a reference of a per-request source, after something
    /// changed what the source holds for it (an exchange through a rewrite rule).
    pub fn drop_target(&self, source: &str, reference: &str, client: &str) {
        self.inner.drop_where(|k| {
            k.source() == source && k.reference() == reference && k.client() == Some(client)
        });
    }

    /// The request step of a sign rule through a source, within the client's sign limits and
    /// the source's `rewrite_timeout`. Never cached, coalesced or retried.
    pub async fn rewrite(
        &self,
        source: &str,
        call: RewriteCall,
    ) -> Result<RewriteAnswer, FetchError> {
        let _slot = RewriteSlot::admit(&self.inner, (call.client.clone(), call.kind))?;
        self.rewrite_step(source, call).await
    }

    /// One step of an exchange admitted with [`ExchangeGuard::admit`]: the response step is
    /// never refused by the limits once the request step was let through.
    pub async fn exchange_step(
        &self,
        guard: &ExchangeGuard,
        source: &str,
        call: RewriteCall,
    ) -> Result<RewriteAnswer, FetchError> {
        if guard.slot.is_none() {
            return Err(FetchError::Failed("the exchange was not admitted".into()));
        }
        self.rewrite_step(source, call).await
    }

    async fn rewrite_step(
        &self,
        source: &str,
        call: RewriteCall,
    ) -> Result<RewriteAnswer, FetchError> {
        let source = self
            .inner
            .sources
            .read()
            .expect("lock")
            .get(source)
            .cloned()
            .ok_or_else(|| FetchError::UnknownSource(source.to_string()))?;
        tokio::time::timeout(
            source.settings.rewrite_timeout,
            source.provider.rewrite(call),
        )
        .await
        .unwrap_or(Err(FetchError::Timeout))
    }

    /// Waits for the exchange lock of (source, ref, client), at most `wait`. Fails with
    /// [`FetchError::Busy`] when too many wait or the wait is over. The guard drops the
    /// client's cached answers for the reference when it goes, if the broker was called.
    pub async fn lock_exchange(
        &self,
        source: &str,
        reference: &str,
        client: &str,
        wait: Duration,
    ) -> Result<ExchangeGuard, FetchError> {
        let target = (
            source.to_string(),
            reference.to_string(),
            client.to_string(),
        );
        let lock = self
            .inner
            .exchanges
            .lock()
            .expect("lock")
            .entry(target.clone())
            .or_default()
            .clone();
        let waiting = lock.waiters.fetch_add(1, Ordering::AcqRel);
        let _waiter = Waiter(&lock.waiters);
        if waiting >= self.inner.limits.exchange_waiters {
            return Err(FetchError::Busy);
        }
        let held = tokio::time::timeout(wait, lock.mutex.clone().lock_owned())
            .await
            .map_err(|_| FetchError::Busy)?;
        Ok(ExchangeGuard {
            secrets: self.clone(),
            target,
            slot: None,
            _held: held,
        })
    }

    pub fn status(&self) -> HashMap<String, SecretStatus> {
        self.inner.status.lock().expect("lock").clone()
    }

    /// Whether each source is reachable, if the provider can tell.
    pub async fn health(&self) -> HashMap<String, Option<bool>> {
        let sources: Vec<(String, Arc<Source>)> = self
            .inner
            .sources
            .read()
            .expect("lock")
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let mut out = HashMap::new();
        for (name, source) in sources {
            out.insert(name, source.provider.healthy().await);
        }
        out
    }
}

impl Inner {
    /// Drops cached answers and fetches in flight whose key matches. Fetches already running
    /// for them store nothing, and later callers start a new fetch instead of joining them.
    fn drop_where(&self, matches: impl Fn(&CacheKey) -> bool) {
        // Under the cache lock, which fetches hold while they check `dropped` and store: a
        // value fetched before the drop does not come back.
        let mut cache = self.cache.lock().expect("lock");
        cache.retain(|k, _| !matches(k));
        self.inflight.lock().expect("lock").retain(|k, flight| {
            let hit = matches(k);
            if hit {
                flight.dropped.store(true, Ordering::Release);
            }
            !hit
        });
    }

    async fn get(
        self: Arc<Self>,
        source_name: &str,
        request: &ResolveRequest,
    ) -> Result<Fetched, FetchError> {
        let source = self
            .sources
            .read()
            .expect("lock")
            .get(source_name)
            .cloned()
            .ok_or_else(|| FetchError::UnknownSource(source_name.to_string()))?;
        let per_request = source.provider.per_request();
        let key = if per_request {
            // Placeholders are not part of the key: they change only with a purge of the
            // client, which drops its entries.
            let mut request = request.clone();
            request.placeholders.clear();
            CacheKey::Request {
                source: source_name.to_string(),
                request,
            }
        } else {
            CacheKey::Secret {
                secret: request.secret.clone(),
                source: source_name.to_string(),
                reference: request.reference.clone(),
                field: request.field.clone(),
            }
        };

        let now = Instant::now();
        let mut stale: Option<(Cached, Instant)> = None;
        {
            let cache = self.cache.lock().expect("lock");
            if let Some(entry) = cache.get(&key) {
                let usable = entry.hard_until.is_none_or(|h| now < h);
                if usable && now < entry.fresh_until {
                    let background =
                        now >= entry.refresh_after && matches!(entry.cached, Cached::Value(_));
                    let cached = entry.cached.clone();
                    drop(cache);
                    self.count(&request.secret, true);
                    if background {
                        self.clone()
                            .spawn_refresh(source.clone(), key.clone(), request.clone());
                    }
                    return finish(cached, true);
                }
                if usable
                    && let (Cached::Value(_), Some(max_stale)) =
                        (&entry.cached, source.settings.max_stale)
                    && now < later(entry.fresh_until, max_stale)
                {
                    stale = Some((entry.cached.clone(), entry.stored));
                }
            }
        }

        // Released when the fetch ends or the caller goes away (the request was cancelled).
        let admission = if per_request {
            self.admit(&request.client)?;
            Some(Admission {
                inner: &self,
                client: &request.client,
            })
        } else {
            None
        };
        let result = self.fetch_coalesced(&source, &key, request).await;
        drop(admission);
        match result {
            Ok(cached) => finish(cached, false),
            // Not a value that was dropped meanwhile (an exchange rotated it, say).
            Err(error) => match stale.filter(|(_, stored)| {
                self.cache
                    .lock()
                    .expect("lock")
                    .get(&key)
                    .is_some_and(|e| e.stored == *stored)
            }) {
                Some((cached, _)) => {
                    tracing::warn!(secret = %request.secret, "using a stale value: {error}");
                    finish(cached, true)
                }
                None => Err(error),
            },
        }
    }

    fn spawn_refresh(self: Arc<Self>, source: Arc<Source>, key: CacheKey, request: ResolveRequest) {
        if self.inflight.lock().expect("lock").contains_key(&key) {
            return;
        }
        tokio::spawn(async move {
            let _ = self.fetch_coalesced(&source, &key, &request).await;
        });
    }

    /// Fetches once for all concurrent callers of the same key, and stores the answer.
    async fn fetch_coalesced(
        &self,
        source: &Source,
        key: &CacheKey,
        request: &ResolveRequest,
    ) -> Result<Cached, FetchError> {
        let cell = self
            .inflight
            .lock()
            .expect("lock")
            .entry(key.clone())
            .or_default()
            .clone();
        // Removes the entry when the fetch is done, and also when every caller went away
        // before it finished (the entry would otherwise stay forever).
        // The guard holds the only reference of this caller.
        let flight = FlightGuard {
            inner: self,
            key,
            cell,
        };
        let shared = &flight.cell;
        shared
            .cell
            .get_or_init(|| self.fetch_and_store(source, key, request, &shared.dropped))
            .await
            .clone()
    }

    async fn fetch_and_store(
        &self,
        source: &Source,
        key: &CacheKey,
        request: &ResolveRequest,
        dropped: &AtomicBool,
    ) -> Result<Cached, FetchError> {
        let settings = &source.settings;
        let answer = tokio::time::timeout(settings.timeout, source.provider.resolve(request))
            .await
            .unwrap_or(Err(FetchError::Timeout));
        let now = Instant::now();
        let limits = &self.limits;
        let (cached, ttl, hard_until) = match answer {
            Ok((Answer::Value(value), hint)) => {
                let mut ttl = settings.ttl;
                if let Some(h) = hint.ttl {
                    ttl = ttl.min(h);
                }
                if hint.no_store {
                    ttl = Duration::ZERO;
                }
                let hard_until = match value.expires_at {
                    Some(exp) if exp <= SystemTime::now() => {
                        self.record_error(&request.secret, "the value has already expired");
                        return Err(FetchError::Failed("the value has already expired".into()));
                    }
                    Some(exp) => {
                        let hard = to_instant(exp);
                        let until_margin = hard
                            .checked_sub(limits.expiry_margin)
                            .map_or(Duration::ZERO, |t| t.saturating_duration_since(now));
                        ttl = ttl.min(until_margin);
                        Some(hard)
                    }
                    None => None,
                };
                (Cached::Value(Arc::new(value)), ttl, hard_until)
            }
            Ok((answer @ (Answer::NoValue(_) | Answer::Respond(_)), hint)) => {
                let mut ttl = limits
                    .negative_ttl
                    .min(settings.ttl.max(Duration::from_secs(1)));
                if let Some(h) = hint.ttl {
                    ttl = ttl.min(h);
                }
                if hint.no_store {
                    ttl = Duration::ZERO;
                }
                let cached = match answer {
                    Answer::Respond(response) => Cached::Respond(Arc::new(response)),
                    Answer::NoValue(reason) => Cached::NoValue(reason),
                    Answer::Value(_) => unreachable!("matched above"),
                };
                (cached, ttl, None)
            }
            Err(error @ (FetchError::NotFound | FetchError::Denied)) => {
                self.record_error(&request.secret, &error.to_string());
                (Cached::Error(error), limits.negative_ttl, None)
            }
            Err(error) => {
                self.record_error(&request.secret, &error.to_string());
                return Err(error);
            }
        };
        {
            let mut status = self.status.lock().expect("lock");
            let s = status.entry(request.secret.clone()).or_default();
            s.fetches += 1;
            if !matches!(cached, Cached::Error(_)) {
                s.last_success = Some(SystemTime::now());
                s.cached_until = (!ttl.is_zero()).then(|| to_system(later(now, ttl)));
            }
        }
        let mut cache = self.cache.lock().expect("lock");
        // Checked under the cache lock, which drops hold while they set it.
        if !ttl.is_zero() && !dropped.load(Ordering::Acquire) {
            let client = matches!(key, CacheKey::Request { .. }).then(|| request.client.clone());
            if let Some(client) = &client {
                // Keep a client from growing the cache by varying keys.
                let mine: Vec<(CacheKey, Instant)> = cache
                    .iter()
                    .filter(|(_, e)| e.client.as_ref() == Some(client))
                    .map(|(k, e)| (k.clone(), e.stored))
                    .collect();
                if mine.len() >= limits.entries_per_client
                    && let Some((oldest, _)) = mine.into_iter().min_by_key(|(_, t)| *t)
                {
                    cache.remove(&oldest);
                }
            }
            cache.retain(|_, e| e.keep_until > now);
            let fresh_until = later(now, ttl);
            let keep = settings
                .max_stale
                .unwrap_or_default()
                .max(Duration::from_secs(3600));
            cache.insert(
                key.clone(),
                Entry {
                    cached: cached.clone(),
                    client,
                    stored: now,
                    fresh_until,
                    keep_until: later(fresh_until, keep),
                    // Fetch again in the background in the last fifth of the lifetime.
                    refresh_after: later(now, ttl.min(FOREVER).mul_f64(0.8)),
                    hard_until,
                },
            );
        }
        Ok(cached)
    }

    fn record_error(&self, secret: &str, error: &str) {
        let mut status = self.status.lock().expect("lock");
        let s = status.entry(secret.to_string()).or_default();
        s.fetches += 1;
        s.last_error = Some(error.to_string());
        s.last_error_at = Some(SystemTime::now());
    }

    fn count(&self, secret: &str, hit: bool) {
        if hit {
            self.status
                .lock()
                .expect("lock")
                .entry(secret.to_string())
                .or_default()
                .cache_hits += 1;
        }
    }

    /// Token bucket and concurrency limit per client for per-request sources.
    fn admit(&self, client: &str) -> Result<(), FetchError> {
        let limits = &self.limits;
        let now = Instant::now();
        let mut buckets = self.buckets.lock().expect("lock");
        let bucket = buckets.entry(client.to_string()).or_insert(Bucket {
            tokens: limits.burst_per_client,
            at: now,
            running: 0,
        });
        let elapsed = now.duration_since(bucket.at).as_secs_f64();
        bucket.tokens =
            (bucket.tokens + elapsed * limits.rate_per_client).min(limits.burst_per_client);
        bucket.at = now;
        if bucket.tokens < 1.0 || bucket.running >= limits.concurrency_per_client {
            return Err(FetchError::RateLimited);
        }
        bucket.tokens -= 1.0;
        bucket.running += 1;
        Ok(())
    }

    /// Token bucket and concurrency limit per client and kind for rewrites.
    fn admit_rewrite(&self, key: &(String, RewriteKind)) -> Result<(), FetchError> {
        let limits = &self.limits;
        let (rate, burst, concurrency) = match key.1 {
            RewriteKind::Exchange => (
                limits.exchange_rate,
                limits.exchange_burst,
                limits.exchange_concurrency,
            ),
            RewriteKind::Sign => (limits.sign_rate, limits.sign_burst, limits.sign_concurrency),
        };
        let now = Instant::now();
        let mut buckets = self.rewrite_buckets.lock().expect("lock");
        let bucket = buckets.entry(key.clone()).or_insert(Bucket {
            tokens: burst,
            at: now,
            running: 0,
        });
        let elapsed = now.duration_since(bucket.at).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * rate).min(burst);
        bucket.at = now;
        if bucket.tokens < 1.0 || bucket.running >= concurrency {
            return Err(FetchError::RateLimited);
        }
        bucket.tokens -= 1.0;
        bucket.running += 1;
        Ok(())
    }

    fn release(&self, client: &str) {
        // Called by `Admission` on drop.
        if let Some(b) = self.buckets.lock().expect("lock").get_mut(client) {
            b.running = b.running.saturating_sub(1);
        }
    }
}

fn finish(cached: Cached, from_cache: bool) -> Result<Fetched, FetchError> {
    match cached {
        Cached::Value(v) => Ok(Fetched {
            outcome: Outcome::Value(v),
            from_cache,
        }),
        Cached::NoValue(reason) => Ok(Fetched {
            outcome: Outcome::NoValue(reason),
            from_cache,
        }),
        Cached::Respond(response) => Ok(Fetched {
            outcome: Outcome::Respond(response),
            from_cache,
        }),
        Cached::Error(e) => Err(e),
    }
}

#[cfg(test)]
mod tests;
