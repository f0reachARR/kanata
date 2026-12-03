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

/// The exchange lock of one (source, ref, client).
#[derive(Default)]
struct TargetLock {
    mutex: Arc<tokio::sync::Mutex<()>>,
    waiters: std::sync::atomic::AtomicUsize,
}

/// Counts a request waiting for an exchange lock while it waits.
struct Waiter<'a>(&'a std::sync::atomic::AtomicUsize);

impl Drop for Waiter<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Holds the exchange lock of a target. When it goes (however the exchange ended, including
/// cancellation), the client's cached answers for the reference are dropped if the exchange was
/// admitted (the broker may have been called), then its rewrite slot and the lock are released.
pub struct ExchangeGuard {
    secrets: Secrets,
    target: (String, String, String),
    slot: Option<RewriteSlot>,
    _held: tokio::sync::OwnedMutexGuard<()>,
}

impl ExchangeGuard {
    /// Admits the exchange within the client's exchange limits, once for both steps. From
    /// then on stored values may change. A refused exchange drops nothing.
    pub fn admit(&mut self) -> Result<(), FetchError> {
        if self.slot.is_none() {
            self.slot = Some(RewriteSlot::admit(
                &self.secrets.inner,
                (self.target.2.clone(), RewriteKind::Exchange),
            )?);
        }
        Ok(())
    }
}

impl Drop for ExchangeGuard {
    fn drop(&mut self) {
        if self.slot.is_some() {
            let (source, reference, client) = &self.target;
            self.secrets.drop_target(source, reference, client);
        }
    }
}

/// A rewrite in progress, counted against the client's limit until dropped.
struct RewriteSlot {
    inner: Arc<Inner>,
    key: (String, RewriteKind),
}

impl RewriteSlot {
    fn admit(inner: &Arc<Inner>, key: (String, RewriteKind)) -> Result<Self, FetchError> {
        inner.admit_rewrite(&key)?;
        Ok(Self {
            inner: inner.clone(),
            key,
        })
    }
}

impl Drop for RewriteSlot {
    fn drop(&mut self) {
        if let Some(b) = self
            .inner
            .rewrite_buckets
            .lock()
            .expect("lock")
            .get_mut(&self.key)
        {
            b.running = b.running.saturating_sub(1);
        }
    }
}

/// Removes an in-flight entry when its last waiter is done.
struct FlightGuard<'a> {
    inner: &'a Inner,
    key: &'a CacheKey,
    cell: Arc<Flight>,
}

impl Drop for FlightGuard<'_> {
    fn drop(&mut self) {
        let mut inflight = self.inner.inflight.lock().expect("lock");
        // The map and this guard hold the cell; more holders are other waiters still running.
        if inflight
            .get(self.key)
            .is_some_and(|c| Arc::ptr_eq(c, &self.cell))
            && (self.cell.cell.initialized() || Arc::strong_count(&self.cell) <= 2)
        {
            inflight.remove(self.key);
        }
    }
}

/// A slot of a client's concurrent fetches, given back when dropped.
struct Admission<'a> {
    inner: &'a Inner,
    client: &'a str,
}

impl Drop for Admission<'_> {
    fn drop(&mut self) {
        self.inner.release(self.client);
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
mod tests {

    /// Times far away (a provider's expiry, a long lifetime) do not overflow.
    #[test]
    fn far_times_do_not_overflow() {
        let far = SystemTime::UNIX_EPOCH + Duration::from_secs(u64::MAX / 4);
        assert!(to_instant(far) > Instant::now());
        assert!(later(Instant::now(), Duration::MAX) > Instant::now());
    }
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_trait::async_trait;

    use super::*;
    use crate::CacheHint;

    /// Counts calls and answers according to the reference.
    struct Fake {
        calls: AtomicUsize,
        per_request: bool,
        fail: Mutex<bool>,
        delay: Duration,
    }

    impl Fake {
        fn new(per_request: bool) -> Arc<Self> {
            Arc::new(Self {
                calls: AtomicUsize::new(0),
                per_request,
                fail: Mutex::new(false),
                delay: Duration::ZERO,
            })
        }
    }

    #[async_trait]
    impl Provider for Fake {
        async fn resolve(
            &self,
            request: &ResolveRequest,
        ) -> Result<(Answer, CacheHint), FetchError> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            if *self.fail.lock().unwrap() {
                return Err(FetchError::Failed("down".into()));
            }
            match request.reference.as_str() {
                "missing" => Err(FetchError::NotFound),
                "none" => Ok((Answer::NoValue("nothing".into()), CacheHint::default())),
                "short" => {
                    let mut v = Value::single(format!("v{n}").into_bytes());
                    v.expires_at = Some(SystemTime::now() + Duration::from_secs(90));
                    Ok((Answer::Value(v), CacheHint::default()))
                }
                "expired" => {
                    let mut v = Value::single(b"old".to_vec());
                    v.expires_at = Some(SystemTime::now() - Duration::from_secs(1));
                    Ok((Answer::Value(v), CacheHint::default()))
                }
                _ => Ok((
                    Answer::Value(Value::single(format!("v{n}").into_bytes())),
                    CacheHint::default(),
                )),
            }
        }

        fn per_request(&self) -> bool {
            self.per_request
        }

        async fn rewrite(&self, call: RewriteCall) -> Result<RewriteAnswer, FetchError> {
            Ok(RewriteAnswer {
                state: call.state,
                message: call.message,
            })
        }
    }

    fn req(reference: &str) -> ResolveRequest {
        ResolveRequest {
            secret: format!("s-{reference}"),
            reference: reference.into(),
            field: None,
            client: "c".into(),
            profile: "p".into(),
            ruleset: "r".into(),
            slot: "x".into(),
            keys: Default::default(),
            placeholders: Default::default(),
        }
    }

    fn value(f: &Fetched) -> String {
        match &f.outcome {
            Outcome::Value(v) => String::from_utf8(v.primary().unwrap().to_vec()).unwrap(),
            Outcome::NoValue(r) => format!("none:{r}"),
            Outcome::Respond(r) => format!("respond:{}", r.status),
        }
    }

    fn secrets(fake: &Arc<Fake>, settings: SourceSettings) -> Secrets {
        let s = Secrets::default();
        s.set_source("src", fake.clone(), settings);
        s
    }

    #[tokio::test(start_paused = true)]
    async fn caches_for_the_ttl() {
        let fake = Fake::new(false);
        let s = secrets(&fake, SourceSettings::default());
        let a = s.get("src", &req("k")).await.unwrap();
        assert!(!a.from_cache);
        let b = s.get("src", &req("k")).await.unwrap();
        assert!(b.from_cache);
        assert_eq!(value(&b), "v0");
        tokio::time::advance(Duration::from_secs(301)).await;
        assert_eq!(value(&s.get("src", &req("k")).await.unwrap()), "v1");
        s.refresh("s-k");
        assert_eq!(value(&s.get("src", &req("k")).await.unwrap()), "v2");
        assert_eq!(s.status()["s-k"].fetches, 3);
    }

    #[tokio::test(start_paused = true)]
    async fn zero_ttl_disables_the_cache() {
        let fake = Fake::new(false);
        let s = secrets(
            &fake,
            SourceSettings {
                ttl: Duration::ZERO,
                ..Default::default()
            },
        );
        s.get("src", &req("k")).await.unwrap();
        s.get("src", &req("k")).await.unwrap();
        assert_eq!(fake.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn caches_negative_answers_briefly() {
        let fake = Fake::new(false);
        let s = secrets(&fake, SourceSettings::default());
        assert_eq!(
            s.get("src", &req("missing")).await.unwrap_err(),
            FetchError::NotFound
        );
        assert_eq!(
            s.get("src", &req("missing")).await.unwrap_err(),
            FetchError::NotFound
        );
        assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            value(&s.get("src", &req("none")).await.unwrap()),
            "none:nothing"
        );
        tokio::time::advance(Duration::from_secs(11)).await;
        s.get("src", &req("missing")).await.unwrap_err();
        assert_eq!(fake.calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn coalesces_concurrent_fetches() {
        let fake = Arc::new(Fake {
            delay: Duration::from_millis(100),
            ..Arc::into_inner(Fake::new(false)).unwrap()
        });
        let s = secrets(&fake, SourceSettings::default());
        let r = req("k");
        let (a, b) = tokio::join!(s.get("src", &r), s.get("src", &r));
        assert_eq!(value(&a.unwrap()), "v0");
        assert_eq!(value(&b.unwrap()), "v0");
        assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn uses_stale_values_within_max_stale() {
        let fake = Fake::new(false);
        let s = secrets(
            &fake,
            SourceSettings {
                max_stale: Some(Duration::from_secs(60)),
                ..Default::default()
            },
        );
        s.get("src", &req("k")).await.unwrap();
        *fake.fail.lock().unwrap() = true;
        tokio::time::advance(Duration::from_secs(330)).await;
        let stale = s.get("src", &req("k")).await.unwrap();
        assert_eq!(value(&stale), "v0");
        tokio::time::advance(Duration::from_secs(60)).await;
        assert!(s.get("src", &req("k")).await.is_err());
        assert!(s.status()["s-k"].last_error.is_some());
    }

    /// A `max_stale` longer than an hour keeps the entry that long.
    #[tokio::test(start_paused = true)]
    async fn keeps_entries_for_long_max_stale() {
        let fake = Fake::new(false);
        let s = secrets(
            &fake,
            SourceSettings {
                max_stale: Some(Duration::from_secs(3 * 3600)),
                ..Default::default()
            },
        );
        s.get("src", &req("k")).await.unwrap();
        tokio::time::advance(Duration::from_secs(2 * 3600)).await;
        // Storing another value drops old entries.
        s.get("src", &req("other")).await.unwrap();
        *fake.fail.lock().unwrap() = true;
        assert_eq!(value(&s.get("src", &req("k")).await.unwrap()), "v0");
    }

    #[tokio::test(start_paused = true)]
    async fn respects_value_expiry() {
        let fake = Fake::new(false);
        let s = secrets(&fake, SourceSettings::default());
        s.get("src", &req("short")).await.unwrap();
        // Cached until 60 seconds before the expiry (90 seconds away).
        tokio::time::advance(Duration::from_secs(20)).await;
        assert!(s.get("src", &req("short")).await.unwrap().from_cache);
        tokio::time::advance(Duration::from_secs(15)).await;
        assert!(!s.get("src", &req("short")).await.unwrap().from_cache);
        assert!(s.get("src", &req("expired")).await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn per_request_sources_are_keyed_and_limited() {
        let fake = Fake::new(true);
        let s = Secrets::new(Limits {
            burst_per_client: 2.0,
            rate_per_client: 0.0,
            ..Default::default()
        });
        s.set_source("src", fake.clone(), SourceSettings::default());
        let mut a = req("k");
        a.keys.insert("app".into(), "12".into());
        let mut b = req("k");
        b.keys.insert("app".into(), "34".into());
        assert_eq!(value(&s.get("src", &a).await.unwrap()), "v0");
        assert_eq!(value(&s.get("src", &b).await.unwrap()), "v1");
        assert!(s.get("src", &a).await.unwrap().from_cache);
        let mut c = req("k");
        c.keys.insert("app".into(), "56".into());
        assert_eq!(s.get("src", &c).await.unwrap_err(), FetchError::RateLimited);
        s.drop_client("c");
        assert!(!s.get("src", &a).await.is_ok_and(|f| f.from_cache));
    }

    /// Fetches that are cancelled give their slot back.
    #[tokio::test(start_paused = true)]
    async fn cancelled_fetches_release_the_limit() {
        let fake = Arc::new(Fake {
            delay: Duration::from_secs(60),
            ..Arc::into_inner(Fake::new(true)).unwrap()
        });
        let s = Secrets::new(Limits {
            concurrency_per_client: 2,
            ..Default::default()
        });
        s.set_source("src", fake.clone(), SourceSettings::default());
        for i in 0..5 {
            let mut r = req("k");
            r.keys.insert("i".into(), i.to_string());
            // Dropped before the provider answers.
            let _ = tokio::time::timeout(Duration::from_millis(10), s.get("src", &r)).await;
        }
        let fast = Fake::new(true);
        s.set_source("src", fast, SourceSettings::default());
        assert!(s.get("src", &req("k")).await.is_ok());
    }

    /// Dropping one name of a shared reference drops what was fetched under it.
    #[tokio::test(start_paused = true)]
    async fn refresh_drops_aliases() {
        let fake = Fake::new(false);
        let s = secrets(&fake, SourceSettings::default());
        let mut a = req("k");
        a.secret = "a".into();
        let mut b = req("k");
        b.secret = "b".into();
        s.get("src", &a).await.unwrap();
        s.get("src", &b).await.unwrap();
        s.refresh("b");
        assert!(!s.get("src", &b).await.unwrap().from_cache);
        assert!(s.get("src", &a).await.unwrap().from_cache);
    }

    /// A fetch in flight while the value is dropped does not store the old value.
    #[tokio::test(start_paused = true)]
    async fn refresh_during_a_fetch_is_not_undone() {
        let fake = Arc::new(Fake {
            delay: Duration::from_secs(1),
            ..Arc::into_inner(Fake::new(false)).unwrap()
        });
        let s = secrets(&fake, SourceSettings::default());
        let r = req("k");
        let (first, _) = tokio::join!(s.get("src", &r), async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            s.refresh("s-k");
        });
        assert_eq!(value(&first.unwrap()), "v0");
        assert!(!s.get("src", &r).await.unwrap().from_cache);
    }

    /// Fetches whose callers all went away leave nothing behind.
    #[tokio::test(start_paused = true)]
    async fn abandoned_fetches_are_forgotten() {
        let fake = Arc::new(Fake {
            delay: Duration::from_secs(60),
            ..Arc::into_inner(Fake::new(true)).unwrap()
        });
        let s = secrets(&fake, SourceSettings::default());
        for i in 0..5 {
            let mut r = req("k");
            r.keys.insert("i".into(), i.to_string());
            let _ = tokio::time::timeout(Duration::from_millis(10), s.get("src", &r)).await;
        }
        assert!(s.inner.inflight.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn status_drops_are_rate_limited() {
        let fake = Fake::new(false);
        let s = secrets(&fake, SourceSettings::default());
        assert!(s.refresh_on_status("src", "s-k", "c"));
        assert!(!s.refresh_on_status("src", "s-k", "c"));
        // Not per client for a source whose values are not per request.
        assert!(!s.refresh_on_status("src", "s-k", "other"));
        tokio::time::advance(Duration::from_secs(31)).await;
        assert!(s.refresh_on_status("src", "s-k", "c"));
    }

    /// For per-request sources, a client's rejected value is dropped for that client only, and
    /// another client's drop is not held back by the interval.
    #[tokio::test(start_paused = true)]
    async fn status_drops_are_per_client_for_brokers() {
        let fake = Fake::new(true);
        let s = secrets(&fake, SourceSettings::default());
        let mut other = req("k");
        other.client = "d".into();
        s.get("src", &req("k")).await.unwrap();
        s.get("src", &other).await.unwrap();
        assert!(s.refresh_on_status("src", "s-k", "c"));
        assert!(!s.get("src", &req("k")).await.unwrap().from_cache);
        assert!(s.get("src", &other).await.unwrap().from_cache);
        assert!(s.refresh_on_status("src", "s-k", "d"));
        assert!(!s.get("src", &other).await.unwrap().from_cache);
    }

    /// A drop while a fetch is in flight: the fetch stores nothing, and callers after the drop
    /// do not join it.
    #[tokio::test(start_paused = true)]
    async fn drops_win_over_fetches_in_flight() {
        let fake = Arc::new(Fake {
            delay: Duration::from_secs(10),
            ..Arc::into_inner(Fake::new(true)).unwrap()
        });
        let s = secrets(
            &fake,
            SourceSettings {
                timeout: Duration::from_secs(60),
                ..Default::default()
            },
        );
        let early = tokio::spawn({
            let s = s.clone();
            async move { s.get("src", &req("k")).await }
        });
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        s.drop_target("src", "k", "c");
        let late = tokio::spawn({
            let s = s.clone();
            async move { s.get("src", &req("k")).await }
        });
        tokio::time::advance(Duration::from_secs(20)).await;
        let early = early.await.unwrap().unwrap();
        let late = late.await.unwrap().unwrap();
        assert_eq!(value(&early), "v0");
        // A second fetch, not the one that started before the drop.
        assert_eq!(value(&late), "v1");
        // Only the later answer was stored.
        assert_eq!(value(&s.get("src", &req("k")).await.unwrap()), "v1");
    }

    /// Exchanges of one target run one at a time; waiting is bounded; the guard drops the
    /// client's answers for the reference once the broker was called.
    #[tokio::test(start_paused = true)]
    async fn exchanges_are_serialized_per_target() {
        let fake = Fake::new(true);
        let s = Secrets::new(Limits {
            exchange_waiters: 1,
            ..Default::default()
        });
        s.set_source("src", fake.clone(), SourceSettings::default());
        let wait = Duration::from_secs(5);
        let mut held = s.lock_exchange("src", "k", "c", wait).await.unwrap();
        // Another target is independent.
        drop(s.lock_exchange("src", "k", "d", wait).await.unwrap());
        // One waiter at most; the waiter gives up after `wait`.
        let waiter = tokio::spawn({
            let s = s.clone();
            async move { s.lock_exchange("src", "k", "c", wait).await.map(|_| ()) }
        });
        tokio::task::yield_now().await;
        assert!(matches!(
            s.lock_exchange("src", "k", "c", wait).await,
            Err(FetchError::Busy)
        ));
        tokio::time::advance(Duration::from_secs(6)).await;
        assert!(matches!(waiter.await.unwrap(), Err(FetchError::Busy)));
        // A cached answer of the target is dropped when a guard that called the broker goes.
        s.get("src", &req("k")).await.unwrap();
        assert!(s.get("src", &req("k")).await.unwrap().from_cache);
        held.admit().unwrap();
        drop(held);
        assert!(!s.get("src", &req("k")).await.unwrap().from_cache);
        // Not when the broker was not called.
        drop(s.lock_exchange("src", "k", "c", wait).await.unwrap());
        assert!(s.get("src", &req("k")).await.unwrap().from_cache);
        // Dropping the client's state keeps a held lock.
        let held = s.lock_exchange("src", "k", "c", wait).await.unwrap();
        s.drop_client("c");
        assert!(matches!(
            s.lock_exchange("src", "k", "c", Duration::from_millis(10))
                .await,
            Err(FetchError::Busy)
        ));
        drop(held);
        s.drop_client("c");
        drop(s.lock_exchange("src", "k", "c", wait).await.unwrap());
    }

    /// A drop of another key does not keep a fetch in flight from being stored.
    #[tokio::test(start_paused = true)]
    async fn drops_of_other_keys_leave_fetches_alone() {
        let fake = Arc::new(Fake {
            delay: Duration::from_secs(10),
            ..Arc::into_inner(Fake::new(true)).unwrap()
        });
        let s = secrets(
            &fake,
            SourceSettings {
                timeout: Duration::from_secs(60),
                ..Default::default()
            },
        );
        let early = tokio::spawn({
            let s = s.clone();
            async move { s.get("src", &req("k")).await }
        });
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        s.drop_target("src", "other", "c");
        s.drop_target("src", "k", "someone-else");
        tokio::time::advance(Duration::from_secs(20)).await;
        assert_eq!(value(&early.await.unwrap().unwrap()), "v0");
        let again = s.get("src", &req("k")).await.unwrap();
        assert!(again.from_cache);
        assert_eq!(value(&again), "v0");
    }

    /// An exchange is admitted once for both steps; a refused one drops nothing.
    #[tokio::test(start_paused = true)]
    async fn exchanges_are_admitted_once() {
        let fake = Fake::new(true);
        let s = Secrets::new(Limits {
            exchange_burst: 1.0,
            exchange_rate: 0.001,
            ..Default::default()
        });
        s.set_source("src", fake.clone(), SourceSettings::default());
        let wait = Duration::from_secs(5);
        let call = || RewriteCall {
            reference: "k".into(),
            client: "c".into(),
            placeholders: Default::default(),
            rule: "token".into(),
            kind: RewriteKind::Exchange,
            state: Default::default(),
            message: crate::RewriteMessage::Response(HttpAnswer {
                status: 200,
                headers: vec![],
                body: vec![],
            }),
        };
        s.get("src", &req("k")).await.unwrap();
        let mut guard = s.lock_exchange("src", "k", "c", wait).await.unwrap();
        // Not admitted: no step.
        assert!(s.exchange_step(&guard, "src", call()).await.is_err());
        guard.admit().unwrap();
        // Both steps go through on one admission.
        s.exchange_step(&guard, "src", call()).await.unwrap();
        s.exchange_step(&guard, "src", call()).await.unwrap();
        drop(guard);
        assert!(!s.get("src", &req("k")).await.unwrap().from_cache);
        // The bucket is empty: refused, and the cached answer stays.
        let mut guard = s.lock_exchange("src", "k", "c", wait).await.unwrap();
        assert!(matches!(guard.admit(), Err(FetchError::RateLimited)));
        drop(guard);
        assert!(s.get("src", &req("k")).await.unwrap().from_cache);
    }

    /// A stale value is served when fetching fails, but not once it was dropped meanwhile.
    #[tokio::test(start_paused = true)]
    async fn dropped_values_are_not_served_stale() {
        let fake = Arc::new(Fake {
            delay: Duration::from_secs(10),
            ..Arc::into_inner(Fake::new(true)).unwrap()
        });
        let s = secrets(
            &fake,
            SourceSettings {
                ttl: Duration::from_secs(60),
                max_stale: Some(Duration::from_secs(3600)),
                timeout: Duration::from_secs(60),
                ..Default::default()
            },
        );
        let first = tokio::spawn({
            let s = s.clone();
            async move { s.get("src", &req("k")).await }
        });
        tokio::time::advance(Duration::from_secs(11)).await;
        first.await.unwrap().unwrap();
        tokio::time::advance(Duration::from_secs(120)).await;
        *fake.fail.lock().unwrap() = true;
        let fetch = |s: &Secrets| {
            let s = s.clone();
            tokio::spawn(async move { s.get("src", &req("k")).await })
        };
        // Not dropped: the stale value.
        let kept = fetch(&s);
        tokio::time::advance(Duration::from_secs(11)).await;
        assert_eq!(value(&kept.await.unwrap().unwrap()), "v0");
        // Dropped during the fetch: an error.
        let dropped = fetch(&s);
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        s.drop_target("src", "k", "c");
        tokio::time::advance(Duration::from_secs(10)).await;
        assert!(dropped.await.unwrap().is_err());
    }
}
