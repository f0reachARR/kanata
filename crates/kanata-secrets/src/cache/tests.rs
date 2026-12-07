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
    async fn resolve(&self, request: &ResolveRequest) -> Result<(Answer, CacheHint), FetchError> {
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
        client: "c".into(),
        profile: "p".into(),
        ruleset: "r".into(),
        slot: "x".into(),
        ..Default::default()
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
        values: Default::default(),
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

/// A value that expires while fetching its replacement fails is not served stale.
#[tokio::test(start_paused = true)]
async fn values_expired_while_fetching_are_not_served_stale() {
    let fake = Arc::new(Fake {
        delay: Duration::from_secs(20),
        ..Arc::into_inner(Fake::new(false)).unwrap()
    });
    let s = secrets(
        &fake,
        SourceSettings {
            max_stale: Some(Duration::from_secs(3600)),
            timeout: Duration::from_secs(60),
            ..Default::default()
        },
    );
    let fetch = |s: &Secrets| {
        let s = s.clone();
        tokio::spawn(async move { s.get("src", &req("short")).await })
    };
    // Stored after 20 seconds, expiring 90 seconds after it was made.
    let first = fetch(&s);
    tokio::time::advance(Duration::from_secs(21)).await;
    first.await.unwrap().unwrap();
    *fake.fail.lock().unwrap() = true;
    // Still before the expiry when asked, after it when the fetch fails.
    tokio::time::advance(Duration::from_secs(70)).await;
    let late = fetch(&s);
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(21)).await;
    assert!(late.await.unwrap().is_err());
}
