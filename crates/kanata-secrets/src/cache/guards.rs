//! Locks and admissions held for the length of a fetch or rewrite, released when dropped.

use super::*;

/// The exchange lock of one (source, ref, client).
#[derive(Default)]
pub(super) struct TargetLock {
    pub(super) mutex: Arc<tokio::sync::Mutex<()>>,
    pub(super) waiters: std::sync::atomic::AtomicUsize,
}

/// Counts a request waiting for an exchange lock while it waits.
pub(super) struct Waiter<'a>(pub(super) &'a std::sync::atomic::AtomicUsize);

impl Drop for Waiter<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Holds the exchange lock of a target. When it goes (however the exchange ended, including
/// cancellation), the client's cached answers for the reference are dropped if the exchange was
/// admitted (the broker may have been called), then its rewrite slot and the lock are released.
pub struct ExchangeGuard {
    pub(super) secrets: Secrets,
    pub(super) target: (String, String, String),
    pub(super) slot: Option<RewriteSlot>,
    pub(super) _held: tokio::sync::OwnedMutexGuard<()>,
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
pub(super) struct RewriteSlot {
    inner: Arc<Inner>,
    key: (String, RewriteKind),
}

impl RewriteSlot {
    pub(super) fn admit(
        inner: &Arc<Inner>,
        key: (String, RewriteKind),
    ) -> Result<Self, FetchError> {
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
pub(super) struct FlightGuard<'a> {
    pub(super) inner: &'a Inner,
    pub(super) key: &'a CacheKey,
    pub(super) cell: Arc<Flight>,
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
pub(super) struct Admission<'a> {
    pub(super) inner: &'a Inner,
    pub(super) client: &'a str,
}

impl Drop for Admission<'_> {
    fn drop(&mut self) {
        self.inner.release(self.client);
    }
}
