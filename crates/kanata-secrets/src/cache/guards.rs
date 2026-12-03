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
    pub(super) slot: Option<Slot>,
    pub(super) _held: tokio::sync::OwnedMutexGuard<()>,
}

impl ExchangeGuard {
    /// Admits the exchange within the client's exchange limits, once for both steps. From
    /// then on stored values may change. A refused exchange drops nothing.
    pub fn admit(&mut self) -> Result<(), FetchError> {
        if self.slot.is_none() {
            self.slot = Some(Inner::admit(
                &self.secrets.inner,
                (self.target.2.clone(), Some(RewriteKind::Exchange)),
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

/// A fetch or rewrite in progress, counted against the client's limit until dropped
/// (however it ended, including cancellation).
pub(super) struct Slot {
    pub(super) inner: Arc<Inner>,
    pub(super) key: LimitKey,
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.inner.release(&self.key);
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
