//! Serving HTTP on a downstream connection (decrypted or plain), until it ends, idles out or a
//! configuration change closes it.

use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context as _, Result};
use bytes::Bytes;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::TcpStream;

use super::{ConnCtx, Prefixed};
use kanata_policy::eval::OpenConnection;

/// Serves HTTP over `stream`, whose first bytes were already read into `buf`.
pub(super) async fn serve_http(ctx: Arc<ConnCtx>, stream: TcpStream, buf: Vec<u8>) -> Result<()> {
    let app = ctx.app.clone();
    let timeout = app.settings.limits.handshake_timeout.0;
    let is_tls = ctx.tls;
    let guard = app
        .conns
        .register(ctx.client.clone(), ctx.source, OpenConnection::Http);
    // Accepted while the configuration was not usable, and it recovered before the connection
    // was registered: the recovery could not close it, so it is closed here.
    if ctx.outage.is_some_and(|r| r != app.recoveries()) {
        return Ok(());
    }
    let io = Prefixed::new(Bytes::from(buf), stream);
    let activity = Arc::new(Activity::new());
    let service = {
        let ctx = ctx.clone();
        let activity = activity.clone();
        hyper::service::service_fn(move |req| {
            let ctx = ctx.clone();
            // In flight from the request until its response body ends.
            let active = Active::start(activity.clone());
            async move {
                let response = crate::handler::handle(ctx, req).await;
                Ok::<_, std::convert::Infallible>(response.map(|b| crate::body::holding(b, active)))
            }
        })
    };
    let idle = app.settings.limits.idle_timeout.0;
    // Serves a connection until it ends or is cancelled. A connection with no request in flight
    // for `idle` is shut down gracefully: HTTP/1 has its own deadline for the next request head,
    // but an HTTP/2 connection answering keep-alive pings would otherwise stay open forever.
    macro_rules! serve {
        ($conn:expr) => {{
            let mut conn = std::pin::pin!($conn);
            let mut closing = false;
            loop {
                tokio::select! {
                    r = conn.as_mut() => break r.map_err(|e| anyhow::anyhow!("{e}"))?,
                    _ = guard.cancel.cancelled() => break,
                    _ = activity.idle_for(idle), if !closing => {
                        conn.as_mut().graceful_shutdown();
                        closing = true;
                    }
                }
            }
        }};
    }
    let mut builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
    // A request head must arrive in time. hyper starts this deadline as soon as a kept-alive
    // connection waits for its next request, so it also closes idle connections.
    builder
        .http1()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(app.settings.limits.idle_timeout.0);
    builder
        .http2()
        .timer(hyper_util::rt::TokioTimer::new())
        .keep_alive_interval(Some(std::time::Duration::from_secs(30)))
        .keep_alive_timeout(timeout);
    if is_tls {
        let tls = tokio::time::timeout(
            timeout,
            tokio_rustls::TlsAcceptor::from(app.tls_server_config()).accept(io),
        )
        .await
        .context("TLS handshake timed out")?
        .context("TLS handshake")?;
        let conn = builder.serve_connection_with_upgrades(TokioIo::new(tls), service);
        serve!(conn);
    } else {
        let conn = builder.serve_connection_with_upgrades(TokioIo::new(io), service);
        serve!(conn);
    }
    Ok(())
}

/// Requests in flight on a connection, and when the last one ended.
struct Activity {
    in_flight: std::sync::atomic::AtomicUsize,
    last: std::sync::Mutex<Instant>,
    changed: tokio::sync::Notify,
}

impl Activity {
    fn new() -> Self {
        Self {
            in_flight: std::sync::atomic::AtomicUsize::new(0),
            last: std::sync::Mutex::new(Instant::now()),
            changed: tokio::sync::Notify::new(),
        }
    }

    /// Returns once no request has been in flight for `idle`.
    async fn idle_for(&self, idle: std::time::Duration) {
        loop {
            let changed = self.changed.notified();
            let mut changed = std::pin::pin!(changed);
            changed.as_mut().enable();
            if self.in_flight.load(std::sync::atomic::Ordering::SeqCst) > 0 {
                changed.await;
                continue;
            }
            let since = self.last.lock().expect("lock").elapsed();
            if since >= idle {
                return;
            }
            tokio::select! {
                _ = tokio::time::sleep(idle - since) => {}
                _ = changed => {}
            }
        }
    }
}

/// One request in flight; ends when dropped.
struct Active(Arc<Activity>);

impl Active {
    fn start(activity: Arc<Activity>) -> Self {
        activity
            .in_flight
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        activity.changed.notify_waiters();
        Self(activity)
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        *self.0.last.lock().expect("lock") = Instant::now();
        self.0
            .in_flight
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        self.0.changed.notify_waiters();
    }
}
