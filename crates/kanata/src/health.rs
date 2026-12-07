//! `/healthz`, `/readyz` and `/metrics` over plain HTTP.

use std::sync::Arc;

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;

use crate::state::App;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/healthz", get(|| async { "ok\n" }))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
}

/// Ready when the configuration is usable and the listeners are up. Secret sources being down does
/// not make the proxy unready (requests that need no secret still work).
pub async fn readyz(State(app): State<Arc<App>>) -> (StatusCode, &'static str) {
    if app.is_ready() {
        (StatusCode::OK, "ready\n")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "not ready\n")
    }
}

pub async fn metrics(State(app): State<Arc<App>>) -> String {
    let snapshot = app.snapshot();
    let mut out = app
        .metrics
        .render(snapshot.clients.len(), &app.conns.count_by_kind());
    app.logger.render_otlp(&mut out);
    out
}

pub async fn serve(app: Arc<App>, listener: tokio::net::TcpListener) {
    if let Err(error) = axum::serve(listener, routes().with_state(app)).await {
        tracing::error!("the health server stopped: {error}");
    }
}
