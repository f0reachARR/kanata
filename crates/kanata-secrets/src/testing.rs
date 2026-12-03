//! Helpers shared by the tests of providers.

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;

use bytes::Bytes;
use http_body_util::Full;
use hyper_util::rt::TokioIo;

use crate::ResolveRequest;

/// A request for `reference` from client `c`.
pub(crate) fn request(reference: &str) -> ResolveRequest {
    ResolveRequest {
        secret: "s".into(),
        reference: reference.into(),
        client: "c".into(),
        profile: "p".into(),
        ruleset: "r".into(),
        slot: "x".into(),
        ..Default::default()
    }
}

/// Serves HTTP/1 with `handle` on a loopback port, for the rest of the test.
pub(crate) async fn serve_http<F, Fut>(handle: F) -> SocketAddr
where
    F: Fn(hyper::Request<hyper::body::Incoming>) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = Result<hyper::Response<Full<Bytes>>, Infallible>> + Send + 'static,
{
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(hyper::server::conn::http1::Builder::new().serve_connection(
                TokioIo::new(stream),
                hyper::service::service_fn(handle.clone()),
            ));
        }
    });
    addr
}
