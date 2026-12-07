//! Body helpers.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use bytes::Bytes;
use http_body_util::{BodyExt as _, Empty, Full};
use hyper::body::{Body as _, Frame, Incoming, SizeHint};

use crate::log::{Logger, RequestPhase, RequestRecord};
use crate::upstream::{Body, BoxError};

pub fn full(bytes: impl Into<Bytes>) -> Body {
    Full::new(bytes.into()).map_err(|e| match e {}).boxed()
}

pub fn empty() -> Body {
    Empty::new().map_err(|e| match e {}).boxed()
}

pub fn incoming(body: Incoming) -> Body {
    body.map_err(|e| Box::new(e) as BoxError).boxed()
}

pub fn json(status: u16, value: &serde_json::Value) -> http::Response<Body> {
    http::Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(full(value.to_string()))
        .expect("response")
}

/// A request body read for inspection.
pub enum ReadBody {
    Empty,
    /// The whole body and its trailers.
    Complete(Bytes, Option<http::HeaderMap>),
    /// Larger than the limit, or still streaming: what was read, and the rest.
    TooLarge(Vec<Bytes>, Incoming),
}

/// Why a body could not be read.
#[derive(Debug, thiserror::Error)]
pub enum ReadError {
    #[error("{0}")]
    Body(#[from] hyper::Error),
    /// A body with a length stopped arriving before its end.
    #[error("the body stopped arriving before its end")]
    Stalled,
}

/// Reads a body up to `limit` bytes (including bodies of unknown size).
///
/// A body of unknown length that stops arriving for `idle` while not finished (a streaming
/// request, where the client waits for the response before sending more) is not inspected
/// either: what was read and the rest are forwarded as is. A body with a length is read to its
/// end, and fails when nothing arrives for `stall`. A body whose length is over the limit is
/// not read, except its first `prefix` bytes (or a little more), to be logged.
pub async fn read_limited(
    mut body: Incoming,
    limit: usize,
    prefix: usize,
    idle: std::time::Duration,
    stall: std::time::Duration,
) -> Result<ReadBody, ReadError> {
    if body.is_end_stream() {
        return Ok(ReadBody::Empty);
    }
    if let Some(len) = body.size_hint().exact()
        && len as usize > limit
    {
        let mut chunks = Vec::new();
        let mut total = 0;
        while total < prefix {
            let next = tokio::time::timeout(stall, body.frame())
                .await
                .map_err(|_| ReadError::Stalled)?;
            let Some(frame) = next else { break };
            if let Ok(data) = frame?.into_data() {
                total += data.len();
                chunks.push(data);
            }
        }
        return Ok(ReadBody::TooLarge(chunks, body));
    }
    let mut chunks: Vec<Bytes> = Vec::new();
    let mut total = 0;
    let mut trailers = None;
    // Only bodies of unknown length can be streams; a body with a length is read to its end.
    let streaming = body.size_hint().exact().is_none();
    loop {
        let next = if streaming {
            match tokio::time::timeout(idle, body.frame()).await {
                Ok(next) => next,
                Err(_) => return Ok(ReadBody::TooLarge(chunks, body)),
            }
        } else {
            tokio::time::timeout(stall, body.frame())
                .await
                .map_err(|_| ReadError::Stalled)?
        };
        let Some(frame) = next else { break };
        match frame?.into_data() {
            Ok(data) => {
                total += data.len();
                chunks.push(data);
                if total > limit {
                    return Ok(ReadBody::TooLarge(chunks, body));
                }
            }
            Err(frame) => {
                if let Ok(t) = frame.into_trailers() {
                    trailers = Some(t);
                }
            }
        }
    }
    if total == 0 && trailers.is_none() {
        return Ok(ReadBody::Empty);
    }
    let mut all = Vec::with_capacity(total);
    for c in chunks {
        all.extend_from_slice(&c);
    }
    Ok(ReadBody::Complete(Bytes::from(all), trailers))
}

/// Sends on `tx` once the body has been read to its end (or dropped).
pub fn notify_on_end(inner: Body, tx: tokio::sync::oneshot::Sender<()>) -> Body {
    struct Notify {
        inner: Body,
        tx: Option<tokio::sync::oneshot::Sender<()>>,
    }
    impl hyper::body::Body for Notify {
        type Data = Bytes;
        type Error = BoxError;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
            let polled = Pin::new(&mut self.inner).poll_frame(cx);
            if (matches!(polled, Poll::Ready(None) | Poll::Ready(Some(Err(_))))
                || self.inner.is_end_stream())
                && let Some(tx) = self.tx.take()
            {
                let _ = tx.send(());
            }
            polled
        }
        fn is_end_stream(&self) -> bool {
            self.inner.is_end_stream()
        }
        fn size_hint(&self) -> SizeHint {
            self.inner.size_hint()
        }
    }
    impl Drop for Notify {
        fn drop(&mut self) {
            if let Some(tx) = self.tx.take() {
                let _ = tx.send(());
            }
        }
    }
    Notify {
        inner,
        tx: Some(tx),
    }
    .boxed()
}

/// Keeps `value` until the body has been read to its end (or dropped), then drops it.
pub fn holding<T: Send + Sync + Unpin + 'static>(inner: Body, value: T) -> Body {
    struct Holding<T> {
        inner: Body,
        value: Option<T>,
    }
    impl<T: Unpin> hyper::body::Body for Holding<T> {
        type Data = Bytes;
        type Error = BoxError;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
            let polled = Pin::new(&mut self.inner).poll_frame(cx);
            if matches!(polled, Poll::Ready(None) | Poll::Ready(Some(Err(_)))) {
                self.value = None;
            }
            polled
        }
        fn is_end_stream(&self) -> bool {
            self.inner.is_end_stream()
        }
        fn size_hint(&self) -> SizeHint {
            self.inner.size_hint()
        }
    }
    Holding {
        inner,
        value: Some(value),
    }
    .boxed()
}

/// A complete body with its trailers, if any.
pub fn with_trailers(bytes: Bytes, trailers: Option<http::HeaderMap>) -> Body {
    match trailers {
        None => full(bytes),
        Some(t) => {
            let frames = [
                Ok::<_, BoxError>(Frame::data(bytes)),
                Ok(Frame::trailers(t)),
            ];
            http_body_util::StreamBody::new(futures_util::stream::iter(frames)).boxed()
        }
    }
}

/// The chunks already read, then the rest of the body.
pub fn prefixed(prefix: Vec<Bytes>, rest: Incoming) -> Body {
    let head = futures_util::stream::iter(
        prefix
            .into_iter()
            .map(|b| Ok::<_, BoxError>(Frame::data(b))),
    );
    let tail = http_body_util::BodyStream::new(rest.map_err(|e| Box::new(e) as BoxError));
    let stream = futures_util::StreamExt::chain(head, tail);
    http_body_util::StreamBody::new(stream).boxed()
}

/// A response body that records `finished` when it ends (or is dropped).
pub struct Logged {
    inner: Incoming,
    bytes: u64,
    record: Option<RequestRecord>,
    logger: Arc<Logger>,
    started: Instant,
}

impl Logged {
    pub fn wrap(
        inner: Incoming,
        logger: Arc<Logger>,
        record: RequestRecord,
        started: Instant,
    ) -> Body {
        Self {
            inner,
            bytes: 0,
            record: Some(record),
            logger,
            started,
        }
        .boxed()
    }

    fn finish(&mut self, error: Option<String>) {
        if let Some(mut record) = self.record.take() {
            record.phase = RequestPhase::Finished;
            record.response_bytes = Some(self.bytes);
            record.duration_ms = Some(self.started.elapsed().as_millis() as u64);
            if error.is_some() {
                record.error = error;
            }
            self.logger.request(record);
        }
    }
}

impl hyper::body::Body for Logged {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(d) = frame.data_ref() {
                    self.bytes += d.len() as u64;
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(e))) => {
                self.finish(Some(e.to_string()));
                Poll::Ready(Some(Err(Box::new(e))))
            }
            Poll::Ready(None) => {
                self.finish(None);
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for Logged {
    fn drop(&mut self) {
        if self.record.is_some() {
            // The server may stop polling once the body reports its end.
            let error = (!self.inner.is_end_stream()).then(|| "the client went away".to_string());
            self.finish(error);
        }
    }
}
