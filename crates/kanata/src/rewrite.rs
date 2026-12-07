//! Requests owned by rewrite rules: handed to the broker of the slot's secret (see
//! `docs/design/broker-v2.md`).
//!
//! A sign rule's request step gives the request to send; the handler then sends it and streams
//! the response as usual. An exchange runs in its own task, under the exchange lock of its
//! target: request step, upstream exchange (read whole), response step. It finishes even if the
//! client goes away, so that rotated tokens reach the broker, and its lock guard drops the
//! client's cached values for the reference however it ends.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use http::{HeaderName, HeaderValue, Request};
use http_body_util::BodyExt as _;
use kanata_policy::Effective;
use kanata_policy::eval::{BlockReason, Placeholder};
use kanata_secrets::{
    ExchangeGuard, FetchError, HttpAnswer, HttpRequestMessage, RewriteCall, RewriteKind,
    RewriteMessage,
};
use zeroize::Zeroizing;

use crate::body;
use crate::state::App;
use crate::upstream::{Pool, UpstreamError};

/// Hop-by-hop headers: never handed to the broker, never taken from it.
pub const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "transfer-encoding",
    "upgrade",
];

/// The headers a message's `Connection` header names, lowercased: they are hop-by-hop too
/// (RFC 9110 §7.6.1). Never `host` or `content-length`, which the proxy sets or frames itself.
pub fn connection_options<'a>(values: impl IntoIterator<Item = &'a [u8]>) -> Vec<String> {
    values
        .into_iter()
        .flat_map(|v| v.split(|b| *b == b','))
        .filter_map(|name| std::str::from_utf8(name.trim_ascii()).ok())
        .map(str::to_ascii_lowercase)
        .filter(|n| !n.is_empty() && n != "host" && n != "content-length")
        .collect()
}

/// Removes the hop-by-hop headers of a message, and the ones its `Connection` header names.
pub fn strip_hop_by_hop(headers: &mut http::HeaderMap) {
    let named = connection_options(
        headers
            .get_all(http::header::CONNECTION)
            .iter()
            .map(|v| v.as_bytes()),
    );
    for name in HOP_BY_HOP {
        headers.remove(*name);
    }
    for name in named {
        headers.remove(name.as_str());
    }
}

/// Headers dropped from a broker's answer: kanata frames the message itself.
pub const BROKER_DROPPED: &[&str] = &["host", "content-encoding", "content-length", "trailer"];

/// Why a rewrite did not produce a response.
#[derive(Debug)]
pub struct Failure {
    pub reason: BlockReason,
    pub status: u16,
    pub error: String,
}

impl Failure {
    pub fn failed(error: impl Into<String>) -> Self {
        Self {
            reason: BlockReason::RewriteFailed,
            status: 502,
            error: error.into(),
        }
    }

    pub fn from_fetch(error: FetchError) -> Self {
        match error {
            FetchError::Timeout => Self {
                reason: BlockReason::RewriteFailed,
                status: 504,
                error: "the broker did not answer in time".into(),
            },
            FetchError::RateLimited => Self {
                reason: BlockReason::RateLimited,
                status: BlockReason::RateLimited.status(),
                error: "rewrite limit reached".into(),
            },
            FetchError::Busy => Self {
                reason: BlockReason::RewriteBusy,
                status: BlockReason::RewriteBusy.status(),
                error: "too many exchanges waiting".into(),
            },
            other => Self::failed(format!("broker: {other}")),
        }
    }
}

/// What the broker gets of a request, and where it goes.
pub struct Owned {
    pub source: String,
    pub reference: String,
    pub client: String,
    pub rule: String,
    pub kind: RewriteKind,
    pub placeholders: BTreeMap<String, String>,
    pub host: String,
    pub allow_private: bool,
    pub method: String,
    pub path_and_query: String,
    pub headers: Vec<(String, Vec<u8>)>,
    pub body: Vec<u8>,
}

impl Owned {
    /// The client's placeholders of a slot in its current shape, by field (`value` for a slot
    /// without fields).
    pub fn placeholders_of(
        effective: &Effective,
        slot: &str,
        placeholders: &[Placeholder],
    ) -> BTreeMap<String, String> {
        placeholders
            .iter()
            .filter(|p| p.slot == slot && effective.is_current(p))
            .map(|p| {
                let field = if p.field.is_empty() {
                    "value"
                } else {
                    &p.field
                };
                (field.to_string(), p.value.clone())
            })
            .collect()
    }

    fn url(&self) -> String {
        format!("https://{}{}", self.host, self.path_and_query)
    }

    fn request_message(&self) -> HttpRequestMessage {
        HttpRequestMessage {
            method: self.method.clone(),
            url: self.url(),
            headers: self
                .headers
                .iter()
                .filter(|(n, _)| {
                    !HOP_BY_HOP.contains(&n.as_str())
                        && n != "host"
                        && n != crate::assertion::HEADER
                })
                .cloned()
                .collect(),
            body: self.body.clone(),
            body_omitted: false,
        }
    }

    fn call(&self, state: Zeroizing<Vec<u8>>, message: RewriteMessage) -> RewriteCall {
        RewriteCall {
            reference: self.reference.clone(),
            client: self.client.clone(),
            placeholders: self.placeholders.clone(),
            rule: self.rule.clone(),
            kind: self.kind,
            state,
            message,
            values: BTreeMap::new(),
        }
    }

    /// Checks the broker's request: same method, scheme, host and path; only the query may
    /// differ. Returns the path and query to send.
    fn check_request(&self, rewritten: &HttpRequestMessage) -> Result<String, Failure> {
        let base = |url: &str| url.split_once('?').map_or(url, |(b, _)| b).to_string();
        let original = self.url();
        if rewritten.method != self.method || base(&rewritten.url) != base(&original) {
            return Err(Failure::failed(
                "the broker changed the method, host or path of the request",
            ));
        }
        // Compared whole: a host with `?` in it would make the bases above shorter than this.
        let prefix = format!("https://{}", self.host);
        rewritten
            .url
            .strip_prefix(&prefix)
            .map(str::to_string)
            .ok_or_else(|| {
                Failure::failed("the broker changed the method, host or path of the request")
            })
    }
}

/// What a sign rule's request step decided.
pub enum Signed {
    /// Send this instead: path and query, headers (without framing), body.
    Send {
        path_and_query: String,
        headers: Vec<(String, Vec<u8>)>,
        body: Vec<u8>,
    },
    /// Answer the client with this, sending nothing upstream.
    Answer(HttpAnswer),
}

/// The request step of a sign rule.
pub async fn sign(app: &App, owned: &Owned) -> Result<Signed, Failure> {
    let call = owned.call(
        Zeroizing::new(Vec::new()),
        RewriteMessage::Request(owned.request_message()),
    );
    let answer = app
        .secrets
        .rewrite(&owned.source, call)
        .await
        .map_err(Failure::from_fetch)?;
    match answer.message {
        RewriteMessage::Response(response) => Ok(Signed::Answer(response)),
        RewriteMessage::Request(rewritten) => {
            let path_and_query = owned.check_request(&rewritten)?;
            let mut headers: Vec<(String, Vec<u8>)> = rewritten
                .headers
                .into_iter()
                .filter(|(n, _)| {
                    !HOP_BY_HOP.contains(&n.as_str()) && !BROKER_DROPPED.contains(&n.as_str())
                })
                .collect();
            // `te: trailers` is end-to-end in practice (gRPC needs it): the client's goes on.
            for (name, value) in &owned.headers {
                if name == "te" && value.trim_ascii().eq_ignore_ascii_case(b"trailers") {
                    headers.push((name.clone(), value.clone()));
                }
            }
            // An encoded body is the client's: it goes as it was, with its encoding.
            if let Some((_, encoding)) = owned.headers.iter().find(|(n, _)| n == "content-encoding")
            {
                if rewritten.body != owned.body {
                    return Err(Failure::failed("the broker changed an encoded body"));
                }
                headers.push(("content-encoding".into(), encoding.clone()));
            }
            // A WebSocket upgrade keeps its headers.
            for (name, value) in &owned.headers {
                if name == "upgrade" || name == "connection" {
                    headers.push((name.clone(), value.clone()));
                }
            }
            Ok(Signed::Send {
                path_and_query,
                headers,
                body: rewritten.body,
            })
        }
    }
}

/// Runs an exchange in its own task and waits for it. The lock guard goes with the task. When
/// the caller went away before the end (the client disconnected), `abandoned` gets the result
/// in the task, so that it is still recorded.
pub async fn exchange(
    app: Arc<App>,
    owned: Owned,
    guard: ExchangeGuard,
    abandoned: impl FnOnce(Result<HttpAnswer, Failure>) + Send + 'static,
) -> Result<HttpAnswer, Failure> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    app.rewrites.spawn({
        let app = app.clone();
        async move {
            let result = run_exchange(app, owned, guard).await;
            if let Err(result) = tx.send(result) {
                abandoned(result);
            }
        }
    });
    rx.await
        .unwrap_or_else(|_| Err(Failure::failed("the exchange task failed")))
}

async fn run_exchange(
    app: Arc<App>,
    owned: Owned,
    mut guard: ExchangeGuard,
) -> Result<HttpAnswer, Failure> {
    // Once for both steps: the response step, after the upstream may have rotated tokens, is
    // never refused by the limits.
    guard.admit().map_err(Failure::from_fetch)?;
    let answer = app
        .secrets
        .exchange_step(
            &guard,
            &owned.source,
            owned.call(
                Zeroizing::new(Vec::new()),
                RewriteMessage::Request(owned.request_message()),
            ),
        )
        .await
        .map_err(Failure::from_fetch)?;
    let (state, rewritten) = match answer.message {
        RewriteMessage::Response(response) => return Ok(response),
        RewriteMessage::Request(r) => (answer.state, r),
    };
    let path_and_query = owned.check_request(&rewritten)?;
    let limits = &app.settings.limits;
    let response = send_whole(
        &app,
        &owned,
        &path_and_query,
        &rewritten,
        limits.upstream_timeout.0,
        limits.body_scan,
    )
    .await?;
    let answer = app
        .secrets
        .exchange_step(
            &guard,
            &owned.source,
            owned.call(state, RewriteMessage::Response(response)),
        )
        .await
        .map_err(Failure::from_fetch)?;
    match answer.message {
        RewriteMessage::Response(response) => Ok(response),
        RewriteMessage::Request(_) => Err(Failure::failed(
            "the broker answered the response step with a request",
        )),
    }
    // The guard goes here: cached values are dropped, then the lock is released.
}

/// Sends an exchange's rewritten request and reads the whole response.
async fn send_whole(
    app: &App,
    owned: &Owned,
    path_and_query: &str,
    rewritten: &HttpRequestMessage,
    deadline: Duration,
    limit: usize,
) -> Result<HttpAnswer, Failure> {
    let mut builder = Request::builder()
        .method(owned.method.as_str())
        .uri(path_and_query);
    for (name, value) in &rewritten.headers {
        if HOP_BY_HOP.contains(&name.as_str())
            || BROKER_DROPPED.contains(&name.as_str())
            || name == "accept-encoding"
        {
            continue;
        }
        let (Ok(n), Ok(v)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_bytes(value),
        ) else {
            return Err(Failure::failed(
                "the broker answered with an invalid header",
            ));
        };
        builder = builder.header(n, v);
    }
    let request = builder
        .header(http::header::HOST, owned.host.as_str())
        .header(http::header::ACCEPT_ENCODING, "identity")
        .header(http::header::CONTENT_LENGTH, rewritten.body.len())
        .body(body::full(rewritten.body.clone()))
        .map_err(|e| Failure::failed(format!("invalid request: {e}")))?;
    let exchange = async {
        // A connection of its own: the exchange outlives the client's connection.
        let response = Pool::default()
            .send(
                &app.upstream,
                &owned.host,
                443,
                true,
                owned.allow_private,
                false,
                request,
            )
            .await
            .map_err(|e| match e {
                UpstreamError::Private(ip) => Failure {
                    reason: BlockReason::PrivateAddress,
                    status: BlockReason::PrivateAddress.status(),
                    error: format!("{} resolves to {ip}", owned.host),
                },
                other => Failure::failed(format!("upstream: {other}")),
            })?;
        let status = response.status().as_u16();
        if !(200..=599).contains(&status) {
            return Err(Failure::failed(format!(
                "the upstream answered with status {status}"
            )));
        }
        let encoded = response
            .headers()
            .get_all(http::header::CONTENT_ENCODING)
            .iter()
            .flat_map(|v| v.as_bytes().split(|b| *b == b','))
            .any(|v| {
                !v.trim_ascii().is_empty() && !v.trim_ascii().eq_ignore_ascii_case(b"identity")
            });
        if encoded {
            return Err(Failure::failed(
                "the upstream answered with a compressed body",
            ));
        }
        let headers: Vec<(String, Vec<u8>)> = response
            .headers()
            .iter()
            .filter(|(n, _)| !HOP_BY_HOP.contains(&n.as_str()))
            .map(|(n, v)| (n.as_str().to_string(), v.as_bytes().to_vec()))
            .collect();
        let collected = http_body_util::Limited::new(response.into_body(), limit)
            .collect()
            .await
            .map_err(|e| Failure::failed(format!("upstream body: {e}")))?;
        Ok(HttpAnswer {
            status,
            headers,
            body: collected.to_bytes().to_vec(),
        })
    };
    tokio::time::timeout(deadline, exchange)
        .await
        .unwrap_or_else(|_| {
            Err(Failure {
                reason: BlockReason::RewriteFailed,
                status: 504,
                error: "the upstream did not answer in time".into(),
            })
        })
}

#[cfg(test)]
mod hop_by_hop_tests {
    use super::*;

    #[test]
    fn strips_hop_by_hop_and_named_headers() {
        let mut headers = http::HeaderMap::new();
        headers.append("connection", "keep-alive, X-Secret".parse().unwrap());
        headers.append("connection", "x-other".parse().unwrap());
        for name in [
            "x-secret",
            "x-other",
            "keep-alive",
            "proxy-authenticate",
            "content-length",
        ] {
            headers.insert(name, "1".parse().unwrap());
        }
        headers.insert("content-type", "text/plain".parse().unwrap());
        strip_hop_by_hop(&mut headers);
        let mut left: Vec<_> = headers.keys().map(|n| n.as_str()).collect();
        left.sort();
        assert_eq!(left, ["content-length", "content-type"]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owned(host: &str, path_and_query: &str) -> Owned {
        Owned {
            source: "b".into(),
            reference: "r".into(),
            client: "c".into(),
            rule: "rule".into(),
            kind: RewriteKind::Sign,
            placeholders: BTreeMap::new(),
            host: host.into(),
            allow_private: false,
            method: "GET".into(),
            path_and_query: path_and_query.into(),
            headers: vec![],
            body: vec![],
        }
    }

    fn rewritten(url: &str) -> HttpRequestMessage {
        HttpRequestMessage {
            method: "GET".into(),
            url: url.into(),
            headers: vec![],
            body: vec![],
            body_omitted: false,
        }
    }

    /// Only the query may change; a short URL is refused, not cut out of bounds.
    #[test]
    fn checks_the_brokers_request() {
        let o = owned("api.example", "/x?a=1");
        assert_eq!(
            o.check_request(&rewritten("https://api.example/x?a=2"))
                .ok()
                .as_deref(),
            Some("/x?a=2")
        );
        assert!(
            o.check_request(&rewritten("https://api.example/y"))
                .is_err()
        );
        // The part before `?` is the same, but the URL is shorter than the host.
        let o = owned("a?b.example", "/x");
        assert!(o.check_request(&rewritten("https://a?z")).is_err());
    }
}
