//! Broker rules: the request as it will be sent, with the real values of the rule's slots, goes
//! to the broker, which returns the request to send (only what the rule lets it change may
//! differ) or a response for the client.

use std::collections::BTreeMap;
use std::sync::Arc;

use kanata_policy::compile::CompiledBroker;
use kanata_policy::config::{BrokerBody, BrokerChange};
use kanata_policy::eval::BlockReason;
use kanata_secrets::{
    FetchError, HttpAnswer, HttpRequestMessage, Outcome, ResolveRequest, RewriteCall, RewriteKind,
    RewriteMessage, Value,
};
use zeroize::Zeroizing;

use crate::rewrite::{BROKER_DROPPED, Failure, HOP_BY_HOP};

use super::headers::upstream_host;
use super::{Planned, RequestBody, Written};

/// What the broker decided.
pub(super) enum Brokered {
    /// The request was changed in place (or left as it was).
    Send,
    /// Answer the client with this, sending nothing upstream.
    Answer(Arc<HttpAnswer>),
}

/// Headers a broker never sees nor sets: framing, routing and what only kanata writes.
fn kept_from_broker(name: &str) -> bool {
    HOP_BY_HOP.contains(&name)
        || BROKER_DROPPED.contains(&name)
        || name == crate::assertion::HEADER
        || name == crate::internal::CLIENT_HEADER
}

/// Hands the request to the broker of `broker` and applies what it returns.
pub(super) async fn run(
    app: &crate::state::App,
    broker: &CompiledBroker,
    p: &Planned,
    w: &mut Written,
) -> Result<Brokered, Failure> {
    let (body, omitted): (Vec<u8>, bool) = match (&w.body, &p.body) {
        (Some(changed), _) => (changed.clone(), false),
        (None, RequestBody::Read(crate::body::ReadBody::Complete(b, _))) => (b.to_vec(), false),
        (None, RequestBody::Read(crate::body::ReadBody::Empty)) => (Vec::new(), false),
        // A body that was not read: the broker is told so (`if-read`) and the body goes on as
        // the client sent it, or the request is refused.
        (None, RequestBody::Read(crate::body::ReadBody::TooLarge(..)) | RequestBody::Unread(_)) => {
            if broker.body != BrokerBody::IfRead {
                return Err(Failure {
                    reason: BlockReason::RewriteRequired,
                    status: 403,
                    error: "the body is too large or still streaming for the broker".into(),
                });
            }
            (Vec::new(), true)
        }
    };
    let values = match slot_values(app, broker, p).await? {
        Slots::Values(v) => v,
        Slots::Answer(answer) => return Ok(Brokered::Answer(answer)),
    };
    let authority = upstream_host(&p.host, p.port, true);
    let headers: Vec<(String, Vec<u8>)> = w
        .headers
        .iter()
        .filter(|(n, _)| !kept_from_broker(n))
        .cloned()
        .collect();
    let request = HttpRequestMessage {
        method: p.method.clone(),
        url: format!("https://{authority}{}", w.path_and_query),
        headers: headers.clone(),
        body: body.clone(),
        body_omitted: omitted,
    };
    let call = RewriteCall {
        reference: String::new(),
        client: p.client.clone(),
        placeholders: BTreeMap::new(),
        rule: broker.name.clone(),
        kind: RewriteKind::Transform,
        state: Zeroizing::new(Vec::new()),
        message: RewriteMessage::Request(request),
        values,
    };
    let answer = app
        .secrets
        .rewrite(&broker.source, call)
        .await
        .map_err(Failure::from_fetch)?;
    let rewritten = match answer.message {
        RewriteMessage::Response(response) => return Ok(Brokered::Answer(Arc::new(response))),
        RewriteMessage::Request(r) => r,
    };
    // Method, scheme, host, port and path never change.
    let base = format!("https://{authority}");
    let (path, query) = split(&w.path_and_query);
    let rest = rewritten
        .url
        .strip_prefix(&base)
        .filter(|rest| rest.starts_with('/'))
        .ok_or_else(|| {
            Failure::failed("the broker changed the scheme, host or port of the request")
        })?;
    let (new_path, new_query) = split(rest);
    if rewritten.method != p.method || new_path != path {
        return Err(Failure::failed(
            "the broker changed the method or path of the request",
        ));
    }
    if new_query != query && !broker.may(BrokerChange::Query) {
        return Err(Failure::failed(
            "the broker changed the query, which its rule does not let it",
        ));
    }
    if omitted && !rewritten.body.is_empty() {
        return Err(Failure::failed(
            "the broker returned a body for a request whose body it did not get",
        ));
    }
    if rewritten.body != body && !broker.may(BrokerChange::Body) {
        return Err(Failure::failed(
            "the broker changed the body, which its rule does not let it",
        ));
    }
    let encoded = w.headers.iter().any(|(n, _)| n == "content-encoding");
    if rewritten.body != body && encoded {
        return Err(Failure::failed("the broker changed an encoded body"));
    }
    let new_headers: Vec<(String, Vec<u8>)> = rewritten
        .headers
        .into_iter()
        .map(|(n, v)| (n.to_ascii_lowercase(), v))
        .filter(|(n, _)| !kept_from_broker(n))
        .collect();
    if !broker.may(BrokerChange::Headers) && sorted(&new_headers) != sorted(&headers) {
        return Err(Failure::failed(
            "the broker changed headers, which its rule does not let it",
        ));
    }
    // What the broker never sees goes on as it was (framing headers are kanata's).
    // An omitted body goes on as the client sent it, so its framing stays the client's too.
    let mut kept: Vec<(String, Vec<u8>)> = w
        .headers
        .iter()
        .filter(|(n, _)| {
            kept_from_broker(n)
                && (!BROKER_DROPPED.contains(&n.as_str())
                    || omitted && (n == "content-length" || n == "trailer"))
        })
        .cloned()
        .collect();
    if let Some(encoding) = w.headers.iter().find(|(n, _)| n == "content-encoding") {
        kept.push(encoding.clone());
    }
    kept.extend(new_headers);
    w.headers = kept;
    w.path_and_query = rest.to_string();
    // A whole body is sent with its length, as the broker saw it; an omitted one is left alone.
    if !omitted {
        w.body = Some(rewritten.body);
    }
    // A request that cannot be built from what the broker returned is the broker's failure.
    w.brokered = true;
    Ok(Brokered::Send)
}

/// The values of a broker rule's slots, or a source's answer for the client.
enum Slots {
    Values(BTreeMap<String, Arc<Value>>),
    Answer(Arc<HttpAnswer>),
}

/// The client's values of the broker's slots. A slot without a value is left out.
/// Fetched, audited and measured like injected values; a source's answer for the client wins.
async fn slot_values(
    app: &crate::state::App,
    broker: &CompiledBroker,
    p: &Planned,
) -> Result<Slots, Failure> {
    use crate::log::Audit;
    use crate::metrics::SecretFetch;
    let config = &p.snapshot.config;
    let mut values = BTreeMap::new();
    let started = std::time::Instant::now();
    for (slot, key, secret_name) in &broker.slots {
        let secret = &config.secrets[secret_name];
        let request = ResolveRequest {
            secret: secret_name.clone(),
            reference: secret.reference.clone(),
            field: secret.field.clone(),
            client: p.client.clone(),
            profile: p.effective.profile.clone(),
            ruleset: broker.ruleset.clone(),
            slot: slot.clone(),
            keys: BTreeMap::new(),
            placeholders: crate::rewrite::Owned::placeholders_of(
                &p.effective,
                key,
                &p.placeholders,
            ),
        };
        let result = app.secrets.get(&secret.source, &request).await;
        let (fetch, from_cache, error) = match &result {
            Ok(f) if f.from_cache => (SecretFetch::Cached, true, None),
            Ok(_) => (SecretFetch::Fetched, false, None),
            Err(e) => (SecretFetch::Failed, false, Some(e.to_string())),
        };
        app.metrics.secret(&secret.source, fetch, started.elapsed());
        app.logger.audit(Audit::Secret {
            client: p.client.clone(),
            secret: secret_name.clone(),
            source: secret.source.clone(),
            from_cache,
            error,
        });
        match result {
            Ok(fetched) => match fetched.outcome {
                Outcome::Value(v) => {
                    values.insert(slot.clone(), v);
                }
                Outcome::NoValue(_) => {}
                Outcome::Respond(answer) => return Ok(Slots::Answer(answer)),
            },
            Err(FetchError::RateLimited) => {
                return Err(Failure {
                    reason: BlockReason::RateLimited,
                    status: BlockReason::RateLimited.status(),
                    error: format!("{secret_name}: rate limited"),
                });
            }
            Err(error) => {
                return Err(Failure {
                    reason: BlockReason::SecretUnavailable,
                    status: BlockReason::SecretUnavailable.status(),
                    error: format!("{secret_name}: {error}"),
                });
            }
        }
    }
    Ok(Slots::Values(values))
}

fn split(path_and_query: &str) -> (&str, &str) {
    path_and_query
        .split_once('?')
        .unwrap_or((path_and_query, ""))
}

fn sorted(headers: &[(String, Vec<u8>)]) -> Vec<(String, Vec<u8>)> {
    let mut h = headers.to_vec();
    h.sort();
    h
}
