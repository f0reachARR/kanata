//! The responses that end a request without the upstream's, and the request record they log.

use std::time::Instant;

use bytes::Bytes;
use http::{HeaderName, HeaderValue, Response};
use kanata_policy::eval::{BlockReason, Blocked};
use kanata_secrets::HttpAnswer;

use crate::body;
use crate::log::{Decision, RequestPhase, RequestRecord};
use crate::metrics::RequestReason;
use crate::proxy::ConnCtx;
use crate::rewrite::{self, BROKER_DROPPED, HOP_BY_HOP};
use crate::upstream::Body;

/// A response made from a broker's answer. Hop-by-hop and framing headers are kanata's; a
/// response to `HEAD`, or with status 204 or 304, has no body.
pub fn broker_response(answer: &HttpAnswer, head_only: bool) -> Response<Body> {
    let mut builder = Response::builder().status(answer.status);
    for (name, value) in &answer.headers {
        let lower = name.as_str();
        if HOP_BY_HOP.contains(&lower) || BROKER_DROPPED.contains(&lower) {
            continue;
        }
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_bytes(value),
        ) {
            builder = builder.header(name, value);
        }
    }
    let empty = head_only || matches!(answer.status, 204 | 304);
    builder
        .body(if empty {
            body::empty()
        } else {
            body::full(answer.body.clone())
        })
        .expect("checked by the provider")
}

/// Answers the client with the broker's response to an owned request.
pub(super) fn rewritten(
    ctx: &ConnCtx,
    mut record: RequestRecord,
    answer: &HttpAnswer,
    head_only: bool,
    started: Instant,
) -> Response<Body> {
    record.phase = RequestPhase::Finished;
    record.status = Some(answer.status);
    record.duration_ms = Some(started.elapsed().as_millis() as u64);
    ctx.app.metrics.request(Decision::Rewritten, None);
    ctx.app.logger.request(record);
    broker_response(answer, head_only)
}

/// Answers an owned request whose rewrite failed. The broker's message is logged only.
pub(super) fn rewrite_failed(
    ctx: &ConnCtx,
    mut record: RequestRecord,
    failure: rewrite::Failure,
    started: Instant,
) -> Response<Body> {
    record.error = Some(failure.error);
    let rule = record.rule.clone();
    refuse_with_status(
        ctx,
        record,
        Blocked {
            reason: failure.reason,
            rule,
        },
        None,
        started,
        failure.status,
    )
}

/// Answers the client with a source's response instead of sending the request.
pub(super) fn answered(
    ctx: &ConnCtx,
    mut record: RequestRecord,
    answer: &HttpAnswer,
    head_only: bool,
    started: Instant,
) -> Response<Body> {
    record.phase = RequestPhase::Finished;
    record.decision = Decision::Answered;
    record.status = Some(answer.status);
    record.duration_ms = Some(started.elapsed().as_millis() as u64);
    ctx.app.metrics.request(Decision::Answered, None);
    ctx.app.logger.request(record);
    broker_response(answer, head_only)
}

/// Answers a request with an allow rule's fixed response; nothing is sent upstream.
pub(super) fn responded(
    ctx: &ConnCtx,
    mut record: RequestRecord,
    respond: &kanata_policy::config::Respond,
    head_only: bool,
    started: Instant,
) -> Response<Body> {
    record.phase = RequestPhase::Finished;
    record.decision = Decision::Responded;
    record.status = Some(respond.status);
    record.duration_ms = Some(started.elapsed().as_millis() as u64);
    ctx.app.metrics.request(Decision::Responded, None);
    ctx.app.logger.request(record);
    let mut builder = Response::builder().status(respond.status);
    for (name, value) in &respond.headers {
        // Validated: a token and visible ASCII.
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            builder = builder.header(name, value);
        }
    }
    let empty = head_only || matches!(respond.status, 204 | 304);
    builder
        .body(if empty {
            body::empty()
        } else {
            body::full(respond.body.clone().into_bytes())
        })
        .expect("validated status and headers")
}

/// Answers a refused request with its reason.
pub(super) fn refuse(
    ctx: &ConnCtx,
    record: RequestRecord,
    blocked: Blocked,
    hint: Option<&str>,
    started: Instant,
) -> Response<Body> {
    let status = blocked.reason.status();
    refuse_with_status(ctx, record, blocked, hint, started, status)
}

/// [`refuse`] with a status other than the reason's own.
pub(super) fn refuse_with_status(
    ctx: &ConnCtx,
    mut record: RequestRecord,
    blocked: Blocked,
    hint: Option<&str>,
    started: Instant,
    status: u16,
) -> Response<Body> {
    let app = &ctx.app;
    record.phase = RequestPhase::Blocked;
    record.decision = Decision::Blocked;
    record.reason = Some(blocked.reason);
    if blocked.rule.is_some() {
        record.rule = blocked.rule.clone();
    }
    record.status = Some(status);
    record.duration_ms = Some(started.elapsed().as_millis() as u64);
    app.metrics
        .request(Decision::Blocked, Some(blocked.reason.into()));
    let mut body = serde_json::json!({
        "error": "blocked by kanata",
        "reason": blocked.reason.as_str(),
        "host": record.host,
    });
    if let Some(rule) = &blocked.rule {
        body["rule"] = rule.clone().into();
    }
    if let Some(hint) = hint
        && matches!(
            blocked.reason,
            BlockReason::NotAllowed | BlockReason::PathDenied
        )
    {
        body["hint"] = hint.replace("{host}", &record.host).into();
    }
    app.logger.request(record);
    let mut response = body::json(status, &body);
    if let Ok(v) = HeaderValue::from_str(blocked.reason.as_str()) {
        response.headers_mut().insert("x-kanata-reason", v);
    }
    response
}

pub(super) fn error_response(
    ctx: &ConnCtx,
    mut record: RequestRecord,
    status: u16,
    message: &str,
    started: Instant,
) -> Response<Body> {
    record.phase = RequestPhase::Finished;
    record.status = Some(status);
    record.duration_ms = Some(started.elapsed().as_millis() as u64);
    ctx.app
        .metrics
        .request(record.decision, Some(RequestReason::Error));
    ctx.app.logger.request(record);
    body::json(status, &serde_json::json!({ "error": message }))
}

/// Used by the internal host handlers.
pub fn bytes_response(content_type: &str, bytes: impl Into<Bytes>) -> Response<Body> {
    Response::builder()
        .header(http::header::CONTENT_TYPE, content_type)
        .body(body::full(bytes))
        .expect("response")
}

#[cfg(test)]
mod tests {
    use http_body_util::BodyExt as _;

    use super::*;

    async fn body_of(response: Response<Body>) -> Vec<u8> {
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec()
    }

    #[tokio::test]
    async fn broker_responses_keep_framing_to_kanata() {
        let answer = HttpAnswer {
            status: 200,
            headers: vec![
                ("content-type".into(), b"application/json".to_vec()),
                ("content-length".into(), b"999".to_vec()),
                ("connection".into(), b"close".to_vec()),
                ("content-encoding".into(), b"gzip".to_vec()),
            ],
            body: b"{}".to_vec(),
        };
        let response = broker_response(&answer, false);
        assert_eq!(response.status(), 200);
        let names: Vec<_> = response.headers().keys().map(|n| n.as_str()).collect();
        assert_eq!(names, ["content-type"]);
        assert_eq!(body_of(response).await, b"{}");
    }

    #[tokio::test]
    async fn broker_responses_without_a_body() {
        let answer = |status| HttpAnswer {
            status,
            headers: vec![],
            body: b"ignored".to_vec(),
        };
        assert!(
            body_of(broker_response(&answer(200), true))
                .await
                .is_empty()
        );
        assert!(
            body_of(broker_response(&answer(204), false))
                .await
                .is_empty()
        );
        assert!(
            body_of(broker_response(&answer(304), false))
                .await
                .is_empty()
        );
    }
}
