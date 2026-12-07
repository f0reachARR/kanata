//! Fetching the real values of a plan.

use std::sync::Arc;
use std::time::Instant;

use http::Response;
use kanata_policy::eval::{self, BlockReason, Blocked, Parts, Placeholder, Plan, PlanItem};
use kanata_policy::{Config, Effective};
use kanata_secrets::{FetchError, HttpAnswer, Outcome, ResolveRequest, Value};

use crate::log::{Audit, Injected, RequestRecord, Skipped};
use crate::metrics::SecretFetch;
use crate::proxy::ConnCtx;
use crate::upstream::Body;

use super::owned::SignedRequest;
use super::respond::{answered, refuse};
use super::{Planned, Written};

/// Why a request is not sent after fetching its values.
pub(super) enum Stop {
    Refuse(BlockReason, String),
    /// A source answered with a response for the client.
    Answer(Arc<HttpAnswer>),
}

/// Fetches the values of a plan. `None` means the source has no value (nothing is injected).
pub(super) async fn fetch_values(
    ctx: &ConnCtx,
    config: &Config,
    effective: &Effective,
    client: &str,
    plan: &Plan,
    placeholders: &[Placeholder],
    record: &mut RequestRecord,
) -> Result<Vec<Option<Arc<Value>>>, Stop> {
    let app = &ctx.app;
    let requests: Vec<(String, ResolveRequest)> = plan
        .items
        .iter()
        .map(|item| {
            let secret = &config.secrets[&item.secret];
            let inject = effective.inject(item);
            let slot = item.slot.split_once('.').map_or("", |(_, s)| s);
            (
                secret.source.clone(),
                ResolveRequest {
                    secret: item.secret.clone(),
                    reference: secret.reference.clone(),
                    field: secret.field.clone(),
                    client: client.to_string(),
                    profile: effective.profile.clone(),
                    ruleset: inject.ruleset.clone(),
                    slot: slot.to_string(),
                    keys: item.keys.clone(),
                    placeholders: crate::rewrite::Owned::placeholders_of(
                        effective,
                        &item.slot,
                        placeholders,
                    ),
                },
            )
        })
        .collect();
    let started = Instant::now();
    let results = futures_util::future::join_all(
        requests
            .iter()
            .map(|(source, request)| app.secrets.get(source, request)),
    )
    .await;
    let mut values = Vec::with_capacity(results.len());
    let mut failure = None;
    let mut answer = None;
    for ((item, (source, _)), result) in plan.items.iter().zip(&requests).zip(results) {
        let mut injected = Injected {
            rule: item.inject.clone(),
            slot: item.slot.clone(),
            secret: item.secret.clone(),
            entry: item.entry,
            keys: item.key_names.clone(),
            key_values: item.logged_keys.clone(),
            ..Default::default()
        };
        match result {
            Ok(fetched) => {
                injected.from_cache = fetched.from_cache;
                app.metrics.secret(
                    source,
                    if fetched.from_cache {
                        SecretFetch::Cached
                    } else {
                        SecretFetch::Fetched
                    },
                    started.elapsed(),
                );
                app.logger.audit(Audit::Secret {
                    client: client.to_string(),
                    secret: item.secret.clone(),
                    source: source.clone(),
                    from_cache: fetched.from_cache,
                    error: None,
                });
                match fetched.outcome {
                    Outcome::Value(v) => values.push(Some(v)),
                    Outcome::NoValue(reason) => {
                        injected.skipped = Some(Skipped::NoValue);
                        injected.reason = (!reason.is_empty()).then_some(reason);
                        values.push(None);
                    }
                    Outcome::Respond(response) => {
                        injected.skipped = Some(Skipped::Answered);
                        // The first in rule order is the answer.
                        answer.get_or_insert(response);
                        values.push(None);
                    }
                }
            }
            Err(error) => {
                app.metrics
                    .secret(source, SecretFetch::Failed, started.elapsed());
                app.logger.audit(Audit::Secret {
                    client: client.to_string(),
                    secret: item.secret.clone(),
                    source: source.clone(),
                    from_cache: false,
                    error: Some(error.to_string()),
                });
                let reason = match error {
                    FetchError::RateLimited => BlockReason::RateLimited,
                    FetchError::NotFound
                    | FetchError::Denied
                    | FetchError::Timeout
                    | FetchError::Busy
                    | FetchError::UnknownSource(_)
                    | FetchError::Failed(_) => BlockReason::SecretUnavailable,
                };
                failure.get_or_insert((reason, format!("{}: {error}", item.secret)));
                values.push(None);
            }
        }
        record.injected.push(injected);
    }
    // Nothing is sent either way; a broker's answer tells the client more than a refusal.
    match (answer, failure) {
        (Some(answer), _) => Err(Stop::Answer(answer)),
        (None, Some((reason, error))) => Err(Stop::Refuse(reason, error)),
        (None, None) => Ok(values),
    }
}

/// The field each item writes: `value` (or the only field) for slots without fields. A fetched
/// value without that field is an error.
pub(super) fn field_refs<'v>(
    values: &'v [Option<Arc<Value>>],
    items: &[PlanItem],
) -> Result<Vec<Option<&'v [u8]>>, String> {
    let refs: Vec<Option<&[u8]>> = values
        .iter()
        .zip(items)
        .map(|(v, item)| {
            v.as_ref().and_then(|v| match item.field.as_str() {
                "" => v.primary(),
                field => v.fields.get(field).map(|b| b.expose()),
            })
        })
        .collect();
    if let Some(item) = values
        .iter()
        .zip(&refs)
        .zip(items)
        .find(|((v, r), _)| v.is_some() && r.is_none())
        .map(|(_, item)| item)
    {
        return Err(match item.field.as_str() {
            "" => "the value has no `value` field".to_string(),
            field => format!("the value has no field {field:?}"),
        });
    }
    Ok(refs)
}

/// Fetches the plan's real values and writes them into the request. The values are dropped
/// once written; only what is needed to scrub them from the response is kept.
// Ends early with a ready-made response, like the handlers of the admin API.
#[allow(clippy::result_large_err)]
pub(super) async fn write_values(
    ctx: &ConnCtx,
    p: &mut Planned,
    signed: Option<SignedRequest>,
    mut record: RequestRecord,
    head_only: bool,
    started: Instant,
) -> Result<(RequestRecord, Written), Response<Body>> {
    let values = match fetch_values(
        ctx,
        &p.snapshot.config,
        &p.effective,
        &p.client,
        &p.plan,
        &p.placeholders,
        &mut record,
    )
    .await
    {
        Ok(v) => v,
        Err(Stop::Refuse(reason, error)) => {
            record.error = Some(error);
            return Err(refuse(ctx, record, Blocked::new(reason), None, started));
        }
        Err(Stop::Answer(answer)) => {
            return Err(answered(ctx, record, &answer, head_only, started));
        }
    };
    let mut headers = std::mem::take(&mut p.headers);
    let mut path_and_query = std::mem::take(&mut p.path_and_query);
    let mut body_bytes: Option<Vec<u8>> = p
        .body
        .complete()
        .filter(|_| p.plan.touches_body())
        .map(|b| b.to_vec());
    let signing = signed.is_some();
    if let Some((pq, h, b)) = signed {
        path_and_query = pq;
        headers = h;
        body_bytes = Some(b);
    }
    let refs = match field_refs(&values, &p.plan.items) {
        Ok(r) => r,
        Err(error) => {
            record.error = Some(error);
            return Err(refuse(
                ctx,
                record,
                Blocked::new(BlockReason::SecretUnavailable),
                None,
                started,
            ));
        }
    };
    let reflections = match eval::apply(
        &p.effective,
        &p.plan,
        Parts {
            headers: &mut headers,
            path_and_query: &mut path_and_query,
            body: body_bytes.as_mut(),
        },
        &refs,
    ) {
        Ok(r) => r,
        Err(eval::ApplyError::InvalidValue(secret)) => {
            record.error = Some(format!("the value of {secret} cannot be sent"));
            return Err(refuse(
                ctx,
                record,
                Blocked::new(BlockReason::SecretUnavailable),
                None,
                started,
            ));
        }
    };
    drop(values);
    Ok((
        record,
        Written {
            headers,
            path_and_query,
            body: body_bytes,
            reflections,
            signing,
            brokered: false,
            assertion: None,
        },
    ))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use kanata_policy::eval::Target;
    use kanata_secrets::SecretBytes;

    use super::*;

    fn item(field: &str) -> PlanItem {
        PlanItem {
            inject: "r/inject/0".into(),
            inject_index: 0,
            slot: "r.s".into(),
            field: field.into(),
            secret: "s".into(),
            entry: 0,
            keys: BTreeMap::new(),
            logged_keys: BTreeMap::new(),
            key_names: vec![],
            target: Target::Header { index: 0 },
            placeholder: "ph".into(),
            carried: false,
        }
    }

    fn fields(pairs: &[(&str, &str)]) -> Option<Arc<Value>> {
        Some(Arc::new(Value {
            fields: pairs
                .iter()
                .map(|(k, v)| (k.to_string(), SecretBytes::new(v.as_bytes().to_vec())))
                .collect(),
            expires_at: None,
        }))
    }

    #[test]
    fn items_write_their_field() {
        let values = [
            Some(Arc::new(Value::single(b"v".to_vec()))),
            fields(&[("user", "u"), ("pass", "p")]),
            None,
        ];
        let refs = field_refs(&values, &[item(""), item("pass"), item("")]).unwrap();
        assert_eq!(refs, [Some(&b"v"[..]), Some(&b"p"[..]), None]);
    }

    #[test]
    fn a_missing_field_is_an_error() {
        let values = [fields(&[("user", "u")])];
        assert_eq!(
            field_refs(&values, &[item("pass")]).unwrap_err(),
            "the value has no field \"pass\""
        );
        let values = [fields(&[("user", "u"), ("pass", "p")])];
        assert_eq!(
            field_refs(&values, &[item("")]).unwrap_err(),
            "the value has no `value` field"
        );
    }
}
