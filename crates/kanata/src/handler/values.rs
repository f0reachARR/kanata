//! Fetching the real values of a plan.

use std::sync::Arc;
use std::time::Instant;

use kanata_policy::eval::{BlockReason, Placeholder, Plan, PlanItem};
use kanata_policy::{Config, Effective};
use kanata_secrets::{HttpAnswer, Outcome, ResolveRequest, Value};

use crate::log::{Audit, Injected, RequestRecord};
use crate::proxy::ConnCtx;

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
                        "cached"
                    } else {
                        "fetched"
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
                        injected.skipped = Some("no-value".into());
                        injected.reason = (!reason.is_empty()).then_some(reason);
                        values.push(None);
                    }
                    Outcome::Respond(response) => {
                        injected.skipped = Some("answered".into());
                        // The first in rule order is the answer.
                        answer.get_or_insert(response);
                        values.push(None);
                    }
                }
            }
            Err(error) => {
                app.metrics.secret(source, "failed", started.elapsed());
                app.logger.audit(Audit::Secret {
                    client: client.to_string(),
                    secret: item.secret.clone(),
                    source: source.clone(),
                    from_cache: false,
                    error: Some(error.to_string()),
                });
                let reason = match error {
                    kanata_secrets::FetchError::RateLimited => BlockReason::RateLimited,
                    _ => BlockReason::SecretUnavailable,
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
