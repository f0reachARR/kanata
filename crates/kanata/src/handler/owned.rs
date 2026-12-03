//! Requests owned by a rewrite rule, handed to its broker.

use super::*;

/// A request as a sign rule's broker wants it sent: path and query, headers, body.
pub(super) type SignedRequest = (String, Vec<(String, Vec<u8>)>, Vec<u8>);

/// Hands a request owned by a rewrite rule to the broker. An exchange ends with a response for
/// the client, and so does a sign the broker answers itself (both `Err`); otherwise a sign gives
/// back the record and the request to send.
// Ends early with a ready-made response, like the handlers of the admin API.
#[allow(clippy::result_large_err)]
pub(super) async fn rewrite_owned(
    ctx: &Arc<ConnCtx>,
    record: RequestRecord,
    kind: RewriteKind,
    owned: rewrite::Owned,
    head_only: bool,
    started: Instant,
) -> Result<(RequestRecord, SignedRequest), Response<Body>> {
    let app = &ctx.app;
    match kind {
        RewriteKind::Exchange => {
            let guard = match app
                .secrets
                .lock_exchange(
                    &owned.source,
                    &owned.reference,
                    &owned.client,
                    app.settings.limits.upstream_timeout.0,
                )
                .await
            {
                Ok(g) => g,
                Err(e) => {
                    return Err(rewrite_failed(
                        ctx,
                        record,
                        rewrite::Failure::from_fetch(e),
                        started,
                    ));
                }
            };
            // Recorded by the task when the client went away before the end.
            let abandoned = {
                let ctx = ctx.clone();
                let mut record = record.clone();
                move |result: Result<HttpAnswer, rewrite::Failure>| {
                    record.error = Some("the client went away".into());
                    match result {
                        Ok(answer) => {
                            rewritten(&ctx, record, &answer, head_only, started);
                        }
                        Err(mut failure) => {
                            failure.error = format!("{} (the client went away)", failure.error);
                            rewrite_failed(&ctx, record, failure, started);
                        }
                    }
                }
            };
            Err(
                match rewrite::exchange(app.clone(), owned, guard, abandoned).await {
                    Ok(answer) => rewritten(ctx, record, &answer, head_only, started),
                    Err(failure) => rewrite_failed(ctx, record, failure, started),
                },
            )
        }
        RewriteKind::Sign => match rewrite::sign(app, &owned).await {
            Ok(rewrite::Signed::Answer(answer)) => {
                Err(rewritten(ctx, record, &answer, head_only, started))
            }
            Ok(rewrite::Signed::Send {
                path_and_query,
                headers,
                body,
            }) => Ok((record, (path_and_query, headers, body))),
            Err(failure) => Err(rewrite_failed(ctx, record, failure, started)),
        },
    }
}
