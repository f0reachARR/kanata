//! Issued and registered placeholders.

use super::*;

#[derive(Deserialize)]
pub(super) struct ClientQuery {
    client: Option<String>,
}

pub(super) async fn list_placeholders(
    State(app): State<Arc<App>>,
    Query(q): Query<ClientQuery>,
) -> Response {
    let snapshot = app.snapshot();
    // Issue missing placeholders of the asked client first (never for an expired client, whose
    // placeholders were dropped).
    let expired = |name: &str| {
        snapshot
            .client(name)
            .is_some_and(|c| c.expires_at.is_some_and(|t| t <= now_unix()))
    };
    if let Some(name) = &q.client
        && !expired(name)
        && let Some(e) = snapshot.effective_for(name)
        && let Err(e) = app.placeholders_for(name, e).await
    {
        return error(StatusCode::SERVICE_UNAVAILABLE, e.to_string());
    }
    let list = match app.store.placeholders(q.client.as_deref()).await {
        Ok(l) => l,
        Err(e) => return error(StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
    };
    let items: Vec<Value> = list
        .into_iter()
        .map(|(key, value)| {
            let hints = snapshot.effective_for(&key.client).and_then(|e| {
                e.slots
                    .iter()
                    .find(|s| s.key == key.slot)
                    .and_then(|s| s.hints.clone())
            });
            let mut item = json!({
                "client": key.client,
                "slot": key.slot,
                "placeholder": value,
                "hints": hints,
            });
            // Only for slots with fields, as `POST /v1/placeholders` takes it.
            if !key.field.is_empty() {
                item["field"] = key.field.into();
            }
            item
        })
        .collect();
    Json(json!({ "placeholders": items })).into_response()
}

/// Registers an already issued placeholder (taking over from another system).
#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegisterInput {
    client: String,
    slot: String,
    #[serde(default)]
    field: String,
    placeholder: String,
}

pub(super) async fn register_placeholder(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Json(input): Json<RegisterInput>,
) -> Response {
    let snapshot = app.snapshot();
    // Only for a client that exists now: placeholders of removed and expired clients are dropped,
    // and a value registered for a name nobody uses would go to whoever is created with it.
    match snapshot.client(&input.client) {
        None => {
            return error(
                StatusCode::NOT_FOUND,
                format!("no client {:?}", input.client),
            );
        }
        Some(c) if c.expires_at.is_some_and(|t| t <= now_unix()) => {
            return error(
                StatusCode::CONFLICT,
                format!("client {:?} has expired", input.client),
            );
        }
        Some(_) => {}
    }
    let Some((ruleset, slot)) = input.slot.split_once('.') else {
        return error(StatusCode::BAD_REQUEST, "slot must be <ruleset>.<slot>");
    };
    let Some(slot) = snapshot
        .config
        .rulesets
        .get(ruleset)
        .and_then(|r| r.slots.get(slot))
    else {
        return error(StatusCode::NOT_FOUND, format!("no slot {}", input.slot));
    };
    // `field` is empty for a slot without fields, and one of its fields otherwise.
    let Some(format) = slot
        .formats()
        .into_iter()
        .find(|(f, _)| *f == input.field)
        .map(|(_, p)| p.to_string())
    else {
        return error(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("slot {} has no field {:?}", input.slot, input.field),
        );
    };
    if let Err(message) = check_registered(&format, &input.placeholder) {
        return error(StatusCode::UNPROCESSABLE_ENTITY, message);
    }
    // No placeholder may contain another, or be contained in another.
    if let Ok(all) = app.store.placeholders(None).await
        && let Some((other, _)) = all.iter().find(|(k, v)| {
            !(k.client == input.client && k.slot == input.slot && k.field == input.field)
                && (v.contains(&input.placeholder) || input.placeholder.contains(v.as_str()))
        })
    {
        return error(
            StatusCode::CONFLICT,
            format!("the placeholder overlaps one of client {:?}", other.client),
        );
    }
    let key = PlaceholderKey {
        client: input.client.clone(),
        slot: input.slot.clone(),
        field: input.field.clone(),
    };
    match app
        .store
        .placeholder_register(&key, &input.placeholder)
        .await
    {
        Ok(()) => {
            app.placeholders.forget(&input.client);
            tracing::info!(actor = %peer.actor(), client = %input.client, slot = %input.slot, "registered a placeholder");
            Json(json!({ "registered": true })).into_response()
        }
        Err(kanata_store::Error::Exists) => error(
            StatusCode::CONFLICT,
            "another placeholder is registered for the slot",
        ),
        Err(kanata_store::Error::Duplicate) => {
            error(StatusCode::CONFLICT, "the placeholder is already used")
        }
        Err(e) => error(StatusCode::SERVICE_UNAVAILABLE, e.to_string()),
    }
}

/// A registered placeholder must fit the slot's format with at least 16 random characters.
fn check_registered(format: &str, value: &str) -> Result<(), String> {
    let (prefix, suffix) = format.split_once("{id}").ok_or("the slot has no {id}")?;
    let id = value
        .strip_prefix(prefix)
        .and_then(|v| v.strip_suffix(suffix))
        .ok_or_else(|| format!("the placeholder does not fit {format:?}"))?;
    if id.len() < 16 {
        return Err("the random part must be at least 16 characters".into());
    }
    if !id.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("the placeholder must be printable ASCII without spaces".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_registered_placeholders() {
        assert!(check_registered("sk-{id}", "sk-0123456789abcdef").is_ok());
        assert!(check_registered("sk-{id}", "sk-short").is_err());
        assert!(check_registered("sk-{id}", "pk-0123456789abcdef").is_err());
        assert!(check_registered("{id}.x", "0123456789abcdef.x").is_ok());
    }
}
