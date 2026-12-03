//! Reading and changing the configuration, as a whole or one resource at a time.

use super::*;

/// The configuration to read and change: the one in use, or the store's while that is not usable.
async fn base_config(app: &App) -> Result<(u64, Arc<Config>), Response> {
    let base = app
        .base()
        .await
        .map_err(|e| error(StatusCode::SERVICE_UNAVAILABLE, e))?;
    match base.config {
        Some(c) => Ok((base.generation, c)),
        None => Err(with_etag(
            error(
                StatusCode::CONFLICT,
                "the stored configuration cannot be read; replace it with PUT /v1/config or a rollback",
            ),
            base.generation,
        )),
    }
}

pub(super) async fn get_config(State(app): State<Arc<App>>) -> Response {
    match base_config(&app).await {
        Ok((generation, config)) => with_etag(Json(&*config).into_response(), generation),
        Err(r) => r,
    }
}

/// Applies a whole configuration (or validates it with `dry_run`).
pub(super) async fn change(
    app: &App,
    config: Config,
    expected: Option<u64>,
    actor: &str,
    what: &str,
    dry_run: bool,
) -> Response {
    if app.settings.mode == ConfigMode::Static && !dry_run {
        return error(
            StatusCode::CONFLICT,
            "the proxy runs in static mode: change the configuration file instead",
        );
    }
    // Without If-Match, App::commit uses the generation of the configuration it compares with.
    match app.commit(config, expected, actor, what, dry_run).await {
        Ok(result) => {
            let generation = result.generation;
            with_etag(Json(result).into_response(), generation)
        }
        Err(CommitError::Invalid(report)) => (StatusCode::UNPROCESSABLE_ENTITY, Json(report)).into_response(),
        Err(CommitError::Conflict { current }) => with_etag(
            (
                StatusCode::PRECONDITION_FAILED,
                Json(json!({ "error": "the configuration changed; read it again", "generation": current })),
            )
                .into_response(),
            current,
        ),
        Err(CommitError::ReadOnly) => error(StatusCode::CONFLICT, "read-only"),
        Err(CommitError::Store(e)) => error(StatusCode::SERVICE_UNAVAILABLE, e),
    }
}

pub(super) async fn put_config(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    Query(q): Query<ChangeQuery>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let expected = match if_match(&headers) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let config = match Config::from_json(&body) {
        Ok(c) => c,
        Err(e) => return invalid(e),
    };
    change(
        &app,
        config,
        expected,
        &peer.actor(),
        "PUT /v1/config",
        q.dry_run,
    )
    .await
}

/// A resource of the configuration as JSON.
fn resource(config: &Config, kind: &str, name: &str) -> Option<Value> {
    let value = serde_json::to_value(config).ok()?;
    if kind == "clients" {
        value
            .get("clients")?
            .as_array()?
            .iter()
            .find(|c| c["name"] == name)
            .cloned()
    } else {
        value.get(kind)?.get(name).cloned()
    }
}

/// Replaces (or with `None` removes) one resource.
pub(super) fn with_resource(
    config: &Config,
    kind: &str,
    name: &str,
    new: Option<Value>,
) -> Result<Config, String> {
    let mut value = serde_json::to_value(config).map_err(|e| e.to_string())?;
    let obj = value.as_object_mut().expect("object");
    if kind == "clients" {
        let list = obj.entry("clients").or_insert_with(|| json!([]));
        let list = list.as_array_mut().expect("array");
        let pos = list.iter().position(|c| c["name"] == name);
        match (new, pos) {
            (Some(mut v), pos) => {
                let Some(fields) = v.as_object_mut() else {
                    return Err("a client is a JSON object".into());
                };
                fields.insert("name".into(), name.into());
                match pos {
                    Some(i) => list[i] = v,
                    None => list.push(v),
                }
            }
            (None, Some(i)) => {
                list.remove(i);
            }
            (None, None) => {}
        }
    } else {
        let map = obj.entry(kind).or_insert_with(|| json!({}));
        let map = map.as_object_mut().expect("object");
        match new {
            Some(v) => {
                map.insert(name.to_string(), v);
            }
            None => {
                map.remove(name);
            }
        }
    }
    serde_json::from_value(value).map_err(|e| e.to_string())
}

pub(super) async fn list_resources(
    State(app): State<Arc<App>>,
    UrlPath(kind): UrlPath<String>,
) -> Response {
    if let Err(r) = kind_ok(&kind) {
        return r;
    }
    let (generation, config) = match base_config(&app).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let value = serde_json::to_value(&*config).unwrap_or_default();
    let empty = if kind == "clients" {
        json!([])
    } else {
        json!({})
    };
    with_etag(
        Json(value.get(&kind).cloned().unwrap_or(empty)).into_response(),
        generation,
    )
}

pub(super) async fn get_resource(
    State(app): State<Arc<App>>,
    UrlPath((kind, name)): UrlPath<(String, String)>,
) -> Response {
    if let Err(r) = kind_ok(&kind) {
        return r;
    }
    let (generation, config) = match base_config(&app).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    match resource(&config, &kind, &name) {
        Some(v) => with_etag(Json(v).into_response(), generation),
        None => error(StatusCode::NOT_FOUND, format!("no {kind} named {name:?}")),
    }
}

pub(super) async fn put_resource(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    UrlPath((kind, name)): UrlPath<(String, String)>,
    Query(q): Query<ChangeQuery>,
    headers: HeaderMap,
    Json(value): Json<Value>,
) -> Response {
    if let Err(r) = kind_ok(&kind) {
        return r;
    }
    let expected = match if_match(&headers) {
        Ok(e) => e,
        Err(r) => return r,
    };
    if kind == "clients" && value.get("name").is_some_and(|n| n != name.as_str()) {
        return error(
            StatusCode::BAD_REQUEST,
            "the name in the body differs from the path",
        );
    }
    let (generation, current) = match base_config(&app).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let config = match with_resource(&current, &kind, &name, Some(value)) {
        Ok(c) => c,
        Err(e) => return invalid(e),
    };
    let expected = expected.or(Some(generation));
    change(
        &app,
        config,
        expected,
        &peer.actor(),
        &format!("PUT /v1/{kind}/{name}"),
        q.dry_run,
    )
    .await
}

pub(super) async fn delete_resource(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<Peer>,
    UrlPath((kind, name)): UrlPath<(String, String)>,
    Query(q): Query<ChangeQuery>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = kind_ok(&kind) {
        return r;
    }
    let expected = match if_match(&headers) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let (generation, current) = match base_config(&app).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    if resource(&current, &kind, &name).is_none() {
        return error(StatusCode::NOT_FOUND, format!("no {kind} named {name:?}"));
    }
    let config = match with_resource(&current, &kind, &name, None) {
        Ok(c) => c,
        Err(e) => return invalid(e),
    };
    let expected = expected.or(Some(generation));
    change(
        &app,
        config,
        expected,
        &peer.actor(),
        &format!("DELETE /v1/{kind}/{name}"),
        q.dry_run,
    )
    .await
}
