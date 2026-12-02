//! The `1password-connect` source: reads fields of items through a 1Password Connect server.
//!
//! `ref` is `op://<vault>/<item>/<field>` or `op://<vault>/<item>/<section>/<field>`. Vaults and
//! items are found by name (or by id), fields by label (or by id).

use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;
use serde::Deserialize;

use crate::{Answer, CacheHint, FetchError, Provider, ResolveRequest, Value};

pub struct OnePasswordProvider {
    client: reqwest::Client,
    url: String,
    token: zeroize::Zeroizing<String>,
    /// Vault and item ids by name.
    ids: Mutex<HashMap<String, String>>,
}

/// A parsed `op://` reference.
#[derive(Debug, PartialEq, Eq)]
pub struct OpRef<'a> {
    pub vault: &'a str,
    pub item: &'a str,
    pub section: Option<&'a str>,
    pub field: &'a str,
}

pub fn parse_ref(reference: &str) -> Option<OpRef<'_>> {
    let parts: Vec<&str> = reference.strip_prefix("op://")?.split('/').collect();
    match parts.as_slice() {
        [vault, item, field] if ![vault, item, field].iter().any(|p| p.is_empty()) => Some(OpRef {
            vault,
            item,
            section: None,
            field,
        }),
        [vault, item, section, field]
            if ![vault, item, section, field].iter().any(|p| p.is_empty()) =>
        {
            Some(OpRef {
                vault,
                item,
                section: Some(section),
                field,
            })
        }
        _ => None,
    }
}

#[derive(Deserialize)]
struct Named {
    id: String,
}

#[derive(Deserialize)]
struct Item {
    #[serde(default)]
    fields: Vec<Field>,
}

#[derive(Deserialize)]
struct Field {
    id: String,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    section: Option<Section>,
}

#[derive(Deserialize)]
struct Section {
    id: String,
    #[serde(default)]
    label: Option<String>,
}

fn quote(name: &str) -> String {
    name.replace('\\', "\\\\").replace('"', "\\\"")
}

impl OnePasswordProvider {
    pub fn new(url: &str, token: String, ca: Option<&std::path::Path>) -> Result<Self, String> {
        let mut builder = reqwest::Client::builder();
        if let Some(ca) = ca {
            let pem = std::fs::read(ca).map_err(|e| format!("read {}: {e}", ca.display()))?;
            let cert = reqwest::Certificate::from_pem(&pem).map_err(|e| e.to_string())?;
            builder = builder.add_root_certificate(cert);
        }
        Ok(Self {
            client: builder.build().map_err(|e| e.to_string())?,
            url: url.trim_end_matches('/').to_string(),
            token: zeroize::Zeroizing::new(token),
            ids: Mutex::default(),
        })
    }

    async fn get<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<T, FetchError> {
        let response = self
            .client
            .get(format!("{}{path}", self.url))
            .query(query)
            .bearer_auth(self.token.as_str())
            .send()
            .await
            .map_err(|e| FetchError::Failed(e.to_string()))?;
        match response.status().as_u16() {
            200 => response
                .json()
                .await
                .map_err(|e| FetchError::Failed(format!("invalid answer from Connect: {e}"))),
            401 | 403 => Err(FetchError::Denied),
            404 => Err(FetchError::NotFound),
            status => Err(FetchError::Failed(format!("Connect answered {status}"))),
        }
    }

    /// The id of a vault or item by name (by id when nothing has the name). Ids found by name are
    /// remembered; the fallback is not, so that an item created later is found.
    async fn id(
        &self,
        cache_key: String,
        path: &str,
        attribute: &str,
        name: &str,
    ) -> Result<String, FetchError> {
        if let Some(id) = self.ids.lock().expect("lock").get(&cache_key) {
            return Ok(id.clone());
        }
        let found: Vec<Named> = self
            .get(
                path,
                &[("filter", format!("{attribute} eq \"{}\"", quote(name)))],
            )
            .await?;
        match found.as_slice() {
            [one] => {
                self.ids
                    .lock()
                    .expect("lock")
                    .insert(cache_key, one.id.clone());
                Ok(one.id.clone())
            }
            [] => Ok(name.to_string()),
            _ => Err(FetchError::Failed(format!(
                "several {attribute}s are named {name:?}"
            ))),
        }
    }
}

#[async_trait]
impl Provider for OnePasswordProvider {
    async fn resolve(&self, request: &ResolveRequest) -> Result<(Answer, CacheHint), FetchError> {
        let r = parse_ref(&request.reference).ok_or_else(|| {
            FetchError::Failed("the ref must be op://<vault>/<item>/[<section>/]<field>".into())
        })?;
        let result = self.resolve_ref(&r).await;
        if result.is_err() {
            // The vault or item may have been deleted and created again with another id.
            let mut ids = self.ids.lock().expect("lock");
            let vault = ids
                .remove(&format!("v/{}", r.vault))
                .unwrap_or_else(|| r.vault.to_string());
            ids.remove(&format!("i/{vault}/{}", r.item));
        }
        result
    }
}

impl OnePasswordProvider {
    async fn resolve_ref(&self, r: &OpRef<'_>) -> Result<(Answer, CacheHint), FetchError> {
        let vault = self
            .id(format!("v/{}", r.vault), "/v1/vaults", "name", r.vault)
            .await?;
        let item_id = self
            .id(
                format!("i/{vault}/{}", r.item),
                &format!("/v1/vaults/{vault}/items"),
                "title",
                r.item,
            )
            .await?;
        let item: Item = self
            .get(&format!("/v1/vaults/{vault}/items/{item_id}"), &[])
            .await?;
        let field = item
            .fields
            .into_iter()
            .filter(|f| match (r.section, &f.section) {
                (None, _) => true,
                (Some(want), Some(s)) => s.id == want || s.label.as_deref() == Some(want),
                (Some(_), None) => false,
            })
            .find(|f| f.label.as_deref() == Some(r.field) || f.id == r.field)
            .ok_or(FetchError::NotFound)?;
        let value = field.value.ok_or(FetchError::NotFound)?;
        Ok((
            Answer::Value(Value::single(value.into_bytes())),
            CacheHint::default(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use bytes::Bytes;
    use http_body_util::Full;
    use hyper_util::rt::TokioIo;

    use super::*;

    #[test]
    fn parses_refs() {
        assert_eq!(
            parse_ref("op://dev/github/token"),
            Some(OpRef {
                vault: "dev",
                item: "github",
                section: None,
                field: "token"
            })
        );
        assert_eq!(
            parse_ref("op://dev/github/api/token").unwrap().section,
            Some("api")
        );
        assert!(parse_ref("op://dev/github").is_none());
        assert!(parse_ref("op://dev//token").is_none());
        assert!(parse_ref("dev/github/token").is_none());
    }

    static CHANGED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    async fn connect(
        req: hyper::Request<hyper::body::Incoming>,
    ) -> Result<hyper::Response<Full<Bytes>>, Infallible> {
        let auth = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        let path = req.uri().path().to_string();
        let query = req.uri().query().unwrap_or_default().to_string();
        let changed = CHANGED.load(std::sync::atomic::Ordering::SeqCst);
        let (status, body) = if auth != "Bearer test-token" {
            (401, serde_json::json!({}))
        } else {
            match path.as_str() {
                "/v1/vaults" if query.contains("dev") => (200, serde_json::json!([{ "id": "v1" }])),
                // After the change, "github" was deleted and created again as i3, and "later"
                // was created.
                "/v1/vaults/v1/items" if query.contains("github") => (
                    200,
                    serde_json::json!([{ "id": if changed { "i3" } else { "i1" } }]),
                ),
                "/v1/vaults/v1/items" if query.contains("later") && changed => {
                    (200, serde_json::json!([{ "id": "i2" }]))
                }
                "/v1/vaults/v1/items/i2" | "/v1/vaults/v1/items/i3" if changed => (
                    200,
                    serde_json::json!({ "fields": [{ "id": "a", "label": "token", "value": "new" }]}),
                ),
                p if p.starts_with("/v1/vaults/v1/items/")
                    && (changed || p != "/v1/vaults/v1/items/i1") =>
                {
                    (404, serde_json::json!({}))
                }
                "/v1/vaults/v1/items/i1" => (
                    200,
                    serde_json::json!({ "fields": [
                        { "id": "a", "label": "token", "value": "ghp_real" },
                        { "id": "b", "label": "token", "value": "in-section", "section": { "id": "s1", "label": "api" } },
                    ]}),
                ),
                _ => (200, serde_json::json!([])),
            }
        };
        Ok(hyper::Response::builder()
            .status(status)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body.to_string())))
            .unwrap())
    }

    fn request(reference: &str) -> ResolveRequest {
        ResolveRequest {
            secret: "s".into(),
            reference: reference.into(),
            field: None,
            client: "c".into(),
            profile: "p".into(),
            ruleset: "r".into(),
            slot: "x".into(),
            keys: Default::default(),
            placeholders: Default::default(),
        }
    }

    #[tokio::test]
    async fn reads_fields_through_connect() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                tokio::spawn(
                    hyper::server::conn::http1::Builder::new().serve_connection(
                        TokioIo::new(stream),
                        hyper::service::service_fn(connect),
                    ),
                );
            }
        });
        let provider =
            OnePasswordProvider::new(&format!("http://{addr}"), "test-token".into(), None).unwrap();
        let value = |a: Answer| match a {
            Answer::Value(v) => String::from_utf8(v.primary().unwrap().to_vec()).unwrap(),
            other => panic!("{other:?}"),
        };
        assert_eq!(
            value(
                provider
                    .resolve(&request("op://dev/github/token"))
                    .await
                    .unwrap()
                    .0
            ),
            "ghp_real"
        );
        assert_eq!(
            value(
                provider
                    .resolve(&request("op://dev/github/api/token"))
                    .await
                    .unwrap()
                    .0
            ),
            "in-section"
        );
        assert_eq!(
            provider
                .resolve(&request("op://dev/github/missing"))
                .await
                .unwrap_err(),
            FetchError::NotFound
        );
        // Items created, or deleted and created again, after the first lookup.
        assert_eq!(
            provider
                .resolve(&request("op://dev/later/token"))
                .await
                .unwrap_err(),
            FetchError::NotFound
        );
        // github's id (i1) is remembered.
        provider
            .resolve(&request("op://dev/github/token"))
            .await
            .unwrap();
        CHANGED.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(
            provider
                .resolve(&request("op://dev/github/token"))
                .await
                .is_err()
        );
        for item in ["later", "github"] {
            let answer = provider
                .resolve(&request(&format!("op://dev/{item}/token")))
                .await
                .unwrap();
            assert_eq!(value(answer.0), "new", "{item}");
        }
        let wrong =
            OnePasswordProvider::new(&format!("http://{addr}"), "bad".into(), None).unwrap();
        assert_eq!(
            wrong
                .resolve(&request("op://dev/github/token"))
                .await
                .unwrap_err(),
            FetchError::Denied
        );
    }
}
