//! AWS sources: SSM Parameter Store and Secrets Manager.
//!
//! Credentials come from the standard chain (environment, instance profile, IRSA, ...). A source
//! can name a region and a role to assume, so that stores of several accounts can be read.

use async_trait::async_trait;
use aws_config::{BehaviorVersion, Region, SdkConfig};
use aws_sdk_ssm::error::ProvideErrorMetadata;

use crate::{Answer, CacheHint, FetchError, Provider, ResolveRequest, Value};

/// Loads the SDK configuration for a source.
pub async fn sdk_config(region: Option<&str>, assume_role: Option<&str>) -> SdkConfig {
    let mut loader = aws_config::defaults(BehaviorVersion::latest());
    if let Some(region) = region {
        loader = loader.region(Region::new(region.to_string()));
    }
    let base = loader.load().await;
    let Some(role) = assume_role else {
        return base;
    };
    let provider = aws_config::sts::AssumeRoleProvider::builder(role)
        .session_name("kanata")
        .configure(&base)
        .build()
        .await;
    let mut loader = aws_config::defaults(BehaviorVersion::latest()).credentials_provider(provider);
    if let Some(region) = region {
        loader = loader.region(Region::new(region.to_string()));
    }
    loader.load().await
}

/// Maps an SDK error to a fetch error by its code.
fn classify<E: ProvideErrorMetadata + std::fmt::Display>(
    error: &E,
    not_found: &[&str],
) -> FetchError {
    match error.code() {
        Some(code) if not_found.contains(&code) => FetchError::NotFound,
        Some("AccessDeniedException" | "AccessDenied" | "UnauthorizedException") => {
            FetchError::Denied
        }
        Some(code) => {
            FetchError::Failed(format!("{code}: {}", error.message().unwrap_or_default()))
        }
        None => FetchError::Failed(error.to_string()),
    }
}

/// SSM Parameter Store. `ref` is the parameter name, optionally with `:<version>` or `:<label>`.
/// `SecureString` parameters are decrypted.
pub struct SsmProvider {
    client: aws_sdk_ssm::Client,
}

impl SsmProvider {
    pub fn new(config: &SdkConfig) -> Self {
        Self {
            client: aws_sdk_ssm::Client::new(config),
        }
    }
}

#[async_trait]
impl Provider for SsmProvider {
    async fn resolve(&self, request: &ResolveRequest) -> Result<(Answer, CacheHint), FetchError> {
        let output = self
            .client
            .get_parameter()
            .name(&request.reference)
            .with_decryption(true)
            .send()
            .await
            .map_err(|e| {
                classify(
                    &e,
                    &[
                        "ParameterNotFound",
                        "ParameterVersionNotFound",
                        "InvalidKeyId",
                    ],
                )
            })?;
        let value = output
            .parameter
            .and_then(|p| p.value)
            .ok_or(FetchError::NotFound)?;
        Ok((
            Answer::Value(Value::single(value.into_bytes())),
            CacheHint::default(),
        ))
    }
}

/// Secrets Manager. `ref` is the name or ARN, optionally followed by `#<stage>`. With `field`,
/// the value is that key of a JSON secret.
pub struct SecretsManagerProvider {
    client: aws_sdk_secretsmanager::Client,
}

impl SecretsManagerProvider {
    pub fn new(config: &SdkConfig) -> Self {
        Self {
            client: aws_sdk_secretsmanager::Client::new(config),
        }
    }
}

/// Takes a key out of a JSON secret (strings as is, numbers and booleans as text). Only that
/// key's value is built: the others, secrets too, are skipped rather than copied into a tree
/// that is dropped without being wiped.
pub fn json_field(text: &[u8], field: &str) -> Result<Vec<u8>, FetchError> {
    use serde::de::{DeserializeSeed, IgnoredAny, MapAccess, Visitor};

    struct Field<'f>(&'f str);

    impl<'de> Visitor<'de> for Field<'_> {
        type Value = Option<serde_json::Value>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a JSON object")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut found = None;
            while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                if key == self.0 {
                    found = Some(map.next_value()?);
                } else {
                    map.next_value::<IgnoredAny>()?;
                }
            }
            Ok(found)
        }
    }

    impl<'de> DeserializeSeed<'de> for Field<'_> {
        type Value = Option<serde_json::Value>;

        fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
            d.deserialize_map(self)
        }
    }

    let mut de = serde_json::Deserializer::from_slice(text);
    let value = Field(field)
        .deserialize(&mut de)
        .and_then(|v| de.end().map(|()| v))
        .map_err(|_| FetchError::Failed("the secret is not a JSON object".into()))?;
    match value {
        Some(serde_json::Value::String(s)) => Ok(s.into_bytes()),
        Some(v @ (serde_json::Value::Number(_) | serde_json::Value::Bool(_))) => {
            Ok(v.to_string().into_bytes())
        }
        Some(_) => Err(FetchError::Failed(format!("{field:?} is not a string"))),
        None => Err(FetchError::NotFound),
    }
}

#[async_trait]
impl Provider for SecretsManagerProvider {
    async fn resolve(&self, request: &ResolveRequest) -> Result<(Answer, CacheHint), FetchError> {
        let (id, stage) = match request.reference.split_once('#') {
            Some((id, stage)) => (id, Some(stage)),
            None => (request.reference.as_str(), None),
        };
        let output = self
            .client
            .get_secret_value()
            .secret_id(id)
            .set_version_stage(stage.map(str::to_string))
            .send()
            .await
            .map_err(|e| classify(&e, &["ResourceNotFoundException"]))?;
        let raw: Vec<u8> = match (output.secret_string, output.secret_binary) {
            (Some(s), _) => s.into_bytes(),
            (None, Some(b)) => b.into_inner(),
            (None, None) => return Err(FetchError::NotFound),
        };
        let raw = zeroize::Zeroizing::new(raw);
        let value = match &request.field {
            Some(field) => json_field(&raw, field)?,
            None => raw.to_vec(),
        };
        Ok((Answer::Value(Value::single(value)), CacheHint::default()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_json_fields() {
        let text = br#"{"token":"abc","port":5432,"nested":{}}"#;
        assert_eq!(json_field(text, "token").unwrap(), b"abc");
        assert_eq!(json_field(text, "port").unwrap(), b"5432");
        assert_eq!(
            json_field(text, "missing").unwrap_err(),
            FetchError::NotFound
        );
        assert!(json_field(text, "nested").is_err());
        assert!(json_field(b"plain", "x").is_err());
        assert!(json_field(b"[1]", "x").is_err());
        assert!(json_field(br#"{"x":"a"} trailing"#, "x").is_err());
        // Escapes, and the last of repeated keys (as before).
        assert_eq!(
            json_field(br#"{"a":{"b":[1,"\u0041"]},"x":"q\"\u00e9","x":"z"}"#, "x").unwrap(),
            b"z"
        );
        assert_eq!(
            json_field(br#"{"x":"q\"\u00e9"}"#, "x").unwrap(),
            "q\"\u{e9}".as_bytes()
        );
        assert_eq!(json_field(br#"{"x":1.5e300}"#, "x").unwrap(), b"1.5e+300");
    }
}

#[cfg(test)]
mod fake_ssm {
    use std::convert::Infallible;

    use aws_config::BehaviorVersion;
    use aws_sdk_ssm::config::Credentials;
    use bytes::Bytes;
    use http_body_util::{BodyExt as _, Full};

    use super::*;
    use crate::testing::{request, serve_http};

    /// Answers SSM GetParameter like the real service (awsJson1.1).
    async fn serve(
        req: hyper::Request<hyper::body::Incoming>,
    ) -> Result<hyper::Response<Full<Bytes>>, Infallible> {
        let target = req
            .headers()
            .get("x-amz-target")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        let signed = req.headers().contains_key("authorization");
        let body = req.into_body().collect().await.unwrap().to_bytes();
        let input: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let (status, out) = match (
            target.as_str(),
            input["Name"].as_str(),
            input["WithDecryption"].as_bool(),
        ) {
            ("AmazonSSM.GetParameter", Some("/agents/key"), Some(true)) if signed => (
                200,
                serde_json::json!({ "Parameter": { "Name": "/agents/key", "Type": "SecureString", "Value": "s3cr3t", "Version": 1 } }),
            ),
            ("AmazonSSM.GetParameter", Some("/agents/denied"), _) => (
                400,
                serde_json::json!({ "__type": "AccessDeniedException", "message": "no" }),
            ),
            _ => (
                400,
                serde_json::json!({ "__type": "ParameterNotFound", "message": "missing" }),
            ),
        };
        Ok(hyper::Response::builder()
            .status(status)
            .header("content-type", "application/x-amz-json-1.1")
            .body(Full::new(Bytes::from(out.to_string())))
            .unwrap())
    }

    #[tokio::test]
    async fn gets_parameters() {
        let addr = serve_http(serve).await;
        let config = aws_config::defaults(BehaviorVersion::latest())
            .region(Region::new("ap-northeast-1"))
            .endpoint_url(format!("http://{addr}"))
            .credentials_provider(Credentials::new("AKIDTEST", "secret", None, None, "test"))
            .load()
            .await;
        let provider = SsmProvider::new(&config);
        let (answer, _) = provider.resolve(&request("/agents/key")).await.unwrap();
        match answer {
            Answer::Value(v) => assert_eq!(v.primary().unwrap(), b"s3cr3t"),
            other => panic!("{other:?}"),
        }
        assert_eq!(
            provider
                .resolve(&request("/agents/none"))
                .await
                .unwrap_err(),
            FetchError::NotFound
        );
        assert_eq!(
            provider
                .resolve(&request("/agents/denied"))
                .await
                .unwrap_err(),
            FetchError::Denied
        );
    }
}
