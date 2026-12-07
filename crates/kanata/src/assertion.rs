//! Assertions: signed statements kanata adds to routed requests, so that a route's target (a
//! cache) knows which client sent a request and whether kanata injected a credential into it.
//! See `docs/assertion.md` for the format and what a target must check.
//!
//! An assertion is built only from names (the client, the route, secret names hashed with a
//! key of the proxy) and the request's method and URL without its query: never from real values.

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64};
use ring::rand::{SecureRandom as _, SystemRandom};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey};
use ring::{digest, hmac};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::settings;

/// The header carrying the assertion. A value sent by a client is always removed.
pub const HEADER: &str = "x-kanata-assertion";

/// How long an assertion is valid, in seconds.
pub const LIFETIME: i64 = 60;

const TYP: &str = "kanata-assertion+jwt";

/// What an assertion states.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claims {
    /// The proxy (`assertion.issuer`).
    pub iss: String,
    /// The route's rule id.
    pub aud: String,
    /// The client's name.
    pub sub: String,
    /// Where the client sent the request: scheme, host and port.
    pub origin: String,
    /// When kanata carried credentials for the origin through the route (`via_routes`): an
    /// opaque id of what it carried.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Where those credentials are in the request (`header:<name>`, `query:<name>`,
    /// `body:<name>`): what the scope covers. Anything else is the client's own.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inj: Vec<String>,
    /// The method.
    pub htm: String,
    /// The URL sent to the target, without its query.
    pub htu: String,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
}

/// One injected value, as the scope sees it.
pub struct ScopePart<'a> {
    pub secret: &'a str,
    /// For secrets whose value depends on the client and keys (broker sources): the client and
    /// the keys, so that clients never share a scope for different values.
    pub per_client: Option<(&'a str, &'a std::collections::BTreeMap<String, String>)>,
}

/// The signing key, the scope key and the published public keys.
pub struct Assertions {
    issuer: String,
    key: Ed25519KeyPair,
    kid: String,
    scope_key: hmac::Key,
    jwks: Value,
    rng: SystemRandom,
}

impl std::fmt::Debug for Assertions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Assertions")
            .field("issuer", &self.issuer)
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

impl Assertions {
    /// Loads the configured keys, or those in the state directory (generating them on first
    /// use).
    pub fn load(
        config: &settings::Assertion,
        state_dir: &Path,
        default_issuer: &str,
    ) -> Result<Self> {
        let rng = SystemRandom::new();
        let key_path = config
            .key
            .clone()
            .unwrap_or_else(|| state_dir.join("assertion.key"));
        if config.key.is_none() {
            create_once(&key_path, || {
                let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
                    .map_err(|_| anyhow::anyhow!("generate the assertion key"))?;
                Ok(pem("PRIVATE KEY", pkcs8.as_ref()).into_bytes())
            })?;
        }
        let der = read_pem(&key_path, "PRIVATE KEY")?;
        let key = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der)
            .map_err(|_| anyhow::anyhow!("{} is not an Ed25519 key", key_path.display()))?;
        let scope_path = config
            .scope_key
            .clone()
            .unwrap_or_else(|| state_dir.join("assertion-scope.key"));
        if config.scope_key.is_none() {
            create_once(&scope_path, || {
                let mut bytes = [0u8; 32];
                rng.fill(&mut bytes)
                    .map_err(|_| anyhow::anyhow!("generate the scope key"))?;
                Ok(format!("{}\n", STANDARD.encode(bytes)).into_bytes())
            })?;
        }
        let scope_text = fs::read_to_string(&scope_path)
            .with_context(|| format!("read {}", scope_path.display()))?;
        let scope_bytes = STANDARD
            .decode(scope_text.trim())
            .with_context(|| format!("{} must be base64", scope_path.display()))?;
        anyhow::ensure!(
            scope_bytes.len() >= 32,
            "{} must hold at least 32 bytes",
            scope_path.display()
        );
        let mut extra = Vec::new();
        for path in &config.publish {
            extra.extend(read_jwks(path)?);
        }
        let issuer = config
            .issuer
            .clone()
            .unwrap_or_else(|| default_issuer.to_string());
        Ok(Self::new(issuer, key, &scope_bytes, extra, rng))
    }

    fn new(
        issuer: String,
        key: Ed25519KeyPair,
        scope_key: &[u8],
        extra: Vec<Value>,
        rng: SystemRandom,
    ) -> Self {
        let public = key.public_key().as_ref().to_vec();
        let kid = kid(&public);
        let mut keys = vec![jwk(&public, &kid)];
        keys.extend(extra);
        Self {
            issuer,
            key,
            kid,
            scope_key: hmac::Key::new(hmac::HMAC_SHA256, scope_key),
            jwks: json!({ "keys": keys }),
            rng,
        }
    }

    /// The public keys a target verifies assertions with (current and published former ones).
    pub fn jwks(&self) -> &Value {
        &self.jwks
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The scope of what was injected into a request sent through `route`, or `None` when
    /// nothing was.
    pub fn scope(&self, route: &str, parts: &[ScopePart<'_>]) -> Option<String> {
        if parts.is_empty() {
            return None;
        }
        // Length-prefixed fields, so that no two inputs read the same.
        let mut fields: Vec<String> = parts
            .iter()
            .map(|p| {
                let mut f = field(p.secret);
                if let Some((client, keys)) = p.per_client {
                    f.push_str(&field(client));
                    for (k, v) in keys {
                        f.push_str(&field(k));
                        f.push_str(&field(v));
                    }
                }
                f
            })
            .collect();
        fields.sort();
        fields.dedup();
        let mut input = field(route);
        for f in fields {
            input.push_str(&field(&f));
        }
        Some(B64.encode(hmac::sign(&self.scope_key, input.as_bytes())))
    }

    /// A random assertion id.
    pub fn jti(&self) -> String {
        let mut bytes = [0u8; 16];
        // The system generator does not fail on supported platforms; a zero id only weakens
        // replay detection, which is the target's.
        let _ = self.rng.fill(&mut bytes);
        B64.encode(bytes)
    }

    /// Signs the claims.
    pub fn sign(&self, claims: &Claims) -> String {
        let header = json!({ "alg": "EdDSA", "typ": TYP, "kid": self.kid });
        let input = format!(
            "{}.{}",
            B64.encode(header.to_string()),
            B64.encode(serde_json::to_string(claims).expect("claims serialize"))
        );
        let signature = self.key.sign(input.as_bytes());
        format!("{input}.{}", B64.encode(signature.as_ref()))
    }
}

/// What a target expects of an assertion.
pub struct Expect<'a> {
    pub aud: &'a str,
    pub htm: &'a str,
    pub htu: &'a str,
    pub now: i64,
}

/// Why an assertion is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    #[error("malformed")]
    Malformed,
    #[error("unknown key")]
    UnknownKey,
    #[error("bad signature")]
    BadSignature,
    #[error("expired")]
    Expired,
    #[error("wrong audience")]
    Audience,
    #[error("another request")]
    Request,
}

/// Verifies an assertion as a target must (the reference for `docs/assertion.md`).
pub fn verify(jwks: &Value, token: &str, expect: &Expect<'_>) -> Result<Claims, VerifyError> {
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(VerifyError::Malformed);
    };
    let header: Value = B64
        .decode(h)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or(VerifyError::Malformed)?;
    if header["alg"] != "EdDSA" || header["typ"] != TYP {
        return Err(VerifyError::Malformed);
    }
    let kid = header["kid"].as_str().ok_or(VerifyError::Malformed)?;
    let x = jwks["keys"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|k| k["kid"] == kid && k["kty"] == "OKP" && k["crv"] == "Ed25519")
        .and_then(|k| k["x"].as_str())
        .ok_or(VerifyError::UnknownKey)?;
    let public = B64.decode(x).map_err(|_| VerifyError::UnknownKey)?;
    let signature = B64.decode(s).map_err(|_| VerifyError::Malformed)?;
    UnparsedPublicKey::new(&ED25519, public)
        .verify(format!("{h}.{p}").as_bytes(), &signature)
        .map_err(|_| VerifyError::BadSignature)?;
    let claims: Claims = B64
        .decode(p)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or(VerifyError::Malformed)?;
    if expect.now >= claims.exp || claims.iat > expect.now + 5 {
        return Err(VerifyError::Expired);
    }
    if claims.aud != expect.aud {
        return Err(VerifyError::Audience);
    }
    if claims.htm != expect.htm || claims.htu != expect.htu {
        return Err(VerifyError::Request);
    }
    Ok(claims)
}

fn field(text: &str) -> String {
    format!("{}:{text}", text.len())
}

fn kid(public: &[u8]) -> String {
    let hash = digest::digest(&digest::SHA256, public);
    B64.encode(&hash.as_ref()[..12])
}

fn jwk(public: &[u8], kid: &str) -> Value {
    json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "x": B64.encode(public),
        "kid": kid,
        "use": "sig",
        "alg": "EdDSA",
    })
}

fn pem(label: &str, der: &[u8]) -> String {
    let body = STANDARD.encode(der);
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).expect("base64 is ASCII"))
        .collect();
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        lines.join("\n")
    )
}

fn read_pem(path: &Path, label: &str) -> Result<Vec<u8>> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let body = text
        .split_once(&begin)
        .and_then(|(_, rest)| rest.split_once(&end))
        .map(|(body, _)| body)
        .with_context(|| format!("{} has no {label}", path.display()))?;
    let joined: String = body.split_whitespace().collect();
    STANDARD
        .decode(joined)
        .with_context(|| format!("{} is not valid PEM", path.display()))
}

/// The keys of a JWKS file, or the key of a JWK file.
fn read_jwks(path: &PathBuf) -> Result<Vec<Value>> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let value: Value =
        serde_json::from_str(&text).with_context(|| format!("{} is not JSON", path.display()))?;
    let keys = match value.get("keys").and_then(Value::as_array) {
        Some(keys) => keys.clone(),
        None => vec![value],
    };
    for k in &keys {
        anyhow::ensure!(
            k["kty"] == "OKP"
                && k["crv"] == "Ed25519"
                && k["kid"].is_string()
                && k.get("d").is_none(),
            "{}: published keys must be public Ed25519 JWKs with a kid",
            path.display()
        );
    }
    Ok(keys)
}

/// Creates a file with mode 600 once: written aside and linked into place, so that processes
/// starting together on the same state directory end up with the same content.
fn create_once(path: &Path, content: impl FnOnce() -> Result<Vec<u8>>) -> Result<()> {
    if path.exists() {
        return Ok(());
    }
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    }
    let mut staged = path.as_os_str().to_owned();
    staged.push(format!(".{}.new", std::process::id()));
    let staged = PathBuf::from(staged);
    let _ = fs::remove_file(&staged);
    let bytes = content()?;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&staged)
        .and_then(|mut f| f.write_all(&bytes))
        .with_context(|| format!("write {}", staged.display()))?;
    let linked = fs::hard_link(&staged, path);
    let _ = fs::remove_file(&staged);
    match linked {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e).with_context(|| format!("write {}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The keys of the published test vectors (never used outside tests).
    fn fixed() -> Assertions {
        let key = Ed25519KeyPair::from_seed_unchecked(&[7u8; 32]).unwrap();
        Assertions::new(
            "kanata.test".into(),
            key,
            &[9u8; 32],
            vec![],
            SystemRandom::new(),
        )
    }

    fn claims() -> Claims {
        Claims {
            iss: "kanata.test".into(),
            aud: "registry/allow/via-cache".into(),
            sub: "ws-12".into(),
            origin: "https://registry.example.com".into(),
            scope: fixed().scope(
                "registry/allow/via-cache",
                &[ScopePart {
                    secret: "registry-token",
                    per_client: None,
                }],
            ),
            inj: vec!["header:authorization".into()],
            htm: "GET".into(),
            htu: "https://cache.internal/registry/pkg/a".into(),
            iat: 1_800_000_000,
            exp: 1_800_000_000 + LIFETIME,
            jti: "AAAAAAAAAAAAAAAAAAAAAA".into(),
        }
    }

    /// The published vectors: tokens and what a target must decide.
    fn vectors() -> Value {
        let a = fixed();
        let good = a.sign(&claims());
        let mut tampered = good.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        let expect = json!({
            "aud": "registry/allow/via-cache",
            "htm": "GET",
            "htu": "https://cache.internal/registry/pkg/a",
            "now": 1_800_000_010,
        });
        let with = |key: &str, value: Value| {
            let mut e = expect.clone();
            e[key] = value;
            e
        };
        let mut other_key = claims();
        other_key.sub = "ws-13".into();
        let foreign = Assertions::new(
            "kanata.test".into(),
            Ed25519KeyPair::from_seed_unchecked(&[8u8; 32]).unwrap(),
            &[9u8; 32],
            vec![],
            SystemRandom::new(),
        )
        .sign(&other_key);
        json!({
            "jwks": a.jwks(),
            "claims": claims(),
            "cases": [
                { "name": "valid", "token": good, "expect": expect, "error": null },
                { "name": "tampered signature", "token": tampered, "expect": expect, "error": "bad signature" },
                { "name": "unknown key", "token": foreign, "expect": expect, "error": "unknown key" },
                { "name": "expired", "token": good, "expect": with("now", json!(1_800_000_000 + LIFETIME)), "error": "expired" },
                { "name": "another route", "token": good, "expect": with("aud", json!("registry/allow/other")), "error": "wrong audience" },
                { "name": "another method", "token": good, "expect": with("htm", json!("POST")), "error": "another request" },
                { "name": "another URL", "token": good, "expect": with("htu", json!("https://cache.internal/registry/pkg/b")), "error": "another request" },
            ],
        })
    }

    const VECTORS: &str = "../../docs/assertion-vectors.json";

    /// The vectors in the repository match the code. `KANATA_UPDATE_VECTORS=1 cargo test -p
    /// kanata assertion` writes them.
    #[test]
    fn published_vectors_are_current() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(VECTORS);
        let text = format!("{}\n", serde_json::to_string_pretty(&vectors()).unwrap());
        if std::env::var_os("KANATA_UPDATE_VECTORS").is_some() {
            fs::write(&path, &text).unwrap();
        }
        let published = fs::read_to_string(&path).unwrap_or_default();
        assert_eq!(
            published, text,
            "run `KANATA_UPDATE_VECTORS=1 cargo test -p kanata assertion`"
        );
    }

    #[test]
    fn vectors_verify_as_stated() {
        let v = vectors();
        for case in v["cases"].as_array().unwrap() {
            let e = &case["expect"];
            let result = verify(
                &v["jwks"],
                case["token"].as_str().unwrap(),
                &Expect {
                    aud: e["aud"].as_str().unwrap(),
                    htm: e["htm"].as_str().unwrap(),
                    htu: e["htu"].as_str().unwrap(),
                    now: e["now"].as_i64().unwrap(),
                },
            );
            match case["error"].as_str() {
                None => assert_eq!(result.unwrap(), claims(), "{}", case["name"]),
                Some(error) => {
                    assert_eq!(result.unwrap_err().to_string(), error, "{}", case["name"])
                }
            }
        }
    }

    #[test]
    fn scopes_depend_on_names_and_per_client_values() {
        let a = fixed();
        let one = |secret, per_client| a.scope("r/allow/x", &[ScopePart { secret, per_client }]);
        assert_eq!(a.scope("r/allow/x", &[]), None);
        assert_eq!(one("k", None), one("k", None));
        assert_ne!(one("k", None), one("j", None));
        // Another route, another scope.
        assert_ne!(
            one("k", None),
            a.scope(
                "r/allow/y",
                &[ScopePart {
                    secret: "k",
                    per_client: None
                }]
            )
        );
        // Values that depend on the client are never shared between clients.
        let keys = std::collections::BTreeMap::new();
        assert_ne!(one("k", Some(("c1", &keys))), one("k", Some(("c2", &keys))));
    }

    #[test]
    fn generates_keys_once_with_mode_600() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let config = settings::Assertion::default();
        let a = Assertions::load(&config, dir.path(), "proxy.internal").unwrap();
        let b = Assertions::load(&config, dir.path(), "proxy.internal").unwrap();
        assert_eq!(a.jwks(), b.jwks());
        assert_eq!(a.issuer(), "proxy.internal");
        for name in ["assertion.key", "assertion-scope.key"] {
            let mode = fs::metadata(dir.path().join(name))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{name}");
        }
        // Only public keys are published.
        assert!(a.jwks()["keys"][0].get("d").is_none());
    }
}
