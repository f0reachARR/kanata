//! AWS SigV4 through a broker rule: the client signs with its placeholder, a test broker signs
//! again with the real credentials kanata fetched (from a `file` source), and the test upstream's
//! echo is verified against those credentials.

mod common;

use std::path::Path;
use std::time::SystemTime;

use aws_credential_types::Credentials;
use aws_sigv4::http_request::{
    PayloadChecksumKind, PercentEncodingMode, SignableBody, SignableRequest, SigningSettings,
    UriPathNormalizationMode, sign,
};
use aws_sigv4::sign::v4;
use common::{send, start_upstream};
use kanata::server::{self, Running};
use kanata_secrets::grpc::pb;

const REAL_KEY: &str = "AKIDREALREALREAL";
const REAL_SECRET: &str = "real/secret/access/key";

/// What a SigV4 request is signed over, from its headers.
fn payload<'a>(content_sha: Option<&str>, body: &'a [u8]) -> SignableBody<'a> {
    match content_sha {
        Some("UNSIGNED-PAYLOAD") => SignableBody::UnsignedPayload,
        Some("STREAMING-UNSIGNED-PAYLOAD-TRAILER") => SignableBody::StreamingUnsignedPayloadTrailer,
        Some(hash) => SignableBody::Precomputed(hash.to_string()),
        None => SignableBody::Bytes(body),
    }
}

/// Signs a request; returns the headers to add (`authorization`, `x-amz-date`, ...).
#[allow(clippy::too_many_arguments)]
fn signature(
    key: &str,
    secret: &str,
    region: &str,
    service: &str,
    time: SystemTime,
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: SignableBody<'_>,
) -> Vec<(String, String)> {
    let identity = Credentials::new(key, secret, None, None, "test").into();
    let mut settings = SigningSettings::default();
    settings.payload_checksum_kind = PayloadChecksumKind::NoHeader;
    if service == "s3" {
        settings.percent_encoding_mode = PercentEncodingMode::Single;
        settings.uri_path_normalization_mode = UriPathNormalizationMode::Disabled;
    }
    let params = v4::SigningParams::builder()
        .identity(&identity)
        .region(region)
        .name(service)
        .time(time)
        .settings(settings)
        .build()
        .unwrap()
        .into();
    let request = SignableRequest::new(
        method,
        url,
        headers.iter().map(|(n, v)| (n.as_str(), v.as_str())),
        body,
    )
    .unwrap();
    let (instructions, _) = sign(request, &params).unwrap().into_parts();
    instructions
        .headers()
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .collect()
}

/// `Credential=<key>/<date>/<region>/<service>/aws4_request`, `SignedHeaders=...`,
/// `Signature=...` of an `authorization` header.
struct Authorization {
    key: String,
    region: String,
    service: String,
    signed_headers: Vec<String>,
    signature: String,
}

fn parse_authorization(value: &str) -> Option<Authorization> {
    let rest = value.strip_prefix("AWS4-HMAC-SHA256 ")?;
    let mut credential = None;
    let mut signed_headers = None;
    let mut signature = None;
    for part in rest.split(',') {
        let (name, value) = part.trim().split_once('=')?;
        match name {
            "Credential" => credential = Some(value.to_string()),
            "SignedHeaders" => signed_headers = Some(value.to_string()),
            "Signature" => signature = Some(value.to_string()),
            _ => {}
        }
    }
    let credential = credential?;
    let scope: Vec<&str> = credential.split('/').collect();
    let [key, _date, region, service, "aws4_request"] = scope[..] else {
        return None;
    };
    Some(Authorization {
        key: key.to_string(),
        region: region.to_string(),
        service: service.to_string(),
        signed_headers: signed_headers?.split(';').map(str::to_string).collect(),
        signature: signature?,
    })
}

/// `20261207T010203Z`.
fn parse_amz_date(value: &str) -> Option<SystemTime> {
    let n = |r: std::ops::Range<usize>| value.get(r)?.parse::<u16>().ok();
    let month = time::Month::try_from(u8::try_from(n(4..6)?).ok()?).ok()?;
    let date = time::Date::from_calendar_date(i32::from(n(0..4)?), month, n(6..8)? as u8).ok()?;
    let at = time::Time::from_hms(n(9..11)? as u8, n(11..13)? as u8, n(13..15)? as u8).ok()?;
    Some(time::PrimitiveDateTime::new(date, at).assume_utc().into())
}

fn header<'h>(headers: &'h [pb::Header], name: &str) -> Option<&'h str> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .and_then(|h| std::str::from_utf8(&h.value).ok())
}

fn refuse(status: u32, why: &str) -> pb::RewriteResponse {
    pb::RewriteResponse {
        state: vec![],
        message: Some(pb::rewrite_response::Message::Response(pb::HttpResponse {
            status,
            headers: vec![],
            body: why.as_bytes().to_vec(),
        })),
    }
}

/// A SigV4 broker rule: drops the client's signature and signs again with the slot's value
/// (`{"access_key_id": ..., "secret_access_key": ...}`), for the region and service the client
/// signed for.
#[derive(Clone, Default)]
struct Signer;

impl Signer {
    fn transform(call: pb::RewriteRequest) -> pb::RewriteResponse {
        assert_eq!(call.rule, "sigv4");
        let Some(pb::rewrite_request::Message::Request(request)) = call.message else {
            panic!("a broker rule gets a request");
        };
        let creds: serde_json::Value =
            serde_json::from_slice(&call.values["creds"].fields["value"]).unwrap();
        let Some(client) = header(&request.headers, "authorization").and_then(parse_authorization)
        else {
            return refuse(400, "not a SigV4 request");
        };
        if !["us-east-1"].contains(&client.region.as_str())
            || !["s3", "bedrock"].contains(&client.service.as_str())
        {
            return refuse(403, "region or service not allowed");
        }
        let content_sha = header(&request.headers, "x-amz-content-sha256").map(str::to_string);
        if request.body_omitted {
            match content_sha.as_deref() {
                None => return refuse(400, "a body that was not read needs x-amz-content-sha256"),
                Some("STREAMING-AWS4-HMAC-SHA256-PAYLOAD") => {
                    return refuse(400, "turn off chunked signing");
                }
                Some(_) => {}
            }
        }
        let kept: Vec<(String, String)> = request
            .headers
            .iter()
            .filter(|h| {
                !["authorization", "x-amz-date", "x-amz-security-token"]
                    .contains(&h.name.to_ascii_lowercase().as_str())
            })
            .map(|h| {
                (
                    h.name.clone(),
                    String::from_utf8(h.value.clone()).unwrap_or_default(),
                )
            })
            .collect();
        let added = signature(
            creds["access_key_id"].as_str().unwrap(),
            creds["secret_access_key"].as_str().unwrap(),
            &client.region,
            &client.service,
            SystemTime::now(),
            &request.method,
            &request.url,
            &kept,
            payload(content_sha.as_deref(), &request.body),
        );
        let headers = kept
            .into_iter()
            .chain(added)
            .map(|(name, value)| pb::Header {
                name,
                value: value.into_bytes(),
            })
            .collect();
        // A broker that wrongly returns a body for one it did not get.
        let body =
            if request.body_omitted && header(&request.headers, "x-test-return-body").is_some() {
                b"not the client's".to_vec()
            } else {
                request.body.clone()
            };
        pb::RewriteResponse {
            state: vec![],
            message: Some(pb::rewrite_response::Message::Request(pb::HttpRequest {
                headers,
                body,
                ..request
            })),
        }
    }
}

#[tonic::async_trait]
impl pb::broker_server::Broker for Signer {
    async fn resolve(
        &self,
        _: tonic::Request<pb::Target>,
    ) -> Result<tonic::Response<pb::Resolution>, tonic::Status> {
        Err(tonic::Status::unimplemented("signs only"))
    }

    async fn rewrite(
        &self,
        request: tonic::Request<pb::RewriteRequest>,
    ) -> Result<tonic::Response<pb::RewriteResponse>, tonic::Status> {
        Ok(tonic::Response::new(Self::transform(request.into_inner())))
    }
}

fn serve(path: &Path) {
    let listener = tokio::net::UnixListener::bind(path).unwrap();
    let incoming = futures_util::stream::unfold(listener, |l| async move {
        let r = l.accept().await.map(|(s, _)| s);
        Some((r, l))
    });
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(pb::broker_server::BrokerServer::new(Signer))
            .serve_with_incoming(incoming),
    );
}

const CONFIG: &str = r#"
api_version = "v1"

[secret_sources.signer]
type = "grpc"
endpoint = "unix:DIR/signer.sock"

[secret_sources.files]
type = "file"

[secrets.aws]
source = "files"
ref = "DIR/secrets/aws.json"

[rulesets.aws.slots.creds]
placeholder = "AKIA{id}"
hints = { env = ["AWS_ACCESS_KEY_ID"] }

[[rulesets.aws.allow]]
hosts = ["localhost"]
paths = ["/aws/**"]
allow_private = true

[[rulesets.aws.broker]]
name = "sigv4"
source = "signer"
slots = ["creds"]
hosts = ["localhost"]
paths = ["/aws/**"]
may_change = ["headers"]
body = "if-read"
placeholders = true

[profiles.p]
rulesets = ["aws"]
secrets = { "aws.creds" = "aws" }

[[clients]]
name = "me"
source = "127.0.0.1/32"
profile = "p"
"#;

struct Env {
    running: Running,
    dir: tempfile::TempDir,
}

async fn start() -> Env {
    start_with("").await
}

/// With more `[limits]` settings.
async fn start_with(limits: &str) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let upstream = start_upstream(dir.path()).await;
    let secrets = dir.path().join("secrets");
    std::fs::create_dir(&secrets).unwrap();
    std::fs::write(
        secrets.join("aws.json"),
        serde_json::json!({ "access_key_id": REAL_KEY, "secret_access_key": REAL_SECRET })
            .to_string(),
    )
    .unwrap();
    serve(&dir.path().join("signer.sock"));
    let settings = common::settings(
        dir.path(),
        &CONFIG.replace("DIR", &dir.path().display().to_string()),
        &format!(
            r#"
mode = "static"
[listen]
http = ["127.0.0.1:0"]
https = ["127.0.0.1:0"]
interception = "none"
[admin]
socket = "{{dir}}/admin.sock"
[private]
allow = ["127.0.0.0/8"]
[upstream]
ca = ["{cert}"]
connect_to = ["localhost:443={tls}"]
[secrets]
file_refs = ["{{dir}}/secrets/"]
[limits]
body_scan = 1024
{limits}
[log]
file = "{{dir}}/requests.jsonl"
"#,
            cert = upstream.cert.display(),
            tls = upstream.tls,
        ),
    );
    let running = server::start(settings).await.unwrap();
    Env { running, dir }
}

impl Env {
    /// Sends a request signed as an AWS SDK would, with the client's placeholder.
    async fn send_signed(
        &self,
        service: &str,
        path: &str,
        extra: &[(&str, &str)],
        body: &str,
    ) -> common::Reply {
        self.send_signed_with(service, path, extra, body, false)
            .await
    }

    /// [`Env::send_signed`]; `chunked` sends the body in four chunks, without a length.
    async fn send_signed_with(
        &self,
        service: &str,
        path: &str,
        extra: &[(&str, &str)],
        body: &str,
        chunked: bool,
    ) -> common::Reply {
        let placeholder = common::placeholder(self.running.http[0], "aws.creds").await;
        assert!(placeholder.starts_with("AKIA"), "{placeholder}");
        let mut headers: Vec<(String, String)> = vec![("host".into(), "localhost".into())];
        headers.extend(extra.iter().map(|(n, v)| (n.to_string(), v.to_string())));
        let content_sha = extra
            .iter()
            .find(|(n, _)| *n == "x-amz-content-sha256")
            .map(|(_, v)| *v);
        let added = signature(
            &placeholder,
            "the-client-has-no-secret",
            "us-east-1",
            service,
            SystemTime::now(),
            "PUT",
            &format!("https://localhost{path}"),
            &headers,
            payload(content_sha, body.as_bytes()),
        );
        headers.extend(added);
        let headers: Vec<(&str, &str)> = headers
            .iter()
            .filter(|(n, _)| n != "host")
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        let ca = self.dir.path().join("state/ca.pem");
        if chunked {
            let size = body.len().div_ceil(4).max(1);
            let chunks = body
                .as_bytes()
                .chunks(size)
                .map(|c| String::from_utf8(c.to_vec()).unwrap())
                .collect();
            return common::send_chunks(
                self.running.https[0],
                Some(&ca),
                "localhost",
                "PUT",
                path,
                &headers,
                chunks,
            )
            .await;
        }
        send(
            self.running.https[0],
            Some(&ca),
            "localhost",
            "PUT",
            path,
            &headers,
            body,
        )
        .await
    }
}

/// Checks the echoed request's signature against `secret`, the way AWS would.
fn verify(echo: &serde_json::Value, secret: &str) -> Authorization {
    let (auth, expected) = recompute(echo, secret);
    assert_eq!(auth.signature, expected, "signature of {echo}");
    auth
}

/// The echoed request's `authorization`, and the signature `secret` gives for it.
fn recompute(echo: &serde_json::Value, secret: &str) -> (Authorization, String) {
    let headers = echo["headers"].as_object().unwrap();
    let get = |name: &str| headers.get(name).and_then(|v| v.as_str());
    let auth = parse_authorization(get("authorization").unwrap()).unwrap();
    let time = parse_amz_date(get("x-amz-date").unwrap()).unwrap();
    // Over HTTP/2 the upstream sees the authority, not a `host` header, and an absolute URI.
    let uri = echo["uri"].as_str().unwrap();
    let url = if uri.starts_with("https://") {
        uri.to_string()
    } else {
        format!("https://localhost{uri}")
    };
    let signed: Vec<(String, String)> = auth
        .signed_headers
        .iter()
        .map(|n| match (n.as_str(), get(n)) {
            (_, Some(v)) => (n.clone(), v.to_string()),
            ("host", None) => (n.clone(), "localhost".to_string()),
            (_, None) => panic!("signed header {n} missing from {echo}"),
        })
        .collect();
    let body = echo["body"].as_str().unwrap().as_bytes().to_vec();
    let added = signature(
        &auth.key,
        secret,
        &auth.region,
        &auth.service,
        time,
        echo["method"].as_str().unwrap(),
        &url,
        &signed,
        payload(get("x-amz-content-sha256"), &body),
    );
    let expected = added
        .iter()
        .find(|(n, _)| n == "authorization")
        .and_then(|(_, v)| parse_authorization(v))
        .unwrap();
    (auth, expected.signature)
}

#[tokio::test]
async fn signs_small_bodies_with_their_hash() {
    let env = start().await;
    let body = r#"{"prompt":"hello"}"#;
    let reply = env
        .send_signed(
            "bedrock",
            "/aws/model/invoke",
            &[("content-type", "application/json")],
            body,
        )
        .await;
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert_eq!(reply.body["body"], body);
    let auth = verify(&reply.body, REAL_SECRET);
    assert_eq!(auth.key, REAL_KEY);
    assert_eq!(auth.service, "bedrock");
    // The check tells signatures apart: the client's own secret does not verify.
    let (auth, other) = recompute(&reply.body, "the-client-has-no-secret");
    assert_ne!(auth.signature, other);
    // The placeholder never reaches the upstream.
    let echoed = reply.body["headers"].to_string();
    let placeholder = common::placeholder(env.running.http[0], "aws.creds").await;
    assert!(!echoed.contains(&placeholder), "{echoed}");
}

#[tokio::test]
async fn streams_unread_bodies_signed_without_them() {
    let env = start().await;
    let body = "x".repeat(4096);
    let reply = env
        .send_signed(
            "s3",
            "/aws/bucket/object",
            &[("x-amz-content-sha256", "UNSIGNED-PAYLOAD")],
            &body,
        )
        .await;
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert_eq!(reply.body["body"].as_str().unwrap().len(), 4096);
    assert_eq!(reply.body["headers"]["content-length"], "4096");
    assert_eq!(verify(&reply.body, REAL_SECRET).key, REAL_KEY);

    // aws-chunked with an unsigned trailing checksum: the encoding and framing stay the client's.
    let chunked = format!("1000\r\n{body}\r\n0\r\nx-amz-checksum-crc32:AAAAAA==\r\n\r\n");
    let decoded = body.len().to_string();
    let reply = env
        .send_signed(
            "s3",
            "/aws/bucket/chunked",
            &[
                ("content-encoding", "aws-chunked"),
                ("x-amz-content-sha256", "STREAMING-UNSIGNED-PAYLOAD-TRAILER"),
                ("x-amz-decoded-content-length", &decoded),
                ("x-amz-trailer", "x-amz-checksum-crc32"),
            ],
            &chunked,
        )
        .await;
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert_eq!(reply.body["body"], chunked);
    assert_eq!(reply.body["headers"]["content-encoding"], "aws-chunked");
    assert_eq!(
        reply.body["headers"]["x-amz-decoded-content-length"],
        decoded
    );
    assert_eq!(verify(&reply.body, REAL_SECRET).key, REAL_KEY);
}

#[tokio::test]
async fn the_broker_refuses_what_it_cannot_sign() {
    let env = start().await;
    let body = "x".repeat(4096);
    // An unread body without a payload hash cannot be signed.
    let reply = env
        .send_signed("bedrock", "/aws/model/invoke", &[], &body)
        .await;
    assert_eq!(reply.status, 400, "{:?}", reply.body);
    // Chunks signed with the client's key cannot be signed again.
    let reply = env
        .send_signed(
            "s3",
            "/aws/bucket/object",
            &[("x-amz-content-sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD")],
            &body,
        )
        .await;
    assert_eq!(reply.status, 400, "{:?}", reply.body);
    let log = std::fs::read_to_string(env.dir.path().join("requests.jsonl")).unwrap();
    assert!(log.contains("\"decision\":\"answered\""), "{log}");
}

/// What an SDK sends besides the signature: a query, `expect`, checksums and invocation ids, a
/// small `aws-chunked` body the broker gets whole (without `content-encoding`, which kanata keeps
/// for itself). Everything the broker signs reaches the upstream as signed.
#[tokio::test]
async fn signs_what_sdks_send() {
    let env = start().await;
    let chunked = "5\r\nhello\r\n0\r\nx-amz-checksum-crc32:NhCmhg==\r\n\r\n";
    let reply = env
        .send_signed(
            "s3",
            "/aws/bucket/small?x-id=PutObject",
            &[
                ("content-encoding", "aws-chunked"),
                ("x-amz-content-sha256", "STREAMING-UNSIGNED-PAYLOAD-TRAILER"),
                ("x-amz-decoded-content-length", "5"),
                ("x-amz-trailer", "x-amz-checksum-crc32"),
                ("expect", "100-continue"),
                (
                    "amz-sdk-invocation-id",
                    "0b4c4e2c-8f5b-4b5e-9d6f-000000000000",
                ),
                ("amz-sdk-request", "attempt=1; max=3"),
                ("content-md5", "XUFAKrxLKna5cZ2REBfFkg=="),
            ],
            chunked,
        )
        .await;
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert_eq!(reply.body["body"], chunked);
    assert_eq!(reply.body["headers"]["content-encoding"], "aws-chunked");
    assert!(
        reply.body["uri"]
            .as_str()
            .unwrap()
            .ends_with("/aws/bucket/small?x-id=PutObject"),
        "{:?}",
        reply.body
    );
    let auth = verify(&reply.body, REAL_SECRET);
    assert_eq!(auth.key, REAL_KEY);
    for signed in [
        "amz-sdk-invocation-id",
        "content-md5",
        "x-amz-content-sha256",
    ] {
        assert!(auth.signed_headers.iter().any(|h| h == signed), "{signed}");
    }
}

/// Broker rules count against the per-client limits of sign rewrites, which are settings.
#[tokio::test]
async fn broker_rules_are_rate_limited_by_settings() {
    let env = start_with("sign_rate = 0.001\nsign_burst = 1").await;
    let first = env
        .send_signed("bedrock", "/aws/model/invoke", &[], "{}")
        .await;
    assert_eq!(first.status, 200, "{:?}", first.body);
    let second = env
        .send_signed("bedrock", "/aws/model/invoke", &[], "{}")
        .await;
    assert_eq!(second.status, 503, "{:?}", second.body);
    assert_eq!(second.headers["x-kanata-reason"], "rate-limited");
}

/// A body of unknown length over the limit is streamed as it came, signed without it.
#[tokio::test]
async fn streams_unread_chunked_bodies() {
    let env = start().await;
    let body = "y".repeat(4096);
    let reply = env
        .send_signed_with(
            "s3",
            "/aws/bucket/chunked-upload",
            &[("x-amz-content-sha256", "UNSIGNED-PAYLOAD")],
            &body,
            true,
        )
        .await;
    assert_eq!(reply.status, 200, "{:?}", reply.body);
    assert_eq!(reply.body["body"], body);
    assert!(reply.body["headers"].get("content-length").is_none());
    assert_eq!(verify(&reply.body, REAL_SECRET).key, REAL_KEY);
}

/// A broker that returns a body for an omitted one fails the request; nothing is sent.
#[tokio::test]
async fn a_body_for_an_omitted_one_fails() {
    let env = start().await;
    let body = "z".repeat(4096);
    let reply = env
        .send_signed(
            "s3",
            "/aws/bucket/object",
            &[
                ("x-amz-content-sha256", "UNSIGNED-PAYLOAD"),
                ("x-test-return-body", "1"),
            ],
            &body,
        )
        .await;
    assert_eq!(reply.status, 502, "{:?}", reply.body);
    assert_eq!(reply.headers["x-kanata-reason"], "rewrite-failed");
}
