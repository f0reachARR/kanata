use super::*;
use crate::compile::{DnsMode, Settings, compile};
use crate::config::Config;
use crate::testutil;

const CONFIG: &str = r#"
api_version = "v1"
[secret_sources.env]
type = "env"
[secrets.anthropic]
source = "env"
ref = "KANATA_ANTHROPIC"
[secrets.gh]
source = "env"
ref = "KANATA_GH"
[secrets.k12]
source = "env"
ref = "KANATA_K12"
[secrets.k34]
source = "env"
ref = "KANATA_K34"
[secrets.maps]
source = "env"
ref = "KANATA_MAPS"
[secrets.fixed]
source = "env"
ref = "KANATA_FIXED"

[rulesets.guard]
[[rulesets.guard.deny]]
name = "github-no-delete"
hosts = ["api.github.com"]
methods = ["DELETE"]
[[rulesets.guard.allow]]
hosts = ["api.github.com", "example.org"]
[[rulesets.guard.allow]]
hosts = ["upload.example.org"]
on_unscannable = "block"
[[rulesets.guard.relay]]
hosts = ["*.docker.io"]
mode = "passthrough"
[[rulesets.guard.relay]]
hosts = ["github.com"]
ports = [22]
mode = "tunnel"

[rulesets.anthropic.slots.api_key]
placeholder = "sk-ant-{id}"
[[rulesets.anthropic.inject]]
slot = "api_key"
hosts = ["api.anthropic.com"]
header = "x-api-key"
refresh_on_status = [401]

[rulesets.github.slots.token]
placeholder = "ghp_{id}"
[[rulesets.github.inject]]
slot = "token"
hosts = ["github.com"]
header = "authorization"
format = "basic-password"
username = "x-access-token"

[rulesets.kintone.slots.token]
placeholder = "kintone-{id}"
[[rulesets.kintone.inject]]
slot = "token"
hosts = ["*.cybozu.com"]
header = "x-cybozu-api-token"
paths = ["/k/v1/**"]
keys = { app = ["query.app", "body_json.app"] }

[rulesets.maps.slots.key]
placeholder = "maps-{id}"
[[rulesets.maps.inject]]
slot = "key"
hosts = ["maps.example.com"]
in = "query"
param = "key"

[rulesets.fixed.slots.key]
placeholder = "fixed-{id}"
[[rulesets.fixed.inject]]
slot = "key"
hosts = ["fixed.example.com"]
header = "x-key"
mode = "set"
[rulesets.fixed.slots.other]
placeholder = "other-{id}"
[[rulesets.fixed.inject]]
slot = "other"
hosts = ["fixed.example.com"]
header = "x-other"

[rulesets.body.slots.key]
placeholder = "body-{id}"
[[rulesets.body.inject]]
slot = "key"
hosts = ["body.example.com"]
in = "body"
param = "token"

[profiles.p]
rulesets = ["guard", "anthropic", "github", "kintone", "maps", "fixed", "body"]
[profiles.p.secrets]
"anthropic.api_key" = "anthropic"
"github.token" = "gh"
"maps.key" = "maps"
"fixed.key" = "fixed"
"fixed.other" = "maps"
"body.key" = "maps"
"kintone.token" = [
  { when = { app = "12" }, secret = "k12" },
  { when = { app = "34" }, secret = "k34" },
]
[rulesets.alt]
[[rulesets.alt.allow]]
hosts = ["a.example"]
ports = [8080]

[profiles.watch]
rulesets = ["guard", "alt"]
mode = "monitor"

[[clients]]
name = "c"
source = "10.0.0.0/24"
profile = "p"
[[clients]]
name = "w"
source = "10.0.1.0/24"
profile = "watch"
"#;

fn settings() -> Settings {
    Settings {
        dns_mode: DnsMode::FakeIp,
        interception: true,
        env_refs: vec!["KANATA_".into()],
        ..Default::default()
    }
}

fn effective(client: &str) -> Effective {
    testutil::effective(CONFIG, &settings(), client)
}

fn placeholders() -> Vec<Placeholder> {
    [
        ("anthropic.api_key", "sk-ant-AAAAAAAAAAAAAAAA"),
        ("github.token", "ghp_BBBBBBBBBBBBBBBB"),
        ("kintone.token", "kintone-CCCCCCCCCCCCCCCC"),
        ("maps.key", "maps-DDDDDDDDDDDDDDDD"),
        ("fixed.key", "fixed-EEEEEEEEEEEEEEEE"),
        ("fixed.other", "other-FFFFFFFFFFFFFFFF"),
        ("body.key", "body-GGGGGGGGGGGGGGGG"),
    ]
    .into_iter()
    .map(|(slot, value)| Placeholder {
        slot: slot.into(),
        field: String::new(),
        value: value.into(),
    })
    .collect()
}

struct Req {
    host: String,
    tls: bool,
    port: u16,
    method: String,
    path: String,
    headers: Vec<(String, Vec<u8>)>,
    body: Option<Vec<u8>>,
    dns_name: Option<String>,
}

impl Req {
    fn https(host: &str, path: &str) -> Self {
        Self {
            host: host.into(),
            tls: true,
            port: 443,
            method: "GET".into(),
            path: path.into(),
            headers: vec![],
            body: None,
            dns_name: None,
        }
    }

    fn method(mut self, m: &str) -> Self {
        self.method = m.into();
        self
    }

    fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.into(), value.as_bytes().to_vec()));
        self
    }

    fn json(mut self, body: &str) -> Self {
        self.headers
            .push(("content-type".into(), b"application/json".to_vec()));
        self.body = Some(body.as_bytes().to_vec());
        self
    }

    fn form(mut self, body: &str) -> Self {
        self.headers.push((
            "content-type".into(),
            b"application/x-www-form-urlencoded".to_vec(),
        ));
        self.body = Some(body.as_bytes().to_vec());
        self
    }

    fn head(&self) -> Head<'_> {
        Head {
            host: &self.host,
            sni: self.tls.then_some(self.host.as_str()),
            tls: self.tls,
            port: self.port,
            dns_name: self.dns_name.as_deref(),
            method: &self.method,
            path_and_query: &self.path,
            headers: &self.headers,
        }
    }

    fn body(&self) -> Body<'_> {
        match &self.body {
            Some(b) => Body::Complete(b),
            None => Body::Empty,
        }
    }

    /// Checks and plans. Returns the plan or the block reason.
    fn run(&self, e: &Effective) -> Result<Plan, BlockReason> {
        let head = self.head();
        let verdict = e.check(&head).map_err(|b| b.reason)?;
        e.plan(&head, &verdict, self.body(), &placeholders())
            .map_err(|b| b.reason)
    }

    /// Runs and applies with "real-<secret>" values.
    fn inject(&mut self, e: &Effective) -> Plan {
        let plan = self.run(e).unwrap();
        let values: Vec<Vec<u8>> = plan
            .items
            .iter()
            .map(|i| format!("real-{}", i.secret).into_bytes())
            .collect();
        let refs: Vec<Option<&[u8]>> = values.iter().map(|v| Some(v.as_slice())).collect();
        let mut body = self.body.clone();
        apply(
            e,
            &plan,
            Parts {
                headers: &mut self.headers,
                path_and_query: &mut self.path,
                body: body.as_mut(),
            },
            &refs,
        )
        .unwrap();
        self.body = body;
        plan
    }

    fn header_value(&self, name: &str) -> String {
        let (_, v) = self.headers.iter().find(|(n, _)| n == name).unwrap();
        String::from_utf8(v.clone()).unwrap()
    }
}

#[test]
fn allows_and_blocks_by_rules() {
    let e = effective("c");
    assert!(Req::https("api.github.com", "/user").run(&e).is_ok());
    assert_eq!(
        Req::https("api.github.com", "/repos/a/b")
            .method("delete")
            .run(&e),
        Err(BlockReason::PathDenied)
    );
    assert_eq!(
        Req::https("evil.com", "/").run(&e),
        Err(BlockReason::NotAllowed)
    );
    assert_eq!(
        Req::https("example.org", "/../x").run(&e),
        Err(BlockReason::BadPath)
    );
    // Ports outside the rule's.
    let mut req = Req::https("api.github.com", "/");
    req.port = 8443;
    assert_eq!(req.run(&e), Err(BlockReason::NotAllowed));
}

#[test]
fn sni_and_dns_names_must_match_host() {
    let e = effective("c");
    let req = Req::https("api.github.com", "/");
    let mut head = req.head();
    head.sni = None;
    assert_eq!(e.check(&head).unwrap_err().reason, BlockReason::NoSni);
    head.sni = Some("example.org");
    assert_eq!(
        e.check(&head).unwrap_err().reason,
        BlockReason::SniHostMismatch
    );
    let mut req = Req::https("api.github.com", "/");
    req.dns_name = Some("example.org".into());
    assert_eq!(req.run(&e), Err(BlockReason::DnsHostMismatch));
}

#[test]
fn decides_connections() {
    let e = effective("c");
    assert!(matches!(
        e.connection(Some("registry-1.docker.io"), 443),
        Connection::Passthrough(_)
    ));
    assert!(matches!(
        e.connection(Some("github.com"), 22),
        Connection::Tunnel(_)
    ));
    assert!(matches!(
        e.connection(Some("github.com"), 443),
        Connection::Http
    ));
    assert!(matches!(
        e.connection(Some("unknown.com"), 443),
        Connection::Http
    ));
    assert_eq!(
        e.connection(Some("unknown.com"), 22),
        Connection::Blocked(Blocked::new(BlockReason::NotAllowed))
    );
    assert_eq!(
        e.connection(None, 22),
        Connection::Blocked(Blocked::new(BlockReason::DirectIp))
    );
}

#[test]
fn injects_headers_with_derived_rules() {
    let e = effective("c");
    let mut req = Req::https("api.anthropic.com", "/v1/messages")
        .header("x-api-key", "sk-ant-AAAAAAAAAAAAAAAA");
    let plan = req.inject(&e);
    assert_eq!(plan.items[0].inject, "anthropic/inject/0");
    assert_eq!(req.header_value("x-api-key"), "real-anthropic");
    // The derived rule allowed the host.
    let verdict = e.check(&req.head()).unwrap();
    assert_eq!(verdict.rule_id(), Some("anthropic/inject/0/allow"));
}

#[test]
fn injects_basic_passwords_with_a_user_name() {
    let e = effective("c");
    let creds = BASE64.encode("me:ghp_BBBBBBBBBBBBBBBB");
    let mut req = Req::https("github.com", "/o/r.git/info/refs")
        .header("authorization", &format!("Basic {creds}"));
    req.inject(&e);
    let value = req.header_value("authorization");
    let decoded = BASE64
        .decode(value.strip_prefix("Basic ").unwrap())
        .unwrap();
    assert_eq!(decoded, b"x-access-token:real-gh");
}

#[test]
fn never_injects_over_plain_http_by_default() {
    let e = effective("c");
    let mut req =
        Req::https("api.anthropic.com", "/").header("x-api-key", "sk-ant-AAAAAAAAAAAAAAAA");
    req.tls = false;
    req.port = 80;
    // The derived rule only covers 443, so plain HTTP is not even allowed.
    assert_eq!(req.run(&e), Err(BlockReason::NotAllowed));
}

#[test]
fn blocks_placeholders_to_other_hosts() {
    let e = effective("c");
    let req = Req::https("example.org", "/").header("x-api-key", "sk-ant-AAAAAAAAAAAAAAAA");
    assert_eq!(req.run(&e), Err(BlockReason::PlaceholderToUnboundHost));
    let req = Req::https("example.org", "/?k=sk-ant-AAAAAAAAAAAAAAAA");
    assert_eq!(req.run(&e), Err(BlockReason::PlaceholderToUnboundHost));
    let req = Req::https("example.org", "/").json(r#"{"k":"sk-ant-AAAAAAAAAAAAAAAA"}"#);
    assert_eq!(req.run(&e), Err(BlockReason::PlaceholderToUnboundHost));
    // Encoded placeholders are found too.
    let req = Req::https("example.org", "/sk-ant-%41AAAAAAAAAAAAAAA");
    assert_eq!(req.run(&e), Err(BlockReason::PlaceholderToUnboundHost));
    let req = Req::https("example.org", "/").json(r#"{"k":["sk-ant-\u0041AAAAAAAAAAAAAAA"]}"#);
    assert_eq!(req.run(&e), Err(BlockReason::PlaceholderToUnboundHost));
    let mut req = Req::https("example.org", "/");
    req.headers.push((
        "content-type".into(),
        b"application/x-www-form-urlencoded".to_vec(),
    ));
    req.body = Some(b"k=sk-ant-%41AAAAAAAAAAAAAAA".to_vec());
    assert_eq!(req.run(&e), Err(BlockReason::PlaceholderToUnboundHost));
    // A basic credential that hides the placeholder in base64.
    let creds = BASE64.encode("x:ghp_BBBBBBBBBBBBBBBB");
    let req = Req::https("example.org", "/").header("authorization", &format!("Basic {creds}"));
    assert_eq!(req.run(&e), Err(BlockReason::PlaceholderToUnboundHost));
}

#[test]
fn chooses_secrets_by_keys() {
    let e = effective("c");
    let token = "kintone-CCCCCCCCCCCCCCCC";
    let mut req =
        Req::https("a.cybozu.com", "/k/v1/records.json?app=12").header("x-cybozu-api-token", token);
    let plan = req.inject(&e);
    assert_eq!(plan.items[0].secret, "k12");
    assert_eq!(plan.items[0].logged_keys["app"], "12");
    assert_eq!(req.header_value("x-cybozu-api-token"), "real-k12");

    let mut req = Req::https("a.cybozu.com", "/k/v1/record.json")
        .method("POST")
        .header("x-cybozu-api-token", token)
        .json(r#"{"app": 34, "record": {"app": 1}}"#);
    let plan = req.inject(&e);
    assert_eq!(plan.items[0].secret, "k34");

    // No entry matches: sent with the placeholder.
    let mut req =
        Req::https("a.cybozu.com", "/k/v1/records.json?app=56").header("x-cybozu-api-token", token);
    let plan = req.inject(&e);
    assert!(plan.items.is_empty());
    assert_eq!(plan.unassigned, ["kintone/inject/0"]);
    assert_eq!(req.header_value("x-cybozu-api-token"), token);

    // Keys that cannot be taken out are noted with the reason.
    let req = Req::https("a.cybozu.com", "/k/v1/record.json")
        .method("POST")
        .header("x-cybozu-api-token", token)
        .json(r#"{"app": 1, "app": 34}"#);
    let plan = req.run(&e).unwrap();
    assert_eq!(plan.key_notes[0].reason, KeyFailure::DuplicateKey);
    // Outside the inject rule's paths the host is not allowed either.
    let req = Req::https("a.cybozu.com", "/other").header("x-cybozu-api-token", token);
    assert_eq!(req.run(&e), Err(BlockReason::NotAllowed));
}

#[test]
fn injects_query_parameters() {
    let e = effective("c");
    let mut req = Req::https("maps.example.com", "/geo?q=a+b&key=maps-DDDDDDDDDDDDDDDD");
    req.inject(&e);
    assert_eq!(req.path, "/geo?q=a+b&key=real-maps");
}

#[test]
fn sets_headers_without_placeholders() {
    let e = effective("c");
    let mut req = Req::https("fixed.example.com", "/").header("x-key", "anything");
    req.inject(&e);
    assert_eq!(req.header_value("x-key"), "real-fixed");
    assert_eq!(req.headers.iter().filter(|(n, _)| n == "x-key").count(), 1);
}

/// A set header written before a replaced one does not shift it.
#[test]
fn set_and_replace_on_the_same_request() {
    let e = effective("c");
    let mut req = Req::https("fixed.example.com", "/")
        .header("x-key", "anything")
        .header("x-other", "Bearer other-FFFFFFFFFFFFFFFF");
    let plan = req.inject(&e);
    assert_eq!(plan.items.len(), 2);
    assert_eq!(req.header_value("x-key"), "real-fixed");
    assert_eq!(req.header_value("x-other"), "Bearer real-maps");
}

#[test]
fn blocks_trace_to_inject_hosts() {
    let e = effective("c");
    assert_eq!(
        Req::https("api.anthropic.com", "/").method("TRACE").run(&e),
        Err(BlockReason::NotAllowed)
    );
}

#[test]
fn unscannable_bodies() {
    let e = effective("c");
    let req = Req::https("upload.example.org", "/");
    let head = req.head();
    let verdict = e.check(&head).unwrap();
    assert_eq!(
        e.plan(&head, &verdict, Body::TooLarge, &placeholders())
            .unwrap_err()
            .reason,
        BlockReason::UnscannableBody
    );
    // Without placeholders it passes.
    assert!(e.plan(&head, &verdict, Body::TooLarge, &[]).is_ok());
    // On a rule with the default (allow) it passes.
    let req = Req::https("example.org", "/");
    let head = req.head();
    let verdict = e.check(&head).unwrap();
    assert!(
        e.plan(&head, &verdict, Body::TooLarge, &placeholders())
            .is_ok()
    );
}

#[test]
fn monitor_mode_lets_blocked_requests_through() {
    let e = effective("w");
    let req = Req::https("evil.com", "/");
    let verdict = e.check(&req.head()).unwrap();
    assert_eq!(verdict.monitored.unwrap().reason, BlockReason::NotAllowed);
    // But not the SNI checks.
    let mut head = req.head();
    head.sni = None;
    assert!(e.check(&head).is_err());
}

#[test]
fn scrubs_reflected_values() {
    let reflections = vec![Reflection {
        real: b"secret/value".to_vec().into(),
        placeholder: "ph-1".into(),
    }];
    assert_eq!(
        scrub_reflection(b"https://x/?k=secret%2Fvalue", &reflections).unwrap(),
        b"https://x/?k=ph-1"
    );
    assert_eq!(scrub_reflection(b"/a", &reflections), None);
}

/// Paths an upstream may read differently cannot slip past path rules.
#[test]
fn ambiguous_paths_do_not_bypass_rules() {
    let e = effective("c");
    let token = "kintone-CCCCCCCCCCCCCCCC";
    // Dot segments and encoded slashes are forwarded as sent, so they are refused rather than
    // resolved: an upstream that reads them differently would reach another path.
    for path in ["/k/v1/../../other", "/k/v1/%2e%2e/x"] {
        let req = Req::https("a.cybozu.com", path).header("x-cybozu-api-token", token);
        assert_eq!(req.run(&e), Err(BlockReason::BadPath), "{path}");
    }
    let req = Req::https("a.cybozu.com", "/k/v1/..;/..;/other");
    assert_eq!(req.run(&e), Err(BlockReason::BadPath));
    let req = Req::https("api.github.com", "/repos/a/b%5c..").method("DELETE");
    assert_eq!(req.run(&e), Err(BlockReason::BadPath));
}

/// Monitor mode does not open other ports.
#[test]
fn monitor_mode_keeps_other_ports_enforced() {
    let e = effective("w");
    let mut req = Req::https("evil.example", "/");
    req.tls = false;
    req.port = 8080;
    assert_eq!(req.run(&e), Err(BlockReason::NotAllowed));
    req.host = "a.example".into();
    assert!(req.run(&e).is_ok());
    req.port = 80;
    req.host = "evil.example".into();
    assert!(e.check(&req.head()).unwrap().monitored.is_some());
}

/// JSON injection replaces only the value: the rest of the body is sent as written.
#[test]
fn json_injection_keeps_the_rest_of_the_body() {
    let e = effective("c");
    let mut req = Req::https("body.example.com", "/").method("POST").json(
        r#"{"big": 123456789012345678901234567890, "x": 1.10, "e": 1E2, "s": "\u0041",
 "token": "Bearer body-GGGGGGGGGGGGGGGG", "d": 1, "d": 2}"#,
    );
    let plan = req.inject(&e);
    assert_eq!(plan.items.len(), 1);
    assert_eq!(
        String::from_utf8(req.body.unwrap()).unwrap(),
        r#"{"big": 123456789012345678901234567890, "x": 1.10, "e": 1E2, "s": "\u0041",
 "token": "Bearer real-maps", "d": 1, "d": 2}"#
    );
}

/// In a form body, `#` is data: it does not end the pairs.
#[test]
fn form_bodies_are_not_urls() {
    let e = effective("c");
    let mut req = Req::https("body.example.com", "/")
        .method("POST")
        .form("note=a#b&token=body-GGGGGGGGGGGGGGGG");
    assert_eq!(req.inject(&e).items.len(), 1);
    assert_eq!(
        String::from_utf8(req.body.unwrap()).unwrap(),
        "note=a#b&token=real-maps"
    );
    // An encoded placeholder after `#` is found.
    let req = Req::https("example.org", "/")
        .method("POST")
        .form("note=a#b&k=sk-ant-%41AAAAAAAAAAAAAAA");
    assert_eq!(req.run(&e), Err(BlockReason::PlaceholderToUnboundHost));
}

/// A path with an encoded `/` is decided on both readings (kept in the segment, and as a
/// separator); the stricter outcome wins, and injection needs both to fit.
#[test]
fn encoded_slashes_are_decided_both_ways() {
    let text = r#"
api_version = "v1"
[secret_sources.env]
type = "env"
[secrets.k]
source = "env"
ref = "KANATA_K"
[rulesets.r]
[[rulesets.r.deny]]
hosts = ["deny.example"]
paths = ["/admin/**"]
[[rulesets.r.allow]]
hosts = ["deny.example", "npm.example", "inject.example"]
[[rulesets.r.allow]]
hosts = ["only.example"]
paths = ["/public/*", "/api/projects/**/issues"]
[rulesets.r.slots.k]
placeholder = "k-{id}"
[[rulesets.r.inject]]
slot = "k"
hosts = ["inject.example"]
paths = ["/set/*"]
header = "x-key"
[profiles.p]
rulesets = ["r"]
secrets = { "r.k" = "k" }
[[clients]]
name = "c"
source = "10.0.0.0/24"
profile = "p"
"#;
    let e = testutil::effective(text, &settings(), "c");
    let run = |host: &str, path: &str| Req::https(host, path).run(&e).map(|_| ());
    // A deny in either reading applies.
    assert_eq!(
        run("deny.example", "/admin%2Fsecret"),
        Err(BlockReason::PathDenied)
    );
    // Both readings allowed.
    assert_eq!(run("npm.example", "/@scope%2Fname"), Ok(()));
    assert_eq!(
        run("only.example", "/api/projects/group%2Fproject/issues"),
        Ok(())
    );
    // Allowed when kept in the segment, but not as a separator.
    assert_eq!(
        run("only.example", "/public/a%2Fb"),
        Err(BlockReason::NotAllowed)
    );
    assert_eq!(run("only.example", "/public/a"), Ok(()));
    // Dot segments in the separator reading.
    assert_eq!(
        run("only.example", "/public/..%2Fadmin"),
        Err(BlockReason::BadPath)
    );
    // Injection only when both readings fit the inject rule (the host is allowed anyway here).
    let placeholders = [Placeholder {
        slot: "r.k".into(),
        field: String::new(),
        value: "k-AAAAAAAAAAAAAAAA".into(),
    }];
    let plan = |path: &str| {
        let req = Req::https("inject.example", path).header("x-key", "k-AAAAAAAAAAAAAAAA");
        let head = req.head();
        let verdict = e.check(&head).unwrap();
        e.plan(&head, &verdict, req.body(), &placeholders)
            .map(|p| p.items.len())
    };
    assert_eq!(plan("/set/a"), Ok(1));
    assert_eq!(plan("/set/a%2Fb"), Ok(0));
}

/// Readings allowed by different rules reach internal addresses only if every rule allows it,
/// whichever rule the verdict names.
#[test]
fn encoded_slashes_take_the_stricter_allow_private() {
    let text = r#"
api_version = "v1"
[rulesets.r]
[[rulesets.r.allow]]
hosts = ["p.example"]
paths = ["/x/*"]
allow_private = true
on_unscannable = "block"
[[rulesets.r.allow]]
hosts = ["p.example"]
[profiles.p]
rulesets = ["r"]
[[clients]]
name = "c"
source = "10.0.0.0/24"
profile = "p"
"#;
    let e = testutil::effective(text, &settings(), "c");
    let private = |path: &str| {
        let req = Req::https("p.example", path);
        e.check(&req.head()).unwrap().allow_private()
    };
    assert!(private("/x/y"));
    // `/x/y` as a separator, one segment `x/y` otherwise: the second rule allows that one.
    assert!(!private("/x%2Fy"));
}

/// A slot with fields: each inject rule replaces its own field's placeholder, and a field's
/// placeholder is bound only where an inject rule of that field goes.
#[test]
fn fields_are_injected_and_bound_separately() {
    let config = Config::from_toml(
        r#"
api_version = "v1"
[secret_sources.b]
type = "grpc"
endpoint = "unix:/run/broker.sock"
[secrets.s]
source = "b"
ref = "s"
[rulesets.a.slots.session]
fields = { access_token = "at-{id}", refresh_token = "rt-{id}" }
[[rulesets.a.inject]]
slot = "session"
field = "access_token"
hosts = ["api.example.com"]
header = "authorization"
[profiles.p]
rulesets = ["a"]
secrets = { "a.session" = "s" }
[[clients]]
name = "c"
source = "10.0.0.1"
profile = "p"
"#,
    )
    .unwrap();
    let (snap, report) = compile(&config, &Settings::default());
    assert!(report.is_ok(), "{report:?}");
    let effective = snap.unwrap().clients[0].effective.clone();
    let plan = |req: &Req, placeholders: &[Placeholder]| {
        let head = req.head();
        let verdict = effective.check(&head).map_err(|b| b.reason)?;
        effective
            .plan(&head, &verdict, req.body(), placeholders)
            .map_err(|b| b.reason)
    };
    let placeholders = [
        Placeholder {
            slot: "a.session".into(),
            field: "access_token".into(),
            value: "at-AAAAAAAAAAAAAAAA".into(),
        },
        Placeholder {
            slot: "a.session".into(),
            field: "refresh_token".into(),
            value: "rt-BBBBBBBBBBBBBBBB".into(),
        },
    ];
    let req = Req::https("api.example.com", "/v1/x")
        .header("authorization", "Bearer at-AAAAAAAAAAAAAAAA");
    let planned = plan(&req, &placeholders).unwrap();
    assert_eq!(planned.items.len(), 1);
    assert_eq!(planned.items[0].field, "access_token");
    assert_eq!(planned.items[0].placeholder, "at-AAAAAAAAAAAAAAAA");
    // The refresh token's placeholder has no inject rule there: it is not to be sent.
    let req = Req::https("api.example.com", "/v1/x")
        .header("authorization", "Bearer rt-BBBBBBBBBBBBBBBB");
    assert_eq!(
        plan(&req, &placeholders),
        Err(BlockReason::PlaceholderToUnboundHost)
    );
}

const REWRITE: &str = r#"
api_version = "v1"
[secret_sources.b]
type = "grpc"
endpoint = "unix:/run/broker.sock"
[secrets.s]
source = "b"
ref = "claude"
[rulesets.claude.slots.session]
fields = { access_token = "at-{id}", refresh_token = "rt-{id}" }
[[rulesets.claude.rewrite]]
name = "token"
kind = "exchange"
slot = "session"
hosts = ["idp.example"]
paths = ["/oauth/token"]
[[rulesets.claude.rewrite]]
name = "sign"
kind = "sign"
slot = "session"
hosts = ["sign.example"]
[[rulesets.claude.inject]]
slot = "session"
field = "access_token"
hosts = ["api.example", "idp.example"]
header = "authorization"
[[rulesets.claude.allow]]
hosts = ["idp.example"]
ports = [443, 8443]
[profiles.p]
rulesets = ["claude"]
secrets = { "claude.session" = "s" }
[profiles.bare]
rulesets = ["claude"]
[profiles.watch]
rulesets = ["claude"]
secrets = { "claude.session" = "s" }
mode = "monitor"
[[clients]]
name = "c"
source = "10.0.0.1"
profile = "p"
[[clients]]
name = "bare"
source = "10.0.0.2"
profile = "bare"
[[clients]]
name = "w"
source = "10.0.0.3"
profile = "watch"
"#;

fn rewrite_effective(client: &str) -> Effective {
    testutil::effective(REWRITE, &Settings::default(), client)
}

fn session_placeholders() -> Vec<Placeholder> {
    vec![
        Placeholder {
            slot: "claude.session".into(),
            field: "access_token".into(),
            value: "at-AAAAAAAAAAAAAAAA".into(),
        },
        Placeholder {
            slot: "claude.session".into(),
            field: "refresh_token".into(),
            value: "rt-BBBBBBBBBBBBBBBB".into(),
        },
    ]
}

/// Checks and plans with the session placeholders; the rewrite rule that owns it, if any.
fn plan_rewrite(e: &Effective, req: &Req) -> Result<Option<String>, BlockReason> {
    let head = req.head();
    let verdict = e.check(&head).map_err(|b| b.reason)?;
    let plan = e
        .plan(&head, &verdict, req.body(), &session_placeholders())
        .map_err(|b| b.reason)?;
    if plan.rewrite.is_some() {
        assert!(
            plan.items.is_empty(),
            "inject rules do not apply to owned requests"
        );
    }
    Ok(plan.rewrite.map(|r| r.rewrite))
}

#[test]
fn rewrite_rules_own_their_paths_whatever_the_spelling() {
    let e = rewrite_effective("c");
    let owned = Ok(Some("claude/rewrite/token".to_string()));
    for path in [
        "/oauth/token",
        "/oauth/%74oken",
        "/OAuth/Token",
        "//oauth//token",
        "/oauth/token/",
        "/oauth/token?grant_type=refresh_token",
    ] {
        let req = Req::https("idp.example", path)
            .method("POST")
            .form("grant_type=x");
        assert_eq!(plan_rewrite(&e, &req), owned, "{path}");
    }
    // Every method.
    for method in ["GET", "PUT", "DELETE", "PATCH"] {
        let req = Req::https("idp.example", "/oauth/token").method(method);
        assert_eq!(plan_rewrite(&e, &req), owned, "{method}");
    }
    // Another path of the host is not owned.
    assert_eq!(
        plan_rewrite(&e, &Req::https("idp.example", "/oauth/authorize")),
        Ok(None)
    );
    // Spellings a server may read as an owned path are refused, not sent as they are: an
    // encoded `/` (rules of different kinds could own different readings), encoded white space,
    // `?` or `#`, a trailing dot.
    for path in [
        "/oauth%2Ftoken",
        "/oauth/token%20",
        "/oauth/token%3Fx",
        "/oauth/token%23",
        "/oauth/token.",
        "/oauth/token%2E",
    ] {
        let req = Req::https("idp.example", path).method("POST");
        assert_eq!(
            plan_rewrite(&e, &req),
            Err(BlockReason::RewriteRequired),
            "{path}"
        );
    }
    // A path with `%2F` that one rule owns in both readings is owned.
    assert_eq!(
        plan_rewrite(&e, &Req::https("sign.example", "/a%2Fb")),
        Ok(Some("claude/rewrite/sign".to_string()))
    );
    // Encoded paths elsewhere on the host are left to the traffic rules.
    assert_eq!(
        plan_rewrite(&e, &Req::https("idp.example", "/oauth/authorize%20")),
        Ok(None)
    );
}

/// Spellings that another rule owns: a sign rule never takes a spelling of an exchange's path,
/// and a sign rule's `*` segment may hold an encoded `/`.
#[test]
fn spellings_of_one_rule_are_not_owned_by_another() {
    let text = REWRITE.replacen(
        "[[rulesets.claude.inject]]",
        r#"[[rulesets.claude.rewrite]]
name = "keys"
kind = "sign"
slot = "session"
hosts = ["idp.example"]
paths = ["/oauth/token/*", "/oauth/*/keys"]
[[rulesets.claude.rewrite]]
name = "projects"
kind = "sign"
slot = "session"
hosts = ["git.example"]
paths = ["/projects/*/issues"]
[[rulesets.claude.allow]]
hosts = ["git.example"]
[[rulesets.claude.inject]]"#,
        1,
    );
    let e = testutil::effective(&text, &Settings::default(), "c");
    let run = |host: &str, path: &str| plan_rewrite(&e, &Req::https(host, path).method("POST"));
    for path in [
        "/oauth/token/%20",
        "/oauth/token/...",
        "/oauth/token%3F/keys",
        "/oauth/token%23/keys",
    ] {
        assert_eq!(
            run("idp.example", path),
            Err(BlockReason::RewriteRequired),
            "{path}"
        );
    }
    let keys = Ok(Some("claude/rewrite/keys".to_string()));
    assert_eq!(run("idp.example", "/oauth/token/a"), keys);
    assert_eq!(run("idp.example", "/oauth/x/keys"), keys);
    // One reading owned by a sign rule, the other by none (allowed by the traffic rules): signed.
    let projects = Ok(Some("claude/rewrite/projects".to_string()));
    assert_eq!(
        run("git.example", "/projects/group%2Fproject/issues"),
        projects
    );
}

/// A placeholder of a slot's former shape is not bound to the slot's owned requests.
#[test]
fn former_placeholders_are_not_bound() {
    let e = rewrite_effective("c");
    let former = Placeholder {
        slot: "claude.session".into(),
        field: String::new(),
        value: "old-CCCCCCCCCCCCCCCC".into(),
    };
    assert!(!e.is_current(&former));
    assert!(e.is_current(&session_placeholders()[1]));
    let req = Req::https("idp.example", "/oauth/token")
        .method("POST")
        .form("refresh_token=old-CCCCCCCCCCCCCCCC");
    let head = req.head();
    let verdict = e.check(&head).unwrap();
    let mut placeholders = session_placeholders();
    placeholders.push(former);
    assert_eq!(
        e.plan(&head, &verdict, req.body(), &placeholders)
            .map(|_| ())
            .map_err(|b| b.reason),
        Err(BlockReason::PlaceholderToUnboundHost)
    );
}

#[test]
fn owned_requests_that_cannot_be_rewritten_are_refused() {
    let e = rewrite_effective("c");
    let refused = Err(BlockReason::RewriteRequired);
    let token = || Req::https("idp.example", "/oauth/token").method("POST");
    // Another port (allowed by a rule), plain HTTP.
    let mut other_port = token();
    other_port.port = 8443;
    assert_eq!(plan_rewrite(&e, &other_port), refused);
    let mut plain = token();
    plain.tls = false;
    plain.port = 80;
    assert!(plan_rewrite(&e, &plain).is_err());
    // TRACE, and upgrades of an exchange (a sign rule allows them).
    assert_eq!(plan_rewrite(&e, &token().method("TRACE")), refused);
    assert_eq!(
        plan_rewrite(&e, &token().header("upgrade", "websocket")),
        refused
    );
    assert_eq!(
        plan_rewrite(
            &e,
            &Req::https("sign.example", "/ws").header("upgrade", "websocket")
        ),
        Ok(Some("claude/rewrite/sign".to_string()))
    );
    // Bodies the broker cannot get whole, or (exchange) compressed ones.
    let mut big = token();
    big.body = None;
    let head = big.head();
    let verdict = e.check(&head).unwrap();
    assert_eq!(
        e.plan(&head, &verdict, Body::TooLarge, &[])
            .unwrap_err()
            .reason,
        BlockReason::RewriteRequired
    );
    let gzip = token().header("content-encoding", "gzip").form("x");
    assert_eq!(plan_rewrite(&e, &gzip), refused);
    let gzip_sign = Req::https("sign.example", "/up")
        .header("content-encoding", "gzip")
        .form("x");
    assert!(plan_rewrite(&e, &gzip_sign).unwrap().is_some());
    // Without an assignment: refused when something else allows it, not allowed otherwise.
    let bare = rewrite_effective("bare");
    assert_eq!(plan_rewrite(&bare, &token()), refused);
    assert_eq!(
        plan_rewrite(&bare, &Req::https("sign.example", "/x")),
        Err(BlockReason::NotAllowed)
    );
    // Monitor mode.
    let watch = rewrite_effective("w");
    assert_eq!(plan_rewrite(&watch, &token()), refused);
}

#[test]
fn rewrite_slots_are_bound_to_their_owned_requests() {
    let e = rewrite_effective("c");
    let refresh = "grant_type=refresh_token&refresh_token=rt-BBBBBBBBBBBBBBBB";
    // At the token endpoint: owned, so both fields may go there.
    let req = Req::https("idp.example", "/oauth/token")
        .method("POST")
        .form(refresh);
    assert!(plan_rewrite(&e, &req).unwrap().is_some());
    // Another path of the same host: the refresh token has no inject rule there.
    let req = Req::https("idp.example", "/other")
        .method("POST")
        .form(refresh);
    assert_eq!(
        plan_rewrite(&e, &req),
        Err(BlockReason::PlaceholderToUnboundHost)
    );
    // An inject host of the access token.
    let req = Req::https("api.example", "/x").header("authorization", "Bearer rt-BBBBBBBBBBBBBBBB");
    assert_eq!(
        plan_rewrite(&e, &req),
        Err(BlockReason::PlaceholderToUnboundHost)
    );
}

#[test]
fn inject_candidates_fit_without_placeholders() {
    let e = effective("c");
    let candidates = |host: &str, port: u16, tls: bool, method: &str, path: &str| {
        e.inject_candidates(host, port, tls, method, path)
            .into_iter()
            .map(str::to_string)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        candidates("x.cybozu.com", 443, true, "get", "/k/v1/record.json?app=12"),
        ["kintone/inject/0"]
    );
    // Outside the rule's paths, or in plain text without `plaintext`.
    assert!(candidates("x.cybozu.com", 443, true, "GET", "/other").is_empty());
    assert!(candidates("maps.example.com", 80, false, "GET", "/").is_empty());
    assert_eq!(
        candidates("maps.example.com", 443, true, "GET", "/"),
        ["maps/inject/0"]
    );
}

const ROUTES: &str = r#"
api_version = "v1"
[secret_sources.env]
type = "env"
[secrets.reg]
source = "env"
ref = "KANATA_REG"
[secrets.cache]
source = "env"
ref = "KANATA_CACHE"
[rulesets.r]
[[rulesets.r.allow]]
name = "via-cache"
hosts = ["registry.example"]
methods = ["GET", "HEAD"]
route = { to = "https://cache.internal/registry", allow_private = true }
[[rulesets.r.allow]]
name = "files"
hosts = ["files.example"]
paths = ["/a/*"]
route = { to = "https://cache.internal/files" }
[[rulesets.r.allow]]
hosts = ["files.example"]
[rulesets.r.slots.token]
placeholder = "reg-{id}"
[[rulesets.r.inject]]
slot = "token"
hosts = ["registry.example"]
header = "authorization"
[rulesets.c.slots.key]
placeholder = "cache-{id}"
[[rulesets.c.inject]]
slot = "key"
hosts = ["cache.internal"]
paths = ["/registry/**"]
header = "x-cache-key"
mode = "set"
allow = false
[profiles.p]
rulesets = ["r", "c"]
secrets = { "r.token" = "reg", "c.key" = "cache" }
[[clients]]
name = "c"
source = "10.0.0.0/24"
profile = "p"
"#;

fn route_placeholders() -> Vec<Placeholder> {
    [
        ("r.token", "reg-AAAAAAAAAAAAAAAA"),
        ("c.key", "cache-BBBBBBBBBBBBBBBB"),
    ]
    .into_iter()
    .map(|(slot, value)| Placeholder {
        slot: slot.into(),
        field: String::new(),
        value: value.into(),
    })
    .collect()
}

fn run_routed(e: &Effective, req: &Req) -> Result<Plan, BlockReason> {
    let head = req.head();
    let verdict = e.check(&head).map_err(|b| b.reason)?;
    e.plan(&head, &verdict, req.body(), &route_placeholders())
        .map_err(|b| b.reason)
}

#[test]
fn routes_send_requests_to_their_target() {
    let e = testutil::effective(ROUTES, &settings(), "c");
    let req = Req::https("registry.example", "/pkg?v=1");
    let head = req.head();
    let verdict = e.check(&head).unwrap();
    assert_eq!(verdict.rule_id(), Some("r/allow/via-cache"));
    // The address checked is the target's, as the route says.
    assert!(verdict.allow_private());
    let to = verdict.destination(&head);
    assert_eq!(
        (
            to.host.as_str(),
            to.port,
            to.tls,
            to.path_and_query.as_ref()
        ),
        ("cache.internal", 443, true, "/registry/pkg?v=1")
    );
    // Injection is decided for the target: the cache's own key, not the registry's token.
    let plan = run_routed(&e, &req).unwrap();
    let secrets: Vec<&str> = plan.items.iter().map(|i| i.secret.as_str()).collect();
    assert_eq!(secrets, ["cache"]);
    // The registry's placeholder is not bound to the target.
    let req = Req::https("registry.example", "/pkg")
        .header("authorization", "Bearer reg-AAAAAAAAAAAAAAAA");
    assert_eq!(
        run_routed(&e, &req).unwrap_err(),
        BlockReason::PlaceholderToUnboundHost
    );
}

#[test]
fn requests_the_route_does_not_match_go_to_their_host() {
    let e = testutil::effective(ROUTES, &settings(), "c");
    // POST is allowed by the inject rule's derived rule, which has no route.
    let req = Req::https("registry.example", "/pkg")
        .method("POST")
        .header("authorization", "Bearer reg-AAAAAAAAAAAAAAAA");
    let head = req.head();
    let verdict = e.check(&head).unwrap();
    assert!(verdict.route.is_none());
    assert!(!verdict.allow_private());
    let plan = run_routed(&e, &req).unwrap();
    let secrets: Vec<&str> = plan.items.iter().map(|i| i.secret.as_str()).collect();
    assert_eq!(secrets, ["reg"]);
}

#[test]
fn readings_routed_differently_are_refused() {
    let e = testutil::effective(ROUTES, &settings(), "c");
    let route = |path: &str| {
        let req = Req::https("files.example", path);
        e.check(&req.head())
            .map(|v| v.route.map(|r| r.host.clone()))
            .map_err(|b| b.reason)
    };
    assert_eq!(route("/a/b"), Ok(Some("cache.internal".into())));
    assert_eq!(route("/c"), Ok(None));
    // `/a/b` as a separator is routed, one segment `a/b` is not.
    assert_eq!(route("/a%2Fb"), Err(BlockReason::BadPath));
}

#[test]
fn routed_paths_must_start_with_a_slash() {
    let e = testutil::effective(ROUTES, &settings(), "c");
    let req = Req::https("registry.example", "-private/x");
    assert_eq!(
        e.check(&req.head()).map(|_| ()).map_err(|b| b.reason),
        Err(BlockReason::BadPath)
    );
}

#[test]
fn trace_is_blocked_when_the_target_gets_injections() {
    let e = testutil::effective(ROUTES, &settings(), "c");
    let req = Req::https("files.example", "/a/b").method("TRACE");
    assert_eq!(
        e.check(&req.head()).map(|_| ()).map_err(|b| b.reason),
        Err(BlockReason::NotAllowed)
    );
}

const STACKED: &str = r#"
api_version = "v1"
[rulesets.open]
[[rulesets.open.allow]]
hosts = ["api.example"]
[[rulesets.open.allow]]
hosts = ["files.example"]
[[rulesets.open.allow]]
hosts = ["api.example", "files.example"]
ports = [8443]
[[rulesets.open.allow]]
name = "a"
hosts = ["mirror.example"]
paths = ["/a/**"]
route = { to = "https://cache-a.internal" }
[[rulesets.open.allow]]
name = "b"
hosts = ["mirror.example"]
paths = ["/a/b/**"]
route = { to = "https://cache-b.internal" }
[[rulesets.open.allow]]
hosts = ["mirror.example"]
[[rulesets.open.allow]]
hosts = ["p.example"]
paths = ["/internal/**"]
allow_private = true
[[rulesets.open.allow]]
hosts = ["p.example"]
[rulesets.guard]
[[rulesets.guard.deny]]
hosts = ["api.example"]
methods = ["DELETE"]
[[rulesets.guard.deny]]
hosts = ["api.example"]
paths = ["/admin/**"]
unless = { methods = ["GET"] }
[[rulesets.guard.restrict]]
hosts = ["files.example"]
methods = ["GET", "HEAD"]
paths = ["/pub/**"]
[profiles.p]
rulesets = ["open", "guard"]
[[clients]]
name = "c"
source = "10.0.0.0/24"
profile = "p"
"#;

fn stacked(method: &str, host: &str, path: &str) -> Result<Option<String>, BlockReason> {
    let e = testutil::effective(STACKED, &settings(), "c");
    let req = Req::https(host, path).method(method);
    e.check(&req.head())
        .map(|v| v.route.map(|r| r.host.clone()))
        .map_err(|b| b.reason)
}

#[test]
fn denies_win_wherever_they_are_written() {
    // The allow comes from a ruleset before the deny's.
    assert_eq!(stacked("GET", "api.example", "/x"), Ok(None));
    assert_eq!(
        stacked("DELETE", "api.example", "/x"),
        Err(BlockReason::PathDenied)
    );
    // `unless` leaves reads of the admin paths alone.
    assert_eq!(stacked("GET", "api.example", "/admin/users"), Ok(None));
    assert_eq!(
        stacked("POST", "api.example", "/admin/users"),
        Err(BlockReason::PathDenied)
    );
}

#[test]
fn denies_and_restricts_without_ports_apply_on_every_port() {
    let e = testutil::effective(STACKED, &settings(), "c");
    let on_8443 = |method: &str, host: &str, path: &str| {
        let mut req = Req::https(host, path).method(method);
        req.port = 8443;
        e.check(&req.head()).map(|_| ()).map_err(|b| b.reason)
    };
    assert_eq!(on_8443("GET", "api.example", "/x"), Ok(()));
    assert_eq!(
        on_8443("DELETE", "api.example", "/x"),
        Err(BlockReason::PathDenied)
    );
    assert_eq!(on_8443("GET", "files.example", "/pub/a"), Ok(()));
    assert_eq!(
        on_8443("GET", "files.example", "/private"),
        Err(BlockReason::PathDenied)
    );
}

#[test]
fn denies_without_ports_do_not_open_connections() {
    let e = testutil::effective(STACKED, &settings(), "c");
    // Only rules naming the port decide on the connection.
    assert_eq!(e.connection(Some("api.example"), 8443), Connection::Http);
    assert_eq!(
        e.connection(Some("api.example"), 5432),
        Connection::Blocked(Blocked::new(BlockReason::NotAllowed))
    );
    // A relay on a host with such a deny overlaps it.
    let config = STACKED.replace(
        "[profiles.p]",
        "[[rulesets.guard.relay]]\nhosts = [\"api.example\"]\nports = [22]\nmode = \"tunnel\"\n[profiles.p]",
    );
    let report = crate::compile::compile(&Config::from_toml(&config).unwrap(), &settings()).1;
    assert!(
        report
            .errors
            .iter()
            .any(|i| i.code.as_str() == "connection-rule-overlap"),
        "{:?}",
        report.errors
    );
}

#[test]
fn restrict_denies_what_it_does_not_name() {
    assert_eq!(stacked("GET", "files.example", "/pub/a"), Ok(None));
    assert_eq!(
        stacked("POST", "files.example", "/pub/a"),
        Err(BlockReason::PathDenied)
    );
    assert_eq!(
        stacked("GET", "files.example", "/private"),
        Err(BlockReason::PathDenied)
    );
}

#[test]
fn routes_combine_with_allows_without_one() {
    // An allow without a route does not compete with a routed one.
    assert_eq!(
        stacked("GET", "mirror.example", "/a/x"),
        Ok(Some("cache-a.internal".into()))
    );
    assert_eq!(stacked("GET", "mirror.example", "/c"), Ok(None));
    // Two routes to different targets.
    assert_eq!(
        stacked("GET", "mirror.example", "/a/b/c"),
        Err(BlockReason::RouteConflict)
    );
}

#[test]
fn any_matching_allow_grants_internal_addresses() {
    let e = testutil::effective(STACKED, &settings(), "c");
    let private = |path: &str| {
        e.check(&Req::https("p.example", path).head())
            .unwrap()
            .allow_private()
    };
    assert!(private("/internal/x"));
    assert!(!private("/other"));
    // Every reading must be granted: `internal%2Fx` is one segment, not under `/internal/`.
    assert!(!private("/internal%2Fx"));
}

#[test]
fn unclear_routes_are_refused_in_monitor_mode() {
    let text = STACKED.replace(
        "rulesets = [\"open\", \"guard\"]",
        "rulesets = [\"open\", \"guard\"]\nmode = \"monitor\"",
    );
    let e = testutil::effective(&text, &settings(), "c");
    let check = |path: &str| {
        e.check(&Req::https("mirror.example", path).head())
            .map(|v| v.monitored.map(|m| m.reason))
            .map_err(|b| b.reason)
    };
    assert_eq!(check("/a/b/c"), Err(BlockReason::RouteConflict));
    // `/a%2Fx`: routed as a separator, not as one segment.
    assert_eq!(check("/a%2Fx"), Err(BlockReason::BadPath));
    // What the rules merely block is let through, as monitor mode does.
    let blocked = Req::https("api.example", "/x").method("DELETE");
    assert_eq!(
        e.check(&blocked.head())
            .unwrap()
            .monitored
            .map(|m| m.reason),
        Some(BlockReason::PathDenied)
    );
}

#[test]
fn via_routes_carries_values_to_tls_targets_only() {
    let text = ROUTES.replace(
        "hosts = [\"registry.example\"]\nheader = \"authorization\"",
        "hosts = [\"registry.example\"]\nheader = \"authorization\"\nvia_routes = true",
    );
    let e = testutil::effective(&text, &settings(), "c");
    // Routed to an https target: the registry's token goes with it.
    let req = Req::https("registry.example", "/pkg")
        .header("authorization", "Bearer reg-AAAAAAAAAAAAAAAA");
    let plan = run_routed(&e, &req).unwrap();
    let mut secrets: Vec<&str> = plan.items.iter().map(|i| i.secret.as_str()).collect();
    secrets.sort();
    assert_eq!(secrets, ["cache", "reg"]);
    // The reach names the target.
    let reach = e.reach();
    let reg = reach.secrets.iter().find(|s| s.secret == "reg").unwrap();
    assert!(
        reg.destinations
            .iter()
            .any(|d| d.via == crate::reach::Via::Route && d.hosts == ["cache.internal"])
    );

    // An http target without `plaintext`: neither injected nor allowed to carry the placeholder.
    let plain = text.replace(
        "https://cache.internal/registry",
        "http://cache.internal/registry",
    );
    let e = testutil::effective(&plain, &settings(), "c");
    assert_eq!(
        run_routed(&e, &req).unwrap_err(),
        BlockReason::PlaceholderToUnboundHost
    );
    let bare = Req::https("registry.example", "/pkg");
    assert!(
        run_routed(&e, &bare)
            .unwrap()
            .items
            .iter()
            .all(|i| i.secret != "reg")
    );
}

const CHANGES: &str = r#"
api_version = "v1"
[secret_sources.env]
type = "env"
[secrets.k]
source = "env"
ref = "KANATA_K"
[rulesets.r]
[[rulesets.r.allow]]
hosts = ["api.example"]
headers = { set = { "x-team" = "a", "user-agent" = "kanata" }, remove = ["cookie"] }
[[rulesets.r.allow]]
hosts = ["api.example"]
paths = ["/v2/**"]
headers = { set = { "x-team" = "b" } }
[[rulesets.r.allow]]
hosts = ["old.example"]
respond = { status = 301, headers = { location = "https://api.example/" } }
[[rulesets.r.allow]]
hosts = ["stub.example"]
paths = ["/a/*"]
respond = { status = 403 }
[[rulesets.r.allow]]
hosts = ["stub.example"]
paths = ["/a/*/*"]
respond = { status = 404 }
[rulesets.r.slots.key]
placeholder = "key-{id}"
[[rulesets.r.inject]]
slot = "key"
hosts = ["api.example"]
header = "x-key"
[profiles.p]
rulesets = ["r"]
secrets = { "r.key" = "k" }
[[clients]]
name = "c"
source = "10.0.0.0/24"
profile = "p"
"#;

#[test]
fn header_changes_apply_in_rule_order() {
    let e = testutil::effective(CHANGES, &settings(), "c");
    let changed = |path: &str| {
        let req = Req::https("api.example", path)
            .header("cookie", "a=b")
            .header("x-team", "client");
        let verdict = e.check(&req.head()).unwrap();
        let mut headers = req.headers.clone();
        apply_changes(&verdict, &mut headers);
        headers.sort();
        headers
            .into_iter()
            .map(|(n, v)| format!("{n}={}", String::from_utf8(v).unwrap()))
            .collect::<Vec<_>>()
    };
    assert_eq!(changed("/v1"), ["user-agent=kanata", "x-team=a"]);
    // Both rules match: the later one sets last.
    assert_eq!(changed("/v2/x"), ["user-agent=kanata", "x-team=b"]);
    // `/v2%2Fx` is not under `/v2/` in every reading: only the first rule's changes apply.
    assert_eq!(changed("/v2%2Fx"), ["user-agent=kanata", "x-team=a"]);
}

#[test]
fn fixed_responses_answer_instead_of_sending() {
    let e = testutil::effective(CHANGES, &settings(), "c");
    let verdict = e.check(&Req::https("old.example", "/x").head()).unwrap();
    assert_eq!(
        verdict.respond.unwrap().respond.as_ref().unwrap().status,
        301
    );
    // Each reading of `/a/b%2Fc` gets another response: refused, never sent upstream.
    assert_eq!(
        e.check(&Req::https("stub.example", "/a/b%2Fc").head())
            .map(|_| ())
            .map_err(|b| b.reason),
        Err(BlockReason::BadPath)
    );
    assert!(
        e.check(&Req::https("stub.example", "/a/b").head())
            .unwrap()
            .respond
            .is_some()
    );
}

#[test]
fn changes_may_not_touch_protected_or_injected_headers() {
    let compile =
        |text: &str| crate::compile::compile(&Config::from_toml(text).unwrap(), &settings()).1;
    let codes = |text: &str| -> Vec<&'static str> {
        compile(text)
            .errors
            .iter()
            .map(|i| i.code.as_str())
            .collect()
    };
    assert_eq!(
        codes(&CHANGES.replace("remove = [\"cookie\"]", "remove = [\"x-key\"]")),
        ["forbidden-header"]
    );
    for header in [
        "host",
        "content-length",
        "content-encoding",
        "x-kanata-assertion",
        "x-proxy-client",
    ] {
        assert!(
            codes(&CHANGES.replace("remove = [\"cookie\"]", &format!("remove = [\"{header}\"]")))
                .contains(&"forbidden-header"),
            "{header}"
        );
    }
    assert!(codes(&CHANGES.replace("status = 301", "status = 101")).contains(&"invalid-status"));
    assert!(
        codes(&CHANGES.replace("\"user-agent\" = \"kanata\"", "\"user-agent\" = \"a\\nb\""))
            .contains(&"invalid-field")
    );
}

#[test]
fn brokers_get_tls_requests_outside_monitor_mode() {
    let text = r#"
api_version = "v1"
[secret_sources.b]
type = "grpc"
endpoint = "unix:/run/broker.sock"
[secrets.k]
source = "b"
ref = "signing"
[rulesets.svc.slots.key]
placeholder = "k-{id}"
[[rulesets.svc.allow]]
hosts = ["api.example"]
[[rulesets.svc.broker]]
name = "hmac"
source = "b"
slots = ["key"]
hosts = ["api.example"]
paths = ["/v1/**"]
[profiles.p]
rulesets = ["svc"]
secrets = { "svc.key" = "k" }
[profiles.watch]
rulesets = ["svc"]
secrets = { "svc.key" = "k" }
mode = "monitor"
[[clients]]
name = "c"
source = "10.0.0.1"
profile = "p"
[[clients]]
name = "w"
source = "10.0.0.2"
profile = "watch"
"#;
    let e = testutil::effective(text, &settings(), "c");
    let broker = |req: &Req| {
        let head = req.head();
        let verdict = e.check(&head).unwrap();
        e.broker_for(&verdict, &head).map(|b| b.id.clone())
    };
    assert_eq!(
        broker(&Req::https("api.example", "/v1/x")),
        Some("svc/broker/hmac".into())
    );
    assert_eq!(broker(&Req::https("api.example", "/v2/x")), None);
    let mut plain = Req::https("api.example", "/v1/x");
    plain.tls = false;
    plain.port = 80;
    assert_eq!(broker(&plain), None);
    let w = testutil::effective(text, &settings(), "w");
    let req = Req::https("api.example", "/v1/x");
    let head = req.head();
    assert!(w.broker_for(&w.check(&head).unwrap(), &head).is_none());
    // TRACE would echo what the broker added: refused on its hosts, whatever the path.
    let mut trace = Req::https("api.example", "/v2/x");
    trace.method = "TRACE".into();
    let blocked = e.check(&trace.head()).unwrap_err();
    assert_eq!(blocked.reason, BlockReason::NotAllowed);
    assert_eq!(blocked.rule.as_deref(), Some("svc/broker/hmac"));
}

/// A broker rule with `placeholders` issues its slots' placeholders and binds them to its hosts,
/// whatever its paths; elsewhere they are refused as usual.
#[test]
fn broker_placeholders_go_to_broker_hosts() {
    let text = r#"
api_version = "v1"
[secret_sources.b]
type = "grpc"
endpoint = "unix:/run/broker.sock"
[secret_sources.ssm]
type = "aws-ssm"
region = "ap-northeast-1"
[secrets.k]
source = "ssm"
ref = "/aws/creds"
[rulesets.aws.slots.creds]
placeholder = "AKIA{id}"
[[rulesets.aws.allow]]
hosts = ["s3.example", "other.example"]
[[rulesets.aws.broker]]
name = "sigv4"
source = "b"
slots = ["creds"]
hosts = ["s3.example"]
paths = ["/bucket/**"]
body = "if-read"
placeholders = true
[profiles.p]
rulesets = ["aws"]
secrets = { "aws.creds" = "k" }
[[clients]]
name = "c"
source = "10.0.0.1"
profile = "p"
"#;
    let e = testutil::effective(text, &settings(), "c");
    assert_eq!(e.slots.len(), 1);
    assert_eq!(e.slots[0].key, "aws.creds");
    let placeholders = [Placeholder {
        slot: "aws.creds".into(),
        field: String::new(),
        value: "AKIAAAAAAAAAAAAAAAAA".into(),
    }];
    let plan = |host: &str, path: &str| {
        let auth =
            "AWS4-HMAC-SHA256 Credential=AKIAAAAAAAAAAAAAAAAA/20261207/us-east-1/s3/aws4_request";
        let req = Req::https(host, path).header("authorization", auth);
        let head = req.head();
        let verdict = e.check(&head).unwrap();
        e.plan(&head, &verdict, req.body(), &placeholders)
            .map(|p| p.items.len())
            .map_err(|b| (b.reason, b.rule))
    };
    assert_eq!(plan("s3.example", "/bucket/key"), Ok(0));
    // Bound by host, like inject rules: outside the broker's paths it is not refused.
    assert_eq!(plan("s3.example", "/elsewhere"), Ok(0));
    assert_eq!(
        plan("other.example", "/bucket/key"),
        Err((
            BlockReason::PlaceholderToUnboundHost,
            Some("aws/broker/sigv4".into())
        ))
    );
    // Without `placeholders`, the slot issues none.
    let e = testutil::effective(&text.replace("placeholders = true\n", ""), &settings(), "c");
    assert!(e.slots.is_empty());
}

/// Header lists of restrict rules: every list on the host must keep a header; framing and the
/// headers the client's inject rules write stay; other hosts are not touched.
#[test]
fn restrict_rules_remove_headers_they_do_not_keep() {
    let text = r#"
api_version = "v1"
[secret_sources.env]
type = "env"
[secrets.k]
source = "env"
ref = "KANATA_K"
[rulesets.api.slots.key]
placeholder = "k-{id}"
[[rulesets.api.inject]]
slot = "key"
hosts = ["api.example"]
header = "authorization"
[[rulesets.api.allow]]
hosts = ["other.example"]
[rulesets.guard]
[[rulesets.guard.restrict]]
hosts = ["api.example"]
headers = ["accept", "content-type", "x-trace-*"]
[[rulesets.guard.restrict]]
hosts = ["*.example"]
headers = ["accept", "x-trace-*", "user-agent"]
[profiles.p]
rulesets = ["guard", "api"]
secrets = { "api.key" = "k" }
[[clients]]
name = "c"
source = "10.0.0.1"
profile = "p"
"#;
    let mut s = settings();
    s.env_refs = vec!["KANATA_".into()];
    let e = testutil::effective(text, &s, "c");
    let strip = |host: &str| {
        let req = Req::https(host, "/v1/x")
            .header("accept", "*/*")
            .header("content-type", "application/json")
            .header("user-agent", "curl")
            .header("x-trace-id", "1")
            .header("cookie", "a=b")
            .header("authorization", "Bearer k-AAAA")
            .header("content-length", "2");
        let head = req.head();
        let verdict = e.check(&head).unwrap();
        let mut headers = head.headers.to_vec();
        let removed = e.strip_headers(&verdict, &head, &mut headers);
        let kept: Vec<String> = headers.into_iter().map(|(n, _)| n).collect();
        (removed, kept)
    };
    let (removed, kept) = strip("api.example");
    // content-type and user-agent are each kept by one list only.
    assert_eq!(removed, ["content-type", "cookie", "user-agent"]);
    assert!(kept.iter().any(|k| k == "authorization"), "{kept:?}");
    assert!(kept.iter().any(|k| k == "content-length"), "{kept:?}");
    assert!(kept.iter().any(|k| k == "x-trace-id"), "{kept:?}");
    // Only the wildcard list applies here, and no inject rule writes authorization.
    let (removed, _) = strip("other.example");
    assert_eq!(removed, ["authorization", "content-type", "cookie"]);
}

/// Header lists keep what inject rules read to choose and write the value: the headers keys
/// come from, and `content-type` for body keys and body injection.
#[test]
fn header_lists_keep_what_inject_rules_read() {
    let text = r#"
api_version = "v1"
[secret_sources.env]
type = "env"
[secrets.a]
source = "env"
ref = "KANATA_A"
[secrets.b]
source = "env"
ref = "KANATA_B"
[rulesets.api.slots.key]
placeholder = "k-{id}"
[[rulesets.api.inject]]
slot = "key"
hosts = ["api.example"]
header = "authorization"
keys = { org = ["header.x-org", "body_json.org"] }
[rulesets.form.slots.key]
placeholder = "f-{id}"
[[rulesets.form.inject]]
slot = "key"
hosts = ["form.example"]
in = "body"
param = "token"
[rulesets.guard]
[[rulesets.guard.restrict]]
hosts = ["api.example", "form.example"]
headers = ["accept"]
[profiles.p]
rulesets = ["guard", "api", "form"]
[profiles.p.secrets]
"api.key" = [{ when = { org = "x" }, secret = "a" }, { secret = "b" }]
"form.key" = "a"
[[clients]]
name = "c"
source = "10.0.0.1"
profile = "p"
"#;
    let mut s = settings();
    s.env_refs = vec!["KANATA_".into()];
    let e = testutil::effective(text, &s, "c");
    let strip = |host: &str| {
        let req = Req::https(host, "/")
            .header("accept", "*/*")
            .header("content-type", "application/json")
            .header("x-org", "x")
            .header("cookie", "a=b");
        let head = req.head();
        let verdict = e.check(&head).unwrap();
        let mut headers = head.headers.to_vec();
        e.strip_headers(&verdict, &head, &mut headers)
    };
    assert_eq!(strip("api.example"), ["cookie"]);
    assert_eq!(strip("form.example"), ["cookie", "x-org"]);
}

/// TRACE is refused when a route sends the request to a broker rule's host, too.
#[test]
fn trace_is_refused_through_routes_to_broker_hosts() {
    let text = r#"
api_version = "v1"
[secret_sources.b]
type = "grpc"
endpoint = "unix:/run/broker.sock"
[secrets.k]
source = "b"
ref = "signing"
[rulesets.svc.slots.key]
placeholder = "k-{id}"
[[rulesets.svc.allow]]
hosts = ["api.example"]
[[rulesets.svc.allow]]
name = "via"
hosts = ["alias.example"]
route = { to = "https://api.example/v1" }
[[rulesets.svc.broker]]
name = "hmac"
source = "b"
slots = ["key"]
hosts = ["api.example"]
[profiles.p]
rulesets = ["svc"]
secrets = { "svc.key" = "k" }
[[clients]]
name = "c"
source = "10.0.0.1"
profile = "p"
"#;
    let e = testutil::effective(text, &settings(), "c");
    let mut trace = Req::https("alias.example", "/x");
    trace.method = "TRACE".into();
    let blocked = e.check(&trace.head()).unwrap_err();
    assert_eq!(blocked.reason, BlockReason::NotAllowed);
    assert_eq!(blocked.rule.as_deref(), Some("svc/broker/hmac"));
    // Other methods go through the route.
    assert!(e.check(&Req::https("alias.example", "/x").head()).is_ok());
}
