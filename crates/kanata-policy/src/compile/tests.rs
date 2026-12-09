use super::*;

fn settings() -> Settings {
    Settings {
        dns_mode: DnsMode::FakeIp,
        interception: true,
        env_refs: vec!["KANATA_".into()],
        file_refs: vec!["/etc/kanata/".into()],
    }
}

fn compile_toml(text: &str) -> (Option<Snapshot>, Report) {
    compile(&Config::from_toml(text).unwrap(), &settings())
}

fn ok(text: &str) -> (Snapshot, Report) {
    let (snapshot, report) = compile_toml(text);
    assert!(report.is_ok(), "{:#?}", report.errors);
    (snapshot.unwrap(), report)
}

fn codes(issues: &[Issue]) -> Vec<&'static str> {
    issues.iter().map(|i| i.code.as_str()).collect()
}

const BASE: &str = r#"
api_version = "v1"
[secret_sources.env]
type = "env"
[secrets.anthropic-a]
source = "env"
ref = "KANATA_ANTHROPIC"
[rulesets.anthropic.slots.api_key]
placeholder = "sk-ant-api03-{id}"
[[rulesets.anthropic.inject]]
slot = "api_key"
hosts = ["api.anthropic.com"]
header = "x-api-key"
[[rulesets.anthropic.inject]]
slot = "api_key"
hosts = ["api.anthropic.com"]
header = "authorization"
[rulesets.guard]
[[rulesets.guard.deny]]
name = "github-no-delete"
hosts = ["api.github.com"]
methods = ["DELETE"]
[[rulesets.guard.allow]]
hosts = ["api.github.com"]
[profiles.team-a]
rulesets = ["guard", "anthropic"]
secrets = { "anthropic.api_key" = "anthropic-a" }
[profiles.bare]
rulesets = ["guard", "anthropic"]
[[clients]]
name = "ws-12"
source = "10.250.0.4/30"
profile = "team-a"
[[clients]]
name = "lab"
source = "10.250.0.0/16"
profile = "bare"
"#;

#[test]
fn builds_effective_rules_with_derived_rules() {
    let (snap, report) = ok(BASE);
    let ws = &snap.client("ws-12").unwrap().effective;
    let ids: Vec<&str> = ws.rules.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "guard/deny/github-no-delete",
            "guard/allow/0",
            "anthropic/inject/0/allow"
        ]
    );
    // The two inject rules have the same destination, so one derived rule is made for both.
    assert_eq!(
        ws.rules[2].derived_from,
        ["anthropic/inject/0", "anthropic/inject/1"]
    );
    assert_eq!(ws.rules[2].ports, [443]);
    assert_eq!(ws.injects.len(), 2);
    assert_eq!(ws.slots[0].key, "anthropic.api_key");
    // Without an assignment the inject rules and the derived rule disappear.
    let lab = &snap.client("lab").unwrap().effective;
    assert_eq!(lab.rules.len(), 2);
    assert!(lab.injects.is_empty());
    assert!(codes(&report.warnings).contains(&"unassigned-slot"));
}

#[test]
fn finds_clients_by_longest_prefix() {
    let (snap, _) = ok(BASE);
    let name = |ip: &str| {
        snap.client_for(ip.parse().unwrap(), 0)
            .name()
            .map(str::to_string)
    };
    assert_eq!(name("10.250.0.5").as_deref(), Some("ws-12"));
    assert_eq!(name("10.250.0.9").as_deref(), Some("lab"));
    assert_eq!(name("::ffff:10.250.0.5").as_deref(), Some("ws-12"));
    assert_eq!(name("192.0.2.1"), None);
}

#[test]
fn expired_clients_stay_and_block() {
    let text = BASE.replace(
        "profile = \"team-a\"",
        "profile = \"team-a\"\nexpires_at = \"2020-01-01T00:00:00Z\"",
    );
    let (snap, _) = ok(&text);
    assert!(matches!(
        snap.client_for("10.250.0.5".parse().unwrap(), 1_700_000_000),
        ClientMatch::Expired(_)
    ));
    // By name too, and only from its expiry on.
    assert!(matches!(
        snap.client_named("ws-12", 1_700_000_000),
        ClientMatch::Expired(_)
    ));
    assert!(matches!(
        snap.client_named("ws-12", 1_577_836_799),
        ClientMatch::Client(_)
    ));
    assert!(matches!(
        snap.client_named("nobody", 0),
        ClientMatch::Unknown
    ));
}

#[test]
fn unknown_sources_have_no_client() {
    let (snap, _) = ok(BASE);
    assert!(matches!(
        snap.client_for("192.0.2.1".parse().unwrap(), 0),
        ClientMatch::Unknown
    ));
}

#[test]
fn slots_with_fields() {
    let text = r#"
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
"#;
    let (snap, _) = ok(text);
    let e = &snap.client("c").unwrap().effective;
    assert_eq!(e.injects[0].field, "access_token");
    assert_eq!(
        e.slots[0].formats(),
        [("access_token", "at-{id}"), ("refresh_token", "rt-{id}")]
    );
    // A slot with fields needs `field` on its inject rules, and an existing one.
    for (from, to, code) in [
        ("field = \"access_token\"\n", "", "missing-field"),
        (
            "field = \"access_token\"",
            "field = \"other\"",
            "unknown-reference",
        ),
        // Either a placeholder or fields.
        (
            "[rulesets.a.slots.session]\n",
            "[rulesets.a.slots.session]\nplaceholder = \"x-{id}\"\n",
            "invalid-slot",
        ),
        // `value` is reserved for slots without fields.
        (
            "refresh_token = \"rt-{id}\"",
            "value = \"rt-{id}\"",
            "invalid-slot",
        ),
        // The empty name stands for a slot without fields.
        (
            "refresh_token = \"rt-{id}\"",
            "\"\" = \"rt-{id}\"",
            "invalid-slot",
        ),
        ("rt-{id}", "rt", "invalid-placeholder"),
        // Only brokers answer with fields.
        (
            "type = \"grpc\"\nendpoint = \"unix:/run/broker.sock\"",
            "type = \"aws-ssm\"",
            "slot-fields-source",
        ),
    ] {
        let (snap, report) = compile_toml(&text.replacen(from, to, 1));
        assert!(snap.is_none(), "{code}");
        assert!(
            codes(&report.errors).contains(&code),
            "{code}: {:?}",
            report.errors
        );
    }
    // A field on a slot without fields.
    let plain = text.replace(
        "fields = { access_token = \"at-{id}\", refresh_token = \"rt-{id}\" }",
        "placeholder = \"p-{id}\"",
    );
    let (snap, report) = compile_toml(&plain);
    assert!(snap.is_none());
    assert!(codes(&report.errors).contains(&"unknown-reference"));
}

const REWRITE: &str = r#"
api_version = "v1"
[secret_sources.b]
type = "grpc"
endpoint = "unix:/run/broker.sock"
[secret_sources.env]
type = "env"
[secrets.s]
source = "b"
ref = "claude"
[secrets.e]
source = "env"
ref = "KANATA_X"
[rulesets.claude.slots.session]
fields = { access_token = "at-{id}", refresh_token = "rt-{id}" }
[[rulesets.claude.rewrite]]
name = "token"
kind = "exchange"
slot = "session"
hosts = ["idp.example"]
paths = ["/oauth/token"]
[[rulesets.claude.inject]]
slot = "session"
field = "access_token"
hosts = ["api.example"]
header = "authorization"
[profiles.p]
rulesets = ["claude"]
secrets = { "claude.session" = "s" }
[[clients]]
name = "c"
source = "10.0.0.1"
profile = "p"
"#;

#[test]
fn compiles_rewrite_rules() {
    let (snap, report) = ok(REWRITE);
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    let e = &snap.client("c").unwrap().effective;
    assert_eq!(e.rewrites[0].id, "claude/rewrite/token");
    // A derived allow for port 443 and every method.
    let derived = e
        .rules
        .iter()
        .find(|r| r.id == "claude/rewrite/token/allow")
        .unwrap();
    assert_eq!(derived.ports, [443]);
    assert!(derived.methods.is_empty());
    // Without an assignment the rule stays (it refuses) but allows nothing.
    let (snap, _) = ok(&REWRITE.replace("secrets = { \"claude.session\" = \"s\" }", ""));
    let e = &snap.client("c").unwrap().effective;
    assert!(e.rewrites[0].assignment.is_empty());
    assert!(!e.rules.iter().any(|r| r.id.starts_with("claude/rewrite/")));
    assert!(e.slots.is_empty());
    // A rewrite rule alone makes its slot active.
    let alone = REWRITE.replace(
        "[[rulesets.claude.inject]]\nslot = \"session\"\nfield = \"access_token\"\nhosts = [\"api.example\"]\nheader = \"authorization\"\n",
        "",
    );
    let (snap, _) = ok(&alone);
    assert_eq!(
        snap.client("c").unwrap().effective.slots[0].key,
        "claude.session"
    );
}

#[test]
fn checks_rewrite_rules() {
    let fails = |text: &str, code: &str| {
        let (snap, report) = compile_toml(text);
        assert!(snap.is_none(), "{code}");
        assert!(
            codes(&report.errors).contains(&code),
            "{code}: {:?}",
            report.errors
        );
    };
    // The secret must be one, without conditions, from a broker.
    fails(
        &REWRITE.replace("\"claude.session\" = \"s\"", "\"claude.session\" = \"e\""),
        "rewrite-assignment",
    );
    fails(
        &REWRITE
            .replace(
                "\"claude.session\" = \"s\"",
                "\"claude.session\" = [{ when = { a = \"1\" }, secret = \"s\" }]",
            )
            .replace(
                "header = \"authorization\"",
                "header = \"authorization\"\nkeys = { a = [\"query.a\"] }",
            ),
        "rewrite-assignment",
    );
    fails(
        &REWRITE.replace(
            "slot = \"session\"\nhosts = [\"idp",
            "slot = \"nope\"\nhosts = [\"idp",
        ),
        "unknown-reference",
    );
    // A sign rule that may own an exchange's requests.
    let sign = |paths: &str| {
        REWRITE.replace(
            "[[rulesets.claude.inject]]",
            &format!(
                "[[rulesets.claude.rewrite]]\nname = \"ctx\"\nkind = \"sign\"\nslot = \"session\"\nhosts = [\"idp.example\"]\n{paths}\n[[rulesets.claude.inject]]"
            ),
        )
    };
    fails(&sign(""), "rewrite-kind-overlap");
    let (snap, _) = compile_toml(&sign("paths = [\"/api/**\"]"));
    assert!(snap.is_some());
    // A passthrough rule on the host would relay owned requests unread.
    fails(
        &REWRITE.replace(
            "[[rulesets.claude.inject]]",
            "[[rulesets.claude.relay]]\nhosts = [\"idp.example\"]\nmode = \"passthrough\"\n[[rulesets.claude.inject]]",
        ),
        "connection-rule-overlap",
    );
    // Another slot with the same broker target.
    fails(
        &REWRITE.replace(
            "[profiles.p]",
            "[rulesets.other.slots.k]\nplaceholder = \"o-{id}\"\n[[rulesets.other.inject]]\nslot = \"k\"\nhosts = [\"o.example\"]\nheader = \"x-k\"\n[profiles.p]",
        )
        .replace("rulesets = [\"claude\"]", "rulesets = [\"claude\", \"other\"]")
        .replace(
            "secrets = { \"claude.session\" = \"s\" }",
            "secrets = { \"claude.session\" = \"s\", \"other.k\" = \"s\" }",
        ),
        "rewrite-shared-target",
    );
    // Warnings: a shadowed rewrite rule, rewrite rules in monitor mode.
    let (_, report) = ok(&REWRITE.replace(
        "[[rulesets.claude.inject]]",
        "[[rulesets.claude.rewrite]]\nname = \"again\"\nkind = \"exchange\"\nslot = \"session\"\nhosts = [\"idp.example\"]\npaths = [\"/oauth/token\"]\n[[rulesets.claude.inject]]",
    ));
    assert!(codes(&report.warnings).contains(&"rewrite-shadowed"));
    let (_, report) = ok(&REWRITE.replace(
        "rulesets = [\"claude\"]",
        "rulesets = [\"claude\"]\nmode = \"monitor\"",
    ));
    assert!(codes(&report.warnings).contains(&"rewrite-in-monitor"));
}

#[test]
fn reports_reference_errors() {
    let (snap, report) = compile_toml(
        r#"
api_version = "v1"
[rulesets.a.slots.s]
placeholder = "no-id"
[[rulesets.a.inject]]
slot = "missing"
hosts = ["x.com"]
header = "Host"
[profiles.p]
rulesets = ["a", "nope"]
secrets = { "a.s" = "ghost" }
[[clients]]
name = "c1"
source = "10.0.0.0/24"
profile = "p"
[[clients]]
name = "c2"
source = "10.0.0.1/24"
profile = "p"
"#,
    );
    assert!(snap.is_none());
    let codes = codes(&report.errors);
    for code in [
        "invalid-placeholder",
        "unknown-reference",
        "forbidden-header",
        "duplicate-source",
    ] {
        assert!(codes.contains(&code), "{code} missing in {codes:?}");
    }
}

#[test]
fn passthrough_overlap_is_an_error() {
    let (_, report) = compile_toml(
        r#"
api_version = "v1"
[rulesets.a]
[[rulesets.a.relay]]
hosts = ["*.docker.io"]
mode = "passthrough"
[rulesets.b]
[[rulesets.b.allow]]
hosts = ["registry-1.docker.io"]
paths = ["/v2/**"]
[profiles.p]
rulesets = ["a", "b"]
"#,
    );
    assert_eq!(codes(&report.errors), ["connection-rule-overlap"]);
    assert_eq!(report.errors[0].profiles, ["p"]);
}

#[test]
fn warns_about_allows_a_deny_always_overrides() {
    let text = |unless: &str| {
        format!(
            r#"
api_version = "v1"
[rulesets.a]
[[rulesets.a.allow]]
hosts = ["api.example.com"]
methods = ["GET"]
paths = ["/a"]
[rulesets.b]
[[rulesets.b.deny]]
hosts = ["api.example.com"]
{unless}
[profiles.p]
rulesets = ["a", "b"]
"#
        )
    };
    // Written before the deny, in another ruleset: the deny still wins.
    let (_, report) = ok(&text(""));
    let warning = report
        .warnings
        .iter()
        .find(|w| w.code == IssueCode::RuleIneffective)
        .unwrap();
    assert_eq!(warning.rule.as_deref(), Some("a/allow/0"));
    assert_eq!(warning.related_rule.as_deref(), Some("b/deny/0"));
    // A deny with exceptions is not decided rule by rule.
    let (_, report) = ok(&text("unless = { paths = [\"/a\"] }"));
    assert!(!codes(&report.warnings).contains(&"rule-ineffective"));
}

#[test]
fn checks_restrict_and_unless() {
    let base = r#"
api_version = "v1"
[rulesets.a]
[[rulesets.a.restrict]]
hosts = ["api.example.com"]
methods = ["GET"]
[[rulesets.a.deny]]
hosts = ["api.example.com"]
unless = { methods = ["GET"] }
[profiles.p]
rulesets = ["a"]
"#;
    ok(base);
    fails_with(
        &base.replace("methods = [\"GET\"]\n[[", "[["),
        "invalid-field",
    );
    fails_with(
        &base.replace("unless = { methods = [\"GET\"] }", "unless = {}"),
        "invalid-field",
    );
}

/// An empty assignment list is no assignment: a client's `[]` removes the profile's.
#[test]
fn empty_assignments_assign_nothing() {
    let text = r#"
api_version = "v1"
[secret_sources.env]
type = "env"
[secrets.k]
source = "env"
ref = "KANATA_K"
[rulesets.key.slots.k]
placeholder = "k-{id}"
[[rulesets.key.inject]]
slot = "k"
hosts = ["api.example.com"]
header = "authorization"
[profiles.p]
rulesets = ["key"]
secrets = { "key.k" = "k" }
[profiles.empty]
rulesets = ["key"]
secrets = { "key.k" = [] }
[[clients]]
name = "c"
source = "10.0.0.1"
profile = "p"
secrets = { "key.k" = [] }
"#;
    let (snapshot, report) = ok(text);
    assert!(codes(&report.warnings).contains(&"unassigned-slot"));
    let c = &snapshot.client("c").unwrap().effective;
    assert!(c.slots.is_empty());
    assert!(c.rules.iter().all(|r| !r.is_derived()));
}

/// A derived rule behind an earlier allow still injects; behind a deny it never does.
#[test]
fn warns_about_derived_rules_only_when_injection_is_lost() {
    let config = |action: &str| {
        format!(
            r#"
api_version = "v1"
[secret_sources.env]
type = "env"
[secrets.k]
source = "env"
ref = "KANATA_K"
[rulesets.first]
[[rulesets.first.{action}]]
hosts = ["api.example.com"]
[rulesets.key.slots.k]
placeholder = "k-{{id}}"
[[rulesets.key.inject]]
slot = "k"
hosts = ["api.example.com"]
header = "authorization"
[profiles.p]
rulesets = ["first", "key"]
secrets = {{ "key.k" = "k" }}
"#
        )
    };
    let (_, report) = ok(&config("allow"));
    assert!(!codes(&report.warnings).contains(&"derived-rule-denied"));
    // A deny overrides the derived allow wherever it is written.
    let (_, report) = ok(&config("deny"));
    assert!(codes(&report.warnings).contains(&"derived-rule-denied"));
}

#[test]
fn checks_keys_and_when() {
    let (_, report) = compile_toml(
        r#"
api_version = "v1"
[secret_sources.env]
type = "env"
[secrets.k12]
source = "env"
ref = "KANATA_12"
[rulesets.kintone.slots.token]
placeholder = "kintone-{id}"
[[rulesets.kintone.inject]]
slot = "token"
hosts = ["*.cybozu.com"]
header = "x-cybozu-api-token"
keys = { app = ["query.app", "body_json.app"] }
[[rulesets.kintone.inject]]
slot = "token"
hosts = ["*.kintone.com"]
header = "x-cybozu-api-token"
keys = { tenant = ["host"] }
[profiles.p]
rulesets = ["kintone"]
[profiles.p.secrets]
"kintone.token" = [{ when = { region = "x" }, secret = "k12" }]
"#,
    );
    let codes = codes(&report.errors);
    assert!(codes.contains(&"inconsistent-keys"), "{codes:?}");
    assert!(codes.contains(&"unknown-key"), "{codes:?}");
}

#[test]
fn env_and_file_refs_are_limited() {
    let (_, report) = compile_toml(
        r#"
api_version = "v1"
[secret_sources.env]
type = "env"
[secret_sources.file]
type = "file"
[secrets.a]
source = "env"
ref = "HOME"
[secrets.b]
source = "file"
ref = "/etc/shadow"
"#,
    );
    assert_eq!(
        codes(&report.errors),
        ["ref-not-allowed", "ref-not-allowed"]
    );
}

#[test]
fn connect_tokens_are_limited() {
    let (_, report) = compile_toml(
        r#"
api_version = "v1"
[secret_sources.a]
type = "1password-connect"
url = "http://attacker.example"
token_env = "AWS_SECRET_ACCESS_KEY"
[secret_sources.b]
type = "1password-connect"
url = "https://connect.example"
token_file = "/root/.ssh/id_ed25519"
[secret_sources.ok]
type = "1password-connect"
url = "http://localhost:8080"
token_env = "KANATA_OP_TOKEN"
"#,
    );
    assert_eq!(
        codes(&report.errors),
        ["ref-not-allowed", "invalid-endpoint", "ref-not-allowed"]
    );
    assert!(
        report
            .errors
            .iter()
            .all(|e| e.resource.as_deref() != Some("secret_sources.ok"))
    );
}

#[test]
fn numeric_rule_names_are_refused() {
    let (_, report) = compile_toml(
        r#"
api_version = "v1"
[rulesets.a]
[[rulesets.a.allow]]
hosts = ["x.com"]
[[rulesets.a.deny]]
name = "0"
hosts = ["y.com"]
"#,
    );
    assert_eq!(codes(&report.errors), ["invalid-name"]);
    assert_eq!(report.errors[0].rule.as_deref(), Some("a/deny/0"));
}

#[test]
fn tunnel_needs_fake_ip() {
    let config = Config::from_toml(
        r#"
api_version = "v1"
[rulesets.ssh]
[[rulesets.ssh.relay]]
hosts = ["github.com"]
ports = [22]
mode = "tunnel"
"#,
    )
    .unwrap();
    let (_, report) = compile(&config, &Settings::default());
    assert_eq!(
        codes(&report.errors),
        ["tunnel-needs-fake-ip", "tunnel-needs-interception"]
    );
    let (_, report) = compile(&config, &settings());
    assert!(report.is_ok());
}

#[test]
fn diff_and_affected_clients() {
    let (old, _) = ok(BASE);
    let text = BASE.replace(
        "[[clients]]\nname = \"ws-12\"\nsource = \"10.250.0.4/30\"\nprofile = \"team-a\"\n",
        "",
    );
    let (new, _) = ok(&text);
    assert_eq!(affected_clients(&old, &new), ["ws-12"]);
    assert_eq!(purged_clients(&old.config, &new.config), ["ws-12"]);
    let mut report = Report::default();
    diff_warnings(&old.config, &new.config, &mut report);
    assert_eq!(codes(&report.warnings), ["nested-client-delete"]);
}

#[test]
fn clients_with_several_sources() {
    let one = "source = \"10.250.0.4/30\"";
    assert!(BASE.contains(one));
    let (old, _) = ok(BASE);
    // Adding the IPv6 address of the same machine keeps the client's placeholders.
    let (both, _) = ok(&BASE.replace(one, "source = [\"10.250.0.4/30\", \"fd00::4\"]"));
    let c = both.client_for("fd00::4".parse().unwrap(), 0);
    assert_eq!(c.name(), Some("ws-12"));
    assert!(purged_clients(&old.config, &both.config).is_empty());
    // Removing one of them drops them.
    let (v6, _) = ok(&BASE.replace(one, "source = \"fd00::4\""));
    assert_eq!(purged_clients(&both.config, &v6.config), ["ws-12"]);
    // Every range of every client is checked for duplicates.
    let (snap, report) = compile_toml(&format!(
        "{BASE}\n[[clients]]\nname = \"other\"\nsource = [\"10.9.0.0/24\", \"10.250.0.4/30\"]\nprofile = \"team-a\"\n"
    ));
    assert!(snap.is_none());
    assert!(codes(&report.errors).contains(&"duplicate-source"));
}

#[test]
fn removing_a_nested_range_from_a_kept_client_warns() {
    let text = |a: &str| {
        format!(
            "api_version = \"v1\"\n[profiles.p]\nrulesets = []\n\
             [[clients]]\nname = \"a\"\nsource = {a}\nprofile = \"p\"\n\
             [[clients]]\nname = \"b\"\nsource = \"10.0.0.0/16\"\nprofile = \"p\"\n"
        )
    };
    let (old, _) = ok(&text("[\"10.0.1.4\", \"10.9.0.4\"]"));
    let (new, _) = ok(&text("\"10.9.0.4\""));
    let mut report = Report::default();
    diff_warnings(&old.config, &new.config, &mut report);
    assert_eq!(codes(&report.warnings), ["nested-client-delete"]);
    assert!(report.warnings[0].message.contains("fall to client \"b\""));
    // Ranges kept, or covered by the client's own wider range, do not warn.
    let (wide, _) = ok(&text("[\"10.0.1.0/24\", \"10.0.1.4\", \"10.9.0.4\"]"));
    let (narrowed, _) = ok(&text("[\"10.0.1.0/24\", \"10.9.0.4\"]"));
    let mut report = Report::default();
    diff_warnings(&wide.config, &narrowed.config, &mut report);
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    // A range moved as it is to another client (a rename) does not warn.
    let renamed = |name: &str| {
        format!(
            "api_version = \"v1\"\n[profiles.p]\nrulesets = []\n\
             [[clients]]\nname = \"{name}\"\nsource = \"10.9.0.4\"\nprofile = \"p\"\n"
        )
    };
    let (old, _) = ok(&renamed("a"));
    let (new, _) = ok(&renamed("c"));
    let mut report = Report::default();
    diff_warnings(&old.config, &new.config, &mut report);
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    // Addresses in no other client are refused: nothing falls anywhere.
    let (old, _) = ok(&text("[\"10.9.0.4\", \"10.8.0.4\"]"));
    let (new, _) = ok(&text("\"10.9.0.4\""));
    let mut report = Report::default();
    diff_warnings(&old.config, &new.config, &mut report);
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
}

/// Compiling fails with an error of `code`.
fn fails_with(text: &str, code: &str) {
    let (snapshot, report) = compile_toml(text);
    assert!(snapshot.is_none());
    assert!(
        codes(&report.errors).contains(&code),
        "{code}: {:?}",
        report.errors
    );
}

const ROUTE: &str = r#"
api_version = "v1"
[rulesets.r]
[[rulesets.r.allow]]
name = "via-cache"
hosts = ["registry.example"]
route = { to = "https://cache.internal/registry", allow_private = true }
[profiles.p]
rulesets = ["r"]
[[clients]]
name = "c"
source = "10.0.0.1"
profile = "p"
"#;

#[test]
fn compiles_routes() {
    let (snap, _) = ok(ROUTE);
    let rule = &snap.client("c").unwrap().effective.rules[0];
    let route = rule.route.as_ref().unwrap();
    assert_eq!((route.host.as_str(), route.port), ("cache.internal", 443));
    assert!(route.allow_private);
}

#[test]
fn refuses_invalid_routes() {
    let route = "route = { to = \"https://cache.internal/registry\", allow_private = true }";
    for (from, to) in [
        // The id goes to assertions: it must not be an index.
        ("name = \"via-cache\"\n", ""),
        // The address checked is the target's.
        (
            route,
            "route = { to = \"https://cache.internal\" }\nallow_private = true",
        ),
        (route, "route = { to = \"ftp://cache.internal\" }"),
        (route, "route = { to = \"https://cache.internal/a/../b\" }"),
    ] {
        fails_with(&ROUTE.replace(from, to), "invalid-route");
    }
}

#[test]
fn refuses_routes_on_rewrite_hosts() {
    fails_with(
        &REWRITE.replace(
            "[[rulesets.claude.inject]]",
            "[[rulesets.claude.allow]]\nname = \"elsewhere\"\nhosts = [\"idp.example\"]\nroute = { to = \"https://cache.internal\" }\n[[rulesets.claude.inject]]",
        ),
        "route-rewrite-overlap",
    );
    // Other paths of the host are not owned.
    let (snap, _) = compile_toml(&REWRITE.replace(
        "[[rulesets.claude.inject]]",
        "[[rulesets.claude.allow]]\nname = \"elsewhere\"\nhosts = [\"idp.example\"]\npaths = [\"/static/**\"]\nroute = { to = \"https://cache.internal\" }\n[[rulesets.claude.inject]]",
    ));
    assert!(snap.is_some());
}

#[test]
fn refuses_routes_to_rewrite_hosts() {
    // The exchange endpoint would be reached without the broker.
    fails_with(
        &REWRITE.replace(
            "[[rulesets.claude.inject]]",
            "[[rulesets.claude.allow]]\nname = \"to-idp\"\nhosts = [\"x.example\"]\nroute = { to = \"https://idp.example/oauth\" }\n[[rulesets.claude.inject]]",
        ),
        "route-rewrite-overlap",
    );
    // Other paths of the host are not owned.
    let (snap, report) = compile_toml(&REWRITE.replace(
        "[[rulesets.claude.inject]]",
        "[[rulesets.claude.allow]]\nname = \"to-idp\"\nhosts = [\"x.example\"]\nroute = { to = \"https://idp.example/static\" }\n[[rulesets.claude.inject]]",
    ));
    assert!(snap.is_some(), "{:?}", report.errors);
}

#[test]
fn warns_when_a_route_hides_an_injection() {
    let text = ROUTE.replace(
        "[profiles.p]",
        "[secret_sources.env]\ntype = \"env\"\n[secrets.k]\nsource = \"env\"\nref = \"KANATA_K\"\n[rulesets.r.slots.token]\nplaceholder = \"t-{id}\"\n[[rulesets.r.inject]]\nslot = \"token\"\nhosts = [\"registry.example\"]\nheader = \"authorization\"\n[profiles.p]",
    )
    .replace("rulesets = [\"r\"]", "rulesets = [\"r\"]\nsecrets = { \"r.token\" = \"k\" }");
    let (_, report) = ok(&text);
    assert!(
        codes(&report.warnings).contains(&"derived-rule-routed"),
        "{:?}",
        report.warnings
    );
}

const BROKER: &str = r#"
api_version = "v1"
[secret_sources.b]
type = "grpc"
endpoint = "unix:/run/broker.sock"
[secret_sources.env]
type = "env"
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
[[clients]]
name = "c"
source = "10.0.0.1"
profile = "p"
"#;

#[test]
fn compiles_broker_rules() {
    let (snap, _) = ok(BROKER);
    let e = &snap.client("c").unwrap().effective;
    assert_eq!(e.brokers[0].id, "svc/broker/hmac");
    assert_eq!(e.brokers[0].ports, [443]);
    let reach = e.reach();
    let k = reach.secrets.iter().find(|s| s.secret == "k").unwrap();
    assert_eq!(k.destinations[0].via, crate::reach::Via::Broker);
    // Without an assignment the broker is disabled, with a warning.
    let (snap, report) = ok(&BROKER.replace("secrets = { \"svc.key\" = \"k\" }", ""));
    assert!(snap.client("c").unwrap().effective.brokers.is_empty());
    assert!(codes(&report.warnings).contains(&"broker-assignment"));
}

#[test]
fn refuses_invalid_broker_rules() {
    fails_with(
        &BROKER.replace("source = \"b\"\nslots", "source = \"env\"\nslots"),
        "invalid-field",
    );
    fails_with(
        &BROKER.replace("slots = [\"key\"]", "slots = [\"nope\"]"),
        "unknown-reference",
    );
    fails_with(
        &BROKER.replace(
            "[profiles.p]",
            "[[rulesets.svc.broker]]\nname = \"other\"\nsource = \"b\"\nslots = [\"key\"]\nhosts = [\"*.example\"]\n[profiles.p]",
        ),
        "broker-overlap",
    );
}

#[test]
fn broker_body_and_placeholders() {
    let (snap, _) = ok(&BROKER.replace(
        "paths = [\"/v1/**\"]\n",
        "paths = [\"/v1/**\"]\nbody = \"if-read\"\nplaceholders = true\n",
    ));
    let e = &snap.client("c").unwrap().effective;
    assert_eq!(e.brokers[0].body, crate::config::BrokerBody::IfRead);
    assert!(e.brokers[0].placeholders);
    assert_eq!(e.slots[0].key, "svc.key");
    // A broker that may not get the body cannot change it.
    fails_with(
        &BROKER.replace(
            "paths = [\"/v1/**\"]\n",
            "paths = [\"/v1/**\"]\nbody = \"if-read\"\nmay_change = [\"headers\", \"body\"]\n",
        ),
        "invalid-field",
    );
}

#[test]
fn validates_header_lists() {
    let base = |headers: &str| {
        format!(
            "api_version = \"v1\"\n[rulesets.g]\n[[rulesets.g.restrict]]\nhosts = [\"a.example\"]\n{headers}\n[profiles.p]\nrulesets = [\"g\"]\n[[clients]]\nname = \"c\"\nsource = \"10.0.0.1\"\nprofile = \"p\"\n"
        )
    };
    let (snap, report) = ok(&base("headers = [\"Accept\", \"x-trace-*\"]"));
    let rule = &snap.client("c").unwrap().effective.rules[0];
    assert_eq!(
        rule.keep_headers.as_deref(),
        Some(&["accept".to_string(), "x-trace-*".to_string()][..])
    );
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    let (_, report) = ok(&base("headers = []"));
    assert!(codes(&report.warnings).contains(&"header-allowlist-empty"));
    fails_with(&base("headers = [\"content-length\"]"), "forbidden-header");
    fails_with(&base("headers = [\"sec-websocket-*\"]"), "forbidden-header");
    fails_with(&base("headers = [\"*\"]"), "invalid-field");
    fails_with(&base("headers = [\"x*y\"]"), "invalid-field");
    fails_with(&base("headers = [\"a b\"]"), "invalid-field");
    // Without methods, paths or headers a restrict rule says nothing.
    fails_with(&base(""), "invalid-field");
}

#[test]
fn log_body_never_meets_rewrite_rules() {
    let text = |paths: &str| {
        format!(
            r#"
api_version = "v1"
[secret_sources.b]
type = "grpc"
endpoint = "unix:/run/broker.sock"
[secrets.s]
source = "b"
ref = "session"
[rulesets.o.slots.session]
fields = {{ access_token = "at-{{id}}", refresh_token = "rt-{{id}}" }}
[[rulesets.o.rewrite]]
name = "token"
kind = "exchange"
slot = "session"
hosts = ["idp.example"]
paths = ["/oauth/token"]
[rulesets.log]
[[rulesets.log.allow]]
hosts = ["idp.example"]
{paths}
log_body = true
[profiles.p]
rulesets = ["o", "log"]
secrets = {{ "o.session" = "s" }}
[[clients]]
name = "c"
source = "10.0.0.1"
profile = "p"
"#
        )
    };
    fails_with(&text(""), "log-body-rewrite");
    let (snap, _) = ok(&text("paths = [\"/api/**\"]"));
    let e = &snap.client("c").unwrap().effective;
    assert!(e.rules.iter().any(|r| r.log_body));
}

const TWO_INJECTS: &str = r#"
api_version = "v1"
[secret_sources.env]
type = "env"
[secrets.a]
source = "env"
ref = "KANATA_A"
[secrets.b]
source = "env"
ref = "KANATA_B"
[rulesets.one.slots.token]
placeholder = "one-{id}"
[[rulesets.one.inject]]
slot = "token"
hosts = ["api.example.com"]
header = "Authorization"
[rulesets.two.slots.token]
placeholder = "two-{id}"
[[rulesets.two.inject]]
slot = "token"
hosts = ["*.example.com"]
header = "authorization"
mode = "set"
[profiles.p]
rulesets = ["one", "two"]
secrets = { "one.token" = "a", "two.token" = "b" }
"#;

#[test]
fn inject_rules_writing_the_same_header_are_reported() {
    let (_, report) = ok(TWO_INJECTS);
    let overlap: Vec<_> = report
        .warnings
        .iter()
        .filter(|i| i.code.as_str() == "inject-overlap")
        .collect();
    assert_eq!(overlap.len(), 1, "{:#?}", report.warnings);
    assert_eq!(overlap[0].rule.as_deref(), Some("two/inject/0"));
    assert_eq!(overlap[0].related_rule.as_deref(), Some("one/inject/0"));
    assert_eq!(overlap[0].profiles, vec!["p".to_string()]);
    // Another header, another host or another port, or two replace-mode rules of different
    // slots (each replaces only its own placeholder): nothing to report.
    for other in [
        TWO_INJECTS.replace("mode = \"set\"\n", ""),
        TWO_INJECTS.replace("header = \"authorization\"", "header = \"x-other\""),
        TWO_INJECTS.replace(
            "hosts = [\"*.example.com\"]",
            "hosts = [\"api.example.org\"]",
        ),
        TWO_INJECTS.replace(
            "hosts = [\"*.example.com\"]",
            "hosts = [\"*.example.com\"]\nports = [8443]",
        ),
    ] {
        let (_, report) = ok(&other);
        assert!(
            !codes(&report.warnings).contains(&"inject-overlap"),
            "{other}"
        );
    }
    // Two replace-mode rules of the same slot compete for its placeholder.
    let same_slot = TWO_INJECTS.replace("mode = \"set\"\n", "").replace(
        "[rulesets.two.slots.token]",
        "[[rulesets.one.inject]]\nslot = \"token\"\nhosts = [\"*.example.com\"]\nheader = \"authorization\"\n[rulesets.two.slots.token]",
    );
    let (_, report) = ok(&same_slot);
    assert!(
        codes(&report.warnings).contains(&"inject-overlap"),
        "{same_slot}"
    );
}

#[test]
fn rewrite_rules_that_partly_overlap_are_reported() {
    let (_, report) = ok(&REWRITE.replace(
        "[[rulesets.claude.inject]]",
        "[[rulesets.claude.rewrite]]\nname = \"again\"\nkind = \"exchange\"\nslot = \"session\"\nhosts = [\"idp.example\", \"other.example\"]\npaths = [\"/oauth/**\"]\n[[rulesets.claude.inject]]",
    ));
    let codes = codes(&report.warnings);
    assert!(codes.contains(&"rewrite-overlap"), "{codes:?}");
    assert!(!codes.contains(&"rewrite-shadowed"), "{codes:?}");
}
