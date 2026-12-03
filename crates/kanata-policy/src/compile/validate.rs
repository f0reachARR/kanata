//! Validation of the configuration resources and of each ruleset on its own.

use super::*;

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn valid_method(method: &str) -> bool {
    !method.is_empty()
        && method
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// Whether a placeholder format is usable: `{id}` exactly once, otherwise printable ASCII without
/// spaces or braces.
pub fn valid_placeholder_format(format: &str) -> bool {
    let rest = format.replacen("{id}", "", 1);
    format.matches("{id}").count() == 1
        && format.len() <= 200
        && rest
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'{' && b != b'}')
}

/// Checks everything that does not depend on how rulesets are combined.
pub(super) fn validate_resources(config: &Config, settings: &Settings, report: &mut Report) {
    // Secret sources.
    for (name, source) in &config.secret_sources {
        let res = format!("secret_sources.{name}");
        if !valid_name(name) {
            report.error(invalid_name(&res, name));
        }
        let needs = |field: &str, present: bool, report: &mut Report| {
            if !present {
                report.error(
                    Issue::new(
                        "missing-field",
                        format!("a {} source needs `{field}`", source.kind.as_str()),
                    )
                    .resource(&res),
                );
            }
        };
        match source.kind {
            SourceType::Grpc => {
                needs("endpoint", source.endpoint.is_some(), report);
                if let Some(endpoint) = &source.endpoint
                    && !(endpoint.starts_with("unix:") || endpoint.starts_with("https://"))
                {
                    report.error(
                        Issue::new(
                            "invalid-endpoint",
                            "the endpoint must be unix:<path> or https://<host>:<port>",
                        )
                        .resource(&res),
                    );
                }
            }
            SourceType::OnePasswordConnect => {
                needs("url", source.url.is_some(), report);
                needs(
                    "token_env or token_file",
                    source.token_env.is_some() || source.token_file.is_some(),
                    report,
                );
                // The token is sent to `url`: it may only come from what the settings let
                // configuration writers read, and only go over TLS (or to this host).
                let refuse = |message: String, report: &mut Report| {
                    report.error(Issue::new("ref-not-allowed", message).resource(&res));
                };
                if let Some(var) = &source.token_env
                    && !settings
                        .env_refs
                        .iter()
                        .any(|p| var.starts_with(p.as_str()))
                {
                    refuse(
                        format!(
                            "environment variable {var:?} is outside what the proxy settings allow"
                        ),
                        report,
                    );
                }
                if let Some(file) = &source.token_file
                    && !file_allowed(&settings.file_refs, file)
                {
                    refuse(
                        format!("file {file:?} is outside the paths the proxy settings allow"),
                        report,
                    );
                }
                if let Some(url) = &source.url
                    && !connect_url_ok(url)
                {
                    report.error(
                        Issue::new(
                            "invalid-endpoint",
                            "the url must be https://, or http:// to localhost",
                        )
                        .resource(&res),
                    );
                }
            }
            _ => {}
        }
    }
    // Secrets.
    for (name, secret) in &config.secrets {
        let res = format!("secrets.{name}");
        if !valid_name(name) {
            report.error(invalid_name(&res, name));
        }
        let Some(source) = config.secret_sources.get(&secret.source) else {
            report.error(unknown_ref(&res, "secret source", &secret.source));
            continue;
        };
        if !source.allow_refs.is_empty()
            && !source
                .allow_refs
                .iter()
                .any(|p| secret.reference.starts_with(p.as_str()))
        {
            report.error(
                Issue::new(
                    "ref-not-allowed",
                    format!(
                        "ref {:?} is outside allow_refs of source {:?}",
                        secret.reference, secret.source
                    ),
                )
                .resource(&res),
            );
        }
        let allowed = |prefixes: &[String]| {
            prefixes
                .iter()
                .any(|p| secret.reference.starts_with(p.as_str()))
        };
        match source.kind {
            SourceType::File if !file_allowed(&settings.file_refs, &secret.reference) => {
                report.error(
                    Issue::new(
                        "ref-not-allowed",
                        format!(
                            "file {:?} is outside the paths the proxy settings allow",
                            secret.reference
                        ),
                    )
                    .resource(&res),
                );
            }
            SourceType::Env if !allowed(&settings.env_refs) => {
                report.error(
                    Issue::new(
                        "ref-not-allowed",
                        format!(
                            "environment variable {:?} is outside what the proxy settings allow",
                            secret.reference
                        ),
                    )
                    .resource(&res),
                );
            }
            _ => {}
        }
        if secret.field.is_some() && source.kind != SourceType::AwsSecretsmanager {
            report.error(
                Issue::new("invalid-field", "`field` is only for aws-secretsmanager")
                    .resource(&res),
            );
        }
    }
    // Rulesets.
    for (name, ruleset) in &config.rulesets {
        validate_ruleset(name, ruleset, settings, report);
    }
    // Profiles.
    for (name, profile) in &config.profiles {
        let res = format!("profiles.{name}");
        if !valid_name(name) {
            report.error(invalid_name(&res, name));
        }
        check_ruleset_list(config, &res, &profile.rulesets, report);
        check_assignments(config, &res, &profile.secrets, report);
    }
    // Clients.
    let mut names = BTreeSet::new();
    let mut sources: BTreeMap<IpNet, &str> = BTreeMap::new();
    for client in &config.clients {
        let res = format!("clients.{}", client.name);
        if !valid_name(&client.name) {
            report.error(invalid_name(&res, &client.name));
        }
        if !names.insert(&client.name) {
            report.error(
                Issue::new("duplicate-name", "two clients have the same name").resource(&res),
            );
        }
        for &source in client.source.iter() {
            if let Some(other) = sources.insert(source, &client.name) {
                report.error(
                    Issue::new(
                        "duplicate-source",
                        format!("source {source} is also used by client {other:?}"),
                    )
                    .resource(&res),
                );
            }
        }
        if !config.profiles.contains_key(&client.profile) {
            report.error(unknown_ref(&res, "profile", &client.profile));
        }
        check_ruleset_list(config, &res, &client.rulesets, report);
        check_assignments(config, &res, &client.secrets, report);
    }
    // Rulesets nobody uses.
    for name in config.rulesets.keys() {
        let used = config.profiles.values().any(|p| p.rulesets.contains(name))
            || config.clients.iter().any(|c| c.rulesets.contains(name));
        if !used {
            report.warn(
                Issue::new(
                    "unused-ruleset",
                    format!("ruleset {name:?} is not used by any profile or client"),
                )
                .resource(format!("rulesets.{name}")),
            );
        }
    }
}

/// A Connect URL: HTTPS, or plain HTTP to the proxy host itself (a sidecar).
pub(super) fn connect_url_ok(url: &str) -> bool {
    if url.starts_with("https://") {
        return true;
    }
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') {
        return false;
    }
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or_default(),
        None => authority.rsplit_once(':').map_or(authority, |(h, _)| h),
    };
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .is_ok_and(|ip| canonical_ip(ip).is_loopback())
}

/// Whether a file path is inside one of the allowed directories: an absolute path, compared by
/// whole path components (`/etc/kanata` does not allow `/etc/kanata-other`), without `..`.
/// Symbolic links are checked again when the file is read.
pub fn file_allowed(prefixes: &[String], path: &str) -> bool {
    let path = std::path::Path::new(path);
    path.is_absolute()
        && !path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        && prefixes.iter().any(|p| path.starts_with(p))
}

fn invalid_name(res: &str, name: &str) -> Issue {
    Issue::new(
        "invalid-name",
        format!("{name:?} is not a valid name (lower-case letters, digits, '-' and '_', up to 63)"),
    )
    .resource(res)
}

fn unknown_ref(res: &str, kind: &str, name: &str) -> Issue {
    Issue::new("unknown-reference", format!("no {kind} named {name:?}")).resource(res)
}

fn validate_ruleset(
    name: &str,
    ruleset: &crate::config::Ruleset,
    settings: &Settings,
    report: &mut Report,
) {
    let res = format!("rulesets.{name}");
    if !valid_name(name) {
        report.error(invalid_name(&res, name));
    }
    for (slot_name, slot) in &ruleset.slots {
        if !valid_name(slot_name) {
            report.error(invalid_name(&format!("{res}.slots.{slot_name}"), slot_name));
        }
        let slot_res = format!("{res}.slots.{slot_name}");
        if slot.placeholder.is_some() == !slot.fields.is_empty() {
            report.error(
                Issue::new(
                    "invalid-slot",
                    "a slot has either `placeholder` or `fields` (one or more)",
                )
                .resource(&slot_res),
            );
        }
        for (field, _) in slot.formats() {
            if !field.is_empty() && (!valid_name(field) || field == "value") {
                report.error(
                    Issue::new(
                        "invalid-slot",
                        format!(
                            "field name {field:?} must be lowercase letters, digits, - or _, and not \"value\""
                        ),
                    )
                    .resource(&slot_res),
                );
            }
        }
        for (_, format) in slot.formats() {
            if !valid_placeholder_format(format) {
                report.error(
                    Issue::new(
                        "invalid-placeholder",
                        format!(
                            "placeholder {format:?} must contain {{id}} once and otherwise only printable ASCII without spaces or braces"
                        ),
                    )
                    .resource(&slot_res),
                );
            }
        }
    }
    let mut seen_names = BTreeSet::new();
    let common = |id: &str,
                  hosts: &[String],
                  methods: &[String],
                  paths: &[String],
                  ports: &[u16],
                  report: &mut Report| {
        if hosts.is_empty() {
            report.error(
                Issue::new("no-hosts", "a rule needs hosts")
                    .resource(&res)
                    .rule(id),
            );
        }
        for host in hosts {
            if !valid_host_pattern(host) {
                report.error(
                    Issue::new(
                        "invalid-host",
                        format!("{host:?} is not a valid host pattern"),
                    )
                    .resource(&res)
                    .rule(id),
                );
            }
        }
        for method in methods {
            if !valid_method(method) {
                report.error(
                    Issue::new(
                        "invalid-method",
                        format!("{method:?} is not a valid method"),
                    )
                    .resource(&res)
                    .rule(id),
                );
            }
        }
        for p in paths {
            if !p.starts_with('/') {
                report.error(
                    Issue::new("invalid-path", format!("path {p:?} must start with '/'"))
                        .resource(&res)
                        .rule(id),
                );
            }
        }
        if ports.contains(&0) {
            report.error(
                Issue::new("invalid-port", "port 0 is not valid")
                    .resource(&res)
                    .rule(id),
            );
        }
    };
    for (index, rule) in ruleset.rules.iter().enumerate() {
        let id = rule_id(name, "rules", rule.name.as_deref(), index);
        if let Some(rule_name) = &rule.name {
            if !valid_name(rule_name) {
                report.error(invalid_name(&res, rule_name).rule(&id));
            } else if rule_name.bytes().all(|b| b.is_ascii_digit()) {
                // Unnamed rules are identified by their index.
                report.error(
                    Issue::new(
                        "invalid-name",
                        format!("rule name {rule_name:?} cannot be only digits (unnamed rules use their index)"),
                    )
                    .resource(&res)
                    .rule(&id),
                );
            }
            if !seen_names.insert(("rules", rule_name.clone())) {
                report.error(
                    Issue::new("duplicate-name", "two rules have the same name")
                        .resource(&res)
                        .rule(&id),
                );
            }
        }
        common(
            &id,
            &rule.hosts,
            &rule.methods,
            &rule.paths,
            &rule.ports,
            report,
        );
        if rule.action.is_connection_level() && (!rule.methods.is_empty() || !rule.paths.is_empty())
        {
            report.error(
                Issue::new(
                    "connection-rule-with-http-conditions",
                    format!(
                        "a {} rule is not decrypted and cannot have methods or paths",
                        rule.action.as_str()
                    ),
                )
                .resource(&res)
                .rule(&id),
            );
        }
        if rule.action == Action::Tunnel {
            if settings.dns_mode != DnsMode::FakeIp {
                report.error(
                    Issue::new(
                        "tunnel-needs-fake-ip",
                        "tunnel rules need dns.mode = \"fake-ip\"",
                    )
                    .resource(&res)
                    .rule(&id),
                );
            }
            if !settings.interception && rule_ports(rule).iter().any(|p| *p != 80 && *p != 443) {
                report.error(
                    Issue::new(
                        "tunnel-needs-interception",
                        "tunnel rules on ports other than 80 and 443 need redirect or tproxy interception",
                    )
                    .resource(&res)
                    .rule(&id),
                );
            }
        }
        if rule.on_unscannable.is_some() && rule.action != Action::Allow {
            report.error(
                Issue::new("invalid-field", "on_unscannable is only for allow rules")
                    .resource(&res)
                    .rule(&id),
            );
        }
    }
    let mut slot_keys: BTreeMap<&str, (BTreeSet<&String>, String)> = BTreeMap::new();
    let mut rewrite_names = BTreeSet::new();
    for rule in &ruleset.rewrite {
        let id = format!("{name}/rewrite/{}", rule.name);
        if !valid_name(&rule.name) {
            report.error(invalid_name(&res, &rule.name).rule(&id));
        } else if !rewrite_names.insert(rule.name.as_str()) {
            report.error(
                Issue::new(
                    "duplicate-name",
                    format!("two rewrite rules are named {:?}", rule.name),
                )
                .resource(&res)
                .rule(&id),
            );
        }
        common(&id, &rule.hosts, &[], &rule.paths, &[], report);
        if !ruleset.slots.contains_key(&rule.slot) {
            report.error(
                Issue::new(
                    "unknown-reference",
                    format!("no slot named {:?} in this ruleset", rule.slot),
                )
                .resource(&res)
                .rule(&id),
            );
        }
    }
    for (index, rule) in ruleset.inject.iter().enumerate() {
        let id = rule_id(name, "inject", rule.name.as_deref(), index);
        if let Some(rule_name) = &rule.name {
            if !valid_name(rule_name) {
                report.error(invalid_name(&res, rule_name).rule(&id));
            } else if rule_name.bytes().all(|b| b.is_ascii_digit()) {
                // Unnamed rules are identified by their index.
                report.error(
                    Issue::new(
                        "invalid-name",
                        format!("rule name {rule_name:?} cannot be only digits (unnamed rules use their index)"),
                    )
                    .resource(&res)
                    .rule(&id),
                );
            }
            if !seen_names.insert(("inject", rule_name.clone())) {
                report.error(
                    Issue::new("duplicate-name", "two inject rules have the same name")
                        .resource(&res)
                        .rule(&id),
                );
            }
        }
        common(
            &id,
            &rule.hosts,
            &rule.methods,
            &rule.paths,
            &rule.ports,
            report,
        );
        let err = |code: &'static str, msg: &str, report: &mut Report| {
            report.error(Issue::new(code, msg).resource(&res).rule(&id));
        };
        match (ruleset.slots.get(&rule.slot), &rule.field) {
            (None, _) => err(
                "unknown-reference",
                &format!("no slot named {:?} in this ruleset", rule.slot),
                report,
            ),
            (Some(slot), None) if !slot.fields.is_empty() => err(
                "missing-field",
                &format!(
                    "slot {:?} has fields: name the one to inject with `field`",
                    rule.slot
                ),
                report,
            ),
            (Some(slot), Some(field)) if !slot.fields.contains_key(field) => err(
                "unknown-reference",
                &format!("slot {:?} has no field {field:?}", rule.slot),
                report,
            ),
            _ => {}
        }
        match rule.location {
            InjectIn::Header => {
                match &rule.header {
                    None => err(
                        "missing-field",
                        "an inject rule with in = \"header\" needs `header`",
                        report,
                    ),
                    Some(h) => {
                        let lower = h.to_ascii_lowercase();
                        if !valid_header_name(h) || FORBIDDEN_HEADERS.contains(&lower.as_str()) {
                            err(
                                "forbidden-header",
                                &format!("header {h:?} cannot be injected"),
                                report,
                            );
                        }
                    }
                }
                if rule.param.is_some() {
                    err(
                        "invalid-field",
                        "`param` is only for in = \"query\" or \"body\"",
                        report,
                    );
                }
            }
            InjectIn::Query | InjectIn::Body => {
                if rule.param.as_deref().is_none_or(str::is_empty) {
                    err(
                        "missing-field",
                        "an inject rule with in = \"query\" or \"body\" needs `param`",
                        report,
                    );
                }
                if rule.header.is_some() {
                    err(
                        "invalid-field",
                        "`header` is only for in = \"header\"",
                        report,
                    );
                }
                if rule.format != InjectFormat::Replace {
                    err(
                        "invalid-field",
                        "basic-password is only for headers",
                        report,
                    );
                }
                if rule.mode == InjectMode::Set {
                    err(
                        "invalid-field",
                        "mode = \"set\" is only for headers",
                        report,
                    );
                }
            }
        }
        if rule.username.is_some() && rule.format != InjectFormat::BasicPassword {
            err(
                "invalid-field",
                "`username` is only for format = \"basic-password\"",
                report,
            );
        }
        for (key, sources) in &rule.keys {
            if !valid_name(key) {
                err(
                    "invalid-name",
                    &format!("key name {key:?} is not valid"),
                    report,
                );
            }
            if sources.is_empty() {
                err(
                    "invalid-key",
                    &format!("key {key:?} has no sources"),
                    report,
                );
            }
            for s in sources {
                if KeySource::parse(s).is_none() {
                    err(
                        "invalid-key",
                        &format!(
                            "key source {s:?} must be query.<name>, body_json.<name>, header.<name> or host"
                        ),
                        report,
                    );
                }
            }
        }
        for status in &rule.refresh_on_status {
            if !(100..=599).contains(status) {
                err(
                    "invalid-status",
                    &format!("{status} is not an HTTP status"),
                    report,
                );
            }
        }
        let names: BTreeSet<&String> = rule.keys.keys().collect();
        match slot_keys.get(rule.slot.as_str()) {
            Some((existing, first)) if *existing != names => err(
                "inconsistent-keys",
                &format!(
                    "inject rules for slot {:?} must have the same key names as {first}",
                    rule.slot
                ),
                report,
            ),
            Some(_) => {}
            None => {
                slot_keys.insert(&rule.slot, (names, id.clone()));
            }
        }
        if rule.hosts.iter().any(|h| h.starts_with("*.")) {
            report.warn(
                Issue::new(
                    "wildcard-inject",
                    "the real value reaches every host under the wildcard, including ones a third party may control",
                )
                .resource(&res)
                .rule(&id),
            );
        }
    }
}

fn check_ruleset_list(config: &Config, res: &str, rulesets: &[String], report: &mut Report) {
    let mut seen = BTreeSet::new();
    for name in rulesets {
        if !config.rulesets.contains_key(name) {
            report.error(unknown_ref(res, "ruleset", name));
        }
        if !seen.insert(name) {
            report.error(
                Issue::new(
                    "duplicate-ruleset",
                    format!("ruleset {name:?} is listed twice"),
                )
                .resource(res),
            );
        }
    }
}

/// The key names the inject rules of a slot take out.
fn slot_key_names<'a>(config: &'a Config, ruleset: &str, slot: &str) -> BTreeSet<&'a String> {
    config
        .rulesets
        .get(ruleset)
        .map(|r| {
            r.inject
                .iter()
                .filter(|i| i.slot == slot)
                .flat_map(|i| i.keys.keys())
                .collect()
        })
        .unwrap_or_default()
}

fn check_assignments(
    config: &Config,
    res: &str,
    secrets: &BTreeMap<String, Assignment>,
    report: &mut Report,
) {
    for (key, assignment) in secrets {
        let Some((ruleset, slot)) = key.split_once('.') else {
            report.error(
                Issue::new(
                    "invalid-slot-key",
                    format!("{key:?} must be <ruleset>.<slot>"),
                )
                .resource(res),
            );
            continue;
        };
        let Some(rs) = config.rulesets.get(ruleset) else {
            report.error(unknown_ref(res, "ruleset", ruleset));
            continue;
        };
        if !rs.slots.contains_key(slot) {
            report.error(unknown_ref(res, "slot", key));
            continue;
        }
        let keys = slot_key_names(config, ruleset, slot);
        for (i, entry) in assignment.0.iter().enumerate() {
            if !config.secrets.contains_key(&entry.secret) {
                report.error(unknown_ref(res, "secret", &entry.secret));
            }
            for k in entry.when.keys() {
                if !keys.contains(k) {
                    report.error(
                        Issue::new(
                            "unknown-key",
                            format!("{key}: `when` uses key {k:?}, which no inject rule of the slot takes out"),
                        )
                        .resource(res),
                    );
                }
            }
            // An entry hidden by an earlier one whose conditions are a subset never matches.
            if let Some(j) = assignment.0[..i].iter().position(|earlier| {
                earlier.when.iter().all(|(k, pattern)| {
                    entry.when.get(k).is_some_and(|v| {
                        pattern == "*"
                            || v == pattern
                            || (!v.contains('*') && crate::path::segment_matches(pattern, v))
                    })
                })
            }) {
                report.warn(
                    Issue::new(
                        "assignment-shadowed",
                        format!("{key}: entry {i} never matches because entry {j} comes first"),
                    )
                    .resource(res),
                );
            }
        }
    }
}
