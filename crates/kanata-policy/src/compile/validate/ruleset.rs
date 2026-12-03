//! Validation of one ruleset on its own: its slots, manual rules, rewrite rules and inject rules.

use super::*;
use crate::config::{InjectRule, RewriteRule, Ruleset, Slot};

pub(super) fn validate_ruleset(
    name: &str,
    ruleset: &Ruleset,
    settings: &Settings,
    report: &mut Report,
) {
    let res = format!("rulesets.{name}");
    if !valid_name(name) {
        report.error(invalid_name(&res, name));
    }
    for (slot_name, slot) in &ruleset.slots {
        validate_slot(&res, slot_name, slot, report);
    }
    let mut rule_names = BTreeSet::new();
    for (index, rule) in ruleset.rules.iter().enumerate() {
        let id = rule_id(name, "rules", rule.name.as_deref(), index);
        if let Some(rule_name) = &rule.name {
            check_rule_name(
                &res,
                &id,
                rule_name,
                &mut rule_names,
                "two rules have the same name",
                report,
            );
        }
        validate_rule(&res, &id, rule, settings, report);
    }
    let mut rewrite_names = BTreeSet::new();
    for rule in &ruleset.rewrite {
        validate_rewrite(name, &res, ruleset, rule, &mut rewrite_names, report);
    }
    let mut inject_names = BTreeSet::new();
    let mut slot_keys: BTreeMap<&str, (BTreeSet<&String>, String)> = BTreeMap::new();
    for (index, rule) in ruleset.inject.iter().enumerate() {
        let id = rule_id(name, "inject", rule.name.as_deref(), index);
        if let Some(rule_name) = &rule.name {
            check_rule_name(
                &res,
                &id,
                rule_name,
                &mut inject_names,
                "two inject rules have the same name",
                report,
            );
        }
        validate_inject(&res, &id, ruleset, rule, report);
        // Every inject rule of a slot takes out the same key names.
        let names: BTreeSet<&String> = rule.keys.keys().collect();
        match slot_keys.get(rule.slot.as_str()) {
            Some((existing, first)) if *existing != names => report.error(
                Issue::new(
                    "inconsistent-keys",
                    format!(
                        "inject rules for slot {:?} must have the same key names as {first}",
                        rule.slot
                    ),
                )
                .resource(&res)
                .rule(&id),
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

fn validate_slot(res: &str, slot_name: &str, slot: &Slot, report: &mut Report) {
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

/// The name of a manual or inject rule: valid, not only digits, and not used by another rule of
/// the same kind in the ruleset.
fn check_rule_name(
    res: &str,
    id: &str,
    rule_name: &str,
    seen: &mut BTreeSet<String>,
    duplicate: &str,
    report: &mut Report,
) {
    if !valid_name(rule_name) {
        report.error(invalid_name(res, rule_name).rule(id));
    } else if rule_name.bytes().all(|b| b.is_ascii_digit()) {
        // Unnamed rules are identified by their index.
        report.error(
            Issue::new(
                "invalid-name",
                format!(
                    "rule name {rule_name:?} cannot be only digits (unnamed rules use their index)"
                ),
            )
            .resource(res)
            .rule(id),
        );
    }
    if !seen.insert(rule_name.to_string()) {
        report.error(
            Issue::new("duplicate-name", duplicate)
                .resource(res)
                .rule(id),
        );
    }
}

/// The conditions every kind of rule has.
fn check_conditions(
    res: &str,
    id: &str,
    hosts: &[String],
    methods: &[String],
    paths: &[String],
    ports: &[u16],
    report: &mut Report,
) {
    if hosts.is_empty() {
        report.error(
            Issue::new("no-hosts", "a rule needs hosts")
                .resource(res)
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
                .resource(res)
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
                .resource(res)
                .rule(id),
            );
        }
    }
    for p in paths {
        if !p.starts_with('/') {
            report.error(
                Issue::new("invalid-path", format!("path {p:?} must start with '/'"))
                    .resource(res)
                    .rule(id),
            );
        }
    }
    if ports.contains(&0) {
        report.error(
            Issue::new("invalid-port", "port 0 is not valid")
                .resource(res)
                .rule(id),
        );
    }
}

/// A manual rule.
fn validate_rule(res: &str, id: &str, rule: &Rule, settings: &Settings, report: &mut Report) {
    check_conditions(
        res,
        id,
        &rule.hosts,
        &rule.methods,
        &rule.paths,
        &rule.ports,
        report,
    );
    if rule.action.is_connection_level() && (!rule.methods.is_empty() || !rule.paths.is_empty()) {
        report.error(
            Issue::new(
                "connection-rule-with-http-conditions",
                format!(
                    "a {} rule is not decrypted and cannot have methods or paths",
                    rule.action.as_str()
                ),
            )
            .resource(res)
            .rule(id),
        );
    }
    if rule.action == Action::Tunnel {
        if settings.dns_mode != DnsMode::FakeIp {
            report.error(
                Issue::new(
                    "tunnel-needs-fake-ip",
                    "tunnel rules need dns.mode = \"fake-ip\"",
                )
                .resource(res)
                .rule(id),
            );
        }
        if !settings.interception && rule_ports(rule).iter().any(|p| *p != 80 && *p != 443) {
            report.error(
                Issue::new(
                    "tunnel-needs-interception",
                    "tunnel rules on ports other than 80 and 443 need redirect or tproxy interception",
                )
                .resource(res)
                .rule(id),
            );
        }
    }
    if rule.on_unscannable.is_some() && rule.action != Action::Allow {
        report.error(
            Issue::new("invalid-field", "on_unscannable is only for allow rules")
                .resource(res)
                .rule(id),
        );
    }
}

fn validate_rewrite<'r>(
    name: &str,
    res: &str,
    ruleset: &Ruleset,
    rule: &'r RewriteRule,
    seen: &mut BTreeSet<&'r str>,
    report: &mut Report,
) {
    let id = format!("{name}/rewrite/{}", rule.name);
    if !valid_name(&rule.name) {
        report.error(invalid_name(res, &rule.name).rule(&id));
    } else if !seen.insert(rule.name.as_str()) {
        report.error(
            Issue::new(
                "duplicate-name",
                format!("two rewrite rules are named {:?}", rule.name),
            )
            .resource(res)
            .rule(&id),
        );
    }
    check_conditions(res, &id, &rule.hosts, &[], &rule.paths, &[], report);
    if !ruleset.slots.contains_key(&rule.slot) {
        report.error(
            Issue::new(
                "unknown-reference",
                format!("no slot named {:?} in this ruleset", rule.slot),
            )
            .resource(res)
            .rule(&id),
        );
    }
}

/// An inject rule on its own (the key names shared by a slot's rules are checked by the caller).
fn validate_inject(res: &str, id: &str, ruleset: &Ruleset, rule: &InjectRule, report: &mut Report) {
    check_conditions(
        res,
        id,
        &rule.hosts,
        &rule.methods,
        &rule.paths,
        &rule.ports,
        report,
    );
    let err = |code: &'static str, msg: &str, report: &mut Report| {
        report.error(Issue::new(code, msg).resource(res).rule(id));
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
}
