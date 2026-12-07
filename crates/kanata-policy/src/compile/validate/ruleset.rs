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
    validate_rules(name, &res, ruleset, settings, report);
    let mut broker_names = BTreeSet::new();
    for rule in &ruleset.broker {
        let id = format!("{name}/broker/{}", rule.name);
        if !valid_name(&rule.name) {
            report.error(invalid_name(&res, &rule.name).rule(&id));
        } else if !broker_names.insert(rule.name.as_str()) {
            report.error(rule_issue(
                &res,
                &id,
                IssueCode::DuplicateName,
                format!("two broker rules are named {:?}", rule.name),
            ));
        }
        check_conditions(
            &res,
            &id,
            &rule.hosts,
            &[],
            &rule.paths,
            &rule.ports,
            report,
        );
        if rule.slots.is_empty() {
            report.error(rule_issue(
                &res,
                &id,
                IssueCode::MissingField,
                "a broker rule names the slots whose values the broker gets",
            ));
        }
        if rule.body == crate::config::BrokerBody::IfRead
            && rule.may_change.contains(&crate::config::BrokerChange::Body)
        {
            report.error(rule_issue(
                &res,
                &id,
                IssueCode::InvalidField,
                "a broker rule with `body = \"if-read\"` may not change the body: it does not \
                 always get it",
            ));
        }
        for slot in &rule.slots {
            if !ruleset.slots.contains_key(slot) {
                report.error(rule_issue(
                    &res,
                    &id,
                    IssueCode::UnknownReference,
                    format!("no slot named {slot:?} in this ruleset"),
                ));
            }
        }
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
            Some((existing, first)) if *existing != names => report.error(rule_issue(
                &res,
                &id,
                IssueCode::InconsistentKeys,
                format!(
                    "inject rules for slot {:?} must have the same key names as {first}",
                    rule.slot
                ),
            )),
            Some(_) => {}
            None => {
                slot_keys.insert(&rule.slot, (names, id.clone()));
            }
        }
        if rule.hosts.iter().any(|h| h.starts_with("*.")) {
            report.warn(rule_issue(
                &res,
                &id,
                IssueCode::WildcardInject,
                "the real value reaches every host under the wildcard, including ones a third party may control",
            ));
        }
    }
}

fn validate_slot(res: &str, slot_name: &str, slot: &Slot, report: &mut Report) {
    let slot_res = format!("{res}.slots.{slot_name}");
    if !valid_name(slot_name) {
        report.error(invalid_name(&slot_res, slot_name));
    }
    if slot.placeholder.is_some() == !slot.fields.is_empty() {
        report.error(
            Issue::new(
                IssueCode::InvalidSlot,
                "a slot has either `placeholder` or `fields` (one or more)",
            )
            .resource(&slot_res),
        );
    }
    // The declared names: the empty name stands for a slot without fields elsewhere, and must
    // not be declared.
    for field in slot.fields.keys() {
        if !valid_name(field) || field == "value" {
            report.error(
                Issue::new(
                    IssueCode::InvalidSlot,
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
                    IssueCode::InvalidPlaceholder,
                    format!(
                        "placeholder {format:?} must contain {{id}} once and otherwise only printable ASCII without spaces or braces"
                    ),
                )
                .resource(&slot_res),
            );
        }
    }
}

/// An issue about one rule of a ruleset.
fn rule_issue(res: &str, id: &str, code: IssueCode, message: impl Into<String>) -> Issue {
    Issue::new(code, message).resource(res).rule(id)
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
        report.error(rule_issue(
            res,
            id,
            IssueCode::InvalidName,
            format!(
                "rule name {rule_name:?} cannot be only digits (unnamed rules use their index)"
            ),
        ));
    }
    if !seen.insert(rule_name.to_string()) {
        report.error(rule_issue(res, id, IssueCode::DuplicateName, duplicate));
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
        report.error(rule_issue(
            res,
            id,
            IssueCode::NoHosts,
            "a rule needs hosts",
        ));
    }
    for host in hosts {
        if !valid_host_pattern(host) {
            let message = format!("{host:?} is not a valid host pattern");
            report.error(rule_issue(res, id, IssueCode::InvalidHost, message));
        }
    }
    for method in methods {
        if !is_token(method) {
            let message = format!("{method:?} is not a valid method");
            report.error(rule_issue(res, id, IssueCode::InvalidMethod, message));
        }
    }
    for p in paths {
        if !p.starts_with('/') {
            let message = format!("path {p:?} must start with '/'");
            report.error(rule_issue(res, id, IssueCode::InvalidPath, message));
        }
    }
    if ports.contains(&0) {
        report.error(rule_issue(
            res,
            id,
            IssueCode::InvalidPort,
            "port 0 is not valid",
        ));
    }
}

/// The manual rules of a ruleset: names unique per table, conditions, and what each kind needs.
fn validate_rules(
    name: &str,
    res: &str,
    ruleset: &Ruleset,
    settings: &Settings,
    report: &mut Report,
) {
    let check_name = |names: &mut BTreeSet<String>,
                      kind: &str,
                      id: &str,
                      rule_name: Option<&String>,
                      report: &mut Report| {
        if let Some(rule_name) = rule_name {
            check_rule_name(
                res,
                id,
                rule_name,
                names,
                &format!("two {kind} rules have the same name"),
                report,
            );
        }
    };
    let mut names = BTreeSet::new();
    for (index, rule) in ruleset.allow.iter().enumerate() {
        let id = rule_id(name, "allow", rule.name.as_deref(), index);
        check_name(&mut names, "allow", &id, rule.name.as_ref(), report);
        check_conditions(
            res,
            &id,
            &rule.hosts,
            &rule.methods,
            &rule.paths,
            &rule.ports,
            report,
        );
        if let Some(route) = &rule.route {
            validate_route(res, &id, rule, route, report);
        }
        validate_changes(res, &id, rule, report);
    }
    let mut names = BTreeSet::new();
    for (index, rule) in ruleset.deny.iter().enumerate() {
        let id = rule_id(name, "deny", rule.name.as_deref(), index);
        check_name(&mut names, "deny", &id, rule.name.as_ref(), report);
        check_conditions(
            res,
            &id,
            &rule.hosts,
            &rule.methods,
            &rule.paths,
            &rule.ports,
            report,
        );
        if let Some(unless) = &rule.unless {
            if unless.methods.is_empty() && unless.paths.is_empty() {
                report.error(rule_issue(
                    res,
                    &id,
                    IssueCode::InvalidField,
                    "unless needs methods or paths (an empty one would leave every request alone)",
                ));
            }
            check_conditions(
                res,
                &id,
                &rule.hosts,
                &unless.methods,
                &unless.paths,
                &[],
                report,
            );
        }
    }
    let mut names = BTreeSet::new();
    for (index, rule) in ruleset.restrict.iter().enumerate() {
        let id = rule_id(name, "restrict", rule.name.as_deref(), index);
        check_name(&mut names, "restrict", &id, rule.name.as_ref(), report);
        check_conditions(
            res,
            &id,
            &rule.hosts,
            &rule.methods,
            &rule.paths,
            &rule.ports,
            report,
        );
        if rule.methods.is_empty() && rule.paths.is_empty() && rule.headers.is_none() {
            report.error(rule_issue(
                res,
                &id,
                IssueCode::InvalidField,
                "a restrict rule names the methods, paths or headers allowed on its hosts",
            ));
        }
        if let Some(headers) = &rule.headers {
            validate_header_allowlist(res, &id, headers, report);
        }
    }
    let mut names = BTreeSet::new();
    for (index, rule) in ruleset.relay.iter().enumerate() {
        let id = rule_id(name, "relay", rule.name.as_deref(), index);
        check_name(&mut names, "relay", &id, rule.name.as_ref(), report);
        check_conditions(res, &id, &rule.hosts, &[], &[], &rule.ports, report);
        if rule.mode == crate::config::RelayMode::Tunnel {
            if settings.dns_mode != DnsMode::FakeIp {
                report.error(rule_issue(
                    res,
                    &id,
                    IssueCode::TunnelNeedsFakeIp,
                    "tunnel relays need dns.mode = \"fake-ip\"",
                ));
            }
            if !settings.interception
                && rule_ports(&rule.ports)
                    .iter()
                    .any(|p| *p != 80 && *p != 443)
            {
                report.error(rule_issue(
                    res,
                    &id,
                    IssueCode::TunnelNeedsInterception,
                    "tunnel relays on ports other than 80 and 443 need redirect or tproxy interception",
                ));
            }
        }
    }
}

/// The headers a restrict rule keeps: names, or prefixes ending in `*`; never a header that is
/// always kept (it would read as if it could be removed).
fn validate_header_allowlist(res: &str, id: &str, headers: &[String], report: &mut Report) {
    if headers.is_empty() {
        report.warn(rule_issue(
            res,
            id,
            IssueCode::HeaderAllowlistEmpty,
            "an empty header list removes every header the client sent, except those always kept",
        ));
    }
    for entry in headers {
        let lower = entry.to_ascii_lowercase();
        let name = lower.strip_suffix('*').unwrap_or(&lower);
        if !is_token(name) || name.contains('*') {
            report.error(rule_issue(
                res,
                id,
                IssueCode::InvalidField,
                format!("{entry:?} is not a header name, or a prefix of one ending in `*`"),
            ));
        } else if headers_always_kept(&lower) {
            report.error(rule_issue(
                res,
                id,
                IssueCode::ForbiddenHeader,
                format!(
                    "{entry:?} names headers that are always kept (framing, hop-by-hop, \
                     content-encoding, sec-websocket-*)"
                ),
            ));
        }
    }
}

/// Whether an allowlist entry names only headers that are always kept.
fn headers_always_kept(entry: &str) -> bool {
    match entry.strip_suffix('*') {
        Some(prefix) => prefix.starts_with("sec-websocket-"),
        None => crate::compile::always_kept(entry),
    }
}

/// The header changes and fixed response of an allow rule.
fn validate_changes(res: &str, id: &str, rule: &crate::config::AllowRule, report: &mut Report) {
    let err = |code: IssueCode, message: String, report: &mut Report| {
        report.error(rule_issue(res, id, code, message));
    };
    let check_name = |name: &str, report: &mut Report| {
        let lower = name.to_ascii_lowercase();
        if !is_token(name) {
            err(
                IssueCode::InvalidField,
                format!("{name:?} is not a header name"),
                report,
            );
        } else if FORBIDDEN_HEADERS.contains(&lower.as_str())
            || PROTECTED_HEADERS.contains(&lower.as_str())
        {
            err(
                IssueCode::ForbiddenHeader,
                format!("header {name:?} cannot be changed by rules"),
                report,
            );
        }
    };
    if let Some(changes) = &rule.headers {
        for (name, value) in &changes.set {
            check_name(name, report);
            if !valid_header_value(value) {
                err(
                    IssueCode::InvalidField,
                    format!("the value of header {name:?} must be visible ASCII"),
                    report,
                );
            }
        }
        for name in &changes.remove {
            check_name(name, report);
        }
    }
    if let Some(respond) = &rule.respond {
        if !(200..=599).contains(&respond.status) {
            err(
                IssueCode::InvalidStatus,
                format!("respond status {} must be 200 to 599", respond.status),
                report,
            );
        }
        for (name, value) in &respond.headers {
            check_name(name, report);
            if !valid_header_value(value) {
                err(
                    IssueCode::InvalidField,
                    format!("the value of header {name:?} must be visible ASCII"),
                    report,
                );
            }
        }
        if rule.route.is_some() || rule.headers.is_some() {
            err(
                IssueCode::RespondConflict,
                "a rule that responds sends nothing: it cannot also route or change headers".into(),
                report,
            );
        }
    }
}

/// The route of an allow rule.
fn validate_route(
    res: &str,
    id: &str,
    rule: &crate::config::AllowRule,
    route: &crate::config::Route,
    report: &mut Report,
) {
    let route_err = |message: String, report: &mut Report| {
        report.error(rule_issue(res, id, IssueCode::InvalidRoute, message));
    };
    if rule.name.is_none() {
        route_err(
            "a rule with a route needs a name: its id must not change when rules move".into(),
            report,
        );
    }
    if rule.allow_private {
        route_err(
            "the address checked is the route's target: write allow_private in the route".into(),
            report,
        );
    }
    if let Err(problem) = crate::route::CompiledRoute::parse(route) {
        route_err(format!("route target {:?} {problem}", route.to), report);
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
        report.error(rule_issue(
            res,
            &id,
            IssueCode::DuplicateName,
            format!("two rewrite rules are named {:?}", rule.name),
        ));
    }
    check_conditions(res, &id, &rule.hosts, &[], &rule.paths, &[], report);
    if !ruleset.slots.contains_key(&rule.slot) {
        report.error(rule_issue(
            res,
            &id,
            IssueCode::UnknownReference,
            format!("no slot named {:?} in this ruleset", rule.slot),
        ));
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
    let err = |code: IssueCode, msg: &str, report: &mut Report| {
        report.error(rule_issue(res, id, code, msg));
    };
    match (ruleset.slots.get(&rule.slot), &rule.field) {
        (None, _) => err(
            IssueCode::UnknownReference,
            &format!("no slot named {:?} in this ruleset", rule.slot),
            report,
        ),
        (Some(slot), None) if !slot.fields.is_empty() => err(
            IssueCode::MissingField,
            &format!(
                "slot {:?} has fields: name the one to inject with `field`",
                rule.slot
            ),
            report,
        ),
        (Some(slot), Some(field)) if !slot.fields.contains_key(field) => err(
            IssueCode::UnknownReference,
            &format!("slot {:?} has no field {field:?}", rule.slot),
            report,
        ),
        _ => {}
    }
    match rule.location {
        InjectIn::Header => {
            match &rule.header {
                None => err(
                    IssueCode::MissingField,
                    "an inject rule with in = \"header\" needs `header`",
                    report,
                ),
                Some(h) => {
                    let lower = h.to_ascii_lowercase();
                    if !is_token(h) || FORBIDDEN_HEADERS.contains(&lower.as_str()) {
                        err(
                            IssueCode::ForbiddenHeader,
                            &format!("header {h:?} cannot be injected"),
                            report,
                        );
                    }
                }
            }
            if rule.param.is_some() {
                err(
                    IssueCode::InvalidField,
                    "`param` is only for in = \"query\" or \"body\"",
                    report,
                );
            }
        }
        InjectIn::Query | InjectIn::Body => {
            if rule.param.as_deref().is_none_or(str::is_empty) {
                err(
                    IssueCode::MissingField,
                    "an inject rule with in = \"query\" or \"body\" needs `param`",
                    report,
                );
            }
            if rule.header.is_some() {
                err(
                    IssueCode::InvalidField,
                    "`header` is only for in = \"header\"",
                    report,
                );
            }
            if rule.format != InjectFormat::Replace {
                err(
                    IssueCode::InvalidField,
                    "basic-password is only for headers",
                    report,
                );
            }
            if rule.mode == InjectMode::Set {
                err(
                    IssueCode::InvalidField,
                    "mode = \"set\" is only for headers",
                    report,
                );
            }
        }
    }
    if rule.username.is_some() && rule.format != InjectFormat::BasicPassword {
        err(
            IssueCode::InvalidField,
            "`username` is only for format = \"basic-password\"",
            report,
        );
    }
    for (key, sources) in &rule.keys {
        if !valid_name(key) {
            err(
                IssueCode::InvalidName,
                &format!("key name {key:?} is not valid"),
                report,
            );
        }
        if sources.is_empty() {
            err(
                IssueCode::InvalidKey,
                &format!("key {key:?} has no sources"),
                report,
            );
        }
        for s in sources {
            if KeySource::parse(s).is_none() {
                err(
                    IssueCode::InvalidKey,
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
                IssueCode::InvalidStatus,
                &format!("{status} is not an HTTP status"),
                report,
            );
        }
    }
}
