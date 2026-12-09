//! The effective rules of a client or profile, and the checks that need them.

use super::*;
use crate::config::InjectMode;

/// Builds the effective rules for a list of rulesets and slot assignments. The configuration must
/// have been validated.
pub(super) fn build_effective(
    config: &Config,
    profile_name: &str,
    rulesets: &[String],
    secrets: &BTreeMap<String, Assignment>,
) -> Effective {
    let profile = &config.profiles[profile_name];
    let mut rules = Vec::new();
    let mut injects = Vec::new();
    let mut rewrites = Vec::new();
    let mut brokers = Vec::new();
    let mut slots = Vec::new();
    for rs_name in rulesets {
        let rs = &config.rulesets[rs_name];
        rules.extend(compile_rules(rs_name, rs));
        // Derived rules go after the ruleset's own rules; identical ones are merged.
        let mut derived: Vec<CompiledRule> = Vec::new();
        for (index, rule) in rs.inject.iter().enumerate() {
            let slot_key = format!("{rs_name}.{}", rule.slot);
            // An empty list assigns nothing (a client's `[]` removes the profile's assignment).
            let Some(assignment) = secrets.get(&slot_key).filter(|a| !a.0.is_empty()) else {
                continue;
            };
            let inject = compile_inject(rs_name, index, rule, slot_key, &assignment.0);
            if rule.allow {
                merge_derived(
                    &mut derived,
                    derived_allow(
                        &inject.id,
                        rs_name,
                        inject.hosts.clone(),
                        inject.ports.clone(),
                        inject.methods.clone(),
                        (&inject.paths, &inject.path_patterns),
                        rule.allow_private,
                    ),
                );
            }
            activate_slot(
                &mut slots,
                &inject.slot,
                rs_name,
                &rule.slot,
                &rs.slots[&rule.slot],
                &assignment.0,
            );
            injects.push(inject);
        }
        // Rewrite rules own their requests with or without an assignment; with one they also
        // allow them (port 443, every method) and make the slot active.
        for rule in &rs.rewrite {
            let slot_key = format!("{rs_name}.{}", rule.slot);
            let assignment = secrets
                .get(&slot_key)
                .map(|a| a.0.clone())
                .unwrap_or_default();
            let rewrite = CompiledRewrite {
                id: format!("{rs_name}/rewrite/{}", rule.name),
                ruleset: rs_name.clone(),
                name: rule.name.clone(),
                kind: rule.kind,
                slot: slot_key,
                hosts: rule.hosts.iter().map(|h| h.to_ascii_lowercase()).collect(),
                paths: rule.paths.clone(),
                assignment,
                path_patterns: rule.paths.iter().map(|p| path::pattern(p)).collect(),
            };
            if !rewrite.assignment.is_empty() {
                merge_derived(
                    &mut derived,
                    derived_allow(
                        &rewrite.id,
                        rs_name,
                        rewrite.hosts.clone(),
                        vec![443],
                        vec![],
                        (&rewrite.paths, &rewrite.path_patterns),
                        rule.allow_private,
                    ),
                );
                if let Some(slot) = rs.slots.get(&rule.slot) {
                    activate_slot(
                        &mut slots,
                        &rewrite.slot,
                        rs_name,
                        &rule.slot,
                        slot,
                        &rewrite.assignment,
                    );
                }
            }
            rewrites.push(rewrite);
        }
        rules.extend(derived);
        for rule in &rs.broker {
            let mut broker_slots = Vec::new();
            for slot in &rule.slots {
                let key = format!("{rs_name}.{slot}");
                // Exactly one secret without conditions (checked by validation).
                if let Some(entry) = secrets
                    .get(&key)
                    .and_then(|a| (a.0.len() == 1 && a.0[0].when.is_empty()).then(|| &a.0[0]))
                {
                    broker_slots.push((slot.clone(), key, entry.secret.clone()));
                }
            }
            if broker_slots.len() != rule.slots.len() {
                continue;
            }
            if rule.placeholders {
                for (slot_name, key, _) in &broker_slots {
                    if let (Some(slot), Some(assignment)) =
                        (rs.slots.get(slot_name), secrets.get(key))
                    {
                        activate_slot(&mut slots, key, rs_name, slot_name, slot, &assignment.0);
                    }
                }
            }
            brokers.push(CompiledBroker {
                id: format!("{rs_name}/broker/{}", rule.name),
                ruleset: rs_name.clone(),
                name: rule.name.clone(),
                source: rule.source.clone(),
                slots: broker_slots,
                hosts: rule.hosts.iter().map(|h| h.to_ascii_lowercase()).collect(),
                ports: if rule.ports.is_empty() {
                    vec![443]
                } else {
                    rule.ports.clone()
                },
                paths: rule.paths.clone(),
                may_change: rule.may_change.clone(),
                body: rule.body,
                placeholders: rule.placeholders,
                path_patterns: rule.paths.iter().map(|p| path::pattern(p)).collect(),
            });
        }
    }
    // Allows that a deny without exceptions always overrides.
    for j in 0..rules.len() {
        let overridden = rules[j].action == Action::Allow
            && rules
                .iter()
                .any(|d| d.action == Action::Deny && d.unless.is_none() && rules[j].covered_by(d));
        rules[j].ineffective = overridden;
    }
    Effective {
        profile: profile_name.to_string(),
        mode: profile.mode,
        hint: profile.hint.clone(),
        rulesets: rulesets.to_vec(),
        rules,
        injects,
        rewrites,
        brokers,
        slots,
    }
}

/// The manual rules of a ruleset: relays, denies, restricts, then allows (the order does not
/// change decisions).
fn compile_rules(rs_name: &str, rs: &crate::config::Ruleset) -> Vec<CompiledRule> {
    let mut out = Vec::new();
    for (index, r) in rs.relay.iter().enumerate() {
        let action = match r.mode {
            crate::config::RelayMode::Passthrough => Action::Passthrough,
            crate::config::RelayMode::Tunnel => Action::Tunnel,
        };
        let id = rule_id(rs_name, "relay", r.name.as_deref(), index);
        let mut rule = manual_rule(id, rs_name, index, &r.hosts, &r.ports, &[], &[], action);
        rule.allow_private = r.allow_private;
        out.push(rule);
    }
    for (index, r) in rs.deny.iter().enumerate() {
        let id = rule_id(rs_name, "deny", r.name.as_deref(), index);
        let mut rule = manual_rule(
            id,
            rs_name,
            index,
            &r.hosts,
            &r.ports,
            &r.methods,
            &r.paths,
            Action::Deny,
        );
        rule.unless = r.unless.as_ref().map(|u| CompiledUnless {
            methods: u.methods.iter().map(|m| m.to_ascii_uppercase()).collect(),
            paths: u.paths.clone(),
            path_patterns: u.paths.iter().map(|p| path::pattern(p)).collect(),
        });
        out.push(rule);
    }
    for (index, r) in rs.restrict.iter().enumerate() {
        let id = rule_id(rs_name, "restrict", r.name.as_deref(), index);
        let mut rule = manual_rule(
            id,
            rs_name,
            index,
            &r.hosts,
            &r.ports,
            &r.methods,
            &r.paths,
            Action::Restrict,
        );
        rule.keep_headers = r
            .headers
            .as_ref()
            .map(|h| h.iter().map(|n| n.to_ascii_lowercase()).collect());
        out.push(rule);
    }
    for (index, r) in rs.allow.iter().enumerate() {
        let id = rule_id(rs_name, "allow", r.name.as_deref(), index);
        let mut rule = manual_rule(
            id,
            rs_name,
            index,
            &r.hosts,
            &r.ports,
            &r.methods,
            &r.paths,
            Action::Allow,
        );
        rule.allow_private = r.allow_private;
        rule.on_unscannable = r.on_unscannable.unwrap_or_default();
        // Validated before compiling.
        rule.route = r.route.as_ref().and_then(|r| CompiledRoute::parse(r).ok());
        rule.headers = r.headers.as_ref().map(|h| crate::config::HeaderChanges {
            set: h
                .set
                .iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
                .collect(),
            remove: h.remove.iter().map(|k| k.to_ascii_lowercase()).collect(),
        });
        rule.respond = r.respond.clone();
        rule.log_body = r.log_body;
        out.push(rule);
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn manual_rule(
    id: String,
    rs_name: &str,
    index: usize,
    hosts: &[String],
    ports: &[u16],
    methods: &[String],
    paths: &[String],
    action: Action,
) -> CompiledRule {
    CompiledRule {
        id,
        ruleset: rs_name.to_string(),
        index: Some(index),
        derived_from: vec![],
        hosts: hosts.iter().map(|h| h.to_ascii_lowercase()).collect(),
        // A deny or restrict without ports applies on every port.
        ports: if matches!(action, Action::Deny | Action::Restrict) {
            ports.to_vec()
        } else {
            rule_ports(ports)
        },
        methods: methods.iter().map(|m| m.to_ascii_uppercase()).collect(),
        paths: paths.to_vec(),
        action,
        unless: None,
        allow_private: false,
        on_unscannable: OnUnscannable::Allow,
        route: None,
        headers: None,
        respond: None,
        log_body: false,
        keep_headers: None,
        ineffective: false,
        path_patterns: paths.iter().map(|p| path::pattern(p)).collect(),
    }
}

/// An inject rule whose slot is assigned.
fn compile_inject(
    rs_name: &str,
    index: usize,
    rule: &crate::config::InjectRule,
    slot_key: String,
    assignment: &[AssignmentEntry],
) -> CompiledInject {
    CompiledInject {
        id: rule_id(rs_name, "inject", rule.name.as_deref(), index),
        ruleset: rs_name.to_string(),
        index,
        slot: slot_key,
        field: rule.field.clone().unwrap_or_default(),
        hosts: rule.hosts.iter().map(|h| h.to_ascii_lowercase()).collect(),
        ports: inject_ports(rule),
        methods: rule
            .methods
            .iter()
            .map(|m| m.to_ascii_uppercase())
            .collect(),
        paths: rule.paths.clone(),
        query: rule.query.clone().into_iter().collect(),
        location: rule.location,
        header: rule.header.as_ref().map(|h| h.to_ascii_lowercase()),
        param: rule.param.clone(),
        format: rule.format,
        username: rule.username.clone(),
        mode: rule.mode,
        keys: rule
            .keys
            .iter()
            .map(|(k, sources)| {
                (
                    k.clone(),
                    sources.iter().filter_map(|s| KeySource::parse(s)).collect(),
                )
            })
            .collect(),
        plaintext: rule.plaintext,
        via_routes: rule.via_routes,
        refresh_on_status: rule.refresh_on_status.clone(),
        assignment: assignment.to_vec(),
        path_patterns: rule.paths.iter().map(|p| path::pattern(p)).collect(),
    }
}

/// The allow rule an inject or rewrite rule (`id`) derives. `paths` are the patterns as
/// written and compiled.
fn derived_allow(
    id: &str,
    rs_name: &str,
    hosts: Vec<String>,
    ports: Vec<u16>,
    methods: Vec<String>,
    paths: (&[String], &[Vec<String>]),
    allow_private: bool,
) -> CompiledRule {
    CompiledRule {
        id: format!("{id}/allow"),
        ruleset: rs_name.to_string(),
        index: None,
        derived_from: vec![id.to_string()],
        hosts,
        ports,
        methods,
        paths: paths.0.to_vec(),
        action: Action::Allow,
        unless: None,
        allow_private,
        on_unscannable: OnUnscannable::Allow,
        route: None,
        headers: None,
        respond: None,
        log_body: false,
        keep_headers: None,
        ineffective: false,
        path_patterns: paths.1.to_vec(),
    }
}

/// Adds a derived rule, or records its origin on an identical one already derived.
fn merge_derived(derived: &mut Vec<CompiledRule>, rule: CompiledRule) {
    match derived.iter_mut().find(|d| {
        d.hosts == rule.hosts
            && d.ports == rule.ports
            && d.methods == rule.methods
            && d.paths == rule.paths
            && d.allow_private == rule.allow_private
    }) {
        Some(existing) => existing.derived_from.extend(rule.derived_from),
        None => derived.push(rule),
    }
}

/// Makes a slot active (it gets placeholders), once.
fn activate_slot(
    slots: &mut Vec<ActiveSlot>,
    key: &str,
    rs_name: &str,
    slot_name: &str,
    slot: &crate::config::Slot,
    assignment: &[AssignmentEntry],
) {
    if slots.iter().any(|s| s.key == key) {
        return;
    }
    slots.push(ActiveSlot {
        key: key.to_string(),
        ruleset: rs_name.to_string(),
        slot: slot_name.to_string(),
        placeholder: slot.placeholder.clone(),
        fields: slot.fields.clone(),
        hints: slot.hints.clone(),
        assignment: assignment.to_vec(),
    });
}

/// Where an inject rule writes, to compare rules: header names ignore case.
fn inject_target(inject: &crate::compile::CompiledInject) -> Option<(InjectIn, String)> {
    match inject.location {
        InjectIn::Header => inject
            .header
            .as_ref()
            .map(|h| (InjectIn::Header, h.to_ascii_lowercase())),
        loc => inject.param.clone().map(|p| (loc, p)),
    }
}

/// Two active inject rules that may write the same header or parameter of the same request in a
/// way that depends on the order of rulesets: a `set` header rule writes the header whatever the
/// client sent, so it and any other rule on that header compete; two rules for the same slot and
/// field compete for the same placeholder. Replace-mode rules of different slots each replace
/// only their own placeholder, so they do not depend on the order.
fn check_inject_overlaps(
    effective: &Effective,
    report: &mut Report,
    scope: &dyn Fn(Issue) -> Issue,
) {
    let injects = &effective.injects;
    for (j, later) in injects.iter().enumerate() {
        let Some(target) = inject_target(later) else {
            continue;
        };
        for earlier in &injects[..j] {
            let competing = earlier.mode == InjectMode::Set
                || later.mode == InjectMode::Set
                || (earlier.slot == later.slot && earlier.field == later.field);
            let same_place = competing
                && inject_target(earlier).as_ref() == Some(&target)
                && lists_overlap(&earlier.hosts, &later.hosts)
                && earlier.ports.iter().any(|p| later.ports.contains(p))
                && (earlier.methods.is_empty()
                    || later.methods.is_empty()
                    || earlier.methods.iter().any(|m| later.methods.contains(m)))
                && path::pattern_sets_may_intersect(&earlier.path_patterns, &later.path_patterns);
            if !same_place {
                continue;
            }
            let (kind, name) = &target;
            let what = match kind {
                InjectIn::Header => "header",
                InjectIn::Query => "query parameter",
                InjectIn::Body => "body parameter",
            };
            report.warn(scope(
                Issue::new(
                    IssueCode::InjectOverlap,
                    format!(
                        "inject rules {} and {} may both write {what} {name} of the same request; \
                         {} writes it, by the order of rulesets",
                        earlier.id, later.id, earlier.id
                    ),
                )
                .rule(&later.id)
                .related(&earlier.id),
            ));
        }
    }
}

/// Checks that depend on the combination of rulesets (one client or profile).
pub(super) fn check_effective(
    effective: &Effective,
    config: &Config,
    report: &mut Report,
    client: Option<&str>,
) {
    let scope = |mut issue: Issue| {
        match client {
            Some(c) => issue.clients.push(c.to_string()),
            None => issue.profiles.push(effective.profile.clone()),
        }
        issue
    };
    let rules = &effective.rules;
    for (j, rule) in rules.iter().enumerate() {
        if rule.action.is_connection_level() {
            check_connection_overlaps(rules, j, report, &scope);
        }
        if rule.action == Action::Allow {
            warn_overridden(effective, j, report, &scope);
            warn_route_conflicts(rules, j, report, &scope);
            check_changes(effective, j, report, &scope);
        }
    }
    check_rewrites(effective, config, report, &scope);
    check_brokers(effective, config, report, &scope);
    check_inject_overlaps(effective, report, &scope);
    // Slots used by inject rules but without an assignment.
    for rs_name in &effective.rulesets {
        let rs = &config.rulesets[rs_name];
        for slot in rs.inject.iter().map(|i| &i.slot).collect::<BTreeSet<_>>() {
            let key = format!("{rs_name}.{slot}");
            if !effective.slots.iter().any(|s| s.key == key) {
                report.warn(scope(
                    Issue::new(
                        IssueCode::UnassignedSlot,
                        format!("slot {key} has no secret; its inject rules are disabled"),
                    )
                    .resource(format!("rulesets.{rs_name}")),
                ));
            }
        }
    }
}

/// Connection-level rules (`rules[j]`) must not overlap other rules.
fn check_connection_overlaps(
    rules: &[CompiledRule],
    j: usize,
    report: &mut Report,
    scope: &dyn Fn(Issue) -> Issue,
) {
    let rule = &rules[j];
    for (i, other) in rules.iter().enumerate() {
        if i != j && rule.overlaps(other) && (i > j || !other.action.is_connection_level()) {
            report.error(scope(
                Issue::new(
                    IssueCode::ConnectionRuleOverlap,
                    format!(
                        "{} rule {} overlaps rule {} on the same host and port",
                        rule.action.as_str(),
                        rule.id,
                        other.id
                    ),
                )
                .rule(&rule.id)
                .related(&other.id),
            ));
        }
    }
}

/// An allow (`rules[j]`) that never takes effect: a deny always overrides it, or, for a derived
/// rule, a routed allow sends its requests elsewhere, where its inject rule does not apply.
fn warn_overridden(
    effective: &Effective,
    j: usize,
    report: &mut Report,
    scope: &dyn Fn(Issue) -> Issue,
) {
    let rules = &effective.rules;
    let rule = &rules[j];
    // Inject rules with `via_routes` also inject into routed requests.
    let carried = rule.is_derived()
        && rule.derived_from.iter().all(|id| {
            effective
                .injects
                .iter()
                .any(|i| &i.id == id && i.via_routes)
        });
    let deny = rules
        .iter()
        .find(|d| d.action == Action::Deny && d.unless.is_none() && rule.covered_by(d));
    let routed = || {
        rules
            .iter()
            .find(|a| a.action == Action::Allow && a.route.is_some() && rule.covered_by(a))
    };
    let (code, msg, by) = match (deny, rule.is_derived()) {
        (Some(d), false) => (
            IssueCode::RuleIneffective,
            format!(
                "rule {} never takes effect: {} denies every request it allows",
                rule.id, d.id
            ),
            d,
        ),
        (Some(d), true) => (
            IssueCode::DerivedRuleDenied,
            format!(
                "derived rule {} is always denied by {}; its injection only happens through routes to its hosts",
                rule.id, d.id
            ),
            d,
        ),
        (None, true) if rule.route.is_none() && !carried => match routed() {
            Some(a) => (
                IssueCode::DerivedRuleRouted,
                format!(
                    "{} routes every request of derived rule {} elsewhere; its injection never \
                     happens there",
                    a.id, rule.id
                ),
                a,
            ),
            None => return,
        },
        (None, _) => return,
    };
    report.warn(scope(Issue::new(code, msg).rule(&rule.id).related(&by.id)));
}

/// Header changes must leave the headers inject rules write alone, and a fixed response must not
/// meet a route.
fn check_changes(
    effective: &Effective,
    j: usize,
    report: &mut Report,
    scope: &dyn Fn(Issue) -> Issue,
) {
    let rule = &effective.rules[j];
    if let Some(changes) = &rule.headers {
        let names = changes.set.keys().chain(&changes.remove);
        for name in names {
            if let Some(inject) = effective.injects.iter().find(|i| {
                i.header
                    .as_deref()
                    .is_some_and(|h| h.eq_ignore_ascii_case(name))
            }) {
                report.error(scope(
                    Issue::new(
                        IssueCode::ForbiddenHeader,
                        format!(
                            "rule {} changes header {name:?}, which inject rule {} writes",
                            rule.id, inject.id
                        ),
                    )
                    .rule(&rule.id)
                    .related(&inject.id),
                ));
            }
        }
    }
    if rule.respond.is_some() {
        for other in &effective.rules {
            if other.action == Action::Allow && other.route.is_some() && rule.may_overlap(other) {
                report.error(scope(
                    Issue::new(
                        IssueCode::RespondConflict,
                        format!(
                            "rule {} responds and may match requests that {} routes",
                            rule.id, other.id
                        ),
                    )
                    .rule(&rule.id)
                    .related(&other.id),
                ));
            }
        }
    }
}

/// Broker rules: disabled unless each slot has one secret without conditions; brokers may not
/// overlap each other or rewrite rules (a request goes to one broker at most, and owned
/// requests to their rewrite rule's).
fn check_brokers(
    effective: &Effective,
    config: &Config,
    report: &mut Report,
    scope: &dyn Fn(Issue) -> Issue,
) {
    for rs_name in &effective.rulesets {
        for rule in &config.rulesets[rs_name].broker {
            let id = format!("{rs_name}/broker/{}", rule.name);
            if !effective.brokers.iter().any(|b| b.id == id) {
                report.warn(scope(
                    Issue::new(
                        IssueCode::BrokerAssignment,
                        format!(
                            "broker rule {id} is disabled: each of its slots needs one secret \
                             without `when`"
                        ),
                    )
                    .rule(&id),
                ));
            }
        }
    }
    for (j, broker) in effective.brokers.iter().enumerate() {
        for other in &effective.brokers[j + 1..] {
            if broker.may_overlap_hosts(&other.hosts, &other.path_patterns) {
                report.error(scope(
                    Issue::new(
                        IssueCode::BrokerOverlap,
                        format!(
                            "broker rules {} and {} may get the same requests",
                            broker.id, other.id
                        ),
                    )
                    .rule(&broker.id)
                    .related(&other.id),
                ));
            }
        }
        for rw in &effective.rewrites {
            if broker.may_overlap_hosts(&rw.hosts, &rw.path_patterns) {
                report.error(scope(
                    Issue::new(
                        IssueCode::BrokerOverlap,
                        format!(
                            "broker rule {} may get requests owned by rewrite rule {}",
                            broker.id, rw.id
                        ),
                    )
                    .rule(&broker.id)
                    .related(&rw.id),
                ));
            }
        }
    }
}

/// Allows with different routes that may match the same requests (refused when they do).
fn warn_route_conflicts(
    rules: &[CompiledRule],
    j: usize,
    report: &mut Report,
    scope: &dyn Fn(Issue) -> Issue,
) {
    let rule = &rules[j];
    let Some(route) = &rule.route else { return };
    for other in &rules[j + 1..] {
        if other.action == Action::Allow
            && other.route.as_ref().is_some_and(|r| r != route)
            && rule.may_overlap(other)
        {
            report.warn(scope(
                Issue::new(
                    IssueCode::RouteConflict,
                    format!(
                        "rules {} and {} route to different targets and may match the same \
                         requests, which are then refused",
                        rule.id, other.id
                    ),
                )
                .rule(&rule.id)
                .related(&other.id),
            ));
        }
    }
}
