//! The effective rules of a client or profile, and the checks that need them.

use super::*;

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
    let mut slots = Vec::new();
    for rs_name in rulesets {
        let rs = &config.rulesets[rs_name];
        for (index, rule) in rs.rules.iter().enumerate() {
            rules.push(compile_rule(rs_name, index, rule));
        }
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
    }
    // Mark rules hidden by an earlier rule.
    for j in 0..rules.len() {
        let hidden = (0..j).any(|i| rules[j].covered_by(&rules[i]));
        rules[j].shadowed = hidden;
    }
    Effective {
        profile: profile_name.to_string(),
        mode: profile.mode,
        hint: profile.hint.clone(),
        rulesets: rulesets.to_vec(),
        rules,
        injects,
        rewrites,
        slots,
    }
}

/// A manual rule of a ruleset.
fn compile_rule(rs_name: &str, index: usize, rule: &Rule) -> CompiledRule {
    CompiledRule {
        id: rule_id(rs_name, "rules", rule.name.as_deref(), index),
        ruleset: rs_name.to_string(),
        index: Some(index),
        derived_from: vec![],
        hosts: rule.hosts.iter().map(|h| h.to_ascii_lowercase()).collect(),
        ports: rule_ports(rule),
        methods: rule
            .methods
            .iter()
            .map(|m| m.to_ascii_uppercase())
            .collect(),
        paths: rule.paths.clone(),
        action: rule.action,
        allow_private: rule.allow_private,
        on_unscannable: rule.on_unscannable.unwrap_or_default(),
        // Validated before compiling.
        route: rule
            .route
            .as_ref()
            .and_then(|r| CompiledRoute::parse(r).ok()),
        shadowed: false,
        path_patterns: rule.paths.iter().map(|p| path::pattern(p)).collect(),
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
        allow_private,
        on_unscannable: OnUnscannable::Allow,
        route: None,
        shadowed: false,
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
        if rule.shadowed {
            warn_shadowed(rules, j, report, &scope);
        } else if rule.is_derived() {
            warn_widening(rules, j, report, &scope);
        }
    }
    check_rewrites(effective, config, report, &scope);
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

/// A rule (`rules[j]`) that an earlier one hides.
fn warn_shadowed(
    rules: &[CompiledRule],
    j: usize,
    report: &mut Report,
    scope: &dyn Fn(Issue) -> Issue,
) {
    let rule = &rules[j];
    let by = (0..j)
        .find(|&i| rule.covered_by(&rules[i]))
        .expect("shadowed");
    let (code, msg) = if rule.is_derived() {
        // Injection does not depend on which rule allows the request: behind an earlier
        // allow, the derived rule is only redundant. A routed allow sends the request elsewhere,
        // where the inject rule does not apply.
        if rules[by].action == Action::Allow && rules[by].route.is_none() {
            return;
        }
        (
            IssueCode::DerivedRuleShadowed,
            format!(
                "derived rule {} never matches because {} ({}) matches first; its \
                 injection never happens",
                rule.id,
                rules[by].id,
                if rules[by].route.is_some() {
                    "allow with a route"
                } else {
                    rules[by].action.as_str()
                }
            ),
        )
    } else {
        (
            IssueCode::RuleShadowed,
            format!("rule {} never matches because of {}", rule.id, rules[by].id),
        )
    };
    report.warn(scope(
        Issue::new(code, msg).rule(&rule.id).related(&rules[by].id),
    ));
}

/// A derived rule (`rules[j]`) that allows more than an earlier ruleset's narrowed allow.
fn warn_widening(
    rules: &[CompiledRule],
    j: usize,
    report: &mut Report,
    scope: &dyn Fn(Issue) -> Issue,
) {
    let rule = &rules[j];
    for earlier in rules[..j].iter() {
        if earlier.ruleset == rule.ruleset
            || earlier.action != Action::Allow
            || (earlier.methods.is_empty() && earlier.paths.is_empty())
            || !rule.overlaps(earlier)
        {
            continue;
        }
        let wider_methods = !earlier.methods.is_empty()
            && (rule.methods.is_empty()
                || rule.methods.iter().any(|m| !earlier.methods.contains(m)));
        let wider_paths = !path::patterns_cover(&earlier.path_patterns, &rule.path_patterns);
        if wider_methods || wider_paths {
            report.warn(scope(
                Issue::new(
                    IssueCode::DerivedRuleWidens,
                    format!(
                        "derived rule {} allows more than {} narrowed",
                        rule.id, earlier.id
                    ),
                )
                .rule(&rule.id)
                .related(&earlier.id)
                .details(serde_json::json!({
                    "methods": if wider_methods { rule.methods.clone() } else { vec![] },
                    "paths": if wider_paths { rule.paths.clone() } else { vec![] },
                    "all_methods": wider_methods && rule.methods.is_empty(),
                    "all_paths": wider_paths && rule.paths.is_empty(),
                })),
            ));
        }
    }
}
