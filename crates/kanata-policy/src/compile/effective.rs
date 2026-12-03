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
            rules.push(CompiledRule {
                id: rule_id(rs_name, "rules", rule.name.as_deref(), index),
                ruleset: rs_name.clone(),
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
                shadowed: false,
                path_patterns: rule.paths.iter().map(|p| path::pattern(p)).collect(),
            });
        }
        // Derived rules go after the ruleset's own rules; identical ones are merged.
        let mut derived: Vec<CompiledRule> = Vec::new();
        for (index, rule) in rs.inject.iter().enumerate() {
            let slot_key = format!("{rs_name}.{}", rule.slot);
            // An empty list assigns nothing (a client's `[]` removes the profile's assignment).
            let Some(assignment) = secrets.get(&slot_key).filter(|a| !a.0.is_empty()) else {
                continue;
            };
            let id = rule_id(rs_name, "inject", rule.name.as_deref(), index);
            let hosts: Vec<String> = rule.hosts.iter().map(|h| h.to_ascii_lowercase()).collect();
            let ports = inject_ports(rule);
            let methods: Vec<String> = rule
                .methods
                .iter()
                .map(|m| m.to_ascii_uppercase())
                .collect();
            let path_patterns: Vec<Vec<String>> =
                rule.paths.iter().map(|p| path::pattern(p)).collect();
            if rule.allow {
                match derived.iter_mut().find(|d| {
                    d.hosts == hosts
                        && d.ports == ports
                        && d.methods == methods
                        && d.paths == rule.paths
                        && d.allow_private == rule.allow_private
                }) {
                    Some(existing) => existing.derived_from.push(id.clone()),
                    None => derived.push(CompiledRule {
                        id: format!("{id}/allow"),
                        ruleset: rs_name.clone(),
                        index: None,
                        derived_from: vec![id.clone()],
                        hosts: hosts.clone(),
                        ports: ports.clone(),
                        methods: methods.clone(),
                        paths: rule.paths.clone(),
                        action: Action::Allow,
                        allow_private: rule.allow_private,
                        on_unscannable: OnUnscannable::Allow,
                        shadowed: false,
                        path_patterns: path_patterns.clone(),
                    }),
                }
            }
            injects.push(CompiledInject {
                id,
                ruleset: rs_name.clone(),
                index,
                slot: slot_key.clone(),
                field: rule.field.clone().unwrap_or_default(),
                hosts,
                ports,
                methods,
                paths: rule.paths.clone(),
                query: rule
                    .query
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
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
                assignment: assignment.0.clone(),
                path_patterns,
            });
            if !slots.iter().any(|s: &ActiveSlot| s.key == slot_key) {
                let slot = &rs.slots[&rule.slot];
                slots.push(ActiveSlot {
                    key: slot_key.clone(),
                    ruleset: rs_name.clone(),
                    slot: rule.slot.clone(),
                    placeholder: slot.placeholder.clone(),
                    fields: slot.fields.clone(),
                    hints: slot.hints.clone(),
                    assignment: assignment.0.clone(),
                });
            }
        }
        // Rewrite rules own their requests with or without an assignment; with one they also
        // allow them (port 443, every method) and make the slot active.
        for rule in &rs.rewrite {
            let slot_key = format!("{rs_name}.{}", rule.slot);
            let assignment = secrets
                .get(&slot_key)
                .map(|a| a.0.clone())
                .unwrap_or_default();
            let id = format!("{rs_name}/rewrite/{}", rule.name);
            let hosts: Vec<String> = rule.hosts.iter().map(|h| h.to_ascii_lowercase()).collect();
            let path_patterns: Vec<Vec<String>> =
                rule.paths.iter().map(|p| path::pattern(p)).collect();
            if !assignment.is_empty() {
                match derived.iter_mut().find(|d| {
                    d.hosts == hosts
                        && d.ports == [443]
                        && d.methods.is_empty()
                        && d.paths == rule.paths
                        && d.allow_private == rule.allow_private
                }) {
                    Some(existing) => existing.derived_from.push(id.clone()),
                    None => derived.push(CompiledRule {
                        id: format!("{id}/allow"),
                        ruleset: rs_name.clone(),
                        index: None,
                        derived_from: vec![id.clone()],
                        hosts: hosts.clone(),
                        ports: vec![443],
                        methods: vec![],
                        paths: rule.paths.clone(),
                        action: Action::Allow,
                        allow_private: rule.allow_private,
                        on_unscannable: OnUnscannable::Allow,
                        shadowed: false,
                        path_patterns: path_patterns.clone(),
                    }),
                }
                if !slots.iter().any(|s: &ActiveSlot| s.key == slot_key)
                    && let Some(slot) = rs.slots.get(&rule.slot)
                {
                    slots.push(ActiveSlot {
                        key: slot_key.clone(),
                        ruleset: rs_name.clone(),
                        slot: rule.slot.clone(),
                        placeholder: slot.placeholder.clone(),
                        fields: slot.fields.clone(),
                        hints: slot.hints.clone(),
                        assignment: assignment.clone(),
                    });
                }
            }
            rewrites.push(CompiledRewrite {
                id,
                ruleset: rs_name.clone(),
                name: rule.name.clone(),
                kind: rule.kind,
                slot: slot_key,
                hosts,
                paths: rule.paths.clone(),
                assignment,
                path_patterns,
            });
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

/// Checks that depend on the combination of rulesets (one client or profile).
pub(super) fn check_effective(
    effective: &Effective,
    config: &Config,
    _settings: &Settings,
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
        // Connection-level rules must not overlap other rules.
        if rule.action.is_connection_level() {
            for (i, other) in rules.iter().enumerate() {
                if i != j && rule.overlaps(other) && (i > j || !other.action.is_connection_level())
                {
                    report.error(scope(
                        Issue::new(
                            "connection-rule-overlap",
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
        if rule.shadowed {
            let by = (0..j)
                .find(|&i| rule.covered_by(&rules[i]))
                .expect("shadowed");
            let (code, msg) = if rule.is_derived() {
                // Injection does not depend on which rule allows the request: behind an earlier
                // allow, the derived rule is only redundant.
                if rules[by].action == Action::Allow {
                    continue;
                }
                (
                    "derived-rule-shadowed",
                    format!(
                        "derived rule {} never matches because {} ({}) matches first; its \
                         injection never happens",
                        rule.id,
                        rules[by].id,
                        rules[by].action.as_str()
                    ),
                )
            } else {
                (
                    "rule-shadowed",
                    format!("rule {} never matches because of {}", rule.id, rules[by].id),
                )
            };
            report.warn(scope(
                Issue::new(code, msg).rule(&rule.id).related(&rules[by].id),
            ));
        } else if rule.is_derived() {
            // A derived rule that allows more than an earlier ruleset's narrowed allow.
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
                let wider_paths =
                    !path::patterns_cover(&earlier.path_patterns, &rule.path_patterns);
                if wider_methods || wider_paths {
                    report.warn(scope(
                        Issue::new(
                            "derived-rule-widens",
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
                        "unassigned-slot",
                        format!("slot {key} has no secret; its inject rules are disabled"),
                    )
                    .resource(format!("rulesets.{rs_name}")),
                ));
            }
        }
    }
}
