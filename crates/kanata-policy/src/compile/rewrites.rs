//! Checks of rewrite rules against the effective rules they are part of.

use super::*;

/// Checks of rewrite rules on one client's (or profile's) effective rules.
pub(super) fn check_rewrites(
    effective: &Effective,
    config: &Config,
    report: &mut Report,
    scope: &dyn Fn(Issue) -> Issue,
) {
    check_slot_field_sources(effective, config, report, scope);
    let rewrites = &effective.rewrites;
    for (j, rw) in rewrites.iter().enumerate() {
        check_assignment(rw, config, report, scope);
        check_connection_rules(rw, effective, report, scope);
        check_routes(rw, effective, report, scope);
        check_earlier_rewrites(rw, &rewrites[..j], report, scope);
    }
    check_shared_targets(effective, config, report, scope);
    if effective.mode == ProfileMode::Monitor && !rewrites.is_empty() {
        report.warn(scope(
            Issue::new(
                IssueCode::RewriteInMonitor,
                "requests owned by rewrite rules are refused in monitor mode",
            )
            .resource(format!("profiles.{}", effective.profile)),
        ));
    }
}

/// Only brokers answer with several fields; other sources have `value` alone.
fn check_slot_field_sources(
    effective: &Effective,
    config: &Config,
    report: &mut Report,
    scope: &dyn Fn(Issue) -> Issue,
) {
    for slot in &effective.slots {
        if slot.fields.is_empty() {
            continue;
        }
        let not_grpc = slot.assignment.iter().any(|e| {
            config
                .source_of(&e.secret)
                .is_some_and(|src| src.kind != SourceType::Grpc)
        });
        if not_grpc {
            report.error(scope(Issue::new(
                IssueCode::SlotFieldsSource,
                format!(
                    "slot {} has fields: assign it secrets from grpc sources only",
                    slot.key
                ),
            )));
        }
    }
}

/// One secret without conditions, from a broker: the broker binds logins to one target.
fn check_assignment(
    rw: &CompiledRewrite,
    config: &Config,
    report: &mut Report,
    scope: &dyn Fn(Issue) -> Issue,
) {
    if !rw.assignment.is_empty() {
        let single = rw.assignment.len() == 1 && rw.assignment[0].when.is_empty();
        let grpc = rw.assignment.iter().all(|e| {
            config
                .source_of(&e.secret)
                .is_some_and(|src| src.kind == SourceType::Grpc)
        });
        if !single || !grpc {
            report.error(scope(
                Issue::new(
                    IssueCode::RewriteAssignment,
                    format!(
                        "slot {} has rewrite rules: assign it one secret, without `when`, from a grpc source",
                        rw.slot
                    ),
                )
                .rule(&rw.id),
            ));
        }
    }
}

/// Passthrough and tunnel rules would relay owned requests without reading them.
fn check_connection_rules(
    rw: &CompiledRewrite,
    effective: &Effective,
    report: &mut Report,
    scope: &dyn Fn(Issue) -> Issue,
) {
    for rule in &effective.rules {
        if rule.action.is_connection_level() && lists_overlap(&rule.hosts, &rw.hosts) {
            report.error(scope(
                Issue::new(
                    IssueCode::ConnectionRuleOverlap,
                    format!(
                        "{} rule {} overlaps rewrite rule {}",
                        rule.action.as_str(),
                        rule.id,
                        rw.id
                    ),
                )
                .rule(&rule.id)
                .related(&rw.id),
            ));
        }
    }
}

/// A route would send owned requests elsewhere instead of to the broker, or send requests to an
/// owned host without it.
fn check_routes(
    rw: &CompiledRewrite,
    effective: &Effective,
    report: &mut Report,
    scope: &dyn Fn(Issue) -> Issue,
) {
    for rule in effective.rules.iter().filter(|r| r.respond.is_some()) {
        if lists_overlap(&rule.hosts, &rw.hosts)
            && path::pattern_sets_may_intersect(&rule.path_patterns, &rw.path_patterns)
        {
            report.error(scope(
                Issue::new(
                    IssueCode::RespondConflict,
                    format!(
                        "rule {} responds and may match requests owned by rewrite rule {}",
                        rule.id, rw.id
                    ),
                )
                .rule(&rule.id)
                .related(&rw.id),
            ));
        }
    }
    for rule in effective.rules.iter().filter(|r| r.log_body) {
        if lists_overlap(&rule.hosts, &rw.hosts)
            && path::pattern_sets_may_intersect(&rule.path_patterns, &rw.path_patterns)
        {
            report.error(scope(
                Issue::new(
                    IssueCode::LogBodyRewrite,
                    format!(
                        "rule {} logs bodies and may match requests owned by rewrite rule {} \
                         (credential requests are never logged)",
                        rule.id, rw.id
                    ),
                )
                .rule(&rule.id)
                .related(&rw.id),
            ));
        }
    }
    for rule in effective.rules.iter() {
        let Some(route) = &rule.route else { continue };
        let from_owned = lists_overlap(&rule.hosts, &rw.hosts)
            && path::pattern_sets_may_intersect(&rule.path_patterns, &rw.path_patterns);
        // Routed paths are the prefix and anything below it.
        let routed = vec![path::pattern(&format!("{}/**", route.prefix))];
        let to_owned = crate::host::host_matches(&route.host, &rw.hosts)
            && path::pattern_sets_may_intersect(&routed, &rw.path_patterns);
        if from_owned || to_owned {
            report.error(scope(
                Issue::new(
                    IssueCode::RouteRewriteOverlap,
                    if from_owned {
                        format!(
                            "rule {} has a route and may match requests owned by rewrite rule {}",
                            rule.id, rw.id
                        )
                    } else {
                        format!(
                            "rule {} routes requests to {}, a host of rewrite rule {}",
                            rule.id, route.host, rw.id
                        )
                    },
                )
                .rule(&rule.id)
                .related(&rw.id),
            ));
        }
    }
}

/// Rewrite rules of another kind that may own the same requests, or that hide this one.
fn check_earlier_rewrites(
    rw: &CompiledRewrite,
    earlier_rules: &[CompiledRewrite],
    report: &mut Report,
    scope: &dyn Fn(Issue) -> Issue,
) {
    for earlier in earlier_rules {
        if !rw.may_overlap(earlier) {
            continue;
        }
        if rw.kind != earlier.kind {
            // A sign rule would let an exchange's response through unrewritten.
            report.error(scope(
                Issue::new(
                    IssueCode::RewriteKindOverlap,
                    format!(
                        "{} rule {} and {} rule {} may own the same requests",
                        earlier.kind.as_str(),
                        earlier.id,
                        rw.kind.as_str(),
                        rw.id
                    ),
                )
                .rule(&rw.id)
                .related(&earlier.id),
            ));
        } else if rw.covered_by(earlier) {
            report.warn(scope(
                Issue::new(
                    IssueCode::RewriteShadowed,
                    format!(
                        "rewrite rule {} never owns a request because of {}",
                        rw.id, earlier.id
                    ),
                )
                .rule(&rw.id)
                .related(&earlier.id),
            ));
        } else {
            report.warn(scope(
                Issue::new(
                    IssueCode::RewriteOverlap,
                    format!(
                        "rewrite rules {} and {} may own the same requests; {} owns them, by the \
                         order of rulesets",
                        earlier.id, rw.id, earlier.id
                    ),
                )
                .rule(&rw.id)
                .related(&earlier.id),
            ));
        }
    }
}

/// The broker stores values by (ref, client) and binds them to one slot's placeholders: the
/// target of a slot with rewrite rules is that slot's alone.
fn check_shared_targets(
    effective: &Effective,
    config: &Config,
    report: &mut Report,
    scope: &dyn Fn(Issue) -> Issue,
) {
    let rewrites = &effective.rewrites;
    let target = |entry: &AssignmentEntry| {
        config
            .secrets
            .get(&entry.secret)
            .map(|s| (s.source.clone(), s.reference.clone()))
    };
    let mut owners: BTreeMap<(String, String), &str> = BTreeMap::new();
    for rw in rewrites {
        for entry in &rw.assignment {
            if let Some(t) = target(entry) {
                owners.entry(t).or_insert(rw.slot.as_str());
            }
        }
    }
    let mut reported = BTreeSet::new();
    for slot in &effective.slots {
        for entry in &slot.assignment {
            if let Some(t) = target(entry)
                && let Some(owner) = owners.get(&t)
                && *owner != slot.key
                && reported.insert((slot.key.clone(), *owner))
            {
                report.error(scope(
                    Issue::new(
                        IssueCode::RewriteSharedTarget,
                        format!(
                            "slot {} uses the same secret source and ref as slot {}, which has rewrite rules",
                            slot.key, owner
                        ),
                    )
                    .resource(format!("profiles.{}", effective.profile)),
                ));
            }
        }
    }
}
