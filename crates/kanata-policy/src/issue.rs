//! Errors and warnings found by validation.

use schemars::JsonSchema;
use serde::Serialize;

crate::labels! {
    /// The stable code of an [`Issue`].
    pub enum IssueCode {
        AssignmentShadowed = "assignment-shadowed",
        BrokerAssignment = "broker-assignment",
        BrokerOverlap = "broker-overlap",
        ConnectionRuleOverlap = "connection-rule-overlap",
        ConnectionRuleWithHttpConditions = "connection-rule-with-http-conditions",
        DerivedRuleDenied = "derived-rule-denied",
        DerivedRuleRouted = "derived-rule-routed",
        DuplicateName = "duplicate-name",
        DuplicateRuleset = "duplicate-ruleset",
        DuplicateSource = "duplicate-source",
        ForbiddenHeader = "forbidden-header",
        HeaderAllowlistEmpty = "header-allowlist-empty",
        InconsistentKeys = "inconsistent-keys",
        InvalidEndpoint = "invalid-endpoint",
        InvalidField = "invalid-field",
        InvalidHost = "invalid-host",
        InvalidKey = "invalid-key",
        InvalidMethod = "invalid-method",
        InvalidName = "invalid-name",
        InvalidPath = "invalid-path",
        InvalidPlaceholder = "invalid-placeholder",
        InjectOverlap = "inject-overlap",
        InvalidPort = "invalid-port",
        InvalidRoute = "invalid-route",
        InvalidSlot = "invalid-slot",
        InvalidSlotKey = "invalid-slot-key",
        LogBodyRewrite = "log-body-rewrite",
        InvalidStatus = "invalid-status",
        MissingField = "missing-field",
        NestedClientDelete = "nested-client-delete",
        NoHosts = "no-hosts",
        RefNotAllowed = "ref-not-allowed",
        RespondConflict = "respond-conflict",
        RewriteAssignment = "rewrite-assignment",
        RewriteInMonitor = "rewrite-in-monitor",
        RewriteKindOverlap = "rewrite-kind-overlap",
        RewriteOverlap = "rewrite-overlap",
        RewriteShadowed = "rewrite-shadowed",
        RewriteSharedTarget = "rewrite-shared-target",
        RouteConflict = "route-conflict",
        RouteRewriteOverlap = "route-rewrite-overlap",
        RuleIneffective = "rule-ineffective",
        SecretUnreadable = "secret-unreadable",
        SlotFieldsSource = "slot-fields-source",
        SourceUnavailable = "source-unavailable",
        TunnelNeedsFakeIp = "tunnel-needs-fake-ip",
        TunnelNeedsInterception = "tunnel-needs-interception",
        UnassignedSlot = "unassigned-slot",
        UnknownKey = "unknown-key",
        UnknownReference = "unknown-reference",
        UnusedRuleset = "unused-ruleset",
        WildcardInject = "wildcard-inject",
    }
}

/// One error or warning. Codes are stable so that callers can decide per code whether to show a
/// warning, ask for confirmation, or refuse the change themselves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Issue {
    pub code: IssueCode,
    pub message: String,
    /// The resource the issue is about (`rulesets.guard`, `clients.ws-12`, ...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// The rule the issue is about, by its stable id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// The other rule involved (the one that hides or is widened).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub related_rule: Option<String>,
    /// Clients affected (empty when not specific to clients).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub clients: Vec<String>,
    /// Profiles affected.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub profiles: Vec<String>,
    /// Extra structured data, for issues that have some.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

impl Issue {
    pub fn new(code: IssueCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            resource: None,
            rule: None,
            related_rule: None,
            clients: vec![],
            profiles: vec![],
            details: None,
        }
    }

    pub fn resource(mut self, resource: impl Into<String>) -> Self {
        self.resource = Some(resource.into());
        self
    }

    pub fn rule(mut self, rule: impl Into<String>) -> Self {
        self.rule = Some(rule.into());
        self
    }

    pub fn related(mut self, rule: impl Into<String>) -> Self {
        self.related_rule = Some(rule.into());
        self
    }

    pub fn details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(details);
        self
    }

    /// Whether two issues are about the same thing (ignoring affected clients and profiles).
    fn same_subject(&self, other: &Self) -> bool {
        self.code == other.code
            && self.message == other.message
            && self.resource == other.resource
            && self.rule == other.rule
            && self.related_rule == other.related_rule
    }
}

/// The result of validation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Report {
    pub errors: Vec<Issue>,
    pub warnings: Vec<Issue>,
}

impl Report {
    pub fn is_ok(&self) -> bool {
        self.errors.is_empty()
    }

    pub fn error(&mut self, issue: Issue) {
        push_merged(&mut self.errors, issue);
    }

    pub fn warn(&mut self, issue: Issue) {
        push_merged(&mut self.warnings, issue);
    }
}

/// Adds an issue, merging the affected clients and profiles into an existing issue about the same
/// subject.
fn push_merged(list: &mut Vec<Issue>, issue: Issue) {
    if let Some(existing) = list.iter_mut().find(|i| i.same_subject(&issue)) {
        for c in issue.clients {
            if !existing.clients.contains(&c) {
                existing.clients.push(c);
            }
        }
        for p in issue.profiles {
            if !existing.profiles.contains(&p) {
                existing.profiles.push(p);
            }
        }
    } else {
        list.push(issue);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_codes_as_text() {
        let issue = Issue::new(IssueCode::UnusedRuleset, "unused");
        let json = serde_json::to_value(&issue).unwrap();
        assert_eq!(json["code"], "unused-ruleset");
        assert_eq!(IssueCode::UnusedRuleset.to_string(), "unused-ruleset");
    }
}
