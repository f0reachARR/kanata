//! Where each secret's real value can go, computed from the configuration alone.
//!
//! The reach is an upper bound: a destination is listed when an inject or rewrite rule may write
//! the secret there, even if a deny or restrict rule blocks every such request (those are marked
//! `denied` when a single deny covers the rule and no route targets it). Real values never appear here, only names.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::compile::{Effective, Snapshot};
use crate::config::{Action, AssignmentEntry};
use crate::host::list_covers;
use crate::path;

/// How a secret reaches a destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Via {
    /// Written by an inject rule into requests to its hosts.
    Inject,
    /// Written by an inject rule with `via_routes` into requests sent to a route's target.
    Route,
    /// Given to the broker of a rewrite rule, which writes it into the requests it owns.
    Rewrite,
    /// Given to the broker of a broker rule with requests sent to its hosts.
    Broker,
}

/// One place a secret may be written to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct Destination {
    pub via: Via,
    /// The inject or rewrite rule (and, for `route`, the routed rule after `->`).
    pub rule: String,
    /// `<ruleset>.<slot>`.
    pub slot: String,
    pub hosts: Vec<String>,
    pub ports: Vec<u16>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// Also over plain HTTP.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub plaintext: bool,
    /// Where in the request an inject rule writes the value: `header <name>` (lower case),
    /// `query <param>` or `body <param>`. Absent for rules whose broker writes the request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// The assignment conditions under which this secret is the one chosen.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub when: BTreeMap<String, String>,
    /// A deny covers every request of the rule and no route targets it: the secret never goes
    /// there.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub denied: bool,
}

impl Destination {
    /// The same place, whatever the rules are named (to compare two configurations).
    fn same_place(&self, other: &Destination) -> bool {
        self.via == other.via
            && self.hosts == other.hosts
            && self.ports == other.ports
            && self.methods == other.methods
            && self.paths == other.paths
            && self.plaintext == other.plaintext
            && self.target == other.target
    }
}

/// Where one secret may go.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct SecretReach {
    pub secret: String,
    pub destinations: Vec<Destination>,
}

/// A route of the client: the client's headers, including any credentials it holds, go to the
/// target as sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct RouteReach {
    pub rule: String,
    pub hosts: Vec<String>,
    pub to: String,
}

/// The reach of one client or profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct Reach {
    pub secrets: Vec<SecretReach>,
    pub routes: Vec<RouteReach>,
}

/// Destinations a secret gained from one configuration to the next, for one client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct ReachGrowth {
    pub client: String,
    pub secret: String,
    pub added: Vec<Destination>,
}

fn inject_target(inject: &crate::compile::CompiledInject) -> Option<String> {
    use crate::config::InjectIn;
    match inject.location {
        InjectIn::Header => inject
            .header
            .as_ref()
            .map(|h| format!("header {}", h.to_ascii_lowercase())),
        InjectIn::Query => inject.param.as_ref().map(|p| format!("query {p}")),
        InjectIn::Body => inject.param.as_ref().map(|p| format!("body {p}")),
    }
}

impl Effective {
    /// Where each assigned secret may be written, and the client's routes.
    pub fn reach(&self) -> Reach {
        let mut by_secret: BTreeMap<String, Vec<Destination>> = BTreeMap::new();
        // Denies apply to the host the client names, so a route to these hosts reaches them
        // past any deny on them.
        let routed_to = |hosts: &[String], ports: &[u16]| {
            self.rules.iter().any(|r| {
                r.route.as_ref().is_some_and(|route| {
                    ports.contains(&route.port) && crate::host::host_matches(&route.host, hosts)
                })
            })
        };
        let denied =
            |hosts: &[String], ports: &[u16], methods: &[String], patterns: &[Vec<String>]| {
                !routed_to(hosts, ports)
                    && self.rules.iter().any(|d| {
                        d.action == Action::Deny
                            && d.unless.is_none()
                            && list_covers(&d.hosts, hosts)
                            && ports.iter().all(|p| d.has_port(*p))
                            && (d.methods.is_empty()
                                || (!methods.is_empty()
                                    && methods.iter().all(|m| d.methods.contains(m))))
                            && path::patterns_cover(&d.path_patterns, patterns)
                    })
            };
        let mut add = |entry: &AssignmentEntry, dest: Destination| {
            by_secret
                .entry(entry.secret.clone())
                .or_default()
                .push(Destination {
                    when: entry.when.clone(),
                    ..dest
                });
        };
        for inject in &self.injects {
            let is_denied = denied(
                &inject.hosts,
                &inject.ports,
                &inject.methods,
                &inject.path_patterns,
            );
            for entry in &inject.assignment {
                add(
                    entry,
                    Destination {
                        via: Via::Inject,
                        rule: inject.id.clone(),
                        slot: inject.slot.clone(),
                        hosts: inject.hosts.clone(),
                        ports: inject.ports.clone(),
                        methods: inject.methods.clone(),
                        paths: inject.paths.clone(),
                        plaintext: inject.plaintext,
                        target: inject_target(inject),
                        when: BTreeMap::new(),
                        denied: is_denied,
                    },
                );
            }
            if !inject.via_routes {
                continue;
            }
            // Routed requests the inject rule may fit as sent carry the value to the target.
            for rule in self.rules.iter() {
                let Some(route) = &rule.route else { continue };
                let fits = crate::host::lists_overlap(&rule.hosts, &inject.hosts)
                    && rule.ports.iter().any(|p| inject.ports.contains(p))
                    && path::pattern_sets_may_intersect(&rule.path_patterns, &inject.path_patterns);
                if !fits || !(route.tls || inject.plaintext) {
                    continue;
                }
                for entry in &inject.assignment {
                    add(
                        entry,
                        Destination {
                            via: Via::Route,
                            rule: format!("{} -> {}", inject.id, rule.id),
                            slot: inject.slot.clone(),
                            hosts: vec![route.host.clone()],
                            ports: vec![route.port],
                            methods: vec![],
                            paths: vec![],
                            plaintext: !route.tls,
                            target: inject_target(inject),
                            when: BTreeMap::new(),
                            denied: false,
                        },
                    );
                }
            }
        }
        for rw in &self.rewrites {
            let is_denied = denied(&rw.hosts, &[443], &[], &rw.path_patterns);
            for entry in &rw.assignment {
                add(
                    entry,
                    Destination {
                        via: Via::Rewrite,
                        rule: rw.id.clone(),
                        slot: rw.slot.clone(),
                        hosts: rw.hosts.clone(),
                        ports: vec![443],
                        methods: vec![],
                        paths: rw.paths.clone(),
                        plaintext: false,
                        target: None,
                        when: BTreeMap::new(),
                        denied: is_denied,
                    },
                );
            }
        }
        for broker in &self.brokers {
            let is_denied = denied(&broker.hosts, &broker.ports, &[], &broker.path_patterns);
            for (_, key, secret) in &broker.slots {
                add(
                    &AssignmentEntry {
                        when: BTreeMap::new(),
                        secret: secret.clone(),
                    },
                    Destination {
                        via: Via::Broker,
                        rule: broker.id.clone(),
                        slot: key.clone(),
                        hosts: broker.hosts.clone(),
                        ports: broker.ports.clone(),
                        methods: vec![],
                        paths: broker.paths.clone(),
                        plaintext: false,
                        target: None,
                        when: BTreeMap::new(),
                        denied: is_denied,
                    },
                );
            }
            // The broker gets the request as it will be sent: whatever inject rules wrote into
            // it reaches the broker too, directly or carried through a route to its hosts.
            for inject in &self.injects {
                let direct = crate::host::lists_overlap(&inject.hosts, &broker.hosts)
                    && inject.ports.iter().any(|p| broker.ports.contains(p))
                    && path::pattern_sets_may_intersect(
                        &inject.path_patterns,
                        &broker.path_patterns,
                    );
                let carried = inject.via_routes
                    && self.rules.iter().any(|rule| {
                        rule.route.as_ref().is_some_and(|route| {
                            route.tls
                                && crate::host::host_matches(&route.host, &broker.hosts)
                                && broker.ports.contains(&route.port)
                                && crate::host::lists_overlap(&rule.hosts, &inject.hosts)
                                && rule.ports.iter().any(|p| inject.ports.contains(p))
                        })
                    });
                if !direct && !carried {
                    continue;
                }
                for entry in &inject.assignment {
                    add(
                        entry,
                        Destination {
                            via: Via::Broker,
                            rule: format!("{} -> {}", inject.id, broker.id),
                            slot: inject.slot.clone(),
                            hosts: broker.hosts.clone(),
                            ports: broker.ports.clone(),
                            methods: vec![],
                            paths: broker.paths.clone(),
                            plaintext: false,
                            target: inject_target(inject),
                            when: BTreeMap::new(),
                            denied: false,
                        },
                    );
                }
            }
        }
        let routes = self
            .rules
            .iter()
            .filter_map(|r| {
                r.route.as_ref().map(|route| RouteReach {
                    rule: r.id.clone(),
                    hosts: r.hosts.clone(),
                    to: route.to.clone(),
                })
            })
            .collect();
        Reach {
            secrets: by_secret
                .into_iter()
                .map(|(secret, destinations)| SecretReach {
                    secret,
                    destinations,
                })
                .collect(),
            routes,
        }
    }
}

/// The destinations each client's secrets gained from `old` to `new` (a client new in `new`
/// gains all of its destinations).
pub fn reach_growth(old: Option<&Snapshot>, new: &Snapshot) -> Vec<ReachGrowth> {
    let mut out = Vec::new();
    for client in &new.clients {
        let before = old
            .and_then(|o| o.client(&client.name))
            .map(|c| c.effective.reach());
        let after = client.effective.reach();
        for secret in after.secrets {
            // A destination a deny covered was not reached before: lifting the deny grows the
            // reach.
            let known: Vec<&Destination> = before
                .as_ref()
                .and_then(|b| b.secrets.iter().find(|s| s.secret == secret.secret))
                .map(|s| s.destinations.iter().filter(|d| !d.denied).collect())
                .unwrap_or_default();
            let added: Vec<Destination> = secret
                .destinations
                .into_iter()
                .filter(|d| !d.denied && !known.iter().any(|k| k.same_place(d)))
                .collect();
            if !added.is_empty() {
                out.push(ReachGrowth {
                    client: client.name.clone(),
                    secret: secret.secret,
                    added,
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compile::{DnsMode, Settings};
    use crate::eval::{Body, Head, Placeholder};
    use crate::testutil;

    const CONFIG: &str = r#"
api_version = "v1"
[secret_sources.env]
type = "env"
[secret_sources.b]
type = "grpc"
endpoint = "unix:/run/broker.sock"
[secrets.k12]
source = "env"
ref = "KANATA_K12"
[secrets.kdef]
source = "env"
ref = "KANATA_KDEF"
[secrets.gh]
source = "env"
ref = "KANATA_GH"
[secrets.s]
source = "b"
ref = "claude"
[secrets.reg]
source = "env"
ref = "KANATA_REG"
[rulesets.kintone.slots.token]
placeholder = "kintone-{id}"
[[rulesets.kintone.inject]]
slot = "token"
hosts = ["*.cybozu.com"]
paths = ["/k/v1/**"]
header = "x-cybozu-api-token"
keys = { app = ["query.app"] }
[rulesets.github.slots.token]
placeholder = "ghp_{id}"
[[rulesets.github.inject]]
slot = "token"
hosts = ["api.github.com"]
header = "authorization"
[[rulesets.github.inject]]
slot = "token"
hosts = ["uploads.github.com"]
in = "query"
param = "token"
plaintext = true
[[rulesets.github.deny]]
hosts = ["uploads.github.com"]
[rulesets.claude.slots.session]
fields = { access_token = "at-{id}", refresh_token = "rt-{id}" }
[[rulesets.claude.rewrite]]
name = "token"
kind = "exchange"
slot = "session"
hosts = ["idp.example"]
paths = ["/oauth/token"]
[[rulesets.cache.allow]]
name = "via-cache"
hosts = ["registry.example"]
route = { to = "https://cache.internal/registry" }
[rulesets.sigs.slots.key]
placeholder = "sig-{id}"
[[rulesets.sigs.broker]]
name = "sig"
source = "b"
slots = ["key"]
hosts = ["api.github.com"]
[rulesets.cache.slots.reg]
placeholder = "reg-{id}"
[[rulesets.cache.inject]]
slot = "reg"
hosts = ["registry.example"]
header = "authorization"
via_routes = true
[profiles.p]
rulesets = ["kintone", "github", "claude", "cache", "sigs"]
[profiles.p.secrets]
"kintone.token" = [{ when = { app = "12" }, secret = "k12" }, { secret = "kdef" }]
"github.token" = "gh"
"claude.session" = "s"
"cache.reg" = "reg"
"sigs.key" = "kdef"
[[clients]]
name = "c"
source = "10.0.0.0/24"
profile = "p"
"#;

    fn settings() -> Settings {
        Settings {
            dns_mode: DnsMode::FakeIp,
            interception: true,
            env_refs: vec!["KANATA_".into()],
            ..Default::default()
        }
    }

    #[test]
    fn lists_where_each_secret_goes() {
        let e = testutil::effective(CONFIG, &settings(), "c");
        let reach = e.reach();
        let names: Vec<&str> = reach.secrets.iter().map(|s| s.secret.as_str()).collect();
        assert_eq!(names, ["gh", "k12", "kdef", "reg", "s"]);
        let gh = &reach.secrets[0].destinations;
        assert_eq!(gh.len(), 3);
        // The broker on api.github.com gets the request with the token injected.
        assert_eq!(gh[2].via, Via::Broker);
        assert_eq!(gh[2].rule, "github/inject/0 -> sigs/broker/sig");
        assert_eq!(gh[0].hosts, ["api.github.com"]);
        assert!(!gh[0].denied);
        // Over plain HTTP too, but every request is denied.
        assert!(gh[1].plaintext && gh[1].denied);
        let k12 = &reach.secrets[1].destinations[0];
        assert_eq!(k12.when["app"], "12");
        // Carried through the route to its target.
        assert!(
            reach.secrets[3]
                .destinations
                .iter()
                .any(|d| d.via == Via::Route && d.hosts == ["cache.internal"])
        );
        assert_eq!(reach.secrets[4].destinations[0].via, Via::Rewrite);
        assert_eq!(reach.routes[0].to, "https://cache.internal/registry");
    }

    #[test]
    fn growth_includes_another_header_on_the_same_host() {
        let old = testutil::snapshot(CONFIG, &settings());
        // The same token, also written into another header of the same host.
        let new = testutil::snapshot(
            &CONFIG.replace(
                "[[rulesets.github.deny]]",
                "[[rulesets.github.inject]]\nslot = \"token\"\nhosts = [\"api.github.com\"]\nheader = \"X-Forwarded-Token\"\n[[rulesets.github.deny]]",
            ),
            &settings(),
        );
        let growth = reach_growth(Some(&old), &new);
        assert_eq!(growth.len(), 1, "{growth:#?}");
        assert_eq!(growth[0].secret, "gh");
        let added: Vec<_> = growth[0]
            .added
            .iter()
            .map(|d| d.target.as_deref())
            .collect();
        assert!(
            added.contains(&Some("header x-forwarded-token")),
            "{added:?}"
        );
        assert!(!added.contains(&Some("header authorization")), "{added:?}");
        let e = testutil::effective(CONFIG, &settings(), "c");
        assert_eq!(
            e.reach().secrets[0].destinations[0].target.as_deref(),
            Some("header authorization")
        );
    }

    #[test]
    fn growth_names_new_destinations_only() {
        let old = testutil::snapshot(CONFIG, &settings());
        let new = testutil::snapshot(
            &CONFIG.replace(
                "hosts = [\"api.github.com\"]\nheader",
                "hosts = [\"api.github.com\", \"github.com\"]\nheader",
            ),
            &settings(),
        );
        assert!(reach_growth(Some(&old), &old).is_empty());
        let growth = reach_growth(Some(&old), &new);
        assert_eq!(growth.len(), 1);
        assert_eq!(
            (growth[0].client.as_str(), growth[0].secret.as_str()),
            ("c", "gh")
        );
        assert_eq!(growth[0].added[0].hosts, ["api.github.com", "github.com"]);
        // Lifting the deny that covered a destination grows the reach.
        let undenied = testutil::snapshot(
            &CONFIG.replace(
                "[[rulesets.github.deny]]\nhosts = [\"uploads.github.com\"]\n",
                "",
            ),
            &settings(),
        );
        let growth = reach_growth(Some(&old), &undenied);
        assert_eq!(growth.len(), 1);
        assert_eq!(growth[0].added[0].hosts, ["uploads.github.com"]);
    }

    /// A route to a denied inject host reaches it: denies apply to the host the client names.
    #[test]
    fn routes_reach_past_denies_on_their_target() {
        let routed = CONFIG.replace(
            "[profiles.p]",
            "[[rulesets.cache.allow]]\nname = \"to-uploads\"\nhosts = [\"other.example\"]\n\
             route = { to = \"https://uploads.github.com\" }\n[profiles.p]",
        );
        let e = testutil::effective(&routed, &settings(), "c");
        let gh = &e.reach().secrets[0].destinations;
        assert!(gh[1].hosts == ["uploads.github.com"] && !gh[1].denied);
        // The plan does write the value there.
        let ph = Placeholder {
            slot: "github.token".into(),
            field: String::new(),
            value: "ghp_BBBBBBBBBBBBBBBB".into(),
        };
        let path = format!("/x?token={}", ph.value);
        let head = Head {
            host: "other.example",
            sni: Some("other.example"),
            tls: true,
            port: 443,
            dns_name: None,
            method: "GET",
            path_and_query: &path,
            headers: &[],
        };
        let verdict = e.check(&head).unwrap();
        let plan = e
            .plan(&head, &verdict, Body::Empty, std::slice::from_ref(&ph))
            .unwrap();
        assert_eq!(plan.items.len(), 1);
        let growth = reach_growth(
            Some(&testutil::snapshot(CONFIG, &settings())),
            &testutil::snapshot(&routed, &settings()),
        );
        assert_eq!(growth[0].added[0].hosts, ["uploads.github.com"]);
    }

    /// A host and a path that fit patterns.
    fn example_host(pattern: &str) -> String {
        match pattern.strip_prefix("*.") {
            Some(suffix) => format!("a.{suffix}"),
            None => pattern.to_string(),
        }
    }

    fn example_path(patterns: &[String]) -> String {
        patterns
            .first()
            .map(|p| p.replace("**", "x").replace('*', "x"))
            .unwrap_or_else(|| "/x".into())
    }

    /// Whatever the planner writes into a request is within the reach.
    #[test]
    fn plans_stay_within_the_reach() {
        let e = testutil::effective(CONFIG, &settings(), "c");
        let reach = e.reach();
        let placeholders: Vec<Placeholder> = [
            ("kintone.token", "kintone-AAAAAAAAAAAAAAAA"),
            ("github.token", "ghp_BBBBBBBBBBBBBBBB"),
            ("cache.reg", "reg-CCCCCCCCCCCCCCCC"),
        ]
        .into_iter()
        .map(|(slot, value)| Placeholder {
            slot: slot.into(),
            field: String::new(),
            value: value.into(),
        })
        .collect();
        let mut planned = 0;
        let mut routed = 0;
        for inject in &e.injects {
            for host in inject.hosts.iter().map(|h| example_host(h)) {
                for (&port, tls) in inject.ports.iter().zip([true, false]) {
                    for app in ["12", "99"] {
                        let ph = &placeholders
                            .iter()
                            .find(|p| p.slot == inject.slot)
                            .unwrap()
                            .value;
                        let path = format!("{}?app={app}&token={ph}", example_path(&inject.paths));
                        let headers = vec![
                            (
                                "authorization".to_string(),
                                format!("Bearer {ph}").into_bytes(),
                            ),
                            ("x-cybozu-api-token".to_string(), ph.clone().into_bytes()),
                        ];
                        let head = Head {
                            host: &host,
                            sni: tls.then_some(host.as_str()),
                            tls,
                            port,
                            dns_name: None,
                            method: "GET",
                            path_and_query: &path,
                            headers: &headers,
                        };
                        let Ok(verdict) = e.check(&head) else {
                            continue;
                        };
                        let Ok(plan) = e.plan(&head, &verdict, Body::Empty, &placeholders) else {
                            continue;
                        };
                        // Where the request is sent (a route's target for a routed request).
                        let to = verdict.destination(&head);
                        if verdict.route.is_some() && !plan.items.is_empty() {
                            routed += 1;
                        }
                        let broker = e.broker_for(&verdict, &head);
                        for item in &plan.items {
                            planned += 1;
                            // A broker gets the request as sent: the value reaches it too.
                            if let Some(b) = broker {
                                assert!(
                                    reach.secrets.iter().any(|s| s.secret == item.secret
                                        && s.destinations.iter().any(
                                            |d| d.via == Via::Broker && d.rule.ends_with(&b.id)
                                        )),
                                    "{} reaches broker {} outside its reach",
                                    item.secret,
                                    b.id
                                );
                            }
                            let secret = reach
                                .secrets
                                .iter()
                                .find(|s| s.secret == item.secret)
                                .unwrap_or_else(|| panic!("{} has no reach", item.secret));
                            assert!(
                                secret.destinations.iter().any(|d| {
                                    !d.denied
                                        && crate::host::host_matches(&to.host, &d.hosts)
                                        && d.ports.contains(&to.port)
                                        && (to.tls || d.plaintext)
                                }),
                                "{} written to {}:{} outside its reach",
                                item.secret,
                                to.host,
                                to.port
                            );
                        }
                    }
                }
            }
        }
        assert!(planned > 0);
        assert!(routed > 0, "no routed request was planned");
    }
}
