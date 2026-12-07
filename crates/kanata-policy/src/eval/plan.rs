//! Step 3: checking where placeholders go and planning which to replace with which secret.

use super::*;

/// A request as planning reads it, computed once.
struct Scan<'r> {
    head: &'r Head<'r>,
    body: Body<'r>,
    /// Where the request is sent (a route's target for a routed request): injection and
    /// placeholder binding are decided for it. The host is normalized.
    host: String,
    port: u16,
    tls: bool,
    readings: Vec<Vec<String>>,
    /// For a routed request, the request as the client sent it (host normalized), which inject
    /// rules with `via_routes` are matched against, and whether the target is reached over TLS.
    sent: Option<Sent>,
    /// Upper-case.
    method: String,
    query: Option<Vec<(String, String)>>,
    /// The body has a `content-encoding`: its bytes cannot be read as they are.
    encoded: bool,
}

/// A routed request as the client sent it.
struct Sent {
    host: String,
    readings: Vec<Vec<String>>,
    query: Option<Vec<(String, String)>>,
    target_tls: bool,
}

impl<'r> Scan<'r> {
    /// Whether an inject rule applies, and how: `Some(false)` when it fits where the request is
    /// sent; `Some(true)` when, with `via_routes`, it fits the routed request as sent and the
    /// target is reached over TLS (or the rule allows plain HTTP).
    fn inject_fits(&self, inject: &CompiledInject) -> Option<bool> {
        let direct = inject.matches_all(
            &self.host,
            self.port,
            self.tls,
            &self.method,
            &self.readings,
            self.query.as_deref(),
        );
        let carried = !direct
            && self.carries(inject)
            && inject.matches_all(
                &self.sent.as_ref().expect("carries").host,
                self.head.port,
                self.head.tls,
                &self.method,
                &self.sent.as_ref().expect("carries").readings,
                self.sent.as_ref().expect("carries").query.as_deref(),
            );
        (direct || carried).then_some(carried)
    }

    /// Whether the request is routed and an inject rule carries its value through the route.
    fn carries(&self, inject: &CompiledInject) -> bool {
        inject.via_routes
            && self
                .sent
                .as_ref()
                .is_some_and(|s| s.target_tls || inject.plaintext)
    }

    /// Whether a placeholder of the inject rule's slot may be in this request: the rule names
    /// where it is sent, or carries it through the route from the host the client named.
    fn binds(&self, inject: &CompiledInject) -> bool {
        crate::host::host_matches(&self.host, &inject.hosts)
            || self.carries(inject)
                && crate::host::host_matches(
                    &self.sent.as_ref().expect("carries").host,
                    &inject.hosts,
                )
    }

    fn new(head: &'r Head<'r>, verdict: &Verdict<'_>, body: Body<'r>) -> Self {
        let to = verdict.destination(head);
        let sent = verdict.route.map(|route| Sent {
            host: normalize_host(head.host),
            readings: path::readings(head.path_and_query).unwrap_or_default(),
            query: path::query_pairs(head.path_and_query),
            target_tls: route.tls,
        });
        Scan {
            head,
            body,
            sent,
            readings: path::readings(&to.path_and_query).unwrap_or_default(),
            query: path::query_pairs(&to.path_and_query),
            host: to.host,
            port: to.port,
            tls: to.tls,
            method: head.method.to_ascii_uppercase(),
            encoded: header(head.headers, "content-encoding").is_some(),
        }
    }

    /// The body when its bytes can be read (complete and not encoded).
    fn readable_body(&self) -> Option<&'r [u8]> {
        match self.body {
            Body::Complete(b) if !self.encoded => Some(b),
            Body::Complete(_) | Body::Empty | Body::TooLarge | Body::Skipped => None,
        }
    }
}

/// Destinations already planned; the first inject rule to claim one wins.
#[derive(Default)]
struct Claims<'c> {
    /// (header index, placeholder).
    headers: Vec<(usize, &'c str)>,
    /// Headers set whatever the client sent.
    set_headers: Vec<&'c str>,
    /// (query or body, parameter).
    params: Vec<(InjectIn, &'c str)>,
}

impl Effective {
    /// Checks placeholders and plans the replacements.
    pub fn plan(
        &self,
        head: &Head<'_>,
        verdict: &Verdict<'_>,
        body: Body<'_>,
        placeholders: &[Placeholder],
    ) -> Result<Plan, Blocked> {
        let scan = Scan::new(head, verdict, body);
        self.check_placeholders(&scan, verdict, placeholders)?;
        // A body that cannot be inspected, from a client that holds placeholders.
        let unscannable =
            matches!(body, Body::TooLarge) || (scan.encoded && !matches!(body, Body::Empty));
        if unscannable
            && !placeholders.is_empty()
            && let Some(rule) = verdict.unscannable
        {
            return Err(Blocked::by(BlockReason::UnscannableBody, &rule.id));
        }

        // An owned request goes to the broker as a whole; inject rules do not apply.
        if let Some(rw) = verdict.rewrite {
            return self.plan_rewrite(rw, &scan);
        }
        let mut plan = Plan::default();
        // Monitor mode never injects.
        if verdict.monitored.is_some() || self.mode == ProfileMode::Monitor {
            return Ok(plan);
        }
        let mut claims = Claims::default();
        for (inject_index, inject) in self.injects.iter().enumerate() {
            // Injected only when every reading of the path fits the rule.
            let Some(carried) = scan.inject_fits(inject) else {
                continue;
            };
            let Some(slot) = self.slots.iter().find(|s| s.key == inject.slot) else {
                continue;
            };
            let placeholder = placeholders
                .iter()
                .find(|p| p.slot == inject.slot && p.field == inject.field)
                .map(|p| p.value.as_str());
            let targets = inject_targets(inject, placeholder, &scan, &mut claims);
            if targets.is_empty() {
                continue;
            }
            // Take the keys out and choose the secret.
            let keys = take_keys(inject, &scan, &mut plan.key_notes);
            let chosen = slot.assignment.iter().enumerate().find(|(_, entry)| {
                entry.when.iter().all(|(k, pattern)| {
                    keys.get(k)
                        .is_some_and(|v| path::segment_matches(pattern, v))
                })
            });
            let Some((entry_index, entry)) = chosen else {
                plan.unassigned.push(inject.id.clone());
                continue;
            };
            let logged_keys: BTreeMap<String, String> = entry
                .when
                .iter()
                .filter(|(_, pattern)| !pattern.contains('*'))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            for target in targets {
                plan.items.push(PlanItem {
                    inject: inject.id.clone(),
                    inject_index,
                    slot: inject.slot.clone(),
                    field: inject.field.clone(),
                    secret: entry.secret.clone(),
                    entry: entry_index,
                    keys: keys.clone(),
                    logged_keys: logged_keys.clone(),
                    key_names: inject.keys.iter().map(|(k, _)| k.clone()).collect(),
                    target,
                    placeholder: placeholder.unwrap_or_default().to_string(),
                    carried,
                });
            }
        }
        Ok(plan)
    }

    /// Placeholders may only go to destinations of an inject rule of their slot.
    /// Also look at decoded forms, so that encoding does not hide a placeholder: the URL
    /// percent-decoded, JSON strings unescaped, form values decoded. Compressed bodies and
    /// bodies over the limit cannot be looked at (see `on_unscannable`).
    fn check_placeholders(
        &self,
        scan: &Scan<'_>,
        verdict: &Verdict<'_>,
        placeholders: &[Placeholder],
    ) -> Result<(), Blocked> {
        let head = scan.head;
        let mut decoded_query: String = scan
            .query
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|(k, v)| format!("{k}={v}&"))
            .collect();
        if let Some(p) = path::decode_component(
            head.path_and_query
                .split(['?', '#'])
                .next()
                .unwrap_or_default(),
        ) {
            decoded_query.push_str(&p);
        }
        let decoded_body: String = match scan.readable_body() {
            Some(b) => decoded_strings(b, header(head.headers, "content-type")),
            None => String::new(),
        };
        for ph in placeholders {
            let needle = ph.value.as_bytes();
            let in_headers = head.headers.iter().any(|(_, v)| {
                contains_bytes(v, needle)
                    || basic_credentials(v)
                        .is_some_and(|(u, p)| u.contains(&ph.value) || p.contains(&ph.value))
            });
            let in_url =
                head.path_and_query.contains(&ph.value) || decoded_query.contains(&ph.value);
            let in_body = matches!(scan.body, Body::Complete(b) if contains_bytes(b, needle))
                || decoded_body.contains(&ph.value);
            if !(in_headers || in_url || in_body) {
                continue;
            }
            // The owner's slot is bound to the requests it owns, every field of it.
            let owned = verdict.rewrite.is_some_and(|rw| rw.slot == ph.slot) && self.is_current(ph);
            // A broker rule with `placeholders` binds every field of its slots to its hosts.
            let brokered =
                self.brokers.iter().any(|b| b.binds(&ph.slot, &scan.host)) && self.is_current(ph);
            let bound = owned
                || brokered
                || self
                    .injects
                    .iter()
                    .any(|i| i.slot == ph.slot && i.field == ph.field && scan.binds(i));
            if !bound {
                let rule = self
                    .injects
                    .iter()
                    .find(|i| i.slot == ph.slot)
                    .map(|i| i.id.as_str())
                    .or_else(|| {
                        self.brokers
                            .iter()
                            .find(|b| b.placeholders && b.slots.iter().any(|s| s.1 == ph.slot))
                            .map(|b| b.id.as_str())
                    });
                return Err(Blocked {
                    reason: BlockReason::PlaceholderToUnboundHost,
                    rule: rule.map(str::to_string),
                });
            }
        }
        Ok(())
    }

    /// The plan of a request owned by a rewrite rule: handed to the broker as a whole.
    fn plan_rewrite(&self, rw: &CompiledRewrite, scan: &Scan<'_>) -> Result<Plan, Blocked> {
        let refuse = || Err(Blocked::by(BlockReason::RewriteRequired, &rw.id));
        match scan.body {
            Body::TooLarge | Body::Skipped => return refuse(),
            Body::Complete(_) if scan.encoded && rw.kind == RewriteKind::Exchange => {
                return refuse();
            }
            Body::Complete(_) | Body::Empty => {}
        }
        let index = self
            .rewrites
            .iter()
            .position(|r| std::ptr::eq(r, rw))
            .expect("a rewrite rule of this effective");
        Ok(Plan {
            rewrite: Some(PlannedRewrite {
                rewrite: rw.id.clone(),
                rewrite_index: index,
                slot: rw.slot.clone(),
                secret: rw.assignment[0].secret.clone(),
            }),
            ..Default::default()
        })
    }
}

/// Where an inject rule writes its value in this request, claiming each destination: the header
/// to set, or where its placeholder is. Empty when there is nowhere to write.
fn inject_targets<'c>(
    inject: &'c CompiledInject,
    placeholder: Option<&'c str>,
    scan: &Scan<'_>,
    claims: &mut Claims<'c>,
) -> Vec<Target> {
    let mut targets: Vec<Target> = Vec::new();
    match (inject.location, inject.mode) {
        (InjectIn::Header, InjectMode::Set) => {
            let name = inject.header.as_deref().unwrap_or_default();
            if !claims.set_headers.contains(&name) {
                claims.set_headers.push(name);
                targets.push(Target::SetHeader {
                    name: name.to_string(),
                });
            }
        }
        (InjectIn::Header, InjectMode::Replace) => {
            let Some(ph) = placeholder else {
                return targets;
            };
            let name = inject.header.as_deref().unwrap_or_default();
            for (index, (n, value)) in scan.head.headers.iter().enumerate() {
                if n != name || claims.headers.contains(&(index, ph)) {
                    continue;
                }
                let found = match inject.format {
                    InjectFormat::Replace => contains_bytes(value, ph.as_bytes()),
                    InjectFormat::BasicPassword => {
                        basic_credentials(value).is_some_and(|(_, p)| p == ph)
                    }
                };
                if found {
                    claims.headers.push((index, ph));
                    targets.push(Target::Header { index });
                }
            }
        }
        (InjectIn::Query, _) => {
            let Some(ph) = placeholder else {
                return targets;
            };
            let param = inject.param.as_deref().unwrap_or_default();
            let present = scan
                .query
                .as_deref()
                .unwrap_or_default()
                .iter()
                .any(|(k, v)| k == param && v.contains(ph));
            if present && !claims.params.contains(&(InjectIn::Query, param)) {
                claims.params.push((InjectIn::Query, param));
                targets.push(Target::Query {
                    param: param.to_string(),
                });
            }
        }
        (InjectIn::Body, _) => {
            let Some(ph) = placeholder else {
                return targets;
            };
            let param = inject.param.as_deref().unwrap_or_default();
            let Some(bytes) = scan.readable_body() else {
                return targets;
            };
            if claims.params.contains(&(InjectIn::Body, param)) {
                return targets;
            }
            let content_type = header(scan.head.headers, "content-type");
            if is_form_type(content_type) {
                let text = std::str::from_utf8(bytes).unwrap_or_default();
                let pairs = path::form_pairs(text).unwrap_or_default();
                if pairs.iter().any(|(k, v)| k == param && v.contains(ph)) {
                    claims.params.push((InjectIn::Body, param));
                    targets.push(Target::BodyForm {
                        param: param.to_string(),
                    });
                }
            } else if is_json_type(content_type)
                && json_top_level(bytes, param)
                    .is_ok_and(|v| v.as_str().is_some_and(|s| s.contains(ph)))
            {
                claims.params.push((InjectIn::Body, param));
                targets.push(Target::BodyJson {
                    param: param.to_string(),
                });
            }
        }
    }
    targets
}

/// The keys of an inject rule taken out of the request; the ones that could not be are noted.
fn take_keys(
    inject: &CompiledInject,
    scan: &Scan<'_>,
    notes: &mut Vec<KeyNote>,
) -> BTreeMap<String, String> {
    let mut keys = BTreeMap::new();
    for (name, sources) in &inject.keys {
        match extract_key(
            sources,
            scan.head,
            &scan.host,
            scan.query.as_deref(),
            scan.body,
            scan.encoded,
        ) {
            Ok(value) => {
                keys.insert(name.clone(), value);
            }
            Err(reason) => notes.push(KeyNote {
                inject: inject.id.clone(),
                key: name.clone(),
                reason,
            }),
        }
    }
    keys
}
