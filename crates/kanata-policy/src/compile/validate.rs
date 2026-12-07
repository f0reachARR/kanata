//! Validation of the configuration resources and of each ruleset on its own.

use super::*;

mod ruleset;

use ruleset::validate_ruleset;

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Whether `text` is an RFC 7230 token, as methods and header names are.
fn is_token(text: &str) -> bool {
    !text.is_empty()
        && text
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
    for (name, source) in &config.secret_sources {
        validate_source(name, source, settings, report);
    }
    for (name, secret) in &config.secrets {
        validate_secret(config, name, secret, settings, report);
    }
    for (name, ruleset) in &config.rulesets {
        validate_ruleset(name, ruleset, settings, report);
        // A broker rule's source is the broker it calls.
        for rule in &ruleset.broker {
            let res = format!("rulesets.{name}");
            let id = format!("{name}/broker/{}", rule.name);
            match config.secret_sources.get(&rule.source) {
                None => report.error(unknown_ref(&res, "secret source", &rule.source).rule(&id)),
                Some(s) if s.kind != SourceType::Grpc => report.error(
                    Issue::new(
                        IssueCode::InvalidField,
                        format!("broker source {:?} must be a grpc source", rule.source),
                    )
                    .resource(&res)
                    .rule(&id),
                ),
                Some(_) => {}
            }
        }
    }
    for (name, profile) in &config.profiles {
        let res = format!("profiles.{name}");
        if !valid_name(name) {
            report.error(invalid_name(&res, name));
        }
        check_ruleset_list(config, &res, &profile.rulesets, report);
        check_assignments(config, &res, &profile.secrets, report);
    }
    validate_clients(config, report);
    warn_unused_rulesets(config, report);
}

fn validate_source(
    name: &str,
    source: &crate::config::SecretSource,
    settings: &Settings,
    report: &mut Report,
) {
    let res = format!("secret_sources.{name}");
    if !valid_name(name) {
        report.error(invalid_name(&res, name));
    }
    let needs = |field: &str, present: bool, report: &mut Report| {
        if !present {
            report.error(
                Issue::new(
                    IssueCode::MissingField,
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
                        IssueCode::InvalidEndpoint,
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
            if let Some(var) = &source.token_env
                && !has_prefix(&settings.env_refs, var)
            {
                report.error(env_not_allowed(&res, var));
            }
            if let Some(file) = &source.token_file
                && !file_allowed(&settings.file_refs, file)
            {
                report.error(file_not_allowed(&res, file));
            }
            if let Some(url) = &source.url
                && !connect_url_ok(url)
            {
                report.error(
                    Issue::new(
                        IssueCode::InvalidEndpoint,
                        "the url must be https://, or http:// to localhost",
                    )
                    .resource(&res),
                );
            }
        }
        SourceType::AwsSsm | SourceType::AwsSecretsmanager | SourceType::File | SourceType::Env => {
        }
    }
}

fn validate_secret(
    config: &Config,
    name: &str,
    secret: &crate::config::Secret,
    settings: &Settings,
    report: &mut Report,
) {
    let res = format!("secrets.{name}");
    if !valid_name(name) {
        report.error(invalid_name(&res, name));
    }
    let Some(source) = config.secret_sources.get(&secret.source) else {
        report.error(unknown_ref(&res, "secret source", &secret.source));
        return;
    };
    if !source.allow_refs.is_empty() && !has_prefix(&source.allow_refs, &secret.reference) {
        report.error(
            Issue::new(
                IssueCode::RefNotAllowed,
                format!(
                    "ref {:?} is outside allow_refs of source {:?}",
                    secret.reference, secret.source
                ),
            )
            .resource(&res),
        );
    }
    match source.kind {
        SourceType::File if !file_allowed(&settings.file_refs, &secret.reference) => {
            report.error(file_not_allowed(&res, &secret.reference));
        }
        SourceType::Env if !has_prefix(&settings.env_refs, &secret.reference) => {
            report.error(env_not_allowed(&res, &secret.reference));
        }
        SourceType::File
        | SourceType::Env
        | SourceType::AwsSsm
        | SourceType::AwsSecretsmanager
        | SourceType::OnePasswordConnect
        | SourceType::Grpc => {}
    }
    if secret.field.is_some() && source.kind != SourceType::AwsSecretsmanager {
        report.error(
            Issue::new(
                IssueCode::InvalidField,
                "`field` is only for aws-secretsmanager",
            )
            .resource(&res),
        );
    }
}

/// Clients: unique names, address ranges no other client uses, and what they refer to.
fn validate_clients(config: &Config, report: &mut Report) {
    let mut names = BTreeSet::new();
    let mut sources: BTreeMap<IpNet, &str> = BTreeMap::new();
    for client in &config.clients {
        let res = format!("clients.{}", client.name);
        if !valid_name(&client.name) {
            report.error(invalid_name(&res, &client.name));
        }
        if !names.insert(&client.name) {
            report.error(
                Issue::new(IssueCode::DuplicateName, "two clients have the same name")
                    .resource(&res),
            );
        }
        for &source in client.source.iter() {
            if let Some(other) = sources.insert(source, &client.name) {
                report.error(
                    Issue::new(
                        IssueCode::DuplicateSource,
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
}

/// Rulesets no profile or client uses are only warned about.
fn warn_unused_rulesets(config: &Config, report: &mut Report) {
    for name in config.rulesets.keys() {
        let used = config.profiles.values().any(|p| p.rulesets.contains(name))
            || config.clients.iter().any(|c| c.rulesets.contains(name));
        if !used {
            report.warn(
                Issue::new(
                    IssueCode::UnusedRuleset,
                    format!("ruleset {name:?} is not used by any profile or client"),
                )
                .resource(format!("rulesets.{name}")),
            );
        }
    }
}

/// A Connect URL: HTTPS, or plain HTTP to the proxy host itself (a sidecar).
fn connect_url_ok(url: &str) -> bool {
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
            .is_ok_and(|ip| ip.to_canonical().is_loopback())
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

/// Whether `text` starts with one of `prefixes`.
fn has_prefix(prefixes: &[String], text: &str) -> bool {
    prefixes.iter().any(|p| text.starts_with(p.as_str()))
}

fn env_not_allowed(res: &str, var: &str) -> Issue {
    Issue::new(
        IssueCode::RefNotAllowed,
        format!("environment variable {var:?} is outside what the proxy settings allow"),
    )
    .resource(res)
}

fn file_not_allowed(res: &str, file: &str) -> Issue {
    Issue::new(
        IssueCode::RefNotAllowed,
        format!("file {file:?} is outside the paths the proxy settings allow"),
    )
    .resource(res)
}

fn invalid_name(res: &str, name: &str) -> Issue {
    Issue::new(
        IssueCode::InvalidName,
        format!("{name:?} is not a valid name (lower-case letters, digits, '-' and '_', up to 63)"),
    )
    .resource(res)
}

fn unknown_ref(res: &str, kind: &str, name: &str) -> Issue {
    Issue::new(
        IssueCode::UnknownReference,
        format!("no {kind} named {name:?}"),
    )
    .resource(res)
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
                    IssueCode::DuplicateRuleset,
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
                    IssueCode::InvalidSlotKey,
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
                            IssueCode::UnknownKey,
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
                        IssueCode::AssignmentShadowed,
                        format!("{key}: entry {i} never matches because entry {j} comes first"),
                    )
                    .resource(res),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_urls_are_https_or_local() {
        assert!(connect_url_ok("https://connect.example"));
        assert!(connect_url_ok("http://localhost:8080"));
        assert!(connect_url_ok("http://127.0.0.1:8080/"));
        assert!(connect_url_ok("http://[::1]:8080"));
        assert!(!connect_url_ok("http://localhost@evil.example"));
        assert!(!connect_url_ok("ftp://localhost"));
    }

    #[test]
    fn file_refs_are_whole_directories() {
        let prefixes = vec!["/etc/kanata".to_string(), "/run/secrets/".to_string()];
        assert!(file_allowed(&prefixes, "/etc/kanata/key"));
        assert!(file_allowed(&prefixes, "/run/secrets/a/b"));
        assert!(!file_allowed(&prefixes, "/etc/kanata-other/key"));
        assert!(!file_allowed(&prefixes, "/etc/kanata/../shadow"));
        assert!(!file_allowed(&prefixes, "etc/kanata/key"));
    }
}
