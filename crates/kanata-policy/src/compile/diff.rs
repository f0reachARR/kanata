//! What a change from one configuration to the next does to clients.

use super::*;
use crate::config::Secret;

/// Warnings about a change from `old` to `new` (`nested-client-delete`): addresses a client
/// loses that fall to another client.
pub fn diff_warnings(old: &Config, new: &Config, report: &mut Report) {
    for before in &old.clients {
        let after = new.client(&before.name);
        // Ranges the client loses: all of them when it is removed.
        let lost = before
            .source
            .iter()
            .filter(|r| !after.is_some_and(|a| a.source.iter().any(|n| n == *r)));
        for source in lost {
            // A range another client now has as it is (a rename) moved deliberately.
            if new
                .clients
                .iter()
                .any(|c| c.name != before.name && c.source.iter().any(|r| r == source))
            {
                continue;
            }
            // A source inside another range falls back to the client of the longest one.
            let outer = new
                .clients
                .iter()
                .filter_map(|c| {
                    let len = c
                        .source
                        .iter()
                        .filter(|r| r.contains(source) && r.prefix_len() < source.prefix_len())
                        .map(IpNet::prefix_len)
                        .max()?;
                    Some((c, len))
                })
                .max_by_key(|(_, len)| *len);
            let to = match outer {
                Some((outer, _)) if outer.name == before.name => continue,
                Some((outer, _)) => format!("client {:?}", outer.name),
                None => continue,
            };
            let message = if after.is_some() {
                format!(
                    "after removing {source} from client {:?}, those addresses fall to {to}",
                    before.name
                )
            } else {
                format!(
                    "after removing client {:?}, its addresses {source} fall to {to}",
                    before.name
                )
            };
            report.warn(
                Issue::new("nested-client-delete", message)
                    .resource(format!("clients.{}", before.name)),
            );
        }
    }
}

/// Clients whose effective configuration differs between two snapshots (including added and
/// removed ones).
pub fn affected_clients(old: &Snapshot, new: &Snapshot) -> Vec<String> {
    let mut out = BTreeSet::new();
    for c in &new.clients {
        match old.client(&c.name) {
            Some(o) if o == c => {}
            _ => {
                out.insert(c.name.clone());
            }
        }
    }
    for c in &old.clients {
        if new.client(&c.name).is_none() {
            out.insert(c.name.clone());
        }
    }
    out.into_iter().collect()
}

/// Clients whose placeholders and connections must be dropped: removed, or that lost a source
/// (adding one, like the IPv6 address of the same machine, keeps them).
pub fn purged_clients(old: &Config, new: &Config) -> Vec<String> {
    old.clients
        .iter()
        .filter(|c| match new.client(&c.name) {
            None => true,
            Some(n) => !n.source.includes(&c.source),
        })
        .map(|c| c.name.clone())
        .collect()
}

/// The secrets whose reading may change from `old` to `new`: new or changed ones, and those
/// whose source changed. Secrets of brokers (`grpc`) are left out: they answer per client.
pub fn changed_secrets<'n>(old: &Config, new: &'n Config) -> Vec<(&'n String, &'n Secret)> {
    new.secrets
        .iter()
        .filter(|(name, secret)| {
            old.secrets.get(*name) != Some(secret)
                || old.secret_sources.get(&secret.source) != new.secret_sources.get(&secret.source)
        })
        .filter(|(_, secret)| {
            new.secret_sources
                .get(&secret.source)
                .is_some_and(|s| s.kind != SourceType::Grpc)
        })
        .collect()
}

/// The clients to purge when `new` replaces a stored configuration that cannot be read (`text`):
/// of the clients with state and those named in `text`, every one that `new` does not keep at
/// the same addresses. Names and sources are read leniently from `text`; a client whose old
/// source cannot be read is purged.
pub fn purged_from_text(text: &str, new: &Config, with_state: Vec<String>) -> Vec<String> {
    let mut old: BTreeMap<String, Option<Sources>> = BTreeMap::new();
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(text)
        && let Some(clients) = value.get("clients").and_then(|c| c.as_array())
    {
        for c in clients {
            if let Some(name) = c.get("name").and_then(|n| n.as_str()) {
                let source = c
                    .get("source")
                    .and_then(|s| serde_json::from_value(s.clone()).ok());
                old.insert(name.to_string(), source);
            }
        }
    }
    let mut names = with_state;
    names.extend(old.keys().cloned());
    names.sort();
    names.dedup();
    names
        .into_iter()
        .filter(|name| {
            let kept = match (new.client(name), old.get(name)) {
                (Some(n), Some(Some(before))) => n.source.includes(before),
                _ => false,
            };
            !kept
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changed_secrets_are_those_to_probe() {
        let text = r#"
api_version = "v1"
[secret_sources.env]
type = "env"
[secret_sources.b]
type = "grpc"
endpoint = "unix:/run/b.sock"
[secrets.same]
source = "env"
ref = "KANATA_SAME"
[secrets.changed]
source = "env"
ref = "KANATA_OLD"
[secrets.broker]
source = "b"
ref = "x"
"#;
        let old = Config::from_toml(text).unwrap();
        let new = Config::from_toml(&format!(
            "{}\n[secrets.added]\nsource = \"env\"\nref = \"KANATA_ADDED\"\n",
            text.replace("KANATA_OLD", "KANATA_NEW")
                .replace("ref = \"x\"", "ref = \"y\"")
        ))
        .unwrap();
        let names = |old: &Config, new: &Config| {
            changed_secrets(old, new)
                .into_iter()
                .map(|(n, _)| n.clone())
                .collect::<Vec<_>>()
        };
        // Brokers are never probed.
        assert_eq!(names(&old, &new), ["added", "changed"]);
        assert!(names(&old, &old).is_empty());
        // A changed source changes every secret of it.
        let moved = Config::from_toml(&text.replace(
            "[secret_sources.env]\ntype = \"env\"",
            "[secret_sources.env]\ntype = \"env\"\nallow_refs = [\"KANATA_\"]",
        ))
        .unwrap();
        assert_eq!(names(&old, &moved), ["changed", "same"]);
    }

    #[test]
    fn purges_clients_of_an_unreadable_configuration() {
        let new = Config::from_toml(
            r#"
api_version = "v1"
[profiles.p]
[[clients]]
name = "kept"
source = "10.0.0.0/24"
profile = "p"
[[clients]]
name = "moved"
source = "10.0.2.0/24"
profile = "p"
"#,
        )
        .unwrap();
        // Not a configuration (an unknown key), but its clients can still be read.
        let text = r#"{"unknown": 1, "clients": [
            {"name": "kept", "source": ["10.0.0.0/24"]},
            {"name": "moved", "source": "10.0.1.0/24"},
            {"name": "gone", "source": "10.0.3.0/24"},
            {"name": "garbled", "source": "nonsense"}
        ]}"#;
        let purged = purged_from_text(text, &new, vec!["with-state".into(), "kept".into()]);
        assert_eq!(purged, ["garbled", "gone", "moved", "with-state"]);
        // Text that cannot be read at all purges every client with state.
        assert_eq!(purged_from_text("{", &new, vec!["kept".into()]), ["kept"]);
    }
}
