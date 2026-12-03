//! What a change from one configuration to the next does to clients.

use super::*;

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
