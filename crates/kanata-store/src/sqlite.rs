//! The SQLite store: one file in the state directory, one proxy.

use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use rusqlite::{Connection, OptionalExtension, params};
use tokio::sync::watch;

use crate::{
    Committed, Error, Event, FakeIp, NewCommit, NodeStatus, PlaceholderKey, Result, Store,
};

/// How many past configurations keep their content.
const HISTORY: i64 = 50;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    at INTEGER NOT NULL,
    actor TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    config TEXT
);
CREATE TABLE IF NOT EXISTS placeholders (
    client TEXT NOT NULL,
    slot TEXT NOT NULL,
    field TEXT NOT NULL,
    value TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (client, slot, field)
);
CREATE TABLE IF NOT EXISTS fake_ips (
    client TEXT NOT NULL,
    name TEXT NOT NULL,
    addr TEXT NOT NULL,
    last_used INTEGER NOT NULL,
    PRIMARY KEY (client, name),
    UNIQUE (client, addr)
);
CREATE TABLE IF NOT EXISTS nodes (
    node TEXT PRIMARY KEY,
    generation INTEGER NOT NULL,
    at INTEGER NOT NULL
);
"#;

pub struct SqliteStore {
    conn: Arc<Mutex<Connection>>,
    /// The latest sequence number, to wake up watchers.
    latest: watch::Sender<u64>,
}

fn backend(e: impl std::fmt::Display) -> Error {
    Error::Backend(e.to_string())
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default()
}

fn is_unique_violation(e: &rusqlite::Error) -> bool {
    matches!(
        e,
        rusqlite::Error::SqliteFailure(f, _)
            if f.code == rusqlite::ErrorCode::ConstraintViolation
    )
}

impl SqliteStore {
    /// Opens (creating if needed) the database file.
    pub fn open(path: &Path) -> Result<Self> {
        Self::from_connection(Connection::open(path).map_err(backend)?)
    }

    /// An in-memory store (for tests and `eval` without a state directory).
    pub fn memory() -> Result<Self> {
        Self::from_connection(Connection::open_in_memory().map_err(backend)?)
    }

    fn from_connection(conn: Connection) -> Result<Self> {
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(backend)?;
        conn.pragma_update(None, "synchronous", "NORMAL")
            .map_err(backend)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(backend)?;
        conn.execute_batch(SCHEMA).map_err(backend)?;
        let latest: u64 = conn
            .query_row("SELECT COALESCE(MAX(seq), 0) FROM events", [], |r| {
                r.get::<_, i64>(0)
            })
            .map_err(backend)? as u64;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            latest: watch::Sender::new(latest),
        })
    }

    async fn with<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let mut conn = conn.lock().map_err(|_| Error::Backend("poisoned".into()))?;
            f(&mut conn)
        })
        .await
        .map_err(backend)?
    }

    fn notify(&self, seq: u64) {
        self.latest.send_if_modified(|v| {
            if seq > *v {
                *v = seq;
                true
            } else {
                false
            }
        });
    }
}

fn current_generation(conn: &Connection) -> rusqlite::Result<u64> {
    conn.query_row(
        "SELECT COALESCE(MAX(seq), 0) FROM events WHERE kind = 'config'",
        [],
        |r| r.get::<_, i64>(0),
    )
    .map(|v| v as u64)
}

fn committed(row: &rusqlite::Row<'_>) -> rusqlite::Result<Committed> {
    Ok(Committed {
        generation: row.get::<_, i64>(0)? as u64,
        config: row.get::<_, Option<String>>(1)?.unwrap_or_default(),
        at: row.get(2)?,
        actor: row.get(3)?,
        change: row.get(4)?,
    })
}

fn purge(tx: &rusqlite::Transaction<'_>, client: &str) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM placeholders WHERE client = ?1", [client])?;
    tx.execute("DELETE FROM fake_ips WHERE client = ?1", [client])?;
    Ok(())
}

#[async_trait]
impl Store for SqliteStore {
    async fn current(&self) -> Result<Option<Committed>> {
        self.with(|conn| {
            conn.query_row(
                "SELECT seq, config, at, actor, detail FROM events WHERE kind = 'config' ORDER BY seq DESC LIMIT 1",
                [],
                committed,
            )
            .optional()
            .map_err(backend)
        })
        .await
    }

    async fn commit(&self, expected: u64, commit: NewCommit) -> Result<u64> {
        let seq = self
            .with(move |conn| {
                let tx = conn
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                    .map_err(backend)?;
                let current = current_generation(&tx).map_err(backend)?;
                if current != expected {
                    return Err(Error::Conflict { current });
                }
                tx.execute(
                    "INSERT INTO events (kind, at, actor, detail, config) VALUES ('config', ?1, ?2, ?3, ?4)",
                    params![now(), commit.actor, commit.change, commit.config],
                )
                .map_err(backend)?;
                let seq = tx.last_insert_rowid() as u64;
                for client in &commit.purge_clients {
                    purge(&tx, client).map_err(backend)?;
                }
                // Keep the content of the latest configurations only.
                tx.execute(
                    "UPDATE events SET config = NULL WHERE kind = 'config' AND config IS NOT NULL AND seq NOT IN \
                     (SELECT seq FROM events WHERE kind = 'config' ORDER BY seq DESC LIMIT ?1)",
                    [HISTORY],
                )
                .map_err(backend)?;
                tx.commit().map_err(backend)?;
                Ok(seq)
            })
            .await?;
        self.notify(seq);
        Ok(seq)
    }

    async fn version(&self, generation: u64) -> Result<Option<Committed>> {
        self.with(move |conn| {
            conn.query_row(
                "SELECT seq, config, at, actor, detail FROM events WHERE kind = 'config' AND seq = ?1 AND config IS NOT NULL",
                [generation as i64],
                committed,
            )
            .optional()
            .map_err(backend)
        })
        .await
    }

    async fn history(&self, limit: usize) -> Result<Vec<Committed>> {
        self.with(move |conn| {
            let mut stmt = conn
                .prepare("SELECT seq, config, at, actor, detail FROM events WHERE kind = 'config' ORDER BY seq DESC LIMIT ?1")
                .map_err(backend)?;
            let rows = stmt
                .query_map([limit as i64], committed)
                .map_err(backend)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(backend)?;
            Ok(rows)
        })
        .await
    }

    async fn post(&self, event: Event) -> Result<u64> {
        let (kind, detail) = match event {
            Event::Config => return Err(Error::Backend("use commit for configurations".into())),
            Event::RefreshSecret(name) => ("refresh", name),
        };
        let seq = self
            .with(move |conn| {
                conn.execute(
                    "INSERT INTO events (kind, at, detail) VALUES (?1, ?2, ?3)",
                    params![kind, now(), detail],
                )
                .map_err(backend)?;
                // Old non-configuration events are not needed once seen.
                conn.execute(
                    "DELETE FROM events WHERE kind != 'config' AND at < ?1",
                    [now() - 86400],
                )
                .map_err(backend)?;
                Ok(conn.last_insert_rowid() as u64)
            })
            .await?;
        self.notify(seq);
        Ok(seq)
    }

    async fn watch(&self, after: u64) -> Result<Vec<(u64, Event)>> {
        let mut rx = self.latest.subscribe();
        rx.wait_for(|latest| *latest > after)
            .await
            .map_err(backend)?;
        self.with(move |conn| {
            let mut stmt = conn
                .prepare("SELECT seq, kind, detail FROM events WHERE seq > ?1 ORDER BY seq")
                .map_err(backend)?;
            let rows = stmt
                .query_map([after as i64], |r| {
                    let seq = r.get::<_, i64>(0)? as u64;
                    let kind: String = r.get(1)?;
                    let detail: String = r.get(2)?;
                    Ok((seq, kind, detail))
                })
                .map_err(backend)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(backend)?;
            Ok(rows
                .into_iter()
                .filter_map(|(seq, kind, detail)| match kind.as_str() {
                    "config" => Some((seq, Event::Config)),
                    "refresh" => Some((seq, Event::RefreshSecret(detail))),
                    _ => None,
                })
                .collect())
        })
        .await
    }

    async fn placeholder_get_or_create(
        &self,
        key: &PlaceholderKey,
        candidate: &str,
    ) -> Result<String> {
        let key = key.clone();
        let candidate = candidate.to_string();
        self.with(move |conn| {
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(backend)?;
            let existing: Option<String> = tx
                .query_row(
                    "SELECT value FROM placeholders WHERE client = ?1 AND slot = ?2 AND field = ?3",
                    params![key.client, key.slot, key.field],
                    |r| r.get(0),
                )
                .optional()
                .map_err(backend)?;
            if let Some(value) = existing {
                return Ok(value);
            }
            match tx.execute(
                "INSERT INTO placeholders (client, slot, field, value, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![key.client, key.slot, key.field, candidate, now()],
            ) {
                Ok(_) => {}
                Err(e) if is_unique_violation(&e) => return Err(Error::Duplicate),
                Err(e) => return Err(backend(e)),
            }
            tx.commit().map_err(backend)?;
            Ok(candidate)
        })
        .await
    }

    async fn placeholder_register(&self, key: &PlaceholderKey, value: &str) -> Result<()> {
        let key = key.clone();
        let value = value.to_string();
        self.with(move |conn| {
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(backend)?;
            let existing: Option<String> = tx
                .query_row(
                    "SELECT value FROM placeholders WHERE client = ?1 AND slot = ?2 AND field = ?3",
                    params![key.client, key.slot, key.field],
                    |r| r.get(0),
                )
                .optional()
                .map_err(backend)?;
            match existing {
                Some(v) if v == value => return Ok(()),
                Some(_) => return Err(Error::Exists),
                None => {}
            }
            match tx.execute(
                "INSERT INTO placeholders (client, slot, field, value, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![key.client, key.slot, key.field, value, now()],
            ) {
                Ok(_) => {}
                Err(e) if is_unique_violation(&e) => return Err(Error::Duplicate),
                Err(e) => return Err(backend(e)),
            }
            tx.commit().map_err(backend)
        })
        .await
    }

    async fn placeholders(&self, client: Option<&str>) -> Result<Vec<(PlaceholderKey, String)>> {
        let client = client.map(str::to_string);
        self.with(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT client, slot, field, value FROM placeholders WHERE ?1 IS NULL OR client = ?1 ORDER BY client, slot, field",
                )
                .map_err(backend)?;
            let rows = stmt
                .query_map([client], |r| {
                    Ok((
                        PlaceholderKey {
                            client: r.get(0)?,
                            slot: r.get(1)?,
                            field: r.get(2)?,
                        },
                        r.get(3)?,
                    ))
                })
                .map_err(backend)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(backend)?;
            Ok(rows)
        })
        .await
    }

    async fn purge_client(&self, client: &str) -> Result<()> {
        let client = client.to_string();
        self.with(move |conn| {
            let tx = conn.transaction().map_err(backend)?;
            purge(&tx, &client).map_err(backend)?;
            tx.commit().map_err(backend)
        })
        .await
    }

    async fn clients_with_state(&self) -> Result<Vec<String>> {
        self.with(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT client FROM placeholders UNION SELECT client FROM fake_ips ORDER BY 1",
                )
                .map_err(backend)?;
            stmt.query_map([], |r| r.get(0))
                .map_err(backend)?
                .collect::<rusqlite::Result<Vec<String>>>()
                .map_err(backend)
        })
        .await
    }

    async fn fake_ip_get_or_assign(
        &self,
        client: &str,
        name: &str,
        candidate: IpAddr,
        limit: usize,
        now: i64,
    ) -> Result<IpAddr> {
        let (client, name) = (client.to_string(), name.to_string());
        self.with(move |conn| {
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(backend)?;
            let existing: Option<String> = tx
                .query_row(
                    "SELECT addr FROM fake_ips WHERE client = ?1 AND name = ?2",
                    params![client, name],
                    |r| r.get(0),
                )
                .optional()
                .map_err(backend)?;
            if let Some(addr) = existing {
                return addr.parse().map_err(backend);
            }
            // Addresses are stored as text: IPv6 ones contain ':'.
            let held: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM fake_ips WHERE client = ?1 AND (instr(addr, ':') > 0) = ?2",
                    params![client, candidate.is_ipv6()],
                    |r| r.get(0),
                )
                .map_err(backend)?;
            if usize::try_from(held).unwrap_or(usize::MAX) >= limit {
                return Err(Error::Full);
            }
            match tx.execute(
                "INSERT INTO fake_ips (client, name, addr, last_used) VALUES (?1, ?2, ?3, ?4)",
                params![client, name, candidate.to_string(), now],
            ) {
                Ok(_) => {}
                Err(e) if is_unique_violation(&e) => return Err(Error::Duplicate),
                Err(e) => return Err(backend(e)),
            }
            tx.commit().map_err(backend)?;
            Ok(candidate)
        })
        .await
    }

    async fn fake_ip_reassign(
        &self,
        client: &str,
        addr: IpAddr,
        old_name: &str,
        new_name: &str,
        now: i64,
    ) -> Result<bool> {
        let (client, old_name, new_name) = (
            client.to_string(),
            old_name.to_string(),
            new_name.to_string(),
        );
        self.with(move |conn| {
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(backend)?;
            // The new name must not hold another address.
            tx.execute(
                "DELETE FROM fake_ips WHERE client = ?1 AND name = ?2 AND addr != ?3",
                params![client, new_name, addr.to_string()],
            )
            .map_err(backend)?;
            let changed = tx
                .execute(
                    "UPDATE fake_ips SET name = ?1, last_used = ?2 WHERE client = ?3 AND addr = ?4 AND name = ?5",
                    params![new_name, now, client, addr.to_string(), old_name],
                )
                .map_err(backend)?;
            if changed == 1 {
                tx.commit().map_err(backend)?;
            }
            Ok(changed == 1)
        })
        .await
    }

    async fn fake_ip_lookup(&self, client: &str, addr: IpAddr) -> Result<Option<String>> {
        let client = client.to_string();
        self.with(move |conn| {
            conn.query_row(
                "SELECT name FROM fake_ips WHERE client = ?1 AND addr = ?2",
                params![client, addr.to_string()],
                |r| r.get(0),
            )
            .optional()
            .map_err(backend)
        })
        .await
    }

    async fn fake_ips(&self, client: &str) -> Result<Vec<FakeIp>> {
        let client = client.to_string();
        self.with(move |conn| {
            let mut stmt = conn
                .prepare("SELECT name, addr, last_used FROM fake_ips WHERE client = ?1 ORDER BY last_used")
                .map_err(backend)?;
            let rows = stmt
                .query_map([client], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?))
                })
                .map_err(backend)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(backend)?;
            rows.into_iter()
                .map(|(name, addr, last_used)| {
                    Ok(FakeIp {
                        name,
                        addr: addr.parse().map_err(backend)?,
                        last_used,
                    })
                })
                .collect()
        })
        .await
    }

    async fn fake_ip_touch(&self, uses: &[(String, IpAddr, i64)]) -> Result<()> {
        let uses = uses.to_vec();
        self.with(move |conn| {
            let tx = conn.transaction().map_err(backend)?;
            for (client, addr, at) in &uses {
                tx.execute(
                    "UPDATE fake_ips SET last_used = MAX(last_used, ?1) WHERE client = ?2 AND addr = ?3",
                    params![at, client, addr.to_string()],
                )
                .map_err(backend)?;
            }
            tx.commit().map_err(backend)
        })
        .await
    }

    async fn report_applied(&self, node: &str, generation: u64) -> Result<()> {
        let node = node.to_string();
        self.with(move |conn| {
            conn.execute(
                "INSERT INTO nodes (node, generation, at) VALUES (?1, ?2, ?3) \
                 ON CONFLICT (node) DO UPDATE SET generation = excluded.generation, at = excluded.at",
                params![node, generation as i64, now()],
            )
            .map_err(backend)?;
            Ok(())
        })
        .await
    }

    async fn nodes(&self) -> Result<Vec<NodeStatus>> {
        self.with(|conn| {
            let mut stmt = conn
                .prepare("SELECT node, generation, at FROM nodes ORDER BY node")
                .map_err(backend)?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(NodeStatus {
                        node: r.get(0)?,
                        generation: r.get::<_, i64>(1)? as u64,
                        at: r.get(2)?,
                    })
                })
                .map_err(backend)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(backend)?;
            Ok(rows)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(client: &str, slot: &str) -> PlaceholderKey {
        PlaceholderKey {
            client: client.into(),
            slot: slot.into(),
            field: String::new(),
        }
    }

    fn commit(config: &str) -> NewCommit {
        NewCommit {
            config: config.into(),
            actor: "test".into(),
            change: "test".into(),
            purge_clients: vec![],
        }
    }

    #[tokio::test]
    async fn commits_are_conditional() {
        let store = SqliteStore::memory().unwrap();
        assert!(store.current().await.unwrap().is_none());
        let g1 = store.commit(0, commit("a")).await.unwrap();
        assert!(matches!(
            store.commit(0, commit("b")).await,
            Err(Error::Conflict { current }) if current == g1
        ));
        let g2 = store.commit(g1, commit("b")).await.unwrap();
        assert!(g2 > g1);
        assert_eq!(store.current().await.unwrap().unwrap().config, "b");
        assert_eq!(store.version(g1).await.unwrap().unwrap().config, "a");
        assert_eq!(store.history(10).await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn events_share_the_sequence() {
        let store = Arc::new(SqliteStore::memory().unwrap());
        let g1 = store.commit(0, commit("a")).await.unwrap();
        let waiter = {
            let store = store.clone();
            tokio::spawn(async move { store.watch(g1).await.unwrap() })
        };
        let r = store.post(Event::RefreshSecret("s".into())).await.unwrap();
        let events = waiter.await.unwrap();
        assert_eq!(events, vec![(r, Event::RefreshSecret("s".into()))]);
        // A refresh between commits does not break the expected generation.
        let g2 = store.commit(g1, commit("b")).await.unwrap();
        assert!(g2 > r);
        assert_eq!(store.watch(r).await.unwrap(), vec![(g2, Event::Config)]);
    }

    #[tokio::test]
    async fn placeholders_are_unique_and_purged() {
        let store = SqliteStore::memory().unwrap();
        let a = store
            .placeholder_get_or_create(&key("c1", "r.s"), "ph-1")
            .await
            .unwrap();
        assert_eq!(a, "ph-1");
        // An existing placeholder wins over the candidate.
        assert_eq!(
            store
                .placeholder_get_or_create(&key("c1", "r.s"), "ph-2")
                .await
                .unwrap(),
            "ph-1"
        );
        assert!(matches!(
            store
                .placeholder_get_or_create(&key("c2", "r.s"), "ph-1")
                .await,
            Err(Error::Duplicate)
        ));
        assert!(matches!(
            store.placeholder_register(&key("c1", "r.s"), "ph-9").await,
            Err(Error::Exists)
        ));
        store
            .placeholder_register(&key("c2", "r.s"), "ph-3")
            .await
            .unwrap();
        assert_eq!(store.placeholders(None).await.unwrap().len(), 2);
        let mut c = commit("x");
        c.purge_clients = vec!["c1".into()];
        store.commit(0, c).await.unwrap();
        assert_eq!(store.placeholders(Some("c1")).await.unwrap().len(), 0);
        assert_eq!(store.placeholders(Some("c2")).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn fake_ips_per_client() {
        let store = SqliteStore::memory().unwrap();
        let a: IpAddr = "198.18.0.1".parse().unwrap();
        let b: IpAddr = "198.18.0.2".parse().unwrap();
        assert_eq!(
            store
                .fake_ip_get_or_assign("c1", "x.com", a, 10, 1)
                .await
                .unwrap(),
            a
        );
        assert_eq!(
            store
                .fake_ip_get_or_assign("c1", "x.com", b, 10, 1)
                .await
                .unwrap(),
            a
        );
        // The same address means another name for another client.
        assert_eq!(
            store
                .fake_ip_get_or_assign("c2", "y.com", a, 10, 1)
                .await
                .unwrap(),
            a
        );
        assert!(matches!(
            store.fake_ip_get_or_assign("c1", "z.com", a, 10, 1).await,
            Err(Error::Duplicate)
        ));
        // The limit counts the client's addresses of the candidate's family.
        assert!(matches!(
            store.fake_ip_get_or_assign("c1", "z.com", b, 1, 1).await,
            Err(Error::Full)
        ));
        let v6: IpAddr = "fd00:198::1".parse().unwrap();
        assert_eq!(
            store
                .fake_ip_get_or_assign("c1", "z.com#6", v6, 1, 1)
                .await
                .unwrap(),
            v6
        );
        assert_eq!(
            store.fake_ip_lookup("c2", a).await.unwrap().as_deref(),
            Some("y.com")
        );
        assert!(
            !store
                .fake_ip_reassign("c1", a, "wrong.com", "z.com", 2)
                .await
                .unwrap()
        );
        assert!(
            store
                .fake_ip_reassign("c1", a, "x.com", "z.com", 2)
                .await
                .unwrap()
        );
        assert_eq!(
            store.fake_ip_lookup("c1", a).await.unwrap().as_deref(),
            Some("z.com")
        );
        store.fake_ip_touch(&[("c1".into(), a, 10)]).await.unwrap();
        let held = store.fake_ips("c1").await.unwrap();
        assert_eq!(held.iter().find(|f| f.addr == a).unwrap().last_used, 10);
        assert_eq!(store.clients_with_state().await.unwrap(), ["c1", "c2"]);
        store.purge_client("c1").await.unwrap();
        assert_eq!(store.clients_with_state().await.unwrap(), ["c2"]);
        assert!(store.fake_ips("c1").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn reopens_from_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        let g = {
            let store = SqliteStore::open(&path).unwrap();
            store.report_applied("n1", 1).await.unwrap();
            store.commit(0, commit("a")).await.unwrap()
        };
        let store = SqliteStore::open(&path).unwrap();
        assert_eq!(store.current().await.unwrap().unwrap().generation, g);
        assert_eq!(store.nodes().await.unwrap()[0].node, "n1");
    }
}
