//! The SQLite store: one file in the state directory, one proxy.

use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use rusqlite::{Connection, OptionalExtension, params};
use tokio::sync::watch;

use crate::{
    Committed, Denial, DenialLimits, Denials, Error, Event, FakeIp, NewCommit, NewDenial,
    NodeStatus, PlaceholderKey, Result, Store,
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
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
INSERT OR IGNORE INTO meta (key, value) VALUES ('store_id', lower(hex(randomblob(16))));
CREATE TABLE IF NOT EXISTS denials (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    at_ms INTEGER NOT NULL,
    client TEXT NOT NULL,
    record TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS denials_client ON denials (client, seq);
"#;

pub struct SqliteStore {
    conn: Arc<Mutex<Connection>>,
    /// The latest sequence number, to wake up watchers.
    latest: Arc<watch::Sender<u64>>,
    /// The latest denial's number, to wake up readers.
    denials_latest: Arc<watch::Sender<u64>>,
    store_id: String,
}

fn backend(e: impl std::fmt::Display) -> Error {
    Error::Backend(e.to_string())
}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        backend(e)
    }
}

/// The `kind` column of `events`. Queries about configurations only write `'config'` in their
/// SQL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventKind {
    Config,
    Refresh,
}

impl EventKind {
    const ALL: [Self; 2] = [Self::Config, Self::Refresh];

    fn as_str(self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::Refresh => "refresh",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == text)
    }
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

/// The result of an insert, with a unique violation reported as [`Error::Duplicate`].
fn unique(r: rusqlite::Result<usize>) -> Result<usize> {
    match r {
        Err(e) if is_unique_violation(&e) => Err(Error::Duplicate),
        r => Ok(r?),
    }
}

impl SqliteStore {
    /// Opens (creating if needed) the database file.
    pub fn open(path: &Path) -> Result<Self> {
        Self::from_connection(Connection::open(path)?)
    }

    /// An in-memory store (for tests and `eval` without a state directory).
    pub fn memory() -> Result<Self> {
        Self::from_connection(Connection::open_in_memory()?)
    }

    fn from_connection(conn: Connection) -> Result<Self> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch(SCHEMA)?;
        let latest: u64 = conn.query_row("SELECT COALESCE(MAX(seq), 0) FROM events", [], |r| {
            r.get::<_, i64>(0)
        })? as u64;
        let denials_latest: u64 =
            conn.query_row("SELECT COALESCE(MAX(seq), 0) FROM denials", [], |r| {
                r.get::<_, i64>(0)
            })? as u64;
        let store_id: String =
            conn.query_row("SELECT value FROM meta WHERE key = 'store_id'", [], |r| {
                r.get(0)
            })?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            latest: Arc::new(watch::Sender::new(latest)),
            denials_latest: Arc::new(watch::Sender::new(denials_latest)),
            store_id,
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
}

/// Wakes up watchers for `seq`. Called in the blocking task right after the write, which runs to
/// the end even if the caller's future is dropped: the event is never stored unannounced.
fn notify(latest: &watch::Sender<u64>, seq: u64) {
    latest.send_if_modified(|v| {
        if seq > *v {
            *v = seq;
            true
        } else {
            false
        }
    });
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

/// The placeholder stored for the key, or `candidate` inserted for it, in one transaction.
fn placeholder_get_or_insert(
    conn: &mut Connection,
    key: &PlaceholderKey,
    candidate: String,
) -> Result<String> {
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let existing: Option<String> = tx
        .query_row(
            "SELECT value FROM placeholders WHERE client = ?1 AND slot = ?2 AND field = ?3",
            params![key.client, key.slot, key.field],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(value) = existing {
        return Ok(value);
    }
    unique(tx.execute(
        "INSERT INTO placeholders (client, slot, field, value, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![key.client, key.slot, key.field, candidate, now()],
    ))?;
    tx.commit()?;
    Ok(candidate)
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
            .map_err(Error::from)
        })
        .await
    }

    async fn commit(&self, expected: u64, commit: NewCommit) -> Result<u64> {
        let latest = self.latest.clone();
        self.with(move |conn| {
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let current = current_generation(&tx)?;
            if current != expected {
                return Err(Error::Conflict { current });
            }
            tx.execute(
                "INSERT INTO events (kind, at, actor, detail, config) VALUES ('config', ?1, ?2, ?3, ?4)",
                params![now(), commit.actor, commit.change, commit.config],
            )?;
            let seq = tx.last_insert_rowid() as u64;
            for client in &commit.purge_clients {
                purge(&tx, client)?;
            }
            // Keep the content of the latest configurations only.
            tx.execute(
                "UPDATE events SET config = NULL WHERE kind = 'config' AND config IS NOT NULL AND seq NOT IN \
                 (SELECT seq FROM events WHERE kind = 'config' ORDER BY seq DESC LIMIT ?1)",
                [HISTORY],
            )?;
            tx.commit()?;
            notify(&latest, seq);
            Ok(seq)
        })
        .await
    }

    async fn version(&self, generation: u64) -> Result<Option<Committed>> {
        self.with(move |conn| {
            conn.query_row(
                "SELECT seq, config, at, actor, detail FROM events WHERE kind = 'config' AND seq = ?1 AND config IS NOT NULL",
                [generation as i64],
                committed,
            )
            .optional()
            .map_err(Error::from)
        })
        .await
    }

    async fn history(&self, limit: usize) -> Result<Vec<Committed>> {
        self.with(move |conn| {
            let mut stmt = conn
                .prepare("SELECT seq, config, at, actor, detail FROM events WHERE kind = 'config' ORDER BY seq DESC LIMIT ?1")?;
            let rows = stmt
                // Saturated rather than wrapped to a negative number.
                .query_map([i64::try_from(limit).unwrap_or(i64::MAX)], committed)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
        .await
    }

    async fn post(&self, event: Event) -> Result<u64> {
        let (kind, detail) = match event {
            Event::Config => return Err(Error::Backend("use commit for configurations".into())),
            Event::RefreshSecret(name) => (EventKind::Refresh, name),
        };
        let latest = self.latest.clone();
        self.with(move |conn| {
            conn.execute(
                "INSERT INTO events (kind, at, detail) VALUES (?1, ?2, ?3)",
                params![kind.as_str(), now(), detail],
            )?;
            // Old non-configuration events are not needed once seen.
            conn.execute(
                "DELETE FROM events WHERE kind != 'config' AND at < ?1",
                [now() - 86400],
            )?;
            let seq = conn.last_insert_rowid() as u64;
            notify(&latest, seq);
            Ok(seq)
        })
        .await
    }

    async fn denials_append(&self, batch: Vec<NewDenial>, limits: DenialLimits) -> Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        let latest = self.denials_latest.clone();
        self.with(move |conn| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let mut clients = std::collections::BTreeSet::new();
            for d in &batch {
                tx.execute(
                    "INSERT INTO denials (at_ms, client, record) VALUES (?1, ?2, ?3)",
                    params![d.at_ms, d.client, d.record],
                )?;
                clients.insert(d.client.clone());
            }
            let seq = tx.last_insert_rowid() as u64;
            for client in clients {
                tx.execute(
                    "DELETE FROM denials WHERE client = ?1 AND seq <= (SELECT seq FROM denials \
                     WHERE client = ?1 ORDER BY seq DESC LIMIT 1 OFFSET ?2)",
                    params![client, limits.per_client as i64],
                )?;
            }
            tx.execute(
                "DELETE FROM denials WHERE seq <= (SELECT seq FROM denials ORDER BY seq DESC \
                 LIMIT 1 OFFSET ?1)",
                [limits.total as i64],
            )?;
            tx.commit()?;
            notify(&latest, seq);
            Ok(())
        })
        .await
    }

    async fn denials(
        &self,
        after: u64,
        limit: usize,
        wait: Option<std::time::Duration>,
    ) -> Result<Denials> {
        if let Some(wait) = wait {
            let mut rx = self.denials_latest.subscribe();
            // Timing out is an empty answer, not an error.
            let _ = tokio::time::timeout(wait, rx.wait_for(|latest| *latest > after)).await;
        }
        let store = self.store_id.clone();
        self.with(move |conn| {
            // Numbers are never reused (AUTOINCREMENT): with nothing kept, the next one.
            let oldest: u64 = conn.query_row(
                "SELECT COALESCE((SELECT MIN(seq) FROM denials), \
                 (SELECT seq FROM sqlite_sequence WHERE name = 'denials') + 1, 1)",
                [],
                |r| r.get::<_, i64>(0),
            )? as u64;
            let mut stmt = conn.prepare(
                "SELECT seq, at_ms, client, record FROM denials WHERE seq > ?1 ORDER BY seq \
                 LIMIT ?2",
            )?;
            let records = stmt
                .query_map(
                    params![after.min(i64::MAX as u64) as i64, limit as i64],
                    |r| {
                        Ok(Denial {
                            seq: r.get::<_, i64>(0)? as u64,
                            at_ms: r.get(1)?,
                            client: r.get(2)?,
                            record: r.get(3)?,
                        })
                    },
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(Denials {
                store,
                oldest,
                records,
            })
        })
        .await
    }

    async fn watch(&self, after: u64) -> Result<Vec<(u64, Event)>> {
        let mut rx = self.latest.subscribe();
        rx.wait_for(|latest| *latest > after)
            .await
            .map_err(backend)?;
        self.with(move |conn| {
            let mut stmt =
                conn.prepare("SELECT seq, kind, detail FROM events WHERE seq > ?1 ORDER BY seq")?;
            let rows = stmt
                .query_map([after as i64], |r| {
                    let seq = r.get::<_, i64>(0)? as u64;
                    let kind: String = r.get(1)?;
                    let detail: String = r.get(2)?;
                    Ok((seq, kind, detail))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows
                .into_iter()
                .filter_map(|(seq, kind, detail)| match EventKind::parse(&kind)? {
                    EventKind::Config => Some((seq, Event::Config)),
                    EventKind::Refresh => Some((seq, Event::RefreshSecret(detail))),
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
        self.with(move |conn| placeholder_get_or_insert(conn, &key, candidate))
            .await
    }

    async fn placeholder_register(&self, key: &PlaceholderKey, value: &str) -> Result<()> {
        let key = key.clone();
        let value = value.to_string();
        self.with(move |conn| {
            if placeholder_get_or_insert(conn, &key, value.clone())? != value {
                return Err(Error::Exists);
            }
            Ok(())
        })
        .await
    }

    async fn placeholders(&self, client: Option<&str>) -> Result<Vec<(PlaceholderKey, String)>> {
        let client = client.map(str::to_string);
        self.with(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT client, slot, field, value FROM placeholders WHERE ?1 IS NULL OR client = ?1 ORDER BY client, slot, field",
                )?;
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
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        })
        .await
    }

    async fn purge_client(&self, client: &str) -> Result<()> {
        let client = client.to_string();
        self.with(move |conn| {
            let tx = conn.transaction()?;
            purge(&tx, &client)?;
            Ok(tx.commit()?)
        })
        .await
    }

    async fn clients_with_state(&self) -> Result<Vec<String>> {
        self.with(|conn| {
            let mut stmt = conn.prepare(
                "SELECT client FROM placeholders UNION SELECT client FROM fake_ips ORDER BY 1",
            )?;
            stmt.query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()
                .map_err(Error::from)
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
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let existing: Option<String> = tx
                .query_row(
                    "SELECT addr FROM fake_ips WHERE client = ?1 AND name = ?2",
                    params![client, name],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(addr) = existing {
                return addr.parse().map_err(backend);
            }
            // Addresses are stored as text: IPv6 ones contain ':'.
            let held: i64 = tx.query_row(
                "SELECT COUNT(*) FROM fake_ips WHERE client = ?1 AND (instr(addr, ':') > 0) = ?2",
                params![client, candidate.is_ipv6()],
                |r| r.get(0),
            )?;
            if usize::try_from(held).unwrap_or(usize::MAX) >= limit {
                return Err(Error::Full);
            }
            unique(tx.execute(
                "INSERT INTO fake_ips (client, name, addr, last_used) VALUES (?1, ?2, ?3, ?4)",
                params![client, name, candidate.to_string(), now],
            ))?;
            tx.commit()?;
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
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            // The new name must not hold another address.
            tx.execute(
                "DELETE FROM fake_ips WHERE client = ?1 AND name = ?2 AND addr != ?3",
                params![client, new_name, addr.to_string()],
            )?;
            let changed = tx
                .execute(
                    "UPDATE fake_ips SET name = ?1, last_used = ?2 WHERE client = ?3 AND addr = ?4 AND name = ?5",
                    params![new_name, now, client, addr.to_string(), old_name],
                )?;
            if changed == 1 {
                tx.commit()?;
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
            .map_err(Error::from)
        })
        .await
    }

    async fn fake_ips(&self, client: &str) -> Result<Vec<FakeIp>> {
        let client = client.to_string();
        self.with(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT name, addr, last_used FROM fake_ips WHERE client = ?1 ORDER BY last_used",
            )?;
            let rows = stmt
                .query_map([client], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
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
            let tx = conn.transaction()?;
            for (client, addr, at) in &uses {
                tx.execute(
                    "UPDATE fake_ips SET last_used = MAX(last_used, ?1) WHERE client = ?2 AND addr = ?3",
                    params![at, client, addr.to_string()],
                )?;
            }
            Ok(tx.commit()?)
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
            )?;
            Ok(())
        })
        .await
    }

    async fn nodes(&self) -> Result<Vec<NodeStatus>> {
        self.with(|conn| {
            let mut stmt = conn.prepare("SELECT node, generation, at FROM nodes ORDER BY node")?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(NodeStatus {
                        node: r.get(0)?,
                        generation: r.get::<_, i64>(1)? as u64,
                        at: r.get(2)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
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

    fn denial(client: &str, n: i64) -> NewDenial {
        NewDenial {
            at_ms: n,
            client: client.into(),
            record: format!("{{\"n\":{n}}}"),
        }
    }

    #[tokio::test]
    async fn denials_are_numbered_kept_within_limits_and_read_after_a_cursor() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.db");
        let store = SqliteStore::open(&path).unwrap();
        let limits = DenialLimits {
            total: 5,
            per_client: 3,
        };
        let empty = store.denials(0, 10, None).await.unwrap();
        assert_eq!((empty.oldest, empty.records.len()), (1, 0));
        let id = empty.store.clone();
        store
            .denials_append((1..=4).map(|n| denial("a", n)).collect(), limits)
            .await
            .unwrap();
        // Per client: a keeps its last 3.
        let page = store.denials(0, 10, None).await.unwrap();
        let seqs: Vec<u64> = page.records.iter().map(|d| d.seq).collect();
        assert_eq!(seqs, [2, 3, 4]);
        assert_eq!(page.oldest, 2);
        store
            .denials_append((5..=7).map(|n| denial("b", n)).collect(), limits)
            .await
            .unwrap();
        // In total: the last 5 of all.
        let page = store.denials(0, 10, None).await.unwrap();
        let seqs: Vec<u64> = page.records.iter().map(|d| d.seq).collect();
        assert_eq!(seqs, [3, 4, 5, 6, 7]);
        // After a cursor, in pages.
        let page = store.denials(4, 2, None).await.unwrap();
        let seqs: Vec<u64> = page.records.iter().map(|d| d.seq).collect();
        assert_eq!(seqs, [5, 6]);
        assert_eq!(page.records[0].client, "b");
        assert_eq!(page.records[0].record, "{\"n\":5}");

        // A reader waiting at the end is woken by the next one.
        let waiting = std::sync::Arc::new(SqliteStore::open(&path).unwrap());
        let w = waiting.clone();
        let wait = tokio::spawn(async move {
            w.denials(7, 10, Some(std::time::Duration::from_secs(5)))
                .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        waiting
            .denials_append(vec![denial("a", 8)], limits)
            .await
            .unwrap();
        let page = wait.await.unwrap().unwrap();
        assert_eq!(page.records.iter().map(|d| d.seq).collect::<Vec<_>>(), [8]);
        // Nothing new: an empty answer after the wait.
        let page = store
            .denials(8, 10, Some(std::time::Duration::from_millis(50)))
            .await
            .unwrap();
        assert!(page.records.is_empty());

        // Reopened: the same store, numbers go on.
        drop(store);
        drop(waiting);
        let store = SqliteStore::open(&path).unwrap();
        let page = store.denials(0, 10, None).await.unwrap();
        assert_eq!(page.store, id);
        store
            .denials_append(vec![denial("a", 9)], limits)
            .await
            .unwrap();
        let page = store.denials(8, 10, None).await.unwrap();
        assert_eq!(page.records[0].seq, 9);
        // Another file: another store.
        let other = SqliteStore::open(&dir.path().join("other.db")).unwrap();
        assert_ne!(other.denials(0, 1, None).await.unwrap().store, id);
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
        assert_eq!(store.history(1).await.unwrap().len(), 1);
        assert_eq!(store.history(usize::MAX).await.unwrap().len(), 2);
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
