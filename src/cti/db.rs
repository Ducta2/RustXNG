//! SQLite store of the items already reported, for delta tracking.
//!
//! One row per item fingerprint, whichever page it came from: an indicator
//! that a second feed repeats is not news. A second table keeps, per source,
//! the last content fingerprint so a scheduler can tell an unchanged page.
//!
//! `rusqlite` is synchronous; callers run [`Store`] methods on the blocking
//! pool (see [`super::Collector`]).

use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, params};

/// A seen item, as written by [`Store::record`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeenItem<'a> {
    pub fingerprint: &'a str,
    pub kind: &'a str,
    pub value: &'a str,
}

/// What the store knew about a source before the latest check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceState {
    pub page_fingerprint: String,
    pub last_checked: String,
    pub last_changed: String,
}

pub struct Store {
    connection: Mutex<Connection>,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS seen_items (
    fingerprint TEXT PRIMARY KEY,
    kind        TEXT NOT NULL,
    value       TEXT NOT NULL,
    source_url  TEXT NOT NULL,
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    seen_count  INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS seen_items_kind ON seen_items (kind);
CREATE TABLE IF NOT EXISTS sources (
    url              TEXT PRIMARY KEY,
    page_fingerprint TEXT NOT NULL,
    last_checked     TEXT NOT NULL,
    last_changed     TEXT NOT NULL,
    total_items      INTEGER NOT NULL
);
";

impl Store {
    /// Opens (creating if needed) the database at `path`, and its directory.
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
        }
        let connection = Connection::open(path)
            .map_err(|error| format!("cannot open {}: {error}", path.display()))?;
        Self::init(connection)
    }

    /// A store that lives only as long as the process, for tests.
    pub fn in_memory() -> Result<Self, String> {
        Self::init(Connection::open_in_memory().map_err(|error| error.to_string())?)
    }

    fn init(connection: Connection) -> Result<Self, String> {
        // WAL lets the HTTP handler and the scheduler interleave without
        // "database is locked" errors; the busy timeout covers the rest.
        connection
            .pragma_update(None, "journal_mode", "WAL")
            .or_else(|_| connection.pragma_update(None, "journal_mode", "DELETE"))
            .map_err(|error| error.to_string())?;
        connection
            .busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|error| error.to_string())?;
        connection
            .execute_batch(SCHEMA)
            .map_err(|error| format!("cannot create the CTI schema: {error}"))?;
        Ok(Self {
            connection: Mutex::new(connection),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        // A panic while holding the lock leaves a usable connection.
        self.connection
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Which of `fingerprints` the store has never seen, in input order.
    pub fn unseen(&self, fingerprints: &[&str]) -> Result<Vec<bool>, String> {
        let connection = self.lock();
        let mut statement = connection
            .prepare_cached("SELECT 1 FROM seen_items WHERE fingerprint = ?1")
            .map_err(|error| error.to_string())?;
        fingerprints
            .iter()
            .map(|fingerprint| {
                statement
                    .query_row(params![fingerprint], |_| Ok(()))
                    .optional()
                    .map(|found| found.is_none())
                    .map_err(|error| error.to_string())
            })
            .collect()
    }

    /// The state recorded by the source's latest check, if any.
    pub fn source_state(&self, source_url: &str) -> Result<Option<SourceState>, String> {
        let connection = self.lock();
        connection
            .query_row(
                "SELECT page_fingerprint, last_checked, last_changed FROM sources WHERE url = ?1",
                params![source_url],
                |row| {
                    Ok(SourceState {
                        page_fingerprint: row.get(0)?,
                        last_checked: row.get(1)?,
                        last_changed: row.get(2)?,
                    })
                },
            )
            .optional()
            .map_err(|error| error.to_string())
    }

    /// Records `items` as seen at `now`, and the source's latest state.
    ///
    /// Returns the source's previous state, if it was checked before.
    pub fn record(
        &self,
        source_url: &str,
        page_fingerprint: &str,
        items: &[SeenItem<'_>],
        now: &str,
    ) -> Result<Option<SourceState>, String> {
        let mut connection = self.lock();
        let transaction = connection
            .transaction()
            .map_err(|error| error.to_string())?;
        let previous = transaction
            .query_row(
                "SELECT page_fingerprint, last_checked, last_changed FROM sources WHERE url = ?1",
                params![source_url],
                |row| {
                    Ok(SourceState {
                        page_fingerprint: row.get(0)?,
                        last_checked: row.get(1)?,
                        last_changed: row.get(2)?,
                    })
                },
            )
            .optional()
            .map_err(|error| error.to_string())?;
        {
            let mut upsert = transaction
                .prepare_cached(
                    "INSERT INTO seen_items (fingerprint, kind, value, source_url, first_seen, last_seen)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?5)
                     ON CONFLICT (fingerprint) DO UPDATE
                     SET last_seen = excluded.last_seen, seen_count = seen_count + 1",
                )
                .map_err(|error| error.to_string())?;
            for item in items {
                upsert
                    .execute(params![
                        item.fingerprint,
                        item.kind,
                        item.value,
                        source_url,
                        now
                    ])
                    .map_err(|error| error.to_string())?;
            }
        }
        let last_changed = match &previous {
            Some(previous) if previous.page_fingerprint == page_fingerprint => {
                previous.last_changed.clone()
            }
            _ => now.to_string(),
        };
        transaction
            .execute(
                "INSERT INTO sources (url, page_fingerprint, last_checked, last_changed, total_items)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT (url) DO UPDATE SET
                    page_fingerprint = excluded.page_fingerprint,
                    last_checked = excluded.last_checked,
                    last_changed = excluded.last_changed,
                    total_items = excluded.total_items",
                params![source_url, page_fingerprint, now, last_changed, items.len() as i64],
            )
            .map_err(|error| error.to_string())?;
        transaction.commit().map_err(|error| error.to_string())?;
        Ok(previous)
    }

    /// Number of items remembered, per kind.
    pub fn counts(&self) -> Result<Vec<(String, i64)>, String> {
        let connection = self.lock();
        let mut statement = connection
            .prepare("SELECT kind, COUNT(*) FROM seen_items GROUP BY kind ORDER BY kind")
            .map_err(|error| error.to_string())?;
        statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(|error| error.to_string())?
            .collect::<Result<_, _>>()
            .map_err(|error| error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item<'a>(fingerprint: &'a str) -> SeenItem<'a> {
        SeenItem {
            fingerprint,
            kind: "cve",
            value: fingerprint,
        }
    }

    #[test]
    fn items_are_new_until_recorded() {
        let store = Store::in_memory().unwrap();
        assert_eq!(store.unseen(&["a", "b"]).unwrap(), [true, true]);
        let previous = store
            .record("https://x/", "page1", &[item("a")], "2026-12-19T00:00:00Z")
            .unwrap();
        assert!(previous.is_none());
        assert_eq!(store.unseen(&["a", "b"]).unwrap(), [false, true]);
    }

    #[test]
    fn a_source_remembers_when_it_last_changed() {
        let store = Store::in_memory().unwrap();
        store.record("u", "p1", &[], "t1").unwrap();
        let previous = store.record("u", "p1", &[], "t2").unwrap().unwrap();
        assert_eq!(previous.last_changed, "t1");
        let previous = store.record("u", "p2", &[], "t3").unwrap().unwrap();
        assert_eq!(previous.page_fingerprint, "p1");
        assert_eq!(previous.last_checked, "t2");
        assert_eq!(previous.last_changed, "t1");
        let previous = store.record("u", "p2", &[], "t4").unwrap().unwrap();
        assert_eq!(previous.last_changed, "t3");
    }

    #[test]
    fn repeats_count_up_instead_of_failing() {
        let store = Store::in_memory().unwrap();
        store
            .record("u", "p", &[item("a"), item("a")], "t1")
            .unwrap();
        store.record("v", "p", &[item("a")], "t2").unwrap();
        assert_eq!(store.counts().unwrap(), [("cve".to_string(), 1)]);
    }

    #[test]
    fn a_file_store_creates_its_directory_and_persists() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("nested").join("cti.db");
        Store::open(&path)
            .unwrap()
            .record("u", "p", &[item("a")], "t")
            .unwrap();
        let reopened = Store::open(&path).unwrap();
        assert_eq!(reopened.unseen(&["a"]).unwrap(), [false]);
    }
}
