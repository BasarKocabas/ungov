//! Client database (guide 10.3): SQLCipher, keyed with a sub-key of the vault's data key.
//!
//! Storage semantics (NIP-01 replacement, NIP-09 deletion) follow `ungov-relay`'s store; the
//! client schema differs (seen_on, derived tables), so the code is not shared.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use nostr::event::{Event, EventId, Kind};
use nostr::key::{Keys, PublicKey, SecretKey};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use secrecy::{ExposeSecret, SecretBox};
use zeroize::Zeroizing;

use crate::Error;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS identity (
  id INTEGER PRIMARY KEY, pubkey BLOB NOT NULL UNIQUE, seckey BLOB NOT NULL,
  label TEXT, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS relay (
  id INTEGER PRIMARY KEY, url TEXT NOT NULL UNIQUE, info_json TEXT,
  last_ok_at INTEGER, fail_count INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS identity_relay (
  identity_id INTEGER NOT NULL REFERENCES identity(id) ON DELETE CASCADE,
  relay_id INTEGER NOT NULL REFERENCES relay(id) ON DELETE CASCADE,
  can_read INTEGER NOT NULL, can_write INTEGER NOT NULL, is_inbox INTEGER NOT NULL,
  PRIMARY KEY (identity_id, relay_id)
);

CREATE TABLE IF NOT EXISTS event (
  rowid INTEGER PRIMARY KEY, id BLOB NOT NULL UNIQUE, pubkey BLOB NOT NULL,
  created_at INTEGER NOT NULL, kind INTEGER NOT NULL, d_tag TEXT,
  pow INTEGER NOT NULL, raw TEXT NOT NULL, received_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS event_author ON event (pubkey, kind, created_at DESC);
CREATE INDEX IF NOT EXISTS event_kind   ON event (kind, created_at DESC);
-- Replaceable kinds use d_tag = '' so one index covers replaceable and addressable.
CREATE UNIQUE INDEX IF NOT EXISTS event_replaceable ON event (pubkey, kind, d_tag) WHERE d_tag IS NOT NULL;
CREATE TABLE IF NOT EXISTS tag (
  event_rowid INTEGER NOT NULL REFERENCES event(rowid) ON DELETE CASCADE,
  name TEXT NOT NULL, value TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS tag_lookup ON tag (name, value, event_rowid);
CREATE INDEX IF NOT EXISTS tag_event  ON tag (event_rowid);
CREATE TABLE IF NOT EXISTS seen_on (
  event_rowid INTEGER NOT NULL REFERENCES event(rowid) ON DELETE CASCADE,
  relay_id INTEGER NOT NULL, PRIMARY KEY (event_rowid, relay_id)
);
-- NIP-09: deleted IDs stay so the event cannot come back; `a` deletions cover versions up to `until`.
CREATE TABLE IF NOT EXISTS deleted (id BLOB NOT NULL, pubkey BLOB NOT NULL, PRIMARY KEY (id, pubkey));
CREATE TABLE IF NOT EXISTS deleted_coord (
  pubkey BLOB NOT NULL, kind INTEGER NOT NULL, d_tag TEXT NOT NULL, until INTEGER NOT NULL,
  PRIMARY KEY (pubkey, kind, d_tag)
);

CREATE TABLE IF NOT EXISTS follow (
  identity_id INTEGER NOT NULL REFERENCES identity(id) ON DELETE CASCADE,
  pubkey BLOB NOT NULL, petname TEXT, PRIMARY KEY (identity_id, pubkey)
);
CREATE TABLE IF NOT EXISTS mute (
  identity_id INTEGER NOT NULL REFERENCES identity(id) ON DELETE CASCADE,
  pubkey BLOB NOT NULL, PRIMARY KEY (identity_id, pubkey)
);
CREATE TABLE IF NOT EXISTS outbox (
  id INTEGER PRIMARY KEY, identity_id INTEGER NOT NULL, class TEXT NOT NULL,
  relay_id INTEGER NOT NULL, event_raw TEXT NOT NULL, not_before INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0, state TEXT NOT NULL, last_error TEXT
);
CREATE TABLE IF NOT EXISTS sync_state (
  identity_id INTEGER NOT NULL, relay_id INTEGER NOT NULL, class TEXT NOT NULL,
  filter_hash BLOB NOT NULL, last_synced_at INTEGER NOT NULL,
  PRIMARY KEY (identity_id, relay_id, class, filter_hash)
);

-- Derived data, rebuilt from `event` if lost. Rows go with their event (cascade).
CREATE TABLE IF NOT EXISTS profile (
  pubkey BLOB PRIMARY KEY, event_rowid INTEGER NOT NULL REFERENCES event(rowid) ON DELETE CASCADE,
  name TEXT, about TEXT, updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS thread_edge (
  child_rowid INTEGER PRIMARY KEY REFERENCES event(rowid) ON DELETE CASCADE,
  parent_id BLOB, root_id BLOB
);
CREATE INDEX IF NOT EXISTS thread_parent ON thread_edge (parent_id);
CREATE INDEX IF NOT EXISTS thread_root   ON thread_edge (root_id);
CREATE TABLE IF NOT EXISTS reaction (
  event_rowid INTEGER PRIMARY KEY REFERENCES event(rowid) ON DELETE CASCADE,
  target BLOB NOT NULL, positive INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS reaction_target ON reaction (target);
-- Keyed by event ID, not rowid: likes and replies can arrive before their target.
CREATE TABLE IF NOT EXISTS note_stat (
  event_id BLOB PRIMARY KEY,
  reply_count INTEGER NOT NULL DEFAULT 0, like_count INTEGER NOT NULL DEFAULT 0
);
";

pub struct Store {
    pub(crate) conn: Connection,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub id: i64,
    pub pubkey: PublicKey,
    pub label: Option<String>,
    pub created_at: u64,
}

/// What happened to an event handed to [`insert`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inserted {
    Stored(i64),
    /// A newer version of this replaceable/addressable event is stored.
    Superseded,
    /// The author deleted this event (NIP-09).
    Deleted,
}

impl Store {
    /// Open (or create) `main.db` with a raw 256-bit SQLCipher key.
    pub fn open(path: &Path, key: &SecretBox<[u8; 32]>) -> Result<Self, Error> {
        // SQLite would create the file with the umask's mode; make it 0600 first.
        fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path)?;
        let conn = Connection::open(path)?;
        // Without SQLCipher, `PRAGMA key` would be silently ignored and the file left plain.
        let cipher: Option<String> = conn
            .query_row("PRAGMA cipher_version", [], |r| r.get(0))
            .optional()?;
        if cipher.is_none_or(|v| v.is_empty()) {
            return Err(Error::NoEncryption);
        }
        // Wipe freed pages and key copies, so nothing decrypted outlives `lock()`.
        conn.execute_batch("PRAGMA cipher_memory_security = ON;")?;
        let mut pragma = Zeroizing::new(String::with_capacity(128));
        let cap = pragma.capacity();
        pragma.push_str("PRAGMA key = \"x'");
        crate::vault::hex_into(&mut pragma, key.expose_secret());
        pragma.push_str("'\";");
        debug_assert_eq!(
            pragma.capacity(),
            cap,
            "the key string must never reallocate"
        );
        // Mapped without its message: a rusqlite error can carry the SQL, which holds the key.
        conn.execute_batch(&pragma)
            .map_err(|_| Error::BadDatabase)?;
        // The first read fails if the key does not match the file.
        conn.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(()))
            .map_err(|_| Error::BadDatabase)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON;
             PRAGMA temp_store = MEMORY;",
        )?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self { conn })
    }

    pub fn identity_create(&mut self, label: Option<&str>, now: u64) -> Result<Identity, Error> {
        let keys = Keys::generate();
        self.conn.execute(
            "INSERT INTO identity (pubkey, seckey, label, created_at) VALUES (?, ?, ?, ?)",
            params![
                keys.public_key().as_bytes().as_slice(),
                keys.secret_key().as_secret_bytes(),
                label,
                now as i64
            ],
        )?;
        Ok(Identity {
            id: self.conn.last_insert_rowid(),
            pubkey: keys.public_key(),
            label: label.map(str::to_owned),
            created_at: now,
        })
    }

    /// All identities, oldest first. Never includes secret keys.
    pub fn identity_list(&self) -> Result<Vec<Identity>, Error> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, pubkey, label, created_at FROM identity ORDER BY id")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get(2)?,
                r.get::<_, i64>(3)?,
            ))
        })?;
        rows.map(|row| {
            let (id, pk, label, at) = row?;
            Ok(Identity {
                id,
                pubkey: PublicKey::from_slice(&pk).map_err(|_| Error::BadDatabase)?,
                label,
                created_at: at as u64,
            })
        })
        .collect()
    }

    /// The identity's secret key. Stays inside the core (INV-3).
    pub(crate) fn identity_secret(&self, id: i64) -> Result<SecretKey, Error> {
        let bytes: Option<Zeroizing<Vec<u8>>> = self
            .conn
            .query_row("SELECT seckey FROM identity WHERE id = ?", [id], |r| {
                r.get::<_, Vec<u8>>(0).map(Zeroizing::new)
            })
            .optional()?;
        let bytes = bytes.ok_or(Error::NoSuchIdentity)?;
        SecretKey::from_slice(&bytes).map_err(|_| Error::BadDatabase)
    }
}

/// The `d_tag` column: `Some("")` for replaceable kinds, the `d` value for addressable kinds.
fn d_tag(event: &Event) -> Option<String> {
    if event.kind.is_replaceable() {
        Some(String::new())
    } else if event.kind.is_addressable() {
        Some(event.tags.identifier().unwrap_or_default())
    } else {
        None
    }
}

pub(crate) fn rowid(conn: &Connection, id: &EventId) -> Result<Option<i64>, Error> {
    Ok(conn
        .prepare_cached("SELECT rowid FROM event WHERE id = ?")?
        .query_row([id.as_bytes().as_slice()], |r| r.get(0))
        .optional()?)
}

/// Store a verified, not yet stored event, applying NIP-01 replacement and NIP-09 deletion.
pub(crate) fn insert(
    tx: &Transaction,
    event: &Event,
    pow: u8,
    now: u64,
) -> Result<Inserted, Error> {
    let id = event.id.as_bytes().as_slice();
    let pubkey = event.pubkey.as_bytes().as_slice();
    let created_at = event.created_at.as_secs() as i64;
    let kind = event.kind.as_u16();

    // A deletion request against a deletion request has no effect (NIP-09).
    if event.kind != Kind::EventDeletion {
        let deleted = tx
            .prepare_cached("SELECT 1 FROM deleted WHERE id = ? AND pubkey = ?")?
            .query_row([id, pubkey], |_| Ok(()))
            .optional()?
            .is_some();
        if deleted {
            return Ok(Inserted::Deleted);
        }
    }

    let d = d_tag(event);
    if let Some(d) = &d {
        let until: Option<i64> = tx
            .prepare_cached(
                "SELECT until FROM deleted_coord WHERE pubkey = ? AND kind = ? AND d_tag = ?",
            )?
            .query_row(params![pubkey, kind, d], |r| r.get(0))
            .optional()?;
        if until.is_some_and(|u| created_at <= u) {
            return Ok(Inserted::Deleted);
        }
        let existing: Option<(i64, Vec<u8>)> = tx
            .prepare_cached(
                "SELECT created_at, id FROM event WHERE pubkey = ? AND kind = ? AND d_tag = ?",
            )?
            .query_row(params![pubkey, kind, d], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        if let Some((old_at, old_id)) = existing {
            // Newest wins; on a tie the lowest ID wins.
            if old_at > created_at || (old_at == created_at && old_id.as_slice() < id) {
                return Ok(Inserted::Superseded);
            }
            tx.prepare_cached("DELETE FROM event WHERE pubkey = ? AND kind = ? AND d_tag = ?")?
                .execute(params![pubkey, kind, d])?;
        }
    }

    tx.prepare_cached(
        "INSERT INTO event (id, pubkey, created_at, kind, d_tag, pow, raw, received_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )?
    .execute(params![
        id,
        pubkey,
        created_at,
        kind,
        d,
        pow,
        event.as_json(),
        now as i64
    ])?;
    let rowid = tx.last_insert_rowid();
    let mut tag_stmt =
        tx.prepare_cached("INSERT INTO tag (event_rowid, name, value) VALUES (?, ?, ?)")?;
    let mut seen = BTreeSet::new();
    for tag in event.tags.iter() {
        if let (Some(_), Some(value)) = (tag.single_letter_tag(), tag.content())
            && seen.insert((tag.kind(), value))
        {
            tag_stmt.execute(params![rowid, tag.kind(), value])?;
        }
    }
    Ok(Inserted::Stored(rowid))
}

/// Rowids a deletion request will remove, so the caller can read what they affect before
/// [`finish_deletion`] removes them.
pub(crate) fn deletion_targets(tx: &Transaction, event: &Event) -> Result<Vec<i64>, Error> {
    let pubkey = event.pubkey.as_bytes().as_slice();
    let mut out = Vec::new();
    for target in event.tags.event_ids() {
        let row: Option<i64> = tx
            .prepare_cached("SELECT rowid FROM event WHERE id = ? AND pubkey = ? AND kind != ?")?
            .query_row(
                params![
                    target.as_bytes().as_slice(),
                    pubkey,
                    Kind::EventDeletion.as_u16()
                ],
                |r| r.get(0),
            )
            .optional()?;
        out.extend(row);
    }
    let until = event.created_at.as_secs() as i64;
    for coord in event
        .tags
        .coordinates()
        .filter(|c| c.public_key == event.pubkey)
    {
        let mut stmt = tx.prepare_cached(
            "SELECT rowid FROM event WHERE pubkey = ? AND kind = ? AND d_tag = ? AND created_at <= ?",
        )?;
        let rows = stmt.query_map(
            params![pubkey, coord.kind.as_u16(), coord.identifier, until],
            |r| r.get(0),
        )?;
        for row in rows {
            out.push(row?);
        }
    }
    Ok(out)
}

/// Record the deletion so the targets cannot return, and remove them.
pub(crate) fn finish_deletion(tx: &Transaction, event: &Event) -> Result<(), Error> {
    let pubkey = event.pubkey.as_bytes().as_slice();
    for target in event.tags.event_ids() {
        let target = target.as_bytes().as_slice();
        tx.execute(
            "INSERT OR IGNORE INTO deleted (id, pubkey) VALUES (?, ?)",
            [target, pubkey],
        )?;
        tx.execute(
            "DELETE FROM event WHERE id = ? AND pubkey = ? AND kind != ?",
            params![target, pubkey, Kind::EventDeletion.as_u16()],
        )?;
    }
    let until = event.created_at.as_secs() as i64;
    for coord in event
        .tags
        .coordinates()
        .filter(|c| c.public_key == event.pubkey)
    {
        let kind = coord.kind.as_u16();
        tx.execute(
            "INSERT INTO deleted_coord (pubkey, kind, d_tag, until) VALUES (?, ?, ?, ?)
             ON CONFLICT (pubkey, kind, d_tag) DO UPDATE SET until = max(until, excluded.until)",
            params![pubkey, kind, coord.identifier, until],
        )?;
        tx.execute(
            "DELETE FROM event WHERE pubkey = ? AND kind = ? AND d_tag = ? AND created_at <= ?",
            params![pubkey, kind, coord.identifier, until],
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: u8) -> SecretBox<[u8; 32]> {
        SecretBox::new(Box::new([b; 32]))
    }

    #[test]
    fn wrong_key_fails_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("main.db");
        let mut store = Store::open(&path, &key(1)).unwrap();
        let id = store.identity_create(Some("a"), 1).unwrap();
        assert_eq!(store.identity_list().unwrap(), vec![id.clone()]);
        assert!(store.identity_secret(id.id).is_ok());
        assert!(matches!(
            store.identity_secret(99),
            Err(Error::NoSuchIdentity)
        ));
        drop(store);

        assert!(matches!(
            Store::open(&path, &key(2)),
            Err(Error::BadDatabase)
        ));
        let store = Store::open(&path, &key(1)).unwrap();
        let on: String = store
            .conn
            .query_row("PRAGMA cipher_memory_security", [], |r| r.get(0))
            .unwrap();
        assert_eq!(on, "1");
        drop(store);
        let store = Store::open(&path, &key(1)).unwrap();
        assert_eq!(store.identity_list().unwrap(), vec![id]);
    }
}
