//! SQLite storage: NIP-01 storage semantics, NIP-09 deletion, filter queries (guide 9.3, 9.4, 9.9).
//!
//! Everything here is synchronous. The relay runs writes on one writer thread
//! ([`crate::writer`]) and reads on blocking tasks.

use std::collections::BTreeSet;
use std::path::Path;

use nostr::event::{Event, EventId, Kind};
use nostr::filter::Filter;
use nostr::key::PublicKey;
use nostr::types::Timestamp;
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, params, params_from_iter};

pub use rusqlite::Error as DbError;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS event (
  rowid       INTEGER PRIMARY KEY,
  id          BLOB NOT NULL UNIQUE,
  pubkey      BLOB NOT NULL,
  created_at  INTEGER NOT NULL,
  kind        INTEGER NOT NULL,
  d_tag       TEXT,
  expires_at  INTEGER,
  raw         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS event_author_kind_time ON event (pubkey, kind, created_at DESC);
CREATE INDEX IF NOT EXISTS event_kind_time        ON event (kind, created_at DESC);
CREATE INDEX IF NOT EXISTS event_time             ON event (created_at DESC);
CREATE INDEX IF NOT EXISTS event_expiry           ON event (expires_at) WHERE expires_at IS NOT NULL;
-- Replaceable kinds use d_tag = '' so one index covers replaceable and addressable.
CREATE UNIQUE INDEX IF NOT EXISTS event_replaceable ON event (pubkey, kind, d_tag) WHERE d_tag IS NOT NULL;

CREATE TABLE IF NOT EXISTS tag (
  event_rowid INTEGER NOT NULL REFERENCES event(rowid) ON DELETE CASCADE,
  name        TEXT NOT NULL,
  value       TEXT NOT NULL,
  created_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS tag_lookup ON tag (name, value, created_at DESC);
CREATE INDEX IF NOT EXISTS tag_event  ON tag (event_rowid);

-- NIP-09: `e` deletions, kept so the deleted event cannot be re-inserted.
CREATE TABLE IF NOT EXISTS deleted (id BLOB NOT NULL, pubkey BLOB NOT NULL, PRIMARY KEY (id, pubkey));
-- NIP-09: `a` deletions remove every version up to `until`.
CREATE TABLE IF NOT EXISTS deleted_coord (
  pubkey BLOB NOT NULL, kind INTEGER NOT NULL, d_tag TEXT NOT NULL, until INTEGER NOT NULL,
  PRIMARY KEY (pubkey, kind, d_tag)
);
CREATE TABLE IF NOT EXISTS banned_key (pubkey BLOB PRIMARY KEY, note TEXT);
";

/// What happened to an event handed to [`insert`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inserted {
    Stored,
    /// Same ID already stored.
    Duplicate,
    /// A newer version of this replaceable/addressable event is stored.
    Superseded,
    /// The author deleted this event (NIP-09).
    Deleted,
}

/// Open (or create) the database read-write and apply the schema.
pub fn open(path: &Path) -> Result<Connection, DbError> {
    let conn = Connection::open(path)?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON; PRAGMA cache_size = -65536;",
    )?;
    conn.execute_batch(SCHEMA)?;
    Ok(conn)
}

/// Open a read-only connection to an existing database.
pub fn open_read_only(path: &Path) -> Result<Connection, DbError> {
    Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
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

pub fn exists(conn: &Connection, id: &EventId) -> Result<bool, DbError> {
    conn.prepare_cached("SELECT 1 FROM event WHERE id = ?")?
        .query_row([id.as_bytes().as_slice()], |_| Ok(()))
        .optional()
        .map(|o| o.is_some())
}

pub fn is_banned(conn: &Connection, pubkey: &PublicKey) -> Result<bool, DbError> {
    conn.prepare_cached("SELECT 1 FROM banned_key WHERE pubkey = ?")?
        .query_row([pubkey.as_bytes().as_slice()], |_| Ok(()))
        .optional()
        .map(|o| o.is_some())
}

/// Store a verified event, applying NIP-01 replacement and NIP-09 deletion.
/// Ephemeral events must not be passed here.
pub fn insert(tx: &Transaction, event: &Event) -> Result<Inserted, DbError> {
    let id = event.id.as_bytes().as_slice();
    let pubkey = event.pubkey.as_bytes().as_slice();
    let created_at = event.created_at.as_secs() as i64;
    let kind = event.kind.as_u16();

    if exists(tx, &event.id)? {
        return Ok(Inserted::Duplicate);
    }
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
        "INSERT INTO event (id, pubkey, created_at, kind, d_tag, expires_at, raw)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )?
    .execute(params![
        id,
        pubkey,
        created_at,
        kind,
        d,
        event.tags.expiration().map(|t| t.as_secs() as i64),
        event.as_json(),
    ])?;
    let rowid = tx.last_insert_rowid();
    let mut tag_stmt = tx.prepare_cached(
        "INSERT INTO tag (event_rowid, name, value, created_at) VALUES (?, ?, ?, ?)",
    )?;
    let mut seen = BTreeSet::new();
    for tag in event.tags.iter() {
        if let (Some(_), Some(value)) = (tag.single_letter_tag(), tag.content())
            && seen.insert((tag.kind(), value))
        {
            tag_stmt.execute(params![rowid, tag.kind(), value, created_at])?;
        }
    }

    if event.kind == Kind::EventDeletion {
        apply_deletion(tx, event)?;
    }
    Ok(Inserted::Stored)
}

fn apply_deletion(tx: &Transaction, event: &Event) -> Result<(), DbError> {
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
        // NIP-59/NIP-17: a wrap's one-time key cannot delete it, so its `p`-tagged recipient
        // may. Recorded under the wrap's own key so the wrap cannot be re-inserted.
        let wrap_key: Option<Vec<u8>> = tx
            .prepare_cached(
                "SELECT pubkey FROM event WHERE id = ? AND kind = ? AND rowid IN
                   (SELECT event_rowid FROM tag WHERE name = 'p' AND value = ?)",
            )?
            .query_row(
                params![target, Kind::GiftWrap.as_u16(), event.pubkey.to_hex()],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(wrap_key) = wrap_key {
            tx.execute(
                "INSERT OR IGNORE INTO deleted (id, pubkey) VALUES (?, ?)",
                params![target, wrap_key],
            )?;
            tx.execute("DELETE FROM event WHERE id = ?", [target])?;
        }
    }
    let until = event.created_at.as_secs() as i64;
    for coord in event.tags.coordinates() {
        if coord.public_key != event.pubkey {
            continue;
        }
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

/// Return stored events matching any of `filters` (a union), newest first, then by ID.
/// Each filter's `limit` is applied to that filter; callers clamp it beforehand.
/// Expired events (NIP-40) are never returned.
pub fn query(conn: &Connection, filters: &[Filter], now: Timestamp) -> Result<Vec<Event>, DbError> {
    query_bounded(conn, filters, now, usize::MAX)
}

/// [`query`], stopping before the events' raw text passes `max_bytes`: [`query_refs`], then
/// [`events_by_id`].
pub fn query_bounded(
    conn: &Connection,
    filters: &[Filter],
    now: Timestamp,
    max_bytes: usize,
) -> Result<Vec<Event>, DbError> {
    let ids: Vec<[u8; 32]> = query_refs(conn, filters, now, max_bytes)?
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    events_by_id(conn, &ids, now)
}

/// `(id, size of its raw text)` of the events [`query`] would return, newest first, stopping
/// before the sizes pass `max_bytes` (at least one is always returned). Matches are picked by
/// `(created_at, id, octet_length(raw))` alone, so no event text is read: a request for
/// thousands of 2 MiB events costs a list of IDs.
pub fn query_refs(
    conn: &Connection,
    filters: &[Filter],
    now: Timestamp,
    max_bytes: usize,
) -> Result<Vec<([u8; 32], usize)>, DbError> {
    let mut out: Vec<(i64, [u8; 32], usize)> = Vec::new();
    let mut seen = BTreeSet::new();
    for filter in filters {
        let Some((sql, args)) = filter_sql(filter, now, "created_at, id, octet_length(raw)") else {
            continue;
        };
        let mut stmt = conn.prepare_cached(&sql)?;
        let rows = stmt.query_map(params_from_iter(args.iter()), |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?;
        for row in rows {
            let (at, id, len) = row?;
            let id: [u8; 32] = id.try_into().map_err(|_| DbError::InvalidQuery)?;
            if seen.insert(id) {
                out.push((at, id, usize::try_from(len).unwrap_or(usize::MAX)));
            }
        }
    }
    out.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    let mut total = 0usize;
    Ok(out
        .into_iter()
        .take_while(|(_, _, len)| {
            let first = total == 0;
            total = total.saturating_add(*len);
            first || total <= max_bytes
        })
        .map(|(_, id, len)| (id, len))
        .collect())
}

/// The stored events with these IDs, in this order; ones deleted or expired (NIP-40) since
/// they were picked are skipped.
pub fn events_by_id(
    conn: &Connection,
    ids: &[[u8; 32]],
    now: Timestamp,
) -> Result<Vec<Event>, DbError> {
    let mut raw_of = conn.prepare_cached(
        "SELECT raw FROM event WHERE id = ? AND (expires_at IS NULL OR expires_at > ?)",
    )?;
    let mut events = Vec::with_capacity(ids.len());
    for id in ids {
        let Some(raw) = raw_of
            .query_row(params![&id[..], now.as_secs() as i64], |r| {
                r.get::<_, String>(0)
            })
            .optional()?
        else {
            continue;
        };
        events.push(Event::from_json(&raw).map_err(|e| {
            DbError::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
        })?);
    }
    Ok(events)
}

/// `(created_at, id)`: one negentropy item.
pub type IdItem = (u64, [u8; 32]);

/// `(created_at, id)` of every stored event matching `filter`, for NIP-77. `None` if more than
/// `cap` match (the filter's own `limit` still applies).
pub fn query_ids(
    conn: &Connection,
    filter: &Filter,
    now: Timestamp,
    cap: usize,
) -> Result<Option<Vec<IdItem>>, DbError> {
    let mut filter = filter.clone();
    filter.limit = Some(
        filter
            .limit
            .unwrap_or(usize::MAX)
            .min(cap.saturating_add(1)),
    );
    let Some((sql, args)) = filter_sql(&filter, now, "created_at, id") else {
        return Ok(Some(Vec::new()));
    };
    let mut stmt = conn.prepare_cached(&sql)?;
    let rows = stmt.query_map(params_from_iter(args.iter()), |r| {
        Ok((r.get::<_, i64>(0)? as u64, r.get::<_, Vec<u8>>(1)?))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (at, id) = row?;
        out.push((at, id.try_into().map_err(|_| DbError::InvalidQuery)?));
    }
    Ok((out.len() <= cap).then_some(out))
}

enum Arg {
    Int(i64),
    Blob(Vec<u8>),
    Text(String),
}

impl rusqlite::ToSql for Arg {
    fn to_sql(&self) -> rusqlite::Result<rusqlite::types::ToSqlOutput<'_>> {
        match self {
            Arg::Int(v) => v.to_sql(),
            Arg::Blob(v) => v.to_sql(),
            Arg::Text(v) => v.to_sql(),
        }
    }
}

/// Build the SQL for one filter, or `None` if it can match nothing.
/// Empty `ids`/`authors`/`kinds` sets mean "no constraint" and an empty tag set
/// means "match nothing", the same as `nostr::Filter::match_event`.
fn filter_sql(filter: &Filter, now: Timestamp, columns: &str) -> Option<(String, Vec<Arg>)> {
    if filter.limit == Some(0) || filter.generic_tags.values().any(BTreeSet::is_empty) {
        return None;
    }
    let mut sql =
        format!("SELECT {columns} FROM event WHERE (expires_at IS NULL OR expires_at > ?)");
    let mut args = vec![Arg::Int(now.as_secs() as i64)];
    let mut in_list = |sql: &mut String, col: &str, vals: Vec<Arg>| {
        sql.push_str(&format!(
            " AND {col} IN ({})",
            vec!["?"; vals.len()].join(",")
        ));
        args.extend(vals);
    };
    if let Some(ids) = filter.ids.as_ref().filter(|s| !s.is_empty()) {
        in_list(
            &mut sql,
            "id",
            ids.iter()
                .map(|i| Arg::Blob(i.as_bytes().to_vec()))
                .collect(),
        );
    }
    if let Some(authors) = filter.authors.as_ref().filter(|s| !s.is_empty()) {
        in_list(
            &mut sql,
            "pubkey",
            authors
                .iter()
                .map(|p| Arg::Blob(p.as_bytes().to_vec()))
                .collect(),
        );
    }
    if let Some(kinds) = filter.kinds.as_ref().filter(|s| !s.is_empty()) {
        in_list(
            &mut sql,
            "kind",
            kinds.iter().map(|k| Arg::Int(k.as_u16().into())).collect(),
        );
    }
    for (letter, values) in &filter.generic_tags {
        sql.push_str(&format!(
            " AND rowid IN (SELECT event_rowid FROM tag WHERE name = ? AND value IN ({}))",
            vec!["?"; values.len()].join(",")
        ));
        args.push(Arg::Text(letter.to_string()));
        args.extend(values.iter().cloned().map(Arg::Text));
    }
    if let Some(since) = filter.since {
        sql.push_str(" AND created_at >= ?");
        args.push(Arg::Int(since.as_secs() as i64));
    }
    if let Some(until) = filter.until {
        sql.push_str(" AND created_at <= ?");
        args.push(Arg::Int(until.as_secs() as i64));
    }
    sql.push_str(" ORDER BY created_at DESC, id ASC");
    if let Some(limit) = filter.limit {
        sql.push_str(" LIMIT ?");
        args.push(Arg::Int(i64::try_from(limit).unwrap_or(i64::MAX)));
    }
    Some((sql, args))
}

/// Delete expired events and events older than their retention.
/// `retention` lists `(kind, max_age_secs)`; `default_secs = 0` keeps other kinds forever.
pub fn purge(
    conn: &Connection,
    now: Timestamp,
    default_secs: u64,
    retention: &[(u16, u64)],
) -> Result<usize, DbError> {
    let now = now.as_secs() as i64;
    let mut n = conn.execute(
        "DELETE FROM event WHERE expires_at IS NOT NULL AND expires_at <= ?",
        [now],
    )?;
    for &(kind, secs) in retention {
        if secs > 0 {
            n += conn.execute(
                "DELETE FROM event WHERE kind = ? AND created_at < ?",
                params![kind, now.saturating_sub(secs as i64)],
            )?;
        }
    }
    if default_secs > 0 {
        let listed: Vec<String> = retention.iter().map(|(k, _)| k.to_string()).collect();
        n += conn.execute(
            &format!(
                "DELETE FROM event WHERE created_at < ? AND kind NOT IN ({})",
                listed.join(",")
            ),
            [now.saturating_sub(default_secs as i64)],
        )?;
    }
    Ok(n)
}

/// Remove one event by ID (operator tool). Returns whether it existed.
pub fn delete_event(conn: &Connection, id: &EventId) -> Result<bool, DbError> {
    Ok(conn.execute("DELETE FROM event WHERE id = ?", [id.as_bytes().as_slice()])? > 0)
}

pub fn ban_key(conn: &Connection, pubkey: &PublicKey, note: &str) -> Result<(), DbError> {
    conn.execute(
        "INSERT INTO banned_key (pubkey, note) VALUES (?, ?)
         ON CONFLICT (pubkey) DO UPDATE SET note = excluded.note",
        params![pubkey.as_bytes().as_slice(), note],
    )?;
    Ok(())
}

pub fn banned_keys(conn: &Connection) -> Result<Vec<PublicKey>, DbError> {
    let mut stmt = conn.prepare("SELECT pubkey FROM banned_key")?;
    let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
    rows.map(|r| {
        PublicKey::from_slice(&r?).map_err(|e| {
            DbError::FromSqlConversionFailure(0, rusqlite::types::Type::Blob, Box::new(e))
        })
    })
    .collect()
}

pub fn unban_key(conn: &Connection, pubkey: &PublicKey) -> Result<bool, DbError> {
    Ok(conn.execute(
        "DELETE FROM banned_key WHERE pubkey = ?",
        [pubkey.as_bytes().as_slice()],
    )? > 0)
}

/// Every stored event as JSON, oldest first (for `relayctl export`).
pub fn export(conn: &Connection, mut f: impl FnMut(&str)) -> Result<(), DbError> {
    let mut stmt = conn.prepare("SELECT raw FROM event ORDER BY created_at ASC, id ASC")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        f(row.get_ref(0)?.as_str()?);
    }
    Ok(())
}

pub fn count(conn: &Connection) -> Result<i64, DbError> {
    conn.query_row("SELECT count(*) FROM event", [], |r| r.get(0))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use nostr::event::{EventBuilder, FinalizeEvent, Tag};
    use nostr::key::Keys;

    pub(crate) fn mem() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        conn
    }

    pub(crate) fn put(conn: &mut Connection, e: &Event) -> Inserted {
        let tx = conn.transaction().unwrap();
        let r = insert(&tx, e).unwrap();
        tx.commit().unwrap();
        r
    }

    fn ev(keys: &Keys, kind: u16, at: u64, tags: Vec<Tag>) -> Event {
        EventBuilder::new(Kind::from_u16(kind), "x")
            .tags(tags)
            .custom_created_at(Timestamp::from_secs(at))
            .finalize(keys)
            .unwrap()
    }

    fn all(conn: &Connection) -> Vec<EventId> {
        query(conn, &[Filter::new()], Timestamp::from_secs(10_000))
            .unwrap()
            .into_iter()
            .map(|e| e.id)
            .collect()
    }

    #[test]
    fn stores_and_detects_duplicates() {
        let mut db = mem();
        let k = Keys::generate();
        let e = ev(&k, 1, 100, vec![]);
        assert_eq!(put(&mut db, &e), Inserted::Stored);
        assert_eq!(put(&mut db, &e), Inserted::Duplicate);
        assert_eq!(all(&db), vec![e.id]);
    }

    #[test]
    fn replaceable_keeps_newest_and_lowest_id_on_tie() {
        let mut db = mem();
        let k = Keys::generate();
        let old = ev(&k, 0, 100, vec![]);
        let new = ev(&k, 0, 200, vec![]);
        assert_eq!(put(&mut db, &new), Inserted::Stored);
        assert_eq!(put(&mut db, &old), Inserted::Superseded);
        assert_eq!(all(&db), vec![new.id]);

        // Tie at 300: whichever ID is lower must survive, in either arrival order.
        let a = ev(&k, 0, 300, vec![Tag::custom("x", ["a"])]);
        let b = ev(&k, 0, 300, vec![Tag::custom("x", ["b"])]);
        let (lo, hi) = if a.id < b.id { (a, b) } else { (b, a) };
        assert_eq!(put(&mut db, &hi), Inserted::Stored);
        assert_eq!(put(&mut db, &lo), Inserted::Stored);
        assert_eq!(all(&db), vec![lo.id]);
        assert_eq!(put(&mut db, &hi), Inserted::Superseded);
        assert_eq!(all(&db), vec![lo.id]);
    }

    #[test]
    fn addressable_is_per_d_tag() {
        let mut db = mem();
        let k = Keys::generate();
        let a1 = ev(&k, 30000, 100, vec![Tag::identifier("a")]);
        let b1 = ev(&k, 30000, 100, vec![Tag::identifier("b")]);
        let a2 = ev(&k, 30000, 200, vec![Tag::identifier("a")]);
        for e in [&a1, &b1, &a2] {
            assert_eq!(put(&mut db, e), Inserted::Stored);
        }
        let mut got = all(&db);
        got.sort();
        let mut want = vec![a2.id, b1.id];
        want.sort();
        assert_eq!(got, want);
    }

    #[test]
    fn deletion_by_author_only_and_blocks_reinsert() {
        let mut db = mem();
        let k = Keys::generate();
        let other = Keys::generate();
        let note = ev(&k, 1, 100, vec![]);
        put(&mut db, &note);

        let foreign = ev(&other, 5, 150, vec![Tag::event(note.id)]);
        put(&mut db, &foreign);
        assert!(exists(&db, &note.id).unwrap(), "another key cannot delete");

        let del = ev(&k, 5, 160, vec![Tag::event(note.id)]);
        put(&mut db, &del);
        assert!(!exists(&db, &note.id).unwrap());
        assert_eq!(put(&mut db, &note), Inserted::Deleted);
        assert!(exists(&db, &del.id).unwrap(), "deletion request is kept");

        // Deleting a deletion request has no effect.
        let del2 = ev(&k, 5, 170, vec![Tag::event(del.id)]);
        put(&mut db, &del2);
        assert!(exists(&db, &del.id).unwrap());
    }

    #[test]
    fn deletion_by_coordinate_up_to_timestamp() {
        let mut db = mem();
        let k = Keys::generate();
        let v1 = ev(&k, 30000, 100, vec![Tag::identifier("x")]);
        put(&mut db, &v1);
        let coord = nostr::nips::nip01::Coordinate::new(Kind::from_u16(30000), k.public_key())
            .identifier("x");
        let del = ev(&k, 5, 150, vec![Tag::coordinate(coord, None)]);
        put(&mut db, &del);
        assert!(!exists(&db, &v1.id).unwrap());
        assert_eq!(
            put(&mut db, &ev(&k, 30000, 140, vec![Tag::identifier("x")])),
            Inserted::Deleted
        );
        assert_eq!(
            put(&mut db, &ev(&k, 30000, 200, vec![Tag::identifier("x")])),
            Inserted::Stored
        );
    }

    #[test]
    fn wraps_are_deleted_by_their_recipient_only() {
        let mut db = mem();
        let (one_time, bob, carol) = (Keys::generate(), Keys::generate(), Keys::generate());
        let wrap = ev(
            &one_time,
            1059,
            100,
            vec![Tag::public_key(bob.public_key())],
        );
        put(&mut db, &wrap);
        put(&mut db, &ev(&carol, 5, 110, vec![Tag::event(wrap.id)]));
        assert!(exists(&db, &wrap.id).unwrap(), "not carol's to delete");
        put(&mut db, &ev(&bob, 5, 120, vec![Tag::event(wrap.id)]));
        assert!(!exists(&db, &wrap.id).unwrap());
        assert_eq!(put(&mut db, &wrap), Inserted::Deleted, "no re-insert");
    }

    #[test]
    fn expired_not_served_and_purged() {
        let mut db = mem();
        let k = Keys::generate();
        let e = ev(&k, 1, 100, vec![Tag::expiration(Timestamp::from_secs(500))]);
        put(&mut db, &e);
        let f = [Filter::new()];
        assert_eq!(query(&db, &f, Timestamp::from_secs(499)).unwrap().len(), 1);
        assert!(
            query(&db, &f, Timestamp::from_secs(500))
                .unwrap()
                .is_empty()
        );
        assert_eq!(purge(&db, Timestamp::from_secs(500), 0, &[]).unwrap(), 1);
    }

    #[test]
    fn retention_per_kind() {
        let mut db = mem();
        let k = Keys::generate();
        put(&mut db, &ev(&k, 1059, 100, vec![]));
        put(&mut db, &ev(&k, 1, 100, vec![]));
        assert_eq!(
            purge(&db, Timestamp::from_secs(1000), 0, &[(1059, 500)]).unwrap(),
            1
        );
        assert_eq!(count(&db).unwrap(), 1);
        assert_eq!(
            purge(&db, Timestamp::from_secs(1000), 500, &[(1059, 500)]).unwrap(),
            1
        );
        assert_eq!(count(&db).unwrap(), 0);
    }
}
