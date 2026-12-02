//! The one path every event takes into the client database (guide 10.4).

use nostr::event::{Event, EventId, Kind};
use nostr::key::PublicKey;
use rusqlite::{Transaction, params};
use ungov_proto::policy::kind_allowed;
use ungov_proto::pow;

use crate::Error;
use crate::store::{self, Inserted, Store};

/// The relay's largest event size for kinds other than gift wraps (guide Appendix A).
pub const MAX_EVENT_BYTES: usize = 262_144;
/// Gift wraps carry group welcomes, which grow with the group: Marmot's 2 MiB.
pub const MAX_WRAP_BYTES: usize = ungov_proto::MAX_BIG_EVENT;
pub const MAX_TAGS: usize = 2_000;
/// How far ahead of the local clock `created_at` may be (the relay's default).
pub const FUTURE_SECS: u64 = 900;
/// Replies and likes below this PoW are stored but not counted (guide 11.1 "Counts").
pub const LOCAL_MIN_POW: u8 = 16;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Rejected {
    #[error("event too large")]
    TooLarge,
    #[error("malformed event")]
    Malformed,
    #[error("kind {0} not allowed")]
    KindNotAllowed(u16),
    #[error("event ID does not match its content")]
    BadId,
    #[error("bad signature")]
    BadSignature,
    #[error("created_at too far in the future")]
    InFuture,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ingested {
    Stored(Change),
    /// Already stored; the relay was recorded in `seen_on`.
    Duplicate,
    Superseded,
    Deleted,
    /// Not for this vault, or group events (phase 6); not stored.
    Unsupported,
    /// A gift wrap opened into a direct message (`dm_message`).
    Message {
        identity: i64,
        peer: PublicKey,
    },
    /// A gift wrap opened into a group invitation (`mls_invite`), waiting for an answer.
    Invite {
        identity: i64,
    },
    /// A gift wrap to one of our identities that could not be opened or is not a 1:1 chat
    /// message; remembered as seen and otherwise ignored.
    Dropped,
}

/// What a stored event changed, for IPC notifications (task 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub id: EventId,
    pub kind: Kind,
    /// Events whose reply or like counts were recomputed.
    pub stats: Vec<EventId>,
}

/// Check and store one event received from relay `from` (`None` for local events).
/// Gift wraps from relays are refused here: they arrive through [`ingest_inbox`].
pub fn ingest(
    store: &mut Store,
    raw: &str,
    from: Option<i64>,
    now: u64,
) -> Result<Ingested, Error> {
    ingest_as(store, raw, from, None, now)
}

/// A gift wrap received on `identity`'s own inbox connection to relay `from` (guide 11.2).
/// Anything else, a wrap naming another identity, or one with less than `min_pow` bits (P-10:
/// a hostile inbox relay must not make us decrypt and remember unlimited junk) is not stored.
pub(crate) fn ingest_inbox(
    store: &mut Store,
    raw: &str,
    identity: i64,
    from: i64,
    min_pow: u8,
    now: u64,
) -> Result<Ingested, Error> {
    ingest_as(store, raw, Some(from), Some((identity, min_pow)), now)
}

fn ingest_as(
    store: &mut Store,
    raw: &str,
    from: Option<i64>,
    inbox: Option<(i64, u8)>,
    now: u64,
) -> Result<Ingested, Error> {
    // 1. Size and shape: the largest any kind may be before parsing, then per kind.
    if raw.len() > MAX_WRAP_BYTES {
        return Err(Rejected::TooLarge.into());
    }
    let event = Event::from_json(raw).map_err(|_| Rejected::Malformed)?;
    if event.kind != Kind::GiftWrap && raw.len() > MAX_EVENT_BYTES {
        return Err(Rejected::TooLarge.into());
    }
    if event.tags.len() > MAX_TAGS {
        return Err(Rejected::Malformed.into());
    }
    // 2. Kind allowlist (P-9).
    let kind = event.kind.as_u16();
    if !kind_allowed(kind) {
        return Err(Rejected::KindNotAllowed(kind).into());
    }
    if inbox.is_some() && event.kind != Kind::GiftWrap {
        return Ok(Ingested::Unsupported);
    }
    let tx = store.conn.transaction()?;
    // 3. Known already: only remember where it was seen.
    if let Some(rowid) = store::rowid(&tx, &event.id)? {
        if let Some(relay) = from {
            tx.execute(
                "INSERT OR IGNORE INTO seen_on (event_rowid, relay_id) VALUES (?, ?)",
                [rowid, relay],
            )?;
        }
        tx.commit()?;
        return Ok(Ingested::Duplicate);
    }
    // 4. Verify before trust (INV-5). Stored rows are not checked again.
    if !event.verify_id() {
        return Err(Rejected::BadId.into());
    }
    if !event.verify_signature() {
        return Err(Rejected::BadSignature.into());
    }
    if kind == 445 {
        return Ok(Ingested::Unsupported);
    }
    // 5. No events from the future.
    if event.created_at.as_secs() > now + FUTURE_SECS {
        return Err(Rejected::InFuture.into());
    }
    if event.kind == Kind::GiftWrap {
        // INV-6: a wrap from a relay counts only on the inbox connection of the identity it
        // names; elsewhere it would tie that connection to the identity.
        if from.is_some() && inbox.is_none() {
            return Ok(Ingested::Unsupported);
        }
        // The relays' rule: the minimum relaxes for a large wrap (a welcome).
        if inbox.is_some_and(|(_, min)| !pow::meets_for_size(&event, min)) {
            return Ok(Ingested::Unsupported);
        }
        let r = crate::dm::ingest_wrap(&tx, &event, inbox.map(|(i, _)| i).zip(from), now)?;
        tx.commit()?;
        return Ok(r);
    }
    // 6–7. Store, apply semantics, update derived tables, all in this transaction.
    let pow = pow::committed_target(&event).map_or(pow::difficulty(&event.id), |t| {
        t.min(pow::difficulty(&event.id))
    });
    // Counts that a deletion changes are read before the rows go.
    let mut stats = if event.kind == Kind::EventDeletion {
        stat_targets_of(&tx, &store::deletion_targets(&tx, &event)?)?
    } else {
        Vec::new()
    };
    let rowid = match store::insert(&tx, &event, pow, now)? {
        Inserted::Stored(rowid) => rowid,
        other => {
            tx.commit()?;
            return Ok(match other {
                Inserted::Superseded => Ingested::Superseded,
                _ => Ingested::Deleted,
            });
        }
    };
    if let Some(relay) = from {
        tx.execute(
            "INSERT INTO seen_on (event_rowid, relay_id) VALUES (?, ?)",
            [rowid, relay],
        )?;
    }
    if event.kind == Kind::EventDeletion {
        store::finish_deletion(&tx, &event)?;
    }
    stats.extend(derive(&tx, rowid, &event)?);
    stats.sort();
    stats.dedup();
    for target in &stats {
        recount(&tx, target)?;
    }
    tx.commit()?;
    // 8. The caller turns this into a notification.
    Ok(Ingested::Stored(Change {
        id: event.id,
        kind: event.kind,
        stats,
    }))
}

/// Derived rows for a newly stored event. Returns the events whose counts it touches.
fn derive(tx: &Transaction, rowid: i64, event: &Event) -> Result<Vec<EventId>, Error> {
    match event.kind {
        Kind::Metadata => {
            // Only `name` and `about`; every other profile field is ignored (guide 11.1).
            let json: serde_json::Value = serde_json::from_str(&event.content).unwrap_or_default();
            // Cut to our own limits, so one profile cannot bloat every view showing it.
            let field = |k, max| {
                json.get(k)
                    .and_then(|v| v.as_str())
                    .map(|s| s.chars().take(max).collect::<String>())
            };
            tx.execute(
                "INSERT OR REPLACE INTO profile (pubkey, event_rowid, name, about, updated_at)
                 VALUES (?, ?, ?, ?, ?)",
                params![
                    event.pubkey.as_bytes().as_slice(),
                    rowid,
                    field("name", crate::social::MAX_NAME),
                    field("about", crate::social::MAX_ABOUT),
                    event.created_at.as_secs() as i64
                ],
            )?;
            Ok(vec![])
        }
        Kind::TextNote => {
            let (root, reply) = (marked(event, "root"), marked(event, "reply"));
            let Some(parent) = reply.or(root) else {
                return Ok(vec![]);
            };
            tx.execute(
                "INSERT INTO thread_edge (child_rowid, parent_id, root_id) VALUES (?, ?, ?)",
                params![
                    rowid,
                    parent.as_bytes().as_slice(),
                    root.unwrap_or(parent).as_bytes().as_slice()
                ],
            )?;
            Ok(vec![parent])
        }
        Kind::Reaction => {
            // NIP-25: the target is the last `e` tag; `+` or empty content is a like/upvote,
            // `-` is a downvote (guide 11.4), anything else is vote 0.
            let Some(target) = event.tags.event_ids().last() else {
                return Ok(vec![]);
            };
            let vote: i8 = match event.content.as_str() {
                "+" | "" => 1,
                "-" => -1,
                _ => 0,
            };
            let positive = vote == 1;
            tx.execute(
                "INSERT INTO reaction (event_rowid, target, positive, vote) VALUES (?, ?, ?, ?)",
                params![
                    rowid,
                    target.as_bytes().as_slice(),
                    positive,
                    i64::from(vote)
                ],
            )?;
            Ok(vec![target])
        }
        k if k == crate::community::KIND_COMMUNITY_DEF => {
            crate::community::derive_definition(tx, rowid, event)?;
            Ok(vec![])
        }
        k if k == crate::community::KIND_COMMENT => {
            Ok(crate::community::derive_post(tx, rowid, event)?
                .into_iter()
                .collect())
        }
        k if k == crate::community::KIND_COMMUNITY_APPROVAL => {
            crate::community::derive_approval(tx, rowid, event)?;
            Ok(vec![])
        }
        k if k == crate::community::KIND_REPORT => {
            crate::community::derive_report(tx, rowid, event)?;
            Ok(vec![])
        }
        _ => Ok(vec![]),
    }
}

/// NIP-10 marked `e` tag: `["e", <id>, <relay>, <marker>, ...]`.
pub(crate) fn marked(event: &Event, marker: &str) -> Option<EventId> {
    event.tags.iter().find_map(|t| match t.as_slice() {
        [e, id, _, m, ..] if e == "e" && m == marker => EventId::from_hex(id).ok(),
        _ => None,
    })
}

/// The reply parents and like targets of events about to be deleted.
pub(crate) fn stat_targets_of(tx: &Transaction, rows: &[i64]) -> Result<Vec<EventId>, Error> {
    let mut out = Vec::new();
    for &row in rows {
        for sql in [
            "SELECT parent_id FROM thread_edge WHERE child_rowid = ?",
            "SELECT parent_id FROM community_post WHERE event_rowid = ? AND parent_id IS NOT NULL",
            "SELECT target FROM reaction WHERE event_rowid = ?",
        ] {
            let mut stmt = tx.prepare_cached(sql)?;
            for id in stmt.query_map([row], |r| r.get::<_, Vec<u8>>(0))? {
                out.extend(EventId::from_slice(&id?).ok());
            }
        }
    }
    Ok(out)
}

/// Recompute the counts of one event from the stored replies and likes.
pub(crate) fn recount(tx: &Transaction, target: &EventId) -> Result<(), Error> {
    tx.prepare_cached(
        "INSERT INTO note_stat (event_id, reply_count, like_count) VALUES (?1,
           (SELECT count(*) FROM thread_edge t JOIN event e ON e.rowid = t.child_rowid
             WHERE t.parent_id = ?1 AND e.pow >= ?2 AND e.id NOT IN (SELECT old_id FROM remined))
           +
           (SELECT count(*) FROM community_post c JOIN event e ON e.rowid = c.event_rowid
             WHERE c.parent_id = ?1 AND e.pow >= ?2 AND e.id NOT IN (SELECT old_id FROM remined)),
           (SELECT count(DISTINCT e.pubkey) FROM reaction r JOIN event e ON e.rowid = r.event_rowid
             WHERE r.target = ?1 AND r.positive AND e.pow >= ?2))
         ON CONFLICT (event_id) DO UPDATE
           SET reply_count = excluded.reply_count, like_count = excluded.like_count",
    )?
    .execute(params![target.as_bytes().as_slice(), LOCAL_MIN_POW])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use nostr::event::{EventBuilder, FinalizeUnsignedEvent, SignEvent, Tag};
    use nostr::key::Keys;
    use nostr::types::Timestamp;
    use secrecy::SecretBox;

    use super::*;

    const NOW: u64 = 1_700_000_000;

    fn store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(
            &dir.path().join("main.db"),
            &SecretBox::new(Box::new([7; 32])),
        )
        .unwrap();
        (dir, store)
    }

    fn ev(keys: &Keys, kind: Kind, content: &str, tags: Vec<Tag>, at: u64, bits: u8) -> Event {
        let unsigned = EventBuilder::new(kind, content)
            .tags(tags)
            .custom_created_at(Timestamp::from_secs(at))
            .finalize_unsigned(keys.public_key());
        keys.sign_event(pow::mine(unsigned, bits)).unwrap()
    }

    fn put(store: &mut Store, e: &Event) -> Result<Ingested, Error> {
        ingest(store, &e.as_json(), None, NOW)
    }

    fn stored(store: &Store, id: &EventId) -> bool {
        store::rowid(&store.conn, id).unwrap().is_some()
    }

    fn stats(store: &Store, id: &EventId) -> (i64, i64) {
        store
            .conn
            .query_row(
                "SELECT reply_count, like_count FROM note_stat WHERE event_id = ?",
                [id.as_bytes().as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap_or((0, 0))
    }

    fn rejected(r: Result<Ingested, Error>) -> Rejected {
        match r {
            Err(Error::Rejected(r)) => r,
            other => panic!("expected a rejection, got {other:?}"),
        }
    }

    #[test]
    fn bad_events_are_rejected_and_not_stored() {
        let (_d, mut s) = store();
        let k = Keys::generate();
        let good = ev(&k, Kind::TextNote, "hi", vec![], NOW, 0);

        assert_eq!(
            rejected(ingest(&mut s, "{", None, NOW)),
            Rejected::Malformed
        );
        let big = "x".repeat(MAX_WRAP_BYTES + 1);
        assert_eq!(
            rejected(ingest(&mut s, &big, None, NOW)),
            Rejected::TooLarge
        );
        // Past the general limit only a gift wrap may go.
        let long = ev(
            &k,
            Kind::TextNote,
            &"x".repeat(MAX_EVENT_BYTES),
            vec![],
            NOW,
            0,
        );
        assert_eq!(
            rejected(ingest(&mut s, &long.as_json(), None, NOW)),
            Rejected::TooLarge
        );
        let dm = ev(&k, Kind::from(4), "x", vec![], NOW, 0);
        assert_eq!(rejected(put(&mut s, &dm)), Rejected::KindNotAllowed(4));

        let mut forged: serde_json::Value = serde_json::from_str(&good.as_json()).unwrap();
        forged["content"] = "changed".into();
        assert_eq!(
            rejected(ingest(&mut s, &forged.to_string(), None, NOW)),
            Rejected::BadId
        );
        // Signature from another key over the same ID.
        let other = ev(&Keys::generate(), Kind::TextNote, "y", vec![], NOW, 0);
        let mut bad_sig: serde_json::Value = serde_json::from_str(&good.as_json()).unwrap();
        bad_sig["sig"] = other.sig.to_string().into();
        assert_eq!(
            rejected(ingest(&mut s, &bad_sig.to_string(), None, NOW)),
            Rejected::BadSignature
        );
        let future = ev(
            &k,
            Kind::TextNote,
            "later",
            vec![],
            NOW + FUTURE_SECS + 1,
            0,
        );
        assert_eq!(rejected(put(&mut s, &future)), Rejected::InFuture);

        let n: i64 = s
            .conn
            .query_row("SELECT count(*) FROM event", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0);
        assert!(matches!(put(&mut s, &good), Ok(Ingested::Stored(_))));
    }

    #[test]
    fn duplicates_record_where_they_were_seen() {
        let (_d, mut s) = store();
        let e = ev(&Keys::generate(), Kind::TextNote, "hi", vec![], NOW, 0);
        assert!(matches!(
            ingest(&mut s, &e.as_json(), Some(1), NOW),
            Ok(Ingested::Stored(_))
        ));
        assert_eq!(
            ingest(&mut s, &e.as_json(), Some(2), NOW).unwrap(),
            Ingested::Duplicate
        );
        assert_eq!(
            ingest(&mut s, &e.as_json(), Some(2), NOW).unwrap(),
            Ingested::Duplicate
        );
        let relays: Vec<i64> = s
            .conn
            .prepare("SELECT relay_id FROM seen_on ORDER BY relay_id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(relays, vec![1, 2]);
    }

    #[test]
    fn profiles_replace_and_keep_only_name_and_about() {
        let (_d, mut s) = store();
        let k = Keys::generate();
        let content = r#"{"name":"ann","about":"hi","picture":"http://x/y.png","nip05":"a@b"}"#;
        let old = ev(&k, Kind::Metadata, content, vec![], NOW - 10, 0);
        let new = ev(&k, Kind::Metadata, r#"{"name":"ann2"}"#, vec![], NOW, 0);
        put(&mut s, &old).unwrap();
        put(&mut s, &new).unwrap();
        assert_eq!(put(&mut s, &old).unwrap(), Ingested::Superseded);
        let row: (Option<String>, Option<String>) = s
            .conn
            .query_row("SELECT name, about FROM profile", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!(row, (Some("ann2".into()), None));
        let cols: i64 = s
            .conn
            .query_row(
                "SELECT count(*) FROM pragma_table_info('profile')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(cols, 5); // pubkey, event_rowid, name, about, updated_at: nothing else is kept
    }

    #[test]
    fn deletion_removes_and_blocks_reinsert() {
        let (_d, mut s) = store();
        let k = Keys::generate();
        let note = ev(&k, Kind::TextNote, "oops", vec![], NOW - 5, 0);
        put(&mut s, &note).unwrap();
        let del = ev(
            &k,
            Kind::EventDeletion,
            "",
            vec![Tag::event(note.id)],
            NOW,
            0,
        );
        put(&mut s, &del).unwrap();
        assert!(!stored(&s, &note.id));
        assert_eq!(put(&mut s, &note).unwrap(), Ingested::Deleted);
        // Someone else cannot delete it.
        let note2 = ev(&k, Kind::TextNote, "mine", vec![], NOW, 0);
        put(&mut s, &note2).unwrap();
        let foreign = ev(
            &Keys::generate(),
            Kind::EventDeletion,
            "",
            vec![Tag::event(note2.id)],
            NOW,
            0,
        );
        put(&mut s, &foreign).unwrap();
        assert!(stored(&s, &note2.id));
    }

    #[test]
    fn replies_and_likes_are_counted() {
        let (_d, mut s) = store();
        let (a, b, c) = (Keys::generate(), Keys::generate(), Keys::generate());
        let root = ev(&a, Kind::TextNote, "root", vec![], NOW - 100, 0);
        put(&mut s, &root).unwrap();
        let e = |id: EventId, m: &str| Tag::parse(["e", &id.to_hex(), "", m]).unwrap();
        let reply = ev(
            &b,
            Kind::TextNote,
            "re",
            vec![e(root.id, "root")],
            NOW - 50,
            LOCAL_MIN_POW,
        );
        let nested = ev(
            &c,
            Kind::TextNote,
            "re re",
            vec![e(root.id, "root"), e(reply.id, "reply")],
            NOW - 40,
            LOCAL_MIN_POW,
        );
        let cheap = ev(
            &c,
            Kind::TextNote,
            "spam",
            vec![e(root.id, "root")],
            NOW - 30,
            0,
        );
        for x in [&reply, &nested, &cheap] {
            put(&mut s, x).unwrap();
        }
        assert_eq!(stats(&s, &root.id), (1, 0)); // the cheap reply is stored, not counted
        assert_eq!(stats(&s, &reply.id), (1, 0));
        assert!(stored(&s, &cheap.id));

        let like = |k: &Keys, content: &str, at: u64, bits: u8| {
            ev(
                k,
                Kind::Reaction,
                content,
                vec![Tag::event(root.id), Tag::public_key(a.public_key())],
                at,
                bits,
            )
        };
        let b1 = like(&b, "+", NOW - 20, LOCAL_MIN_POW);
        let b2 = like(&b, "", NOW - 19, LOCAL_MIN_POW); // same author again: counted once
        let c1 = like(&c, "+", NOW - 18, LOCAL_MIN_POW);
        let c_down = like(&c, "-", NOW - 17, LOCAL_MIN_POW);
        let a_cheap = like(&a, "+", NOW - 16, 0);
        for x in [&b1, &b2, &c1, &c_down, &a_cheap] {
            put(&mut s, x).unwrap();
        }
        assert_eq!(stats(&s, &root.id), (1, 2));

        // Unlike: c deletes its like.
        let unlike = ev(&c, Kind::EventDeletion, "", vec![Tag::event(c1.id)], NOW, 0);
        match put(&mut s, &unlike).unwrap() {
            Ingested::Stored(change) => assert_eq!(change.stats, vec![root.id]),
            other => panic!("{other:?}"),
        }
        assert_eq!(stats(&s, &root.id), (1, 1));
        // A like that arrives before its target is counted too.
        let ghost = EventId::from_byte_array([0; 32]);
        put(
            &mut s,
            &ev(
                &b,
                Kind::Reaction,
                "+",
                vec![Tag::event(ghost)],
                NOW,
                LOCAL_MIN_POW,
            ),
        )
        .unwrap();
        assert_eq!(stats(&s, &ghost), (0, 1));
    }

    #[test]
    fn prune_drops_old_events_by_others_only() {
        let (_d, mut s) = store();
        let me = s.identity_create(None, 1).unwrap();
        let mine = Keys::new(s.identity_secret(me.id).unwrap());
        let other = Keys::generate();
        let old = NOW - 100 * 86_400;
        let note = |k: &Keys, at| ev(k, Kind::TextNote, "n", vec![], at, LOCAL_MIN_POW);
        let (their_old, their_new, my_old) =
            (note(&other, old), note(&other, NOW), note(&mine, old));
        let like = ev(
            &other,
            Kind::Reaction,
            "+",
            vec![Tag::event(their_old.id)],
            old,
            LOCAL_MIN_POW,
        );
        let profile = ev(
            &other,
            Kind::Metadata,
            "{\"name\":\"x\"}",
            vec![],
            old,
            LOCAL_MIN_POW,
        );
        let reply = ev(
            &other,
            Kind::TextNote,
            "r",
            vec![Tag::parse(["e", &my_old.id.to_hex(), "", "root"]).unwrap()],
            old,
            LOCAL_MIN_POW,
        );
        let liked = ev(
            &other,
            Kind::Reaction,
            "+",
            vec![Tag::event(my_old.id)],
            old,
            LOCAL_MIN_POW,
        );
        for e in [
            &their_old, &their_new, &my_old, &like, &profile, &reply, &liked,
        ] {
            put(&mut s, e).unwrap();
        }
        assert_eq!(stats(&s, &their_old.id), (0, 1));

        assert_eq!(s.prune(NOW - 90 * 86_400).unwrap(), 2);
        assert!(!stored(&s, &their_old.id) && !stored(&s, &like.id));
        assert_eq!(stats(&s, &their_old.id), (0, 0), "its count went with it");
        assert!(stored(&s, &their_new.id) && stored(&s, &my_old.id) && stored(&s, &profile.id));
        // Replies and likes to our own notes stay, with their counts.
        assert!(stored(&s, &reply.id) && stored(&s, &liked.id));
        assert_eq!(stats(&s, &my_old.id), (1, 1));
        let orphans: i64 = s
            .conn
            .query_row(
                "SELECT count(*) FROM tag WHERE event_rowid NOT IN (SELECT rowid FROM event)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(orphans, 0);
    }
}
