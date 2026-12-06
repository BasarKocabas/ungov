//! An index over live subscriptions (guide 13, phase 9 task 3), so a newly accepted event is
//! matched only against filters that could match it, not every filter of every connection.
//!
//! Each filter is filed under its most selective constraint: its `ids`, else its `authors`,
//! else the values of its tag letter with the fewest values, else its `kinds`, else a list of
//! broad filters. An event looks up its ID, author, single-letter tags, kind and the broad list,
//! and each candidate is confirmed with `Filter::match_event`, so what matches is exactly what a
//! scan of every filter would match.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use nostr::event::{Event, EventId, Kind};
use nostr::filter::{Filter, MatchEventOptions, SingleLetterTag};
use nostr::key::PublicKey;
use tokio::sync::mpsc;

/// Live events one connection may have waiting before it counts as too slow (the size the
/// relay-wide broadcast had before the index).
pub const INBOX: usize = 1024;

/// A connection's number in the index.
pub type ConnId = u64;

/// A live event and the connection's subscriptions it matched.
#[derive(Debug)]
pub struct Live {
    pub event: Arc<Event>,
    pub subs: Vec<Arc<str>>,
}

/// What a connection holds of the index: its number, its inbox, and a flag set when the inbox
/// was full and an event was dropped (the connection must then close as too slow).
pub struct Inbox {
    pub conn: ConnId,
    pub rx: mpsc::Receiver<Live>,
    pub lagged: Arc<AtomicBool>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum Key {
    Id(EventId),
    Author(PublicKey),
    Tag(SingleLetterTag, String),
    Kind(Kind),
    Broad,
}

/// One filter of one subscription.
#[derive(Clone, PartialEq, Eq, Hash)]
struct Slot {
    conn: ConnId,
    sub: Arc<str>,
    filter: usize,
}

struct Conn {
    tx: mpsc::Sender<Live>,
    lagged: Arc<AtomicBool>,
    subs: HashMap<Arc<str>, Vec<Filter>>,
}

#[derive(Default)]
struct Inner {
    conns: HashMap<ConnId, Conn>,
    keys: HashMap<Key, HashSet<Slot>>,
    /// Subscriptions registered, across all connections.
    subs: usize,
}

#[derive(Default)]
pub struct LiveIndex {
    inner: RwLock<Inner>,
    next: AtomicU64,
}

/// Where a filter is filed, or `None` if it matches nothing (a tag constraint with no values,
/// which `match_event` never satisfies). An empty `ids`, `authors` or `kinds` set is no
/// constraint, as `match_event` reads it.
fn keys(f: &Filter) -> Option<Vec<Key>> {
    if f.generic_tags.values().any(|v| v.is_empty()) {
        return None;
    }
    if let Some(ids) = f.ids.as_ref().filter(|s| !s.is_empty()) {
        return Some(ids.iter().map(|id| Key::Id(*id)).collect());
    }
    if let Some(a) = f.authors.as_ref().filter(|s| !s.is_empty()) {
        return Some(a.iter().map(|pk| Key::Author(*pk)).collect());
    }
    if let Some((letter, values)) = f.generic_tags.iter().min_by_key(|(_, v)| v.len()) {
        return Some(
            values
                .iter()
                .map(|v| Key::Tag(*letter, v.clone()))
                .collect(),
        );
    }
    if let Some(k) = f.kinds.as_ref().filter(|s| !s.is_empty()) {
        return Some(k.iter().map(|k| Key::Kind(*k)).collect());
    }
    Some(vec![Key::Broad])
}

/// The keys an event is looked up under.
fn event_keys(e: &Event) -> Vec<Key> {
    let mut out = vec![
        Key::Id(e.id),
        Key::Author(e.pubkey),
        Key::Kind(e.kind),
        Key::Broad,
    ];
    let mut seen = HashSet::new();
    for t in e.tags.iter() {
        if let (Some(letter), Some(v)) = (t.single_letter_tag(), t.content())
            && seen.insert((letter, v))
        {
            out.push(Key::Tag(letter, v.to_owned()));
        }
    }
    out
}

impl Inner {
    fn file(&mut self, conn: ConnId, sub: &Arc<str>, filters: &[Filter]) {
        for (i, f) in filters.iter().enumerate() {
            for k in keys(f).unwrap_or_default() {
                self.keys.entry(k).or_default().insert(Slot {
                    conn,
                    sub: sub.clone(),
                    filter: i,
                });
            }
        }
    }

    fn unfile(&mut self, conn: ConnId, sub: &Arc<str>, filters: &[Filter]) {
        for (i, f) in filters.iter().enumerate() {
            for k in keys(f).unwrap_or_default() {
                let slot = Slot {
                    conn,
                    sub: sub.clone(),
                    filter: i,
                };
                if let Some(set) = self.keys.get_mut(&k) {
                    set.remove(&slot);
                    if set.is_empty() {
                        self.keys.remove(&k);
                    }
                }
            }
        }
    }

    fn remove(&mut self, conn: ConnId, sub: &str) {
        let Some(c) = self.conns.get_mut(&conn) else {
            return;
        };
        let Some((sub, filters)) = c.subs.remove_entry(sub) else {
            return;
        };
        self.subs -= 1;
        self.unfile(conn, &sub, &filters);
    }
}

impl LiveIndex {
    pub fn new() -> Self {
        Self::default()
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Inner> {
        self.inner.read().unwrap_or_else(|e| e.into_inner())
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, Inner> {
        self.inner.write().unwrap_or_else(|e| e.into_inner())
    }

    /// Add a connection with an inbox of [`INBOX`] events.
    pub fn open(&self) -> Inbox {
        let conn = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(INBOX);
        let lagged = Arc::new(AtomicBool::new(false));
        self.write().conns.insert(
            conn,
            Conn {
                tx,
                lagged: lagged.clone(),
                subs: HashMap::new(),
            },
        );
        Inbox { conn, rx, lagged }
    }

    /// Remove a connection and all its subscriptions.
    pub fn close(&self, conn: ConnId) {
        let mut g = self.write();
        let Some(c) = g.conns.remove(&conn) else {
            return;
        };
        g.subs -= c.subs.len();
        for (sub, filters) in &c.subs {
            g.unfile(conn, sub, filters);
        }
    }

    /// Set a subscription's filters, replacing any it had.
    pub fn register(&self, conn: ConnId, sub: &str, filters: Vec<Filter>) {
        let mut g = self.write();
        g.remove(conn, sub);
        if !g.conns.contains_key(&conn) {
            return;
        }
        let sub: Arc<str> = Arc::from(sub);
        g.file(conn, &sub, &filters);
        g.subs += 1;
        if let Some(c) = g.conns.get_mut(&conn) {
            c.subs.insert(sub, filters);
        }
    }

    /// Remove one subscription.
    pub fn unregister(&self, conn: ConnId, sub: &str) {
        self.write().remove(conn, sub);
    }

    /// Subscriptions registered, across all connections.
    pub fn len(&self) -> usize {
        self.read().subs
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The subscriptions `event` matches, per connection (order unspecified).
    pub fn matches(&self, event: &Event) -> HashMap<ConnId, Vec<Arc<str>>> {
        let g = self.read();
        // Subscriptions already matched, and filters already found not to match (a filter is
        // filed under several keys an event may share, such as two of its tags).
        let mut tried: HashSet<(ConnId, &Arc<str>)> = HashSet::new();
        let mut failed: HashSet<&Slot> = HashSet::new();
        let mut out: HashMap<ConnId, Vec<Arc<str>>> = HashMap::new();
        for k in event_keys(event) {
            let Some(slots) = g.keys.get(&k) else {
                continue;
            };
            for s in slots {
                if tried.contains(&(s.conn, &s.sub)) || failed.contains(s) {
                    continue;
                }
                let hit = g
                    .conns
                    .get(&s.conn)
                    .and_then(|c| c.subs.get(&s.sub))
                    .and_then(|fs| fs.get(s.filter))
                    .is_some_and(|f| f.match_event(event, MatchEventOptions::new()));
                if hit {
                    tried.insert((s.conn, &s.sub));
                    out.entry(s.conn).or_default().push(s.sub.clone());
                } else {
                    failed.insert(s);
                }
            }
        }
        out
    }

    /// Hand `event` to every connection with a matching subscription, without waiting. A
    /// connection whose inbox is full is flagged as lagging and loses the event.
    pub fn publish(&self, event: Arc<Event>) {
        let matched = self.matches(&event);
        if matched.is_empty() {
            return;
        }
        let g = self.read();
        for (conn, subs) in matched {
            let Some(c) = g.conns.get(&conn) else {
                continue;
            };
            let live = Live {
                event: event.clone(),
                subs,
            };
            if let Err(mpsc::error::TrySendError::Full(_)) = c.tx.try_send(live) {
                c.lagged.store(true, Ordering::Relaxed);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr::event::{EventBuilder, FinalizeEvent, Tag};
    use nostr::key::Keys;

    fn ev(keys: &Keys, kind: u16, tags: Vec<Tag>) -> Event {
        EventBuilder::new(Kind::from(kind), "x")
            .tags(tags)
            .finalize(keys)
            .expect("sign")
    }

    #[test]
    fn files_by_the_most_selective_constraint() {
        let k = Keys::generate();
        let f = Filter::new().author(k.public_key()).kind(Kind::from(1));
        assert!(matches!(keys(&f).unwrap()[..], [Key::Author(_)]));
        let f = Filter::new().kinds([Kind::from(1), Kind::from(7)]);
        assert_eq!(keys(&f).unwrap().len(), 2);
        assert!(matches!(keys(&Filter::new()).unwrap()[..], [Key::Broad]));
        let p = SingleLetterTag::from_char('p').unwrap();
        let f = Filter::new().custom_tags(p, Vec::<String>::new());
        assert!(keys(&f).is_none());
    }

    #[test]
    fn registers_matches_and_cleans_up() {
        let idx = LiveIndex::new();
        let a = idx.open();
        let b = idx.open();
        let k = Keys::generate();
        idx.register(a.conn, "s1", vec![Filter::new().kind(Kind::from(1))]);
        idx.register(b.conn, "s2", vec![Filter::new().author(k.public_key())]);
        assert_eq!(idx.len(), 2);
        let e = ev(&k, 1, vec![]);
        let m = idx.matches(&e);
        assert_eq!(m.len(), 2);
        idx.register(a.conn, "s1", vec![Filter::new().kind(Kind::from(7))]);
        assert_eq!(idx.len(), 2);
        assert_eq!(idx.matches(&e).len(), 1);
        idx.unregister(b.conn, "s2");
        assert!(idx.matches(&e).is_empty());
        idx.close(a.conn);
        assert!(idx.is_empty());
        assert!(idx.read().keys.is_empty());
    }

    #[test]
    fn a_full_inbox_flags_the_connection() {
        let idx = LiveIndex::new();
        let a = idx.open();
        idx.register(a.conn, "s", vec![Filter::new()]);
        let k = Keys::generate();
        let e = Arc::new(ev(&k, 1, vec![]));
        for _ in 0..INBOX {
            idx.publish(e.clone());
        }
        assert!(!a.lagged.load(Ordering::Relaxed));
        idx.publish(e);
        assert!(a.lagged.load(Ordering::Relaxed));
    }
}
