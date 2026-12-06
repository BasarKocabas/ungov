//! An index over live subscriptions (guide 13, phase 9 task 3), so a newly accepted event is
//! matched only against filters that could match it, not every filter of every connection.
//!
//! Each filter is filed under its most selective constraint: its `ids`, else its `authors`,
//! else the values of its tag letter with the fewest values, else its `kinds`, else a list of
//! broad filters. An event looks up its ID, author, single-letter tags, kind and the broad list,
//! and each candidate is confirmed with `Filter::match_event`, so what matches is exactly what a
//! scan of every filter would match.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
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

/// A subscription's filters, shared by the session and the index.
pub type Filters = Arc<[Filter]>;

/// A live event, its size as received, and the connection's subscriptions it matched.
#[derive(Debug)]
pub struct Live {
    pub event: Arc<Event>,
    pub bytes: usize,
    pub subs: Vec<Arc<str>>,
}

/// What a connection holds of the index: its number, its inbox, the bytes of events waiting
/// in it, and a flag set when an event was dropped because the inbox was full by count or by
/// bytes (the connection must then close as too slow).
pub struct Inbox {
    pub conn: ConnId,
    pub rx: mpsc::Receiver<Live>,
    pub bytes: Arc<AtomicUsize>,
    pub lagged: Arc<AtomicBool>,
}

impl Inbox {
    /// Take the next live event, giving its bytes back to the budget.
    pub async fn recv(&mut self) -> Option<Live> {
        let live = self.rx.recv().await?;
        self.bytes.fetch_sub(live.bytes, Ordering::Relaxed);
        Some(live)
    }
}

/// Values a filter holds: IDs, authors, kinds and tag values (each costs memory and, filed
/// in the index, an entry). Bounded per connection by `limits.max_live_values`.
pub fn values(f: &Filter) -> usize {
    f.ids.as_ref().map_or(0, |s| s.len())
        + f.authors.as_ref().map_or(0, |s| s.len())
        + f.kinds.as_ref().map_or(0, |s| s.len())
        + f.generic_tags.values().map(|v| v.len()).sum::<usize>()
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
    bytes: Arc<AtomicUsize>,
    /// Most bytes of events the inbox may hold.
    budget: usize,
    lagged: Arc<AtomicBool>,
    subs: HashMap<Arc<str>, Filters>,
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

    /// Add a connection with an inbox of at most [`INBOX`] events and `budget` bytes of them
    /// (one event is always let in, however large).
    pub fn open(&self, budget: usize) -> Inbox {
        let conn = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(INBOX);
        let bytes = Arc::new(AtomicUsize::new(0));
        let lagged = Arc::new(AtomicBool::new(false));
        self.write().conns.insert(
            conn,
            Conn {
                tx,
                bytes: bytes.clone(),
                budget,
                lagged: lagged.clone(),
                subs: HashMap::new(),
            },
        );
        Inbox {
            conn,
            rx,
            bytes,
            lagged,
        }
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
    pub fn register(&self, conn: ConnId, sub: &str, filters: Filters) {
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

    /// Hand `event` (`bytes` as received) to every connection with a matching subscription,
    /// without waiting. A connection whose inbox is full, by count or by bytes, is flagged as
    /// lagging and loses the event.
    pub fn publish(&self, event: Arc<Event>, bytes: usize) {
        let matched = self.matches(&event);
        if matched.is_empty() {
            return;
        }
        let g = self.read();
        for (conn, subs) in matched {
            let Some(c) = g.conns.get(&conn) else {
                continue;
            };
            let held = c.bytes.fetch_add(bytes, Ordering::Relaxed);
            let live = Live {
                event: event.clone(),
                bytes,
                subs,
            };
            if held > 0 && held + bytes > c.budget {
                c.bytes.fetch_sub(bytes, Ordering::Relaxed);
                c.lagged.store(true, Ordering::Relaxed);
            } else if c.tx.try_send(live).is_err() {
                // Full by count (or the session is gone, which changes nothing).
                c.bytes.fetch_sub(bytes, Ordering::Relaxed);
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
        let a = idx.open(1 << 20);
        let b = idx.open(1 << 20);
        let k = Keys::generate();
        idx.register(a.conn, "s1", vec![Filter::new().kind(Kind::from(1))].into());
        idx.register(
            b.conn,
            "s2",
            vec![Filter::new().author(k.public_key())].into(),
        );
        assert_eq!(idx.len(), 2);
        let e = ev(&k, 1, vec![]);
        let m = idx.matches(&e);
        assert_eq!(m.len(), 2);
        idx.register(a.conn, "s1", vec![Filter::new().kind(Kind::from(7))].into());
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
        let a = idx.open(usize::MAX);
        idx.register(a.conn, "s", vec![Filter::new()].into());
        let k = Keys::generate();
        let e = Arc::new(ev(&k, 1, vec![]));
        for _ in 0..INBOX {
            idx.publish(e.clone(), 1);
        }
        assert!(!a.lagged.load(Ordering::Relaxed));
        idx.publish(e, 1);
        assert!(a.lagged.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn an_inbox_over_its_bytes_flags_the_connection() {
        let idx = LiveIndex::new();
        let mut a = idx.open(100);
        idx.register(a.conn, "s", vec![Filter::new()].into());
        let e = Arc::new(ev(&Keys::generate(), 1, vec![]));
        // One event always fits, however large.
        idx.publish(e.clone(), 500);
        assert!(!a.lagged.load(Ordering::Relaxed));
        // Taken: its bytes are given back.
        assert_eq!(a.recv().await.unwrap().bytes, 500);
        assert_eq!(a.bytes.load(Ordering::Relaxed), 0);
        idx.publish(e.clone(), 60);
        idx.publish(e, 60);
        assert!(a.lagged.load(Ordering::Relaxed));
        assert_eq!(a.bytes.load(Ordering::Relaxed), 60);
    }
}
