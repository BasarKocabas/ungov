//! Phase 9 task 3: for random live subscriptions and events, the live index matches exactly
//! the subscriptions a scan of every filter with `Filter::match_event` matches, also after
//! subscriptions are replaced, closed and connections dropped.

use std::collections::{BTreeSet, HashMap};

use nostr::event::{Event, EventBuilder, EventId, FinalizeEvent, Kind, Tag};
use nostr::filter::{Filter, MatchEventOptions, SingleLetterTag};
use nostr::key::{Keys, SecretKey};
use nostr::types::Timestamp;
use proptest::prelude::*;
use ungov_relay::live::{ConnId, LiveIndex};

const KINDS: [u16; 3] = [1, 7, 1111];
const LETTERS: [char; 3] = ['e', 'p', 't'];
const VALUES: [&str; 3] = ["a", "b", "c"];

fn keys(i: usize) -> Keys {
    let mut sk = [0u8; 32];
    sk[31] = i as u8 + 1;
    Keys::new(SecretKey::from_slice(&sk).unwrap())
}

#[derive(Debug, Clone)]
struct EventSpec {
    author: usize,
    kind: usize,
    at: u64,
    tags: Vec<(usize, usize)>,
}

fn event_spec() -> impl Strategy<Value = EventSpec> {
    (
        0..3usize,
        0..KINDS.len(),
        0..20u64,
        prop::collection::vec((0..LETTERS.len(), 0..VALUES.len()), 0..4),
    )
        .prop_map(|(author, kind, at, tags)| EventSpec {
            author,
            kind,
            at,
            tags,
        })
}

fn build(spec: &EventSpec, nonce: usize) -> Event {
    let tags: Vec<Tag> = spec
        .tags
        .iter()
        .map(|&(l, v)| Tag::custom(LETTERS[l].to_string(), [VALUES[v]]))
        .collect();
    EventBuilder::new(Kind::from_u16(KINDS[spec.kind]), nonce.to_string())
        .tags(tags)
        .custom_created_at(Timestamp::from_secs(spec.at))
        .finalize(&keys(spec.author))
        .unwrap()
}

/// Empty sets are generated on purpose: `match_event` reads an empty `ids`, `authors` or
/// `kinds` as no constraint and an empty tag-value set as matching nothing.
#[derive(Debug, Clone)]
struct FilterSpec {
    /// Indices into the events; one past the end is an ID no event has.
    ids: Option<Vec<usize>>,
    authors: Option<Vec<usize>>,
    kinds: Option<Vec<usize>>,
    tags: Vec<(usize, Vec<usize>)>,
    since: Option<u64>,
    until: Option<u64>,
}

fn filter_spec() -> impl Strategy<Value = FilterSpec> {
    let idx = |n| prop::option::weighted(0.3, prop::collection::vec(0..n, 0..3));
    (
        idx(9),
        idx(3),
        idx(KINDS.len()),
        prop::collection::vec(
            (
                0..LETTERS.len(),
                prop::collection::vec(0..VALUES.len(), 0..3),
            ),
            0..3,
        ),
        prop::option::weighted(0.2, 0..20u64),
        prop::option::weighted(0.2, 0..20u64),
    )
        .prop_map(|(ids, authors, kinds, tags, since, until)| FilterSpec {
            ids,
            authors,
            kinds,
            tags,
            since,
            until,
        })
}

fn to_filter(spec: &FilterSpec, events: &[Event]) -> Filter {
    let mut f = Filter::new();
    if let Some(ids) = &spec.ids {
        let missing = EventId::from_byte_array([0; 32]);
        f.ids = Some(
            ids.iter()
                .map(|&i| events.get(i).map_or(missing, |e| e.id))
                .collect(),
        );
    }
    if let Some(a) = &spec.authors {
        f.authors = Some(a.iter().map(|&i| keys(i).public_key()).collect());
    }
    if let Some(k) = &spec.kinds {
        f.kinds = Some(k.iter().map(|&i| Kind::from_u16(KINDS[i])).collect());
    }
    for (l, vs) in &spec.tags {
        let letter = SingleLetterTag::from_char(LETTERS[*l]).unwrap();
        let set: BTreeSet<String> = vs.iter().map(|&v| VALUES[v].to_string()).collect();
        f.generic_tags.insert(letter, set);
    }
    if let Some(s) = spec.since {
        f.since = Some(Timestamp::from_secs(s));
    }
    if let Some(u) = spec.until {
        f.until = Some(Timestamp::from_secs(u));
    }
    f
}

/// (connection, subscription) pairs, sorted.
type Matched = BTreeSet<(ConnId, String)>;

fn indexed(idx: &LiveIndex, e: &Event) -> Matched {
    idx.matches(e)
        .into_iter()
        .flat_map(|(c, subs)| subs.into_iter().map(move |s| (c, s.to_string())))
        .collect()
}

fn scanned(model: &HashMap<(ConnId, String), Vec<Filter>>, e: &Event) -> Matched {
    model
        .iter()
        .filter(|(_, fs)| {
            fs.iter()
                .any(|f| f.match_event(e, MatchEventOptions::new()))
        })
        .map(|(k, _)| k.clone())
        .collect()
}

#[derive(Debug, Clone)]
enum Op {
    /// Register (or replace) subscription `sub` of connection `conn`.
    Sub {
        conn: usize,
        sub: usize,
        filters: Vec<FilterSpec>,
    },
    Unsub {
        conn: usize,
        sub: usize,
    },
    CloseConn(usize),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        6 => (0..4usize, 0..3usize, prop::collection::vec(filter_spec(), 1..4))
            .prop_map(|(conn, sub, filters)| Op::Sub { conn, sub, filters }),
        1 => (0..4usize, 0..3usize).prop_map(|(conn, sub)| Op::Unsub { conn, sub }),
        1 => (0..4usize).prop_map(Op::CloseConn),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]
    #[test]
    fn index_matches_a_full_scan(
        specs in prop::collection::vec(event_spec(), 1..8),
        ops in prop::collection::vec(op(), 1..16),
    ) {
        let events: Vec<Event> = specs.iter().enumerate().map(|(i, s)| build(s, i)).collect();
        let idx = LiveIndex::new();
        // Connections are reopened under a new number after a close, as a new session would be.
        let mut inboxes: Vec<_> = (0..4).map(|_| idx.open(usize::MAX)).collect();
        let mut model: HashMap<(ConnId, String), Vec<Filter>> = HashMap::new();
        for op in &ops {
            match op {
                Op::Sub { conn, sub, filters } => {
                    let c = inboxes[*conn].conn;
                    let fs: Vec<Filter> = filters.iter().map(|f| to_filter(f, &events)).collect();
                    idx.register(c, &sub.to_string(), fs.clone().into());
                    model.insert((c, sub.to_string()), fs);
                }
                Op::Unsub { conn, sub } => {
                    let c = inboxes[*conn].conn;
                    idx.unregister(c, &sub.to_string());
                    model.remove(&(c, sub.to_string()));
                }
                Op::CloseConn(conn) => {
                    let c = inboxes[*conn].conn;
                    idx.close(c);
                    model.retain(|(mc, _), _| *mc != c);
                    inboxes[*conn] = idx.open(usize::MAX);
                }
            }
            prop_assert_eq!(idx.len(), model.len());
            for e in &events {
                prop_assert_eq!(indexed(&idx, e), scanned(&model, e), "event {:?}", e);
            }
        }
    }
}
