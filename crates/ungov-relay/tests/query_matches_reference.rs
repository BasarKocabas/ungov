//! Phase 1 acceptance: for random events and filters, the SQL query path returns
//! exactly what an in-memory reference matcher (`nostr::Filter::match_event`) returns.

use std::collections::BTreeSet;

use nostr::event::{Event, EventBuilder, FinalizeEvent, Kind, Tag};
use nostr::filter::{Filter, MatchEventOptions, SingleLetterTag};
use nostr::key::{Keys, SecretKey};
use nostr::types::Timestamp;
use proptest::prelude::*;
use ungov_relay::store;

const KINDS: [u16; 3] = [1, 7, 1111];
const LETTERS: [char; 3] = ['e', 'p', 't'];
const VALUES: [&str; 3] = ["a", "b", "c"];
const NOW: u64 = 1_000;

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
    expires: Option<u64>,
}

fn event_spec() -> impl Strategy<Value = EventSpec> {
    (
        0..3usize,
        0..KINDS.len(),
        0..20u64,
        prop::collection::vec((0..LETTERS.len(), 0..VALUES.len()), 0..4),
        prop::option::weighted(0.2, 990..1010u64),
    )
        .prop_map(|(author, kind, at, tags, expires)| EventSpec {
            author,
            kind,
            at,
            tags,
            expires,
        })
}

fn build(spec: &EventSpec, nonce: usize) -> Event {
    let mut tags: Vec<Tag> = spec
        .tags
        .iter()
        .map(|&(l, v)| Tag::custom(LETTERS[l].to_string(), [VALUES[v]]))
        .collect();
    if let Some(exp) = spec.expires {
        tags.push(Tag::expiration(Timestamp::from_secs(exp)));
    }
    // `nonce` keeps otherwise identical specs distinct.
    EventBuilder::new(Kind::from_u16(KINDS[spec.kind]), nonce.to_string())
        .tags(tags)
        .custom_created_at(Timestamp::from_secs(spec.at))
        .finalize(&keys(spec.author))
        .unwrap()
}

#[derive(Debug, Clone)]
struct FilterSpec {
    ids: Option<Vec<usize>>,
    authors: Option<Vec<usize>>,
    kinds: Option<Vec<usize>>,
    tags: Vec<(usize, Vec<usize>)>,
    since: Option<u64>,
    until: Option<u64>,
    limit: Option<usize>,
}

fn filter_spec() -> impl Strategy<Value = FilterSpec> {
    let idx = |n| prop::option::of(prop::collection::vec(0..n, 0..3));
    (
        idx(40usize),
        idx(3usize),
        idx(KINDS.len()),
        prop::collection::vec(
            (
                0..LETTERS.len(),
                prop::collection::vec(0..VALUES.len(), 0..3),
            ),
            0..2,
        ),
        prop::option::of(0..20u64),
        prop::option::of(0..20u64),
        prop::option::of(0..10usize),
    )
        .prop_map(
            |(ids, authors, kinds, tags, since, until, limit)| FilterSpec {
                ids,
                authors,
                kinds,
                tags,
                since,
                until,
                limit,
            },
        )
}

fn build_filter(spec: &FilterSpec, events: &[Event]) -> Filter {
    let mut f = Filter::new();
    if let Some(ids) = &spec.ids {
        f.ids = Some(
            ids.iter()
                .filter_map(|&i| events.get(i).map(|e| e.id))
                .collect(),
        );
    }
    if let Some(a) = &spec.authors {
        f.authors = Some(a.iter().map(|&i| keys(i).public_key()).collect());
    }
    if let Some(k) = &spec.kinds {
        f.kinds = Some(k.iter().map(|&i| Kind::from_u16(KINDS[i])).collect());
    }
    for (l, vals) in &spec.tags {
        let letter = SingleLetterTag::from_char(LETTERS[*l]).unwrap();
        f.generic_tags
            .entry(letter)
            .or_default()
            .extend(vals.iter().map(|&v| VALUES[v].to_string()));
    }
    f.since = spec.since.map(Timestamp::from_secs);
    f.until = spec.until.map(Timestamp::from_secs);
    f.limit = spec.limit;
    f
}

fn reference(events: &[Event], filters: &[Filter]) -> Vec<nostr::event::EventId> {
    let now = Timestamp::from_secs(NOW);
    let mut out = BTreeSet::new();
    for f in filters {
        let mut hits: Vec<&Event> = events
            .iter()
            .filter(|e| {
                // NIP-40: "at which the message SHOULD be considered expired", so `<=`.
                // nostr's `is_expired_at` uses `<`; the relay is the stricter of the two.
                !e.tags.expiration().is_some_and(|t| t <= now)
                    && f.match_event(e, MatchEventOptions::new())
            })
            .collect();
        hits.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(a.id.cmp(&b.id)));
        out.extend(
            hits.into_iter()
                .take(f.limit.unwrap_or(usize::MAX))
                .map(|e| (e.created_at, e.id)),
        );
    }
    let mut out: Vec<_> = out.into_iter().collect();
    out.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    out.into_iter().map(|(_, id)| id).collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn sql_matches_reference(
        specs in prop::collection::vec(event_spec(), 0..40),
        fspecs in prop::collection::vec(filter_spec(), 1..4),
    ) {
        let events: Vec<Event> = specs.iter().enumerate().map(|(i, s)| build(s, i)).collect();
        let dir = tempfile::tempdir().unwrap();
        let mut db = store::open(&dir.path().join("relay.db")).unwrap();
        let tx = db.transaction().unwrap();
        for e in &events {
            prop_assert_eq!(store::insert(&tx, e).unwrap(), store::Inserted::Stored);
        }
        tx.commit().unwrap();

        let filters: Vec<Filter> = fspecs.iter().map(|s| build_filter(s, &events)).collect();
        let got: Vec<_> = store::query(&db, &filters, Timestamp::from_secs(NOW))
            .unwrap()
            .into_iter()
            .map(|e| e.id)
            .collect();
        prop_assert_eq!(got, reference(&events, &filters));
    }
}
