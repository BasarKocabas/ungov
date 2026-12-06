//! Phase 9 task 3 measurement: matching one new event against the live subscriptions of a
//! full relay (2000 connections × 20 subscriptions, guide 9.6 limits), with the live index and
//! with the scan of every filter it replaced.
//!
//! The subscriptions imitate our client's: follows (authors × kinds), inbox (`#p` on 1059),
//! groups (`#h` on 445), threads (`#e`), and on one connection in 20 a kinds-only feed.

use criterion::{Criterion, criterion_group, criterion_main};
use nostr::event::{Event, EventBuilder, FinalizeEvent, Kind, Tag};
use nostr::filter::{Filter, MatchEventOptions, SingleLetterTag};
use nostr::key::{Keys, PublicKey};
use ungov_relay::live::LiveIndex;

const CONNS: usize = 2000;
const SUBS: usize = 20;
const AUTHORS: usize = 5000;
const GROUPS: usize = 1000;

/// xorshift64*: deterministic data without a `rand` dependency.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn hex(n: usize) -> String {
    format!("{n:064x}")
}

fn subscriptions(rng: &mut Rng, authors: &[PublicKey]) -> Vec<Vec<Filter>> {
    let h = SingleLetterTag::from_char('h').unwrap();
    let e = SingleLetterTag::from_char('e').unwrap();
    let p = SingleLetterTag::from_char('p').unwrap();
    (0..SUBS)
        .map(|i| match i {
            0 => vec![
                Filter::new()
                    .authors((0..100).map(|_| authors[rng.below(AUTHORS)]))
                    .kinds([Kind::from(1), Kind::from(6), Kind::from(7)]),
            ],
            1 => vec![
                Filter::new()
                    .kind(Kind::GiftWrap)
                    .custom_tag(p, authors[rng.below(AUTHORS)].to_hex()),
            ],
            2 if rng.below(20) == 0 => vec![Filter::new().kind(Kind::from(1))],
            2..=9 => vec![
                Filter::new()
                    .kind(Kind::from(445))
                    .custom_tag(h, hex(rng.below(GROUPS))),
            ],
            _ => vec![
                Filter::new()
                    .kinds([Kind::from(1), Kind::from(7)])
                    .custom_tag(e, hex(rng.below(1_000_000))),
            ],
        })
        .collect()
}

fn bench(c: &mut Criterion) {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let keys: Vec<Keys> = (0..AUTHORS).map(|_| Keys::generate()).collect();
    let authors: Vec<PublicKey> = keys.iter().map(|k| k.public_key()).collect();
    let idx = LiveIndex::new();
    let mut inboxes = Vec::with_capacity(CONNS);
    let mut scan: Vec<Vec<Vec<Filter>>> = Vec::with_capacity(CONNS);
    for _ in 0..CONNS {
        let inbox = idx.open(usize::MAX);
        let subs = subscriptions(&mut rng, &authors);
        for (i, fs) in subs.iter().enumerate() {
            idx.register(inbox.conn, &i.to_string(), fs.clone().into());
        }
        scan.push(subs);
        inboxes.push(inbox);
    }
    // A note replying to a thread and mentioning someone, and a group message.
    let note: Event = EventBuilder::new(Kind::from(1), "hello")
        .tags([
            Tag::parse(["e", &hex(42)]).unwrap(),
            Tag::parse(["p", &authors[7].to_hex()]).unwrap(),
        ])
        .finalize(&keys[rng.below(AUTHORS)])
        .unwrap();
    let group: Event = EventBuilder::new(Kind::from(445), "ciphertext")
        .tags([Tag::parse(["h", &hex(17)]).unwrap()])
        .finalize(&Keys::generate())
        .unwrap();
    for (name, ev) in [("note", &note), ("group", &group)] {
        let by_index: usize = idx.matches(ev).values().map(Vec::len).sum();
        let by_scan: usize = scan
            .iter()
            .flatten()
            .filter(|fs| {
                fs.iter()
                    .any(|f| f.match_event(ev, MatchEventOptions::new()))
            })
            .count();
        assert_eq!(by_index, by_scan, "{name}");
        c.bench_function(&format!("live/{name}/index"), |b| {
            b.iter(|| idx.matches(ev))
        });
        c.bench_function(&format!("live/{name}/scan"), |b| {
            b.iter(|| {
                scan.iter()
                    .map(|subs| {
                        subs.iter()
                            .filter(|fs| {
                                fs.iter()
                                    .any(|f| f.match_event(ev, MatchEventOptions::new()))
                            })
                            .count()
                    })
                    .sum::<usize>()
            })
        });
    }
    drop(inboxes);
}

criterion_group!(benches, bench);
criterion_main!(benches);
