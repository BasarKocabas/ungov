//! Phase 1 measurement: inserts per second and query latency at 1 million stored events.
//!
//! The events are synthetic (random IDs, one reused signature): the store does not
//! verify signatures, the acceptance pipeline does, so this measures storage alone.
//! The 1M-event database is built once under the target directory and reused.

use std::path::PathBuf;

use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use nostr::event::{Event, EventId, Kind, Signature, Tag};
use nostr::filter::{Filter, SingleLetterTag};
use nostr::key::PublicKey;
use nostr::types::Timestamp;
use ungov_relay::store;

const N: i64 = 1_000_000;
const AUTHORS: u64 = 1_000;
const NOW: u64 = 1_800_000_000;
const YEAR: u64 = 365 * 86_400;

/// xorshift64*: deterministic data without a `rand` dependency.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn bytes32(&mut self) -> [u8; 32] {
        let mut b = [0u8; 32];
        for c in b.chunks_mut(8) {
            c.copy_from_slice(&self.next().to_le_bytes());
        }
        b
    }
}

fn author(i: u64) -> PublicKey {
    let mut b = [0u8; 32];
    b[..8].copy_from_slice(&(i + 1).to_be_bytes());
    PublicKey::from_byte_array(b)
}

fn event(rng: &mut Rng) -> Event {
    let r = rng.next();
    let kind = match r % 10 {
        0..=6 => 1,
        7 | 8 => 7,
        _ => 1111,
    };
    let mut tags = Vec::new();
    if r.is_multiple_of(3) {
        tags.push(Tag::public_key(author(rng.next() % AUTHORS)));
    }
    if r % 3 == 1 {
        tags.push(Tag::event(EventId::from_byte_array(rng.bytes32())));
    }
    Event::new(
        EventId::from_byte_array(rng.bytes32()),
        author(rng.next() % AUTHORS),
        Timestamp::from_secs(NOW - rng.next() % YEAR),
        Kind::from_u16(kind),
        tags,
        "a benchmark note of ordinary length, about as long as a short post",
        Signature::from_byte_array([7; 64]),
    )
}

fn db() -> (PathBuf, rusqlite::Connection) {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("bench-1m.db");
    let mut conn = store::open(&path).unwrap();
    let have = store::count(&conn).unwrap();
    if have < N {
        eprintln!("building {N}-event database at {} (once)", path.display());
        let mut rng = Rng(0x1234_5678 + have as u64);
        for _ in 0..((N - have) as u64).div_ceil(10_000) {
            let tx = conn.transaction().unwrap();
            for _ in 0..10_000 {
                store::insert(&tx, &event(&mut rng)).unwrap();
            }
            tx.commit().unwrap();
        }
    }
    (path, conn)
}

fn bench(c: &mut Criterion) {
    let (path, mut conn) = db();
    let mut rng = Rng(0xdead_beef ^ store::count(&conn).unwrap() as u64);

    let mut g = c.benchmark_group("insert_at_1m");
    g.throughput(Throughput::Elements(512));
    g.sample_size(20);
    g.bench_function("batch_of_512", |b| {
        b.iter_batched(
            || (0..512).map(|_| event(&mut rng)).collect::<Vec<_>>(),
            |batch| {
                let tx = conn.transaction().unwrap();
                for e in &batch {
                    store::insert(&tx, e).unwrap();
                }
                tx.commit().unwrap();
            },
            BatchSize::SmallInput,
        )
    });
    g.finish();

    let reader = store::open_read_only(&path).unwrap();
    let now = Timestamp::from_secs(NOW + 1);
    let kinds1 = || Filter::new().kind(Kind::TextNote);
    let cases: Vec<(&str, Filter)> = vec![
        ("recent_kind1_limit500", kinds1().limit(500)),
        (
            "one_author_kind1_limit100",
            kinds1().author(author(42)).limit(100),
        ),
        (
            "follows100_kind1_limit500",
            kinds1().authors((0..100).map(|i| author(i * 7))).limit(500),
        ),
        (
            "mentions_p_limit100",
            Filter::new()
                .custom_tag(
                    SingleLetterTag::from_char('p').unwrap(),
                    author(42).to_hex(),
                )
                .limit(100),
        ),
        (
            "ids_10",
            Filter::new().ids((0..10).map(|_| EventId::from_byte_array(rng.bytes32()))),
        ),
    ];
    let mut g = c.benchmark_group("query_at_1m");
    g.sample_size(30);
    for (name, f) in cases {
        let filters = [f];
        g.bench_function(name, |b| {
            b.iter(|| store::query(&reader, &filters, now).unwrap())
        });
    }
    g.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
