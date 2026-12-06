//! The client's intake of events (`ungov_core::ingest`) into a store in a temporary
//! directory, with one identity (keys 1), one relay and one followed author (keys 2). The
//! first input byte picks a mode:
//!
//! - `0`: lines of raw JSON through `ingest`.
//! - `1`: fuzzer-chosen event fields (`common::Fields`; the kind is taken from the kinds the
//!   client handles when the first kind byte is below `0x80`) signed by keys 1–3, through
//!   `ingest` twice: the second time must not store anything new. Also
//!   `parse_blossom_server_list` (only onion bases) and `pow::committed_target`.
//! - `2`: a DM: a rumor from fuzzed fields by keys 2, sealed and gift-wrapped for the
//!   identity, through `ingest_inbox`.
//! - `3`: a gift wrap for the identity whose sealed content is the fuzzed bytes (seal JSON,
//!   or anything), through `ingest_inbox`.
//! - `4`: a seal by keys 2 whose encrypted rumor is the fuzzed bytes, wrapped for the
//!   identity, through `ingest_inbox`.
#![no_main]

#[path = "../common/mod.rs"]
mod common;

use std::sync::{Mutex, OnceLock};

use libfuzzer_sys::fuzz_target;
use nostr::event::{EventBuilder, FinalizeEvent, Kind, Tag};
use nostr::types::Timestamp;
use secrecy::SecretBox;
use ungov_core::ingest::{Ingested, ingest, ingest_inbox};
use ungov_core::store::Store;

/// Kinds with their own handling in `ingest` (and a few without).
const KINDS: [u16; 14] = [
    0, 1, 3, 5, 6, 7, 20, 1059, 1111, 1984, 4550, 10063, 34550, 30443,
];

struct State {
    store: Mutex<Store>,
    identity: i64,
    relay: i64,
    _dir: tempfile::TempDir,
}

fn state() -> &'static State {
    static S: OnceLock<State> = OnceLock::new();
    S.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(
            &dir.path().join("main.db"),
            &SecretBox::new(Box::new([3; 32])),
        )
        .unwrap();
        let identity = store
            .identity_add(&common::keys(1), Some("fuzz"), common::NOW)
            .unwrap()
            .id;
        let url = format!(
            "ws://{}",
            ungov_proto::OnionV3Addr::from_public_key([5; 32])
        )
        .parse()
        .unwrap();
        let relay = store.relay_add(identity, &url, true, true, true).unwrap();
        store
            .follow_add(identity, &common::keys(2).public_key())
            .unwrap();
        State {
            store: Mutex::new(store),
            identity,
            relay,
            _dir: dir,
        }
    })
}

fn inbox(s: &State, raw: &str) {
    let mut store = s.store.lock().unwrap();
    let _ = ingest_inbox(&mut store, raw, s.identity, s.relay, 0, common::NOW);
}

fn rng() -> impl FnMut() -> u64 {
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let s = state();
    let me = common::keys(1);
    match mode % 5 {
        0 => {
            let text = String::from_utf8_lossy(rest);
            let mut store = s.store.lock().unwrap();
            for raw in text.lines().take(16) {
                let _ = ingest(&mut store, raw, Some(s.relay), common::NOW);
            }
        }
        1 => {
            let mut buf = rest.to_vec();
            if buf.len() >= 2 && buf[0] < 0x80 {
                let k = KINDS[buf[1] as usize % KINDS.len()];
                buf[..2].copy_from_slice(&k.to_be_bytes());
            }
            let Some(f) = common::Fields::parse(&buf) else {
                return;
            };
            let Some(ev) = f.sign(&common::keys(rest[0] % 3 + 1)) else {
                return;
            };
            for base in ungov_proto::media::parse_blossom_server_list(&ev) {
                assert!(base.to_string().contains(".onion"));
            }
            let _ = ungov_proto::pow::committed_target(&ev);
            let raw = ev.as_json();
            let mut store = s.store.lock().unwrap();
            let first = ingest(&mut store, &raw, Some(s.relay), common::NOW);
            let again = ingest(&mut store, &raw, Some(s.relay), common::NOW);
            if let (Ok(Ingested::Stored(_)), Ok(r)) = (&first, &again) {
                assert!(
                    !matches!(r, Ingested::Stored(_)),
                    "the same event was stored twice"
                );
            }
        }
        2 => {
            let Some(f) = common::Fields::parse(rest) else {
                return;
            };
            let sender = common::keys(2);
            let Some(rumor) = f.unsigned(sender.public_key()) else {
                return;
            };
            let Ok(seal) = ungov_core::dm::seal(&sender, &rumor, &me.public_key()) else {
                return;
            };
            let Ok(wrap) =
                ungov_core::dm::gift_wrap(&seal, &me.public_key(), 0, common::NOW, &mut rng())
            else {
                return;
            };
            inbox(s, &wrap.as_json());
        }
        3 | 4 => {
            let one_time = common::keys(9);
            let inner = if mode % 5 == 3 {
                rest.to_vec()
            } else {
                // A seal by keys 2 around fuzzed rumor bytes.
                let sender = common::keys(2);
                let Ok(c) = ungov_core::dm::encrypt(sender.secret_key(), &me.public_key(), rest)
                else {
                    return;
                };
                let Ok(seal) = EventBuilder::new(Kind::Seal, c)
                    .custom_created_at(Timestamp::from_secs(common::NOW - 100))
                    .finalize(&sender)
                else {
                    return;
                };
                seal.as_json().into_bytes()
            };
            let Ok(content) =
                ungov_core::dm::encrypt(one_time.secret_key(), &me.public_key(), &inner)
            else {
                return;
            };
            let Ok(wrap) = EventBuilder::new(Kind::GiftWrap, content)
                .tags([Tag::public_key(me.public_key())])
                .custom_created_at(Timestamp::from_secs(common::NOW - 100))
                .finalize(&one_time)
            else {
                return;
            };
            inbox(s, &wrap.as_json());
        }
        _ => unreachable!(),
    }
});
