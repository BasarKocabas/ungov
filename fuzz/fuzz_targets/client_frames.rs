//! What a relay sends our client (`ungov_core::sync`). The first input byte picks a mode:
//!
//! - `0`: one text frame through `Incoming::parse`, every element read as a string, and the
//!   `OK` reading for a fixed ID; an accepted `OK` must carry `true`.
//! - `1`: a refusal reason through `parse_pow_refusal`; a value must be a number in the text.
//! - `2`: the client side of NIP-77 over a fixed set of 64 items: the rest split at `0xff`
//!   into `NEG-MSG` payloads (raw bytes, hex-encoded), each through `NegClient::step`.
//! - `3`: the same with the payloads given as text (hex or not).
//! - `4`: events answering a fetch: lines through `fetch::asked` against fixed filters; every
//!   kept event must match one of them.
//! - `5`: kind-445 events through `engine::group_event` for fixed group IDs; a kept event
//!   must be a 445 carrying one of them.
#![no_main]

#[path = "../common/mod.rs"]
mod common;

use libfuzzer_sys::fuzz_target;
use nostr::event::{Event, Kind};
use nostr::filter::{Filter, MatchEventOptions};
use ungov_core::sync::conn::{Incoming, Items, NegClient};
use ungov_core::sync::engine::{group_event, parse_pow_refusal};
use ungov_core::sync::fetch::asked;

const ID: &str = "0000000000000000000000000000000000000000000000000000000000000001";

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn items() -> Items {
    (0..64u8).map(|i| (u64::from(i) * 1000, [i; 32])).collect()
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 6 {
        0 => {
            let text = String::from_utf8_lossy(rest);
            if let Ok(m) = Incoming::parse(&text) {
                for i in 0..m.rest.len().min(8) {
                    let _ = m.str(i);
                }
                if let Some(Ok(())) = m.ok_for(ID) {
                    assert_eq!(m.kind, "OK");
                    assert_eq!(m.rest.get(1).map(|v| v.get()), Some("true"));
                }
            }
        }
        1 => {
            let text = String::from_utf8_lossy(rest);
            if let Some(bits) = parse_pow_refusal(&text) {
                assert!(text.starts_with("pow:"));
                assert!(text.contains(&bits.to_string()));
            }
        }
        2 | 3 => {
            let (mut neg, _first) = NegClient::new(items()).unwrap();
            for p in common::parts(rest, 16) {
                let msg = if mode % 6 == 2 {
                    hex(p)
                } else {
                    String::from_utf8_lossy(p).into_owned()
                };
                match neg.step(&msg) {
                    Ok(Some(next)) => assert!(!next.is_empty()),
                    Ok(None) | Err(_) => break,
                }
            }
            // `have` can only name items we hold.
            let (have, _need) = neg.finish();
            assert!(have.len() <= 64);
        }
        4 => {
            let filters = vec![
                Filter::new().kind(Kind::TextNote).limit(10),
                Filter::new().author(common::keys(1).public_key()),
            ];
            let text = String::from_utf8_lossy(rest);
            let raws: Vec<String> = text.lines().take(64).map(str::to_owned).collect();
            let kept = asked(&filters, raws);
            let notes = kept
                .iter()
                .filter_map(|r| Event::from_json(r).ok())
                .filter(|e| filters[0].match_event(e, MatchEventOptions::new()))
                .count();
            // Each event is kept under the first filter it matches, so the notes are within its limit.
            assert!(notes <= 10, "the limit was not applied");
            for kept in kept {
                let ev = Event::from_json(&kept).expect("kept event parses");
                assert!(
                    filters
                        .iter()
                        .any(|f| f.match_event(&ev, MatchEventOptions::new())),
                    "kept an event no filter asked for"
                );
            }
        }
        _ => {
            let hs = [[1u8; 32], [2u8; 32]];
            let me = common::keys(1).public_key();
            let text = String::from_utf8_lossy(rest);
            for raw in text.lines().take(16) {
                if let Some(ev) = group_event(raw, me, &hs) {
                    assert_eq!(ev.kind, Kind::Custom(445));
                    assert!(ev.pubkey != me && ev.verify().is_ok());
                    let h: Vec<String> = hs.iter().map(|h| hex(h)).collect();
                    assert!(
                        ev.tags
                            .iter()
                            .any(|t| t.as_slice().first().map(String::as_str) == Some("h")
                                && t.as_slice().get(1).is_some_and(|v| h.contains(v))),
                        "kept a 445 of another group"
                    );
                }
            }
        }
    }
});
