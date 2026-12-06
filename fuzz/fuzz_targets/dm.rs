//! Direct messages as a recipient opens them (`ungov_core::dm`). The first input byte picks
//! a mode:
//!
//! - `0`: a NIP-44 payload through `dm::decrypt` (keys 1 receiving from keys 2).
//! - `1`: a rumor from fuzzed fields (mostly kinds 14 and 15) by keys 2, sealed and wrapped for keys 1, through
//!   `dm::open`: an opened message must come from keys 2, name keys 2 as the peer, and carry
//!   the rumor's recomputed ID.
//! - `2`: a wrap for keys 1 whose encrypted content is the fuzzed bytes, through `dm::open`.
//! - `3`: a seal by keys 2 around fuzzed rumor bytes, wrapped for keys 1, through `dm::open`:
//!   anything opened must be from keys 2.
//! - `4`: raw text through `groups::unplaceholder` (own stored welcome placeholders).
#![no_main]

#[path = "../common/mod.rs"]
mod common;

use libfuzzer_sys::fuzz_target;
use nostr::event::{Event, EventBuilder, FinalizeEvent, Kind, Tag};
use nostr::types::Timestamp;
use ungov_core::dm;

fn wrap_bytes(inner: &[u8]) -> Option<Event> {
    let me = common::keys(1);
    let one_time = common::keys(9);
    let content = dm::encrypt(one_time.secret_key(), &me.public_key(), inner).ok()?;
    EventBuilder::new(Kind::GiftWrap, content)
        .tags([Tag::public_key(me.public_key())])
        .custom_created_at(Timestamp::from_secs(common::NOW - 100))
        .finalize(&one_time)
        .ok()
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let me = common::keys(1);
    let sender = common::keys(2);
    match mode % 5 {
        0 => {
            let text = String::from_utf8_lossy(rest);
            let _ = dm::decrypt(me.secret_key(), &sender.public_key(), &text);
        }
        1 => {
            // Mostly chat (14) and file (15) messages, the kinds `open` accepts.
            let mut buf = rest.to_vec();
            if buf.len() >= 2 && buf[0] < 0x80 {
                let k: u16 = if buf[1] & 1 == 0 { 14 } else { 15 };
                buf[..2].copy_from_slice(&k.to_be_bytes());
            }
            let Some(f) = common::Fields::parse(&buf) else {
                return;
            };
            let Some(rumor) = f.unsigned(sender.public_key()) else {
                return;
            };
            let Ok(seal) = dm::seal(&sender, &rumor, &me.public_key()) else {
                return;
            };
            let mut x = 7u64;
            let Ok(wrap) = dm::gift_wrap(&seal, &me.public_key(), 0, common::NOW, &mut || {
                x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                x
            }) else {
                return;
            };
            if let Ok(o) = dm::open(&me, &wrap, common::NOW) {
                assert_eq!(o.sender, sender.public_key());
                assert_eq!(o.peer, sender.public_key());
                assert_eq!(Some(o.rumor_id), rumor.id);
            }
        }
        2 => {
            if let Some(wrap) = wrap_bytes(rest) {
                let _ = dm::open(&me, &wrap, common::NOW);
            }
        }
        3 => {
            let Ok(c) = dm::encrypt(sender.secret_key(), &me.public_key(), rest) else {
                return;
            };
            let Ok(seal) = EventBuilder::new(Kind::Seal, c)
                .custom_created_at(Timestamp::from_secs(common::NOW - 100))
                .finalize(&sender)
            else {
                return;
            };
            if let Some(wrap) = wrap_bytes(seal.as_json().as_bytes())
                && let Ok(o) = dm::open(&me, &wrap, common::NOW)
            {
                assert_eq!(o.sender, sender.public_key(), "rumor author not the seal's");
            }
        }
        _ => {
            let text = String::from_utf8_lossy(rest);
            let _ = ungov_core::groups::unplaceholder(&text);
        }
    }
});
