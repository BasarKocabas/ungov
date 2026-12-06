//! Group input as a member reads it (`ungov_core::groups`, `ungov_core::channels`). The first
//! input byte picks a mode:
//!
//! - `0`: a decrypted MLS application payload through `groups::message`: a message kept must
//!   respect the tag, tag-byte and text caps.
//! - `1`: a channel directory through `channels::decode`: one kept must be `valid()` and
//!   survive `encode` / `decode` unchanged.
//! - `2`: inner-event tags (lines, tab-separated fields) through `ms_of`, `tag_value` and
//!   `parse_marmot_imeta_tags` (at most `MAX_NOTE_ATTACHMENTS`).
//! - `3`: group component bytes through `decode_media_policy` (onion endpoints only, at
//!   most `MAX_BLOSSOM_SERVERS`) and `decode_avatar`.
//! - `4`: a welcome: a kind-444 rumor from fuzzed fields by keys 2, sealed and wrapped for
//!   keys 1, through MDK's transport event and `groups::unseal_welcome`.
//! - `5`: fuzzed kind-30443 events by keys 2 (content and tags) through `groups::select`
//!   with real key-package requirements: anything picked comes from one of those events.
#![no_main]

#[path = "../common/mod.rs"]
mod common;

use std::sync::{Mutex, OnceLock};

use cgka_engine::key_package::KeyPackageRequirements;
use cgka_traits::engine::CreateGroupRequest;
use cgka_traits::types::{GroupId, MemberId, MessageId};
use libfuzzer_sys::fuzz_target;
use secrecy::SecretBox;
use tokio::runtime::Runtime;
use transport_nostr_peeler::NostrTransportEvent;
use ungov_core::channels::Directory;
use ungov_core::groups::{self, Mls};

struct State {
    rt: Runtime,
    req: KeyPackageRequirements,
    _mls: Mutex<Mls>,
    _dir: tempfile::TempDir,
}

fn state() -> &'static State {
    static S: OnceLock<State> = OnceLock::new();
    S.get_or_init(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut mls = Mls::new(dir.path().join("mls"), SecretBox::new(Box::new([4; 32])));
        let req = {
            let _guard = rt.enter();
            let engine = mls.engine(1, &common::keys(1)).unwrap();
            let request = CreateGroupRequest {
                name: "fuzz".into(),
                description: String::new(),
                members: Vec::new(),
                required_features: Vec::new(),
                app_components: Vec::new(),
                initial_admins: Vec::new(),
            };
            engine.create_key_package_requirements(&request).unwrap()
        };
        State {
            rt,
            req,
            _mls: Mutex::new(mls),
            _dir: dir,
        }
    })
}

fn tags(text: &str) -> Vec<Vec<String>> {
    text.lines()
        .take(64)
        .map(|l| l.split('\t').map(str::to_owned).collect())
        .collect()
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 6 {
        0 => {
            let m = groups::message(
                &GroupId::new(vec![1; 32]),
                &MessageId::new(vec![2; 32]),
                &MemberId::new(vec![3; 32]),
                5,
                rest,
            );
            if let Some(m) = m {
                assert!(m.tags.len() <= groups::MAX_TAGS);
                let bytes: usize = m.tags.iter().flatten().map(String::len).sum();
                assert!(bytes <= groups::MAX_TAG_BYTES);
                assert!(m.content.len() <= ungov_core::dm::MAX_TEXT);
            }
        }
        1 => {
            let text = String::from_utf8_lossy(rest);
            if let Some(d) = Directory::decode(&text) {
                assert!(d.valid());
                let again = d.encode().expect("a decoded directory encodes");
                assert_eq!(Directory::decode(&again), Some(d));
            }
        }
        2 => {
            let t = tags(&String::from_utf8_lossy(rest));
            let _ = groups::ms_of(&t);
            let _ = groups::tag_value(&t, "h");
            let _ = groups::tag_value(&t, "channel");
            assert!(
                groups::parse_marmot_imeta_tags(&t).len()
                    <= ungov_proto::media::MAX_NOTE_ATTACHMENTS
            );
        }
        3 => {
            if let Ok(p) = groups::decode_media_policy(rest) {
                assert!(p.endpoints.len() <= ungov_proto::media::MAX_BLOSSOM_SERVERS);
                for e in &p.endpoints {
                    assert!(e.to_string().contains(".onion"));
                }
            }
            let _ = groups::decode_avatar(rest);
        }
        4 => {
            let mut buf = rest.to_vec();
            if buf.len() >= 2 && buf[0] < 0x80 {
                buf[..2].copy_from_slice(&444u16.to_be_bytes());
            }
            let Some(f) = common::Fields::parse(&buf) else {
                return;
            };
            let (me, sender) = (common::keys(1), common::keys(2));
            let Some(rumor) = f.unsigned(sender.public_key()) else {
                return;
            };
            let Ok(seal) = ungov_core::dm::seal(&sender, &rumor, &me.public_key()) else {
                return;
            };
            let mut x = 3u64;
            let Ok(wrap) =
                ungov_core::dm::gift_wrap(&seal, &me.public_key(), 0, common::NOW, &mut || {
                    x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                    x
                })
            else {
                return;
            };
            let Some(msg) = NostrTransportEvent::from_nostr_event(&wrap)
                .ok()
                .and_then(|e| e.to_transport_message().ok())
            else {
                return;
            };
            let s = state();
            let _ = s.rt.block_on(groups::unseal_welcome(&me, &msg));
        }
        _ => {
            let s = state();
            let author = common::keys(2);
            let events: Vec<_> = common::parts(rest, 8)
                .filter_map(|p| {
                    let mut buf = p.to_vec();
                    if buf.len() >= 2 {
                        buf[..2].copy_from_slice(&30443u16.to_be_bytes());
                    }
                    common::Fields::parse(&buf)?.sign(&author)
                })
                .collect();
            let picked = groups::select(&events, &author.public_key(), &s.req, common::NOW);
            assert!(picked.len() <= events.len());
        }
    }
});
