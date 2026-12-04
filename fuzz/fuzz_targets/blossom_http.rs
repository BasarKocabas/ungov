//! Blossom HTTP parsing (MEDIA_DESIGN §13 item 8). The first input byte picks a mode:
//!
//! - `0`: raw bytes as one HTTP/1.1 request to the real `ungov_blob::http::serve` over an
//!   in-memory pipe. Three servers: default, `require_get_auth`, and no upload auth (so `PUT`
//!   bodies reach the streaming store); each holds one blob so `GET`, `HEAD` and `Range` reach
//!   the store. Must not panic, must answer with an HTTP/1.x status line, never a 3xx, and
//!   no 5xx other than 507 (quota full).
//! - `1`: raw `Authorization` header value through `auth::verify_header` (BUD-11).
//! - `2`: fuzzer-chosen BUD-11 tags/`created_at`, signed with a fixed key, through
//!   `auth::verify_event_json`, so the checks after the signature are reached too; an accepted
//!   token must match the policy.
//! - `3`: client side: `PUT /upload` Blob Descriptor and `X-Required-PoW` parsing.
#![no_main]

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use nostr::event::{EventBuilder, FinalizeEvent, Kind, Tag};
use nostr::key::{Keys, SecretKey};
use nostr::types::Timestamp;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Runtime;
use ungov_blob::auth::{AuthPolicy, Verb, verify_event_json, verify_header};
use ungov_blob::config::Config;
use ungov_blob::http::serve;
use ungov_blob::server::BlobServer;
use ungov_blob::store::TempFileGuard;
use ungov_core::media::blossom::{parse_required_pow_value, parse_upload_descriptor};
use ungov_proto::{OnionHttpBase, OnionV3Addr};

/// SHA-256 of `hello`, stored on both servers.
const H: &str = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
const NOW: u64 = 1_800_000_000;

struct Servers {
    rt: Runtime,
    open: Arc<BlobServer>,
    authed: Arc<BlobServer>,
    no_upload_auth: Arc<BlobServer>,
    _dirs: [tempfile::TempDir; 3],
}

fn onion() -> OnionV3Addr {
    OnionV3Addr::from_public_key([42; 32])
}

fn servers() -> &'static Servers {
    static S: OnceLock<Servers> = OnceLock::new();
    S.get_or_init(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let make = |get_auth: bool, upload_auth: bool| {
            let dir = tempfile::tempdir().unwrap();
            let mut cfg = Config::default();
            cfg.storage.dir = dir.path().to_path_buf();
            cfg.server.onion = Some(onion().to_string());
            cfg.limits.require_get_auth = get_auth;
            cfg.limits.require_upload_auth = upload_auth;
            // Keep stored fuzz uploads small and plentiful.
            cfg.limits.max_blob_bytes = 64 * 1024;
            cfg.limits.max_total_bytes = 256 * 1024 * 1024;
            cfg.rate.uploads_per_key_per_hour = u32::MAX;
            cfg.rate.upload_bytes_per_server_per_hour = u64::MAX;
            let srv = BlobServer::open(cfg).unwrap();
            rt.block_on(async {
                let tmp = srv.store().new_temp_path().unwrap();
                std::fs::write(&tmp, b"hello").unwrap();
                srv.store()
                    .commit_upload(
                        TempFileGuard::new(tmp),
                        H.into(),
                        5,
                        "image/png".into(),
                        None,
                    )
                    .await
                    .unwrap();
            });
            (srv, dir)
        };
        let (open, d1) = make(false, true);
        let (authed, d2) = make(true, true);
        let (no_upload_auth, d3) = make(false, false);
        Servers {
            rt,
            open,
            authed,
            no_upload_auth,
            _dirs: [d1, d2, d3],
        }
    })
}

fn keys() -> &'static Keys {
    static K: OnceLock<Keys> = OnceLock::new();
    K.get_or_init(|| Keys::new(SecretKey::from_slice(&[7; 32]).unwrap()))
}

fn policy<'a>(server: &'a OnionV3Addr, sel: u8) -> AuthPolicy<'a> {
    AuthPolicy {
        server_onion: server,
        verb: match sel % 3 {
            0 => Verb::Get,
            1 => Verb::Upload,
            _ => Verb::Delete,
        },
        expected_hash: (sel & 4 != 0).then_some(H),
        upload_min_pow: 0,
        max_header_bytes: 8192,
        max_tags: 16,
        now: NOW,
    }
}

fn http_request(sel: u8, req: &[u8]) {
    let s = servers();
    let srv = match sel % 3 {
        0 => &s.open,
        1 => &s.authed,
        _ => &s.no_upload_auth,
    }
    .clone();
    let resp = s.rt.block_on(async move {
        let (mut client, server_io) = tokio::io::duplex(256 * 1024);
        let task = tokio::spawn(serve(srv, server_io));
        let mut out = Vec::new();
        let io = async {
            client.write_all(req).await?;
            client.shutdown().await?;
            client.read_to_end(&mut out).await
        };
        tokio::time::timeout(Duration::from_secs(30), io)
            .await
            .expect("blob server answered within 30 s")
            .ok();
        task.await.expect("serve task did not panic");
        out
    });
    if resp.is_empty() {
        return;
    }
    let line_end = resp
        .windows(2)
        .position(|w| w == b"\r\n")
        .expect("status line");
    let line = std::str::from_utf8(&resp[..line_end]).expect("ASCII status line");
    let code: u16 = line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| line.strip_prefix("HTTP/1.0 "))
        .and_then(|r| r.get(..3))
        .and_then(|c| c.parse().ok())
        .unwrap_or_else(|| panic!("bad status line {line:?}"));
    assert!(!(300..400).contains(&code), "redirect: {line}");
    // 507: the 256 MiB fuzz quota is full, a correct answer.
    assert!(code < 500 || code == 507, "server error: {line}");
}

fn signed_token(sel: u8, rest: &[u8]) {
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    let mut lines = text.split('\n');
    let content = lines.next().unwrap_or("");
    let mut tags = Vec::new();
    for l in lines.take(20) {
        let Ok(tag) = Tag::parse(l.split('\t')) else {
            return;
        };
        tags.push(tag);
    }
    // Bits 0-5: `created_at` offset in -512..=496 s; bit 6: wrong kind; bits 1-3: policy.
    let created = NOW.saturating_add_signed((i64::from(sel & 0x3f) - 32) * 16);
    let kind = if sel & 0x40 == 0 { 24242 } else { 24243 };
    let Ok(event) = EventBuilder::new(Kind::Custom(kind), content)
        .tags(tags)
        .custom_created_at(Timestamp::from_secs(created))
        .finalize(keys())
    else {
        return;
    };
    let server = onion();
    let pol = policy(&server, sel >> 1);
    if let Ok(v) = verify_event_json(&event.as_json(), &pol) {
        assert_eq!(v.verb, pol.verb);
        assert_eq!(v.pubkey, keys().public_key());
        assert_eq!(v.event_id, event.id);
        assert!(v.expiration > NOW);
        // BUD-11: `x` is required for upload and delete; on get it is optional, but when
        // present it must name the requested blob.
        if matches!(v.verb, Verb::Upload | Verb::Delete) {
            assert!(v.hash.is_some());
        }
        if let (Some(want), Some(got)) = (pol.expected_hash, v.hash.as_deref()) {
            assert_eq!(got, want);
        }
    }
}

fn client_side(sel: u8, rest: &[u8]) {
    let port = if sel & 1 == 0 { 80 } else { 8080 };
    let base = OnionHttpBase::from_parts(onion(), port).unwrap();
    if let Ok(d) = parse_upload_descriptor(rest, &base, H) {
        assert_eq!(d.sha256, H);
        assert_eq!(d.url.base(), base);
        assert_eq!(d.url.extracted_sha256(), Some(H));
    }
    if let Ok(s) = std::str::from_utf8(rest) {
        let _ = parse_required_pow_value(s);
    }
}

fuzz_target!(|data: &[u8]| {
    let [mode, sel, rest @ ..] = data else {
        return;
    };
    match mode % 4 {
        0 => http_request(*sel, rest),
        1 => {
            if let Ok(h) = std::str::from_utf8(rest) {
                let server = onion();
                let pol = policy(&server, *sel);
                if let Ok(v) = verify_header(Some(h), &pol) {
                    panic!("unsigned fuzz input accepted as BUD-11 token: {v:?}");
                }
            }
        }
        2 => signed_token(*sel, rest),
        _ => client_side(*sel, rest),
    }
});
