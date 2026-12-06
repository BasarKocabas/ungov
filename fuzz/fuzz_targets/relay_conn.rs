//! A whole relay connection (`ungov_relay::conn::serve`) over an in-memory pipe, against a
//! relay in a temporary directory. The first input byte picks a mode:
//!
//! - `0`: raw bytes as the client's side of the connection: the HTTP head (upgrade or NIP-11
//!   request), then whatever follows. Must not panic; a reply, if any, starts with `HTTP/1.1`.
//! - `1`: a WebSocket handshake by a real client, then the rest split at `0xff` into text
//!   messages (EVENT, REQ, COUNT, CLOSE, AUTH, NEG-OPEN/NEG-MSG/NEG-CLOSE, junk).
//! - `2`: fuzzer-chosen event fields signed with a fixed key (`common::Fields`), sent as
//!   `EVENT`, then read back with a `REQ` and reconciled with `NEG-OPEN`, so `handle_event`
//!   past the signature check and the relay side of negentropy are reached.
//!
//! Two relays: PoW 0 with high rate limits (most inputs reach storage), and the defaults
//! (PoW, NIP-42 for kind 1059).
#![no_main]

#[path = "../common/mod.rs"]
mod common;

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use libfuzzer_sys::fuzz_target;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Runtime;
use tokio_tungstenite::tungstenite::Message;
use ungov_relay::config::Config;
use ungov_relay::relay::Relay;

struct Relays {
    rt: Runtime,
    open: Arc<Relay>,
    default: Arc<Relay>,
    _dirs: [tempfile::TempDir; 2],
}

fn relays() -> &'static Relays {
    static R: OnceLock<Relays> = OnceLock::new();
    R.get_or_init(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let make = |open: bool| {
            let dir = tempfile::tempdir().unwrap();
            let mut cfg = Config::default();
            cfg.storage.path = dir.path().join("relay.db");
            cfg.info.onion = Some(ungov_proto::OnionV3Addr::from_public_key([7; 32]).to_string());
            if open {
                cfg.pow.default_min_bits = 0;
                cfg.pow.kind.clear();
                cfg.rate.events_burst = u32::MAX;
                cfg.rate.events_per_minute_per_connection = u32::MAX;
                cfg.rate.reqs_per_minute_per_connection = u32::MAX;
                cfg.rate.events_per_hour_per_key = u32::MAX;
            }
            let _guard = rt.enter();
            (Relay::open(cfg).unwrap(), dir)
        };
        let (open, d1) = make(true);
        let (default, d2) = make(false);
        Relays {
            rt,
            open,
            default,
            _dirs: [d1, d2],
        }
    })
}

/// Run one connection: `client` drives the client side and must finish in time.
async fn session<F, Fut>(relay: &Arc<Relay>, client: F)
where
    F: FnOnce(tokio::io::DuplexStream) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let (a, b) = tokio::io::duplex(1 << 20);
    let server = tokio::spawn(ungov_relay::conn::serve(relay.clone(), b));
    let _ = tokio::time::timeout(Duration::from_secs(10), client(a)).await;
    // The client side is dropped: the server sees EOF and must end on its own.
    let ended = tokio::time::timeout(Duration::from_secs(10), server).await;
    assert!(ended.is_ok(), "the relay did not end a closed connection");
}

async fn raw(mut s: tokio::io::DuplexStream, data: &[u8]) {
    let _ = s.write_all(data).await;
    let _ = s.shutdown().await;
    let mut out = Vec::new();
    let _ = (&mut s).take(1 << 22).read_to_end(&mut out).await;
    if !out.is_empty() {
        assert!(out.starts_with(b"HTTP/1.1 "), "not an HTTP reply");
    }
}

async fn ws(s: tokio::io::DuplexStream, msgs: Vec<String>) {
    let Ok((mut ws, _)) = tokio_tungstenite::client_async("ws://relay.onion/", s).await else {
        panic!("handshake failed");
    };
    for m in msgs {
        if ws.send(Message::text(m)).await.is_err() {
            return;
        }
    }
    // Read what comes back until the relay goes quiet.
    while let Ok(Some(Ok(_))) = tokio::time::timeout(Duration::from_millis(5), ws.next()).await {}
    let _ = ws.close(None).await;
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let r = relays();
    let relay = if mode & 0x80 == 0 {
        &r.open
    } else {
        &r.default
    };
    r.rt.block_on(async {
        match mode & 0x7f {
            0 => session(relay, |s| raw(s, rest)).await,
            1 => {
                let msgs = common::parts(rest, 32)
                    .map(|p| String::from_utf8_lossy(p).into_owned())
                    .collect();
                session(relay, |s| ws(s, msgs)).await
            }
            2 => {
                let Some(f) = common::Fields::parse(rest) else {
                    return;
                };
                let Some(ev) = f.sign(&common::keys(rest[0] % 3 + 1)) else {
                    return;
                };
                let msgs = vec![
                    json!(["EVENT", ev]).to_string(),
                    json!(["REQ", "q", {"ids": [ev.id], "limit": 5}, {"kinds": [f.kind], "#e": ["x"]}])
                        .to_string(),
                    json!(["COUNT", "c", {"authors": [ev.pubkey]}]).to_string(),
                    // An empty client set: the relay answers with what it holds.
                    json!(["NEG-OPEN", "n", {"kinds": [f.kind]}, "6100000200"]).to_string(),
                    json!(["NEG-CLOSE", "n"]).to_string(),
                ];
                session(relay, |s| ws(s, msgs)).await
            }
            _ => {}
        }
    });
});
