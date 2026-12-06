//! The operator sockets of the relay (`relayctl`) and the blob server (`blobctl`). The first
//! input byte picks a mode:
//!
//! - `0`: raw bytes as request lines into `ungov_relay::admin::serve` (stats, ban, unban,
//!   delete, set, import; `export` is skipped by the harness only in that it is cheap here).
//!   Every reply line must be JSON.
//! - `1`: the same into `ungov_blob::admin::serve`.
//! - `2`: `ungov_relay::admin::set` with the first line as the dotted key and the rest as the
//!   JSON value; a config it returns must hold the same value for that key when set again.
//! - `3`: the same for `ungov_blob::admin::set`.
#![no_main]

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Runtime;

struct State {
    rt: Runtime,
    relay: Arc<ungov_relay::relay::Relay>,
    blob: Arc<ungov_blob::server::BlobServer>,
    _dirs: [tempfile::TempDir; 2],
}

fn state() -> &'static State {
    static S: OnceLock<State> = OnceLock::new();
    S.get_or_init(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _guard = rt.enter();
        let d1 = tempfile::tempdir().unwrap();
        let mut cfg = ungov_relay::config::Config::default();
        cfg.storage.path = d1.path().join("relay.db");
        let relay = ungov_relay::relay::Relay::open(cfg).unwrap();
        let d2 = tempfile::tempdir().unwrap();
        let mut cfg = ungov_blob::config::Config::default();
        cfg.storage.dir = d2.path().to_path_buf();
        cfg.server.onion = Some(ungov_proto::OnionV3Addr::from_public_key([9; 32]).to_string());
        let blob = ungov_blob::server::BlobServer::open(cfg).unwrap();
        drop(_guard);
        State {
            rt,
            relay,
            blob,
            _dirs: [d1, d2],
        }
    })
}

async fn drive<F>(serve: F, data: &[u8])
where
    F: FnOnce(tokio::io::DuplexStream) -> tokio::task::JoinHandle<std::io::Result<()>>,
{
    let (mut a, b) = tokio::io::duplex(1 << 20);
    let server = serve(b);
    let _ = a.write_all(data).await;
    let _ = a.shutdown().await;
    let mut out = Vec::new();
    let read = tokio::time::timeout(
        Duration::from_secs(10),
        (&mut a).take(1 << 24).read_to_end(&mut out),
    )
    .await;
    assert!(read.is_ok(), "admin socket did not finish");
    for line in out.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
        // `export` streams events as JSON lines too.
        assert!(
            serde_json::from_slice::<Value>(line).is_ok(),
            "reply line is not JSON"
        );
    }
    let _ = server.await;
}

fn split(rest: &[u8]) -> Option<(&str, Value)> {
    let text = std::str::from_utf8(rest).ok()?;
    let (key, value) = text.split_once('\n')?;
    Some((key, serde_json::from_str(value).ok()?))
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let s = state();
    match mode % 4 {
        0 => {
            let relay = s.relay.clone();
            s.rt.block_on(drive(
                |b| tokio::spawn(ungov_relay::admin::serve(relay, b)),
                rest,
            ));
        }
        1 => {
            let blob = s.blob.clone();
            s.rt.block_on(drive(
                |b| tokio::spawn(ungov_blob::admin::serve(blob, b)),
                rest,
            ));
        }
        2 => {
            let Some((key, value)) = split(rest) else {
                return;
            };
            let base = s.relay.config();
            if let Ok(cfg) = ungov_relay::admin::set(&base, key, value.clone()) {
                let again = ungov_relay::admin::set(&cfg, key, value).expect("set twice");
                assert!(again == cfg, "set is not idempotent");
            }
        }
        _ => {
            let Some((key, value)) = split(rest) else {
                return;
            };
            let base = ungov_blob::config::Config::default();
            if let Ok(cfg) = ungov_blob::admin::set(&base, key, value.clone()) {
                let again = ungov_blob::admin::set(&cfg, key, value).expect("set twice");
                assert!(again == cfg, "set is not idempotent");
            }
        }
    }
});
