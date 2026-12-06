//! Local configuration and the local tor's replies. The first input byte picks a mode:
//!
//! - `0`: `relay.toml` into `ungov_relay::config::Config`; one that parses must serialise
//!   and parse back to the same value.
//! - `1`: blob server TOML into `ungov_blob::config::Config` and `validate`.
//! - `2`: the daemon's `config.toml` into `ungov_cored::Config` and `policy`.
//! - `3`: `user-dirs.dirs` text through `ungov_sandbox::bwrap::parse_user_dir`: a result is
//!   absolute.
//! - `4`: bridge lines (one per line) through `ArtiConfig::check`.
//! - `5`: the rest as tor's SOCKS5 replies to `SocksTransport::connect` (at most 4 KiB, so
//!   the fake tor's write never blocks).
#![no_main]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Runtime;
use ungov_transport::{ArtiConfig, IsolationKey, PeerAddr, PtBinary, SocksTransport, Transport};

struct Tor {
    rt: Runtime,
    transport: Arc<SocksTransport>,
    reply: Arc<Mutex<Vec<u8>>>,
    _dir: tempfile::TempDir,
}

fn tor() -> &'static Tor {
    static T: OnceLock<Tor> = OnceLock::new();
    T.get_or_init(|| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("socks.sock");
        let reply = Arc::new(Mutex::new(Vec::new()));
        let _guard = rt.enter();
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let r = reply.clone();
        rt.spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let bytes = r.lock().unwrap().clone();
                tokio::spawn(async move {
                    let _ = s.write_all(&bytes).await;
                    // Open until the client hangs up (SIGPIPE stays at its default here).
                    let mut sink = [0u8; 4096];
                    while let Ok(Ok(1..)) =
                        tokio::time::timeout(Duration::from_secs(5), s.read(&mut sink)).await
                    {
                    }
                });
            }
        });
        let transport = SocksTransport::new(&path);
        drop(_guard);
        Tor {
            rt,
            transport,
            reply,
            _dir: dir,
        }
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let text = String::from_utf8_lossy(rest);
    match mode % 6 {
        0 => {
            if let Ok(c) = toml::from_str::<ungov_relay::config::Config>(&text) {
                let again = toml::to_string(&c).expect("a parsed config serialises");
                let back: ungov_relay::config::Config =
                    toml::from_str(&again).expect("and parses back");
                assert!(back == c, "relay config does not round-trip");
            }
        }
        1 => {
            if let Ok(c) = toml::from_str::<ungov_blob::config::Config>(&text) {
                let _ = c.validate();
            }
        }
        2 => {
            if let Ok(c) = toml::from_str::<ungov_cored::Config>(&text) {
                let _ = c.policy();
            }
        }
        3 => {
            let home = Path::new("/home/fuzz");
            for key in ["XDG_DOWNLOAD_DIR", "XDG_PICTURES_DIR"] {
                if let Some(p) = ungov_sandbox::bwrap::parse_user_dir(&text, key, home) {
                    assert!(p.is_absolute());
                }
            }
        }
        4 => {
            let cfg = ArtiConfig {
                state_dir: PathBuf::from("/nonexistent/fuzz/state"),
                cache_dir: PathBuf::from("/nonexistent/fuzz/cache"),
                bridges: text.lines().take(16).map(str::to_owned).collect(),
                transports: vec![PtBinary {
                    protocols: vec!["obfs4".into(), "snowflake".into()],
                    path: PathBuf::from("/usr/bin/lyrebird"),
                }],
            };
            let _ = cfg.check();
        }
        _ => {
            if rest.len() > 4096 {
                return;
            }
            let t = tor();
            *t.reply.lock().unwrap() = rest.to_vec();
            let addr = PeerAddr::OnionV3(ungov_proto::OnionV3Addr::from_public_key([5; 32]));
            let key = IsolationKey::from_bytes([1; 32]);
            let _ = t.rt.block_on(async {
                tokio::time::timeout(
                    Duration::from_secs(10),
                    t.transport.connect(&addr, 80, &key),
                )
                .await
            });
        }
    }
});
