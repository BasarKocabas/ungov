//! The daemon's IPC socket (`ungov_cored::Daemon`, guide 10.6) and the client's reading of
//! its replies (`ungov_ipc::Client`). The first input byte picks a mode:
//!
//! - `0`: raw request lines into a daemon whose vault exists but is locked.
//! - `1`: raw request lines into a daemon with an unlocked vault, one identity and one relay.
//!   Both daemons get a transport that never connects, so nothing leaves the process. Every
//!   reply must be one JSON line. Lines whose method would end the harness's state
//!   (`vault.wipe`, `vault.lock`, `vault.change_passphrase`, `identity.delete`,
//!   `status.subscribe`, which never ends) are left out.
//!
//! The client's side of the socket and the pure parsers are in `ipc_parse` (fast inputs that
//! would otherwise share time with these slow ones: Argon2 on `vault.unlock`, scrypt on
//! `identity.import` / `identity.export`).
#![no_main]

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use serde_json::{Value, json};
use tokio::runtime::Runtime;
use tokio::sync::watch;
use ungov_core::sync::EngineConfig;
use ungov_cored::{Config, Daemon, Options};
use ungov_transport::{
    AnonStream, IsolationKey, PeerAddr, Transport, TransportError, TransportStatus,
};

/// A transport that never connects.
struct NoNet(watch::Sender<TransportStatus>);

#[async_trait::async_trait]
impl Transport for NoNet {
    async fn connect(
        &self,
        _: &PeerAddr,
        _: u16,
        _: &IsolationKey,
    ) -> Result<Box<dyn AnonStream>, TransportError> {
        Err(TransportError::Unreachable)
    }
    fn status(&self) -> watch::Receiver<TransportStatus> {
        self.0.subscribe()
    }
    async fn retire(&self, _: &IsolationKey) {}
}

struct State {
    _rt: Runtime,
    locked: PathBuf,
    unlocked: PathBuf,
    _daemons: Vec<Arc<Daemon>>,
    _dir: tempfile::TempDir,
}

const DENY: [&str; 5] = [
    "vault.wipe",
    "vault.lock",
    "vault.change_passphrase",
    "identity.delete",
    "status.subscribe",
];

fn call(sock: &Path, method: &str, params: Value) -> Value {
    let mut c = ungov_ipc::Client::connect(sock).unwrap();
    c.call::<_, Value>(method, &params).unwrap()
}

fn state() -> &'static State {
    static S: OnceLock<State> = OnceLock::new();
    S.get_or_init(|| {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let start = |name: &str| {
            let data = dir.path().join(name);
            let sock = dir.path().join(format!("{name}.sock"));
            let daemon = Daemon::new(Options {
                data_dir: data.join("data"),
                own_uid: rustix::process::getuid().as_raw(),
                kdf: || Ok(ungov_core::vault::FLOOR),
                make_transport: Box::new(|_| {
                    let (tx, _) = watch::channel(TransportStatus::Ready);
                    Ok(Arc::new(NoNet(tx)) as Arc<dyn Transport>)
                }),
                engine: EngineConfig::default(),
                config: Config {
                    preset: ungov_ipc::Preset::Fast,
                    pow_bits: Some(16),
                    ..Config::default()
                },
                config_path: Some(data.join("config.toml")),
                system_tor: false,
            })
            .unwrap();
            let _guard = rt.enter();
            let listener = tokio::net::UnixListener::bind(&sock).unwrap();
            rt.spawn(daemon.clone().serve(listener));
            (sock, daemon)
        };
        // A passphrase no seed or dictionary holds.
        let pass = format!(
            "{:x}",
            u64::from(std::process::id()).wrapping_mul(0x9e37_79b9_7f4a_7c15)
        );
        let (locked, d1) = start("locked");
        call(&locked, "vault.create", json!({"passphrase": pass}));
        call(&locked, "vault.lock", json!({}));
        let (unlocked, d2) = start("unlocked");
        call(&unlocked, "vault.create", json!({"passphrase": pass}));
        let me = call(&unlocked, "identity.create", json!({}));
        let url = format!(
            "ws://{}",
            ungov_proto::OnionV3Addr::from_public_key([5; 32])
        );
        call(
            &unlocked,
            "relay.add",
            json!({"identity": me["id"], "url": url, "read": true, "write": true, "inbox": true}),
        );

        State {
            _rt: rt,
            locked,
            unlocked,
            _daemons: vec![d1, d2],
            _dir: dir,
        }
    })
}

fn denied(line: &[u8]) -> bool {
    serde_json::from_slice::<Value>(line)
        .ok()
        .and_then(|v| v.get("method")?.as_str().map(str::to_owned))
        .is_some_and(|m| DENY.contains(&m.as_str()))
}

fn requests(sock: &Path, data: &[u8]) {
    let mut out = Vec::new();
    for line in data.split(|&b| b == b'\n').take(16) {
        if !denied(line) {
            out.extend_from_slice(line);
            out.push(b'\n');
        }
    }
    let mut s = UnixStream::connect(sock).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(25))).unwrap();
    let _ = s.write_all(&out);
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut got = Vec::new();
    if let Err(e) = s.read_to_end(&mut got) {
        assert!(
            e.kind() != std::io::ErrorKind::WouldBlock,
            "daemon did not answer"
        );
    }
    for reply in got.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
        assert!(
            serde_json::from_slice::<Value>(reply).is_ok(),
            "reply is not JSON"
        );
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let s = state();
    if mode & 1 == 0 {
        requests(&s.locked, rest)
    } else {
        requests(&s.unlocked, rest)
    }
});
