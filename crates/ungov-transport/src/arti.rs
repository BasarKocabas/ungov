//! Embedded Arti backend (guide 8.2): the default client transport.
//!
//! Isolation: each `IsolationKey` maps to its own `IsolationToken`. Arti keys onion-service
//! state (descriptor, intro points, rendezvous tunnel) by isolation and never joins two
//! different tokens, so streams under different keys never share a circuit (VERIFY result in
//! docs/DECISIONS.md). Arti 0.48 has no API to close one isolation's circuits, so `retire`
//! rotates the token: the key gets fresh circuits next time, and the old ones close when their
//! streams drop or after 10 idle minutes.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arti_client::config::pt::TransportConfigBuilder;
use arti_client::config::{
    BoolOrAuto, BridgeConfigBuilder, CfgPath, TorClientConfig, TorClientConfigBuilder,
};
use arti_client::status::{BlockageKind, BootstrapStatus};
use arti_client::{BootstrapBehavior, ErrorKind, HasKind, IsolationToken, StreamPrefs, TorClient};
use futures_util::StreamExt;
use tokio::sync::watch;
use tor_rtcompat::PreferredRuntime;

use crate::{AnonStream, IsolationKey, PeerAddr, Transport, TransportError, TransportStatus};

/// Where Tor keeps its state, and how it reaches the network.
#[derive(Clone, Default)]
pub struct ArtiConfig {
    /// Persistent Tor state (guards, keys), so later starts are fast (8.3). Must be private (0700).
    pub state_dir: PathBuf,
    /// Directory cache (consensus, descriptors).
    pub cache_dir: PathBuf,
    /// Bridge lines, as `Bridge obfs4 <addr> <fingerprint> cert=… iat-mode=…`. Empty: no bridges.
    pub bridges: Vec<String>,
    /// Pluggable-transport client binaries for the bridges' transports.
    pub transports: Vec<PtBinary>,
}

// Not derived: unlisted bridges must not reach logs, where a censor could learn and block them.
impl std::fmt::Debug for ArtiConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArtiConfig")
            .field("bridges", &self.bridges.len())
            .field("transports", &self.transports)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
pub struct PtBinary {
    /// Transport names this binary provides, such as `obfs4`.
    pub protocols: Vec<String>,
    /// Absolute path of the client binary.
    pub path: PathBuf,
}

pub struct ArtiTransport {
    tor: Arc<TorClient<PreferredRuntime>>,
    tokens: Mutex<HashMap<IsolationKey, IsolationToken>>,
    status: watch::Sender<TransportStatus>,
    bootstrapping: AtomicBool,
    /// Every Arti task runs here. Arti 0.48 has no shutdown call and its channel tasks outlive
    /// the `TorClient`, so dropping the transport shuts this runtime down: all Tor tasks end and
    /// their sockets close (guide 10.2, "`vault.lock` closes everything").
    rt: Option<tokio::runtime::Runtime>,
}

impl Drop for ArtiTransport {
    fn drop(&mut self) {
        if let Some(rt) = self.rt.take() {
            rt.shutdown_background();
        }
    }
}

impl ArtiConfig {
    /// The checks Arti makes at start, without starting it: a config that passes cannot make
    /// the next unlock fail.
    pub fn check(&self) -> Result<(), TransportError> {
        self.build().map(drop)
    }

    fn build(&self) -> Result<TorClientConfig, TransportError> {
        // Generic messages: Arti's errors quote bridge addresses and local paths (R-10).
        let bad = |msg: String| TransportError::Config(msg);
        // An empty or relative path would put Tor state wherever the process happens to run.
        if !self.state_dir.is_absolute() || !self.cache_dir.is_absolute() {
            return Err(bad(
                "Tor state and cache directories must be absolute paths".into(),
            ));
        }
        let mut b = TorClientConfigBuilder::from_directories(&self.state_dir, &self.cache_dir);
        for (i, line) in self.bridges.iter().enumerate() {
            let bridge: BridgeConfigBuilder = line
                .parse()
                .map_err(|_| bad(format!("bridge line {} is invalid", i + 1)))?;
            // A transport name comes first (after an optional `Bridge`); a plain bridge starts
            // with its address. Arti's own error would not say which binary is missing.
            let pt = line
                .split_whitespace()
                .find(|w| !w.eq_ignore_ascii_case("bridge"))
                .filter(|w| !w.contains(':'));
            if let Some(pt) = pt
                && !self
                    .transports
                    .iter()
                    .any(|t| t.protocols.iter().any(|p| p == pt))
            {
                return Err(bad(if pt == "obfs4" {
                    format!(
                        "bridge line {} needs obfs4: install the obfs4 package",
                        i + 1
                    )
                } else {
                    format!(
                        "bridge line {} needs a transport not set in config.toml",
                        i + 1
                    )
                }));
            }
            b.bridges().bridges().push(bridge);
        }
        for (i, pt) in self.transports.iter().enumerate() {
            let protocols = pt.protocols.iter().map(|p| p.parse());
            let protocols = protocols
                .collect::<Result<_, _>>()
                .map_err(|_| bad(format!("transport {} has an invalid protocol name", i + 1)))?;
            let mut t = TransportConfigBuilder::default();
            t.protocols(protocols).path(CfgPath::new_literal(&pt.path));
            b.bridges().transports().push(t);
        }
        let config = b.build().map_err(|_| {
            bad("invalid Tor configuration (bridges, transports or directories)".into())
        })?;
        Ok(config)
    }
}

impl ArtiTransport {
    /// Build the client without touching the network, and start publishing its status.
    /// Call [`ArtiTransport::start_bootstrap`] when the network may be used (vault unlock).
    /// Arti gets a runtime of its own, stopped when the transport is dropped.
    pub fn new(cfg: &ArtiConfig) -> Result<Arc<Self>, TransportError> {
        let config = cfg.build()?;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("arti")
            .enable_all()
            .build()?;
        let in_rt = rt.enter();
        let tor = match TorClient::builder()
            .config(config)
            .bootstrap_behavior(BootstrapBehavior::Manual)
            .create_unbootstrapped()
        {
            Ok(tor) => tor,
            Err(e) => {
                // As in `Drop`: dropping a runtime blocks, which panics inside the daemon's own
                // runtime (unlock runs there).
                drop(in_rt);
                rt.shutdown_background();
                return Err(TransportError::Config(format!(
                    "cannot start Tor: {}",
                    e.kind()
                )));
            }
        };

        let status = watch::Sender::new(TransportStatus::Bootstrapping { percent: 0 });
        let mut events = tor.bootstrap_events();
        let tx = status.clone();
        rt.spawn(async move {
            while let Some(s) = events.next().await {
                tx.send_replace(status_of(&s));
            }
        });

        Ok(Arc::new(Self {
            tor,
            tokens: Mutex::default(),
            status,
            bootstrapping: AtomicBool::new(false),
            rt: Some(rt),
        }))
    }

    /// Bootstrap in the background, retrying with backoff and jitter (8.3). Never falls back to
    /// anything but Tor. Later calls do nothing.
    pub fn start_bootstrap(&self) {
        if self.bootstrapping.swap(true, Ordering::SeqCst) {
            return;
        }
        let tor = self.tor.clone();
        let status = self.status.clone();
        let Some(rt) = &self.rt else { return };
        rt.spawn(async move {
            let mut wait = Duration::from_secs(5);
            while let Err(e) = tor.bootstrap().await {
                status.send_replace(TransportStatus::Offline {
                    reason: e.kind().to_string(),
                });
                tokio::time::sleep(jitter(wait)).await;
                wait = (wait * 2).min(Duration::from_secs(300));
            }
        });
    }

    fn token(&self, key: &IsolationKey) -> IsolationToken {
        *self
            .tokens
            .lock()
            .unwrap()
            .entry(key.clone())
            .or_insert_with(IsolationToken::new)
    }
}

/// Arti's bootstrap state as ours. Reasons are kinds only: Arti's messages can name relays.
fn status_of(s: &BootstrapStatus) -> TransportStatus {
    if s.ready_for_traffic() {
        return TransportStatus::Ready;
    }
    // `Disabled` only means "not told to bootstrap yet" (Manual mode), which is not offline.
    match s
        .blocked()
        .filter(|b| !matches!(b.kind(), BlockageKind::Disabled))
    {
        Some(b) => TransportStatus::Offline {
            reason: b.kind().to_string(),
        },
        None => TransportStatus::Bootstrapping {
            percent: (s.as_frac() * 100.0) as u8,
        },
    }
}

/// `d` plus a random 0–50 %, so many clients don't retry in step.
fn jitter(d: Duration) -> Duration {
    let r = std::hash::BuildHasher::hash_one(&std::collections::hash_map::RandomState::new(), 0u8);
    d + d.mul_f64((r % 1000) as f64 / 2000.0)
}

/// Map Arti's error to ours by kind only, so no address or key reaches a log (R-10).
fn map_err(e: arti_client::Error) -> TransportError {
    use ErrorKind as K;
    match e.kind() {
        K::BootstrapRequired | K::TorAccessFailed | K::TorDirectoryUnusable | K::ClockSkew => {
            TransportError::NotReady
        }
        K::OnionServiceNotFound
        | K::OnionServiceNotRunning
        | K::OnionServiceConnectionFailed
        | K::OnionServiceAddressInvalid
        | K::RemoteConnectionRefused => TransportError::Unreachable,
        k => TransportError::Io(std::io::Error::other(k.to_string())),
    }
}

#[async_trait::async_trait]
impl Transport for ArtiTransport {
    async fn connect(
        &self,
        addr: &PeerAddr,
        port: u16,
        isolation: &IsolationKey,
    ) -> Result<Box<dyn AnonStream>, TransportError> {
        let PeerAddr::OnionV3(onion) = addr;
        let mut prefs = StreamPrefs::new();
        prefs
            .set_isolation(self.token(isolation))
            .connect_to_onion_services(BoolOrAuto::Explicit(true));
        let (tor, target) = (self.tor.clone(), (onion.to_string(), port));
        let rt = self.rt.as_ref().ok_or(TransportError::NotReady)?;
        // Connect inside Arti's runtime; the returned stream works from any runtime.
        let stream = rt
            .spawn(async move { tor.connect_with_prefs(target, &prefs).await })
            .await
            .map_err(|_| TransportError::NotReady)?
            .map_err(map_err)?;
        Ok(Box::new(stream))
    }

    fn status(&self) -> watch::Receiver<TransportStatus> {
        self.status.subscribe()
    }

    async fn retire(&self, isolation: &IsolationKey) {
        self.tokens.lock().unwrap().remove(isolation);
    }
}

#[cfg(test)]
mod tests {
    use ungov_proto::OnionV3Addr;

    use super::*;

    fn cfg(dir: &tempfile::TempDir) -> ArtiConfig {
        ArtiConfig {
            state_dir: dir.path().join("state"),
            cache_dir: dir.path().join("cache"),
            ..ArtiConfig::default()
        }
    }

    #[tokio::test]
    async fn isolation_keys_map_to_tokens() {
        let dir = tempfile::tempdir().unwrap();
        let t = ArtiTransport::new(&cfg(&dir)).unwrap();
        let (a, b) = (
            IsolationKey::from_bytes([1; 32]),
            IsolationKey::from_bytes([2; 32]),
        );
        assert_eq!(t.token(&a), t.token(&a.clone()), "equal keys share a token");
        assert_ne!(t.token(&a), t.token(&b), "different keys never do");
        let before = t.token(&a);
        t.retire(&a).await;
        assert_ne!(t.token(&a), before, "retire rotates the key's token");
    }

    #[tokio::test]
    async fn no_network_before_bootstrap() {
        let dir = tempfile::tempdir().unwrap();
        let t = ArtiTransport::new(&cfg(&dir)).unwrap();
        assert_eq!(
            *t.status().borrow(),
            TransportStatus::Bootstrapping { percent: 0 }
        );
        let addr = PeerAddr::OnionV3(OnionV3Addr::from_public_key([7; 32]));
        let key = IsolationKey::from_bytes([0; 32]);
        let err = t.connect(&addr, 80, &key).await.err().unwrap();
        assert!(matches!(err, TransportError::NotReady), "{err:?}");
    }

    #[tokio::test]
    async fn relative_or_empty_dirs_are_refused() {
        for c in [
            ArtiConfig::default(),
            ArtiConfig {
                state_dir: "state".into(),
                cache_dir: "/tmp/c".into(),
                ..ArtiConfig::default()
            },
        ] {
            assert!(matches!(
                ArtiTransport::new(&c),
                Err(TransportError::Config(_))
            ));
        }
    }

    /// Arti refusing to start (here: a state directory others can write) is an error, not a
    /// panic in the caller's runtime: the daemon unlocks inside its own (phase 9 unit check).
    #[tokio::test(flavor = "multi_thread")]
    async fn failed_start_inside_a_runtime_is_an_error() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let c = cfg(&dir);
        std::fs::create_dir(&c.state_dir).unwrap();
        std::fs::set_permissions(&c.state_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let Err(TransportError::Config(msg)) = ArtiTransport::new(&c) else {
            panic!("Arti started with a world-writable state directory");
        };
        assert!(msg.starts_with("cannot start Tor"), "{msg}");
    }

    #[tokio::test]
    async fn bad_bridge_line_is_refused_without_echoing_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut c = cfg(&dir);
        c.bridges
            .push("Bridge obfs4 192.0.2.55:38114 not-a-fingerprint".into());
        let Err(TransportError::Config(msg)) = ArtiTransport::new(&c) else {
            panic!("bridge line accepted");
        };
        assert_eq!(msg, "bridge line 1 is invalid");
        assert!(
            !format!("{c:?}").contains("192.0.2.55"),
            "Debug hides bridges"
        );
        assert!(matches!(c.check(), Err(TransportError::Config(m)) if m == msg));
        c.bridges = vec![
            "obfs4 192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=AA iat-mode=0"
                .into(),
        ];
        assert!(
            matches!(c.check(), Err(TransportError::Config(m)) if m == "bridge line 1 needs obfs4: install the obfs4 package")
        );
        c.transports.push(PtBinary {
            protocols: vec!["obfs4".into()],
            path: "/usr/bin/obfs4proxy".into(),
        });
        c.check().unwrap();
        c.bridges = vec!["Bridge 192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567".into()];
        c.check().unwrap();
    }

    #[tokio::test]
    async fn disabled_client_is_bootstrapping_not_offline() {
        let dir = tempfile::tempdir().unwrap();
        let t = ArtiTransport::new(&cfg(&dir)).unwrap();
        let s = t.tor.bootstrap_status();
        assert!(matches!(
            s.blocked().map(|b| b.kind()),
            Some(BlockageKind::Disabled)
        ));
        assert_eq!(status_of(&s), TransportStatus::Bootstrapping { percent: 0 });
    }

    #[test]
    fn jitter_stays_within_half() {
        let d = Duration::from_secs(10);
        for _ in 0..100 {
            let j = jitter(d);
            assert!(j >= d && j <= d + d / 2, "{j:?}");
        }
    }
}
