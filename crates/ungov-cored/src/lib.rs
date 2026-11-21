//! Client daemon: owns the core and answers IPC requests on a Unix socket (guide 10.6).
//!
//! The daemon starts locked. Only `vault.create` / `vault.unlock` open the database and create
//! the transport; `vault.lock` stops sync, closes the database and drops the transport, so a
//! locked daemon has no Tor client and no relay connection (guide 10.2).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use nostr::nips::nip19::ToBech32;
use secrecy::ExposeSecret;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use serde_json::value::RawValue;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Mutex;
use tokio::task::block_in_place;
use ungov_core::sync::EngineConfig;
use ungov_core::vault::KdfParams;
use ungov_core::{Core, Error};
use ungov_ipc::{
    ChangePassphrase, IdentityCreate, IdentityExport, IdentityInfo, IdentityRef, MAX_LINE, Network,
    PassParams, RelayAdd, RelayInfo, Request, RpcError, Status, VaultState, code,
};
use ungov_proto::OnionUrl;
use ungov_proto::policy::Preset;
use ungov_transport::{Transport, TransportError, TransportStatus};
use zeroize::Zeroizing;

/// Longest identity label accepted.
const MAX_LABEL: usize = 64;

pub type MakeTransport = Box<dyn Fn() -> Result<Arc<dyn Transport>, TransportError> + Send + Sync>;

pub struct Options {
    pub data_dir: PathBuf,
    /// Only peers with this user ID are served.
    pub own_uid: u32,
    /// Argon2 parameters for a new vault (production: [`ungov_core::vault::tuned`]).
    pub kdf: fn() -> Result<KdfParams, Error>,
    /// Called on every unlock; the transport is dropped again on lock.
    pub make_transport: MakeTransport,
    pub engine: EngineConfig,
}

pub struct Daemon {
    opts: Options,
    state: Mutex<State>,
}

/// All requests go through this one lock, so they run one at a time; that also keeps two
/// vault writes from racing.
struct State {
    core: Core,
    transport: Option<Arc<dyn Transport>>,
}

/// `config.toml` (guide 10.1): no identities or relays, only how to reach the network.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub preset: PresetName,
    /// Bridge lines, as `Bridge obfs4 <addr> <fingerprint> cert=… iat-mode=…`.
    #[serde(default)]
    pub bridges: Vec<String>,
    #[serde(default)]
    pub transports: Vec<PtConfig>,
}

#[derive(Debug, Default, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PresetName {
    Fast,
    #[default]
    Balanced,
    Paranoid,
}

impl From<PresetName> for Preset {
    fn from(p: PresetName) -> Self {
        match p {
            PresetName::Fast => Preset::Fast,
            PresetName::Balanced => Preset::Balanced,
            PresetName::Paranoid => Preset::Paranoid,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtConfig {
    pub protocols: Vec<String>,
    pub path: PathBuf,
}

/// No core files and no ptrace by other same-user processes: memory holds keys (guide 10.2).
pub fn disable_core_dumps() -> std::io::Result<()> {
    use rustix::process::{DumpableBehavior, Resource, Rlimit, set_dumpable_behavior, setrlimit};
    let zero = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    setrlimit(Resource::Core, zero)?;
    set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    Ok(())
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn err(code: i64, message: &str) -> RpcError {
    RpcError::new(code, message)
}

/// Fixed messages only: `Db` and `Io` errors can quote paths, and serde errors can quote input.
fn rpc(e: Error) -> RpcError {
    match e {
        Error::Locked => err(code::LOCKED, "locked"),
        Error::WrongPassphrase => err(code::WRONG_PASSPHRASE, "wrong passphrase"),
        Error::NoVault => err(code::NO_VAULT, "no vault yet"),
        Error::VaultExists => err(code::VAULT_EXISTS, "a vault already exists"),
        Error::NoSuchIdentity => err(code::INVALID, "no such identity"),
        Error::LinksIdentities | Error::OrphanDatabase | Error::BadVault(_) => {
            RpcError::new(code::INVALID, e.to_string())
        }
        e => {
            tracing::warn!(error = %e, "request failed");
            err(code::INTERNAL, "internal error")
        }
    }
}

fn params<T: DeserializeOwned>(p: Option<&RawValue>) -> Result<T, RpcError> {
    serde_json::from_str(p.map_or("{}", RawValue::get))
        .map_err(|_| err(code::INVALID_PARAMS, "invalid params"))
}

fn json<T: serde::Serialize>(v: T) -> Result<Value, RpcError> {
    serde_json::to_value(v).map_err(|_| err(code::INTERNAL, "internal error"))
}

impl Daemon {
    pub fn new(opts: Options) -> Result<Arc<Self>, Error> {
        let core = Core::new(&opts.data_dir)?;
        Ok(Arc::new(Self {
            opts,
            state: Mutex::new(State {
                core,
                transport: None,
            }),
        }))
    }

    /// Accept connections until the listener fails.
    pub async fn serve(self: Arc<Self>, listener: UnixListener) -> std::io::Result<()> {
        loop {
            let (stream, _) = listener.accept().await?;
            tokio::spawn(self.clone().connection(stream));
        }
    }

    /// Lock: stop sync, close the database, drop the transport.
    pub async fn shutdown(&self) {
        let mut s = self.state.lock().await;
        s.core.lock().await;
        s.transport = None;
    }

    async fn connection(self: Arc<Self>, stream: UnixStream) {
        // Another user gets the connection closed without a single byte.
        match stream.peer_cred() {
            Ok(c) if c.uid() == self.opts.own_uid => {}
            _ => return,
        }
        let (mut r, mut w) = stream.into_split();
        // Lines carry passphrases. No `BufReader` (its buffer is never wiped); bytes only ever
        // live in `Zeroizing` buffers, and growing copies into a new one instead of reallocating.
        let mut pending = Zeroizing::new(Vec::with_capacity(8192));
        let mut chunk = Zeroizing::new([0u8; 4096]);
        loop {
            let Some(pos) = pending.iter().position(|&b| b == b'\n') else {
                if pending.len() > MAX_LINE {
                    let e = err(code::INVALID_REQUEST, "line too long");
                    let reply = ungov_ipc::response_line::<()>(None, Err(e));
                    let _ = w.write_all(format!("{reply}\n").as_bytes()).await;
                    return;
                }
                match r.read(&mut chunk[..]).await {
                    Ok(0) | Err(_) => return, // closed, possibly in the middle of a line
                    Ok(n) => append_wiped(&mut pending, &chunk[..n]),
                }
                continue;
            };
            if pos > MAX_LINE {
                let e = err(code::INVALID_REQUEST, "line too long");
                let reply = ungov_ipc::response_line::<()>(None, Err(e));
                let _ = w.write_all(format!("{reply}\n").as_bytes()).await;
                return;
            }
            let line = Zeroizing::new(pending[..pos].to_vec());
            // Shifts the rest down in place; the spare capacity is wiped when `pending` drops.
            pending.drain(..=pos);
            let reply = self.handle(&line).await;
            if w.write_all(format!("{reply}\n").as_bytes()).await.is_err() {
                return;
            }
        }
    }

    /// One request line to one response line.
    async fn handle(&self, line: &[u8]) -> String {
        let Ok(text) = std::str::from_utf8(line) else {
            return ungov_ipc::response_line::<()>(None, Err(err(code::PARSE, "not UTF-8")));
        };
        if serde_json::from_str::<&RawValue>(text).is_err() {
            return ungov_ipc::response_line::<()>(None, Err(err(code::PARSE, "not JSON")));
        }
        let req: Request = match serde_json::from_str(text) {
            Ok(r) => r,
            Err(_) => {
                let e = err(code::INVALID_REQUEST, "invalid request");
                return ungov_ipc::response_line::<()>(None, Err(e));
            }
        };
        let result = if req.jsonrpc != "2.0" {
            Err(err(code::INVALID_REQUEST, "jsonrpc must be 2.0"))
        } else {
            self.call(req.method, req.params).await
        };
        ungov_ipc::response_line(Some(req.id), result)
    }

    async fn call(&self, method: &str, p: Option<&RawValue>) -> Result<Value, RpcError> {
        let mut s = self.state.lock().await;
        let s = &mut *s;
        match method {
            "status.get" => {
                let vault = if !s.core.is_locked() {
                    VaultState::Unlocked
                } else if s.core.has_vault() {
                    VaultState::Locked
                } else {
                    VaultState::None
                };
                let network = match &s.transport {
                    None => Network::Off,
                    Some(t) => match t.status().borrow().clone() {
                        TransportStatus::Bootstrapping { percent } => {
                            Network::Bootstrapping { percent }
                        }
                        TransportStatus::Ready => Network::Ready,
                        TransportStatus::Offline { reason } => Network::Offline { reason },
                    },
                };
                json(Status { vault, network })
            }
            "vault.create" => {
                let p: PassParams = params(p)?;
                if s.core.has_vault() {
                    return Err(rpc(Error::VaultExists));
                }
                if p.passphrase.0.expose_secret().is_empty() {
                    return Err(err(code::INVALID, "empty passphrase"));
                }
                block_in_place(|| {
                    let kdf = (self.opts.kdf)()?;
                    s.core.create(&p.passphrase.0, kdf)
                })
                .map_err(rpc)?;
                self.start(s).await?;
                json(())
            }
            "vault.unlock" => {
                let p: PassParams = params(p)?;
                if !s.core.is_locked() {
                    return Err(err(code::INVALID, "already unlocked"));
                }
                block_in_place(|| s.core.unlock(&p.passphrase.0)).map_err(rpc)?;
                self.start(s).await?;
                json(())
            }
            "vault.lock" => {
                s.core.lock().await;
                s.transport = None;
                json(())
            }
            "vault.change_passphrase" => {
                let p: ChangePassphrase = params(p)?;
                if p.new.0.expose_secret().is_empty() {
                    return Err(err(code::INVALID, "empty passphrase"));
                }
                block_in_place(|| s.core.change_passphrase(&p.old.0, &p.new.0)).map_err(rpc)?;
                json(())
            }
            "identity.list" => {
                let list = s.core.store().map_err(rpc)?.identity_list().map_err(rpc)?;
                json(list.into_iter().map(info).collect::<Vec<_>>())
            }
            "identity.create" => {
                let p: IdentityCreate = params(p)?;
                if let Some(l) = &p.label
                    && (l.chars().count() > MAX_LABEL || l.chars().any(char::is_control))
                {
                    return Err(err(
                        code::INVALID,
                        "label too long or has control characters",
                    ));
                }
                let mut store = s.core.store().map_err(rpc)?;
                let id = store
                    .identity_create(p.label.as_deref(), now())
                    .map_err(rpc)?;
                // shortcut: a running engine picks up new identities only at the next unlock;
                // task 4 adds a refresh.
                json(info(id))
            }
            "identity.export" => {
                let p: IdentityExport = params(p)?;
                let ncryptsec = block_in_place(|| s.core.export_identity(p.id, &p.passphrase.0))
                    .map_err(rpc)?;
                json(ungov_ipc::Exported { ncryptsec })
            }
            "relay.list" => {
                let p: IdentityRef = params(p)?;
                let store = s.core.store().map_err(rpc)?;
                known_identity(&store, p.identity)?;
                let relays = store.relays(p.identity).map_err(rpc)?;
                json(
                    relays
                        .into_iter()
                        .map(|r| RelayInfo {
                            url: r.url.to_string(),
                            read: r.read,
                            write: r.write,
                        })
                        .collect::<Vec<_>>(),
                )
            }
            "relay.add" => {
                let p: RelayAdd = params(p)?;
                // Parsed, never fetched: only onion relays exist for us (INV-1).
                let url: OnionUrl = p
                    .url
                    .parse()
                    .map_err(|_| err(code::INVALID, "not an onion relay URL"))?;
                if !p.read && !p.write {
                    return Err(err(code::INVALID, "a relay must be read or write"));
                }
                let mut store = s.core.store().map_err(rpc)?;
                known_identity(&store, p.identity)?;
                store
                    .relay_add(p.identity, &url, p.read, p.write)
                    .map_err(rpc)?;
                json(())
            }
            _ => Err(err(code::METHOD_NOT_FOUND, "method not found")),
        }
    }

    /// After unlock: create the transport and start sync. On failure, lock again.
    async fn start(&self, s: &mut State) -> Result<(), RpcError> {
        let started = (self.opts.make_transport)()
            .map_err(|e| {
                tracing::warn!(error = %e, "transport did not start");
                err(code::INTERNAL, "the anonymity network could not start")
            })
            .and_then(|t| {
                s.core
                    .start_sync(t.clone(), self.opts.engine.clone())
                    .map_err(rpc)?;
                Ok(t)
            });
        match started {
            Ok(t) => {
                s.transport = Some(t);
                Ok(())
            }
            Err(e) => {
                s.core.lock().await;
                Err(e)
            }
        }
    }
}

/// Append without ever freeing an unwiped copy: grow into a new `Zeroizing` buffer.
fn append_wiped(buf: &mut Zeroizing<Vec<u8>>, data: &[u8]) {
    if buf.len() + data.len() > buf.capacity() {
        let mut bigger = Zeroizing::new(Vec::with_capacity(
            (buf.capacity() * 2).max(buf.len() + data.len()),
        ));
        bigger.extend_from_slice(buf);
        *buf = bigger;
    }
    buf.extend_from_slice(data);
}

fn known_identity(store: &ungov_core::Store, id: i64) -> Result<(), RpcError> {
    let ids = store.identity_list().map_err(rpc)?;
    if ids.iter().any(|i| i.id == id) {
        Ok(())
    } else {
        Err(rpc(Error::NoSuchIdentity))
    }
}

fn info(i: ungov_core::Identity) -> IdentityInfo {
    IdentityInfo {
        id: i.id,
        label: i.label,
        npub: i.pubkey.to_bech32().unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_dumps_are_off() {
        disable_core_dumps().unwrap();
        let r = rustix::process::getrlimit(rustix::process::Resource::Core);
        assert_eq!((r.current, r.maximum), (Some(0), Some(0)));
    }

    #[test]
    fn append_wiped_grows_without_reallocating_in_place() {
        let mut b = Zeroizing::new(Vec::with_capacity(4));
        append_wiped(&mut b, b"abc");
        let before = b.as_ptr();
        append_wiped(&mut b, b"defgh");
        assert_eq!(b.as_slice(), b"abcdefgh");
        assert_ne!(b.as_ptr(), before, "grew into a new buffer");
        assert!(b.capacity() >= 8);
    }

    #[test]
    fn config_refuses_unknown_keys() {
        let c: Config = toml::from_str("preset = \"fast\"\nbridges = [\"Bridge x\"]").unwrap();
        assert!(matches!(c.preset, PresetName::Fast));
        assert!(toml::from_str::<Config>("relays = []").is_err());
        assert!(toml::from_str::<Config>("preset = \"turbo\"").is_err());
    }
}
