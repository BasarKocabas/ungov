//! Client daemon: owns the core and answers IPC requests on a Unix socket (guide 10.6).
//!
//! The daemon starts locked. Only `vault.create` / `vault.unlock` open the database and create
//! the transport; `vault.lock` stops sync, closes the database and drops the transport, so a
//! locked daemon has no Tor client and no relay connection (guide 10.2).

mod media;
pub mod memlock;

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use nostr::event::EventId;
use nostr::key::PublicKey;
use nostr::nips::nip19::ToBech32;
use secrecy::ExposeSecret;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use serde_json::value::RawValue;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, Notify, watch};
use tokio::task::block_in_place;
use ungov_core::community;
use ungov_core::social;
use ungov_core::sync::EngineConfig;
use ungov_core::sync::outbox::Pending;
use ungov_core::vault::KdfParams;
use ungov_core::{Core, Error, ProfileFetch};
use ungov_ipc::{
    Author, AuthorPage, ChangePassphrase, ChannelAdd, ChannelInfo, ChannelPrivate, ChannelRef,
    ChannelRename, Channels, Communities, CommunityApprove, CommunityCreate, CommunityCreated,
    CommunityDetail, CommunityDiscover, CommunityInfo, CommunityModeratorSet, CommunityPage,
    CommunityPost, CommunityPostPublish, CommunityPosts, CommunityRef, CommunityReport,
    CommunityThread, CommunityThreadRef, CommunityViewSet, CommunityVote, Contact, Conversation,
    ConversationInfo, Conversations, DEFAULT_MEDIA_CACHE_MAX_MB, Delivery, DmInfo, DmRef, DmSend,
    EventRef, FeedPage, Followed, GroupCreate, GroupCreated, GroupInfo, GroupMember, GroupMembers,
    GroupMessageInfo, GroupMessages, GroupPage, GroupRef, GroupReview, Groups, HistoryRule,
    IdentityCreate, IdentityDelete, IdentityExport, IdentityImport, IdentityInfo, IdentityRef,
    InviteInfo, InviteRef, Invites, KeyRef, MAX_AUTO_FETCH_BYTES, MAX_LINE, MAX_MEDIA_CACHE_MAX_MB,
    MIN_MEDIA_CACHE_MAX_MB, MediaUploadAbort, MediaUploadAck, MediaUploadBegin, MediaUploadChunk,
    MediaUploadStarted, Members, ModerationView, Network, Note, NotePublish, Page, PassParams,
    PastGroupInfo, PastGroups, ProfileInfo, ProfileSet, Published, RETENTION_DAYS, ReactionSet,
    RelayAdd, RelayInfo, RelayRef, ReportReason, Request, RpcError, Settings, Shared, Status,
    ThreadView, VaultState, Vote, code,
};
use ungov_proto::OnionUrl;
use ungov_proto::policy::Preset;
use ungov_transport::{ArtiConfig, PtBinary, Transport, TransportError, TransportStatus};
use zeroize::Zeroizing;

/// Longest identity label accepted.
const MAX_LABEL: usize = 64;
/// How many seconds `publish` steps past events deleted a moment ago.
const MAX_REDO: u32 = 16;
/// `relay.list` counts a relay's refusals over this window, so old ones stop showing.
const RELAY_FAILURE_WINDOW_MS: u64 = 7 * 86_400 * 1000;
/// Cap `community.list` and `community.thread` by actual serialized JSON bytes so untrusted
/// definitions/posts (e.g. control-char escaping or many relays) never exceed `MAX_LINE` (INV-5).
const MAX_COMMUNITY_LIST: usize = 200;
const MAX_COMMUNITY_JSON: usize = 512 * 1024;
/// Serialized JSON cap for note/DM/group-message pages with media attachments (< `MAX_LINE`).
const MAX_PAGE_JSON: usize = 768 * 1024;

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Fedora's obfs4 client (package `obfs4`), used for obfs4 bridges when `config.toml` names
/// no transport of its own.
const OBFS4PROXY: &str = "/usr/bin/obfs4proxy";

pub type MakeTransport =
    Box<dyn Fn(&ArtiConfig) -> Result<Arc<dyn Transport>, TransportError> + Send + Sync>;

pub struct Options {
    pub data_dir: PathBuf,
    /// Only peers with this user ID are served.
    pub own_uid: u32,
    /// Argon2 parameters for a new vault (production: [`ungov_core::vault::tuned`]).
    pub kdf: fn() -> Result<KdfParams, Error>,
    /// Called on every unlock, and when the bridges change, with the Tor configuration of
    /// the current settings; the transport is dropped again on lock.
    pub make_transport: MakeTransport,
    /// The preset is taken from the settings.
    pub engine: EngineConfig,
    /// `config.toml` as read at start; must pass [`Config::policy`].
    pub config: Config,
    /// Where `settings.set` writes and `vault.wipe` deletes. `None`: settings can't be saved.
    pub config_path: Option<PathBuf>,
    /// Hardened mode (`--tor-socks`): the transport is the system tor, so bridges are set in
    /// tor's configuration and `settings.set` refuses them rather than ignore them.
    pub system_tor: bool,
}

pub struct Daemon {
    opts: Options,
    state: Mutex<State>,
    /// Set by `vault.wipe`: every later request is refused, and the daemon exits once the
    /// reply has been written.
    wiped: AtomicBool,
    exit: Notify,
    /// Goes up after every request that took the state lock, and when Tor's status moves:
    /// subscribers then recompute the status and send it if it changed.
    bump: watch::Sender<u64>,
    /// Goes up when welcomes may have been released for mining (`Daemon::mine_welcomes`).
    welcomes: watch::Sender<u64>,
    /// Identities whose key package is being prepared or mined (`Daemon::key_package`): one
    /// at a time, so two never go out in two slots, which would look like two devices.
    key_packages: std::sync::Mutex<std::collections::HashSet<i64>>,
    /// Bumped on `vault.lock`, `vault.wipe`, and shutdown to abort in-flight off-lock media
    /// requests immediately so zero network I/O survives lock (guide 10.2, §8.2).
    pub(crate) lock_gen: watch::Sender<u64>,
    /// Monotonic IPC connection IDs for scoping staged upload sessions.
    next_conn_id: AtomicU64,
    /// Bounded, zeroized staged upload sessions scoped by `(conn_id, identity)`.
    pub(crate) uploads: media::UploadPool,
}

/// What the connection does once a reply is written.
enum After {
    Reply,
    /// `vault.wipe` ran: the daemon exits.
    Exit,
    /// `status.subscribe`: from now on only notifications, starting from these.
    Subscribe(Watch),
}

/// What a subscriber watches, taken under the state lock together with the status it was told.
struct Watch {
    bump: watch::Receiver<u64>,
    data: watch::Receiver<u64>,
    told: Status,
}

/// Bursts (a sync, a restart) become one notification of each kind per interval.
const COALESCE: std::time::Duration = std::time::Duration::from_secs(1);

/// Bumps on drop, so every way out of a locked request counts, errors too.
struct Bumped<'a>(&'a watch::Sender<u64>);

impl Drop for Bumped<'_> {
    fn drop(&mut self) {
        self.0.send_modify(|n| *n = n.wrapping_add(1));
    }
}

fn status(s: &State) -> Status {
    let vault = if !s.core.is_locked() {
        VaultState::Unlocked
    } else if s.core.has_vault() {
        VaultState::Locked
    } else {
        VaultState::None
    };
    let network = match &s.transport {
        None => match &s.tor_error {
            Some(reason) if !s.core.is_locked() => Network::Offline {
                reason: reason.clone(),
            },
            _ => Network::Off,
        },
        Some(t) => match t.status().borrow().clone() {
            TransportStatus::Bootstrapping { percent } => Network::Bootstrapping { percent },
            TransportStatus::Ready => Network::Ready,
            TransportStatus::Offline { reason } => Network::Offline { reason },
        },
    };
    Status {
        vault,
        network,
        memlock_low: memlock::low(),
    }
}

/// All requests go through this one lock, so they run one at a time; that also keeps two
/// vault writes from racing.
struct State {
    core: Core,
    transport: Option<Arc<dyn Transport>>,
    /// The settings in force; `settings.set` changes them.
    config: Config,
    /// Unlocked, but the Tor client could not be made (say, an obfs4 bridge whose binary was
    /// uninstalled): shown as offline, so the bridges can be fixed in Settings.
    tor_error: Option<String>,
    /// Bumped by each `start`: background tasks of an earlier round (key packages, group
    /// commits) stop.
    round: u64,
}

/// `config.toml` (guide 10.1): no identities or relays, only how to reach the network and
/// how long to keep cached events. `settings.set` rewrites it (comments are not kept).
#[derive(Default, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub preset: ungov_ipc::Preset,
    /// Bridge lines, as `Bridge obfs4 <addr> <fingerprint> cert=… iat-mode=…`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bridges: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transports: Vec<PtConfig>,
    /// NIP-13 bits mined on every event: 16 (default, the local minimum) to 24.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pow_bits: Option<u8>,
    /// Cached events by others older than this many days are pruned (30, 90 or 365).
    /// Unset: keep everything.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_days: Option<u32>,
    /// Max declared image size in bytes for UI-view auto-fetch (`0` = click-to-load only, cap 8 MiB).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub media_auto_fetch_max_bytes: u64,
    /// Explicit opt-in to stream sizeless Marmot group media up to `media_auto_fetch_max_bytes`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub media_auto_fetch_group_stream: bool,
    /// Per-identity encrypted media cache budget in MiB (`16..=4096`; unset = 256 MiB).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_cache_max_mb: Option<u32>,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn is_false(v: &bool) -> bool {
    !*v
}

// Not derived: a censor who learns a bridge line blocks it, so it stays out of logs.
impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("preset", &self.preset)
            .field("bridges", &self.bridges.len())
            .field("transports", &self.transports)
            .field("pow_bits", &self.pow_bits)
            .field("retention_days", &self.retention_days)
            .field(
                "media_auto_fetch_max_bytes",
                &self.media_auto_fetch_max_bytes,
            )
            .field(
                "media_auto_fetch_group_stream",
                &self.media_auto_fetch_group_stream,
            )
            .field("media_cache_max_mb", &self.media_cache_max_mb)
            .finish()
    }
}

impl Config {
    /// Effective per-identity encrypted media cache cap in MiB.
    pub fn media_cache_mb(&self) -> u32 {
        self.media_cache_max_mb
            .unwrap_or(DEFAULT_MEDIA_CACHE_MAX_MB)
    }

    /// The publishing policy; also refuses out-of-range retention or media settings.
    pub fn policy(&self) -> Result<ungov_core::Policy, String> {
        if self
            .retention_days
            .is_some_and(|d| !RETENTION_DAYS.contains(&d))
        {
            return Err("retention_days must be 30, 90 or 365".into());
        }
        if self.media_auto_fetch_max_bytes > MAX_AUTO_FETCH_BYTES {
            return Err(format!(
                "media_auto_fetch_max_bytes must be at most {MAX_AUTO_FETCH_BYTES}"
            ));
        }
        let cache_mb = self.media_cache_mb();
        if !(MIN_MEDIA_CACHE_MAX_MB..=MAX_MEDIA_CACHE_MAX_MB).contains(&cache_mb) {
            return Err(format!(
                "media_cache_max_mb must be between {MIN_MEDIA_CACHE_MAX_MB} and {MAX_MEDIA_CACHE_MAX_MB}"
            ));
        }
        let min = ungov_core::ingest::LOCAL_MIN_POW;
        let pow_bits = self.pow_bits.unwrap_or(min);
        // Below the local minimum our events would not count for others; above 24, mining one
        // event takes minutes.
        if !(min..=24).contains(&pow_bits) {
            return Err(format!("pow_bits must be between {min} and 24"));
        }
        Ok(ungov_core::Policy {
            preset: preset(self.preset),
            pow_bits,
            wrap_pow_bits: ungov_core::dm::WRAP_POW,
        })
    }
}

fn preset(p: ungov_ipc::Preset) -> Preset {
    match p {
        ungov_ipc::Preset::Fast => Preset::Fast,
        ungov_ipc::Preset::Balanced => Preset::Balanced,
        ungov_ipc::Preset::Paranoid => Preset::Paranoid,
    }
}

/// Replace `path` atomically with `cfg`: a 0600 file written and synced next to it, then
/// renamed over it. A missing directory is created 0700.
fn write_config(path: &Path, cfg: &Config) -> std::io::Result<()> {
    let dir = path.parent().ok_or(std::io::ErrorKind::InvalidInput)?;
    DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    let text = toml::to_string(cfg).map_err(std::io::Error::other)?;
    let tmp = path.with_extension("toml.new");
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    f.set_permissions(fs::Permissions::from_mode(0o600))?;
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    fs::rename(&tmp, path)
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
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
        Error::LinksIdentities
        | Error::OrphanDatabase
        | Error::BadVault(_)
        | Error::NoSuchEvent
        | Error::NotYours
        | Error::WasDeleted
        | Error::Invalid(_) => RpcError::new(code::INVALID, e.to_string()),
        Error::Media(m) => media::media_rpc(m),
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
        let mut core = Core::new(&opts.data_dir)?;
        core.set_policy(
            opts.config
                .policy()
                .map_err(|_| Error::Invalid("invalid config"))?,
        );
        core.set_media_cache_max_mb(opts.config.media_cache_mb())?;
        let config = opts.config.clone();
        Ok(Arc::new(Self {
            opts,
            state: Mutex::new(State {
                core,
                transport: None,
                config,
                tor_error: None,
                round: 0,
            }),
            wiped: AtomicBool::new(false),
            exit: Notify::new(),
            bump: watch::Sender::new(0),
            welcomes: watch::Sender::new(0),
            key_packages: Default::default(),
            lock_gen: watch::Sender::new(0),
            next_conn_id: AtomicU64::new(1),
            uploads: media::UploadPool::default(),
        }))
    }

    /// Resolves once `vault.wipe` has deleted everything and answered: time to exit.
    pub async fn exited(&self) {
        self.exit.notified().await;
    }

    /// The Tor configuration for `cfg`. Tor state lives in the data directory.
    fn arti(&self, cfg: &Config) -> ArtiConfig {
        let tor = self.opts.data_dir.join("tor");
        let mut transports: Vec<PtBinary> = cfg
            .transports
            .iter()
            .map(|t| PtBinary {
                protocols: t.protocols.clone(),
                path: t.path.clone(),
            })
            .collect();
        if transports.is_empty() && !cfg.bridges.is_empty() && Path::new(OBFS4PROXY).exists() {
            transports.push(PtBinary {
                protocols: vec!["obfs4".into()],
                path: OBFS4PROXY.into(),
            });
        }
        ArtiConfig {
            state_dir: tor.join("state"),
            cache_dir: tor.join("cache"),
            bridges: cfg.bridges.clone(),
            transports,
        }
    }

    fn engine(&self, cfg: &Config) -> EngineConfig {
        EngineConfig {
            preset: preset(cfg.preset),
            retention_days: cfg.retention_days,
            ..self.opts.engine.clone()
        }
    }

    /// Accept connections until the listener fails.
    pub async fn serve(self: Arc<Self>, listener: UnixListener) -> std::io::Result<()> {
        loop {
            let (stream, _) = listener.accept().await?;
            tokio::spawn(self.clone().connection(stream));
        }
    }

    /// Lock: stop sync, close the database, drop the transport.
    /// Abort every in-flight off-lock media request and wipe all staged uploads (guide 10.2).
    fn cancel_inflight(&self) {
        self.lock_gen.send_modify(|n| *n = n.wrapping_add(1));
        self.uploads.clear_all();
    }

    pub async fn shutdown(&self) {
        let mut s = self.state.lock().await;
        self.cancel_inflight();
        s.core.lock().await;
        s.transport = None;
    }

    async fn connection(self: Arc<Self>, stream: UnixStream) {
        // Another user gets the connection closed without a single byte.
        match stream.peer_cred() {
            Ok(c) if c.uid() == self.opts.own_uid => {}
            _ => return,
        }
        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        struct ConnCleanup<'a>(&'a Daemon, u64);
        impl Drop for ConnCleanup<'_> {
            fn drop(&mut self) {
                self.0.uploads.clear_connection(self.1);
            }
        }
        let _cleanup = ConnCleanup(&self, conn_id);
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
            let mut after = After::Reply;
            let reply = self.handle(conn_id, &line, &mut after).await;
            let sent = w.write_all(format!("{reply}\n").as_bytes()).await;
            match after {
                // Only the connection that wiped: its reply is written before the daemon exits.
                After::Exit => {
                    self.exit.notify_one();
                    return;
                }
                After::Subscribe(watch) if sent.is_ok() => {
                    // Anything sent after the subscribe ends it, already-read bytes too.
                    if !pending.is_empty() {
                        return;
                    }
                    // The read buffers may hold an earlier passphrase: gone before a
                    // subscription that can last for days. Drop any staged uploads too.
                    self.uploads.clear_connection(conn_id);
                    drop((pending, chunk, line));
                    return self.notify(r, w, watch).await;
                }
                _ if sent.is_err() => return,
                _ => {}
            }
        }
    }

    /// A subscribed connection: `status.changed` when the status differs from what the
    /// client was last told, `data.changed` when the database changed, each at most once
    /// per [`COALESCE`]. Ends when the client closes or sends anything.
    async fn notify(
        &self,
        mut r: tokio::net::unix::OwnedReadHalf,
        mut w: tokio::net::unix::OwnedWriteHalf,
        mut watch: Watch,
    ) {
        // Drain more than one byte so a short unexpected write (like `"x\n"`) does not
        // leave unread bytes in the kernel socket buffer on close (which raises ECONNRESET
        // instead of EOF on Linux AF_UNIX). Zeroized in case a client sends sensitive text.
        let mut discard = Zeroizing::new([0u8; 64]);
        loop {
            // `changed` marks what it saw as seen: remember which one woke us.
            let mut data = tokio::select! {
                c = watch.bump.changed() => if c.is_err() { return } else { false },
                c = watch.data.changed() => if c.is_err() { return } else { true },
                _ = r.read(&mut discard[..]) => return,
            };
            tokio::select! {
                () = tokio::time::sleep(COALESCE) => {}
                _ = r.read(&mut discard[..]) => return,
            }
            data |= watch.data.has_changed().unwrap_or(false);
            watch.data.mark_unchanged();
            watch.bump.mark_unchanged();
            let now = status(&*self.state.lock().await);
            let mut out = String::new();
            if now != watch.told {
                let note = serde_json::json!({
                    "jsonrpc": "2.0", "method": "status.changed", "params": now
                });
                out.push_str(&format!("{note}\n"));
                watch.told = now;
            }
            if data {
                out.push_str("{\"jsonrpc\":\"2.0\",\"method\":\"data.changed\"}\n");
            }
            if !out.is_empty() && w.write_all(out.as_bytes()).await.is_err() {
                return;
            }
        }
    }

    /// One request line to one response line.
    async fn handle(self: &Arc<Self>, conn_id: u64, line: &[u8], after: &mut After) -> String {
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
            self.call(conn_id, req.method, req.params, after).await
        };
        let line = ungov_ipc::response_line(Some(req.id), result);
        if line.len() > MAX_LINE {
            let e = err(code::INTERNAL, "response too large");
            return ungov_ipc::response_line::<()>(Some(req.id), Err(e));
        }
        line
    }

    async fn call(
        self: &Arc<Self>,
        conn_id: u64,
        method: &str,
        p: Option<&RawValue>,
        after: &mut After,
    ) -> Result<Value, RpcError> {
        if self.wiped.load(Ordering::SeqCst) {
            return Err(err(
                code::INVALID,
                "all data was deleted; the daemon is exiting",
            ));
        }
        if let Some(r) = self.call_unlocked(conn_id, method, p).await {
            return r;
        }
        // Declared first, so it bumps after the lock below is released.
        let _bumped = Bumped(&self.bump);
        let mut s = self.state.lock().await;
        let s = &mut *s;
        // `vault.wipe` may have finished while this request waited for the lock.
        if self.wiped.load(Ordering::SeqCst) {
            return Err(err(
                code::INVALID,
                "all data was deleted; the daemon is exiting",
            ));
        }
        match method {
            "status.get" => json(status(s)),
            "status.subscribe" => {
                // Both taken before the status is read: nothing can change in between unseen.
                let mut bump = self.bump.subscribe();
                bump.mark_unchanged();
                let mut data = s.core.changes();
                data.mark_unchanged();
                let told = status(s);
                *after = After::Subscribe(Watch {
                    bump,
                    data,
                    told: told.clone(),
                });
                json(told)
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
                self.cancel_inflight();
                s.core.lock().await;
                s.transport = None;
                s.tor_error = None;
                json(())
            }
            "vault.wipe" => {
                let p: PassParams = params(p)?;
                block_in_place(|| s.core.check_passphrase(&p.passphrase.0)).map_err(rpc)?;
                self.cancel_inflight();
                s.core.lock().await;
                s.transport = None;
                // From here on nothing this daemon holds is valid: it exits after replying,
                // even if a file could not be deleted.
                self.wiped.store(true, Ordering::SeqCst);
                *after = After::Exit;
                // Arti's runtime stops in the background: a state write still in flight can
                // put a file back in `tor/`. One more pass after it has settled.
                let gone = block_in_place(|| {
                    self.wipe_files().or_else(|_| {
                        std::thread::sleep(std::time::Duration::from_secs(1));
                        self.wipe_files()
                    })
                });
                gone.map_err(|e| {
                    tracing::warn!(error = %e.kind(), "wipe incomplete");
                    err(code::INTERNAL, "some files could not be deleted")
                })?;
                json(())
            }
            "settings.get" => json(Settings {
                preset: s.config.preset,
                bridges: s.config.bridges.clone(),
                retention_days: s.config.retention_days,
                media_auto_fetch_max_bytes: s.config.media_auto_fetch_max_bytes,
                media_auto_fetch_group_stream: s.config.media_auto_fetch_group_stream,
                media_cache_max_mb: s.config.media_cache_mb(),
            }),
            "settings.set" => {
                let p: Settings = params(p)?;
                self.settings_set(s, p).await?;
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
                check_label(p.label.as_deref())?;
                let id = s.core.identity_create(p.label.as_deref()).map_err(rpc)?;
                json(info(id))
            }
            "identity.import" => {
                let p: IdentityImport = params(p)?;
                check_label(p.label.as_deref())?;
                let (key, pass) = (p.ncryptsec.0.expose_secret(), &p.passphrase.0);
                let id = block_in_place(|| s.core.import_identity(key, pass, p.label.as_deref()))
                    .map_err(rpc)?;
                json(info(id))
            }
            "identity.export" => {
                let p: IdentityExport = params(p)?;
                let ncryptsec = block_in_place(|| s.core.export_identity(p.id, &p.passphrase.0))
                    .map_err(rpc)?;
                json(ungov_ipc::Exported { ncryptsec })
            }
            "identity.delete" => {
                let p: IdentityDelete = params(p)?;
                block_in_place(|| s.core.delete_identity(p.id, &p.passphrase.0)).map_err(rpc)?;
                self.uploads.clear_identity(p.id);
                // Cancel any in-flight off-lock media fetch/upload that was started for the
                // deleted identity before its passphrase was verified.
                self.lock_gen.send_modify(|n| *n = n.wrapping_add(1));
                json(())
            }
            "relay.list" => {
                let p: IdentityRef = params(p)?;
                let store = s.core.store().map_err(rpc)?;
                known_identity(&store, p.identity)?;
                let relays = store.relays(p.identity).map_err(rpc)?;
                let since = now_ms().saturating_sub(RELAY_FAILURE_WINDOW_MS);
                let list = relays
                    .into_iter()
                    .map(|r| {
                        let h = store.relay_status(p.identity, r.id, since).map_err(rpc)?;
                        Ok(RelayInfo {
                            url: r.url.to_string(),
                            read: r.read,
                            write: r.write,
                            inbox: r.inbox,
                            last_synced_at: h.last_synced_at,
                            queued: h.queued,
                            failed: h.failed,
                            last_error: h.last_error,
                            fail_streak: h.fail_streak,
                            inbox_error: r
                                .inbox
                                .then(|| s.core.inbox_error(p.identity, r.id))
                                .flatten(),
                        })
                    })
                    .collect::<Result<Vec<_>, RpcError>>()?;
                json(list)
            }
            "relay.add" => {
                let p: RelayAdd = params(p)?;
                // Parsed, never fetched: only onion relays exist for us (INV-1).
                let url = onion(&p.url)?;
                s.core
                    .relay_add(p.identity, &url, p.read, p.write, p.inbox)
                    .map_err(rpc)?;
                if p.write {
                    // The user's own step: publishing right after it links nothing new. Mined
                    // without the lock, after this answer.
                    let (me, identity, round) = (self.clone(), p.identity, s.round);
                    tokio::spawn(async move {
                        if let Err(e) = me.key_package(identity, false, round).await {
                            tracing::debug!(error = %e, "key package not published");
                        }
                    });
                }
                json(())
            }
            "relay.remove" => {
                let p: RelayRef = params(p)?;
                let url = onion(&p.url)?;
                json(s.core.relay_remove(p.identity, &url).map_err(rpc)?)
            }
            "identity.share" => {
                let p: IdentityRef = params(p)?;
                let nprofile = s.core.share(p.identity).map_err(rpc)?;
                json(Shared { nprofile })
            }
            "profile.get" => {
                let p: KeyRef = params(p)?;
                let (pk, _) = social::parse_contact(&p.pubkey).map_err(rpc)?;
                let prof = s.core.profile(&pk).map_err(rpc)?;
                json(ProfileInfo {
                    author: author(&prof.author),
                    about: prof.about,
                    banner: prof
                        .banner
                        .as_ref()
                        .map(|pm| Box::new(media::profile_media_out(None, None, pm))),
                })
            }
            "follow.list" | "mute.list" => {
                let p: IdentityRef = params(p)?;
                let store = s.core.store().map_err(rpc)?;
                known_identity(&store, p.identity)?;
                let keys = if method == "follow.list" {
                    store.follows(p.identity)
                } else {
                    store.mutes(p.identity)
                }
                .map_err(rpc)?;
                let authors = keys
                    .iter()
                    .map(|k| social::author(&store, k).map(|a| author(&a)))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(rpc)?;
                json(authors)
            }
            "follow.add" => {
                let p: Contact = params(p)?;
                let (pk, hints) = s.core.follow_add(p.identity, &p.contact).map_err(rpc)?;
                json(Followed {
                    npub: npub(&pk),
                    hints: hints.iter().map(ToString::to_string).collect(),
                })
            }
            "follow.remove" => {
                let p: Contact = params(p)?;
                s.core.follow_remove(p.identity, &p.contact).map_err(rpc)?;
                json(())
            }
            "mute.add" | "mute.remove" => {
                let p: Contact = params(p)?;
                let (pk, _) = social::parse_contact(&p.contact).map_err(rpc)?;
                let mut store = s.core.store().map_err(rpc)?;
                known_identity(&store, p.identity)?;
                if method == "mute.add" {
                    store.mute_add(p.identity, &pk)
                } else {
                    store.mute_remove(p.identity, &pk)
                }
                .map_err(rpc)?;
                json(())
            }
            "dm.list" => {
                let p: DmRef = params(p)?;
                let (peer, _) = social::parse_contact(&p.peer).map_err(rpc)?;
                let (messages, mut more) = s.core.dm_list(p.identity, &peer).map_err(rpc)?;
                let peer = s.core.profile(&peer).map_err(rpc)?;
                let mut kept = Vec::with_capacity(messages.len());
                let mut json_bytes = 0usize;
                for m in messages.into_iter().rev() {
                    let media_info = m
                        .media
                        .as_ref()
                        .map(|att| media::dm_media_out(&s.core, p.identity, &m.rumor_id, att));
                    let item = DmInfo {
                        id: m.rumor_id.to_hex(),
                        from_me: m.state == "sent",
                        created_at: m.created_at,
                        text: m.content,
                        truncated: m.truncated,
                        delivery: m.delivery.map(delivery),
                        media: media_info,
                    };
                    let bytes = serde_json::to_string(&item)
                        .map_err(|_| err(code::INTERNAL, "internal error"))?
                        .len()
                        + 1;
                    if !kept.is_empty() && json_bytes + bytes > MAX_PAGE_JSON {
                        more = true;
                        break;
                    }
                    json_bytes += bytes;
                    kept.push(item);
                }
                kept.reverse();
                json(Conversation {
                    peer: author_for(&s.core, p.identity, &peer.author),
                    messages: kept,
                    more,
                })
            }
            "dm.conversations" => {
                let p: IdentityRef = params(p)?;
                let (list, more) = s.core.dm_conversations(p.identity).map_err(rpc)?;
                let conversations = list
                    .into_iter()
                    .map(|(peer, last_at)| {
                        Ok(ConversationInfo {
                            peer: author(&s.core.profile(&peer).map_err(rpc)?.author),
                            last_at,
                        })
                    })
                    .collect::<Result<_, RpcError>>()?;
                json(Conversations {
                    conversations,
                    more,
                })
            }
            "group.list" => {
                let p: IdentityRef = params(p)?;
                let me = s.core.store().map_err(rpc)?.identity_pubkey(p.identity);
                let me = me.map_err(rpc)?;
                let groups = s.core.group_list(p.identity).map_err(rpc)?;
                // Private channels are groups too; each is linked from its workspace's
                // directory (local reads only).
                // Only where the linked group's members are all in the workspace: any workspace
                // admin can name any group id in the directory, and must not be able to file
                // an unrelated group of ours under the workspace (invariant review, task 6).
                let mut channel_of = std::collections::HashMap::new();
                for w in groups.iter().filter(|g| !g.broken) {
                    let dir = s
                        .core
                        .group_channels(p.identity, &w.group_id)
                        .map_err(rpc)?;
                    for c in dir.channels {
                        let Some(private) = c.private_group else {
                            continue;
                        };
                        let inside =
                            groups
                                .iter()
                                .find(|g| g.group_id == private)
                                .is_some_and(|g| {
                                    !g.broken && g.members.iter().all(|m| w.members.contains(m))
                                });
                        if inside && private != w.group_id {
                            channel_of.insert(private, hex(&w.group_id));
                        }
                    }
                }
                json(Groups {
                    groups: groups
                        .into_iter()
                        .map(|g| {
                            let id = hex(&g.group_id);
                            let avatar = g
                                .avatar
                                .as_ref()
                                .map(|av| media::group_avatar_out(&s.core, p.identity, &id, av));
                            GroupInfo {
                                channel_of: channel_of.get(&g.group_id).cloned(),
                                id,
                                admin: g.admins.contains(&me),
                                members: g.members.len() as u32,
                                name: g.name,
                                epoch: g.epoch,
                                history: rule_out(g.history),
                                rule_changed: g.rule_changed,
                                broken: g.broken,
                                media_servers: g
                                    .media_servers
                                    .into_iter()
                                    .map(|u| u.to_string())
                                    .collect(),
                                avatar,
                            }
                        })
                        .collect(),
                })
            }
            "group.members" => {
                let p: GroupRef = params(p)?;
                let gid = group_id(&p.group)?;
                let g = s.core.group_summary(p.identity, &gid).map_err(rpc)?;
                let members = g
                    .members
                    .iter()
                    .map(|pk| {
                        Ok(GroupMember {
                            author: author(&s.core.profile(pk).map_err(rpc)?.author),
                            admin: g.admins.contains(pk),
                        })
                    })
                    .collect::<Result<_, RpcError>>()?;
                json(Members { members })
            }
            "group.invites" => {
                let p: IdentityRef = params(p)?;
                let invites = s
                    .core
                    .group_invites(p.identity)
                    .map_err(rpc)?
                    .into_iter()
                    .map(|i| {
                        Ok(InviteInfo {
                            id: i.wrap_id.to_hex(),
                            inviter: author(&s.core.profile(&i.inviter).map_err(rpc)?.author),
                            received_at: i.received_at,
                            reviewed: i.group.is_some(),
                        })
                    })
                    .collect::<Result<_, RpcError>>()?;
                let held = s.core.group_invites_held(p.identity).map_err(rpc)?;
                json(Invites { invites, held })
            }
            "group.decline" => {
                let p: InviteRef = params(p)?;
                let wrap = event_id(&p.invite)?;
                s.core.group_decline(p.identity, &wrap).map_err(rpc)?;
                json(())
            }
            "group.messages" => {
                let p: GroupPage = params(p)?;
                let gid = group_id(&p.group)?;
                let gid_hex = hex(&gid);
                let me = s.core.store().map_err(rpc)?.identity_pubkey(p.identity);
                let me = me.map_err(rpc)?;
                let limit = p.limit.unwrap_or(100) as usize;
                let before = p.before.as_deref().map(cursor_parse).transpose()?;
                let (list, mut more) = s
                    .core
                    .group_messages(
                        p.identity,
                        &gid,
                        p.channel.as_deref(),
                        before.as_ref(),
                        limit,
                    )
                    .map_err(rpc)?;
                let mut kept: Vec<(ungov_core::store::MessageCursor, GroupMessageInfo)> =
                    Vec::with_capacity(list.len());
                let mut json_bytes = 0usize;
                for m in list.into_iter().rev() {
                    let cur = m.cursor();
                    let sender = PublicKey::from_slice(&m.sender)
                        .map_err(|_| err(code::INTERNAL, "internal error"))?;
                    let from_me = sender == me;
                    // A held-back send has MDK's intent id, which no outbox row names.
                    let delivery = match EventId::from_slice(&m.message_id) {
                        Ok(id) if from_me => s
                            .core
                            .store()
                            .map_err(rpc)?
                            .event_delivery(p.identity, &id, "groups")
                            .map_err(rpc)?
                            .map(delivery),
                        _ => None,
                    };
                    let media_list = m
                        .media
                        .iter()
                        .map(|att| media::group_media_out(&s.core, p.identity, &gid_hex, att))
                        .collect();
                    let item = GroupMessageInfo {
                        id: hex(&m.message_id),
                        sender: author_for(
                            &s.core,
                            p.identity,
                            &s.core.profile(&sender).map_err(rpc)?.author,
                        ),
                        from_me,
                        created_at: m.created_at,
                        text: m.content,
                        delivery,
                        media: media_list,
                    };
                    let bytes = serde_json::to_string(&item)
                        .map_err(|_| err(code::INTERNAL, "internal error"))?
                        .len()
                        + 1;
                    if !kept.is_empty() && json_bytes + bytes > MAX_PAGE_JSON {
                        more = true;
                        break;
                    }
                    json_bytes += bytes;
                    kept.push((cur, item));
                }
                kept.reverse();
                let cursor = kept
                    .first()
                    .filter(|_| more)
                    .map(|(cur, _)| cursor_format(cur));
                let messages = kept.into_iter().map(|(_, m)| m).collect();
                json(GroupMessages {
                    messages,
                    more,
                    cursor,
                })
            }
            "group.confirm" => {
                let p: InviteRef = params(p)?;
                let wrap = event_id(&p.invite)?;
                let gid = s.core.group_confirm(p.identity, &wrap).await.map_err(rpc)?;
                json(GroupCreated {
                    group: hex(&gid),
                    channel: None,
                })
            }
            "group.past" => {
                let p: IdentityRef = params(p)?;
                let groups = s
                    .core
                    .group_past_list(p.identity)
                    .map_err(rpc)?
                    .into_iter()
                    .map(|g| PastGroupInfo {
                        id: hex(&g.group_id),
                        name: g.name,
                        voluntary: g.voluntary,
                        ended_at: g.ended_at,
                        messages: g.messages,
                    })
                    .collect();
                json(PastGroups { groups })
            }
            "group.past_delete" => {
                let p: GroupRef = params(p)?;
                let gid = group_id(&p.group)?;
                s.core.group_past_delete(p.identity, &gid).map_err(rpc)?;
                json(())
            }
            "group.leave" => {
                let p: GroupRef = params(p)?;
                let gid = group_id(&p.group)?;
                s.core.group_leave(p.identity, &gid).await.map_err(rpc)?;
                json(())
            }
            "group.remove" => {
                let p: GroupMembers = params(p)?;
                let gid = group_id(&p.group)?;
                check_count(&p.members, 1)?;
                let members = p
                    .members
                    .iter()
                    .map(|m| social::parse_contact(m).map(|(pk, _)| pk))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(rpc)?;
                s.core
                    .group_remove(p.identity, &gid, &members)
                    .await
                    .map_err(rpc)?;
                json(())
            }
            "channel.list" => {
                let p: GroupRef = params(p)?;
                let gid = group_id(&p.group)?;
                let dir = s.core.group_channels(p.identity, &gid).map_err(rpc)?;
                let channels = dir
                    .channels
                    .into_iter()
                    .map(|c| {
                        let joined = match &c.private_group {
                            Some(g) => s.core.group_joined(p.identity, g).map_err(rpc)?,
                            // A public channel is open to every workspace member.
                            None => true,
                        };
                        Ok(ChannelInfo {
                            id: c.id,
                            name: c.name,
                            private: c.private_group.is_some(),
                            joined,
                            group: c.private_group.as_deref().map(hex),
                        })
                    })
                    .collect::<Result<_, RpcError>>()?;
                json(Channels { channels })
            }
            "channel.add" => {
                let p: ChannelAdd = params(p)?;
                let gid = group_id(&p.group)?;
                let id = s
                    .core
                    .channel_add(p.identity, &gid, &p.name)
                    .await
                    .map_err(rpc)?;
                json(GroupCreated {
                    group: p.group,
                    channel: Some(id),
                })
            }
            "channel.rename" => {
                let p: ChannelRename = params(p)?;
                let gid = group_id(&p.group)?;
                s.core
                    .channel_rename(p.identity, &gid, &p.channel, &p.name)
                    .await
                    .map_err(rpc)?;
                json(())
            }
            "channel.remove" => {
                let p: ChannelRef = params(p)?;
                let gid = group_id(&p.group)?;
                s.core
                    .channel_remove(p.identity, &gid, &p.channel)
                    .await
                    .map_err(rpc)?;
                json(())
            }
            "feed.page" => {
                let p: FeedPage = params(p)?;
                if p.url.is_some() {
                    return Err(err(code::INVALID_PARAMS, "invalid params"));
                }
                let limit = p.limit.unwrap_or(50) as usize;
                let page = s
                    .core
                    .home(p.identity, p.cursor.as_deref(), limit)
                    .map_err(rpc)?;
                json(page_of(&s.core, p.identity, &page)?)
            }
            "feed.author" => {
                let p: AuthorPage = params(p)?;
                let limit = p.limit.unwrap_or(50) as usize;
                let page = s
                    .core
                    .author_page(p.identity, &p.pubkey, p.cursor.as_deref(), limit)
                    .map_err(rpc)?;
                json(page_of(&s.core, p.identity, &page)?)
            }
            "community.list" => {
                let p: IdentityRef = params(p)?;
                let all = s.core.community_list(p.identity).map_err(rpc)?;
                let store = s.core.store().map_err(rpc)?;
                let mut out = Vec::new();
                let mut json_bytes = 0usize;
                let mut more = false;
                for c in &all {
                    if out.len() >= MAX_COMMUNITY_LIST {
                        more = true;
                        break;
                    }
                    let item = community_info(&store, c)?;
                    let bytes = serde_json::to_string(&item)
                        .map_err(|_| err(code::INTERNAL, "internal error"))?
                        .len()
                        + 1;
                    if !out.is_empty() && json_bytes + bytes > MAX_COMMUNITY_JSON {
                        more = true;
                        break;
                    }
                    json_bytes += bytes;
                    out.push(item);
                }
                json(Communities {
                    communities: out,
                    more,
                })
            }
            "community.get" => {
                let p: CommunityRef = params(p)?;
                let (id, _) = community_ref(&p.community)?;
                let c = s.core.community_get(p.identity, &id).map_err(rpc)?;
                let store = s.core.store().map_err(rpc)?;
                let info = community_info(&store, &c)?;
                let definition_moderators = c
                    .definition_moderators
                    .iter()
                    .map(|pk| social::author(&store, pk).map(|a| author(&a)))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(rpc)?;
                let trusted_moderators = c
                    .trusted_moderators
                    .iter()
                    .map(|pk| social::author(&store, pk).map(|a| author(&a)))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(rpc)?;
                json(CommunityDetail {
                    info,
                    definition_moderators,
                    trusted_moderators,
                })
            }
            "community.join" => {
                let p: CommunityRef = params(p)?;
                let (id, _) = community_ref(&p.community)?;
                s.core.community_join(p.identity, &id).map_err(rpc)?;
                json(())
            }
            "community.leave" => {
                let p: CommunityRef = params(p)?;
                let (id, _) = community_ref(&p.community)?;
                let left = s.core.community_leave(p.identity, &id).map_err(rpc)?;
                json(left)
            }
            "community.posts" => {
                let p: CommunityPosts = params(p)?;
                let (id, _) = community_ref(&p.community)?;
                let limit = p.limit.unwrap_or(50) as usize;
                let page = s
                    .core
                    .community_posts(p.identity, &id, p.cursor.as_deref(), limit)
                    .map_err(rpc)?;
                json(community_page_of(&s.core, p.identity, &page)?)
            }
            "community.thread" => {
                let p: CommunityThreadRef = params(p)?;
                let (id, _) = community_ref(&p.community)?;
                let post_id = event_id(&p.post_id)?;
                let t = s
                    .core
                    .community_thread(p.identity, &id, &post_id)
                    .map_err(rpc)?;
                let all_posts = community_posts_of(&s.core, p.identity, &t.posts)?;
                let mut posts = Vec::with_capacity(all_posts.len());
                let mut json_bytes = 0usize;
                let mut more = t.more;
                for item in all_posts {
                    let bytes = serde_json::to_string(&item)
                        .map_err(|_| err(code::INTERNAL, "internal error"))?
                        .len()
                        + 1;
                    if !posts.is_empty() && json_bytes + bytes > MAX_COMMUNITY_JSON {
                        more = true;
                        break;
                    }
                    json_bytes += bytes;
                    posts.push(item);
                }
                json(CommunityThread {
                    community: t.community.coord(),
                    root: t.root.to_hex(),
                    posts,
                    more,
                })
            }
            "community.view_set" => {
                let p: CommunityViewSet = params(p)?;
                let (id, _) = community_ref(&p.community)?;
                s.core
                    .community_view_set(p.identity, &id, mod_view_in(p.view))
                    .map_err(rpc)?;
                json(())
            }
            "community.moderator_set" => {
                let p: CommunityModeratorSet = params(p)?;
                let (id, _) = community_ref(&p.community)?;
                let (pk, _) = social::parse_contact(&p.moderator).map_err(rpc)?;
                s.core
                    .community_moderator_set(p.identity, &id, &pk, p.trust)
                    .map_err(rpc)?;
                json(())
            }
            "media.server_list" => {
                let p: IdentityRef = params(p)?;
                json(Daemon::media_server_list_info(&s.core, p.identity)?)
            }
            "media.upload_begin" => {
                let p: MediaUploadBegin = params(p)?;
                let store = s.core.store().map_err(rpc)?;
                known_identity(&store, p.identity)?;
                drop(store);
                let upload_id = self
                    .uploads
                    .begin(conn_id, p.identity, p.filename.as_deref())?;
                json(MediaUploadStarted { upload_id })
            }
            "media.upload_chunk" => {
                let p: MediaUploadChunk = params(p)?;
                if s.core.is_locked() {
                    return Err(rpc(Error::Locked));
                }
                let received = self
                    .uploads
                    .chunk(conn_id, &p.upload_id, p.seq, &p.data_b64)?;
                json(MediaUploadAck { received })
            }
            "media.upload_abort" => {
                let p: MediaUploadAbort = params(p)?;
                self.uploads.abort(conn_id, &p.upload_id)?;
                json(())
            }
            "media.cache_stats" => {
                let p: IdentityRef = params(p)?;
                json(Daemon::media_cache_stats_info(&s.core, p.identity)?)
            }
            "media.cache_clear" => {
                let p: IdentityRef = params(p)?;
                json(Daemon::media_cache_cleared(&s.core, p.identity)?)
            }
            _ => Err(err(code::METHOD_NOT_FOUND, "method not found")),
        }
    }

    /// Methods that mine or read from relays: the state lock is held only for the quick
    /// steps, so `vault.lock` and other requests never wait for PoW or a slow relay. If the
    /// vault is locked in between, the next step fails with `LOCKED` (and lock has already
    /// stopped the read).
    async fn call_unlocked(
        &self,
        conn_id: u64,
        method: &str,
        p: Option<&RawValue>,
    ) -> Option<Result<Value, RpcError>> {
        let r = match method {
            "note.publish" => {
                self.publish(|core| {
                    let p: NotePublish = params(p)?;
                    let parent = p.reply_to.as_deref().map(event_id).transpose()?;
                    let atts: Vec<ungov_core::media::UploadRef> = p
                        .attachments
                        .iter()
                        .map(media::upload_ref_in)
                        .collect::<Result<_, _>>()?;
                    core.prepare_post_with_media(p.identity, &p.content, parent.as_ref(), &atts)
                        .map(Some)
                        .map_err(rpc)
                })
                .await
            }
            "picture.publish" => self.picture_publish(p).await,
            "reaction.set" => {
                self.publish(|core| {
                    let p: ReactionSet = params(p)?;
                    let target = event_id(&p.target)?;
                    core.prepare_react(p.identity, &target, p.like).map_err(rpc)
                })
                .await
            }
            "event.delete" => {
                self.publish(|core| {
                    let p: EventRef = params(p)?;
                    let id = event_id(&p.id)?;
                    core.prepare_delete(p.identity, &id).map(Some).map_err(rpc)
                })
                .await
            }
            "profile.set" => {
                self.publish(|core| {
                    let p: ProfileSet = params(p)?;
                    let pic = p.picture.as_ref().map(media::upload_ref_in).transpose()?;
                    let ban = p.banner.as_ref().map(media::upload_ref_in).transpose()?;
                    core.prepare_profile_with_media(
                        p.identity,
                        p.name.as_deref(),
                        p.about.as_deref(),
                        pic.as_ref(),
                        ban.as_ref(),
                    )
                    .map(Some)
                    .map_err(rpc)
                })
                .await
            }
            "community.create" => self.community_create(p).await,
            "community.post" => {
                self.publish(|core| {
                    let p: CommunityPostPublish = params(p)?;
                    let (id, _) = community_ref(&p.community)?;
                    let parent = p.reply_to.as_deref().map(event_id).transpose()?;
                    let atts: Vec<ungov_core::media::UploadRef> = p
                        .attachments
                        .iter()
                        .map(media::upload_ref_in)
                        .collect::<Result<_, _>>()?;
                    core.prepare_community_post_with_media(
                        p.identity,
                        &id,
                        &p.content,
                        parent.as_ref(),
                        &atts,
                    )
                    .map(Some)
                    .map_err(rpc)
                })
                .await
            }
            "community.vote" => {
                self.publish_many(|core| {
                    let p: CommunityVote = params(p)?;
                    let target = event_id(&p.target)?;
                    core.prepare_community_vote(p.identity, &target, vote_in(p.vote))
                        .map_err(rpc)
                })
                .await
            }
            "community.approve" => {
                self.publish(|core| {
                    let p: CommunityApprove = params(p)?;
                    let (id, _) = community_ref(&p.community)?;
                    let post_id = event_id(&p.post_id)?;
                    core.prepare_community_approve(p.identity, &id, &post_id)
                        .map(Some)
                        .map_err(rpc)
                })
                .await
            }
            "community.report" => {
                self.publish(|core| {
                    let p: CommunityReport = params(p)?;
                    let (id, _) = community_ref(&p.community)?;
                    let post_id = event_id(&p.post_id)?;
                    let reason = p.reason.map(report_reason_in).unwrap_or_default();
                    core.prepare_community_report(
                        p.identity,
                        &id,
                        &post_id,
                        reason,
                        p.note.as_deref().unwrap_or(""),
                    )
                    .map(Some)
                    .map_err(rpc)
                })
                .await
            }
            "community.fetch" => self.community_fetch(p).await,
            "community.discover" => self.community_discover(p).await,
            "dm.send" => self.dm_send(conn_id, p).await,
            "group.create" => self.group_create(p).await,
            "group.invite" => self.group_invite(p).await,
            "group.accept" => self.group_accept(p).await,
            "group.review" => self.group_review(p).await,
            "group.send" => self.group_send(conn_id, p).await,
            "group.media_servers_set" => self.group_media_servers_set(p).await,
            "group.avatar_set" => self.group_avatar_set(conn_id, p).await,
            "channel.create_private" => self.channel_private(p).await,
            "feed.relay" => self.relay_view(p).await,
            "thread.get" => self.thread(p).await,
            "profile.fetch" => self.profile_fetch(p).await,
            "media.server_add" => self.media_server_add(p).await,
            "media.server_remove" => self.media_server_remove(p).await,
            "media.upload_commit" => self.media_upload_commit(conn_id, p).await,
            "media.fetch" => self.media_fetch(p).await,
            "media.image" => self.media_image(p).await,
            "media.read_chunk" => self.media_read_chunk(p).await,
            "media.delete" => self.media_delete(p).await,
            _ => return None,
        };
        Some(r)
    }

    /// Look up the peer's inbox list (a relay read, without the lock), prepare under the lock,
    /// mine both wraps without it, store and queue under it again.
    async fn dm_send(&self, conn_id: u64, p: Option<&RawValue>) -> Result<Value, RpcError> {
        let mut p: DmSend = params(p)?;
        if let Some(upload_id) = p.attachment.take() {
            return self.dm_send_media(conn_id, p, upload_id).await;
        }
        let (peer, rx) = self
            .state
            .lock()
            .await
            .core
            .dm_lookup(p.identity, &p.peer)
            .map_err(rpc)?;
        if let Some(rx) = rx {
            let _ = rx.await;
        }
        let pending = self
            .state
            .lock()
            .await
            .core
            .prepare_dm(p.identity, &peer, &p.text)
            .map_err(rpc)?;
        let mined = tokio::task::spawn_blocking(move || pending.mine())
            .await
            .map_err(|_| err(code::INTERNAL, "internal error"))?
            .map_err(rpc)?;
        let id = self.state.lock().await.core.dm_finish(mined).map_err(rpc)?;
        json(published(Some(id)))
    }

    /// Mine one pending event outside the lock and finish it under the lock, stepping past
    /// recently deleted events when re-publishing inside one rounding window.
    async fn mine_and_finish(&self, mut pending: Pending) -> Result<EventId, RpcError> {
        for _ in 0..MAX_REDO {
            let next = pending.clone().one_second_later();
            let mined = tokio::task::spawn_blocking(move || pending.mine())
                .await
                .map_err(|_| err(code::INTERNAL, "internal error"))?
                .map_err(rpc)?;
            match self.state.lock().await.core.finish(mined) {
                Err(Error::WasDeleted) => pending = next,
                r => return r.map_err(rpc),
            }
        }
        Err(err(
            code::INVALID,
            "undone and redone too often in a short time; try again in a few minutes",
        ))
    }

    /// Prepare under the lock, mine without it, store under it again.
    async fn publish(
        &self,
        prepare: impl FnOnce(&Core) -> Result<Option<Pending>, RpcError>,
    ) -> Result<Value, RpcError> {
        let pending = prepare(&self.state.lock().await.core)?;
        let Some(pending) = pending else {
            return json(published(None));
        };
        json(published(Some(self.mine_and_finish(pending).await?)))
    }

    /// Prepare zero or more events under the lock, mine and finish each without holding it.
    async fn publish_many(
        &self,
        prepare: impl FnOnce(&Core) -> Result<Vec<Pending>, RpcError>,
    ) -> Result<Value, RpcError> {
        let list = prepare(&self.state.lock().await.core)?;
        let mut last = None;
        for pending in list {
            last = Some(self.mine_and_finish(pending).await?);
        }
        json(published(last))
    }

    /// Create (or update) a public community: prepare under the lock, mine off-lock, then
    /// store and join under one lock acquisition.
    async fn community_create(&self, p: Option<&RawValue>) -> Result<Value, RpcError> {
        let p: CommunityCreate = params(p)?;
        if p.moderators.len() > community::MAX_COMMUNITY_MODS {
            return Err(err(code::INVALID, "too many moderators (at most 50)"));
        }
        if p.relays.len() > community::MAX_COMMUNITY_RELAYS {
            return Err(err(code::INVALID, "too many preferred relays (at most 5)"));
        }
        let mods: Vec<PublicKey> = p
            .moderators
            .iter()
            .map(|c| social::parse_contact(c).map(|(pk, _)| pk))
            .collect::<Result<_, _>>()
            .map_err(rpc)?;
        let mut relays: Vec<OnionUrl> = Vec::with_capacity(p.relays.len());
        for raw in &p.relays {
            let u = onion(raw)?;
            if !relays.contains(&u) {
                relays.push(u);
            }
        }
        let (id, mut pending) = self
            .state
            .lock()
            .await
            .core
            .prepare_community_create(
                p.identity,
                &p.d,
                &p.name,
                p.description.as_deref().unwrap_or(""),
                &mods,
                &relays,
            )
            .map_err(rpc)?;
        for _ in 0..MAX_REDO {
            let next = pending.clone().one_second_later();
            let mined = tokio::task::spawn_blocking(move || pending.mine())
                .await
                .map_err(|_| err(code::INTERNAL, "internal error"))?
                .map_err(rpc)?;
            let s = self.state.lock().await;
            match s.core.finish(mined) {
                Err(Error::WasDeleted) => pending = next,
                Err(e) => return Err(rpc(e)),
                Ok(ev) => {
                    s.core.community_join(p.identity, &id).map_err(rpc)?;
                    let naddr = id.to_naddr(&relays).map_err(rpc)?;
                    return json(CommunityCreated {
                        id: id.coord(),
                        naddr,
                        event_id: ev.to_hex(),
                    });
                }
            }
        }
        Err(err(
            code::INVALID,
            "undone and redone too often in a short time; try again in a few minutes",
        ))
    }

    /// On-demand Oneshot fetch of a community's definition, posts/replies, moderation signals,
    /// and votes. Onion hints from an `naddr1…` are used only for this fetch (P-7).
    async fn community_fetch(&self, p: Option<&RawValue>) -> Result<Value, RpcError> {
        let p: CommunityRef = params(p)?;
        let (id, hints) = community_ref(&p.community)?;
        let rx1 = self
            .state
            .lock()
            .await
            .core
            .community_fetch_start(p.identity, &id, hints.clone())
            .map_err(rpc)?;
        let a1 = match rx1 {
            Some(rx) => match rx.await {
                Ok(n) => n,
                Err(_) => {
                    // Closed without answering (e.g. `vault.lock`): re-check vault state.
                    self.state
                        .lock()
                        .await
                        .core
                        .store()
                        .map(|_| ())
                        .map_err(rpc)?;
                    0
                }
            },
            None => 0,
        };
        let rx2 = self
            .state
            .lock()
            .await
            .core
            .community_fetch_votes_start(p.identity, &id, hints)
            .map_err(rpc)?;
        let a2 = match rx2 {
            Some(rx) => match rx.await {
                Ok(n) => n,
                Err(_) => {
                    self.state
                        .lock()
                        .await
                        .core
                        .store()
                        .map(|_| ())
                        .map_err(rpc)?;
                    0
                }
            },
            None => 0,
        };
        json(a1 > 0 || a2 > 0)
    }

    /// On-demand Oneshot discovery of kind-34550 definitions from one relay or all read relays.
    async fn community_discover(&self, p: Option<&RawValue>) -> Result<Value, RpcError> {
        let p: CommunityDiscover = params(p)?;
        let relay = p.relay.as_deref().map(onion).transpose()?;
        let rx = self
            .state
            .lock()
            .await
            .core
            .community_discover_start(p.identity, relay.as_ref())
            .map_err(rpc)?;
        let answered = match rx {
            Some(rx) => match rx.await {
                Ok(n) => n > 0,
                Err(_) => {
                    self.state
                        .lock()
                        .await
                        .core
                        .store()
                        .map(|_| ())
                        .map_err(rpc)?;
                    false
                }
            },
            None => false,
        };
        json(answered)
    }

    async fn relay_view(&self, p: Option<&RawValue>) -> Result<Value, RpcError> {
        let p: FeedPage = params(p)?;
        let url = onion(
            p.url
                .as_deref()
                .ok_or(err(code::INVALID_PARAMS, "invalid params"))?,
        )?;
        if p.cursor.is_none() {
            let rx = self.state.lock().await.core.relay_fetch(p.identity, &url);
            if let Some(rx) = rx.map_err(rpc)? {
                let _ = rx.await;
            }
        }
        let limit = p.limit.unwrap_or(50) as usize;
        let s = self.state.lock().await;
        let page = s
            .core
            .relay_page(p.identity, &url, p.cursor.as_deref(), limit)
            .map_err(rpc)?;
        json(page_of(&s.core, p.identity, &page)?)
    }

    /// An opened profile (guide 10.5): fetch what it is missing on Oneshot connections; the
    /// app then reads it with `profile.get` and `feed.author`.
    async fn profile_fetch(&self, p: Option<&RawValue>) -> Result<Value, RpcError> {
        let p: Contact = params(p)?;
        let started = {
            let mut s = self.state.lock().await;
            known_identity(&*s.core.store().map_err(rpc)?, p.identity)?;
            s.core.fetch_profile(p.identity, &p.contact).map_err(rpc)?
        };
        // Whether a relay answered (or nothing had to be asked): false lets the app say so
        // instead of showing an empty profile.
        let answered = match started {
            ProfileFetch::NotNeeded => true,
            ProfileFetch::Unreachable => false,
            ProfileFetch::Started(rx) => rx.await.unwrap_or(0) > 0,
        };
        if !answered {
            // The next open may try again.
            let mut s = self.state.lock().await;
            s.core
                .profile_fetch_unanswered(p.identity, &p.contact)
                .map_err(rpc)?;
        }
        json(answered)
    }

    async fn thread(&self, p: Option<&RawValue>) -> Result<Value, RpcError> {
        let p: EventRef = params(p)?;
        let id = event_id(&p.id)?;
        let rx = self.state.lock().await.core.fetch_event(p.identity, &id);
        if let Some(rx) = rx.map_err(rpc)? {
            let _ = rx.await;
        }
        let rx = self.state.lock().await.core.fetch_thread(p.identity, &id);
        if let Some(rx) = rx.map_err(rpc)? {
            let _ = rx.await;
        }
        let s = self.state.lock().await;
        let t = s.core.thread_local(p.identity, &id).map_err(rpc)?;
        let all = notes(&s.core, p.identity, &t.notes)?;
        let mut out = Vec::with_capacity(all.len());
        let mut json_bytes = 0usize;
        let mut more = t.more;
        for item in all {
            let bytes = serde_json::to_string(&item)
                .map_err(|_| err(code::INTERNAL, "internal error"))?
                .len()
                + 1;
            if !out.is_empty() && json_bytes + bytes > MAX_PAGE_JSON {
                more = true;
                break;
            }
            json_bytes += bytes;
            out.push(item);
        }
        json(ThreadView {
            root: t.root.to_hex(),
            notes: out,
            more,
        })
    }

    /// Check, save, then apply: a new preset restarts sync, new bridges restart Tor too, a
    /// new retention prunes. While locked, they apply at the next unlock.
    async fn settings_set(self: &Arc<Self>, s: &mut State, p: Settings) -> Result<(), RpcError> {
        let mut next = s.config.clone();
        next.preset = p.preset;
        next.bridges = p
            .bridges
            .iter()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty())
            .map(String::from)
            .collect();
        next.retention_days = p.retention_days;
        next.media_auto_fetch_max_bytes = p.media_auto_fetch_max_bytes;
        next.media_auto_fetch_group_stream = p.media_auto_fetch_group_stream;
        next.media_cache_max_mb = Some(p.media_cache_max_mb);
        next.policy().map_err(|m| err(code::INVALID, &m))?;
        if self.opts.system_tor && !next.bridges.is_empty() {
            return Err(err(
                code::INVALID,
                "ungov-cored uses the system tor (--tor-socks): set bridges in tor's configuration",
            ));
        }
        // The checks Arti makes at start: a saved config must never make unlock fail.
        self.arti(&next).check().map_err(|e| match e {
            TransportError::Config(m) => err(code::INVALID, &m),
            _ => err(code::INTERNAL, "internal error"),
        })?;
        let path = self
            .opts
            .config_path
            .as_deref()
            .ok_or(err(code::INVALID, "no config file to save to"))?;
        write_config(path, &next).map_err(|e| {
            tracing::warn!(error = %e.kind(), "settings not saved");
            err(code::INTERNAL, "settings could not be saved")
        })?;
        let old = std::mem::replace(&mut s.config, next);
        s.core
            .set_policy(s.config.policy().map_err(|m| err(code::INVALID, &m))?);
        s.core
            .set_media_cache_max_mb(s.config.media_cache_mb())
            .map_err(rpc)?;
        if s.core.is_locked() {
            return Ok(());
        }
        if old.bridges != s.config.bridges {
            // Abort in-flight off-lock Blossom transfers on the old Tor client before
            // starting the new bridged/unbridged transport (INV-1).
            self.lock_gen.send_modify(|n| *n = n.wrapping_add(1));
            // As lock then unlock: the old Tor client is gone before the new one starts.
            s.core.stop_sync().await;
            s.transport = None;
            self.start(s).await?;
        } else if (old.preset != s.config.preset || old.retention_days != s.config.retention_days)
            && let Some(t) = s.transport.clone()
        {
            // Sync filters skip what retention prunes, so they change with it.
            s.core.stop_sync().await;
            s.core.start_sync(t, self.engine(&s.config)).map_err(rpc)?;
        }
        if old.retention_days != s.config.retention_days {
            self.prune(s);
        } else if s.config.media_cache_mb() < old.media_cache_mb()
            && let Err(e) = block_in_place(|| s.core.prune_media_caches())
        {
            tracing::warn!(error = %e, "media cache prune failed");
        }
        Ok(())
    }

    /// Delete what ungov keeps: the known files in the data directory, then the directory
    /// (or the link to it), then `config.toml`. Anything else in there is left alone, and
    /// the directory stays with it (an error): a wrong `--data-dir` is never emptied.
    /// shortcut: files are unlinked, not overwritten; all but Tor state and the config are
    /// encrypted, and SSDs can't be shredded reliably anyway.
    fn wipe_files(&self) -> std::io::Result<()> {
        let gone = |r: std::io::Result<()>| match r {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        };
        let dir = &self.opts.data_dir;
        for end in ["", "-wal", "-shm", "-journal"] {
            gone(fs::remove_file(dir.join(format!("main.db{end}"))))?;
        }
        for name in ["vault.json", "vault.json.tmp", "core.lock"] {
            gone(fs::remove_file(dir.join(name)))?;
        }
        gone(fs::remove_dir_all(dir.join("tor")))?;
        gone(fs::remove_dir_all(dir.join("mls")))?;
        gone(fs::remove_dir_all(dir.join("media")))?;
        let link = fs::symlink_metadata(dir).map(|m| m.is_symlink());
        gone(match link {
            Ok(true) => fs::remove_file(dir),
            Ok(false) => fs::remove_dir(dir),
            Err(e) => Err(e),
        })?;
        let Some(c) = self.opts.config_path.as_deref() else {
            return Ok(());
        };
        // A save cut off before its rename leaves the new file, bridge lines and all.
        gone(fs::remove_file(c.with_extension("toml.new")))?;
        gone(fs::remove_file(c))?;
        // Its folder too, but only if empty (`remove_dir` refuses otherwise); the data is
        // gone already, so an error here doesn't fail the wipe.
        if let Some(d) = c.parent() {
            let _ = fs::remove_dir(d);
        }
        Ok(())
    }

    fn prune(&self, s: &State) {
        if let Some(days) = s.config.retention_days {
            // shortcut: runs at unlock and on change only; a daemon unlocked for weeks
            // prunes late. Add a daily timer if databases grow.
            if let Err(e) = block_in_place(|| s.core.prune(days)) {
                tracing::warn!(error = %e, "retention prune failed");
            }
        }
    }

    /// After unlock or new bridges: create the transport and start sync. A Tor client that
    /// can't be made leaves the vault unlocked and offline, with the reason in `status.get`,
    /// so the bridges can be fixed in Settings (never a direct connection, INV-1). A sync that
    /// can't start locks again.
    async fn start(self: &Arc<Self>, s: &mut State) -> Result<(), RpcError> {
        s.tor_error = None;
        let t = match (self.opts.make_transport)(&self.arti(&s.config)) {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!(error = %e, "transport did not start");
                // Config messages name a line number at most, never its text (R-10).
                s.tor_error = Some(match e {
                    TransportError::Config(m) => m,
                    _ => "Tor could not start".into(),
                });
                self.prune(s);
                return Ok(());
            }
        };
        // Tor's progress reaches subscribers; the task ends with the transport.
        let mut progress = t.status();
        let bump = self.bump.clone();
        tokio::spawn(async move {
            while progress.changed().await.is_ok() {
                bump.send_modify(|n| *n = n.wrapping_add(1));
            }
        });
        if let Err(e) = s.core.start_sync(t.clone(), self.engine(&s.config)) {
            s.core.lock().await;
            return Err(rpc(e));
        }
        s.transport = Some(t);
        self.prune(s);
        s.round += 1;
        self.refresh_key_packages(s);
        self.settle_group_commits(s);
        self.mine_welcomes(s);
        self.sweep_uploads(s);
        Ok(())
    }

    /// Periodically sweep expired (`> 5 min` idle) staged upload sessions even on quiet
    /// persistent IPC connections (`ungov-app`). Stops when `round` advances or vault locks.
    fn sweep_uploads(self: &Arc<Self>, s: &State) {
        let (me, round) = (self.clone(), s.round);
        let mut locked = self.lock_gen.subscribe();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tick.tick().await;
            loop {
                tokio::select! {
                    _ = locked.changed() => {
                        let st = me.state.lock().await;
                        if st.core.is_locked() || st.round != round {
                            return;
                        }
                    }
                    _ = tick.tick() => {
                        me.uploads.sweep_now();
                        let st = me.state.lock().await;
                        if st.core.is_locked() || st.round != round {
                            return;
                        }
                    }
                }
            }
        });
    }

    /// Staged group changes are applied once a relay accepted their commit, and their
    /// welcomes sent (`Core::group_publish_check`); received group events go to MDK
    /// (`Core::group_process`). Both run once now (a restart may find work done or waiting),
    /// after store changes (every outbox update and received event) and when MDK's
    /// convergence window ends.
    fn settle_group_commits(self: &Arc<Self>, s: &State) {
        let (me, round) = (self.clone(), s.round);
        let mut changes = s.core.changes();
        tokio::spawn(async move {
            let mut due;
            loop {
                {
                    let mut st = me.state.lock().await;
                    if st.round != round {
                        return;
                    }
                    match st.core.group_publish_check().await {
                        Err(ungov_core::Error::Locked) => return,
                        Err(e) => tracing::warn!(error = %e, "group commit not settled"),
                        // Settled invites released their welcomes.
                        Ok(n) if n > 0 => me.wake_welcomes(),
                        Ok(_) => {}
                    }
                    due = match st.core.group_process().await {
                        Err(ungov_core::Error::Locked) => return,
                        Err(e) => {
                            tracing::warn!(error = %e, "group events not processed");
                            None
                        }
                        Ok(pass) => {
                            if let Some(e) = pass.failed {
                                tracing::warn!(error = %e, "some group events not processed");
                            }
                            pass.due
                        }
                    };
                    changes.mark_unchanged();
                }
                // MDK's convergence window, or more received events than one batch.
                let wait = due.unwrap_or(std::time::Duration::MAX);
                tokio::select! {
                    changed = changes.changed() => if changed.is_err() {
                        return;
                    },
                    _ = tokio::time::sleep(wait) => {}
                }
                tokio::time::sleep(GROUP_CHECK_SETTLE).await;
            }
        });
    }

    /// Each identity checks its key package (guide 11.3) at its own random time within the
    /// hour after unlock, then every 6 to 7 hours: identities due together must not publish
    /// together (P-11), and `created_at` would show it.
    fn refresh_key_packages(self: &Arc<Self>, s: &State) {
        let round = s.round;
        let ids = match s.core.store().and_then(|st| st.identity_list()) {
            Ok(list) => list.into_iter().map(|i| i.id),
            Err(e) => return tracing::warn!(error = %e, "identities not read"),
        };
        let rng = ungov_core::sync::outbox::os_rng;
        for id in ids {
            let me = self.clone();
            tokio::spawn(async move {
                let mut wait = rng() % KEY_PACKAGE_SPREAD_MS;
                loop {
                    tokio::time::sleep(std::time::Duration::from_millis(wait)).await;
                    if me.state.lock().await.round != round {
                        return;
                    }
                    match me.key_package(id, false, round).await {
                        Err(ungov_core::Error::Locked) => return,
                        // A deleted identity says so here until the next round.
                        Err(e) => tracing::debug!(error = %e, "key package not refreshed"),
                        Ok(_) => {}
                    }
                    wait = KEY_PACKAGE_EVERY_MS + rng() % KEY_PACKAGE_SPREAD_MS;
                }
            });
        }
    }
}

impl Daemon {
    /// Prepare the identity's key package under the lock, mine it without it, store and queue
    /// it under it again (guide 11.3). Nothing if none is due, or if the vault was locked or
    /// unlocked again (`round`) meanwhile: the next check publishes one.
    async fn key_package(&self, identity: i64, replace: bool, round: u64) -> Result<(), Error> {
        // One in flight per identity: the one already running publishes a fresh package.
        if !self
            .key_packages
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(identity)
        {
            return Ok(());
        }
        struct Done<'a>(&'a Daemon, i64);
        impl Drop for Done<'_> {
            fn drop(&mut self) {
                let mut busy = self
                    .0
                    .key_packages
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                busy.remove(&self.1);
            }
        }
        let _done = Done(self, identity);
        let pending = {
            let mut st = self.state.lock().await;
            if st.round != round {
                return Ok(());
            }
            st.core.key_package_prepare(identity, replace).await?
        };
        let Some(pending) = pending else {
            return Ok(());
        };
        let mined = tokio::task::spawn_blocking(move || pending.mine())
            .await
            .map_err(|_| Error::Invalid("mining stopped"))??;
        let st = self.state.lock().await;
        if st.round != round {
            return Ok(());
        }
        st.core.finish(mined).map(drop)
    }

    fn wake_welcomes(&self) {
        self.welcomes.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// Released welcomes (`Core::welcome_next`) are mined here, one at a time and without the
    /// state lock, then queued on Oneshot. Runs now, when woken (a group was created, an
    /// invite's commit was accepted) and every minute in case a wake was missed.
    fn mine_welcomes(self: &Arc<Self>, s: &State) {
        let (me, round) = (self.clone(), s.round);
        let mut woken = self.welcomes.subscribe();
        tokio::spawn(async move {
            loop {
                woken.mark_unchanged();
                let next = {
                    let st = me.state.lock().await;
                    if st.round != round {
                        return;
                    }
                    st.core.welcome_next()
                };
                let failed = match next {
                    Err(Error::Locked) => return,
                    Err(e) => Some(e),
                    Ok(None) => None,
                    Ok(Some(pending)) => {
                        let row = pending.row();
                        match tokio::task::spawn_blocking(move || pending.mine()).await {
                            Ok(Ok(mined)) => {
                                let st = me.state.lock().await;
                                if st.round != round {
                                    return;
                                }
                                match st.core.welcome_finish(mined) {
                                    Err(Error::Locked) => return,
                                    Err(e) => Some(e),
                                    // The next one, if any, at once.
                                    Ok(()) => continue,
                                }
                            }
                            // Only signing can fail, and would again: dropped, so the
                            // welcomes after it still go out.
                            Ok(Err(e)) => {
                                let _ = me.state.lock().await.core.welcome_drop(row);
                                Some(e)
                            }
                            Err(_) => Some(Error::Invalid("mining stopped")),
                        }
                    }
                };
                if let Some(e) = failed {
                    tracing::warn!(error = %e, "welcome not sent");
                }
                tokio::select! {
                    changed = woken.changed() => if changed.is_err() {
                        return;
                    },
                    _ = tokio::time::sleep(WELCOME_RECHECK) => {}
                }
            }
        });
    }

    /// Start the contacts' key package and inbox reads under the lock and wait for them
    /// without it (`Core::group_fetch`).
    async fn group_peers(
        &self,
        identity: i64,
        members: &[String],
    ) -> Result<Vec<PublicKey>, RpcError> {
        let (peers, waits) = self
            .state
            .lock()
            .await
            .core
            .group_fetch(identity, members)
            .map_err(rpc)?;
        for rx in waits {
            let _ = rx.await;
        }
        Ok(peers)
    }

    async fn group_create(&self, p: Option<&RawValue>) -> Result<Value, RpcError> {
        let p: GroupCreate = params(p)?;
        check_name(&p.name)?;
        check_count(&p.members, 0)?;
        let peers = self.group_peers(p.identity, &p.members).await?;
        let gid = self
            .state
            .lock()
            .await
            .core
            .group_create_for(p.identity, &p.name, rule_in(p.history), &peers)
            .await
            .map_err(rpc)?;
        self.wake_welcomes();
        json(GroupCreated {
            group: hex(&gid),
            channel: None,
        })
    }

    async fn group_invite(&self, p: Option<&RawValue>) -> Result<Value, RpcError> {
        let p: GroupMembers = params(p)?;
        let gid = group_id(&p.group)?;
        check_count(&p.members, 1)?;
        // Before any relay read: a group that is not ours, or not ours to change.
        let mut st = self.state.lock().await;
        let g = st.core.group_summary(p.identity, &gid).map_err(rpc)?;
        if !g.admins.contains(&own_key(&st, p.identity)?) {
            return Err(err(code::INVALID, "only a group admin can invite"));
        }
        drop(st);
        let peers = self.group_peers(p.identity, &p.members).await?;
        let queued = self
            .state
            .lock()
            .await
            .core
            .group_invite_for(p.identity, &gid, &peers)
            .await
            .map_err(rpc)?;
        json(ungov_ipc::Invited { queued })
    }

    async fn channel_private(&self, p: Option<&RawValue>) -> Result<Value, RpcError> {
        let p: ChannelPrivate = params(p)?;
        let gid = group_id(&p.group)?;
        check_name(&p.name)?;
        check_count(&p.members, 1)?;
        // Before any relay read: what `channel_create_private_for` would refuse anyway.
        let mut st = self.state.lock().await;
        let g = st.core.group_summary(p.identity, &gid).map_err(rpc)?;
        if !g.admins.contains(&own_key(&st, p.identity)?) {
            return Err(err(
                code::INVALID,
                "only a group admin can change its channels",
            ));
        }
        let full = st
            .core
            .group_channels(p.identity, &gid)
            .map_err(rpc)?
            .channels
            .len()
            >= ungov_core::channels::MAX_CHANNELS;
        if full {
            return Err(err(
                code::INVALID,
                "the group has the most channels it can list",
            ));
        }
        for m in &p.members {
            let (pk, _) = social::parse_contact(m).map_err(rpc)?;
            if !g.members.contains(&pk) {
                return Err(err(
                    code::INVALID,
                    "a private channel's members must be in the workspace",
                ));
            }
        }
        drop(st);
        let peers = self.group_peers(p.identity, &p.members).await?;
        let (channel, private) = self
            .state
            .lock()
            .await
            .core
            .channel_create_private_for(p.identity, &gid, &p.name, &peers)
            .await
            .map_err(rpc)?;
        self.wake_welcomes();
        json(GroupCreated {
            group: hex(&private),
            channel: Some(channel),
        })
    }

    /// Join under the lock; the consumed key package is replaced, mined without it.
    async fn group_accept(&self, p: Option<&RawValue>) -> Result<Value, RpcError> {
        let p: InviteRef = params(p)?;
        let wrap = event_id(&p.invite)?;
        let (joined, consumed, round) = {
            let mut st = self.state.lock().await;
            let (reviewed, consumed) = st.core.group_review(p.identity, &wrap).await;
            let joined = match reviewed {
                Ok(_) => st.core.group_confirm(p.identity, &wrap).await,
                Err(e) => Err(e),
            };
            (joined, consumed, st.round)
        };
        if consumed && let Err(e) = self.key_package(p.identity, true, round).await {
            tracing::warn!(error = %e, "key package not replaced");
        }
        json(GroupCreated {
            group: hex(&joined.map_err(rpc)?),
            channel: None,
        })
    }

    /// `group.review`: open an invitation locally (nothing on the network but the
    /// replacement of the key package it used, mined without the lock).
    async fn group_review(&self, p: Option<&RawValue>) -> Result<Value, RpcError> {
        let p: InviteRef = params(p)?;
        let wrap = event_id(&p.invite)?;
        let (reviewed, consumed, round) = {
            let mut st = self.state.lock().await;
            let inviter = st
                .core
                .group_invites(p.identity)
                .map_err(rpc)?
                .into_iter()
                .find(|i| i.wrap_id == wrap)
                .map(|i| i.inviter);
            let (reviewed, consumed) = st.core.group_review(p.identity, &wrap).await;
            let reviewed = match (reviewed, inviter) {
                (Ok(g), Some(inviter)) => Ok(GroupReview {
                    group: hex(&g.group_id),
                    members: g.members.len() as u32,
                    name: g.name,
                    inviter: author(&st.core.profile(&inviter).map_err(rpc)?.author),
                    history: rule_out(g.history),
                    rule_set: g.rule_set,
                }),
                (Ok(_), None) => Err(err(code::INVALID, "no such invitation")),
                (Err(e), _) => Err(rpc(e)),
            };
            (reviewed, consumed, st.round)
        };
        if consumed && let Err(e) = self.key_package(p.identity, true, round).await {
            tracing::warn!(error = %e, "key package not replaced");
        }
        json(reviewed?)
    }
}

/// When the welcome miner looks again without being woken.
const WELCOME_RECHECK: std::time::Duration = std::time::Duration::from_secs(60);
const KEY_PACKAGE_SPREAD_MS: u64 = 3_600_000;
/// After a store change, wait this long for more before checking staged group commits.
const GROUP_CHECK_SETTLE: std::time::Duration = std::time::Duration::from_millis(500);
/// Between checks of one identity's key package, plus up to [`KEY_PACKAGE_SPREAD_MS`]: often
/// enough to replace one within its 7-day renewal window and to retire old ones in time.
const KEY_PACKAGE_EVERY_MS: u64 = 6 * 3_600_000;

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

/// Parsed, never fetched: only onion relays exist for us (INV-1, P-1).
fn onion(url: &str) -> Result<OnionUrl, RpcError> {
    url.parse()
        .map_err(|_| err(code::INVALID, "not an onion relay URL"))
}

fn event_id(s: &str) -> Result<EventId, RpcError> {
    EventId::parse(s.trim()).map_err(|_| err(code::INVALID, "bad event id"))
}

/// Most hex characters of a group id (MLS group ids of up to 64 bytes).
const MAX_GROUP_HEX: usize = 128;

/// A group named by the lowercase hex of its MLS group id.
fn group_id(s: &str) -> Result<Vec<u8>, RpcError> {
    let bad = || err(code::INVALID, "bad group id");
    if s.is_empty() || s.len() > MAX_GROUP_HEX || !s.len().is_multiple_of(2) {
        return Err(bad());
    }
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| Some(digit(p[0])? << 4 | digit(p[1])?))
        .collect::<Option<_>>()
        .ok_or_else(bad)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Most members one group call names.
const MAX_MEMBERS: usize = 20;

/// `min` to [`MAX_MEMBERS`] members, checked before any of them is parsed or looked up.
fn check_count(members: &[String], min: usize) -> Result<(), RpcError> {
    if (min..=MAX_MEMBERS).contains(&members.len()) {
        Ok(())
    } else {
        Err(err(
            code::INVALID,
            &format!("give {min} to {MAX_MEMBERS} members at a time"),
        ))
    }
}

/// The identity's own key (it must exist in this vault).
fn own_key(s: &State, identity: i64) -> Result<PublicKey, RpcError> {
    s.core
        .store()
        .map_err(rpc)?
        .identity_pubkey(identity)
        .map_err(rpc)
}

/// A group or channel name: 1 to 64 bytes, no control characters, not blank.
fn check_name(name: &str) -> Result<(), RpcError> {
    if ungov_core::channels::name_ok(name) {
        Ok(())
    } else {
        Err(err(code::INVALID, "a name is 1 to 64 bytes"))
    }
}

fn npub(pk: &PublicKey) -> String {
    pk.to_bech32().unwrap_or_default()
}

fn author(a: &social::Author) -> Author {
    Author {
        npub: npub(&a.pubkey),
        name: a.name.clone(),
        fingerprint: a.fingerprint.clone(),
        picture: a
            .picture
            .as_ref()
            .map(|pm| Box::new(media::profile_media_out(None, None, pm))),
    }
}

fn author_for(core: &Core, identity: i64, a: &social::Author) -> Author {
    Author {
        npub: npub(&a.pubkey),
        name: a.name.clone(),
        fingerprint: a.fingerprint.clone(),
        picture: a
            .picture
            .as_ref()
            .map(|pm| Box::new(media::profile_media_out(Some(core), Some(identity), pm))),
    }
}

fn note(core: &Core, identity: i64, n: &social::NoteView) -> Note {
    Note {
        id: n.id.to_hex(),
        kind: n.kind,
        author: author_for(core, identity, &n.author),
        created_at: n.created_at,
        title: n.title.clone(),
        content_warning: n.content_warning.clone(),
        content: n.content.clone(),
        media: n
            .media
            .iter()
            .map(|att| media::attachment_out(core, identity, att))
            .collect(),
        reply_to: n.reply_to.map(|i| i.to_hex()),
        root: n.root.map(|i| i.to_hex()),
        likes_followed: n.likes_followed,
        likes_total_unverified: n.likes_total,
        replies_followed: n.replies_followed,
        replies_total_unverified: n.replies_total,
        liked_by_me: n.liked_by_me,
        truncated: n.truncated,
        delivery: None,
    }
}

fn page_of(core: &Core, identity: i64, page: &social::Page) -> Result<Page, RpcError> {
    let all = notes(core, identity, &page.notes)?;
    let mut out = Vec::with_capacity(all.len());
    let mut json_bytes = 0usize;
    let mut cut = false;
    for item in all {
        let bytes = serde_json::to_string(&item)
            .map_err(|_| err(code::INTERNAL, "internal error"))?
            .len()
            + 1;
        if !out.is_empty() && json_bytes + bytes > MAX_PAGE_JSON {
            cut = true;
            break;
        }
        json_bytes += bytes;
        out.push(item);
    }
    let next = if cut {
        out.len()
            .checked_sub(1)
            .and_then(|idx| page.cursors.get(idx).cloned())
    } else {
        page.next.clone()
    };
    Ok(Page { notes: out, next })
}

/// Our own notes carry their delivery over our write relays (guide 12.3).
fn notes(core: &Core, identity: i64, list: &[social::NoteView]) -> Result<Vec<Note>, RpcError> {
    // Collect deliveries while holding `store`, then release `store` before `note()` calls
    // `core.media_cache_meta()` (which acquires `store` briefly to verify `identity`).
    let deliveries: Vec<Option<Delivery>> = {
        let store = core.store().map_err(rpc)?;
        let me = store.identity_pubkey(identity).map_err(rpc)?;
        list.iter()
            .map(|n| {
                if n.author.pubkey == me {
                    store
                        .event_delivery(identity, &n.id, "identity")
                        .map_err(rpc)
                        .map(|d| d.map(delivery))
                } else {
                    Ok(None)
                }
            })
            .collect::<Result<_, _>>()?
    };
    Ok(list
        .iter()
        .zip(deliveries)
        .map(|(n, del)| {
            let mut out = note(core, identity, n);
            out.delivery = del;
            out
        })
        .collect())
}

fn rule_in(h: HistoryRule) -> ungov_core::groups::HistoryRule {
    match h {
        HistoryRule::Delete => ungov_core::groups::HistoryRule::Delete,
        HistoryRule::Keep => ungov_core::groups::HistoryRule::Keep,
    }
}

fn rule_out(h: ungov_core::groups::HistoryRule) -> HistoryRule {
    match h {
        ungov_core::groups::HistoryRule::Delete => HistoryRule::Delete,
        ungov_core::groups::HistoryRule::Keep => HistoryRule::Keep,
    }
}

/// `created_at.ms.message_id` (hex): opaque to clients.
fn cursor_format(c: &ungov_core::store::MessageCursor) -> String {
    format!("{}.{}.{}", c.created_at, c.ms, hex(&c.message_id))
}

fn cursor_parse(s: &str) -> Result<ungov_core::store::MessageCursor, RpcError> {
    let bad = || err(code::INVALID, "bad cursor");
    let mut parts = s.splitn(3, '.');
    let (Some(at), Some(ms), Some(id)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(bad());
    };
    Ok(ungov_core::store::MessageCursor {
        created_at: at.parse().map_err(|_| bad())?,
        ms: ms.parse().map_err(|_| bad())?,
        message_id: group_id(id).map_err(|_| bad())?,
    })
}

fn delivery(d: ungov_core::store::Delivery) -> Delivery {
    Delivery {
        queued: d.queued,
        sent: d.sent,
        failed: d.failed,
    }
}

fn community_ref(s: &str) -> Result<(community::CommunityId, Vec<OnionUrl>), RpcError> {
    community::CommunityId::parse_ref(s).map_err(rpc)
}

fn mod_view_in(v: ModerationView) -> community::ModerationView {
    match v {
        ModerationView::AllExceptHidden => community::ModerationView::AllExceptHidden,
        ModerationView::ApprovedOnly => community::ModerationView::ApprovedOnly,
        ModerationView::Everything => community::ModerationView::Everything,
    }
}

fn mod_view_out(v: community::ModerationView) -> ModerationView {
    match v {
        community::ModerationView::AllExceptHidden => ModerationView::AllExceptHidden,
        community::ModerationView::ApprovedOnly => ModerationView::ApprovedOnly,
        community::ModerationView::Everything => ModerationView::Everything,
    }
}

fn vote_in(v: Vote) -> community::Vote {
    match v {
        Vote::Up => community::Vote::Up,
        Vote::Down => community::Vote::Down,
        Vote::None => community::Vote::None,
    }
}

fn vote_out(v: Option<i8>) -> Vote {
    match v {
        Some(1) => Vote::Up,
        Some(-1) => Vote::Down,
        _ => Vote::None,
    }
}

fn report_reason_in(r: ReportReason) -> community::ReportReason {
    match r {
        ReportReason::Nudity => community::ReportReason::Nudity,
        ReportReason::Malware => community::ReportReason::Malware,
        ReportReason::Profanity => community::ReportReason::Profanity,
        ReportReason::Illegal => community::ReportReason::Illegal,
        ReportReason::Spam => community::ReportReason::Spam,
        ReportReason::Impersonation => community::ReportReason::Impersonation,
        ReportReason::Other => community::ReportReason::Other,
    }
}

fn community_info(
    store: &ungov_core::Store,
    c: &community::CommunitySummary,
) -> Result<CommunityInfo, RpcError> {
    let owner = social::author(store, &c.id.owner).map_err(rpc)?;
    let naddr = c.id.to_naddr(&c.relays).unwrap_or_default();
    Ok(CommunityInfo {
        id: c.id.coord(),
        naddr,
        d: c.id.d.clone(),
        owner: author(&owner),
        name: c.name.clone(),
        description: c.description.clone(),
        relays: c.relays.iter().map(ToString::to_string).collect(),
        moderator_count: c.trusted_moderators.len() as u32,
        view: mod_view_out(c.view),
        joined: c.joined,
        updated_at: c.updated_at,
    })
}

fn community_posts_of(
    core: &Core,
    identity: i64,
    list: &[community::PostView],
) -> Result<Vec<CommunityPost>, RpcError> {
    // Release `store` before `author_for` / `attachment_out` call `core.media_cache_meta()`.
    let deliveries: Vec<Option<Delivery>> = {
        let store = core.store().map_err(rpc)?;
        let me = store.identity_pubkey(identity).map_err(rpc)?;
        list.iter()
            .map(|p| {
                if p.author.pubkey == me {
                    store
                        .event_delivery(identity, &p.id, "identity")
                        .map_err(rpc)
                        .map(|d| d.map(delivery))
                } else {
                    Ok(None)
                }
            })
            .collect::<Result<_, _>>()?
    };
    Ok(list
        .iter()
        .zip(deliveries)
        .map(|(p, del)| CommunityPost {
            id: p.id.to_hex(),
            community: p.community.coord(),
            author: author_for(core, identity, &p.author),
            created_at: p.created_at,
            content: p.content.clone(),
            truncated: p.truncated,
            parent_id: p.parent_id.map(|id| id.to_hex()),
            depth: p.depth,
            score_followed: p.score_followed,
            score_total_unverified: p.score_total,
            upvotes_total_unverified: p.upvotes_total,
            downvotes_total_unverified: p.downvotes_total,
            my_vote: vote_out(p.my_vote),
            replies_total_unverified: p.replies_total,
            approved: p.approved,
            reported: p.reported,
            delivery: del,
            media: p
                .media
                .iter()
                .map(|att| media::attachment_out(core, identity, att))
                .collect(),
            content_warning: p.content_warning.clone(),
        })
        .collect())
}

fn community_page_of(
    core: &Core,
    identity: i64,
    page: &community::CommunityPage,
) -> Result<CommunityPage, RpcError> {
    let all = community_posts_of(core, identity, &page.posts)?;
    let mut out = Vec::with_capacity(all.len());
    let mut json_bytes = 0usize;
    let mut cut = false;
    for item in all {
        let bytes = serde_json::to_string(&item)
            .map_err(|_| err(code::INTERNAL, "internal error"))?
            .len()
            + 1;
        if !out.is_empty() && json_bytes + bytes > MAX_PAGE_JSON {
            cut = true;
            break;
        }
        json_bytes += bytes;
        out.push(item);
    }
    let next = if cut {
        out.len()
            .checked_sub(1)
            .and_then(|idx| page.cursors.get(idx).cloned())
    } else {
        page.next.clone()
    };
    Ok(CommunityPage { posts: out, next })
}

fn published(id: Option<EventId>) -> Published {
    Published {
        id: id.map(|i| i.to_hex()),
    }
}

fn check_label(label: Option<&str>) -> Result<(), RpcError> {
    match label {
        Some(l) if l.chars().count() > MAX_LABEL || l.chars().any(char::is_control) => Err(err(
            code::INVALID,
            "label too long or has control characters",
        )),
        _ => Ok(()),
    }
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
        fingerprint: ungov_core::social::fingerprint(&i.pubkey),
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
        assert_eq!(c.preset, ungov_ipc::Preset::Fast);
        assert_eq!(
            toml::from_str::<Config>(&toml::to_string(&c).unwrap()).unwrap(),
            c
        );
        let c: Config = toml::from_str("retention_days = 90\npow_bits = 18").unwrap();
        assert_eq!(
            toml::from_str::<Config>(&toml::to_string(&c).unwrap()).unwrap(),
            c
        );
        assert!(c.policy().is_ok());
        assert!(toml::from_str::<Config>("relays = []").is_err());
        assert!(toml::from_str::<Config>("preset = \"turbo\"").is_err());
        let c: Config = toml::from_str("pow_bits = 20").unwrap();
        assert_eq!(c.policy().unwrap().pow_bits, 20);
        assert_eq!(Config::default().policy().unwrap().pow_bits, 16);
        for bad in [
            "pow_bits = 40",
            "pow_bits = 25",
            "pow_bits = 0",
            "retention_days = 45",
        ] {
            assert!(
                toml::from_str::<Config>(bad).unwrap().policy().is_err(),
                "{bad}"
            );
        }
    }
}
