//! Client daemon: owns the core and answers IPC requests on a Unix socket (guide 10.6).
//!
//! The daemon starts locked. Only `vault.create` / `vault.unlock` open the database and create
//! the transport; `vault.lock` stops sync, closes the database and drops the transport, so a
//! locked daemon has no Tor client and no relay connection (guide 10.2).

use std::path::PathBuf;
use std::sync::Arc;

use nostr::event::EventId;
use nostr::key::PublicKey;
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
use ungov_core::social;
use ungov_core::sync::EngineConfig;
use ungov_core::sync::outbox::Pending;
use ungov_core::vault::KdfParams;
use ungov_core::{Core, Error};
use ungov_ipc::{
    Author, AuthorPage, ChangePassphrase, Contact, Conversation, ConversationInfo, Conversations,
    Delivery, DmInfo, DmRef, DmSend, EventRef, FeedPage, Followed, IdentityCreate, IdentityDelete,
    IdentityExport, IdentityImport, IdentityInfo, IdentityRef, KeyRef, MAX_LINE, Network, Note,
    NotePublish, Page, PassParams, ProfileInfo, ProfileSet, Published, ReactionSet, RelayAdd,
    RelayInfo, RelayRef, Request, RpcError, Shared, Status, ThreadView, VaultState, code,
};
use ungov_proto::OnionUrl;
use ungov_proto::policy::Preset;
use ungov_transport::{Transport, TransportError, TransportStatus};
use zeroize::Zeroizing;

/// Longest identity label accepted.
const MAX_LABEL: usize = 64;
/// How many seconds `publish` steps past events deleted a moment ago.
const MAX_REDO: u32 = 16;
/// `relay.list` counts a relay's refusals over this window, so old ones stop showing.
const RELAY_FAILURE_WINDOW_MS: u64 = 7 * 86_400 * 1000;

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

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
    pub policy: ungov_core::Policy,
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
    /// NIP-13 bits mined on every event: 16 (default, the local minimum) to 24.
    #[serde(default)]
    pub pow_bits: Option<u8>,
}

impl Config {
    pub fn policy(&self) -> Result<ungov_core::Policy, String> {
        let min = ungov_core::ingest::LOCAL_MIN_POW;
        let pow_bits = self.pow_bits.unwrap_or(min);
        // Below the local minimum our events would not count for others; above 24, mining one
        // event takes minutes.
        if !(min..=24).contains(&pow_bits) {
            return Err(format!("pow_bits must be between {min} and 24"));
        }
        Ok(ungov_core::Policy {
            preset: self.preset.into(),
            pow_bits,
            wrap_pow_bits: ungov_core::dm::WRAP_POW,
        })
    }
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
        core.set_policy(opts.policy);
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
        let line = ungov_ipc::response_line(Some(req.id), result);
        if line.len() > MAX_LINE {
            let e = err(code::INTERNAL, "response too large");
            return ungov_ipc::response_line::<()>(Some(req.id), Err(e));
        }
        line
    }

    async fn call(&self, method: &str, p: Option<&RawValue>) -> Result<Value, RpcError> {
        if let Some(r) = self.call_unlocked(method, p).await {
            return r;
        }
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
                let (messages, more) = s.core.dm_list(p.identity, &peer).map_err(rpc)?;
                let peer = s.core.profile(&peer).map_err(rpc)?;
                json(Conversation {
                    peer: author(&peer.author),
                    messages: messages
                        .into_iter()
                        .map(|m| DmInfo {
                            id: m.rumor_id.to_hex(),
                            from_me: m.state == "sent",
                            created_at: m.created_at,
                            text: m.content,
                            truncated: m.truncated,
                            delivery: m.delivery.map(delivery),
                        })
                        .collect(),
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
            _ => Err(err(code::METHOD_NOT_FOUND, "method not found")),
        }
    }

    /// Methods that mine or read from relays: the state lock is held only for the quick
    /// steps, so `vault.lock` and other requests never wait for PoW or a slow relay. If the
    /// vault is locked in between, the next step fails with `LOCKED` (and lock has already
    /// stopped the read).
    async fn call_unlocked(
        &self,
        method: &str,
        p: Option<&RawValue>,
    ) -> Option<Result<Value, RpcError>> {
        let r = match method {
            "note.publish" => {
                self.publish(|core| {
                    let p: NotePublish = params(p)?;
                    let parent = p.reply_to.as_deref().map(event_id).transpose()?;
                    core.prepare_post(p.identity, &p.content, parent.as_ref())
                        .map(Some)
                        .map_err(rpc)
                })
                .await
            }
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
                    core.prepare_profile(p.identity, p.name.as_deref(), p.about.as_deref())
                        .map(Some)
                        .map_err(rpc)
                })
                .await
            }
            "dm.send" => self.dm_send(p).await,
            "feed.relay" => self.relay_view(p).await,
            "thread.get" => self.thread(p).await,
            _ => return None,
        };
        Some(r)
    }

    /// Look up the peer's inbox list (a relay read, without the lock), prepare under the lock,
    /// mine both wraps without it, store and queue under it again.
    async fn dm_send(&self, p: Option<&RawValue>) -> Result<Value, RpcError> {
        let p: DmSend = params(p)?;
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

    /// Prepare under the lock, mine without it, store under it again.
    async fn publish(
        &self,
        prepare: impl FnOnce(&Core) -> Result<Option<Pending>, RpcError>,
    ) -> Result<Value, RpcError> {
        let pending = prepare(&self.state.lock().await.core)?;
        let Some(pending) = pending else {
            return json(published(None));
        };
        let mut pending = pending;
        // Like, unlike, like… within one rounding window rebuilds events deleted a moment
        // ago: step a second further each time (bounded; each step mines again).
        for _ in 0..MAX_REDO {
            let next = pending.clone().one_second_later();
            let mined = tokio::task::spawn_blocking(move || pending.mine())
                .await
                .map_err(|_| err(code::INTERNAL, "internal error"))?
                .map_err(rpc)?;
            match self.state.lock().await.core.finish(mined) {
                Err(Error::WasDeleted) => pending = next,
                r => return json(published(Some(r.map_err(rpc)?))),
            }
        }
        Err(err(
            code::INVALID,
            "undone and redone too often in a short time; try again in a few minutes",
        ))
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
        json(ThreadView {
            root: t.root.to_hex(),
            notes: notes(&s.core, p.identity, &t.notes)?,
            more: t.more,
        })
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

/// Parsed, never fetched: only onion relays exist for us (INV-1, P-1).
fn onion(url: &str) -> Result<OnionUrl, RpcError> {
    url.parse()
        .map_err(|_| err(code::INVALID, "not an onion relay URL"))
}

fn event_id(s: &str) -> Result<EventId, RpcError> {
    EventId::parse(s.trim()).map_err(|_| err(code::INVALID, "bad event id"))
}

fn npub(pk: &PublicKey) -> String {
    pk.to_bech32().unwrap_or_default()
}

fn author(a: &social::Author) -> Author {
    Author {
        npub: npub(&a.pubkey),
        name: a.name.clone(),
        fingerprint: a.fingerprint.clone(),
    }
}

fn note(n: &social::NoteView) -> Note {
    Note {
        id: n.id.to_hex(),
        author: author(&n.author),
        created_at: n.created_at,
        content: n.content.clone(),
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
    Ok(Page {
        notes: notes(core, identity, &page.notes)?,
        next: page.next.clone(),
    })
}

/// Our own notes carry their delivery over our write relays (guide 12.3).
fn notes(core: &Core, identity: i64, list: &[social::NoteView]) -> Result<Vec<Note>, RpcError> {
    let store = core.store().map_err(rpc)?;
    let me = store.identity_pubkey(identity).map_err(rpc)?;
    list.iter()
        .map(|n| {
            let mut out = note(n);
            if n.author.pubkey == me {
                out.delivery = store
                    .event_delivery(identity, &n.id, "identity")
                    .map_err(rpc)?
                    .map(delivery);
            }
            Ok(out)
        })
        .collect()
}

fn delivery(d: ungov_core::store::Delivery) -> Delivery {
    Delivery {
        queued: d.queued,
        sent: d.sent,
        failed: d.failed,
    }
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
        assert!(matches!(c.preset, PresetName::Fast));
        assert!(toml::from_str::<Config>("relays = []").is_err());
        assert!(toml::from_str::<Config>("preset = \"turbo\"").is_err());
        let c: Config = toml::from_str("pow_bits = 20").unwrap();
        assert_eq!(c.policy().unwrap().pow_bits, 20);
        assert_eq!(Config::default().policy().unwrap().pow_bits, 16);
        for bad in ["pow_bits = 40", "pow_bits = 25", "pow_bits = 0"] {
            assert!(
                toml::from_str::<Config>(bad).unwrap().policy().is_err(),
                "{bad}"
            );
        }
    }
}
