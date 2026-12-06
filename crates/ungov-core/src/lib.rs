//! Client logic: vault, store, ingest, sync, features.
//!
//! [`Core`] starts locked: no database is open and no key is in memory. Unlocking opens
//! `main.db` with a key derived from the vault; locking drops both (guide 10.2).

#[cfg(all(feature = "dev", not(debug_assertions)))]
compile_error!("INV-11: the `dev` feature must never be enabled in a release build");

pub mod channels;
pub mod community;
pub mod dm;
pub mod groups;
pub mod ingest;
pub mod media;
pub mod social;
pub mod store;
pub mod sync;
pub mod vault;

use std::fs::{self, DirBuilder};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};

use nostr::event::{EventId, Kind};
use nostr::filter::Filter;
use nostr::key::PublicKey;
use nostr::nips::nip19::ToBech32;
use nostr::nips::nip49::{EncryptedSecretKey, KeySecurity};
use secrecy::{ExposeSecret, SecretString};
use tokio::sync::{oneshot, watch};
use ungov_proto::media::{
    KIND_BLOSSOM_SERVERS, KIND_PICTURE, MAX_BLOB_BYTES, MAX_NOTE_ATTACHMENTS,
};
use ungov_proto::policy::Preset;
use ungov_proto::{OnionBlobUrl, OnionHttpBase, OnionUrl};
use zeroize::Zeroizing;

pub use ingest::Rejected;
pub use store::{Identity, Store};
pub use sync::engine::SharedStore;
use sync::engine::now_ms;
use ungov_transport::Transport;

/// scrypt cost for NIP-49 exports: 2^18 (256 MiB), above NIP-49's suggested minimum of 16.
const EXPORT_LOG_N: u8 = 18;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
    #[error("database: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("wrong passphrase")]
    WrongPassphrase,
    #[error("vault file: {0}")]
    BadVault(&'static str),
    #[error("a vault already exists")]
    VaultExists,
    #[error("no vault yet")]
    NoVault,
    #[error("database does not open with the vault's key")]
    BadDatabase,
    #[error("main.db exists without a vault; move it away to start over")]
    OrphanDatabase,
    #[error("SQLite was built without SQLCipher")]
    NoEncryption,
    #[error("key derivation failed")]
    Kdf,
    #[error("no system randomness")]
    Random,
    #[error("locked")]
    Locked,
    #[error("no such identity")]
    NoSuchIdentity,
    #[error("key export failed")]
    Export,
    #[error("signing failed")]
    Sign,
    #[error("that would link two of this vault's identities")]
    LinksIdentities,
    #[error("no such event stored")]
    NoSuchEvent,
    #[error("that event is not this identity's")]
    NotYours,
    #[error("invalid input: {0}")]
    Invalid(&'static str),
    #[error("event not stored: {0}")]
    NotStored(String),
    /// The new event is the very one this identity deleted earlier (see
    /// [`sync::outbox::Pending::one_second_later`]).
    #[error("that event was deleted earlier")]
    WasDeleted,
    #[error("rejected: {0}")]
    Rejected(#[from] Rejected),
    #[error("group state: {0}")]
    Mls(String),
    #[error("media: {0}")]
    Media(#[from] media::MediaError),
}

pub struct Core {
    dir: PathBuf,
    session: Option<Session>,
    policy: Policy,
    /// Per-identity encrypted media cache budget in MiB (default 256, `16..=4096`).
    media_cache_max_mb: u32,
    /// Proactive NIP-13 PoW mined on Blossom BUD-11 upload tokens (default 16, max 24).
    blossom_pow_bits: u8,
    /// Goes up on every row written to the database (guide 10.4 step 8): IPC tells clients
    /// that what they show may be out of date.
    changes: watch::Sender<u64>,
}

/// Relays read for a DM peer's inbox list (hints first, then their 10002, then ours).
const MAX_LOOKUP_RELAYS: usize = 12;

/// How this client publishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    pub preset: Preset,
    /// PoW mined on every event; at least the local minimum, so our events count for others.
    pub pow_bits: u8,
    /// PoW on gift wraps (relays ask 20 on kind 1059, guide 9.6).
    pub wrap_pow_bits: u8,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            preset: Preset::default(),
            pow_bits: ingest::LOCAL_MIN_POW,
            wrap_pow_bits: dm::WRAP_POW,
        }
    }
}

/// Exists only while unlocked: the open database and, once started, the sync engine.
struct Session {
    store: SharedStore,
    engine: Option<sync::Engine>,
    /// Profiles asked for lately, per identity and key: reopening one costs no new circuits
    /// and tells its relays nothing again. Gone on lock, with the session.
    profile_fetches: std::collections::HashMap<(i64, PublicKey), std::time::Instant>,
    mls: groups::Mls,
    media: Arc<Mutex<media::MediaCache>>,
}

/// What [`Core::fetch_profile`] did.
pub enum ProfileFetch {
    /// Own key, followed key, or asked lately (maybe still on its way).
    NotNeeded,
    /// No relay to ask, or sync isn't running.
    Unreachable,
    /// Yields how many relays answered.
    Started(oneshot::Receiver<usize>),
}

/// How long an opened profile's fetch counts as fresh.
const PROFILE_FETCH_FRESH: std::time::Duration = std::time::Duration::from_secs(600);
/// Received kind 445 events of one identity handed to MDK per `group_process` call; the rest
/// wait for the next. Small, as the daemon holds its state lock meanwhile.
const GROUP_BATCH: usize = 100;

impl Core {
    /// Use `dir` for the vault and databases, creating it with mode 0700.
    pub fn new(dir: impl Into<PathBuf>) -> Result<Self, Error> {
        let dir = dir.into();
        DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        Ok(Self {
            dir,
            session: None,
            policy: Policy::default(),
            media_cache_max_mb: media::DEFAULT_CACHE_MAX_MB,
            blossom_pow_bits: media::DEFAULT_UPLOAD_POW_BITS,
            changes: watch::Sender::new(0),
        })
    }

    fn vault_path(&self) -> PathBuf {
        self.dir.join("vault.json")
    }

    pub fn has_vault(&self) -> bool {
        self.vault_path().exists()
    }

    pub fn is_locked(&self) -> bool {
        self.session.is_none()
    }

    /// First run: create the vault with `params` (see [`vault::tuned`]) and unlock.
    pub fn create(&mut self, pass: &SecretString, params: vault::KdfParams) -> Result<(), Error> {
        // A database without its vault can never be opened again; don't pair it with a new key.
        if self.dir.join("main.db").exists() {
            return Err(Error::OrphanDatabase);
        }
        let key = vault::create(&self.vault_path(), pass, params)?;
        self.open(&key)
    }

    pub fn unlock(&mut self, pass: &SecretString) -> Result<(), Error> {
        if !self.has_vault() {
            return Err(Error::NoVault);
        }
        let key = vault::unlock(&self.vault_path(), pass)?;
        self.open(&key)
    }

    fn open(&mut self, key: &vault::DataKey) -> Result<(), Error> {
        let store = Store::open(&self.dir.join("main.db"), &key.subkey(vault::MAIN_DB_LABEL))?;
        // One hook where every writer passes: sync, outbox, DMs, identities, relays.
        let changes = self.changes.clone();
        store.conn.update_hook(Some(
            move |_: rusqlite::hooks::Action, _: &str, _: &str, _| {
                changes.send_modify(|n| *n = n.wrapping_add(1));
            },
        ))?;
        let ids: Vec<i64> = store.identity_list()?.iter().map(|i| i.id).collect();
        let mut mls = groups::Mls::new(self.dir.join("mls"), key.subkey(vault::MLS_DB_LABEL));
        mls.sweep(&ids)?;
        let mut media_cache =
            media::MediaCache::new(self.dir.join("media"), key.subkey(vault::MEDIA_DB_LABEL));
        media_cache.sweep(&ids)?;
        self.session = Some(Session {
            store: Arc::new(Mutex::new(store)),
            engine: None,
            profile_fetches: Default::default(),
            mls,
            media: Arc::new(Mutex::new(media_cache)),
        });
        Ok(())
    }

    /// Start relay sync over `transport`. Only possible while unlocked, so a locked core never
    /// touches the network. Must run inside a Tokio runtime.
    pub fn start_sync(
        &mut self,
        transport: Arc<dyn Transport>,
        mut cfg: sync::EngineConfig,
    ) -> Result<(), Error> {
        cfg.wrap_pow_bits = self.policy.wrap_pow_bits;
        let session = self.session.as_mut().ok_or(Error::Locked)?;
        if session.engine.is_none() {
            session.engine = Some(sync::Engine::start(session.store.clone(), transport, cfg)?);
        }
        Ok(())
    }

    /// Retention: drop cached events by others older than `days` (see [`Store::prune`]) and
    /// prune each identity's encrypted media cache (`<data_dir>/media/<id>.db`).
    pub fn prune(&self, days: u32) -> Result<usize, Error> {
        let cutoff = sync::engine::retention_cutoff(days);
        let (pruned, ids) = {
            let mut store = self.store()?;
            let n = store.prune(cutoff)?;
            let ids: Vec<i64> = store.identity_list()?.into_iter().map(|i| i.id).collect();
            (n, ids)
        };
        let max_bytes = self.media_cache_max_bytes();
        let mut cache = self.media_cache()?;
        for id in ids {
            let _ = cache.prune(id, cutoff, max_bytes)?;
        }
        Ok(pruned)
    }

    /// Set the per-identity encrypted media cache budget in MiB (`16..=4096`).
    pub fn set_media_cache_max_mb(&mut self, mb: u32) -> Result<(), Error> {
        if !(media::MIN_CACHE_MAX_MB..=media::MAX_CACHE_MAX_MB).contains(&mb) {
            return Err(Error::Invalid(
                "media_cache_max_mb out of range (16..=4096)",
            ));
        }
        self.media_cache_max_mb = mb;
        Ok(())
    }

    /// Enforce the current `media_cache_max_mb` LRU cap across every identity's media cache.
    pub fn prune_media_caches(&self) -> Result<usize, Error> {
        let ids: Vec<i64> = self
            .store()?
            .identity_list()?
            .into_iter()
            .map(|i| i.id)
            .collect();
        let max_bytes = self.media_cache_max_bytes();
        let mut cache = self.media_cache()?;
        let mut total = 0usize;
        for id in ids {
            total += cache.prune(id, 0, max_bytes)?;
        }
        Ok(total)
    }

    pub fn media_cache_max_mb(&self) -> u32 {
        self.media_cache_max_mb
    }

    fn media_cache_max_bytes(&self) -> u64 {
        u64::from(self.media_cache_max_mb) * 1024 * 1024
    }

    /// Set proactive NIP-13 PoW bits mined on Blossom BUD-11 upload tokens (`0..=24`).
    pub fn set_blossom_pow_bits(&mut self, bits: u8) {
        self.blossom_pow_bits = bits.min(media::MAX_CLIENT_POW_BITS);
    }

    /// Proactive NIP-13 PoW bits mined on Blossom BUD-11 upload tokens.
    pub fn blossom_pow_bits(&self) -> u8 {
        self.blossom_pow_bits
    }

    /// Clone the active transport if sync is running (for off-lock Blossom requests).
    pub fn transport(&self) -> Result<Option<Arc<dyn Transport>>, Error> {
        let session = self.session.as_ref().ok_or(Error::Locked)?;
        Ok(session.engine.as_ref().map(sync::Engine::transport))
    }

    fn media_cache(&self) -> Result<MutexGuard<'_, media::MediaCache>, Error> {
        let session = self.session.as_ref().ok_or(Error::Locked)?;
        Ok(session.media.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// Stop sync and wait until its tasks are gone; the vault stays unlocked. Lets the caller
    /// drop the transport and start again with another one.
    pub async fn stop_sync(&mut self) {
        let engine = self.session.as_mut().and_then(|s| s.engine.take());
        if let Some(engine) = engine {
            engine.shutdown().await;
        }
    }

    /// Check the vault passphrase without changing anything.
    pub fn check_passphrase(&self, pass: &SecretString) -> Result<(), Error> {
        vault::unlock(&self.vault_path(), pass).map(drop)
    }

    /// Why this identity's inbox on relay `relay` can't be read now, if it can't (and sync runs).
    pub fn inbox_error(&self, identity: i64, relay: i64) -> Option<String> {
        self.session
            .as_ref()
            .and_then(|s| s.engine.as_ref())
            .and_then(|e| e.inbox_error(identity, relay))
    }

    /// Changes when anything in the database does (see `changes` on [`Core`]).
    pub fn changes(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }

    pub fn set_policy(&mut self, policy: Policy) {
        self.policy = policy;
    }

    /// Start or stop sync tasks for identities and relays that changed. Connections of
    /// other identities are left alone (INV-6). No-op without sync.
    pub fn refresh_sync(&mut self) -> Result<(), Error> {
        let session = self.session.as_mut().ok_or(Error::Locked)?;
        if let Some(engine) = session.engine.as_mut() {
            engine.sync()?;
        }
        Ok(())
    }

    /// This identity's Feed sessions recompute their filters now (after its follows change).
    fn wake(&self, identity: i64) {
        if let Some(engine) = self.session.as_ref().and_then(|s| s.engine.as_ref()) {
            engine.wake(identity);
        }
    }

    /// Start an on-demand read on Oneshot connections. `None` without sync or relays.
    /// The read runs as an engine task: lock stops it.
    pub fn fetch_start(
        &mut self,
        relays: Vec<store::RelayRow>,
        filters: Vec<Filter>,
    ) -> Result<Option<oneshot::Receiver<usize>>, Error> {
        let session = self.session.as_mut().ok_or(Error::Locked)?;
        Ok(match session.engine.as_mut() {
            Some(engine) if !relays.is_empty() => Some(engine.fetch(relays, filters)),
            _ => None,
        })
    }

    /// Step 1 of publishing: key lookup and timestamp. Then [`sync::outbox::Pending::mine`]
    /// (slow, needs no lock) and [`Core::finish`].
    fn prepare(&self, identity: i64, draft: sync::Draft) -> Result<sync::outbox::Pending, Error> {
        sync::outbox::prepare(
            &*self.store()?,
            identity,
            draft,
            self.policy.preset,
            self.policy.pow_bits,
            now_ms(),
        )
    }

    /// Last step of publishing: store and queue. Fails with `Locked` if the vault was locked
    /// while mining; the event is then dropped.
    pub fn finish(&self, mined: sync::outbox::Mined) -> Result<EventId, Error> {
        let event = sync::outbox::finish(
            &mut *self.store()?,
            mined,
            self.policy.preset,
            now_ms(),
            &mut sync::outbox::os_rng,
        )?;
        Ok(event.id)
    }

    fn publish(&self, pending: sync::outbox::Pending) -> Result<EventId, Error> {
        self.finish(pending.mine()?)
    }

    pub fn identity_create(&mut self, label: Option<&str>) -> Result<Identity, Error> {
        let id = self.store()?.identity_create(label, now_ms() / 1000)?;
        self.refresh_sync()?;
        Ok(id)
    }

    /// Attach a relay, publish the updated relay list (kind 10002, and kind 10050 if `inbox`
    /// changed the DM inbox set), start its tasks.
    pub fn relay_add(
        &mut self,
        identity: i64,
        url: &OnionUrl,
        read: bool,
        write: bool,
        inbox: bool,
    ) -> Result<(), Error> {
        if !read && !write {
            return Err(Error::Invalid("a relay must be read or write"));
        }
        let me = self.store()?.identity_pubkey(identity)?;
        // Only a relay that just became a write relay: re-saving one (a flag change) must not
        // queue the profile again (each row counts against its offer budget).
        let was_write = self
            .store()?
            .relays(identity)?
            .iter()
            .any(|r| &r.url == url && r.write);
        let relay = self.store()?.relay_add(identity, url, read, write, inbox)?;
        let queued = if write && !was_write {
            self.queue_profile(identity, &me, relay)
        } else {
            Ok(())
        };
        // The relay is attached either way: its list goes out before any error is reported.
        self.relay_list_changed(identity)?;
        queued
    }

    /// A profile or Blossom server list saved before this relay (first run: saved before any
    /// relay) goes to it too; outbox::finish only queued it for the write relays of that moment.
    fn queue_profile(&self, identity: i64, me: &PublicKey, relay: i64) -> Result<(), Error> {
        let mut store = self.store()?;
        for kind in [Kind::Metadata, Kind::Custom(KIND_BLOSSOM_SERVERS)] {
            if let Some(ev) = store.latest_event(me, kind)? {
                let delay = sync::outbox::uniform_ms(
                    self.policy.preset.public_delay(),
                    &mut sync::outbox::os_rng,
                );
                store.outbox_add(
                    identity,
                    sync::isolation::Class::Identity.as_str(),
                    relay,
                    &ev,
                    now_ms() + delay,
                )?;
            }
        }
        Ok(())
    }

    pub fn relay_remove(&mut self, identity: i64, url: &OnionUrl) -> Result<bool, Error> {
        self.store()?.identity_pubkey(identity)?;
        if !self.store()?.relay_remove(identity, url)? {
            return Ok(false);
        }
        self.relay_list_changed(identity)?;
        Ok(true)
    }

    // shortcut: mines the kind 10002 inline (pow_bits ≤ 24, so seconds at most); move to
    // prepare/finish if relay edits become frequent.
    fn relay_list_changed(&mut self, identity: i64) -> Result<(), Error> {
        let list = social::relay_list(&*self.store()?, identity)?;
        let pending = self.prepare(identity, list)?;
        self.publish(pending)?;
        let (inbox, published) = {
            let store = self.store()?;
            let me = store.identity_pubkey(identity)?;
            let mut published: Vec<String> = store
                .inbox_relays(&me)?
                .iter()
                .map(|u| u.to_string())
                .collect();
            published.sort();
            (social::inbox_urls(&store, identity)?, published)
        };
        if inbox != published {
            let pending = self.prepare(identity, social::inbox_list(&inbox))?;
            self.publish(pending)?;
        }
        self.refresh_sync()
    }

    /// A note, or a reply to `reply_to` (guide 11.1), ready to mine.
    pub fn prepare_post(
        &self,
        identity: i64,
        text: &str,
        reply_to: Option<&EventId>,
    ) -> Result<sync::outbox::Pending, Error> {
        self.prepare_post_with_media(identity, text, reply_to, &[])
    }

    /// A note or reply with optional verified NIP-92 `imeta` image attachments (`<= 4`).
    pub fn prepare_post_with_media(
        &self,
        identity: i64,
        text: &str,
        reply_to: Option<&EventId>,
        attachments: &[media::UploadRef],
    ) -> Result<sync::outbox::Pending, Error> {
        let draft =
            social::note_with_media(&*self.store()?, identity, text, reply_to, attachments)?;
        self.prepare(identity, draft)
    }

    /// A NIP-68 (`kind:20`) picture post, ready to mine.
    pub fn prepare_picture(
        &self,
        identity: i64,
        title: &str,
        content: &str,
        images: &[media::UploadRef],
        content_warning: Option<&str>,
    ) -> Result<sync::outbox::Pending, Error> {
        let draft = social::picture_draft(
            &*self.store()?,
            identity,
            title,
            content,
            images,
            content_warning,
        )?;
        self.prepare(identity, draft)
    }

    /// Like or unlike `target`, ready to mine. `None` when nothing would change.
    pub fn prepare_react(
        &self,
        identity: i64,
        target: &EventId,
        like: bool,
    ) -> Result<Option<sync::outbox::Pending>, Error> {
        let draft = if like {
            social::like(&*self.store()?, identity, target)?
        } else {
            social::unlike(&*self.store()?, identity, target)?
        };
        draft.map(|d| self.prepare(identity, d)).transpose()
    }

    pub fn prepare_delete(
        &self,
        identity: i64,
        id: &EventId,
    ) -> Result<sync::outbox::Pending, Error> {
        let draft = social::deletion(&*self.store()?, identity, id)?;
        self.prepare(identity, draft)
    }

    pub fn prepare_profile(
        &self,
        identity: i64,
        name: Option<&str>,
        about: Option<&str>,
    ) -> Result<sync::outbox::Pending, Error> {
        let draft = social::profile_draft(name, about)?;
        self.prepare(identity, draft)
    }

    /// Kind 0 profile with optional verified onion `picture` and `banner` uploads.
    pub fn prepare_profile_with_media(
        &self,
        identity: i64,
        name: Option<&str>,
        about: Option<&str>,
        picture: Option<&media::UploadRef>,
        banner: Option<&media::UploadRef>,
    ) -> Result<sync::outbox::Pending, Error> {
        let draft = social::profile_draft_with_media(
            &*self.store()?,
            identity,
            name,
            about,
            picture,
            banner,
        )?;
        self.prepare(identity, draft)
    }

    /// Post and wait (mines in the caller's thread).
    pub fn post(
        &self,
        identity: i64,
        text: &str,
        reply_to: Option<&EventId>,
    ) -> Result<EventId, Error> {
        self.publish(self.prepare_post(identity, text, reply_to)?)
    }

    /// Post a kind-1 note or reply with verified image attachments and wait.
    pub fn post_with_media(
        &self,
        identity: i64,
        text: &str,
        reply_to: Option<&EventId>,
        attachments: &[media::UploadRef],
    ) -> Result<EventId, Error> {
        self.publish(self.prepare_post_with_media(identity, text, reply_to, attachments)?)
    }

    /// Publish a NIP-68 (`kind:20`) picture post and wait.
    pub fn picture_publish(
        &self,
        identity: i64,
        title: &str,
        content: &str,
        images: &[media::UploadRef],
        content_warning: Option<&str>,
    ) -> Result<EventId, Error> {
        self.publish(self.prepare_picture(identity, title, content, images, content_warning)?)
    }

    pub fn react(
        &self,
        identity: i64,
        target: &EventId,
        like: bool,
    ) -> Result<Option<EventId>, Error> {
        self.prepare_react(identity, target, like)?
            .map(|p| self.publish(p))
            .transpose()
    }

    pub fn delete_event(&self, identity: i64, id: &EventId) -> Result<EventId, Error> {
        self.publish(self.prepare_delete(identity, id)?)
    }

    pub fn profile_set(
        &self,
        identity: i64,
        name: Option<&str>,
        about: Option<&str>,
    ) -> Result<EventId, Error> {
        self.publish(self.prepare_profile(identity, name, about)?)
    }

    pub fn profile_set_with_media(
        &self,
        identity: i64,
        name: Option<&str>,
        about: Option<&str>,
        picture: Option<&media::UploadRef>,
        banner: Option<&media::UploadRef>,
    ) -> Result<EventId, Error> {
        self.publish(self.prepare_profile_with_media(identity, name, about, picture, banner)?)
    }

    // ── Media (Phase 8, docs/MEDIA_DESIGN.md §5 & §8) ───────────────────────

    pub fn media_server_list(
        &self,
        identity: i64,
    ) -> Result<Vec<media::BlossomServerEntry>, Error> {
        self.store()?.blossom_servers(identity)
    }

    /// Configure an onion Blossom server for `identity` and return the `kind:10063` update
    /// ready to mine off-lock.
    pub fn prepare_media_server_add(
        &self,
        identity: i64,
        url: &OnionHttpBase,
        auth_mode: media::BlossomAuthMode,
    ) -> Result<sync::outbox::Pending, Error> {
        self.store()?.blossom_server_add(identity, url, auth_mode)?;
        let draft = social::blossom_server_list(&*self.store()?, identity)?;
        self.prepare(identity, draft)
    }

    /// Configure an onion Blossom server for `identity` and publish updated `kind:10063`.
    pub fn media_server_add(
        &mut self,
        identity: i64,
        url: &OnionHttpBase,
        auth_mode: media::BlossomAuthMode,
    ) -> Result<EventId, Error> {
        self.publish(self.prepare_media_server_add(identity, url, auth_mode)?)
    }

    /// Remove an onion Blossom server for `identity` and return the `kind:10063` update ready
    /// to mine off-lock (`None` if the server was not configured).
    pub fn prepare_media_server_remove(
        &self,
        identity: i64,
        url: &OnionHttpBase,
    ) -> Result<Option<sync::outbox::Pending>, Error> {
        if !self.store()?.blossom_server_remove(identity, url)? {
            return Ok(None);
        }
        let draft = social::blossom_server_list(&*self.store()?, identity)?;
        self.prepare(identity, draft).map(Some)
    }

    /// Remove an onion Blossom server for `identity` and publish updated `kind:10063` if removed.
    pub fn media_server_remove(
        &mut self,
        identity: i64,
        url: &OnionHttpBase,
    ) -> Result<Option<EventId>, Error> {
        self.prepare_media_server_remove(identity, url)?
            .map(|p| self.publish(p))
            .transpose()
    }

    /// Step 1 of public media upload (brief lock): collect configured servers and (only if an
    /// explicit `auth_mode == Identity` server is configured) the identity's signing key.
    pub fn prepare_media_upload(
        &self,
        identity: i64,
        purpose: media::UploadPurpose,
    ) -> Result<media::PublicUploadJob, Error> {
        let store = self.store()?;
        let entries = store.blossom_servers(identity)?;
        if entries.is_empty() {
            return Err(Error::Invalid("no Blossom servers configured for identity"));
        }
        let needs_identity_key = entries
            .iter()
            .any(|e| e.auth_mode == media::BlossomAuthMode::Identity);
        let identity_keys = if needs_identity_key {
            Some(nostr::key::Keys::new(store.identity_secret(identity)?))
        } else {
            None
        };
        let servers = entries.into_iter().map(|e| (e.url, e.auth_mode)).collect();
        Ok(media::PublicUploadJob {
            identity,
            purpose,
            servers,
            identity_keys,
            default_pow_bits: self.blossom_pow_bits,
        })
    }

    /// Step 3 of public media upload (brief lock): record per-server upload rows (including
    /// ephemeral delete keys) in `main.db` and populate the identity's encrypted public cache.
    pub fn finish_media_upload(
        &self,
        done: media::PublicUploadDone,
    ) -> Result<media::UploadedMedia, Error> {
        let now = now_ms() / 1000;
        let size = done.clean.bytes.len() as u64;
        {
            let mut store = self.store()?;
            store.identity_pubkey(done.identity)?;
            for s in &done.outcome.succeeded {
                store.media_upload_record(
                    done.identity,
                    &done.clean.sha256,
                    &done.clean.mime,
                    size,
                    done.clean.width,
                    done.clean.height,
                    s,
                    now,
                )?;
            }
        }
        let primary = done
            .outcome
            .succeeded
            .first()
            .ok_or(Error::Invalid("no succeeded server uploads"))?
            .descriptor
            .url
            .clone();
        let fallbacks: Vec<OnionBlobUrl> = done
            .outcome
            .succeeded
            .iter()
            .skip(1)
            .map(|s| s.descriptor.url.clone())
            .filter(|u| u != &primary)
            .take(ungov_proto::media::MAX_IMETA_FALLBACKS)
            .collect();
        let max_bytes = self.media_cache_max_bytes();
        self.media_cache()?.put(
            done.identity,
            media::NewCacheEntry {
                scope: media::CacheScope::Public {
                    sha256: done.clean.sha256.clone(),
                },
                plaintext_sha256: done.clean.sha256.clone(),
                mime: done.clean.mime.clone(),
                width: done.clean.width,
                height: done.clean.height,
                bytes: done.clean.bytes,
            },
            max_bytes,
            now,
        )?;
        self.changes.send_modify(|n| *n = n.wrapping_add(1));
        Ok(media::UploadedMedia {
            sha256: done.clean.sha256,
            url: primary,
            fallbacks,
            mime: done.clean.mime,
            size,
            width: done.clean.width,
            height: done.clean.height,
            failed_servers: done.outcome.failed,
        })
    }

    /// Convenience all-in-one public upload (sanitize -> Oneshot Blossom upload -> record/cache).
    pub async fn media_upload_public(
        &self,
        identity: i64,
        raw: Vec<u8>,
        purpose: media::UploadPurpose,
    ) -> Result<media::UploadedMedia, Error> {
        let transport = self
            .transport()?
            .ok_or(Error::Invalid("sync transport is not running"))?;
        let job = self.prepare_media_upload(identity, purpose)?;
        let done = media::run_public_upload(&transport, job, raw).await?;
        self.finish_media_upload(done)
    }

    /// Step 1 of public media fetch (brief lock): enforce download gating (INV-4), check
    /// `<data_dir>/media/<id>.db`, and build ordered onion candidate URLs (§5.2).
    pub fn prepare_public_fetch(
        &self,
        identity: i64,
        target: &media::PublicFetchTarget,
        mode: media::FetchMode,
    ) -> Result<media::FetchPlan, Error> {
        let store = self.store()?;
        let me = store.identity_pubkey(identity)?;
        let (author, primary_url, sha256, declared_size, fallbacks, has_cw) = match target {
            media::PublicFetchTarget::EventAttachment { event_id, ord } => {
                let (author, att, has_cw) = store
                    .event_media_by_id(event_id, *ord)?
                    .ok_or(Error::NoSuchEvent)?;
                (author, att.url, att.sha256, att.size, att.fallbacks, has_cw)
            }
            media::PublicFetchTarget::ProfilePicture { pubkey } => {
                let pm = store
                    .profile_media(pubkey, "picture")?
                    .ok_or(Error::NoSuchEvent)?;
                (*pubkey, pm.url, pm.sha256, pm.size, pm.fallbacks, false)
            }
            media::PublicFetchTarget::ProfileBanner { pubkey } => {
                let pm = store
                    .profile_media(pubkey, "banner")?
                    .ok_or(Error::NoSuchEvent)?;
                (*pubkey, pm.url, pm.sha256, pm.size, pm.fallbacks, false)
            }
        };

        let scope = media::CacheScope::Public {
            sha256: sha256.clone(),
        };
        if let Some(meta) = self.media_cache()?.get_meta(identity, &scope)? {
            return Ok(media::FetchPlan::Cached(meta));
        }

        let max_bytes = match mode {
            media::FetchMode::Explicit => MAX_BLOB_BYTES,
            media::FetchMode::Auto { max_bytes } => {
                if max_bytes == 0 {
                    return Ok(media::FetchPlan::Denied(
                        media::FetchDenyReason::AutoFetchDisabled,
                    ));
                }
                if has_cw {
                    return Ok(media::FetchPlan::Denied(
                        media::FetchDenyReason::ContentWarningRequiresClick,
                    ));
                }
                let is_followed = author == me || store.follows(identity)?.contains(&author);
                if !is_followed {
                    return Ok(media::FetchPlan::Denied(
                        media::FetchDenyReason::StrangerRequiresClick,
                    ));
                }
                let Some(size) = declared_size else {
                    return Ok(media::FetchPlan::Denied(
                        media::FetchDenyReason::SizeUnknownRequiresClick,
                    ));
                };
                if size > max_bytes || size > MAX_BLOB_BYTES as u64 {
                    return Ok(media::FetchPlan::Denied(
                        media::FetchDenyReason::ExceedsAutoFetchCap,
                    ));
                }
                (max_bytes as usize).min(MAX_BLOB_BYTES)
            }
        };

        let is_vault_id = store.identity_by_pubkey(&author)?.is_some();
        // INV-6 / P-6: never read another vault identity's local kind:10063 (it may still be
        // sitting unsent in its outbox), and never query relays for any vault identity's 10063.
        let author_servers = if author != me && is_vault_id {
            Vec::new()
        } else {
            store.author_blossom_servers(&author)?
        };
        let has_10063 = store.has_author_blossom_list(&author)?;
        let candidates =
            media::build_public_candidates(&primary_url, &fallbacks, &author_servers, &sha256);

        Ok(media::FetchPlan::Download(media::PublicFetchJob {
            identity,
            author,
            sha256,
            candidates,
            max_bytes,
            allow_10063_lookup: matches!(mode, media::FetchMode::Explicit)
                && !has_10063
                && !is_vault_id,
        }))
    }

    /// Bounded `Oneshot` relay lookup of an author's `kind:10063` Blossom server list during
    /// explicit `media.fetch`, querying only the active identity's read relays and the author's
    /// already-known onion `kind:10002` write relays (§5.2). Refuses to query relays for any
    /// identity belonging to this vault (INV-6).
    pub fn fetch_author_blossom_servers(
        &mut self,
        identity: i64,
        author: &PublicKey,
    ) -> Result<Option<oneshot::Receiver<usize>>, Error> {
        {
            let store = self.store()?;
            store.identity_pubkey(identity)?;
            if store.identity_by_pubkey(author)?.is_some() {
                return Ok(None);
            }
        }
        let relays = self.peer_relays(identity, author, Vec::new())?;
        let filter = Filter::new()
            .author(*author)
            .kind(Kind::Custom(KIND_BLOSSOM_SERVERS))
            .limit(1);
        self.fetch_start(relays, vec![filter])
    }

    /// Build additional fallback candidate URLs from `author`'s newly stored `kind:10063` list,
    /// excluding any already-tried URLs and respecting `MAX_FETCH_CANDIDATES` total.
    pub fn blossom_fallback_candidates(
        &self,
        author: &PublicKey,
        sha256: &str,
        already_tried: &[OnionBlobUrl],
    ) -> Result<Vec<OnionBlobUrl>, Error> {
        let remaining = media::MAX_FETCH_CANDIDATES.saturating_sub(already_tried.len());
        if remaining == 0 {
            return Ok(Vec::new());
        }
        let servers = self.store()?.author_blossom_servers(author)?;
        let mut out = Vec::new();
        for srv in servers {
            if out.len() >= remaining {
                break;
            }
            if let Ok(u) = srv.blob_url(sha256, None)
                && !already_tried.contains(&u)
                && !out.contains(&u)
            {
                out.push(u);
            }
        }
        Ok(out)
    }

    /// Step 3 of public media fetch (brief lock): store verified image bytes in `<data_dir>/media/<id>.db`.
    pub fn finish_public_fetch(
        &self,
        done: media::PublicFetchDone,
    ) -> Result<media::CachedBlobMeta, Error> {
        self.store()?.identity_pubkey(done.identity)?;
        let now = now_ms() / 1000;
        let scope = media::CacheScope::Public {
            sha256: done.sha256.clone(),
        };
        let meta = media::CachedBlobMeta {
            scope: scope.clone(),
            plaintext_sha256: done.sha256.clone(),
            mime: done.verified.mime.clone(),
            size: done.bytes.len() as u64,
            width: done.verified.width,
            height: done.verified.height,
        };
        let max_bytes = self.media_cache_max_bytes();
        self.media_cache()?.put(
            done.identity,
            media::NewCacheEntry {
                scope,
                plaintext_sha256: done.sha256,
                mime: done.verified.mime,
                width: done.verified.width,
                height: done.verified.height,
                bytes: done.bytes,
            },
            max_bytes,
            now,
        )?;
        self.changes.send_modify(|n| *n = n.wrapping_add(1));
        Ok(meta)
    }

    /// Convenience all-in-one public media fetch (cache check -> gating -> Oneshot download +
    /// optional bounded `kind:10063` fallback lookup -> verify -> encrypted cache).
    pub async fn media_fetch_public(
        &mut self,
        identity: i64,
        target: &media::PublicFetchTarget,
        mode: media::FetchMode,
    ) -> Result<media::CachedBlobMeta, Error> {
        let job = match self.prepare_public_fetch(identity, target, mode)? {
            media::FetchPlan::Cached(meta) => return Ok(meta),
            media::FetchPlan::Denied(reason) => {
                return Err(media::MediaError::Denied(reason).into());
            }
            media::FetchPlan::Download(job) => job,
        };
        let transport = self
            .transport()?
            .ok_or(Error::Invalid("sync transport is not running"))?;
        match media::run_public_fetch_candidates(
            &transport,
            job.identity,
            &job.sha256,
            &job.candidates,
            job.max_bytes,
        )
        .await
        {
            Ok(done) => self.finish_public_fetch(done),
            Err(first_err) => {
                // If bytes matched SHA-256 but failed image decode/limits, no other server can
                // serve different valid bytes for the same hash.
                if !job.allow_10063_lookup || matches!(first_err, media::MediaError::Sanitize(_)) {
                    return Err(first_err.into());
                }
                if let Some(rx) = self.fetch_author_blossom_servers(identity, &job.author)? {
                    let _ = rx.await;
                }
                let extra =
                    self.blossom_fallback_candidates(&job.author, &job.sha256, &job.candidates)?;
                if extra.is_empty() {
                    return Err(first_err.into());
                }
                let done = media::run_public_fetch_candidates(
                    &transport,
                    job.identity,
                    &job.sha256,
                    &extra,
                    job.max_bytes,
                )
                .await?;
                self.finish_public_fetch(done)
            }
        }
    }

    /// Prepare a media delete job (deletes local public cache entry immediately and gathers
    /// per-server Blossom delete keys for off-lock `DELETE /<sha256>`).
    pub fn prepare_media_delete(
        &self,
        identity: i64,
        sha256: &str,
    ) -> Result<media::MediaDeleteJob, Error> {
        let (targets, identity_keys) = {
            let store = self.store()?;
            store.identity_pubkey(identity)?;
            let targets = store.media_upload_delete_targets(identity, sha256)?;
            let needs_id = targets
                .iter()
                .any(|t| t.auth_mode == media::BlossomAuthMode::Identity);
            let id_keys = if needs_id {
                Some(nostr::key::Keys::new(store.identity_secret(identity)?))
            } else {
                None
            };
            (targets, id_keys)
        };
        let scope = media::CacheScope::Public {
            sha256: sha256.to_owned(),
        };
        let _ = self.media_cache()?.delete_one(identity, &scope)?;
        self.changes.send_modify(|n| *n = n.wrapping_add(1));
        Ok(media::MediaDeleteJob {
            identity,
            sha256: sha256.to_owned(),
            targets,
            identity_keys,
        })
    }

    /// Record completed server deletions in `main.db` (removes `media_upload` rows).
    pub fn finish_media_delete(
        &self,
        identity: i64,
        sha256: &str,
        deleted_servers: &[OnionHttpBase],
    ) -> Result<(), Error> {
        let mut store = self.store()?;
        for srv in deleted_servers {
            store.media_upload_remove_server(identity, sha256, srv)?;
        }
        Ok(())
    }

    /// Delete a public blob from local cache and every Blossom server it was uploaded to.
    pub async fn media_delete(
        &self,
        identity: i64,
        sha256: &str,
    ) -> Result<(usize, Vec<(OnionHttpBase, String)>), Error> {
        let job = self.prepare_media_delete(identity, sha256)?;
        if job.targets.is_empty() {
            return Ok((0, Vec::new()));
        }
        let transport = self
            .transport()?
            .ok_or(Error::Invalid("sync transport is not running"))?;
        let (deleted, failed) = media::run_media_delete(&transport, &job).await;
        self.finish_media_delete(identity, sha256, &deleted)?;
        Ok((deleted.len(), failed))
    }

    /// Read a cached blob from `identity`'s encrypted media cache (updating `last_used`).
    pub fn media_cache_get(
        &self,
        identity: i64,
        scope: &media::CacheScope,
    ) -> Result<Option<media::CachedBlob>, Error> {
        self.store()?.identity_pubkey(identity)?;
        self.media_cache()?.get(identity, scope, now_ms() / 1000)
    }

    /// Check cache presence and metadata without loading image bytes.
    pub fn media_cache_meta(
        &self,
        identity: i64,
        scope: &media::CacheScope,
    ) -> Result<Option<media::CachedBlobMeta>, Error> {
        self.store()?.identity_pubkey(identity)?;
        self.media_cache()?.get_meta(identity, scope)
    }

    /// Cache usage statistics for `identity`.
    pub fn media_cache_stats(&self, identity: i64) -> Result<media::MediaCacheStats, Error> {
        self.store()?.identity_pubkey(identity)?;
        self.media_cache()?.stats(identity)
    }

    /// Clear all cached media blobs for `identity`.
    pub fn media_cache_clear(&self, identity: i64) -> Result<usize, Error> {
        self.store()?.identity_pubkey(identity)?;
        let n = self.media_cache()?.clear(identity)?;
        self.changes.send_modify(|n| *n = n.wrapping_add(1));
        Ok(n)
    }

    // ── Communities (guide 11.4) ────────────────────────────────────────────

    /// Kind-34550 community definition ready to mine.
    pub fn prepare_community_create(
        &self,
        identity: i64,
        d: &str,
        name: &str,
        description: &str,
        moderators: &[PublicKey],
        relays: &[OnionUrl],
    ) -> Result<(community::CommunityId, sync::outbox::Pending), Error> {
        let (id, draft) = community::definition_draft(
            &*self.store()?,
            identity,
            d,
            name,
            description,
            moderators,
            relays,
        )?;
        Ok((id, self.prepare(identity, draft)?))
    }

    /// Create (or update) a public community and track it for `identity`.
    pub fn community_create(
        &self,
        identity: i64,
        d: &str,
        name: &str,
        description: &str,
        moderators: &[PublicKey],
        relays: &[OnionUrl],
    ) -> Result<(community::CommunityId, EventId), Error> {
        let (id, pending) =
            self.prepare_community_create(identity, d, name, description, moderators, relays)?;
        let ev = self.publish(pending)?;
        self.community_join(identity, &id)?;
        Ok((id, ev))
    }

    /// Kind-1111 community top-level post or nested reply ready to mine.
    pub fn prepare_community_post(
        &self,
        identity: i64,
        community: &community::CommunityId,
        text: &str,
        reply_to: Option<&EventId>,
    ) -> Result<sync::outbox::Pending, Error> {
        self.prepare_community_post_with_media(identity, community, text, reply_to, &[])
    }

    /// Kind-1111 community post or reply with optional verified NIP-92 `imeta` attachments.
    pub fn prepare_community_post_with_media(
        &self,
        identity: i64,
        community: &community::CommunityId,
        text: &str,
        reply_to: Option<&EventId>,
        attachments: &[media::UploadRef],
    ) -> Result<sync::outbox::Pending, Error> {
        let draft = community::post_draft_with_media(
            &*self.store()?,
            identity,
            community,
            text,
            reply_to,
            attachments,
        )?;
        self.prepare(identity, draft)
    }

    /// Publish a kind-1111 community post or nested reply.
    pub fn community_post(
        &self,
        identity: i64,
        community: &community::CommunityId,
        text: &str,
        reply_to: Option<&EventId>,
    ) -> Result<EventId, Error> {
        self.publish(self.prepare_community_post(identity, community, text, reply_to)?)
    }

    /// Publish a kind-1111 community post or reply with verified image attachments.
    pub fn community_post_with_media(
        &self,
        identity: i64,
        community: &community::CommunityId,
        text: &str,
        reply_to: Option<&EventId>,
        attachments: &[media::UploadRef],
    ) -> Result<EventId, Error> {
        self.publish(self.prepare_community_post_with_media(
            identity,
            community,
            text,
            reply_to,
            attachments,
        )?)
    }

    /// Drafts to cast, change, or withdraw a vote on a community post/reply, ready to mine.
    pub fn prepare_community_vote(
        &self,
        identity: i64,
        target: &EventId,
        vote: community::Vote,
    ) -> Result<Vec<sync::outbox::Pending>, Error> {
        let drafts = community::vote_drafts(&*self.store()?, identity, target, vote)?;
        drafts
            .into_iter()
            .map(|d| self.prepare(identity, d))
            .collect()
    }

    /// Cast, change, or withdraw a `+` / `-` vote on a community post or reply.
    pub fn community_vote(
        &self,
        identity: i64,
        target: &EventId,
        vote: community::Vote,
    ) -> Result<Vec<EventId>, Error> {
        let mut ids = Vec::new();
        for pending in self.prepare_community_vote(identity, target, vote)? {
            ids.push(self.publish(pending)?);
        }
        Ok(ids)
    }

    /// Kind-4550 moderator approval ready to mine.
    pub fn prepare_community_approve(
        &self,
        identity: i64,
        community: &community::CommunityId,
        post_id: &EventId,
    ) -> Result<sync::outbox::Pending, Error> {
        let draft = community::approve_draft(&*self.store()?, identity, community, post_id)?;
        self.prepare(identity, draft)
    }

    /// Publish a kind-4550 moderator approval for a post or reply.
    pub fn community_approve(
        &self,
        identity: i64,
        community: &community::CommunityId,
        post_id: &EventId,
    ) -> Result<EventId, Error> {
        self.publish(self.prepare_community_approve(identity, community, post_id)?)
    }

    /// Kind-1984 NIP-56 report (moderator hide signal) ready to mine.
    pub fn prepare_community_report(
        &self,
        identity: i64,
        community: &community::CommunityId,
        post_id: &EventId,
        reason: community::ReportReason,
        note: &str,
    ) -> Result<sync::outbox::Pending, Error> {
        let draft =
            community::report_draft(&*self.store()?, identity, community, post_id, reason, note)?;
        self.prepare(identity, draft)
    }

    /// Publish a kind-1984 report (moderator hide signal) for a post or reply.
    pub fn community_report(
        &self,
        identity: i64,
        community: &community::CommunityId,
        post_id: &EventId,
        reason: community::ReportReason,
        note: &str,
    ) -> Result<EventId, Error> {
        self.publish(self.prepare_community_report(identity, community, post_id, reason, note)?)
    }

    /// Track a community locally for `identity`.
    pub fn community_join(
        &self,
        identity: i64,
        community: &community::CommunityId,
    ) -> Result<(), Error> {
        let mut store = self.store()?;
        let me = store.identity_pubkey(identity)?;
        community::not_linking(&store, &me, &community.owner)?;
        store.community_join(identity, &community.coord(), now_ms() / 1000)?;
        drop(store);
        self.wake(identity);
        Ok(())
    }

    /// Stop tracking a community locally for `identity`. Stored events are never deleted.
    pub fn community_leave(
        &self,
        identity: i64,
        community: &community::CommunityId,
    ) -> Result<bool, Error> {
        let mut store = self.store()?;
        store.identity_pubkey(identity)?;
        let left = store.community_leave(identity, &community.coord())?;
        drop(store);
        if left {
            self.wake(identity);
        }
        Ok(left)
    }

    /// Set `identity`'s local moderation view for `community` (client-side view only).
    pub fn community_view_set(
        &self,
        identity: i64,
        community: &community::CommunityId,
        view: community::ModerationView,
    ) -> Result<(), Error> {
        let mut store = self.store()?;
        let me = store.identity_pubkey(identity)?;
        community::not_linking(&store, &me, &community.owner)?;
        let coord = community.coord();
        let was_joined = store.community_is_joined(identity, &coord)?;
        store.community_view_set(identity, &coord, view.as_str(), now_ms() / 1000)?;
        drop(store);
        if !was_joined {
            self.wake(identity);
        }
        Ok(())
    }

    /// Locally add (`Some(true)`), remove (`Some(false)`), or reset (`None`) a trusted moderator
    /// override for `identity` in `community`. Never removes stored events.
    pub fn community_moderator_set(
        &self,
        identity: i64,
        community: &community::CommunityId,
        moderator: &PublicKey,
        trust: Option<bool>,
    ) -> Result<(), Error> {
        let mut store = self.store()?;
        let me = store.identity_pubkey(identity)?;
        community::not_linking(&store, &me, &community.owner)?;
        community::not_linking(&store, &me, moderator)?;
        store.community_mod_set(identity, &community.coord(), moderator, trust)?;
        drop(store);
        self.wake(identity);
        Ok(())
    }

    /// Known and tracked communities for `identity`.
    pub fn community_list(&self, identity: i64) -> Result<Vec<community::CommunitySummary>, Error> {
        community::list(&*self.store()?, identity)
    }

    /// Summary and moderator lists for one community as seen by `identity`.
    pub fn community_get(
        &self,
        identity: i64,
        community: &community::CommunityId,
    ) -> Result<community::CommunitySummary, Error> {
        community::get(&*self.store()?, identity, community)
    }

    /// Ranked top-level posts in `community` under `identity`'s active moderation view.
    pub fn community_posts(
        &self,
        identity: i64,
        community: &community::CommunityId,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<community::CommunityPage, Error> {
        community::posts(&*self.store()?, identity, community, cursor, limit)
    }

    /// A community post and all nested replies under `identity`'s active moderation view.
    pub fn community_thread(
        &self,
        identity: i64,
        community: &community::CommunityId,
        post_id: &EventId,
    ) -> Result<community::CommunityThread, Error> {
        community::thread(&*self.store()?, identity, community, post_id)
    }

    /// Relays for an on-demand Oneshot lookup of `community`: explicit onion `hints` (e.g. from
    /// an `naddr`), stored onion preferred relays from its kind-34550 definition, and `identity`'s
    /// read relays, deduplicated and capped at [`MAX_LOOKUP_RELAYS`] (P-7: never long-lived).
    fn community_relays_for(
        &mut self,
        identity: i64,
        community: &community::CommunityId,
        mut urls: Vec<OnionUrl>,
    ) -> Result<Vec<store::RelayRow>, Error> {
        let mut store = self.store()?;
        let me = store.identity_pubkey(identity)?;
        community::not_linking(&store, &me, &community.owner)?;
        urls.extend(store.community_relays(&community.coord())?);
        urls.extend(
            store
                .relays(identity)?
                .into_iter()
                .filter(|r| r.read)
                .map(|r| r.url),
        );
        let mut seen = std::collections::HashSet::new();
        urls.retain(|u| seen.insert(u.to_string()));
        urls.truncate(MAX_LOOKUP_RELAYS);
        urls.iter().map(|u| store.relay_row(u)).collect()
    }

    /// On-demand community fetch, step 1: fetch definition (`34550`), posts/replies (`1111`),
    /// approvals/scoped reports (`4550`/`1984`), and trusted moderators' reports/deletions
    /// (`1984`/`5`) over Oneshot connections (P-7).
    pub fn community_fetch_start(
        &mut self,
        identity: i64,
        community: &community::CommunityId,
        hints: Vec<OnionUrl>,
    ) -> Result<Option<oneshot::Receiver<usize>>, Error> {
        use nostr::filter::SingleLetterTag;
        let coord = community.coord();
        let mut relays = self.community_relays_for(identity, community, hints)?;
        let (me, mods) = {
            let store = self.store()?;
            let me = store.identity_pubkey(identity)?;
            // P-6: never ask relays about our own community before its kind-34550 definition has
            // left the outbox (nor ask a relay where it is still queued).
            if community.owner == me
                && let Some(def_id) = store.community_def_event_id(&coord)?
            {
                if store.unsent_own(identity)?.contains(&def_id) {
                    return Ok(None);
                }
                let mut ready = Vec::with_capacity(relays.len());
                for r in relays {
                    if !store.pending_for(identity, r.id)?.contains(&def_id) {
                        ready.push(r);
                    }
                }
                relays = ready;
                if relays.is_empty() {
                    return Ok(None);
                }
            }
            // Never include `me` in the Oneshot moderator filter: our own reports/deletions are
            // already in the local store, and sending `me` to a third-party preferred relay would
            // link our pubkey to reading this community (and reveal a local self-override).
            let mut mods = store.community_trusted_mods(identity, &coord)?;
            mods.retain(|pk| *pk != me);
            (me, mods)
        };
        let _ = me;
        let tag_d = SingleLetterTag::from_char('d').expect("a letter");
        let tag_upper_a = SingleLetterTag::from_char('A').expect("a letter");
        let tag_lower_a = SingleLetterTag::from_char('a').expect("a letter");
        let mut filters = vec![
            Filter::new()
                .author(community.owner)
                .kind(community::KIND_COMMUNITY_DEF)
                .custom_tag(tag_d, community.d.clone())
                .limit(1),
            Filter::new()
                .kind(community::KIND_COMMENT)
                .custom_tag(tag_upper_a, coord.clone())
                .limit(200),
            Filter::new()
                .kinds([community::KIND_COMMUNITY_APPROVAL, community::KIND_REPORT])
                .custom_tag(tag_lower_a, coord)
                .limit(200),
        ];
        if !mods.is_empty() {
            filters.push(
                Filter::new()
                    .authors(mods)
                    .kinds([community::KIND_REPORT, Kind::EventDeletion])
                    .limit(200),
            );
        }
        self.fetch_start(relays, filters)
    }

    /// On-demand community fetch, step 2: fetch kind-7 votes for stored posts/replies in
    /// `community` over Oneshot connections. Returns `Ok(None)` when no posts are stored yet.
    pub fn community_fetch_votes_start(
        &mut self,
        identity: i64,
        community: &community::CommunityId,
        hints: Vec<OnionUrl>,
    ) -> Result<Option<oneshot::Receiver<usize>>, Error> {
        let coord = community.coord();
        let relays = self.community_relays_for(identity, community, hints)?;
        let mut ids = {
            let store = self.store()?;
            let mut ids = store.community_recent_posts(
                identity,
                std::slice::from_ref(&coord),
                sync::engine::COMMUNITY_VOTE_TARGETS,
            )?;
            let mut hidden = store.unsent_own(identity)?;
            for r in &relays {
                hidden.extend(store.pending_for(identity, r.id)?);
            }
            ids.retain(|id| !hidden.contains(&id.to_bytes()));
            ids
        };
        if ids.is_empty() {
            return Ok(None);
        }
        ids.truncate(sync::engine::COMMUNITY_VOTE_TARGETS);
        let filter = Filter::new().events(ids).kind(Kind::Reaction).limit(500);
        self.fetch_start(relays, vec![filter])
    }

    /// Fetch a community's definition, posts/replies, moderation signals, and votes over Oneshot.
    pub async fn community_fetch(
        &mut self,
        identity: i64,
        community: &community::CommunityId,
        hints: Vec<OnionUrl>,
    ) -> Result<(), Error> {
        if let Some(rx) = self.community_fetch_start(identity, community, hints.clone())? {
            let _ = rx.await;
        }
        if let Some(rx) = self.community_fetch_votes_start(identity, community, hints)? {
            let _ = rx.await;
        }
        Ok(())
    }

    /// Fetch a community thread's posts, moderation signals, and votes over Oneshot, then return
    /// the local thread view under `identity`'s active moderation view.
    pub async fn community_thread_sync(
        &mut self,
        identity: i64,
        community: &community::CommunityId,
        post_id: &EventId,
        hints: Vec<OnionUrl>,
    ) -> Result<community::CommunityThread, Error> {
        self.community_fetch(identity, community, hints).await?;
        self.community_thread(identity, community, post_id)
    }

    /// Discover recent public kind-34550 community definitions over Oneshot from `relay` (one of
    /// `identity`'s own relays) or all of `identity`'s read relays.
    pub fn community_discover_start(
        &mut self,
        identity: i64,
        relay: Option<&OnionUrl>,
    ) -> Result<Option<oneshot::Receiver<usize>>, Error> {
        self.store()?.identity_pubkey(identity)?;
        let relays = match relay {
            Some(url) => vec![self.own_relay(identity, url)?],
            None => self.read_relays(identity)?,
        };
        let filter = Filter::new().kind(community::KIND_COMMUNITY_DEF).limit(50);
        self.fetch_start(relays, vec![filter])
    }

    /// Follow a key given as `npub`, hex or `nprofile`; returns it and any onion relay hints,
    /// which are only candidates for the user (P-7).
    pub fn follow_add(
        &self,
        identity: i64,
        contact: &str,
    ) -> Result<(PublicKey, Vec<OnionUrl>), Error> {
        let (pk, hints) = social::parse_contact(contact)?;
        let mut store = self.store()?;
        store.identity_pubkey(identity)?;
        store.follow_add(identity, &pk)?;
        drop(store);
        self.wake(identity);
        Ok((pk, hints))
    }

    pub fn follow_remove(&self, identity: i64, contact: &str) -> Result<(), Error> {
        let (pk, _) = social::parse_contact(contact)?;
        self.store()?.follow_remove(identity, &pk)?;
        self.wake(identity);
        Ok(())
    }

    pub fn home(
        &self,
        identity: i64,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<social::Page, Error> {
        social::home(&*self.store()?, identity, cursor, limit)
    }

    /// Profile notes: what this device holds by `contact` (npub or nprofile), nothing fetched.
    pub fn author_page(
        &self,
        identity: i64,
        contact: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<social::Page, Error> {
        let (pk, _) = social::parse_contact(contact)?;
        social::author_notes(&*self.store()?, identity, &pk, cursor, limit)
    }

    fn own_relay(&self, identity: i64, url: &OnionUrl) -> Result<store::RelayRow, Error> {
        self.store()?
            .relays(identity)?
            .into_iter()
            .find(|r| &r.url == url)
            .ok_or(Error::Invalid("not one of this identity's relays"))
    }

    /// Relay view, step 1: read that relay's recent notes. No profile request: which authors
    /// one would leave out (our own identities) or include (authors seen through our Feed
    /// connections) would tell the relay too much (INV-6). Unknown authors show their
    /// fingerprint until a profile arrives some other way.
    pub fn relay_fetch(
        &mut self,
        identity: i64,
        url: &OnionUrl,
    ) -> Result<Option<oneshot::Receiver<usize>>, Error> {
        let relay = self.own_relay(identity, url)?;
        let recent = Filter::new()
            .kinds([Kind::TextNote, Kind::Custom(KIND_PICTURE)])
            .limit(social::MAX_PAGE);
        self.fetch_start(vec![relay], vec![recent])
    }

    /// Relay view, step 2: what is stored from that relay.
    pub fn relay_page(
        &self,
        identity: i64,
        url: &OnionUrl,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<social::Page, Error> {
        let relay = self.own_relay(identity, url)?;
        social::relay_view(&*self.store()?, identity, relay.id, cursor, limit)
    }

    /// Both relay view steps (fetch on the first page only).
    pub async fn relay_view(
        &mut self,
        identity: i64,
        url: &OnionUrl,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<social::Page, Error> {
        if cursor.is_none()
            && let Some(rx) = self.relay_fetch(identity, url)?
        {
            let _ = rx.await;
        }
        self.relay_page(identity, url, cursor, limit)
    }

    /// Direct message, step 1 (guide 11.2 step 1): fetch the peer's inbox list (kind 10050) on
    /// Oneshot connections from the contact's onion hints, the peer's announced write relays
    /// and this identity's read relays.
    pub fn dm_lookup(
        &mut self,
        identity: i64,
        contact: &str,
    ) -> Result<(PublicKey, Option<oneshot::Receiver<usize>>), Error> {
        let (peer, hints) = social::parse_contact(contact)?;
        {
            let store = self.store()?;
            store.identity_pubkey(identity)?;
            if store.identity_by_pubkey(&peer)?.is_some() {
                return Err(Error::LinksIdentities);
            }
        }
        let relays = self.peer_relays(identity, &peer, hints)?;
        let inbox = Filter::new().author(peer).kind(Kind::InboxRelays).limit(1);
        Ok((peer, self.fetch_start(relays, vec![inbox])?))
    }

    /// Where to read someone else's events: the contact's onion hints, then their announced
    /// write relays, then this identity's read relays; Oneshot rows, a bounded number.
    fn peer_relays(
        &mut self,
        identity: i64,
        peer: &PublicKey,
        mut urls: Vec<OnionUrl>,
    ) -> Result<Vec<store::RelayRow>, Error> {
        let mut store = self.store()?;
        // P-7: announced relays count only if they are onion URLs.
        urls.extend(
            store
                .author_write_relays(peer)?
                .iter()
                .filter_map(|u| u.trim_end_matches('/').parse().ok()),
        );
        urls.extend(
            store
                .relays(identity)?
                .into_iter()
                .filter(|r| r.read)
                .map(|r| r.url),
        );
        let mut seen = std::collections::HashSet::new();
        urls.retain(|u| seen.insert(u.to_string()));
        // Hints and the 10002 come from the peer: a bounded number of circuits.
        urls.truncate(MAX_LOOKUP_RELAYS);
        urls.iter().map(|u| store.relay_row(u)).collect()
    }

    /// An opened profile (guide 10.5 "On demand"): the author's profile and recent notes, on
    /// Oneshot connections. Nothing for the vault's own keys (local) or a key this identity
    /// follows (the standing sync brings those).
    pub fn fetch_profile(&mut self, identity: i64, contact: &str) -> Result<ProfileFetch, Error> {
        let (pk, hints) = social::parse_contact(contact)?;
        {
            let store = self.store()?;
            store.identity_pubkey(identity)?;
            if store.identity_by_pubkey(&pk)?.is_some() || store.follows(identity)?.contains(&pk) {
                return Ok(ProfileFetch::NotNeeded);
            }
        }
        let session = self.session.as_mut().ok_or(Error::Locked)?;
        let now = std::time::Instant::now();
        session
            .profile_fetches
            .retain(|_, at| now.duration_since(*at) < PROFILE_FETCH_FRESH);
        if session.profile_fetches.contains_key(&(identity, pk)) {
            return Ok(ProfileFetch::NotNeeded);
        }
        let relays = self.peer_relays(identity, &pk, hints)?;
        let filters = vec![
            Filter::new().author(pk).kind(Kind::Metadata).limit(1),
            Filter::new()
                .author(pk)
                .kind(Kind::Custom(KIND_BLOSSOM_SERVERS))
                .limit(1),
            Filter::new()
                .author(pk)
                .kinds([Kind::TextNote, Kind::Custom(KIND_PICTURE)])
                .limit(50),
        ];
        let Some(rx) = self.fetch_start(relays, filters)? else {
            return Ok(ProfileFetch::Unreachable);
        };
        if let Some(s) = self.session.as_mut() {
            s.profile_fetches
                .insert((identity, pk), std::time::Instant::now());
        }
        Ok(ProfileFetch::Started(rx))
    }

    /// A profile fetch no relay answered (Tor not ready, relays down): the next open of that
    /// profile tries again instead of waiting out [`PROFILE_FETCH_FRESH`].
    pub fn profile_fetch_unanswered(&mut self, identity: i64, contact: &str) -> Result<(), Error> {
        let (pk, _) = social::parse_contact(contact)?;
        if let Some(s) = self.session.as_mut() {
            s.profile_fetches.remove(&(identity, pk));
        }
        Ok(())
    }

    /// Step 2: the rumor, once the peer's inbox list is stored. Then [`dm::Pending::mine`]
    /// (slow, needs no lock) and [`Core::dm_finish`].
    pub fn prepare_dm(
        &self,
        identity: i64,
        peer: &PublicKey,
        text: &str,
    ) -> Result<dm::Pending, Error> {
        let store = self.store()?;
        dm::prepare(
            &store,
            identity,
            peer,
            text,
            self.policy.wrap_pow_bits,
            now_ms() / 1000,
        )
    }

    /// Last step: keep our copy, queue both wraps. Returns the message (rumor) ID.
    pub fn dm_finish(&self, mined: dm::Mined) -> Result<EventId, Error> {
        dm::finish(
            &mut *self.store()?,
            mined,
            self.policy.preset,
            now_ms(),
            &mut sync::outbox::os_rng,
        )
    }

    /// All DM steps (mines in the caller's thread).
    pub async fn dm_send(
        &mut self,
        identity: i64,
        contact: &str,
        text: &str,
    ) -> Result<EventId, Error> {
        let (peer, rx) = self.dm_lookup(identity, contact)?;
        if let Some(rx) = rx {
            let _ = rx.await;
        }
        let mined = self.prepare_dm(identity, &peer, text)?.mine()?;
        self.dm_finish(mined)
    }

    /// Step 1 of NIP-17 `kind:15` DM image send (brief lock): verify `peer` is eligible (not a
    /// sibling vault identity and has at least one inbox relay) and collect this identity's
    /// configured onion Blossom servers before touching any network (INV-6).
    pub fn prepare_dm_media_upload_for(
        &self,
        identity: i64,
        peer: &PublicKey,
    ) -> Result<media::DmMediaUploadJob, Error> {
        {
            let store = self.store()?;
            store.identity_pubkey(identity)?;
            if store.identity_by_pubkey(peer)?.is_some() {
                return Err(Error::LinksIdentities);
            }
            if store.inbox_relays(peer)?.is_empty() {
                return Err(Error::Invalid(
                    "this contact has no inbox relays and cannot receive messages yet",
                ));
            }
        }
        self.prepare_dm_media_upload(identity)
    }

    /// Step 1 of NIP-17 `kind:15` DM image send (brief lock): collect this identity's configured
    /// onion Blossom servers for off-lock AES-256-GCM encryption + ephemeral upload.
    pub fn prepare_dm_media_upload(&self, identity: i64) -> Result<media::DmMediaUploadJob, Error> {
        let store = self.store()?;
        store.identity_pubkey(identity)?;
        let servers: Vec<OnionHttpBase> = store
            .blossom_servers(identity)?
            .into_iter()
            .map(|e| e.url)
            .collect();
        if servers.is_empty() {
            return Err(Error::Invalid(
                "no Blossom servers configured for this identity",
            ));
        }
        Ok(media::DmMediaUploadJob {
            identity,
            servers,
            default_pow_bits: self.blossom_pow_bits,
        })
    }

    /// Step 2 of NIP-17 `kind:15` DM image send (brief lock): build the kind-15 rumor for
    /// off-lock NIP-59 sealing & PoW mining (`dm::Pending::mine`).
    pub fn prepare_dm_media_wrap(
        &self,
        identity: i64,
        peer: &PublicKey,
        attachment: &ungov_proto::media::DmFileAttachment,
    ) -> Result<dm::Pending, Error> {
        let store = self.store()?;
        dm::prepare_file(
            &store,
            identity,
            peer,
            attachment,
            self.policy.wrap_pow_bits,
            now_ms() / 1000,
        )
    }

    /// Step 3 of NIP-17 `kind:15` DM image send (brief lock): store our copy, queue both wraps,
    /// and cache our sanitized plaintext under `CacheScope::Dm`.
    pub fn dm_finish_media(
        &self,
        mined: dm::Mined,
        ciphertext_sha256: String,
        clean: media::CleanImage,
    ) -> Result<EventId, Error> {
        let identity = mined.identity();
        let now_ms_val = now_ms();
        let rumor_id = dm::finish(
            &mut *self.store()?,
            mined,
            self.policy.preset,
            now_ms_val,
            &mut sync::outbox::os_rng,
        )?;
        let max_bytes = self.media_cache_max_bytes();
        let scope = media::CacheScope::Dm {
            dm_id_hex: rumor_id.to_hex(),
            ciphertext_sha256,
        };
        self.media_cache()?.put(
            identity,
            media::NewCacheEntry {
                scope,
                plaintext_sha256: clean.sha256,
                mime: clean.mime,
                width: clean.width,
                height: clean.height,
                bytes: clean.bytes,
            },
            max_bytes,
            now_ms_val / 1000,
        )?;
        self.changes.send_modify(|n| *n = n.wrapping_add(1));
        Ok(rumor_id)
    }

    /// Convenience all-in-one NIP-17 `kind:15` DM image send: lookup peer inbox -> sanitize &
    /// AES-256-GCM encrypt & ephemeral Blossom upload -> NIP-59 wrap & PoW mine -> store/queue/cache.
    pub async fn dm_send_media(
        &mut self,
        identity: i64,
        contact: &str,
        raw: Vec<u8>,
    ) -> Result<EventId, Error> {
        let (peer, rx) = self.dm_lookup(identity, contact)?;
        if let Some(rx) = rx {
            let _ = rx.await;
        }
        // Check peer eligibility BEFORE touching any Blossom server (INV-6, avoids wasted uploads).
        {
            let store = self.store()?;
            store.identity_pubkey(identity)?;
            if store.identity_by_pubkey(&peer)?.is_some() {
                return Err(Error::LinksIdentities);
            }
            if store.inbox_relays(&peer)?.is_empty() {
                return Err(Error::Invalid(
                    "this contact has no inbox relays and cannot receive messages yet",
                ));
            }
        }
        let transport = self
            .transport()?
            .ok_or(Error::Invalid("sync transport is not running"))?;
        let job = self.prepare_dm_media_upload(identity)?;
        let done = media::run_dm_media_upload(&transport, job, raw).await?;
        let mined = self
            .prepare_dm_media_wrap(identity, &peer, &done.attachment)?
            .mine()?;
        self.dm_finish_media(mined, done.attachment.ciphertext_sha256.clone(), done.clean)
    }

    /// Step 1 of NIP-17 `kind:15` DM image fetch (brief lock): enforce download gating (INV-4),
    /// check `<data_dir>/media/<id>.db`, and build ordered onion candidate URLs + key material.
    pub fn prepare_dm_media_fetch(
        &self,
        identity: i64,
        target: &media::DmMediaTarget,
        mode: media::FetchMode,
    ) -> Result<media::DmFetchPlan, Error> {
        let store = self.store()?;
        let me = store.identity_pubkey(identity)?;
        let row = store
            .dm_media_row(identity, &target.rumor_id)?
            .ok_or(Error::NoSuchEvent)?;
        let scope = media::CacheScope::Dm {
            dm_id_hex: target.rumor_id.to_hex(),
            ciphertext_sha256: row.ciphertext_sha256.clone(),
        };
        if let Some(meta) = self.media_cache()?.get_meta(identity, &scope)? {
            return Ok(media::DmFetchPlan::Cached(meta));
        }

        let max_bytes = match mode {
            media::FetchMode::Explicit => MAX_BLOB_BYTES,
            media::FetchMode::Auto { max_bytes } => {
                if max_bytes == 0 {
                    return Ok(media::DmFetchPlan::Denied(
                        media::FetchDenyReason::AutoFetchDisabled,
                    ));
                }
                let is_followed =
                    row.sender == me || store.follows(identity)?.contains(&row.sender);
                if !is_followed {
                    return Ok(media::DmFetchPlan::Denied(
                        media::FetchDenyReason::StrangerRequiresClick,
                    ));
                }
                let Some(size) = row.size else {
                    return Ok(media::DmFetchPlan::Denied(
                        media::FetchDenyReason::SizeUnknownRequiresClick,
                    ));
                };
                if size > max_bytes || size > MAX_BLOB_BYTES as u64 {
                    return Ok(media::DmFetchPlan::Denied(
                        media::FetchDenyReason::ExceedsAutoFetchCap,
                    ));
                }
                (max_bytes as usize).min(MAX_BLOB_BYTES)
            }
        };

        let pt_bytes = media::crypto::hex_decode_fixed::<32>(&row.plaintext_sha256)
            .ok_or(Error::BadDatabase)?;
        let is_vault_id = store.identity_by_pubkey(&row.sender)?.is_some();
        let author_servers = if row.sender != me && is_vault_id {
            Vec::new()
        } else {
            store.author_blossom_servers(&row.sender)?
        };
        let has_10063 = store.has_author_blossom_list(&row.sender)?;
        let candidates = media::build_public_candidates(
            &row.url,
            &row.fallbacks,
            &author_servers,
            &row.ciphertext_sha256,
        );

        Ok(media::DmFetchPlan::Download(media::DmMediaFetchJob {
            identity,
            rumor_id: target.rumor_id,
            author: row.sender,
            ciphertext_sha256: row.ciphertext_sha256,
            plaintext_sha256: row.plaintext_sha256,
            plaintext_sha256_bytes: pt_bytes,
            key: row.key,
            nonce: row.nonce,
            mime: row.mime,
            candidates,
            max_bytes,
            allow_10063_lookup: matches!(mode, media::FetchMode::Explicit)
                && !has_10063
                && !is_vault_id,
        }))
    }

    /// Step 3 of NIP-17 `kind:15` DM image fetch (brief lock): store verified decrypted plaintext
    /// in `<data_dir>/media/<id>.db` under `CacheScope::Dm`.
    pub fn finish_dm_media_fetch(
        &self,
        done: media::DmMediaFetchDone,
    ) -> Result<media::CachedBlobMeta, Error> {
        // The message may have gone while the fetch ran off-lock (as for group media): cache
        // nothing for a row that no longer exists or now names another blob.
        let still_there = self
            .store()?
            .dm_media_row(done.identity, &done.rumor_id)?
            .is_some_and(|row| {
                row.ciphertext_sha256 == done.ciphertext_sha256
                    && row.plaintext_sha256 == done.plaintext_sha256
            });
        if !still_there {
            return Err(Error::Invalid("no such message"));
        }
        let now = now_ms() / 1000;
        let scope = media::CacheScope::Dm {
            dm_id_hex: done.rumor_id.to_hex(),
            ciphertext_sha256: done.ciphertext_sha256,
        };
        let meta = media::CachedBlobMeta {
            scope: scope.clone(),
            plaintext_sha256: done.plaintext_sha256.clone(),
            mime: done.verified.mime.clone(),
            size: done.bytes.len() as u64,
            width: done.verified.width,
            height: done.verified.height,
        };
        let max_bytes = self.media_cache_max_bytes();
        self.media_cache()?.put(
            done.identity,
            media::NewCacheEntry {
                scope,
                plaintext_sha256: done.plaintext_sha256,
                mime: done.verified.mime,
                width: done.verified.width,
                height: done.verified.height,
                bytes: done.bytes,
            },
            max_bytes,
            now,
        )?;
        self.changes.send_modify(|n| *n = n.wrapping_add(1));
        Ok(meta)
    }

    /// Convenience all-in-one NIP-17 `kind:15` DM image fetch (gating -> Oneshot download +
    /// optional bounded `kind:10063` fallback -> AES-256-GCM decrypt + `ox` + image verify -> cache).
    pub async fn media_fetch_dm(
        &mut self,
        identity: i64,
        target: &media::DmMediaTarget,
        mode: media::FetchMode,
    ) -> Result<media::CachedBlobMeta, Error> {
        let job = match self.prepare_dm_media_fetch(identity, target, mode)? {
            media::DmFetchPlan::Cached(meta) => return Ok(meta),
            media::DmFetchPlan::Denied(reason) => {
                return Err(media::MediaError::Denied(reason).into());
            }
            media::DmFetchPlan::Download(job) => job,
        };
        let transport = self
            .transport()?
            .ok_or(Error::Invalid("sync transport is not running"))?;
        match media::run_dm_media_fetch(&transport, &job, &job.candidates).await {
            Ok(done) => self.finish_dm_media_fetch(done),
            Err(first_err) => {
                if !job.allow_10063_lookup
                    || matches!(
                        first_err,
                        media::MediaError::Sanitize(_) | media::MediaError::Crypto(_)
                    )
                {
                    return Err(first_err.into());
                }
                if let Some(rx) = self.fetch_author_blossom_servers(identity, &job.author)? {
                    let _ = rx.await;
                }
                let extra = self.blossom_fallback_candidates(
                    &job.author,
                    &job.ciphertext_sha256,
                    &job.candidates,
                )?;
                if extra.is_empty() {
                    return Err(first_err.into());
                }
                let done = media::run_dm_media_fetch(&transport, &job, &extra).await?;
                self.finish_dm_media_fetch(done)
            }
        }
    }

    /// One conversation, see [`dm::conversation`].
    pub fn dm_list(
        &self,
        identity: i64,
        peer: &PublicKey,
    ) -> Result<(Vec<store::DmMessage>, bool), Error> {
        dm::conversation(&*self.store()?, identity, peer)
    }

    /// Peers with messages, see [`dm::conversations`].
    pub fn dm_conversations(&self, identity: i64) -> Result<(Vec<(PublicKey, u64)>, bool), Error> {
        dm::conversations(&*self.store()?, identity)
    }

    /// `nprofile` with the identity's write relays as hints (guide 11.1 "Sharing").
    pub fn share(&self, identity: i64) -> Result<String, Error> {
        social::share(&*self.store()?, identity)
    }

    pub fn profile(&self, pubkey: &PublicKey) -> Result<social::Profile, Error> {
        social::profile(&*self.store()?, pubkey)
    }

    fn read_relays(&self, identity: i64) -> Result<Vec<store::RelayRow>, Error> {
        Ok(self
            .store()?
            .relays(identity)?
            .into_iter()
            .filter(|r| r.read)
            .collect())
    }

    /// Thread, step 1: fetch the event itself if it is not stored.
    pub fn fetch_event(
        &mut self,
        identity: i64,
        id: &EventId,
    ) -> Result<Option<oneshot::Receiver<usize>>, Error> {
        if self.store()?.event(id)?.is_some() {
            return Ok(None);
        }
        let relays = self.read_relays(identity)?;
        self.fetch_start(relays, vec![Filter::new().id(*id)])
    }

    /// Thread, step 2: fetch the root and everything that tags it.
    pub fn fetch_thread(
        &mut self,
        identity: i64,
        id: &EventId,
    ) -> Result<Option<oneshot::Receiver<usize>>, Error> {
        let root = social::root_of(&*self.store()?, id)?;
        let relays = self.read_relays(identity)?;
        let filters = vec![
            Filter::new().id(root),
            Filter::new()
                .event(root)
                .kinds([Kind::TextNote, Kind::Reaction]),
        ];
        self.fetch_start(relays, filters)
    }

    /// Thread, step 3: from the local database.
    pub fn thread_local(&self, identity: i64, id: &EventId) -> Result<social::Thread, Error> {
        social::thread(&*self.store()?, identity, id)
    }

    /// All thread steps.
    pub async fn thread(&mut self, identity: i64, id: &EventId) -> Result<social::Thread, Error> {
        if let Some(rx) = self.fetch_event(identity, id)? {
            let _ = rx.await;
        }
        if let Some(rx) = self.fetch_thread(identity, id)? {
            let _ = rx.await;
        }
        self.thread_local(identity, id)
    }

    /// Stop sync, then close the database. When this returns no connection is open and no
    /// handle to the store is left; keys are zeroised as their owners drop.
    pub async fn lock(&mut self) {
        let Some(session) = self.session.take() else {
            return;
        };
        if let Some(engine) = session.engine {
            engine.shutdown().await;
        }
        debug_assert_eq!(
            Arc::strong_count(&session.store),
            1,
            "a task still holds the store"
        );
        debug_assert_eq!(
            Arc::strong_count(&session.media),
            1,
            "a task still holds the media cache"
        );
    }

    /// Publish a key package (kind 30443) to the identity's write relays unless the one it
    /// published is still usable (guide 11.3): run after unlock, after joining a group, and
    /// when the identity gains a write relay. Yields the new event's ID.
    /// Mines in place: the daemon uses [`Core::key_package_prepare`] and mines without its lock.
    pub async fn key_package_refresh(&mut self, identity: i64) -> Result<Option<EventId>, Error> {
        self.key_package_publish(identity, false).await
    }

    /// [`Core::key_package_prepare`], mined and stored in place.
    async fn key_package_publish(
        &mut self,
        identity: i64,
        replace: bool,
    ) -> Result<Option<EventId>, Error> {
        match self.key_package_prepare(identity, replace).await? {
            Some(pending) => self.publish(pending).map(Some),
            None => Ok(None),
        }
    }

    /// The key package [`Core::key_package_refresh`] would publish, ready to mine (then
    /// [`Core::finish`]); `None` if none is due. `replace`: a new one even if the stored one is
    /// still usable (after a join consumed it: MDK keeps last-resort packages).
    pub async fn key_package_prepare(
        &mut self,
        identity: i64,
        replace: bool,
    ) -> Result<Option<sync::outbox::Pending>, Error> {
        let (keys, published, has_write) = {
            let store = self.store()?;
            let keys = nostr::key::Keys::new(store.identity_secret(identity)?);
            let published = store.latest_event(&keys.public_key(), groups::KIND_KEY_PACKAGE)?;
            let has_write = store.relays(identity)?.iter().any(|r| r.write);
            (keys, published, has_write)
        };
        if !has_write {
            return Ok(None);
        }
        let session = self.session.as_mut().ok_or(Error::Locked)?;
        let engine = session.mls.engine(identity, &keys)?;
        let now = now_ms() / 1000;
        if let Some(ev) = &published {
            groups::retire(engine, ev, now).await?;
            if !replace && groups::still_good(engine, ev, now)? {
                return Ok(None);
            }
        }
        let kp = cgka_traits::engine::CgkaEngine::fresh_key_package(engine)
            .await
            .map_err(|e| Error::Mls(e.to_string()))?;
        let draft = groups::key_package_draft(&kp, &groups::slot_of(published.as_ref())?)?;
        self.prepare(identity, draft).map(Some)
    }

    /// Groups, step 1 (guide 11.3 "Create and invite"): start fetching each contact's key
    /// packages and inbox list (kinds 30443, 10050) on Oneshot connections, as
    /// [`Core::dm_lookup`] does. Yields the contacts' keys (sorted, once each) and the reads to
    /// wait for, without holding any lock, before the `_for` step.
    pub fn group_fetch(
        &mut self,
        identity: i64,
        contacts: &[String],
    ) -> Result<(Vec<PublicKey>, Fetches), Error> {
        if contacts.len() > MAX_GROUP_CONTACTS {
            return Err(Error::Invalid("at most 20 members at a time"));
        }
        let mut peers = Vec::new();
        let mut waits = Vec::new();
        for contact in contacts {
            let (peer, hints) = social::parse_contact(contact)?;
            {
                let store = self.store()?;
                store.identity_pubkey(identity)?;
                // Our own other identity: the group would tie the two together (INV-6).
                if store.identity_by_pubkey(&peer)?.is_some() {
                    return Err(Error::LinksIdentities);
                }
            }
            let relays = self.peer_relays(identity, &peer, hints)?;
            let filters = vec![
                Filter::new()
                    .author(peer)
                    .kind(groups::KIND_KEY_PACKAGE)
                    .limit(groups::MAX_PER_ACCOUNT),
                Filter::new().author(peer).kind(Kind::InboxRelays).limit(1),
            ];
            waits.extend(self.fetch_start(relays, filters)?);
            peers.push(peer);
        }
        peers.sort();
        peers.dedup();
        Ok((peers, waits))
    }

    /// [`Core::group_fetch`] and the wait for its reads. Holds `&mut self` across relay reads:
    /// never call it under a lock others wait on (the daemon uses the parts).
    pub async fn group_lookup(
        &mut self,
        identity: i64,
        contacts: &[String],
    ) -> Result<Vec<PublicKey>, Error> {
        let (peers, waits) = self.group_fetch(identity, contacts)?;
        for rx in waits {
            let _ = rx.await;
        }
        Ok(peers)
    }

    /// Create a group of this identity and `contacts` (guide 11.3). The creator is its only
    /// admin and its relays are the identity's write relays; each member's welcome goes to
    /// their inbox relays on Oneshot. Current-profile creation publishes no commit (MDK:
    /// `FoundingGroupCreated`). `history` is the group's history rule, fixed from now on
    /// ([`groups::HistoryRule`]). Yields MDK's group id.
    pub async fn group_create(
        &mut self,
        identity: i64,
        name: &str,
        history: groups::HistoryRule,
        contacts: &[String],
    ) -> Result<Vec<u8>, Error> {
        let peers = self.group_lookup(identity, contacts).await?;
        self.group_create_for(identity, name, history, &peers).await
    }

    /// [`Core::group_create`] for contacts already looked up ([`Core::group_fetch`]): local
    /// MLS work only.
    pub async fn group_create_for(
        &mut self,
        identity: i64,
        name: &str,
        history: groups::HistoryRule,
        peers: &[PublicKey],
    ) -> Result<Vec<u8>, Error> {
        use cgka_traits::engine::{CreateGroupRequest, SendResult};
        if !channels::name_ok(name) {
            return Err(Error::Invalid("a group name is 1 to 64 bytes"));
        }
        if peers.len() > MAX_GROUP_CONTACTS {
            return Err(Error::Invalid("at most 20 members at a time"));
        }
        let (keys, relays, blossom_servers) = {
            let store = self.store()?;
            let keys = nostr::key::Keys::new(store.identity_secret(identity)?);
            let relays: Vec<OnionUrl> = store
                .relays(identity)?
                .into_iter()
                .filter(|r| r.write)
                .map(|r| r.url)
                .collect();
            let blossom_servers: Vec<OnionHttpBase> = store
                .blossom_servers(identity)?
                .into_iter()
                .map(|e| e.url)
                .collect();
            (keys, relays, blossom_servers)
        };
        if relays.is_empty() {
            return Err(Error::Invalid(
                "the identity needs a write relay for its groups",
            ));
        }
        let (component, mut row) = groups::routing_component(Vec::new(), &relays)?;
        let mut optional_components = vec![groups::history_component(history)];
        if !blossom_servers.is_empty() {
            optional_components.push(groups::media_policy_component(&blossom_servers)?);
        }
        let mut req = CreateGroupRequest {
            name: name.to_string(),
            description: String::new(),
            members: Vec::new(),
            required_features: Vec::new(),
            app_components: vec![component],
            initial_admins: Vec::new(),
        };
        let session = self.session.as_mut().ok_or(Error::Locked)?;
        let requirements = session
            .mls
            .engine(identity, &keys)?
            .create_key_package_requirements(&req)
            .map_err(|e| Error::Mls(e.to_string()))?;
        let now = now_ms() / 1000;
        let (kps, inboxes) = groups::members(
            &sync::engine::lock(&session.store),
            peers,
            &requirements,
            now,
        )?;
        req.members = kps;
        // The history rule and optional 0x800b encrypted-media policy are installed as optional
        // group components; members are picked by key packages that advertise the history rule.
        let (group_id, created) = session
            .mls
            .engine(identity, &keys)?
            .create_group_with_optional_app_components_and_audit_context(
                req,
                optional_components,
                None,
                None,
            )
            .await
            .map_err(|e| Error::Mls(e.to_string()))?;
        let SendResult::FoundingGroupCreated { welcomes } = created else {
            // Not `{created:?}`: its payloads are whole events, and errors reach the log.
            return Err(Error::Mls("unexpected creation result".into()));
        };
        row.group_id = group_id.as_slice().to_vec();
        {
            let mut store = sync::engine::lock(&session.store);
            store.mls_group_add(identity, &row, history, now)?;
            groups::queue_welcomes(
                &mut store,
                identity,
                &groups::addressed(&keys, &welcomes, &inboxes)?,
            )?;
        }
        self.refresh_sync()?;
        Ok(row.group_id)
    }

    /// Invite `contacts` to one of this identity's groups (guide 11.3). MDK stages the commit;
    /// it goes out on the Groups class to every group relay, and the welcomes wait in
    /// `mls_pending` until a relay has accepted the commit ([`Core::group_publish_check`]),
    /// as the spec's publish-before-apply rule requires.
    pub async fn group_invite(
        &mut self,
        identity: i64,
        group_id: &[u8],
        contacts: &[String],
    ) -> Result<bool, Error> {
        let peers = self.group_lookup(identity, contacts).await?;
        self.group_invite_for(identity, group_id, &peers).await
    }

    /// [`Core::group_invite`] for contacts already looked up ([`Core::group_fetch`]). `true`
    /// if MDK queued it while the group settles (`group.invite`'s `queued`).
    pub async fn group_invite_for(
        &mut self,
        identity: i64,
        group_id: &[u8],
        peers: &[PublicKey],
    ) -> Result<bool, Error> {
        use cgka_traits::engine::{CgkaEngine, SendIntent, SendResult};
        if peers.is_empty() || peers.len() > MAX_GROUP_CONTACTS {
            return Err(Error::Invalid("invite 1 to 20 members at a time"));
        }
        if !self.group_admins(identity, group_id)?.1 {
            return Err(Error::Invalid("only a group admin can invite"));
        }
        let (keys, group) = self.group_row(identity, group_id)?;
        let gid = cgka_traits::types::GroupId::new(group.group_id.clone());
        let session = self.session.as_mut().ok_or(Error::Locked)?;
        let engine = session.mls.engine(identity, &keys)?;
        let requirements = engine
            .invite_key_package_requirements(&gid)
            .map_err(|e| Error::Mls(e.to_string()))?;
        // `members` checks each has an inbox; `publish` addresses the welcomes to them.
        let (kps, _) = groups::members(
            &sync::engine::lock(&session.store),
            peers,
            &requirements,
            now_ms() / 1000,
        )?;
        let sent = engine
            .send(SendIntent::Invite {
                group_id: gid,
                key_packages: kps,
                initial_admins: Vec::new(),
            })
            .await
            .map_err(|e| Error::Mls(e.to_string()))?;
        let (msg, welcomes, pending) = match sent {
            SendResult::GroupEvolution {
                msg,
                welcomes,
                pending,
            } => (msg, welcomes, pending),
            // The group is settling a change: MDK makes the invite once it is stable and hands
            // it to `group_process` (auto-publish), which checks the welcomes' size the same way.
            SendResult::Queued { .. } => return Ok(true),
            _ => return Err(Error::Mls("unexpected invite result".into())),
        };
        // A welcome carries the whole member tree: one that no relay would take must stop the
        // invite before its commit goes out, or the members would be added but never let in.
        if let Err(e) = groups::welcomes_fit(&welcomes, ungov_proto::MAX_BIG_EVENT) {
            engine
                .publish_failed(pending)
                .await
                .map_err(|e| Error::Mls(e.to_string()))?;
            return Err(e);
        }
        groups::publish(
            &mut sync::engine::lock(&session.store),
            identity,
            &keys,
            &group,
            &msg,
            Some((pending, &welcomes)),
            self.policy.preset,
        )?;
        Ok(false)
    }

    /// The identity's keys and one of its groups.
    fn group_row(
        &self,
        identity: i64,
        group_id: &[u8],
    ) -> Result<(nostr::key::Keys, store::GroupRow), Error> {
        let store = self.store()?;
        let keys = nostr::key::Keys::new(store.identity_secret(identity)?);
        let group = store
            .mls_groups(identity)?
            .into_iter()
            .find(|g| g.group_id == group_id);
        Ok((keys, group.ok_or(Error::Invalid("no such group"))?))
    }

    /// Run one group intent through MDK and queue what it yields (see
    /// [`groups::publish_result`]).
    async fn group_intent(
        &mut self,
        identity: i64,
        group_id: &[u8],
        intent: impl FnOnce(cgka_traits::types::GroupId) -> cgka_traits::engine::SendIntent,
    ) -> Result<(cgka_traits::engine::SendResult, Option<Vec<u8>>, u64), Error> {
        use cgka_traits::engine::CgkaEngine;
        let (keys, group) = self.group_row(identity, group_id)?;
        let gid = cgka_traits::types::GroupId::new(group.group_id.clone());
        let preset = self.policy.preset;
        let session = self.session.as_mut().ok_or(Error::Locked)?;
        let engine = session.mls.engine(identity, &keys)?;
        let sent = engine
            .send(intent(gid.clone()))
            .await
            .map_err(|e| Error::Mls(e.to_string()))?;
        let epoch = engine.epoch(&gid).map_err(|e| Error::Mls(e.to_string()))?.0;
        let mut store = sync::engine::lock(&session.store);
        let id = groups::publish_result(&mut store, identity, &keys, &group, &sent, preset)?;
        Ok((sent, id.map(|id| id.into_bytes()), epoch))
    }

    /// Send a chat message (inner kind 9, Marmot `foundation/application-messages.md`) to a
    /// channel of a group (`None`: the default channel), kept as our own copy. MDK holds it
    /// back while the group settles a change and sends it at the epoch the group lands on.
    pub async fn group_send(
        &mut self,
        identity: i64,
        group_id: &[u8],
        channel: Option<&str>,
        text: &str,
    ) -> Result<(), Error> {
        if text.is_empty() || text.len() > dm::MAX_TEXT {
            return Err(Error::Invalid("a message is 1 to 16384 bytes"));
        }
        let channel = channel.unwrap_or_default();
        let tags = if channel.is_empty() {
            Vec::new()
        } else {
            // A private channel's messages go to its own group, not to the workspace.
            let dir = self.group_channels(identity, group_id)?;
            if dir.get(channel).is_none_or(|c| c.private_group.is_some()) {
                return Err(Error::Invalid("no such channel in the group"));
            }
            vec![vec!["channel".to_owned(), channel.to_owned()]]
        };
        // Dated by the second, as relays see it (MDK copies the inner date onto the kind 445);
        // the order within the second goes in an `ms` tag, inside the ciphertext. After our
        // previous message there, so two sent in one second keep their order (Tor run,
        // 2026-11-30). Never a later date: a run of dates ahead of the clock would link them.
        let now = now_ms();
        let (at, mut ms) = (now / 1000, (now % 1000) as u16);
        let last = {
            let store = self.store()?;
            let me = store.identity_pubkey(identity)?.to_bytes();
            store.group_last_sent(identity, group_id, channel, &me)?
        };
        if let Some((last, last_ms)) = last
            && last == at
            && last_ms >= ms
        {
            ms = last_ms.saturating_add(1).min(groups::MAX_MS);
        }
        let mut tags = tags;
        // Three digits always, so the tag never changes the plaintext length.
        tags.push(vec!["ms".to_owned(), format!("{ms:03}")]);
        self.app_event(identity, group_id, groups::KIND_CHAT, tags, text, at)
            .await
    }

    /// Disband a group as its admin (MDK `Disband`), as another Marmot client could. Tests
    /// only (`dev`, INV-11): ungov offers no disband.
    #[cfg(feature = "dev")]
    pub async fn group_disband(&mut self, identity: i64, group_id: &[u8]) -> Result<(), Error> {
        self.group_intent(identity, group_id, |group_id| {
            cgka_traits::engine::SendIntent::Disband { group_id }
        })
        .await
        .map(drop)
    }

    /// Send one inner app event without our own checks, as a member who skips them would
    /// (receivers never rely on them). Tests only (`dev`, INV-11).
    #[cfg(feature = "dev")]
    pub async fn group_app_event(
        &mut self,
        identity: i64,
        group_id: &[u8],
        kind: u16,
        tags: Vec<Vec<String>>,
        content: &str,
        created_at: u64,
    ) -> Result<(), Error> {
        self.app_event(identity, group_id, kind, tags, content, created_at)
            .await
    }

    /// Send one inner app event to a group and keep our own copy; no checks beyond MDK's.
    /// [`Core::group_send`] and [`Core::group_channels_set`] are the checked ways in.
    async fn app_event(
        &mut self,
        identity: i64,
        group_id: &[u8],
        kind: u16,
        tags: Vec<Vec<String>>,
        content: &str,
        created_at: u64,
    ) -> Result<(), Error> {
        use cgka_traits::engine::{SendIntent, SendResult};
        let me = self.store()?.identity_pubkey(identity)?;
        let event = cgka_traits::app_event::MarmotAppEvent::new(
            me.to_hex(),
            created_at,
            u64::from(kind),
            tags.clone(),
            content,
        );
        let payload = event
            .encode()
            .map_err(|_| Error::Mls("the message does not encode".into()))?;
        let app_id = EventId::from_hex(&event.id)
            .map_err(|_| Error::Mls("bad app event id".into()))?
            .to_bytes();
        let (sent, id, epoch) = self
            .group_intent(identity, group_id, |group_id| SendIntent::AppMessage {
                group_id,
                payload,
                expected_epoch: None,
                only_to_members: None,
            })
            .await?;
        // A held-back message has no transport id yet; its intent id names our copy.
        let message_id = match (id, &sent) {
            (Some(id), _) => id,
            (None, SendResult::Queued { intent_id, .. }) => intent_id.as_slice().to_vec(),
            _ => return Err(Error::Mls("unexpected send result".into())),
        };
        let channel = match kind {
            groups::KIND_APP_DATA => groups::tag_value(&tags, "d"),
            _ => groups::tag_value(&tags, "channel"),
        }
        .unwrap_or_default()
        .to_owned();
        let mut store = self.store()?;
        store.group_message_add(
            identity,
            &store::GroupMessage {
                group_id: group_id.to_vec(),
                message_id: message_id.clone(),
                sender: me.to_bytes().to_vec(),
                epoch,
                kind,
                tags,
                content: content.to_owned(),
                created_at,
                channel,
                media: Vec::new(),
            },
        )?;
        store.group_message_app_id(identity, &message_id, &app_id)?;
        Ok(())
    }

    /// Admin-only: install or replace the group's `marmot.group.encrypted-media.v2` (`0x800b`)
    /// onion Blossom server list via `SendIntent::UpdateAppComponents`. Returns `true` if MDK
    /// queued the commit while the group settles.
    pub async fn group_media_servers_set(
        &mut self,
        identity: i64,
        group_id: &[u8],
        servers: &[OnionHttpBase],
    ) -> Result<bool, Error> {
        use cgka_traits::engine::{SendIntent, SendResult};
        if !self.group_admins(identity, group_id)?.1 {
            return Err(Error::Invalid(
                "only a group admin can change group media servers",
            ));
        }
        let comp = groups::media_policy_component(servers)?;
        let (sent, _, _) = self
            .group_intent(identity, group_id, |group_id| {
                SendIntent::UpdateAppComponents {
                    group_id,
                    updates: vec![comp],
                }
            })
            .await?;
        Ok(matches!(sent, SendResult::Queued { .. }))
    }

    /// Step 1 of atomic Marmot encrypted group media send (brief lock): verify `0x800b` onion
    /// Blossom endpoints and snapshot the live `(EpochPin, media_secret)`.
    pub fn prepare_group_media_send(
        &mut self,
        identity: i64,
        group_id: &[u8],
    ) -> Result<media::GroupMediaSendCtx, Error> {
        use cgka_traits::app_components::GROUP_ENCRYPTED_MEDIA_EXPORTER_CACHE_KEY;
        use cgka_traits::engine::CgkaEngine;
        let (keys, group) = self.group_row(identity, group_id)?;
        let gid = cgka_traits::types::GroupId::new(group.group_id.clone());
        let pow_bits = self.blossom_pow_bits;
        let session = self.session.as_mut().ok_or(Error::Locked)?;
        let engine = session.mls.engine(identity, &keys)?;
        let policy = groups::media_policy(engine, &gid)?.ok_or(Error::Invalid(
            "this group has no onion Blossom media servers configured",
        ))?;
        if !policy.blossom_v1_allowed || policy.endpoints.is_empty() {
            return Err(Error::Invalid(
                "this group has no onion Blossom media servers configured",
            ));
        }
        let epoch_pin = engine
            .epoch_pin(&gid)
            .map_err(|e| Error::Mls(e.to_string()))?;
        let ctx = engine
            .group_context(&gid)
            .map_err(|e| Error::Mls(e.to_string()))?;
        let secret = ctx
            .exporter_secret(GROUP_ENCRYPTED_MEDIA_EXPORTER_CACHE_KEY, 32)
            .ok_or_else(|| Error::Mls("missing encrypted-media exporter secret".into()))?;
        let raw: [u8; 32] = secret
            .as_slice()
            .try_into()
            .map_err(|_| Error::Mls("invalid encrypted-media exporter secret length".into()))?;
        Ok(media::GroupMediaSendCtx {
            identity,
            group_id: group.group_id,
            epoch_pin,
            media_secret: Zeroizing::new(raw),
            endpoints: policy.endpoints,
            default_pow_bits: pow_bits,
        })
    }

    /// Step 3 of atomic Marmot encrypted group media send (brief lock): build inner `kind:9`
    /// with `encrypted-media-v2` `imeta` tags and send with `expected_epoch: Some(expected_epoch)`.
    ///
    /// Returns [`media::GroupMediaSendOutcome::EpochChanged`] (without storing or publishing) if
    /// the group epoch advanced or forked while uploading, so the caller can re-encrypt with the
    /// new epoch secret + a fresh nonce and retry.
    pub async fn finish_group_media_send(
        &mut self,
        identity: i64,
        group_id: &[u8],
        channel: Option<&str>,
        caption: &str,
        expected_epoch: cgka_traits::engine::EpochPin,
        uploaded: &[media::UploadedGroupAttachment],
    ) -> Result<media::GroupMediaSendOutcome, Error> {
        use cgka_traits::engine::{CgkaEngine, SendIntent, SendResult};
        use cgka_traits::error::EngineError;
        if caption.len() > dm::MAX_TEXT {
            return Err(Error::Invalid("a message is at most 16384 bytes"));
        }
        if uploaded.is_empty() || uploaded.len() > MAX_NOTE_ATTACHMENTS {
            return Err(Error::Invalid("attach 1 to 4 images"));
        }
        let channel = channel.unwrap_or_default();
        let mut tags = if channel.is_empty() {
            Vec::new()
        } else {
            let dir = self.group_channels(identity, group_id)?;
            if dir.get(channel).is_none_or(|c| c.private_group.is_some()) {
                return Err(Error::Invalid("no such channel in the group"));
            }
            vec![vec!["channel".to_owned(), channel.to_owned()]]
        };
        let now = now_ms();
        let (at, mut ms) = (now / 1000, (now % 1000) as u16);
        let (keys, group, last) = {
            let (keys, group) = self.group_row(identity, group_id)?;
            let store = self.store()?;
            let me = keys.public_key().to_bytes();
            let last = store.group_last_sent(identity, group_id, channel, &me)?;
            (keys, group, last)
        };
        if let Some((last, last_ms)) = last
            && last == at
            && last_ms >= ms
        {
            ms = last_ms.saturating_add(1).min(groups::MAX_MS);
        }
        tags.push(vec!["ms".to_owned(), format!("{ms:03}")]);
        for u in uploaded {
            tags.push(u.imeta.to_tag().as_slice().to_vec());
        }

        let me = keys.public_key();
        let event = cgka_traits::app_event::MarmotAppEvent::new(
            me.to_hex(),
            at,
            u64::from(groups::KIND_CHAT),
            tags.clone(),
            caption,
        );
        let payload = event
            .encode()
            .map_err(|_| Error::Mls("the message does not encode".into()))?;
        let app_id = EventId::from_hex(&event.id)
            .map_err(|_| Error::Mls("bad app event id".into()))?
            .to_bytes();

        let gid = cgka_traits::types::GroupId::new(group.group_id.clone());
        let preset = self.policy.preset;
        let max_cache_bytes = self.media_cache_max_bytes();
        let session = self.session.as_mut().ok_or(Error::Locked)?;
        let engine = session.mls.engine(identity, &keys)?;
        let sent = match engine
            .send(SendIntent::AppMessage {
                group_id: gid.clone(),
                payload,
                expected_epoch: Some(expected_epoch),
                only_to_members: None,
            })
            .await
        {
            Ok(s) => s,
            Err(EngineError::AppMessageEpochMismatch { .. }) => {
                return Ok(media::GroupMediaSendOutcome::EpochChanged);
            }
            Err(EngineError::AppMessageEpochUnsettled { .. }) => {
                return Err(Error::Invalid(
                    "group epoch is still settling; retry shortly",
                ));
            }
            Err(e) => return Err(Error::Mls(e.to_string())),
        };
        let SendResult::ApplicationMessage { .. } = &sent else {
            return Err(Error::Mls("unexpected epoch-pinned send result".into()));
        };
        let epoch = engine.epoch(&gid).map_err(|e| Error::Mls(e.to_string()))?.0;
        let mut store = sync::engine::lock(&session.store);
        let msg_id = groups::publish_result(&mut store, identity, &keys, &group, &sent, preset)?
            .ok_or_else(|| Error::Mls("missing transport message id".into()))?
            .into_bytes();
        store.group_message_add(
            identity,
            &store::GroupMessage {
                group_id: group.group_id.clone(),
                message_id: msg_id.clone(),
                sender: me.to_bytes().to_vec(),
                epoch,
                kind: groups::KIND_CHAT,
                tags,
                content: caption.to_owned(),
                created_at: at,
                channel: channel.to_owned(),
                media: Vec::new(),
            },
        )?;
        store.group_message_app_id(identity, &msg_id, &app_id)?;
        let entries: Vec<store::NewGroupMessageMedia> = uploaded
            .iter()
            .enumerate()
            .map(|(i, u)| store::NewGroupMessageMedia {
                ord: i as u32,
                locators: u.imeta.locators.clone(),
                ciphertext_sha256: u.imeta.ciphertext_sha256.clone(),
                plaintext_sha256: u.imeta.plaintext_sha256.clone(),
                nonce_hex: u.imeta.nonce_hex.clone(),
                mime: u.imeta.mime.clone(),
                filename: u.imeta.filename.clone(),
                dim: u.imeta.dim,
                file_key: Some(u.file_key.clone()),
            })
            .collect();
        store.group_message_media_add(identity, &group.group_id, &msg_id, &entries)?;
        drop(store);

        // Cache sender's own sanitized plaintexts under `CacheScope::Group`.
        let gid_hex = vault::hex(&group.group_id);
        let mut media_cache = session.media.lock().unwrap_or_else(|e| e.into_inner());
        for u in uploaded {
            let scope = media::CacheScope::Group {
                group_id_hex: gid_hex.clone(),
                ciphertext_sha256: u.imeta.ciphertext_sha256.clone(),
            };
            media_cache.put(
                identity,
                media::NewCacheEntry {
                    scope,
                    plaintext_sha256: u.plaintext_sha256.clone(),
                    mime: u.imeta.mime.clone(),
                    width: u.width,
                    height: u.height,
                    bytes: u.plaintext_bytes.clone(),
                },
                max_cache_bytes,
                at,
            )?;
        }
        drop(media_cache);
        self.changes.send_modify(|n| *n = n.wrapping_add(1));
        Ok(media::GroupMediaSendOutcome::Sent(msg_id))
    }

    /// Convenience all-in-one atomic Marmot encrypted group media send: sanitize once off-lock,
    /// snapshot `(EpochPin, media_secret)`, encrypt + upload with ephemeral keys, and send with
    /// `expected_epoch: Some(pin)` (retrying at most once with fresh nonce on `EpochChanged`).
    pub async fn group_send_media(
        &mut self,
        identity: i64,
        group_id: &[u8],
        channel: Option<&str>,
        caption: &str,
        attachments: Vec<media::StagedAttachment>,
    ) -> Result<Vec<u8>, Error> {
        if caption.len() > dm::MAX_TEXT {
            return Err(Error::Invalid("a message is at most 16384 bytes"));
        }
        if attachments.is_empty() || attachments.len() > MAX_NOTE_ATTACHMENTS {
            return Err(Error::Invalid("attach 1 to 4 images"));
        }
        if let Some(ch) = channel
            && !ch.is_empty()
        {
            let dir = self.group_channels(identity, group_id)?;
            if dir.get(ch).is_none_or(|c| c.private_group.is_some()) {
                return Err(Error::Invalid("no such channel in the group"));
            }
        }
        let transport = self
            .transport()?
            .ok_or(Error::Invalid("sync transport is not running"))?;
        // Verify group & 0x800b policy before spending CPU decoding images.
        let mut ctx = self.prepare_group_media_send(identity, group_id)?;
        let sanitized = media::sanitize_group_attachments(attachments).await?;
        for attempt in 0..2 {
            if attempt > 0 {
                ctx = self.prepare_group_media_send(identity, group_id)?;
            }
            let uploaded = media::run_group_media_upload(&transport, &ctx, &sanitized).await?;
            match self
                .finish_group_media_send(
                    identity,
                    group_id,
                    channel,
                    caption,
                    ctx.epoch_pin,
                    &uploaded,
                )
                .await?
            {
                media::GroupMediaSendOutcome::Sent(id) => return Ok(id),
                media::GroupMediaSendOutcome::EpochChanged if attempt == 0 => continue,
                media::GroupMediaSendOutcome::EpochChanged => {
                    return Err(Error::Invalid(
                        "group epoch changed repeatedly during upload; please retry",
                    ));
                }
            }
        }
        unreachable!()
    }

    /// Step 1 of Marmot encrypted group media fetch (brief lock): check cache, enforce
    /// `GroupFetchMode`, evaluate current `0x800b` `allowed_locator_kinds`, resolve `file_key`
    /// (stored or lazy `retained_encrypted_media_exporter_secret`), and build candidate onion URLs.
    pub fn prepare_group_media_fetch(
        &mut self,
        identity: i64,
        target: &media::GroupMediaTarget,
        mode: media::GroupFetchMode,
    ) -> Result<media::GroupFetchPlan, Error> {
        use cgka_traits::types::{EpochId, GroupId};
        let active = self.group_row(identity, &target.group_id).ok();
        let is_past = self.store()?.group_past_has(identity, &target.group_id)?;
        if active.is_none() && !is_past {
            return Err(Error::Invalid("no such group"));
        }
        let row = self
            .store()?
            .group_message_media_row(identity, &target.group_id, &target.message_id, target.ord)?
            .ok_or(Error::NoSuchEvent)?;

        let gid_hex = vault::hex(&target.group_id);
        let scope = media::CacheScope::Group {
            group_id_hex: gid_hex,
            ciphertext_sha256: row.ciphertext_sha256.clone(),
        };
        if let Some(meta) = self.media_cache()?.get_meta(identity, &scope)? {
            return Ok(media::GroupFetchPlan::Cached(meta));
        }
        if !ungov_proto::media::is_allowed_image_mime(&row.mime) {
            return Err(
                media::MediaError::Sanitize(media::SanitizeError::UnsupportedFormat).into(),
            );
        }

        let max_bytes = match mode {
            media::GroupFetchMode::Explicit => MAX_BLOB_BYTES,
            media::GroupFetchMode::Auto {
                max_bytes,
                allow_stream_cap,
            } => {
                if max_bytes == 0 {
                    return Ok(media::GroupFetchPlan::Denied(
                        media::FetchDenyReason::AutoFetchDisabled,
                    ));
                }
                if !allow_stream_cap {
                    return Ok(media::GroupFetchPlan::Denied(
                        media::FetchDenyReason::SizeUnknownRequiresClick,
                    ));
                }
                (max_bytes as usize).min(MAX_BLOB_BYTES)
            }
        };

        let pt_bytes = media::crypto::hex_decode_fixed::<32>(&row.plaintext_sha256)
            .ok_or(Error::BadDatabase)?;
        let keys = nostr::key::Keys::new(self.store()?.identity_secret(identity)?);
        let gid = GroupId::new(target.group_id.clone());

        let (policy_opt, lazy_secret) = {
            let session = self.session.as_mut().ok_or(Error::Locked)?;
            let engine = session.mls.engine(identity, &keys)?;
            let policy_opt = groups::media_policy(engine, &gid).ok().flatten();
            let lazy_secret = if row.file_key.is_none() {
                engine
                    .retained_encrypted_media_exporter_secret(&gid, EpochId(row.epoch))
                    .ok()
                    .flatten()
            } else {
                None
            };
            (policy_opt, lazy_secret)
        };

        // Spec: fetchability of blossom-v1 locators is evaluated against the group's current
        // 0x800b allowed_locator_kinds; an active group with no 0x800b policy disallows fetching.
        if active.is_some() {
            if !policy_opt.as_ref().is_some_and(|p| p.blossom_v1_allowed) {
                return Err(Error::Invalid(
                    "group media policy does not allow blossom-v1 locators",
                ));
            }
        } else if let Some(p) = &policy_opt
            && !p.blossom_v1_allowed
        {
            return Err(Error::Invalid(
                "group media policy does not allow blossom-v1 locators",
            ));
        }

        let file_key = match row.file_key {
            Some(k) => k,
            None => {
                let sec = lazy_secret.ok_or_else(|| {
                    Error::Mls("missing media decryption key for that epoch".into())
                })?;
                let derived = media::crypto::derive_marmot_v2_file_key(
                    sec.as_slice(),
                    &pt_bytes,
                    &row.mime,
                    &row.filename,
                )
                .map_err(media::MediaError::Crypto)?;
                self.store()?.group_message_media_set_key(
                    identity,
                    &target.group_id,
                    &target.message_id,
                    target.ord,
                    &derived,
                )?;
                derived
            }
        };

        let locators =
            store::onion_blossom_locators_from_pairs(&row.locators, &row.ciphertext_sha256);
        let endpoints = policy_opt.map(|p| p.endpoints).unwrap_or_default();
        let candidates =
            media::build_group_candidates(&locators, &endpoints, &row.ciphertext_sha256);
        if candidates.is_empty() {
            return Err(media::MediaError::NotFound.into());
        }

        Ok(media::GroupFetchPlan::Download(media::GroupMediaFetchJob {
            identity,
            group_id: target.group_id.clone(),
            message_id: target.message_id.clone(),
            ord: target.ord,
            ciphertext_sha256: row.ciphertext_sha256,
            plaintext_sha256: row.plaintext_sha256,
            plaintext_sha256_bytes: pt_bytes,
            file_key,
            nonce: row.nonce,
            mime: row.mime,
            filename: row.filename,
            candidates,
            max_bytes,
        }))
    }

    /// Step 3 of Marmot encrypted group media fetch (brief lock): store verified decrypted
    /// plaintext in `<data_dir>/media/<id>.db` under `CacheScope::Group`.
    pub fn finish_group_media_fetch(
        &self,
        done: media::GroupMediaFetchDone,
    ) -> Result<media::CachedBlobMeta, Error> {
        if self.group_row(done.identity, &done.group_id).is_err()
            && !self
                .store()?
                .group_past_has(done.identity, &done.group_id)?
        {
            return Err(Error::Invalid("no such group"));
        }
        // TOCTOU guard: refuse to resurrect a blob whose message was invalidated (`AppMessageInvalidated`)
        // or purged while the off-lock Tor download was in flight (INV-5, INV-8).
        if !self.store()?.group_message_media_has_valid(
            done.identity,
            &done.group_id,
            &done.ciphertext_sha256,
        )? {
            return Err(Error::NoSuchEvent);
        }
        let now = now_ms() / 1000;
        let scope = media::CacheScope::Group {
            group_id_hex: vault::hex(&done.group_id),
            ciphertext_sha256: done.ciphertext_sha256,
        };
        let meta = media::CachedBlobMeta {
            scope: scope.clone(),
            plaintext_sha256: done.plaintext_sha256.clone(),
            mime: done.verified.mime.clone(),
            size: done.bytes.len() as u64,
            width: done.verified.width,
            height: done.verified.height,
        };
        let max_bytes = self.media_cache_max_bytes();
        self.media_cache()?.put(
            done.identity,
            media::NewCacheEntry {
                scope,
                plaintext_sha256: done.plaintext_sha256,
                mime: done.verified.mime,
                width: done.verified.width,
                height: done.verified.height,
                bytes: done.bytes,
            },
            max_bytes,
            now,
        )?;
        self.changes.send_modify(|n| *n = n.wrapping_add(1));
        Ok(meta)
    }

    /// Convenience all-in-one Marmot encrypted group media fetch.
    pub async fn media_fetch_group(
        &mut self,
        identity: i64,
        target: &media::GroupMediaTarget,
        mode: media::GroupFetchMode,
    ) -> Result<media::CachedBlobMeta, Error> {
        let job = match self.prepare_group_media_fetch(identity, target, mode)? {
            media::GroupFetchPlan::Cached(meta) => return Ok(meta),
            media::GroupFetchPlan::Denied(reason) => {
                return Err(media::MediaError::Denied(reason).into());
            }
            media::GroupFetchPlan::Download(job) => job,
        };
        let transport = self
            .transport()?
            .ok_or(Error::Invalid("sync transport is not running"))?;
        let done = media::run_group_media_fetch(&transport, job).await?;
        self.finish_group_media_fetch(done)
    }

    /// Step 1 of admin-only encrypted group avatar (`0x8002`) update (brief lock).
    pub fn prepare_group_avatar_set(
        &mut self,
        identity: i64,
        group_id: &[u8],
    ) -> Result<media::GroupAvatarUploadJob, Error> {
        if !self.group_admins(identity, group_id)?.1 {
            return Err(Error::Invalid(
                "only a group admin can set the group avatar",
            ));
        }
        let (keys, group) = self.group_row(identity, group_id)?;
        let gid = cgka_traits::types::GroupId::new(group.group_id.clone());
        let pow_bits = self.blossom_pow_bits;
        let session = self.session.as_mut().ok_or(Error::Locked)?;
        let engine = session.mls.engine(identity, &keys)?;
        let policy = groups::media_policy(engine, &gid)?.ok_or(Error::Invalid(
            "this group has no onion Blossom media servers configured",
        ))?;
        if !policy.blossom_v1_allowed || policy.endpoints.is_empty() {
            return Err(Error::Invalid(
                "this group has no onion Blossom media servers configured",
            ));
        }
        Ok(media::GroupAvatarUploadJob {
            identity,
            group_id: group.group_id,
            endpoints: policy.endpoints,
            default_pow_bits: pow_bits,
        })
    }

    /// Step 3 of admin-only encrypted group avatar (`0x8002`) update (brief lock): commit the
    /// `0x8002` component via `UpdateAppComponents` and cache the sanitized avatar plaintext.
    pub async fn finish_group_avatar_set(
        &mut self,
        done: media::GroupAvatarUploadDone,
    ) -> Result<bool, Error> {
        use cgka_traits::engine::{SendIntent, SendResult};
        if !self.group_admins(done.identity, &done.group_id)?.1 {
            return Err(Error::Invalid(
                "only a group admin can set the group avatar",
            ));
        }
        let comp = groups::avatar_component(&done.component)?;
        let (sent, _, _) = self
            .group_intent(done.identity, &done.group_id, |group_id| {
                SendIntent::UpdateAppComponents {
                    group_id,
                    updates: vec![comp],
                }
            })
            .await?;
        let gid_hex = vault::hex(&done.group_id);
        let max_bytes = self.media_cache_max_bytes();
        let now = now_ms() / 1000;
        {
            let mut cache = self.media_cache()?;
            cache.delete_scope_prefix(done.identity, &["group_avatar"], &gid_hex)?;
            let scope = media::CacheScope::GroupAvatar {
                group_id_hex: gid_hex,
                image_hash: done.image_hash_hex,
            };
            cache.put(
                done.identity,
                media::NewCacheEntry {
                    scope,
                    plaintext_sha256: done.clean.sha256,
                    mime: done.clean.mime,
                    width: done.clean.width,
                    height: done.clean.height,
                    bytes: done.clean.bytes,
                },
                max_bytes,
                now,
            )?;
        }
        self.changes.send_modify(|n| *n = n.wrapping_add(1));
        Ok(matches!(sent, SendResult::Queued { .. }))
    }

    /// Convenience all-in-one admin encrypted group avatar set (`0x8002`).
    pub async fn group_avatar_set(
        &mut self,
        identity: i64,
        group_id: &[u8],
        raw: Vec<u8>,
    ) -> Result<bool, Error> {
        let transport = self
            .transport()?
            .ok_or(Error::Invalid("sync transport is not running"))?;
        let job = self.prepare_group_avatar_set(identity, group_id)?;
        let done = media::run_group_avatar_upload(&transport, job, raw).await?;
        self.finish_group_avatar_set(done).await
    }

    /// Admin-only: clear the group's `0x8002` encrypted avatar and purge local avatar cache.
    pub async fn group_avatar_clear(
        &mut self,
        identity: i64,
        group_id: &[u8],
    ) -> Result<bool, Error> {
        use cgka_traits::app_components::GroupBlossomImageV1;
        use cgka_traits::engine::{SendIntent, SendResult};
        if !self.group_admins(identity, group_id)?.1 {
            return Err(Error::Invalid(
                "only a group admin can clear the group avatar",
            ));
        }
        let comp = groups::avatar_component(&GroupBlossomImageV1::default())?;
        let (sent, _, _) = self
            .group_intent(identity, group_id, |group_id| {
                SendIntent::UpdateAppComponents {
                    group_id,
                    updates: vec![comp],
                }
            })
            .await?;
        let gid_hex = vault::hex(group_id);
        self.media_cache()?
            .delete_scope_prefix(identity, &["group_avatar"], &gid_hex)?;
        self.changes.send_modify(|n| *n = n.wrapping_add(1));
        Ok(matches!(sent, SendResult::Queued { .. }))
    }

    /// Step 1 of encrypted group avatar (`0x8002`) fetch (brief lock).
    pub fn prepare_group_avatar_fetch(
        &mut self,
        identity: i64,
        group_id: &[u8],
        mode: media::GroupFetchMode,
    ) -> Result<media::GroupAvatarFetchPlan, Error> {
        let (keys, group) = self.group_row(identity, group_id)?;
        let gid = cgka_traits::types::GroupId::new(group.group_id.clone());
        let (img, policy) = {
            let session = self.session.as_mut().ok_or(Error::Locked)?;
            let engine = session.mls.engine(identity, &keys)?;
            let img = groups::avatar(engine, &gid)?.ok_or(Error::NoSuchEvent)?;
            let policy = groups::media_policy(engine, &gid)?.ok_or(Error::Invalid(
                "this group has no onion Blossom media servers configured",
            ))?;
            (img, policy)
        };
        if img.image_hash.len() != 32 {
            return Err(Error::Mls("invalid group avatar hash length".into()));
        }
        let image_hash_hex = media::crypto::hex_encode(&img.image_hash);
        let gid_hex = vault::hex(&group.group_id);
        let scope = media::CacheScope::GroupAvatar {
            group_id_hex: gid_hex,
            image_hash: image_hash_hex.clone(),
        };
        if let Some(meta) = self.media_cache()?.get_meta(identity, &scope)? {
            return Ok(media::GroupAvatarFetchPlan::Cached(meta));
        }
        if !ungov_proto::media::is_allowed_image_mime(&img.media_type) {
            return Err(
                media::MediaError::Sanitize(media::SanitizeError::UnsupportedFormat).into(),
            );
        }
        let max_bytes = match mode {
            media::GroupFetchMode::Explicit => MAX_BLOB_BYTES,
            media::GroupFetchMode::Auto {
                max_bytes,
                allow_stream_cap,
            } => {
                if max_bytes == 0 {
                    return Ok(media::GroupAvatarFetchPlan::Denied(
                        media::FetchDenyReason::AutoFetchDisabled,
                    ));
                }
                if !allow_stream_cap {
                    return Ok(media::GroupAvatarFetchPlan::Denied(
                        media::FetchDenyReason::SizeUnknownRequiresClick,
                    ));
                }
                (max_bytes as usize).min(MAX_BLOB_BYTES)
            }
        };
        if !policy.blossom_v1_allowed || policy.endpoints.is_empty() {
            return Err(media::MediaError::NotFound.into());
        }
        let key_arr: [u8; 32] = img
            .image_key
            .as_slice()
            .try_into()
            .map_err(|_| Error::Mls("invalid group avatar key length".into()))?;
        let nonce_arr: [u8; 12] = img
            .image_nonce
            .as_slice()
            .try_into()
            .map_err(|_| Error::Mls("invalid group avatar nonce length".into()))?;
        let candidates = media::build_group_candidates(&[], &policy.endpoints, &image_hash_hex);
        if candidates.is_empty() {
            return Err(media::MediaError::NotFound.into());
        }
        Ok(media::GroupAvatarFetchPlan::Download(
            media::GroupAvatarFetchJob {
                identity,
                group_id: group.group_id,
                image_hash_hex,
                image_key: Zeroizing::new(key_arr),
                image_nonce: nonce_arr,
                mime: img.media_type.clone(),
                candidates,
                max_bytes,
            },
        ))
    }

    /// Step 3 of encrypted group avatar (`0x8002`) fetch (brief lock).
    pub fn finish_group_avatar_fetch(
        &mut self,
        done: media::GroupAvatarFetchDone,
    ) -> Result<media::CachedBlobMeta, Error> {
        let (keys, group) = self.group_row(done.identity, &done.group_id)?;
        let gid = cgka_traits::types::GroupId::new(group.group_id);
        // TOCTOU guard: verify the group's live 0x8002 avatar still matches `done.image_hash_hex`
        // so an in-flight fetch cannot resurrect a cleared or superseded avatar (INV-5, INV-8).
        let still_current = {
            let session = self.session.as_mut().ok_or(Error::Locked)?;
            let engine = session.mls.engine(done.identity, &keys)?;
            groups::avatar(engine, &gid)?.is_some_and(|img| {
                img.image_hash.len() == 32
                    && media::crypto::hex_encode(&img.image_hash) == done.image_hash_hex
            })
        };
        if !still_current {
            return Err(Error::NoSuchEvent);
        }
        let now = now_ms() / 1000;
        let gid_hex = vault::hex(&done.group_id);
        let scope = media::CacheScope::GroupAvatar {
            group_id_hex: gid_hex.clone(),
            image_hash: done.image_hash_hex,
        };
        let meta = media::CachedBlobMeta {
            scope: scope.clone(),
            plaintext_sha256: done.plaintext_sha256.clone(),
            mime: done.verified.mime.clone(),
            size: done.bytes.len() as u64,
            width: done.verified.width,
            height: done.verified.height,
        };
        let max_bytes = self.media_cache_max_bytes();
        {
            let mut cache = self.media_cache()?;
            cache.delete_scope_prefix(done.identity, &["group_avatar"], &gid_hex)?;
            cache.put(
                done.identity,
                media::NewCacheEntry {
                    scope,
                    plaintext_sha256: done.plaintext_sha256,
                    mime: done.verified.mime,
                    width: done.verified.width,
                    height: done.verified.height,
                    bytes: done.bytes,
                },
                max_bytes,
                now,
            )?;
        }
        self.changes.send_modify(|n| *n = n.wrapping_add(1));
        Ok(meta)
    }

    /// Convenience all-in-one encrypted group avatar (`0x8002`) fetch.
    pub async fn media_fetch_group_avatar(
        &mut self,
        identity: i64,
        group_id: &[u8],
        mode: media::GroupFetchMode,
    ) -> Result<media::CachedBlobMeta, Error> {
        let job = match self.prepare_group_avatar_fetch(identity, group_id, mode)? {
            media::GroupAvatarFetchPlan::Cached(meta) => return Ok(meta),
            media::GroupAvatarFetchPlan::Denied(reason) => {
                return Err(media::MediaError::Denied(reason).into());
            }
            media::GroupAvatarFetchPlan::Download(job) => job,
        };
        let transport = self
            .transport()?
            .ok_or(Error::Invalid("sync transport is not running"))?;
        let done = media::run_group_avatar_fetch(&transport, job).await?;
        self.finish_group_avatar_fetch(done)
    }

    /// The group's current admins (MDK, from signed group state) and whether we are one.
    fn group_admins(
        &mut self,
        identity: i64,
        group_id: &[u8],
    ) -> Result<(Vec<[u8; 32]>, bool), Error> {
        let (keys, group) = self.group_row(identity, group_id)?;
        let gid = cgka_traits::types::GroupId::new(group.group_id);
        let me = keys.public_key().to_bytes();
        let session = self.session.as_mut().ok_or(Error::Locked)?;
        let admins = session
            .mls
            .engine(identity, &keys)?
            .admin_pubkeys(&gid)
            .map_err(|e| Error::Mls(e.to_string()))?;
        let admin = admins.contains(&me);
        Ok((admins, admin))
    }

    /// The group's channel directory (guide 11.3 "Channels"): the newest valid one from a
    /// current admin, chosen now, so members at the same epoch agree. Empty: only the default
    /// channel.
    pub fn group_channels(
        &mut self,
        identity: i64,
        group_id: &[u8],
    ) -> Result<channels::Directory, Error> {
        Ok(self
            .group_directory(identity, group_id)?
            .map(|(dir, _)| dir)
            .unwrap_or_default())
    }

    /// The winning directory and its `created_at`.
    fn group_directory(
        &mut self,
        identity: i64,
        group_id: &[u8],
    ) -> Result<Option<(channels::Directory, u64)>, Error> {
        let (admins, _) = self.group_admins(identity, group_id)?;
        // A directory dated further ahead than a relay accepts is ignored until then, so no
        // admin can freeze the directory by dating one far ahead.
        let latest = now_ms() / 1000 + MAX_FUTURE_SECS;
        let found = self.store()?.group_app_data(
            identity,
            group_id,
            channels::DIRECTORY_D,
            &admins,
            latest,
        )?;
        Ok(found.and_then(|m| Some((channels::Directory::decode(&m.content)?, m.created_at))))
    }

    /// Replace the group's channel directory (admins only).
    pub async fn group_channels_set(
        &mut self,
        identity: i64,
        group_id: &[u8],
        dir: &channels::Directory,
    ) -> Result<(), Error> {
        let content = dir
            .encode()
            .ok_or(Error::Invalid("the channel directory breaks a limit"))?;
        if !self.group_admins(identity, group_id)?.1 {
            return Err(Error::Invalid("only a group admin can change its channels"));
        }
        // Later than the directory it replaces, even within one second: the newest wins. MDK
        // dates the kind 445 with this, and relays refuse events 15 minutes ahead, so at most
        // 10 minutes ahead (an admin's directory dated later still wins until then).
        let now = now_ms() / 1000;
        let previous = self.group_directory(identity, group_id)?.map(|(_, at)| at);
        let at = now
            .max(previous.map_or(0, |at| at.saturating_add(1)))
            .min(now + MAX_AHEAD_SECS);
        if previous.is_some_and(|p| at <= p) {
            return Err(Error::Invalid(
                "the current channel directory is dated ahead of this clock; try again later",
            ));
        }
        let tags = vec![vec!["d".to_owned(), channels::DIRECTORY_D.to_owned()]];
        self.app_event(
            identity,
            group_id,
            groups::KIND_APP_DATA,
            tags,
            &content,
            at,
        )
        .await
    }

    /// Change the directory with `edit` and publish it (admins only).
    async fn group_channels_edit(
        &mut self,
        identity: i64,
        group_id: &[u8],
        edit: impl FnOnce(&mut channels::Directory) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let mut dir = self.group_channels(identity, group_id)?;
        edit(&mut dir)?;
        self.group_channels_set(identity, group_id, &dir).await
    }

    /// Add a channel to the group (admins only); yields its id.
    pub async fn channel_add(
        &mut self,
        identity: i64,
        group_id: &[u8],
        name: &str,
    ) -> Result<String, Error> {
        self.channel_insert(identity, group_id, name, None).await
    }

    async fn channel_insert(
        &mut self,
        identity: i64,
        group_id: &[u8],
        name: &str,
        private_group: Option<Vec<u8>>,
    ) -> Result<String, Error> {
        if !channels::name_ok(name) {
            return Err(Error::Invalid("a channel name is 1 to 64 bytes"));
        }
        let id = channels::new_id()?;
        let channel = channels::Channel {
            id: id.clone(),
            name: name.to_owned(),
            private_group,
        };
        self.group_channels_edit(identity, group_id, |dir| {
            dir.channels.push(channel);
            Ok(())
        })
        .await?;
        Ok(id)
    }

    /// Rename a channel (admins only).
    pub async fn channel_rename(
        &mut self,
        identity: i64,
        group_id: &[u8],
        channel: &str,
        name: &str,
    ) -> Result<(), Error> {
        if !channels::name_ok(name) {
            return Err(Error::Invalid("a channel name is 1 to 64 bytes"));
        }
        self.group_channels_edit(identity, group_id, |dir| {
            let c = dir
                .channels
                .iter_mut()
                .find(|c| c.id == channel)
                .ok_or(Error::Invalid("no such channel in the group"))?;
            name.clone_into(&mut c.name);
            Ok(())
        })
        .await
    }

    /// Remove a channel from the directory (admins only). Its messages are kept, unlisted.
    pub async fn channel_remove(
        &mut self,
        identity: i64,
        group_id: &[u8],
        channel: &str,
    ) -> Result<(), Error> {
        self.group_channels_edit(identity, group_id, |dir| {
            let before = dir.channels.len();
            dir.channels.retain(|c| c.id != channel);
            if dir.channels.len() == before {
                return Err(Error::Invalid("no such channel in the group"));
            }
            Ok(())
        })
        .await
    }

    /// Create a private channel of a workspace (admins only): a new group of this identity and
    /// `contacts`, who must all be workspace members, listed in the workspace directory by
    /// name and MLS group id only (owner, 2026-11-28). Yields the channel id and the new
    /// group's id.
    pub async fn channel_create_private(
        &mut self,
        identity: i64,
        workspace: &[u8],
        name: &str,
        contacts: &[String],
    ) -> Result<(String, Vec<u8>), Error> {
        let peers = self.group_lookup(identity, contacts).await?;
        self.channel_create_private_for(identity, workspace, name, &peers)
            .await
    }

    /// [`Core::channel_create_private`] for contacts already looked up ([`Core::group_fetch`]).
    pub async fn channel_create_private_for(
        &mut self,
        identity: i64,
        workspace: &[u8],
        name: &str,
        peers: &[PublicKey],
    ) -> Result<(String, Vec<u8>), Error> {
        use cgka_traits::engine::CgkaEngine;
        if !channels::name_ok(name) {
            return Err(Error::Invalid("a channel name is 1 to 64 bytes"));
        }
        if !self.group_admins(identity, workspace)?.1 {
            return Err(Error::Invalid("only a group admin can change its channels"));
        }
        // Before the group exists: a full directory would leave its members invited to a
        // group nothing links to.
        if self.group_channels(identity, workspace)?.channels.len() >= channels::MAX_CHANNELS {
            return Err(Error::Invalid(
                "the group has the most channels it can list",
            ));
        }
        let (keys, group) = self.group_row(identity, workspace)?;
        let gid = cgka_traits::types::GroupId::new(group.group_id);
        let session = self.session.as_mut().ok_or(Error::Locked)?;
        let members = session
            .mls
            .engine(identity, &keys)?
            .members(&gid)
            .map_err(|e| Error::Mls(e.to_string()))?;
        for peer in peers {
            if !members.iter().any(|m| m.id.as_slice() == peer.to_bytes()) {
                return Err(Error::Invalid(
                    "a private channel's members must be in the workspace",
                ));
            }
        }
        // A private channel follows its workspace's rule: its members are the workspace's.
        let history = self
            .store()?
            .mls_group_history(identity, workspace)?
            .ok_or(Error::Invalid("no such group"))?;
        let private = self
            .group_create_for(identity, name, history, peers)
            .await?;
        let id = self
            .channel_insert(identity, workspace, name, Some(private.clone()))
            .await?;
        Ok((id, private))
    }

    /// Remove members (MDK `RemoveMembers`, admins only), published before it applies.
    pub async fn group_remove(
        &mut self,
        identity: i64,
        group_id: &[u8],
        members: &[PublicKey],
    ) -> Result<(), Error> {
        use cgka_traits::engine::SendIntent;
        if members.is_empty() || members.len() > MAX_GROUP_CONTACTS {
            return Err(Error::Invalid("remove 1 to 20 members at a time"));
        }
        if !self.group_admins(identity, group_id)?.1 {
            return Err(Error::Invalid("only a group admin can remove members"));
        }
        let members = members
            .iter()
            .map(|m| cgka_traits::types::MemberId::new(m.to_bytes().to_vec()))
            .collect();
        self.group_intent(identity, group_id, |group_id| SendIntent::RemoveMembers {
            group_id,
            members,
        })
        .await
        .map(drop)
    }

    /// Leave a group (Marmot `protocol-core/member-departure.md`): a SelfRemove proposal, after
    /// stepping down first if we are an admin. Another member commits it; MDK then reports our
    /// copy ended and `group_process` forgets the group.
    pub async fn group_leave(&mut self, identity: i64, group_id: &[u8]) -> Result<(), Error> {
        use cgka_traits::engine::SendIntent;
        self.group_intent(identity, group_id, |group_id| {
            SendIntent::StepDownAndLeave { group_id }
        })
        .await
        .map(drop)
    }

    /// Rotate this identity's key material in a group (a self-update commit, guide 11.3 "key
    /// rotation"), published before it applies.
    pub async fn group_rotate(&mut self, identity: i64, group_id: &[u8]) -> Result<(), Error> {
        use cgka_traits::engine::SendIntent;
        self.group_intent(identity, group_id, |group_id| SendIntent::SelfUpdate {
            group_id,
        })
        .await
        .map(drop)
    }

    /// The group's MLS epoch on this identity's copy.
    pub fn group_epoch(&mut self, identity: i64, group_id: &[u8]) -> Result<u64, Error> {
        use cgka_traits::engine::CgkaEngine;
        let (keys, group) = self.group_row(identity, group_id)?;
        let session = self.session.as_mut().ok_or(Error::Locked)?;
        let engine = session.mls.engine(identity, &keys)?;
        let gid = cgka_traits::types::GroupId::new(group.group_id);
        Ok(engine.epoch(&gid).map_err(|e| Error::Mls(e.to_string()))?.0)
    }

    /// The identity's groups, as its copies hold them (MDK's signed group state). A group MDK
    /// no longer serves (being left) is not listed.
    pub fn group_list(&mut self, identity: i64) -> Result<Vec<GroupSummary>, Error> {
        let ids: Vec<Vec<u8>> = self
            .store()?
            .mls_groups(identity)?
            .into_iter()
            .map(|g| g.group_id)
            .collect();
        let mut list = Vec::new();
        for id in ids {
            match self.group_summary(identity, &id) {
                Ok(g) => list.push(g),
                // Listed, flagged, rather than hidden (DECISIONS 2026-11-30, quarantine).
                Err(Error::Mls(_)) => list.push(GroupSummary {
                    history: self
                        .store()?
                        .mls_group_history(identity, &id)?
                        .unwrap_or(groups::HistoryRule::Keep),
                    group_id: id,
                    name: String::new(),
                    epoch: 0,
                    members: Vec::new(),
                    admins: Vec::new(),
                    rule_changed: false,
                    broken: true,
                    rule_set: true,
                    media_servers: Vec::new(),
                    avatar: None,
                }),
                Err(e) => return Err(e),
            }
        }
        Ok(list)
    }

    /// One of the identity's groups: name, epoch, members and admins.
    pub fn group_summary(&mut self, identity: i64, group_id: &[u8]) -> Result<GroupSummary, Error> {
        let (keys, group) = self.group_row(identity, group_id)?;
        let history = self
            .store()?
            .mls_group_history(identity, group_id)?
            .ok_or(Error::Invalid("no such group"))?;
        let gid = cgka_traits::types::GroupId::new(group.group_id.clone());
        let session = self.session.as_mut().ok_or(Error::Locked)?;
        let engine = session.mls.engine(identity, &keys)?;
        if engine.quarantined_groups().iter().any(|(q, _)| *q == gid) {
            return Err(Error::Mls("the group is quarantined".into()));
        }
        let record = engine
            .group_record(&gid)
            .map_err(|e| Error::Mls(e.to_string()))?;
        let now = groups::history(engine, &gid)?;
        let admins = engine
            .admin_pubkeys(&gid)
            .map_err(|e| Error::Mls(e.to_string()))?;
        let key = |b: &[u8]| PublicKey::from_slice(b).ok();
        let (media_servers, avatar) = group_media_summary(engine, &gid);
        Ok(GroupSummary {
            group_id: group.group_id,
            name: record.name,
            epoch: record.epoch.0,
            members: record
                .members
                .iter()
                .filter_map(|m| key(m.id.as_slice()))
                .collect(),
            admins: admins.iter().filter_map(|a| key(a)).collect(),
            // A group made before the rule existed carries none and was joined as keep.
            rule_changed: now.unwrap_or(groups::HistoryRule::Keep) != history,
            history,
            broken: false,
            rule_set: now.is_some(),
            media_servers,
            avatar,
        })
    }

    /// A channel's newest chat messages (`None`: the default channel) older than `before`,
    /// oldest first (at most `limit`, up to 500), and whether older ones were left out. A past
    /// group's kept history reads the same way.
    pub fn group_messages(
        &self,
        identity: i64,
        group_id: &[u8],
        channel: Option<&str>,
        before: Option<&store::MessageCursor>,
        limit: usize,
    ) -> Result<(Vec<store::GroupMessage>, bool), Error> {
        // A group this identity does not hold is refused, not shown empty.
        if self.group_row(identity, group_id).is_err()
            && !self.store()?.group_past_has(identity, group_id)?
        {
            return Err(Error::Invalid("no such group"));
        }
        let limit = limit.min(500);
        let mut list = self.store()?.group_messages(
            identity,
            group_id,
            channel.unwrap_or_default(),
            before,
            limit + 1,
        )?;
        // Oldest first: the one past the limit is the oldest.
        let mut more = list.len() > limit;
        if more {
            list.remove(0);
        }
        // Keep the response under the text budget (always at least one message) so a hostile
        // member cannot push a page past IPC's 1 MiB line limit.
        let mut out = Vec::with_capacity(list.len());
        let mut used = 0usize;
        for m in list.into_iter().rev() {
            let media_bytes: usize = m
                .media
                .iter()
                .map(|a| {
                    a.locators
                        .iter()
                        .map(|u| u.to_string().len())
                        .sum::<usize>()
                        + a.ciphertext_sha256.len()
                        + a.plaintext_sha256.len()
                        + a.mime.len()
                        + a.filename.len()
                })
                .sum();
            let cost = m.content.len() + media_bytes;
            if !out.is_empty() && used + cost > social::RESPONSE_TEXT {
                more = true;
                break;
            }
            used += cost;
            out.push(m);
        }
        out.reverse();
        Ok((out, more))
    }

    /// Groups this identity left or was removed from under the keep rule, newest first.
    pub fn group_past_list(&self, identity: i64) -> Result<Vec<store::PastGroup>, Error> {
        self.store()?.group_past(identity)
    }

    /// Delete a past group's kept history from this device: our copy and MDK's.
    pub fn group_past_delete(&mut self, identity: i64, group_id: &[u8]) -> Result<(), Error> {
        if !self.store()?.group_past_has(identity, group_id)? {
            return Err(Error::Invalid("no such past group"));
        }
        // Rejoined since: its MLS state and messages are the live group's.
        if self.group_row(identity, group_id).is_ok() {
            return Err(Error::Invalid("the group is joined again; leave it first"));
        }
        let keys = nostr::key::Keys::new(self.store()?.identity_secret(identity)?);
        let session = self.session.as_mut().ok_or(Error::Locked)?;
        let gid = cgka_traits::types::GroupId::new(group_id.to_vec());
        // MDK keeps a read-only copy of a group it removed us from, messages included.
        session
            .mls
            .engine(identity, &keys)?
            .forget_group_local(&gid)
            .map_err(|e| Error::Mls(e.to_string()))?;
        sync::engine::lock(&session.store).group_history_delete(identity, group_id)?;
        let gid_hex = vault::hex(group_id);
        let mut media_cache = session.media.lock().unwrap_or_else(|e| e.into_inner());
        media_cache.delete_scope_prefix(identity, &["group", "group_avatar"], &gid_hex)?;
        Ok(())
    }

    /// Whether this identity holds a copy of the group with this MLS group id (a private
    /// channel's entry shows as joined).
    pub fn group_joined(&self, identity: i64, group_id: &[u8]) -> Result<bool, Error> {
        Ok(self
            .store()?
            .mls_groups(identity)?
            .iter()
            .any(|g| g.group_id == group_id))
    }

    /// Finish staged group changes whose commit a relay has now accepted: MDK applies it and
    /// the welcomes are queued. One every relay refused is rolled back (MDK `publish_failed`),
    /// its welcomes dropped. Run after outbox progress; returns how many were settled.
    // shortcut: a commit whose relays are all unreachable stays staged (the group refuses new
    // changes) until one answers; add a deadline if that proves common.
    pub async fn group_publish_check(&mut self) -> Result<usize, Error> {
        use cgka_traits::engine::CgkaEngine;
        use cgka_traits::engine_state::PendingStateRef;
        let rows = self.store()?.mls_pending_all()?;
        let mut settled = 0;
        for row in rows {
            let (sent, open) = self.store()?.outbox_progress(
                row.identity,
                sync::isolation::Class::Groups.as_str(),
                &row.commit_id,
            )?;
            if sent == 0 && open > 0 {
                continue;
            }
            let keys = nostr::key::Keys::new(self.store()?.identity_secret(row.identity)?);
            let session = self.session.as_mut().ok_or(Error::Locked)?;
            let engine = session.mls.engine(row.identity, &keys)?;
            let pending = PendingStateRef::new(row.pending_ref);
            let outcome = if sent > 0 {
                engine.confirm_published(pending).await.map(drop)
            } else {
                engine.publish_failed(pending).await
            };
            let mut store = sync::engine::lock(&session.store);
            store.mls_pending_remove(row.identity, row.pending_ref)?;
            outcome.map_err(|e| Error::Mls(e.to_string()))?;
            if sent > 0 {
                groups::queue_welcomes(&mut store, row.identity, &row.welcomes)?;
            }
            settled += 1;
        }
        Ok(settled)
    }

    /// Hand received kind 445 events to MDK and act on what it reports (Marmot
    /// `protocol-core/inbound-processing.md`, `convergence.md`): decrypted messages are
    /// stored, withdrawn ones marked, groups this identity left or was removed from are
    /// forgotten, a group's whole history is fetched again when an epoch is missing, and what
    /// MDK must publish is queued. MDK settles competing commits itself; this only runs its
    /// convergence passes when they are due. Run after store changes and when the returned
    /// delay is over.
    pub async fn group_process(&mut self) -> Result<GroupPass, Error> {
        let mut identities: std::collections::BTreeSet<i64> =
            self.store()?.mls_inbox_identities()?.into_iter().collect();
        {
            let store = self.store()?;
            for i in store.identity_list()? {
                if !store.mls_groups(i.id)?.is_empty() {
                    identities.insert(i.id);
                }
            }
        }
        // One identity's failure (a hostile group, a broken copy) must not hold up the others:
        // each is processed, and the first error is reported with the deadline.
        let (mut next, mut resync, mut failed) = (None, false, None);
        for identity in identities {
            match self
                .group_process_one(identity, &mut next, &mut resync)
                .await
            {
                Err(Error::Locked) => return Err(Error::Locked),
                Err(e) => failed = failed.or(Some(e)),
                Ok(()) => {}
            }
        }
        if resync {
            self.refresh_sync()?;
        }
        Ok(GroupPass {
            due: next.map(std::time::Duration::from_millis),
            failed,
        })
    }

    /// [`Self::group_process`] for one identity: `next` takes the earliest convergence
    /// deadline (0 if events are left over), `resync` whether its groups or routing changed.
    async fn group_process_one(
        &mut self,
        identity: i64,
        next: &mut Option<u64>,
        resync: &mut bool,
    ) -> Result<(), Error> {
        use cgka_traits::engine::{CgkaEngine, GroupEvent};
        use cgka_traits::ingest::{DeferralLineage, IngestOutcome};
        use cgka_traits::types::GroupId;
        let rows = self.store()?.mls_inbox_take(identity, GROUP_BATCH)?;
        if rows.len() == GROUP_BATCH {
            *next = Some(0);
        }
        let keys = nostr::key::Keys::new(self.store()?.identity_secret(identity)?);
        let preset = self.policy.preset;
        let session = self.session.as_mut().ok_or(Error::Locked)?;
        let engine = session.mls.engine(identity, &keys)?;
        // MDK copies of delete-rule (or forced-forget) groups whose forget failed before: again.
        let pending = sync::engine::lock(&session.store).mls_forget_list(identity)?;
        // The cached media of a group with no past entry (delete rule) goes first; if that
        // fails the entry stays pending and the whole step is retried on the next pass.
        for gid in pending {
            let past = sync::engine::lock(&session.store).group_past_has(identity, &gid)?;
            if !past {
                let gid_hex = vault::hex(&gid);
                let mut media_cache = session.media.lock().unwrap_or_else(|e| e.into_inner());
                if media_cache
                    .delete_scope_prefix(identity, &["group", "group_avatar"], &gid_hex)
                    .is_err()
                {
                    continue;
                }
            }
            if engine
                .forget_group_local(&GroupId::new(gid.clone()))
                .is_ok()
            {
                sync::engine::lock(&session.store).mls_forget_done(identity, &gid)?;
            }
        }
        for (id, raw) in &rows {
            // Verified on arrival (INV-5); checked again, then MDK's own checks.
            let msg = nostr::event::Event::from_json(raw)
                .ok()
                .filter(|e| e.verify().is_ok())
                .and_then(|e| {
                    transport_nostr_peeler::NostrTransportEvent::from_nostr_event(&e).ok()
                })
                .and_then(|e| e.to_transport_message().ok());
            let (outcome, failed_ingest) = match msg {
                Some(m) => match engine.ingest(m).await {
                    Ok(o) => (Some(o), false),
                    Err(_) => (None, true),
                },
                None => (None, false),
            };
            let mut store = sync::engine::lock(&session.store);
            // A well-formed event MDK failed on (a passing storage error, say): forgotten as
            // received, so reconciliation fetches it again, a bounded number of times.
            if failed_ingest {
                store.group_ingest_failed(identity, id, now_ms() / 1000)?;
            }
            let missing = match outcome {
                // An epoch is missing: fetch the history (once per epoch).
                Some(IngestOutcome::TransportDeferred {
                    group_id,
                    lineage: DeferralLineage::Uncontested,
                }) => Some(group_id),
                // A refused one must come again: fetched again like a failed one.
                Some(IngestOutcome::ResourceRefused { group_id, .. }) => {
                    store.group_ingest_failed(identity, id, now_ms() / 1000)?;
                    Some(group_id)
                }
                _ => None,
            };
            if let Some(gid) = missing {
                let epoch = engine.epoch(&gid).map(|e| e.0).unwrap_or(0);
                let group = store.mls_groups(identity)?.into_iter();
                if let Some(g) = group.into_iter().find(|g| g.group_id == gid.as_slice()) {
                    store.mls_backfill_request(identity, &g.nostr_group_id, epoch)?;
                }
            }
            store.mls_inbox_remove(identity, id)?;
        }
        let groups = sync::engine::lock(&session.store).mls_groups(identity)?;
        let mut due = engine.drain_pending_convergence_groups();
        for g in &groups {
            let gid = GroupId::new(g.group_id.clone());
            if !due.contains(&gid) {
                due.push(gid);
            }
        }
        // One group failing a pass does not stop the others; the first error is reported.
        let mut failed = None;
        for gid in due {
            let Some(group) = groups.iter().find(|g| g.group_id == gid.as_slice()) else {
                continue;
            };
            // A pass is due, events MDK parked (they arrived before the epoch they need)
            // may be readable now, or sends MDK held back may go out. Each pass retries
            // the parked events; nothing else does.
            let mut ready = false;
            // A peer's SelfRemove is committed on a schedule MDK keeps in memory, not as a
            // convergence input: without this wakeup a group whose only pending work is a
            // leave reads as idle and the leave waits for an unrelated commit (mdk#1736).
            for delay in [
                engine.prepare_convergence_cutoff_delay_ms(&gid).ok(),
                engine.deferred_peel_cutoff_delay_ms(&gid).ok(),
                engine.scheduled_self_remove_auto_commit_delay_ms(&gid).ok(),
            ] {
                match delay.flatten() {
                    Some(0) => ready = true,
                    Some(ms) => *next = Some(next.map_or(ms, |n| n.min(ms))),
                    None => {}
                }
            }
            ready = ready || engine.has_queued_outbound_intents(&gid).unwrap_or(false);
            if ready
                && let Err(e) =
                    converge(engine, &session.store, identity, &keys, group, &gid, preset).await
            {
                failed = failed.or(Some(e));
            }
        }
        // An invite MDK held back while the group settled: refused, as `group_invite_for` refuses,
        // when a welcome would not fit a relay, before its commit goes out.
        let mut autos = Vec::new();
        for auto in engine.drain_auto_publish() {
            if !auto.welcomes.is_empty()
                && groups::welcomes_fit(&auto.welcomes, ungov_proto::MAX_BIG_EVENT).is_err()
            {
                // Reported like a failed pass (the daemon logs it; nothing of the group is in
                // the error).
                let refused = match engine.publish_failed(auto.pending).await {
                    Ok(()) => Error::Invalid("a held-back invite was too large to send"),
                    Err(e) => Error::Mls(e.to_string()),
                };
                failed = failed.or(Some(refused));
                continue;
            }
            autos.push(auto);
        }
        let mut store = sync::engine::lock(&session.store);
        for auto in autos {
            if let Some(group) = groups::group_of(&groups, &auto.msg) {
                let staged = Some((auto.pending, auto.welcomes.as_slice()));
                groups::publish(
                    &mut store, identity, &keys, group, &auto.msg, staged, preset,
                )?;
            }
        }
        for msg in engine.drain_auto_proposals() {
            if let Some(group) = groups::group_of(&groups, &msg) {
                groups::publish(&mut store, identity, &keys, group, &msg, None, preset)?;
            }
        }
        for event in engine.drain_events() {
            match event {
                GroupEvent::MessageReceived {
                    group_id,
                    message_id,
                    sender,
                    epoch,
                    payload,
                    encrypted_media_secret,
                    ..
                } => {
                    if let Some(m) =
                        groups::message(&group_id, &message_id, &sender, epoch.0, &payload)
                    {
                        let inserted = store.group_message_add(identity, &m)?;
                        if inserted && m.kind == groups::KIND_CHAT {
                            let imetas = groups::parse_marmot_imeta_tags(&m.tags);
                            if !imetas.is_empty() {
                                let entries: Vec<store::NewGroupMessageMedia> = imetas
                                    .into_iter()
                                    .enumerate()
                                    .map(|(i, imeta)| {
                                        let file_key =
                                            encrypted_media_secret.as_ref().and_then(|sec| {
                                                let pt = media::crypto::hex_decode_fixed::<32>(
                                                    &imeta.plaintext_sha256,
                                                )?;
                                                media::crypto::derive_marmot_v2_file_key(
                                                    sec.as_bytes(),
                                                    &pt,
                                                    &imeta.mime,
                                                    &imeta.filename,
                                                )
                                                .ok()
                                            });
                                        store::NewGroupMessageMedia {
                                            ord: i as u32,
                                            locators: imeta.locators,
                                            ciphertext_sha256: imeta.ciphertext_sha256,
                                            plaintext_sha256: imeta.plaintext_sha256,
                                            nonce_hex: imeta.nonce_hex,
                                            mime: imeta.mime,
                                            filename: imeta.filename,
                                            dim: imeta.dim,
                                            file_key,
                                        }
                                    })
                                    .collect();
                                store.group_message_media_add(
                                    identity,
                                    group_id.as_slice(),
                                    message_id.as_slice(),
                                    &entries,
                                )?;
                            }
                        }
                    }
                }
                GroupEvent::AppMessageInvalidated { message_id, .. } => {
                    let unreferenced =
                        store.group_message_invalidate(identity, message_id.as_slice())?;
                    if !unreferenced.is_empty() {
                        let mut media_cache =
                            session.media.lock().unwrap_or_else(|e| e.into_inner());
                        for (gid, ct_hash) in unreferenced {
                            let scope = media::CacheScope::Group {
                                group_id_hex: vault::hex(&gid),
                                ciphertext_sha256: ct_hash,
                            };
                            media_cache.delete_one(identity, &scope)?;
                        }
                    }
                }
                // We left, were removed, or the group was disbanded: its history rule decides
                // what stays (owner, 2026-11-30). One failure is reported, not let to drop the
                // rest of the batch (invariant review, task 6).
                GroupEvent::LocalGroupCopyTerminated {
                    group_id,
                    voluntary,
                } => {
                    let mut media_cache = session.media.lock().unwrap_or_else(|e| e.into_inner());
                    let r = group_ended(
                        engine,
                        &mut store,
                        &mut media_cache,
                        identity,
                        &group_id,
                        voluntary,
                        false,
                    );
                    drop(media_cache);
                    match r {
                        Ok(changed) => *resync |= changed,
                        Err(e) => failed = failed.or(Some(e)),
                    }
                }
                // MDK announces a disband instead of a termination (`disband.rs`).
                GroupEvent::GroupStateChanged {
                    group_id,
                    change: cgka_traits::engine::GroupStateChange::GroupDisbanded,
                    ..
                } => {
                    let mut media_cache = session.media.lock().unwrap_or_else(|e| e.into_inner());
                    let r = group_ended(
                        engine,
                        &mut store,
                        &mut media_cache,
                        identity,
                        &group_id,
                        false,
                        false,
                    );
                    drop(media_cache);
                    match r {
                        Ok(changed) => *resync |= changed,
                        Err(e) => failed = failed.or(Some(e)),
                    }
                }
                _ => {}
            }
        }
        // Routing may rotate with a commit (`nostr-routing-v1.md`): follow the new `h`, unless
        // another identity of this vault follows it (owner, 2026-11-28: two identities in one
        // group would be linked by timing, INV-6). Such a group is forgotten here, as at accept.
        for g in &groups {
            let gid = GroupId::new(g.group_id.clone());
            let Ok(now) = groups::routing(engine, &gid) else {
                continue;
            };
            if now.relays.is_empty() {
                continue;
            }
            match store.mls_group_follow(identity, &now)? {
                store::Follow::Unchanged => {}
                store::Follow::Moved => *resync = true,
                store::Follow::LinksIdentities => {
                    // Under the group's rule, like any other ending; MDK's copy goes either
                    // way, as another identity of the vault now follows the group.
                    let mut media_cache = session.media.lock().unwrap_or_else(|e| e.into_inner());
                    if let Err(e) = group_ended(
                        engine,
                        &mut store,
                        &mut media_cache,
                        identity,
                        &gid,
                        false,
                        true,
                    ) {
                        failed = failed.or(Some(e));
                    }
                    *resync = true;
                    failed = failed.or(Some(Error::LinksIdentities));
                }
            }
        }
        failed.map_or(Ok(()), Err)
    }

    /// The oldest welcome released for sending, to be mined outside any lock
    /// ([`groups::WelcomePending::mine`]), then handed to [`Core::welcome_finish`]. A row that
    /// holds no placeholder of ours is dropped.
    pub fn welcome_next(&self) -> Result<Option<groups::WelcomePending>, Error> {
        let mut store = self.store()?;
        while let Some(w) = store.group_welcome_next()? {
            let (row, identity) = (w.id, w.identity);
            match groups::WelcomePending::new(
                row,
                identity,
                &w.placeholder,
                w.urls,
                self.policy.wrap_pow_bits,
            ) {
                Some(p) => return Ok(Some(p)),
                None => {
                    store.group_welcome_remove(row)?;
                }
            }
        }
        Ok(None)
    }

    /// Give up on a released welcome that could not be mined, so it does not hold up the
    /// ones after it.
    pub fn welcome_drop(&self, row: i64) -> Result<(), Error> {
        self.store()?.group_welcome_remove(row).map(drop)
    }

    /// Queue a mined welcome on Oneshot (see [`groups::finish_welcome`]).
    pub fn welcome_finish(&self, mined: groups::WelcomeMined) -> Result<(), Error> {
        groups::finish_welcome(
            &mut *self.store()?,
            &mined,
            self.policy.preset,
            now_ms(),
            &mut sync::outbox::os_rng,
        )
    }

    /// Invitations waiting for an answer (owner, 2026-11-28: never joined on arrival).
    pub fn group_invites(&self, identity: i64) -> Result<Vec<store::Invite>, Error> {
        self.store()?.mls_invites(identity)
    }

    /// Invitations held back by the caps ([`dm::MAX_INVITES`] and the rest), waiting for room.
    pub fn group_invites_held(&self, identity: i64) -> Result<u32, Error> {
        self.store()?.mls_invites_held(identity)
    }

    /// Join through an invitation (Marmot `protocol-core/joining.md`): [`Core::group_review`]
    /// then [`Core::group_confirm`], with the consumed key package replaced. Mines the
    /// replacement in place: the daemon replaces it outside its lock.
    pub async fn group_accept(
        &mut self,
        identity: i64,
        wrap_id: &EventId,
    ) -> Result<Vec<u8>, Error> {
        let (reviewed, consumed) = self.group_review(identity, wrap_id).await;
        if consumed {
            self.key_package_publish(identity, true).await?;
        }
        reviewed?;
        self.group_confirm(identity, wrap_id).await
    }

    /// Open an invitation without joining (owner, 2026-11-30): MDK validates and applies the
    /// welcome locally, so its name, members and history rule can be shown, but the group is
    /// not followed, subscribed or written to (no post-join self-update) until
    /// [`Core::group_confirm`]; [`Core::group_decline`] forgets it. Nothing goes on the
    /// network. Its relays come from the routing component (onion URLs only, P-7). A welcome
    /// MDK refuses is dropped. Also yields whether the welcome consumed the identity's key
    /// package, which must then be replaced ([`Core::key_package_prepare`] with `replace`),
    /// whether or not the review stood. Reviewing again shows the same group.
    pub async fn group_review(
        &mut self,
        identity: i64,
        wrap_id: &EventId,
    ) -> (Result<GroupSummary, Error>, bool) {
        let mut consumed = false;
        let reviewed = self
            .group_review_inner(identity, wrap_id, &mut consumed)
            .await;
        (reviewed, consumed)
    }

    async fn group_review_inner(
        &mut self,
        identity: i64,
        wrap_id: &EventId,
        consumed: &mut bool,
    ) -> Result<GroupSummary, Error> {
        use cgka_traits::engine::CgkaEngine;
        let (keys, raw, reviewed) = {
            let store = self.store()?;
            let reviewed = store
                .mls_invite_group(identity, wrap_id)?
                .ok_or(Error::Invalid("no such invitation"))?;
            let raw = store
                .mls_invite_raw(identity, wrap_id)?
                .ok_or(Error::Invalid("no such invitation"))?;
            (
                nostr::key::Keys::new(store.identity_secret(identity)?),
                raw,
                reviewed,
            )
        };
        let session = self.session.as_mut().ok_or(Error::Locked)?;
        let engine = session.mls.engine(identity, &keys)?;
        let gid = match reviewed {
            Some(gid) => cgka_traits::types::GroupId::new(gid),
            None => {
                let msg = nostr::event::Event::from_json(&raw)
                    .ok()
                    .and_then(|e| {
                        transport_nostr_peeler::NostrTransportEvent::from_nostr_event(&e).ok()
                    })
                    .and_then(|e| e.to_transport_message().ok())
                    .ok_or(Error::BadDatabase)?;
                let joined = match groups::unseal_welcome(&keys, &msg).await {
                    Ok(unsealed) => engine
                        .join_welcome(msg, unsealed)
                        .await
                        .map_err(|e| Error::Mls(e.to_string())),
                    Err(e) => Err(e),
                };
                let gid = match joined {
                    Ok(gid) => gid,
                    Err(e) => {
                        sync::engine::lock(&session.store).mls_invite_remove(identity, wrap_id)?;
                        return Err(e);
                    }
                };
                // The welcome consumed this identity's key package, whatever happens next.
                *consumed = true;
                if let Err(e) = review_check(engine, &session.store, identity, &gid) {
                    engine
                        .forget_group_local(&gid)
                        .map_err(|e| Error::Mls(e.to_string()))?;
                    sync::engine::lock(&session.store).mls_invite_remove(identity, wrap_id)?;
                    return Err(e);
                }
                sync::engine::lock(&session.store).mls_invite_reviewed(
                    identity,
                    wrap_id,
                    gid.as_slice(),
                )?;
                gid
            }
        };
        let record = engine
            .group_record(&gid)
            .map_err(|e| Error::Mls(e.to_string()))?;
        let admins = engine
            .admin_pubkeys(&gid)
            .map_err(|e| Error::Mls(e.to_string()))?;
        let key = |b: &[u8]| PublicKey::from_slice(b).ok();
        let rule = groups::history(engine, &gid)?;
        let (media_servers, avatar) = group_media_summary(engine, &gid);
        Ok(GroupSummary {
            group_id: gid.as_slice().to_vec(),
            name: record.name,
            epoch: record.epoch.0,
            members: record
                .members
                .iter()
                .filter_map(|m| key(m.id.as_slice()))
                .collect(),
            admins: admins.iter().filter_map(|a| key(a)).collect(),
            // The rule in the group's state now: an admin may have changed it since the
            // group was made; this device applies it from joining on.
            history: rule.unwrap_or(groups::HistoryRule::Keep),
            rule_changed: false,
            broken: false,
            rule_set: rule.is_some(),
            media_servers,
            avatar,
        })
    }

    /// Join a reviewed invitation: the group is followed from now on with the rule it was
    /// reviewed with, and the post-join self-update goes out. Yields MDK's group id.
    pub async fn group_confirm(
        &mut self,
        identity: i64,
        wrap_id: &EventId,
    ) -> Result<Vec<u8>, Error> {
        let (keys, gid) = {
            let store = self.store()?;
            let gid = store
                .mls_invite_group(identity, wrap_id)?
                .ok_or(Error::Invalid("no such invitation"))?
                .ok_or(Error::Invalid("review the invitation first"))?;
            (nostr::key::Keys::new(store.identity_secret(identity)?), gid)
        };
        let gid = cgka_traits::types::GroupId::new(gid);
        let session = self.session.as_mut().ok_or(Error::Locked)?;
        let engine = session.mls.engine(identity, &keys)?;
        // Checked again: another identity of the vault may have joined it since the review.
        if let Err(e) = review_check(engine, &session.store, identity, &gid) {
            engine
                .forget_group_local(&gid)
                .map_err(|e| Error::Mls(e.to_string()))?;
            sync::engine::lock(&session.store).mls_invite_remove(identity, wrap_id)?;
            return Err(e);
        }
        let group = groups::routing(engine, &gid)?;
        let history = groups::history(engine, &gid)?.unwrap_or(groups::HistoryRule::Keep);
        {
            let mut store = sync::engine::lock(&session.store);
            store.mls_group_add(identity, &group, history, now_ms() / 1000)?;
            store.mls_invite_remove(identity, wrap_id)?;
            // Re-invited to a group we were removed from: live again, not past (its kept
            // messages stay, as its history).
            store.group_past_remove(identity, &group.group_id)?;
        }
        self.refresh_sync()?;
        // Post-join self-update (Marmot `protocol-core/joining.md`): replaces the leaf the
        // inviter built from our key package. A SHOULD: the join stands if MDK refuses now.
        let _ = self
            .group_intent(identity, &group.group_id, |group_id| {
                cgka_traits::engine::SendIntent::SelfUpdate { group_id }
            })
            .await;
        Ok(group.group_id)
    }

    /// Forget an invitation; a reviewed one's local MLS copy goes too. The inviter is not
    /// told.
    pub fn group_decline(&mut self, identity: i64, wrap_id: &EventId) -> Result<(), Error> {
        let reviewed = self
            .store()?
            .mls_invite_group(identity, wrap_id)?
            .ok_or(Error::Invalid("no such invitation"))?;
        if let Some(gid) = reviewed {
            let keys = nostr::key::Keys::new(self.store()?.identity_secret(identity)?);
            let session = self.session.as_mut().ok_or(Error::Locked)?;
            session
                .mls
                .engine(identity, &keys)?
                .forget_group_local(&cgka_traits::types::GroupId::new(gid))
                .map_err(|e| Error::Mls(e.to_string()))?;
        }
        self.store()?.mls_invite_remove(identity, wrap_id)?;
        Ok(())
    }

    pub fn change_passphrase(&self, old: &SecretString, new: &SecretString) -> Result<(), Error> {
        vault::change_passphrase(&self.vault_path(), old, new)
    }

    pub fn store(&self) -> Result<MutexGuard<'_, Store>, Error> {
        let session = self.session.as_ref().ok_or(Error::Locked)?;
        Ok(sync::engine::lock(&session.store))
    }

    /// NIP-49 `ncryptsec` of an identity, encrypted with the vault passphrase, which is
    /// checked again first (guide 10.2).
    pub fn export_identity(&self, id: i64, pass: &SecretString) -> Result<String, Error> {
        let secret = self.store()?.identity_secret(id)?;
        vault::unlock(&self.vault_path(), pass)?;
        let encrypted = EncryptedSecretKey::new(
            &secret,
            pass.expose_secret(),
            EXPORT_LOG_N,
            KeySecurity::Medium,
        )
        .map_err(|_| Error::Export)?;
        encrypted.to_bech32().map_err(|_| Error::Export)
    }

    /// Delete an identity from this device (see [`Store::identity_delete`]) and stop its
    /// connections. The vault passphrase is asked again: an unlocked, unattended window must
    /// not be enough to destroy a key. What it already published stays on relays.
    pub fn delete_identity(&mut self, id: i64, pass: &SecretString) -> Result<(), Error> {
        self.store()?.identity_pubkey(id)?;
        vault::unlock(&self.vault_path(), pass)?;
        let done = self.store()?.identity_delete(id);
        // Even if the checkpoint after the commit failed: its connections must stop and its
        // group secrets must go once the row is gone.
        let synced = self.refresh_sync();
        if matches!(
            self.store()?.identity_pubkey(id),
            Err(Error::NoSuchIdentity)
        ) {
            let session = self.session.as_mut().ok_or(Error::Locked)?;
            let mls_res = session.mls.remove(id);
            let media_res = session
                .media
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(id);
            mls_res?;
            media_res?;
        }
        done?;
        synced
    }

    /// Add the key in a NIP-49 `ncryptsec` as a new identity. `pass` is the passphrase it was
    /// encrypted with (another client's export need not use this vault's).
    pub fn import_identity(
        &mut self,
        ncryptsec: &str,
        pass: &SecretString,
        label: Option<&str>,
    ) -> Result<Identity, Error> {
        let encrypted = parse_ncryptsec(ncryptsec)?;
        drop(self.store()?); // locked: fail before the slow part
        let secret = encrypted
            .decrypt(pass.expose_secret())
            .map_err(|_| Error::WrongPassphrase)?;
        let keys = nostr::key::Keys::new(secret);
        let id = {
            let mut store = self.store()?;
            if store.identity_by_pubkey(&keys.public_key())?.is_some() {
                return Err(Error::Invalid(
                    "this key is already an identity in this vault",
                ));
            }
            if store.is_contact(&keys.public_key())? {
                return Err(Error::LinksIdentities);
            }
            store.identity_add(&keys, label, now_ms() / 1000)?
        };
        self.refresh_sync()?;
        Ok(id)
    }
}

/// Parse a NIP-49 export (`ncryptsec1…`) before any work is done on it: a scrypt cost above
/// [`EncryptedSecretKey::MAX_LOG_N`] is refused here, since scrypt memory doubles per step
/// and a hostile string must not make us allocate GiBs.
pub fn parse_ncryptsec(s: &str) -> Result<EncryptedSecretKey, Error> {
    use nostr::nips::nip19::FromBech32;
    let encrypted = EncryptedSecretKey::from_bech32(s.trim())
        .map_err(|_| Error::Invalid("not an ncryptsec key"))?;
    if encrypted.log_n() > EncryptedSecretKey::MAX_LOG_N {
        return Err(Error::Invalid(
            "key is encrypted with a scrypt cost above 2^18",
        ));
    }
    Ok(encrypted)
}

/// One group as an identity's copy holds it ([`Core::group_summary`]). `name` is chosen by
/// the group's admins: untrusted text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupSummary {
    pub group_id: Vec<u8>,
    pub name: String,
    pub epoch: u64,
    pub members: Vec<PublicKey>,
    pub admins: Vec<PublicKey>,
    /// The rule as founded or joined, which is the one applied.
    pub history: groups::HistoryRule,
    /// The group's state now carries another rule (or none): an admin changed it. Ignored,
    /// shown as a warning.
    pub rule_changed: bool,
    /// MDK could not open the group's stored state (quarantined): nothing can be sent or
    /// read from it; name, members and admins are empty.
    pub broken: bool,
    /// The group's state carries a history rule. `false`: none (another client, or made
    /// before the rule existed), applied as keep.
    pub rule_set: bool,
    /// Onion Blossom servers from `0x800b` (`marmot.group.encrypted-media.v2`), empty if unset.
    pub media_servers: Vec<OnionHttpBase>,
    /// Public metadata of the group's `0x8002` encrypted avatar (never keys/nonces), if set.
    pub avatar: Option<media::GroupAvatarInfo>,
}

fn group_media_summary(
    engine: &groups::MlsEngine,
    gid: &cgka_traits::types::GroupId,
) -> (Vec<OnionHttpBase>, Option<media::GroupAvatarInfo>) {
    let media_servers = groups::media_policy(engine, gid)
        .ok()
        .flatten()
        .map(|p| p.endpoints)
        .unwrap_or_default();
    let avatar = groups::avatar(engine, gid).ok().flatten().and_then(|img| {
        if img.image_hash.len() != 32 {
            return None;
        }
        Some(media::GroupAvatarInfo {
            image_hash: media::crypto::hex_encode(&img.image_hash),
            mime: img.media_type.clone(),
        })
    });
    (media_servers, avatar)
}

/// What one [`Core::group_process`] run left: when to run again, and the first error an
/// identity or group met (the others were processed all the same).
#[derive(Debug)]
pub struct GroupPass {
    pub due: Option<std::time::Duration>,
    pub failed: Option<Error>,
}

/// One convergence pass of a group (MDK `advance_convergence`), its results queued like a
/// send's, and the sends it released retired.
/// A group ended on this device (we left or were removed, it was disbanded, or another
/// identity of the vault now follows it): apply its history rule (owner, 2026-11-30). Delete:
/// our messages and everything else linked to it go in one step, then MDK's copy (retried
/// later through `mls_forget` if that fails). Keep: a past group, readable until deleted;
/// MDK's copy stays unless `forget`. `Ok(false)`: not a group this identity follows.
fn group_ended(
    engine: &mut groups::MlsEngine,
    store: &mut Store,
    media_cache: &mut media::MediaCache,
    identity: i64,
    gid: &cgka_traits::types::GroupId,
    voluntary: bool,
    forget: bool,
) -> Result<bool, Error> {
    let id = gid.as_slice();
    let Some(rule) = store.mls_group_history(identity, id)? else {
        return Ok(false);
    };
    let h = store
        .mls_groups(identity)?
        .into_iter()
        .find(|g| g.group_id == id)
        .map(|g| g.nostr_group_id);
    let name = engine.group_record(gid).map(|r| r.name).unwrap_or_default();
    let forget = forget || rule == groups::HistoryRule::Delete;
    store.atomically(|s| {
        match rule {
            groups::HistoryRule::Delete => {
                s.group_history_delete(identity, id)?;
                if let Some(h) = &h {
                    s.group_purge(identity, id, h)?;
                }
            }
            groups::HistoryRule::Keep => {
                s.group_past_add(identity, id, &name, voluntary, now_ms() / 1000)?;
            }
        }
        if forget {
            s.mls_forget_add(identity, id)?;
        }
        s.mls_group_remove(identity, id)
    })?;
    if rule == groups::HistoryRule::Delete {
        let gid_hex = vault::hex(id);
        media_cache.delete_scope_prefix(identity, &["group", "group_avatar"], &gid_hex)?;
    }
    if forget {
        engine
            .forget_group_local(gid)
            .map_err(|e| Error::Mls(e.to_string()))?;
        store.mls_forget_done(identity, id)?;
    }
    Ok(true)
}

/// Why a group joined from a welcome may not be followed: no onion relay, or another
/// identity of the vault holds it (owner, 2026-11-28: two identities in one group would be
/// linked by timing, INV-6).
fn review_check(
    engine: &groups::MlsEngine,
    store: &sync::engine::SharedStore,
    identity: i64,
    gid: &cgka_traits::types::GroupId,
) -> Result<(), Error> {
    let group = groups::routing(engine, gid)?;
    if group.relays.is_empty() {
        return Err(Error::Mls("the group has no onion relay".into()));
    }
    if sync::engine::lock(store).mls_group_held_elsewhere(
        identity,
        &group.group_id,
        &group.nostr_group_id,
    )? {
        return Err(Error::LinksIdentities);
    }
    Ok(())
}

async fn converge(
    engine: &mut groups::MlsEngine,
    store: &sync::engine::SharedStore,
    identity: i64,
    keys: &nostr::key::Keys,
    group: &store::GroupRow,
    gid: &cgka_traits::types::GroupId,
    preset: ungov_proto::policy::Preset,
) -> Result<(), Error> {
    use cgka_traits::engine::{CgkaEngine, SendResult};
    let results = engine
        .advance_convergence(gid)
        .await
        .map_err(|e| Error::Mls(e.to_string()))?;
    let mut failed: Option<Error> = None;
    for r in &results {
        if let SendResult::GroupEvolution {
            welcomes, pending, ..
        } = r
            && !welcomes.is_empty()
            && groups::welcomes_fit(welcomes, ungov_proto::MAX_BIG_EVENT).is_err()
        {
            let refused = match engine.publish_failed(*pending).await {
                Ok(()) => Error::Invalid("a held-back invite was too large to send"),
                Err(e) => Error::Mls(e.to_string()),
            };
            failed = failed.or(Some(refused));
            continue;
        }
        groups::publish_result(
            &mut sync::engine::lock(store),
            identity,
            keys,
            group,
            r,
            preset,
        )?;
        // A send MDK held back went out: our copy takes the kind 445's id (delivery).
        if let SendResult::ApplicationMessage {
            msg, app_event_id, ..
        } = r
            && let Ok(app) = EventId::from_hex(app_event_id)
        {
            sync::engine::lock(store).group_message_sent(
                identity,
                app.as_bytes(),
                msg.id.as_slice(),
            )?;
        }
        // shortcut: a released send is retired once it is in the outbox, which retries it per
        // relay; MDK's own retry (`retry_queued_outbound_intent`) is not used. Revisit if a
        // group's relays all refuse messages for long.
        let msg = match r {
            SendResult::ApplicationMessage { msg, .. } | SendResult::Proposal { msg } => Some(msg),
            _ => None,
        };
        if let Some((_, intent)) =
            msg.and_then(|m| engine.regenerated_queued_intent_for_message(&m.id))
        {
            engine
                .confirm_queued_outbound_intent(&intent)
                .map_err(|e| Error::Mls(e.to_string()))?;
        }
    }
    failed.map_or(Ok(()), Err)
}

/// Relay reads to wait for (each yields how many events came back).
pub type Fetches = Vec<oneshot::Receiver<usize>>;

/// Most contacts one create or invite call takes.
const MAX_GROUP_CONTACTS: usize = 20;
/// Most seconds ahead of our clock we date an event (relays refuse 15 minutes ahead).
const MAX_AHEAD_SECS: u64 = 600;
/// Received data dated further ahead than this is not yet trusted to win (what our relay
/// accepts: `created_at_future_secs`).
const MAX_FUTURE_SECS: u64 = 900;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn key_package_goes_to_write_relays_once_and_its_state_goes_with_the_identity() {
        let dir = tempfile::tempdir().unwrap();
        let mut core = Core::new(dir.path().join("ungov")).unwrap();
        let pass = SecretString::from("pw");
        core.create(&pass, vault::FLOOR).unwrap();
        let id = core.identity_create(None).unwrap();
        assert_eq!(core.key_package_refresh(id.id).await.unwrap(), None);

        let url = |n: u8| -> OnionUrl {
            format!(
                "ws://{}",
                ungov_proto::OnionV3Addr::from_public_key([n; 32])
            )
            .parse()
            .unwrap()
        };
        core.relay_add(id.id, &url(1), true, false, false).unwrap();
        core.relay_add(id.id, &url(2), true, true, false).unwrap();
        let eid = core.key_package_refresh(id.id).await.unwrap().unwrap();
        assert_eq!(core.key_package_refresh(id.id).await.unwrap(), None);

        let s = core.store().unwrap();
        let ev = s.event(&eid).unwrap().unwrap();
        assert_eq!(ev.kind, groups::KIND_KEY_PACKAGE);
        let tag = |name: &str| {
            ev.tags
                .iter()
                .find(|t| t.kind() == name)
                .unwrap()
                .as_slice()
                .to_vec()
        };
        assert_eq!(tag("d")[1].len(), 64);
        assert_eq!(tag("mls_protocol_version")[1], "1.0");
        assert!(tag("app_components").contains(&"0x8009".to_string()));
        assert!(ev.tags.iter().all(|t| t.kind() != "client"));
        use base64::Engine as _;
        let kp = cgka_traits::engine::KeyPackage::new(
            base64::engine::general_purpose::STANDARD
                .decode(&ev.content)
                .unwrap(),
        )
        .with_protocol_profile(cgka_traits::group::ProtocolProfile::Current);
        let meta = cgka_engine::key_package::key_package_metadata(&kp).unwrap();
        assert_eq!(meta.credential_identity_hex, id.pubkey.to_hex());
        assert_eq!(tag("i")[1], meta.key_package_ref_hex);
        let relays = s.relays(id.id).unwrap();
        let queued = |u: &OnionUrl| {
            let r = relays.iter().find(|r| &r.url == u).unwrap().id;
            s.outbox_pending(id.id, "identity", r)
                .unwrap()
                .iter()
                .any(|row| row.event_raw.contains(&eid.to_hex()))
        };
        assert!(queued(&url(2)) && !queued(&url(1)));
        drop(s);

        let db = dir.path().join(format!("ungov/mls/{}.db", id.id));
        assert!(!fs::read(&db).unwrap().starts_with(b"SQLite format 3\0"));
        core.delete_identity(id.id, &pass).unwrap();
        assert!(!db.exists());
    }

    #[tokio::test]
    async fn mls_state_of_a_gone_identity_is_swept_at_unlock() {
        let dir = tempfile::tempdir().unwrap();
        let mut core = Core::new(dir.path().join("ungov")).unwrap();
        let pass = SecretString::from("pw");
        core.create(&pass, vault::FLOOR).unwrap();
        let id = core.identity_create(None).unwrap();
        let mls = dir.path().join("ungov/mls");
        fs::create_dir_all(&mls).unwrap();
        // Left behind by a delete interrupted before `Mls::remove`.
        let stray = mls.join(format!("{}.db", id.id + 1));
        let kept = mls.join(format!("{}.db", id.id));
        fs::write(&stray, b"x").unwrap();
        fs::write(&kept, b"x").unwrap();
        core.lock().await;
        core.unlock(&pass).unwrap();
        assert!(!stray.exists() && kept.exists());
    }

    #[tokio::test]
    async fn a_new_group_sends_each_member_a_welcome_on_oneshot() {
        let url = |n: u8| -> OnionUrl {
            format!(
                "ws://{}",
                ungov_proto::OnionV3Addr::from_public_key([n; 32])
            )
            .parse()
            .unwrap()
        };
        let pass = SecretString::from("pw");
        let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let mut cores = [da.path(), db.path()].map(|d| {
            let mut c = Core::new(d.join("ungov")).unwrap();
            c.set_policy(Policy {
                wrap_pow_bits: 8,
                ..Policy::default()
            });
            c.create(&pass, vault::FLOOR).unwrap();
            c
        });
        let [a, b] = &mut cores;
        let alice = a.identity_create(None).unwrap();
        let bob = b.identity_create(None).unwrap();
        a.relay_add(alice.id, &url(1), true, true, false).unwrap();
        b.relay_add(bob.id, &url(2), true, true, true).unwrap();
        let contact = b.share(bob.id).unwrap();
        assert!(matches!(
            a.group_create(
                alice.id,
                "g",
                groups::HistoryRule::Keep,
                std::slice::from_ref(&contact)
            )
            .await,
            Err(Error::Invalid(_))
        ));
        b.key_package_refresh(bob.id).await.unwrap().unwrap();
        for kind in [groups::KIND_KEY_PACKAGE, Kind::InboxRelays] {
            let ev = b
                .store()
                .unwrap()
                .latest_event(&bob.pubkey, kind)
                .unwrap()
                .unwrap();
            ingest::ingest(
                &mut a.store().unwrap(),
                &ev.as_json(),
                None,
                now_ms() / 1000,
            )
            .unwrap();
        }

        let group = a
            .group_create(alice.id, "g", groups::HistoryRule::Keep, &[contact])
            .await
            .unwrap();
        // The welcome is released, but nothing goes out before it is mined.
        assert!(
            a.store()
                .unwrap()
                .outbox_due_oneshot(i64::MAX as u64, 10)
                .unwrap()
                .is_empty()
        );
        let pending = a.welcome_next().unwrap().unwrap();
        a.welcome_finish(pending.mine().unwrap()).unwrap();
        assert!(a.welcome_next().unwrap().is_none());
        let (wrap, h) = {
            let s = a.store().unwrap();
            let rows = s.mls_groups(alice.id).unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(
                (&rows[0].group_id, &rows[0].relays),
                (&group, &vec![url(1)])
            );
            let due = s.outbox_due_oneshot(i64::MAX as u64, 10).unwrap();
            assert_eq!(due.len(), 1);
            assert_eq!(due[0].1, url(2));
            let wrap = nostr::event::Event::from_json(&due[0].0.event_raw).unwrap();
            assert_eq!(wrap.kind, Kind::GiftWrap);
            assert_eq!(wrap.tags.public_keys().collect::<Vec<_>>(), [bob.pubkey]);
            assert!(ungov_proto::pow::meets(&wrap, a.policy.wrap_pow_bits));
            assert!(
                !wrap.tags.iter().any(|t| t.as_slice() == ["-"]),
                "the mined wrap, not the placeholder"
            );
            (wrap, rows[0].nostr_group_id)
        };

        let kp_before = b
            .store()
            .unwrap()
            .latest_event(&bob.pubkey, groups::KIND_KEY_PACKAGE)
            .unwrap();
        let got = ingest::ingest(
            &mut b.store().unwrap(),
            &wrap.as_json(),
            None,
            now_ms() / 1000,
        );
        assert!(matches!(got, Ok(ingest::Ingested::Invite { identity }) if identity == bob.id));
        let invites = b.group_invites(bob.id).unwrap();
        assert_eq!(
            invites
                .iter()
                .map(|i| (i.wrap_id, i.inviter))
                .collect::<Vec<_>>(),
            [(wrap.id, alice.pubkey)]
        );
        assert!(
            b.store().unwrap().mls_groups(bob.id).unwrap().is_empty(),
            "not joined yet"
        );
        assert_eq!(b.group_accept(bob.id, &wrap.id).await.unwrap(), group);
        let rows = b.store().unwrap().mls_groups(bob.id).unwrap();
        assert_eq!(
            (rows[0].nostr_group_id, &rows[0].relays),
            (h, &vec![url(1)])
        );
        assert!(b.group_invites(bob.id).unwrap().is_empty());
        let kp_after = b
            .store()
            .unwrap()
            .latest_event(&bob.pubkey, groups::KIND_KEY_PACKAGE)
            .unwrap();
        assert_ne!(
            kp_before.map(|e| e.id),
            kp_after.map(|e| e.id),
            "the used package is replaced"
        );
        // Inbox sync brings the same wrap again: it stays answered.
        let again = ingest::ingest(
            &mut b.store().unwrap(),
            &wrap.as_json(),
            None,
            now_ms() / 1000,
        );
        assert!(matches!(again, Ok(ingest::Ingested::Duplicate)));
        assert!(b.group_invites(bob.id).unwrap().is_empty());
        assert!(matches!(
            b.group_decline(bob.id, &wrap.id),
            Err(Error::Invalid(_))
        ));

        // An invite whose commit every relay refuses is rolled back; its welcome never leaves.
        let carol = b.identity_create(None).unwrap();
        b.relay_add(carol.id, &url(3), true, true, true).unwrap();
        b.key_package_refresh(carol.id).await.unwrap().unwrap();
        // The step after the lookup checks again: a contact that is (now) another identity of
        // this vault is refused before MDK sees it (INV-6).
        assert!(matches!(
            b.group_create_for(bob.id, "g", groups::HistoryRule::Keep, &[carol.pubkey])
                .await,
            Err(Error::LinksIdentities)
        ));
        for kind in [groups::KIND_KEY_PACKAGE, Kind::InboxRelays] {
            let ev = b
                .store()
                .unwrap()
                .latest_event(&carol.pubkey, kind)
                .unwrap()
                .unwrap();
            ingest::ingest(
                &mut a.store().unwrap(),
                &ev.as_json(),
                None,
                now_ms() / 1000,
            )
            .unwrap();
        }
        let to_carol = [b.share(carol.id).unwrap()];
        a.group_invite(alice.id, &group, &to_carol).await.unwrap();
        assert_eq!(a.group_publish_check().await.unwrap(), 0, "still queued");
        assert!(
            a.welcome_next().unwrap().is_none(),
            "the welcome waits for its commit"
        );
        let oneshot_rows = |a: &Core| {
            a.store()
                .unwrap()
                .outbox_due_oneshot(i64::MAX as u64, 10)
                .unwrap()
                .len()
        };
        let before = oneshot_rows(a);
        {
            let mut s = a.store().unwrap();
            let relay = s.relay_row(&url(1)).unwrap().id;
            let rows = s.outbox_pending(alice.id, "groups", relay).unwrap();
            assert_eq!(rows.len(), 1);
            let commit = nostr::event::Event::from_json(&rows[0].event_raw).unwrap();
            assert_eq!(commit.kind, groups::KIND_GROUP_EVENT);
            assert_ne!(commit.pubkey, alice.pubkey, "signed by a one-time key");
            s.outbox_update(rows[0].id, "failed", None, None, Some("blocked: test"))
                .unwrap();
        }
        assert_eq!(a.group_publish_check().await.unwrap(), 1);
        assert!(a.store().unwrap().mls_pending_all().unwrap().is_empty());
        assert_eq!(oneshot_rows(a), before, "no welcome for a refused commit");
        assert!(a.welcome_next().unwrap().is_none(), "nor one to mine");
        // The group takes a new change after the rollback; once a relay accepts its commit,
        // the welcome is released and mined.
        a.group_invite(alice.id, &group, &to_carol).await.unwrap();
        assert_eq!(a.store().unwrap().mls_pending_all().unwrap().len(), 1);
        {
            let mut s = a.store().unwrap();
            let relay = s.relay_row(&url(1)).unwrap().id;
            let rows = s.outbox_pending(alice.id, "groups", relay).unwrap();
            s.outbox_update(rows[0].id, "sent", None, None, None)
                .unwrap();
        }
        assert_eq!(a.group_publish_check().await.unwrap(), 1);
        let pending = a.welcome_next().unwrap().expect("released");
        a.welcome_finish(pending.mine().unwrap()).unwrap();
        assert_eq!(oneshot_rows(a), before + 1);
    }

    #[tokio::test]
    async fn locked_until_unlocked() {
        let dir = tempfile::tempdir().unwrap();
        let mut core = Core::new(dir.path().join("ungov")).unwrap();
        let pass = SecretString::from("pw");
        assert!(core.is_locked());
        assert!(matches!(core.store(), Err(Error::Locked)));
        assert!(matches!(core.unlock(&pass), Err(Error::NoVault)));
        fs::write(dir.path().join("ungov/main.db"), b"").unwrap();
        assert!(matches!(
            core.create(&pass, vault::FLOOR),
            Err(Error::OrphanDatabase)
        ));
        assert!(!core.has_vault());
        fs::remove_file(dir.path().join("ungov/main.db")).unwrap();

        core.create(&pass, vault::FLOOR).unwrap();
        let id = core.store().unwrap().identity_create(None, 1).unwrap();
        core.lock().await;
        assert!(matches!(core.store(), Err(Error::Locked)));
        assert!(matches!(
            core.export_identity(id.id, &pass),
            Err(Error::Locked)
        ));

        assert!(matches!(
            core.unlock(&SecretString::from("nope")),
            Err(Error::WrongPassphrase)
        ));
        assert!(core.is_locked());
        core.unlock(&pass).unwrap();
        assert_eq!(core.store().unwrap().identity_list().unwrap(), vec![id]);
        let mode = fs::metadata(dir.path().join("ungov"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    #[test]
    fn every_database_write_is_a_change() {
        let dir = tempfile::tempdir().unwrap();
        let mut core = Core::new(dir.path()).unwrap();
        let mut rx = core.changes();
        core.create(&SecretString::from("pw"), vault::FLOOR)
            .unwrap();
        rx.mark_unchanged();
        core.identity_create(None).unwrap();
        assert!(rx.has_changed().unwrap());
        rx.mark_unchanged();
        let _ = core.store().unwrap().identity_list().unwrap();
        assert!(!rx.has_changed().unwrap(), "reads are not changes");
    }

    #[test]
    fn a_profile_goes_to_write_relays_added_later() {
        let dir = tempfile::tempdir().unwrap();
        let mut core = Core::new(dir.path()).unwrap();
        core.create(&SecretString::from("pw"), vault::FLOOR)
            .unwrap();
        let id = core.identity_create(Some("carol")).unwrap().id;
        let profile = core.profile_set(id, Some("Carol"), None).unwrap();
        let url = |n: u8| -> OnionUrl {
            format!(
                "ws://{}",
                ungov_proto::OnionV3Addr::from_public_key([n; 32])
            )
            .parse()
            .unwrap()
        };
        core.relay_add(id, &url(1), true, false, false).unwrap();
        core.relay_add(id, &url(2), true, true, false).unwrap();
        // A flag change on a write relay queues nothing new.
        core.relay_add(id, &url(2), true, true, true).unwrap();
        let s = core.store().unwrap();
        let rows = |relay: i64| {
            s.outbox_pending(id, "identity", relay)
                .unwrap()
                .iter()
                .filter(|r| r.event_raw.contains(&profile.to_hex()))
                .count()
        };
        let queued = |relay: i64| rows(relay) > 0;
        let relays = s.relays(id).unwrap();
        let by = |u: &OnionUrl| relays.iter().find(|r| &r.url == u).unwrap().id;
        assert!(!queued(by(&url(1))), "read-only: nothing to publish");
        assert_eq!(rows(by(&url(2))), 1);
    }

    #[test]
    fn a_publish_mined_across_a_delete_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let mut core = Core::new(dir.path()).unwrap();
        let pass = SecretString::from("pw");
        core.create(&pass, vault::FLOOR).unwrap();
        let id = core.identity_create(None).unwrap().id;
        let mined = core.prepare_post(id, "late", None).unwrap().mine().unwrap();
        core.delete_identity(id, &pass).unwrap();
        assert!(matches!(core.finish(mined), Err(Error::NoSuchIdentity)));
    }

    #[test]
    fn delete_needs_the_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        let mut core = Core::new(dir.path()).unwrap();
        let pass = SecretString::from("pw");
        core.create(&pass, vault::FLOOR).unwrap();
        let id = core.identity_create(None).unwrap().id;
        assert!(matches!(
            core.delete_identity(id, &SecretString::from("nope")),
            Err(Error::WrongPassphrase)
        ));
        assert!(core.store().unwrap().identity_pubkey(id).is_ok());
        assert!(matches!(
            core.delete_identity(id + 1, &pass),
            Err(Error::NoSuchIdentity)
        ));
        core.delete_identity(id, &pass).unwrap();
        assert!(core.store().unwrap().identity_list().unwrap().is_empty());
    }

    #[test]
    fn export_round_trips_and_needs_the_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        let mut core = Core::new(dir.path()).unwrap();
        let pass = SecretString::from("pw");
        core.create(&pass, vault::FLOOR).unwrap();
        let id = core.store().unwrap().identity_create(None, 1).unwrap();
        assert!(matches!(
            core.export_identity(id.id, &SecretString::from("nope")),
            Err(Error::WrongPassphrase)
        ));
        let out = core.export_identity(id.id, &pass).unwrap();
        assert!(out.starts_with("ncryptsec1"));
        let back = <EncryptedSecretKey as nostr::nips::nip19::FromBech32>::from_bech32(&out)
            .unwrap()
            .decrypt("pw")
            .unwrap();
        assert_eq!(nostr::key::Keys::new(back).public_key(), id.pubkey);
    }

    #[test]
    fn import_takes_an_export_into_another_vault_once() {
        let pass = SecretString::from("pw");
        let vault_in = |dir: &tempfile::TempDir| {
            let mut core = Core::new(dir.path()).unwrap();
            core.create(&pass, vault::FLOOR).unwrap();
            core
        };
        let (d1, d2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (one, mut two) = (vault_in(&d1), vault_in(&d2));
        let id = one.store().unwrap().identity_create(None, 1).unwrap();
        let out = one.export_identity(id.id, &pass).unwrap();

        let wrong = SecretString::from("nope");
        assert!(matches!(
            two.import_identity(&out, &wrong, None),
            Err(Error::WrongPassphrase)
        ));
        for junk in ["", "ncryptsec1qqqq", "npub1xyz", &out[..out.len() - 1]] {
            assert!(matches!(
                two.import_identity(junk, &pass, None),
                Err(Error::Invalid(_))
            ));
        }
        let got = two.import_identity(&out, &pass, Some("moved")).unwrap();
        assert_eq!(
            (got.pubkey, got.label.as_deref()),
            (id.pubkey, Some("moved"))
        );
        assert!(matches!(
            two.import_identity(&out, &pass, None),
            Err(Error::Invalid(_))
        ));
        assert_eq!(two.store().unwrap().identity_list().unwrap().len(), 1);
        // A key one of the vault's identities follows cannot become an identity too (INV-6).
        let third = one.store().unwrap().identity_create(None, 1).unwrap();
        let third_out = one.export_identity(third.id, &pass).unwrap();
        let npub = nostr::nips::nip19::ToBech32::to_bech32(&third.pubkey).unwrap();
        two.follow_add(got.id, &npub).unwrap();
        assert!(matches!(
            two.import_identity(&third_out, &pass, None),
            Err(Error::LinksIdentities)
        ));
        // The imported key signs.
        let note = two.post(got.id, "hello", None).unwrap();
        let stored = two.store().unwrap().event(&note).unwrap().unwrap();
        assert_eq!(stored.pubkey, id.pubkey);
        assert!(stored.verify().is_ok());
    }

    #[test]
    fn import_refuses_scrypt_costs_above_the_cap_before_deriving() {
        let dir = tempfile::tempdir().unwrap();
        let mut core = Core::new(dir.path()).unwrap();
        let pass = SecretString::from("pw");
        core.create(&pass, vault::FLOOR).unwrap();
        let key = nostr::key::Keys::generate();
        let small =
            EncryptedSecretKey::new(key.secret_key(), "pw", 1, KeySecurity::Medium).unwrap();
        let mut bytes = small.as_vec();
        bytes[1] = EncryptedSecretKey::MAX_LOG_N + 1;
        let costly = EncryptedSecretKey::from_slice(&bytes)
            .unwrap()
            .to_bech32()
            .unwrap();
        let started = std::time::Instant::now();
        assert!(matches!(
            core.import_identity(&costly, &pass, None),
            Err(Error::Invalid(_))
        ));
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }

    /// Kind 10050 is published when the identity's inbox set changes, and only then.
    #[test]
    fn inbox_list_follows_inbox_relays() {
        let dir = tempfile::tempdir().unwrap();
        let mut core = Core::new(dir.path()).unwrap();
        core.create(&SecretString::from("pw"), vault::FLOOR)
            .unwrap();
        let id = core.identity_create(None).unwrap().id;
        let url = |n: u8| -> OnionUrl {
            format!(
                "ws://{}",
                ungov_proto::OnionV3Addr::from_public_key([n; 32])
            )
            .parse()
            .unwrap()
        };
        let list = |core: &Core| -> Option<(EventId, Vec<String>)> {
            let store = core.store().unwrap();
            let raw: String = store
                .conn
                .query_row("SELECT raw FROM event WHERE kind = 10050", [], |r| r.get(0))
                .ok()?;
            let e = nostr::event::Event::from_json(raw).unwrap();
            let urls = store.inbox_relays(&e.pubkey).unwrap();
            Some((e.id, urls.iter().map(|u| u.to_string()).collect()))
        };

        core.relay_add(id, &url(1), true, true, false).unwrap();
        assert_eq!(list(&core), None, "no inbox yet, nothing to publish");
        core.relay_add(id, &url(2), true, true, true).unwrap();
        let (first, urls) = list(&core).unwrap();
        assert_eq!(urls, [url(2).to_string()]);
        core.relay_add(id, &url(3), true, false, false).unwrap();
        assert_eq!(list(&core).unwrap().0, first, "inbox set unchanged");
        core.relay_remove(id, &url(2)).unwrap();
        let (second, urls) = list(&core).unwrap();
        assert_ne!(second, first);
        assert!(urls.is_empty());
    }

    /// Phase 3 acceptance: no plaintext note text or secret key in any database file.
    #[test]
    fn database_files_hold_no_plaintext() {
        use nostr::event::{EventBuilder, FinalizeEvent};
        use nostr::nips::nip19::ToBech32;

        let dir = tempfile::tempdir().unwrap();
        let mut core = Core::new(dir.path()).unwrap();
        core.create(&SecretString::from("pw"), vault::FLOOR)
            .unwrap();
        let mut store = core.store().unwrap();
        let id = store.identity_create(Some("label-canary"), 1).unwrap();
        let secret = store.identity_secret(id.id).unwrap();
        let keys = nostr::key::Keys::new(secret.clone());
        let text = "canary note text that must never be on disk in the clear";
        let note = EventBuilder::new(nostr::event::Kind::TextNote, text)
            .finalize(&keys)
            .unwrap();
        let now = note.created_at.as_secs();
        assert!(matches!(
            ingest::ingest(&mut store, &note.as_json(), None, now),
            Ok(ingest::Ingested::Stored(_))
        ));
        // Checkpoint half the data into main.db and leave the rest in the WAL.
        store
            .conn
            .execute_batch("PRAGMA wal_checkpoint(PASSIVE);")
            .unwrap();
        let later = EventBuilder::new(nostr::event::Kind::TextNote, format!("{text} again"))
            .finalize(&keys)
            .unwrap();
        ingest::ingest(&mut store, &later.as_json(), None, now).unwrap();
        let peer = nostr::key::Keys::generate();
        let dm_text = "canary direct message text, also never on disk in the clear";
        let rumor = dm::rumor(&peer.public_key(), &keys.public_key(), dm_text, now).unwrap();
        let wrap = dm::wrap(&peer, &rumor, &keys.public_key(), 0, now, &mut || 1).unwrap();
        assert!(matches!(
            ingest::ingest(&mut store, &wrap.as_json(), None, now),
            Ok(ingest::Ingested::Message { .. })
        ));

        let needles: Vec<Vec<u8>> = vec![
            text.as_bytes().to_vec(),
            dm_text.as_bytes().to_vec(),
            b"label-canary".to_vec(),
            secret.as_secret_bytes().to_vec(),
            secret.to_secret_hex().into_bytes(),
            secret.to_bech32().unwrap().into_bytes(),
        ];
        let mut files = 0;
        for entry in fs::read_dir(dir.path()).unwrap() {
            let path = entry.unwrap().path();
            let bytes = fs::read(&path).unwrap();
            files += 1;
            for n in &needles {
                assert!(
                    !bytes.windows(n.len()).any(|w| w == n.as_slice()),
                    "{path:?} leaks"
                );
            }
        }
        assert!(files >= 3, "expected vault.json, main.db and its WAL");
        drop(store);
        drop(core);
    }

    #[test]
    fn group_messages_respects_response_text_budget() {
        let dir = tempfile::tempdir().unwrap();
        let mut core = Core::new(dir.path()).unwrap();
        core.create(&SecretString::from("pw"), vault::FLOOR)
            .unwrap();
        let id = core.identity_create(None).unwrap().id;
        let gid = b"budget-group";
        {
            let mut store = core.store().unwrap();
            store.group_past_add(id, gid, "budget", true, 1000).unwrap();
            let payload = "x".repeat(dm::MAX_TEXT);
            for i in 0u64..12 {
                let mut mid = [0u8; 32];
                mid[..8].copy_from_slice(&i.to_be_bytes());
                store
                    .group_message_add(
                        id,
                        &store::GroupMessage {
                            group_id: gid.to_vec(),
                            message_id: mid.to_vec(),
                            sender: vec![1; 32],
                            epoch: 1,
                            kind: 9,
                            tags: Vec::new(),
                            content: payload.clone(),
                            created_at: 100 + i,
                            channel: String::new(),
                            media: Vec::new(),
                        },
                    )
                    .unwrap();
            }
        }

        let (p1, more1) = core.group_messages(id, gid, None, None, 100).unwrap();
        assert!(more1);
        assert_eq!(p1.len(), 8);
        assert!(p1.iter().map(|m| m.content.len()).sum::<usize>() <= social::RESPONSE_TEXT);
        assert_eq!(p1.first().unwrap().created_at, 104);
        assert_eq!(p1.last().unwrap().created_at, 111);

        let cur = p1.first().unwrap().cursor();
        let (p2, more2) = core.group_messages(id, gid, None, Some(&cur), 100).unwrap();
        assert!(!more2);
        assert_eq!(p2.len(), 4);
        assert_eq!(p2.first().unwrap().created_at, 100);
        assert_eq!(p2.last().unwrap().created_at, 103);
    }
}
