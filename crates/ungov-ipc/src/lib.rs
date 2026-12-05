//! IPC message types and a client. No network dependencies.
//!
//! JSON-RPC 2.0 over a Unix socket, one JSON object per line, at most [`MAX_LINE`] bytes
//! (guide 10.6). No result type carries a secret key (INV-3); a passphrase only ever travels
//! from client to daemon, as [`Passphrase`].

pub mod upload;

use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use secrecy::{ExposeSecret, SecretString};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use zeroize::{Zeroize, Zeroizing};

/// Longest line either side accepts, newline excluded.
pub const MAX_LINE: usize = 1 << 20;
/// Largest raw upload chunk per `media.upload_chunk` call (512 KiB → <= 684 KiB base64).
pub const MAX_UPLOAD_CHUNK_BYTES: usize = 512 * 1024;
/// Largest raw export chunk per `media.read_chunk` call (512 KiB → <= 684 KiB base64).
pub const MAX_READ_CHUNK_BYTES: usize = 512 * 1024;
/// Maximum value allowed for `Settings::media_auto_fetch_max_bytes` (8 MiB, §8.3).
pub const MAX_AUTO_FETCH_BYTES: u64 = 8 * 1024 * 1024;
/// Default, minimum, and maximum per-identity encrypted media cache budget in MiB (§8.3).
pub const DEFAULT_MEDIA_CACHE_MAX_MB: u32 = 256;
pub const MIN_MEDIA_CACHE_MAX_MB: u32 = 16;
pub const MAX_MEDIA_CACHE_MAX_MB: u32 = 4096;
/// Allowed `max_dim` range for single-call `media.image` display rendering (§8.2).
pub const MIN_DISPLAY_DIM: u32 = 64;
pub const MAX_DISPLAY_DIM: u32 = 1024;

fn default_media_cache_max_mb() -> u32 {
    DEFAULT_MEDIA_CACHE_MAX_MB
}

fn default_note_kind() -> u16 {
    1
}

/// Error codes: JSON-RPC's own, then the daemon's (-32000 and below).
pub mod code {
    pub const PARSE: i64 = -32700;
    pub const INVALID_REQUEST: i64 = -32600;
    pub const METHOD_NOT_FOUND: i64 = -32601;
    pub const INVALID_PARAMS: i64 = -32602;
    pub const INTERNAL: i64 = -32603;
    pub const LOCKED: i64 = -32001;
    pub const WRONG_PASSPHRASE: i64 = -32002;
    pub const NO_VAULT: i64 = -32003;
    pub const VAULT_EXISTS: i64 = -32004;
    /// Input the daemon refuses (bad URL, unknown identity, ...).
    pub const INVALID: i64 = -32005;
}

/// A request as the daemon reads it. Fields borrow from the line, so `params` (which may hold
/// a passphrase) is parsed once, straight into its typed struct, never into a `Value`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request<'a> {
    pub jsonrpc: &'a str,
    pub id: u64,
    pub method: &'a str,
    #[serde(borrow, default)]
    pub params: Option<&'a RawValue>,
}

// Not derived: `params` may hold a passphrase.
impl std::fmt::Debug for Request<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Request")
            .field("id", &self.id)
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("{message} (code {code})")]
pub struct RpcError {
    pub code: i64,
    pub message: String,
}

impl RpcError {
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// One response line (without the newline). `id` is `None` when the request had none we
/// could read.
pub fn response_line<R: Serialize>(id: Option<u64>, result: Result<R, RpcError>) -> String {
    #[derive(Serialize)]
    struct Out<R> {
        jsonrpc: &'static str,
        id: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        result: Option<R>,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<RpcError>,
    }
    let (result, error) = match result {
        Ok(r) => (Some(r), None),
        Err(e) => (None, Some(e)),
    };
    let out = Out {
        jsonrpc: "2.0",
        id,
        result,
        error,
    };
    serde_json::to_string(&out).unwrap_or_else(|_| {
        format!(
            r#"{{"jsonrpc":"2.0","id":null,"error":{{"code":{},"message":"internal error"}}}}"#,
            code::INTERNAL
        )
    })
}

/// A passphrase in transit. Serialises as a plain string; never printed by `Debug`.
#[derive(Debug)]
pub struct Passphrase(pub SecretString);

impl Serialize for Passphrase {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.0.expose_secret())
    }
}

// shortcut: a JSON string with escapes passes through serde_json's unwiped scratch buffer;
// write a visitor over raw bytes if that matters (our CLI sends no escapes for plain text).
impl<'de> Deserialize<'de> for Passphrase {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        SecretString::deserialize(d).map(Self)
    }
}

// ---- params ----

/// For methods without parameters.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoParams {}

/// `vault.create`, `vault.unlock`, `vault.wipe`.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PassParams {
    pub passphrase: Passphrase,
}

/// `vault.change_passphrase`.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangePassphrase {
    pub old: Passphrase,
    pub new: Passphrase,
}

/// `identity.create`.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityCreate {
    #[serde(default)]
    pub label: Option<String>,
}

/// `identity.export`: NIP-49, encrypted with the vault passphrase, which is checked again.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityExport {
    pub id: i64,
    pub passphrase: Passphrase,
}

/// `identity.delete`: the vault passphrase is checked again before the key is destroyed.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityDelete {
    pub id: i64,
    pub passphrase: Passphrase,
}

/// `identity.import`: a NIP-49 `ncryptsec` and the passphrase it was encrypted with (not
/// necessarily the vault's). Both travel as secrets: never printed by `Debug`.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityImport {
    pub ncryptsec: Passphrase,
    pub passphrase: Passphrase,
    #[serde(default)]
    pub label: Option<String>,
}

/// `relay.list`.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityRef {
    pub identity: i64,
}

/// `relay.add`.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayAdd {
    pub identity: i64,
    pub url: String,
    pub read: bool,
    pub write: bool,
    /// A DM inbox relay (listed in the identity's kind 10050).
    #[serde(default)]
    pub inbox: bool,
}

/// `relay.remove`, `feed.relay` (with paging).
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayRef {
    pub identity: i64,
    pub url: String,
}

/// `profile.get`: `npub`, hex or `nprofile`.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyRef {
    pub pubkey: String,
}

/// `dm.send`: `peer` is `npub`, hex or `nprofile` (its onion hints help find the inbox list).
/// `Debug` leaves the text out (R-10).
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DmSend {
    pub identity: i64,
    pub peer: String,
    #[serde(default)]
    pub text: String,
    /// Staged `upload_id` for a NIP-17 `kind:15` encrypted DM image (`text` must be empty).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachment: Option<String>,
}

impl std::fmt::Debug for DmSend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DmSend")
            .field("identity", &self.identity)
            .field("has_attachment", &self.attachment.is_some())
            .finish_non_exhaustive()
    }
}

/// `dm.list`: one conversation.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DmRef {
    pub identity: i64,
    pub peer: String,
}

/// `profile.set`: kind 0 with optional name, about, and verified onion picture/banner uploads.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileSet {
    pub identity: i64,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub about: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub picture: Option<UploadRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banner: Option<UploadRef>,
}

/// `follow.add|remove`, `mute.add|remove`: `npub`, hex or `nprofile`.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Contact {
    pub identity: i64,
    pub contact: String,
}

/// `feed.page`, and `feed.relay` with `url`.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedPage {
    pub identity: i64,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<u32>,
}

/// `feed.author`: one author's notes held on this device (an npub or nprofile).
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorPage {
    pub identity: i64,
    pub pubkey: String,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<u32>,
}

/// `thread.get`, `event.delete`: an event ID as hex or `note1…`.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventRef {
    pub identity: i64,
    pub id: String,
}

/// `note.publish`.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotePublish {
    pub identity: i64,
    pub content: String,
    #[serde(default)]
    pub reply_to: Option<String>,
    /// Verified public onion image uploads (`<= 4`) attached via NIP-92 `imeta`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<UploadRef>,
}

/// `reaction.set`: like or unlike.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReactionSet {
    pub identity: i64,
    pub target: String,
    pub like: bool,
}

/// `settings.get` result and `settings.set` params: what `config.toml` holds that the UI may
/// change. `settings.set` replaces all fields at once.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub preset: Preset,
    /// Bridge lines, with or without the leading `Bridge`. Empty: connect to Tor directly.
    pub bridges: Vec<String>,
    /// Cached events by others older than this are pruned; one of [`RETENTION_DAYS`].
    /// `None`: keep everything.
    pub retention_days: Option<u32>,
    /// Max declared byte size for UI-view auto-fetch (`0` = click-to-load only, cap 8 MiB).
    #[serde(default)]
    pub media_auto_fetch_max_bytes: u64,
    /// Explicit opt-in to stream sizeless Marmot group media up to `media_auto_fetch_max_bytes`.
    #[serde(default)]
    pub media_auto_fetch_group_stream: bool,
    /// Per-identity encrypted media cache cap in MiB (`16..=4096`, default `256`).
    #[serde(default = "default_media_cache_max_mb")]
    pub media_cache_max_mb: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            preset: Preset::default(),
            bridges: Vec::new(),
            retention_days: None,
            media_auto_fetch_max_bytes: 0,
            media_auto_fetch_group_stream: false,
            media_cache_max_mb: DEFAULT_MEDIA_CACHE_MAX_MB,
        }
    }
}

// Not derived: a censor who learns a bridge line blocks it, so it stays out of logs.
impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settings")
            .field("preset", &self.preset)
            .field("bridges", &self.bridges.len())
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

/// Privacy preset (guide 6.4).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Preset {
    Fast,
    #[default]
    Balanced,
    Paranoid,
}

/// The retention limits `settings.set` accepts, longest first.
pub const RETENTION_DAYS: [u32; 3] = [365, 90, 30];

// ---- results ----

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VaultState {
    None,
    Locked,
    Unlocked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum Network {
    /// No Tor client exists (the daemon is locked).
    Off,
    Bootstrapping {
        percent: u8,
    },
    Ready,
    Offline {
        reason: String,
    },
}

/// `status.get`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub vault: VaultState,
    pub network: Network,
    /// The daemon's locked-memory limit in bytes, only while it is below 64 MiB: past it,
    /// unlocked database memory may reach swap (`ungov-cored`'s `memlock`). Absent from older
    /// daemons, and from replies while the limit is enough.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memlock_low: Option<u64>,
}

/// `identity.list`, `identity.create`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityInfo {
    pub id: i64,
    pub label: Option<String>,
    pub npub: String,
    /// The same short fingerprint as `Author.fingerprint`.
    pub fingerprint: String,
}

/// `relay.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayInfo {
    pub url: String,
    pub read: bool,
    pub write: bool,
    pub inbox: bool,
    /// Health from local records only (no probes). Unix seconds of the last completed sync.
    pub last_synced_at: Option<u64>,
    /// Outgoing events waiting for this relay.
    pub queued: u32,
    /// Refused or given up on in the last 7 days.
    pub failed: u32,
    /// The newest such refusal, in the relay's words: outside text.
    pub last_error: Option<String>,
    /// Failed attempts in a row on this relay (0 after a success).
    pub fail_streak: u32,
    /// An inbox relay whose inbox can't be read now: a refused login (in the relay's words:
    /// outside text) or "unreachable". `None` while it works, or if it isn't an inbox.
    #[serde(default)]
    pub inbox_error: Option<String>,
}

/// `identity.export`. Encrypted, but still key material: `Debug` never prints it (R-10).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exported {
    pub ncryptsec: String,
}

// Wiped when dropped, also when a reply nobody looks at any more is discarded.
impl Drop for Exported {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.ncryptsec);
    }
}

impl std::fmt::Debug for Exported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Exported(..)")
    }
}

/// Who wrote something. Names are not unique: always show the fingerprint with them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Author {
    pub npub: String,
    pub name: Option<String>,
    pub fingerprint: String,
    /// Validated onion-only profile picture metadata from `kind:0`, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub picture: Option<Box<ProfileMediaInfo>>,
}

/// `profile.get`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileInfo {
    pub author: Author,
    pub about: Option<String>,
    /// Validated onion-only profile banner metadata from `kind:0`, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banner: Option<Box<ProfileMediaInfo>>,
}

/// One note with its counts. `*_followed` counts the identity's follows and itself;
/// `*_total_unverified` counts every author meeting the local PoW minimum.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Note {
    pub id: String,
    /// Event kind (`1` = text note, `20` = NIP-68 picture post).
    #[serde(default = "default_note_kind")]
    pub kind: u16,
    pub author: Author,
    pub created_at: u64,
    /// Optional NIP-68 `title` tag (untrusted text).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Optional `content-warning` tag (untrusted text; never auto-fetched).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_warning: Option<String>,
    pub content: String,
    /// Validated public onion media attachments from `event_media`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub media: Vec<MediaAttachmentInfo>,
    pub reply_to: Option<String>,
    pub root: Option<String>,
    pub likes_followed: u32,
    pub likes_total_unverified: u32,
    pub replies_followed: u32,
    pub replies_total_unverified: u32,
    pub liked_by_me: bool,
    /// `content` was cut (notes over 16 KiB).
    pub truncated: bool,
    /// Our own notes: over our write relays. `None` for others' notes, and ours never queued.
    pub delivery: Option<Delivery>,
}

/// `feed.page`, `feed.relay`, `feed.author`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page {
    pub notes: Vec<Note>,
    /// Opaque; pass as `cursor` for the next page. `None` at the end.
    pub next: Option<String>,
}

/// `thread.get`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadView {
    pub root: String,
    pub notes: Vec<Note>,
    /// Later replies were left out to keep the response small.
    pub more: bool,
}

/// `identity.share`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Shared {
    pub nprofile: String,
}

/// `follow.add`: the key, and relay hints from an `nprofile` as candidates to add by hand.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Followed {
    pub npub: String,
    pub hints: Vec<String>,
}

/// `note.publish`, `reaction.set`, `event.delete`, `profile.set`: the new event, if any.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Published {
    pub id: Option<String>,
}

/// One direct message. `Debug` leaves the text out (R-10).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmInfo {
    pub id: String,
    pub from_me: bool,
    pub created_at: u64,
    pub text: String,
    /// `text` was cut (over 16 KiB).
    pub truncated: bool,
    /// Our sent messages: the peer's copy over the peer's inbox relays. `None` for received
    /// messages, and for sent ones from before delivery was tracked.
    pub delivery: Option<Delivery>,
    /// NIP-17 `kind:15` encrypted image metadata (never decryption keys/nonces, INV-3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media: Option<DmMediaInfo>,
}

/// "Queued / sent to n relays" for a sent message (guide 12.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Delivery {
    pub queued: u32,
    pub sent: u32,
    /// Refused, given up on, or cancelled.
    pub failed: u32,
}

/// `dm.conversations`: peers with messages, newest conversation first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Conversations {
    pub conversations: Vec<ConversationInfo>,
    /// More conversations exist than were listed.
    pub more: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationInfo {
    pub peer: Author,
    /// `created_at` of the newest message.
    pub last_at: u64,
}

impl std::fmt::Debug for DmInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DmInfo")
            .field("id", &self.id)
            .field("from_me", &self.from_me)
            .field("created_at", &self.created_at)
            .finish_non_exhaustive()
    }
}

/// `dm.list`: oldest first. NIP-17 has no forward secrecy: a stolen identity key opens
/// every stored message (guide 11.2; the UI must say so).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Conversation {
    pub peer: Author,
    pub messages: Vec<DmInfo>,
    /// Older messages were left out to keep the response small.
    pub more: bool,
}

// ---- groups (phase 6) ----
//
// A group is named by the lowercase hex of its MLS group id; members by `npub`, hex or
// `nprofile`. A channel is its directory id (32 hex characters); none means the default
// channel.

/// `group.members`, `group.leave`, `channel.list`: one of the identity's groups.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupRef {
    pub identity: i64,
    pub group: String,
}

/// A group's history rule (owner, 2026-11-30): what a member's device does with the group's
/// messages once it leaves or is removed. Chosen at creation, never changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HistoryRule {
    /// The member's app deletes them.
    Delete,
    /// The member keeps them, read-only (`group.past`).
    Keep,
}

/// `group.create`: a new group of the identity and `members` (0 to 20). `history` has no
/// default: the creator must choose.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupCreate {
    pub identity: i64,
    /// 1 to 64 bytes, no control characters.
    pub name: String,
    pub history: HistoryRule,
    pub members: Vec<String>,
}

/// `group.invite`, `group.remove`: 1 to 20 members.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupMembers {
    pub identity: i64,
    pub group: String,
    pub members: Vec<String>,
}

/// `group.review`, `group.confirm`, `group.accept`, `group.decline`: an invitation's id
/// (`InviteInfo::id`).
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InviteRef {
    pub identity: i64,
    pub invite: String,
}

/// `group.send`. `Debug` leaves the text out (R-10).
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupSend {
    pub identity: i64,
    pub group: String,
    #[serde(default)]
    pub channel: Option<String>,
    #[serde(default)]
    pub text: String,
    /// Staged `upload_id`s (`<= 4`) from `media.upload_begin` / `media.upload_chunk` on this
    /// IPC connection (encrypted and uploaded via `encrypted-media-v2` inside `ungov-core`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<String>,
}

impl std::fmt::Debug for GroupSend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupSend")
            .field("identity", &self.identity)
            .field("group", &self.group)
            .field("channel", &self.channel)
            .field("attachments", &self.attachments.len())
            .finish_non_exhaustive()
    }
}

/// `group.messages`: a channel's newest messages (default 100, at most 500).
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupPage {
    pub identity: i64,
    pub group: String,
    #[serde(default)]
    pub channel: Option<String>,
    #[serde(default)]
    pub limit: Option<u32>,
    /// `GroupMessages::cursor` of the previous page: older messages than those.
    #[serde(default)]
    pub before: Option<String>,
}

/// `channel.add` (admins only).
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelAdd {
    pub identity: i64,
    pub group: String,
    /// 1 to 64 bytes, no control characters.
    pub name: String,
}

/// `channel.remove` (admins only).
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelRef {
    pub identity: i64,
    pub group: String,
    pub channel: String,
}

/// `channel.rename` (admins only).
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelRename {
    pub identity: i64,
    pub group: String,
    pub channel: String,
    pub name: String,
}

/// `channel.create_private` (admins only): a separate group of the identity and `members`
/// (all in the workspace), listed in the workspace by name and a lock.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelPrivate {
    pub identity: i64,
    pub group: String,
    pub name: String,
    pub members: Vec<String>,
}

/// One of the identity's groups. `name` is chosen by the group's admins: display it as text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupInfo {
    pub id: String,
    pub name: String,
    pub epoch: u64,
    pub members: u32,
    /// The identity is an admin of the group.
    pub admin: bool,
    /// The rule as founded or joined; the one this device applies.
    pub history: HistoryRule,
    /// An admin changed the rule in the group's state since; ignored here, worth a warning.
    pub rule_changed: bool,
    /// This device cannot open the group's stored state: nothing can be read or sent, and
    /// name and members are empty.
    pub broken: bool,
    /// A private channel's own group: the workspace (another listed group) whose directory
    /// links it. Shown under that workspace, not on its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_of: Option<String>,
    /// Onion Blossom servers from `0x800b` (`marmot.group.encrypted-media.v2`), empty if unset.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub media_servers: Vec<String>,
    /// Public metadata of the group's `0x8002` encrypted avatar (never keys/nonces), if set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar: Option<GroupAvatarInfo>,
}

/// `group.review`: an invitation opened locally, not joined. `name` is the admins' choice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupReview {
    pub group: String,
    pub name: String,
    pub inviter: Author,
    pub members: u32,
    /// The rule in the group's state now, which this device applies from joining on.
    pub history: HistoryRule,
    /// `false`: the group carries no rule (another client, or older); `history` is then
    /// keep, which deletes nothing.
    pub rule_set: bool,
}

/// A group the identity left or was removed from under the keep rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PastGroupInfo {
    pub id: String,
    pub name: String,
    /// It left; otherwise it was removed.
    pub voluntary: bool,
    pub ended_at: u64,
    pub messages: u64,
}

/// `group.past`: newest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PastGroups {
    pub groups: Vec<PastGroupInfo>,
}

/// `group.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Groups {
    pub groups: Vec<GroupInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMember {
    pub author: Author,
    pub admin: bool,
}

/// `group.members`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Members {
    pub members: Vec<GroupMember>,
}

/// An invitation waiting for an answer. The group's name is only known after joining.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteInfo {
    pub id: String,
    pub inviter: Author,
    pub received_at: u64,
    /// Opened with `group.review` (joined locally, not yet confirmed).
    pub reviewed: bool,
}

/// `group.invite`: `queued` when the group was settling a change, so MDK makes the invite
/// once it is stable; it can still be refused then (a welcome too large for relays).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invited {
    pub queued: bool,
}

/// `group.invites`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invites {
    pub invites: Vec<InviteInfo>,
    /// Invitations held back by the per-identity caps; they come back once one of `invites`
    /// is accepted or declined.
    #[serde(default)]
    pub held: u32,
}

/// `group.create`, `group.accept`; `channel` for `channel.add` and `channel.create_private`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupCreated {
    pub group: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
}

/// One chat message of a group. `Debug` leaves the text out (R-10).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMessageInfo {
    pub id: String,
    pub sender: Author,
    pub from_me: bool,
    pub created_at: u64,
    pub text: String,
    /// Ours: the kind 445 over the group's relays. `None` for received messages, and for
    /// ours while MDK holds the send back (the group is settling a change).
    pub delivery: Option<Delivery>,
    /// Marmot `encrypted-media-v2` attachments (metadata only; never keys/nonces, INV-3).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub media: Vec<GroupMediaInfo>,
}

impl std::fmt::Debug for GroupMessageInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupMessageInfo")
            .field("id", &self.id)
            .field("from_me", &self.from_me)
            .field("created_at", &self.created_at)
            .field("delivery", &self.delivery)
            .finish_non_exhaustive()
    }
}

/// `group.messages`: oldest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMessages {
    pub messages: Vec<GroupMessageInfo>,
    /// Older messages were left out.
    pub more: bool,
    /// With `more`: `GroupPage::before` for the next older page.
    pub cursor: Option<String>,
}

/// A channel of a workspace. A private one is a separate group: `group` names it, and
/// `joined` says whether the identity holds it; a public channel is always joined.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelInfo {
    pub id: String,
    pub name: String,
    pub private: bool,
    pub joined: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
}

/// `channel.list`: the default channel is implicit and not listed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Channels {
    pub channels: Vec<ChannelInfo>,
}

// ---- communities (phase 7) ----
//
// Communities are public (NIP-72 + NIP-22 + NIP-56). A community is named by its canonical
// coordinate `"34550:<64-lowercase-hex>:<d>"` or a NIP-19 `naddr1…` (onion relay hints in an
// `naddr` are used only for explicit `community.fetch` Oneshot reads, never promoted to
// standing relays).

/// Client-side moderation view for a community (guide 11.4). Never deletes stored events.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModerationView {
    #[default]
    AllExceptHidden,
    ApprovedOnly,
    Everything,
}

/// Vote direction on a community post or reply.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Vote {
    Up,
    Down,
    #[default]
    None,
}

/// NIP-56 report type string for `community.report`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportReason {
    Nudity,
    Malware,
    Profanity,
    Illegal,
    Spam,
    Impersonation,
    #[default]
    Other,
}

/// `community.get`, `community.join`, `community.leave`, `community.fetch`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommunityRef {
    pub identity: i64,
    /// `"34550:<hex>:<d>"` or `naddr1…`.
    pub community: String,
}

/// `community.create`: publish (or update) a kind-34550 community definition and track it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommunityCreate {
    pub identity: i64,
    pub d: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    /// Additional moderator keys (`npub`, hex or `nprofile`); the creator is always included.
    #[serde(default)]
    pub moderators: Vec<String>,
    /// Preferred onion relay URLs (`ws://….onion[:port]`). Clearnet URLs are refused.
    #[serde(default)]
    pub relays: Vec<String>,
}

/// `community.posts`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommunityPosts {
    pub identity: i64,
    pub community: String,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<u32>,
}

/// `community.thread`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommunityThreadRef {
    pub identity: i64,
    pub community: String,
    pub post_id: String,
}

/// `community.post`: kind-1111 top-level post (`reply_to = None`) or nested reply.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommunityPostPublish {
    pub identity: i64,
    pub community: String,
    pub content: String,
    #[serde(default)]
    pub reply_to: Option<String>,
    /// Verified public onion image uploads (`<= 4`) attached via NIP-92 `imeta`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<UploadRef>,
}

/// `community.vote`: cast, change, or withdraw a `+` / `-` vote on a community post or reply.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommunityVote {
    pub identity: i64,
    pub target: String,
    pub vote: Vote,
}

/// `community.approve`: publish a kind-4550 moderator approval for a post or reply.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommunityApprove {
    pub identity: i64,
    pub community: String,
    pub post_id: String,
}

/// `community.report`: publish a kind-1984 NIP-56 report (moderator hide signal).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommunityReport {
    pub identity: i64,
    pub community: String,
    pub post_id: String,
    #[serde(default)]
    pub reason: Option<ReportReason>,
    #[serde(default)]
    pub note: Option<String>,
}

/// `community.view_set`: local moderation view for one community (never deletes events).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommunityViewSet {
    pub identity: i64,
    pub community: String,
    pub view: ModerationView,
}

/// `community.moderator_set`: locally add (`Some(true)`), remove (`Some(false)`), or reset
/// (`None`) a trusted moderator override.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommunityModeratorSet {
    pub identity: i64,
    pub community: String,
    /// `npub`, hex or `nprofile`.
    pub moderator: String,
    #[serde(default)]
    pub trust: Option<bool>,
}

/// `community.discover`: fetch recent kind-34550 definitions on Oneshot from one of the
/// identity's relays or all of its read relays.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommunityDiscover {
    pub identity: i64,
    #[serde(default)]
    pub relay: Option<String>,
}

/// Compact summary of one community in `community.list` (keeps list responses bounded).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommunityInfo {
    /// Canonical coordinate `"34550:<hex>:<d>"`.
    pub id: String,
    /// Shareable NIP-19 `naddr1…` with onion relay hints.
    pub naddr: String,
    pub d: String,
    pub owner: Author,
    pub name: String,
    pub description: String,
    pub relays: Vec<String>,
    /// Number of effective local trusted moderators.
    pub moderator_count: u32,
    pub view: ModerationView,
    pub joined: bool,
    pub updated_at: u64,
}

/// `community.list`: joined communities first, then newest updated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Communities {
    pub communities: Vec<CommunityInfo>,
    /// Additional known communities were omitted to keep the response bounded.
    pub more: bool,
}

/// `community.get`: one community with its full definition and local trusted moderator lists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommunityDetail {
    pub info: CommunityInfo,
    pub definition_moderators: Vec<Author>,
    pub trusted_moderators: Vec<Author>,
}

/// `community.create`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommunityCreated {
    /// Canonical coordinate `"34550:<hex>:<d>"`.
    pub id: String,
    /// Shareable `naddr1…`.
    pub naddr: String,
    /// Event ID of the published kind-34550 definition.
    pub event_id: String,
}

/// One community post or nested reply, enriched with local vote tallies and moderation flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommunityPost {
    pub id: String,
    pub community: String,
    pub author: Author,
    pub created_at: u64,
    pub content: String,
    pub truncated: bool,
    pub parent_id: Option<String>,
    pub depth: u32,
    /// Net vote score from followed authors (and self).
    pub score_followed: i64,
    /// Net vote score from all non-muted authors meeting the local PoW floor.
    pub score_total_unverified: i64,
    pub upvotes_total_unverified: u32,
    pub downvotes_total_unverified: u32,
    pub my_vote: Vote,
    pub replies_total_unverified: u32,
    /// Approved (kind 4550) by at least one effective trusted moderator.
    pub approved: bool,
    /// Reported (kind 1984) by at least one effective trusted moderator.
    pub reported: bool,
    /// Our own posts: over our write relays. `None` for others' posts.
    pub delivery: Option<Delivery>,
    /// Validated public onion media attachments from `event_media`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub media: Vec<MediaAttachmentInfo>,
    /// Optional `content-warning` tag (untrusted text; its images never auto-fetch).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_warning: Option<String>,
}

/// `community.posts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommunityPage {
    pub posts: Vec<CommunityPost>,
    pub next: Option<String>,
}

/// `community.thread`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommunityThread {
    pub community: String,
    pub root: String,
    pub posts: Vec<CommunityPost>,
    pub more: bool,
}

// ---- media (phase 8, docs/MEDIA_DESIGN.md §8.2 & §8.3) ----

/// Blossom upload auth policy per configured server (`ephemeral` default, INV-6).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BlossomAuthMode {
    #[default]
    Ephemeral,
    Identity,
}

/// Target purpose for `media.upload_commit` (controls max dimension & compression).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UploadPurpose {
    #[default]
    Post,
    Avatar,
    Banner,
}

/// Whether `media.fetch` was explicitly clicked or triggered by UI-view auto-fetch (INV-4).
/// Required on the wire: a caller that leaves it out is refused rather than given a click.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaFetchMode {
    Explicit,
    Auto,
}

/// Scoped cache key in `<data_dir>/media/<id>.db` — never an arbitrary URL or unscoped hash.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum MediaScope {
    Public { sha256: String },
    Group { group: String, sha256: String },
    GroupAvatar { group: String, sha256: String },
    Dm { dm_id: String, sha256: String },
}

/// Local reference for `media.fetch` — never an arbitrary client-supplied URL (§8.2).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum MediaFetchTarget {
    EventAttachment {
        event_id: String,
        ord: u32,
    },
    ProfilePicture {
        pubkey: String,
    },
    ProfileBanner {
        pubkey: String,
    },
    GroupAttachment {
        group: String,
        message_id: String,
        ord: u32,
    },
    GroupAvatar {
        group: String,
    },
    DmAttachment {
        rumor_id: String,
    },
}

/// Reference to a blob previously uploaded by the active identity (`media_upload` verified).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UploadRef {
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alt: Option<String>,
}

/// `media.server_add`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaServerAdd {
    pub identity: i64,
    pub url: String,
    #[serde(default)]
    pub auth_mode: BlossomAuthMode,
}

/// `media.server_remove`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaServerRemove {
    pub identity: i64,
    pub url: String,
}

/// `media.upload_begin`: allocate a connection-scoped staged upload session.
/// `Debug` omits `filename` (R-10, `docs/MEDIA_DESIGN.md` §2).
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaUploadBegin {
    pub identity: i64,
    /// A name the user typed on purpose for a group attachment; `None` (the default) sends
    /// `image.<ext>`. Never fill it from a local path or file chooser: names like
    /// `IMG_20261201_143022.jpg` leak what the metadata stripping removes (DECISIONS 2026-12-03).
    #[serde(default)]
    pub filename: Option<String>,
}

impl std::fmt::Debug for MediaUploadBegin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaUploadBegin")
            .field("identity", &self.identity)
            .field("has_filename", &self.filename.is_some())
            .finish()
    }
}

/// `media.upload_chunk`: append one base64-encoded chunk (`<= 512 KiB` raw). `Debug` omits data
/// and `Drop` zeroizes the base64 payload (INV-3, R-10).
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaUploadChunk {
    pub upload_id: String,
    pub seq: u32,
    pub data_b64: String,
}

impl Drop for MediaUploadChunk {
    fn drop(&mut self) {
        self.data_b64.zeroize();
    }
}

impl std::fmt::Debug for MediaUploadChunk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaUploadChunk")
            .field("upload_id", &self.upload_id)
            .field("seq", &self.seq)
            .field("data_b64_len", &self.data_b64.len())
            .finish()
    }
}

/// `media.upload_abort`: discard a staged upload session owned by this IPC connection.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaUploadAbort {
    pub upload_id: String,
}

/// `media.upload_commit`: sanitize, strip metadata, re-encode, and upload a staged public image.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaUploadCommit {
    pub identity: i64,
    pub upload_id: String,
    #[serde(default)]
    pub purpose: UploadPurpose,
}

/// `picture.publish`: publish a NIP-68 (`kind:20`) picture post.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PicturePublish {
    pub identity: i64,
    pub title: String,
    #[serde(default)]
    pub content: String,
    pub images: Vec<UploadRef>,
    #[serde(default)]
    pub content_warning: Option<String>,
}

/// `media.fetch`: download, verify, decrypt (if private), and cache one local media target.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaFetch {
    pub identity: i64,
    pub target: MediaFetchTarget,
    pub mode: MediaFetchMode,
}

/// `media.image`: single-call display render (`<= 600 KiB` raw, `max_dim` in `64..=1024`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaImageReq {
    pub identity: i64,
    pub scope: MediaScope,
    pub max_dim: u32,
}

/// `media.read_chunk`: chunked full-resolution export of a verified cached blob (`<= 512 KiB`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaReadChunk {
    pub identity: i64,
    pub scope: MediaScope,
    pub offset: u64,
    pub len: u32,
}

/// `media.delete`: remove a public blob from local cache and uploaded Blossom servers.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaDelete {
    pub identity: i64,
    pub sha256: String,
}

/// `group.media_servers_set`: admin-only update of a group's `0x800b` onion Blossom servers.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupMediaServersSet {
    pub identity: i64,
    pub group: String,
    pub servers: Vec<String>,
}

/// `group.avatar_set`: admin-only set (`Some(upload_id)`) or clear (`None`) of `0x8002` avatar.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupAvatarSet {
    pub identity: i64,
    pub group: String,
    #[serde(default)]
    pub upload_id: Option<String>,
}

/// One configured onion Blossom server (`media.server_list`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaServerInfo {
    pub url: String,
    pub auth_mode: BlossomAuthMode,
}

/// `media.upload_begin` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaUploadStarted {
    pub upload_id: String,
}

/// `media.upload_chunk` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaUploadAck {
    pub received: u64,
}

/// Per-server non-fatal failure detail on multi-server upload/delete.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaServerError {
    pub server: String,
    pub reason: String,
}

/// `media.upload_commit` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaUploaded {
    pub upload_ref: UploadRef,
    pub sha256: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallbacks: Vec<String>,
    pub mime: String,
    pub size: u64,
    pub width: u32,
    pub height: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed_servers: Vec<MediaServerError>,
}

/// `media.fetch` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaFetched {
    pub scope: MediaScope,
    pub plaintext_sha256: String,
    pub mime: String,
    pub size: u64,
    pub width: u32,
    pub height: u32,
    /// True when already present in `<data_dir>/media/<id>.db` (zero network traffic).
    pub cached: bool,
}

/// `media.image` result: daemon-re-encoded PNG/JPEG guaranteed `<= 600 KiB` raw. `Debug` omits data.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaImage {
    pub mime: String,
    pub width: u32,
    pub height: u32,
    pub data_b64: String,
}

impl std::fmt::Debug for MediaImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaImage")
            .field("mime", &self.mime)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("data_b64_len", &self.data_b64.len())
            .finish()
    }
}

/// `media.read_chunk` result. `Debug` omits data.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaChunk {
    pub total_size: u64,
    pub offset: u64,
    pub mime: String,
    pub plaintext_sha256: String,
    pub eof: bool,
    pub data_b64: String,
}

impl std::fmt::Debug for MediaChunk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaChunk")
            .field("total_size", &self.total_size)
            .field("offset", &self.offset)
            .field("mime", &self.mime)
            .field("plaintext_sha256", &self.plaintext_sha256)
            .field("eof", &self.eof)
            .field("data_b64_len", &self.data_b64.len())
            .finish()
    }
}

/// `media.delete` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaDeleted {
    pub removed_servers: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed_servers: Vec<MediaServerError>,
}

/// `media.cache_stats` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaCacheStatsInfo {
    pub entries: u64,
    pub bytes: u64,
    pub max_mb: u32,
}

/// `media.cache_clear` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaCacheCleared {
    pub removed: u64,
}

/// `group.media_servers_set` / `group.avatar_set` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupUpdateResult {
    /// True if MDK held the commit back while the group settles an earlier change.
    pub queued: bool,
}

/// Validated onion-only profile picture or banner metadata (`kind:0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileMediaInfo {
    pub url: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dim: Option<[u32; 2]>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallbacks: Vec<String>,
    #[serde(default)]
    pub cached: bool,
}

/// Validated public onion media attachment (`kind:20`, `kind:1`, `kind:1111`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaAttachmentInfo {
    pub ord: u32,
    pub url: String,
    pub sha256: String,
    pub mime: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dim: Option<[u32; 2]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alt: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallbacks: Vec<String>,
    #[serde(default)]
    pub cached: bool,
}

/// Public metadata of a group's `0x8002` encrypted Blossom avatar (never keys/nonces, INV-3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupAvatarInfo {
    pub image_hash: String,
    pub mime: String,
    #[serde(default)]
    pub cached: bool,
}

/// Marmot `encrypted-media-v2` attachment metadata (never keys/nonces, INV-3; `Debug` omits filename).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMediaInfo {
    pub ord: u32,
    pub locators: Vec<String>,
    pub ciphertext_sha256: String,
    pub plaintext_sha256: String,
    pub mime: String,
    pub filename: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dim: Option<[u32; 2]>,
    #[serde(default)]
    pub cached: bool,
}

impl std::fmt::Debug for GroupMediaInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupMediaInfo")
            .field("ord", &self.ord)
            .field("ciphertext_sha256", &self.ciphertext_sha256)
            .field("mime", &self.mime)
            .field("dim", &self.dim)
            .field("cached", &self.cached)
            .finish_non_exhaustive()
    }
}

/// NIP-17 `kind:15` encrypted DM image metadata (never decryption keys/nonces, INV-3).
/// `Debug` omits onion URLs and `plaintext_sha256` (R-10).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmMediaInfo {
    pub url: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallbacks: Vec<String>,
    pub ciphertext_sha256: String,
    pub plaintext_sha256: String,
    pub mime: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dim: Option<[u32; 2]>,
    #[serde(default)]
    pub cached: bool,
}

impl std::fmt::Debug for DmMediaInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DmMediaInfo")
            .field("ciphertext_sha256", &self.ciphertext_sha256)
            .field("mime", &self.mime)
            .field("size", &self.size)
            .field("dim", &self.dim)
            .field("cached", &self.cached)
            .finish_non_exhaustive()
    }
}

// ---- client ----

/// `$XDG_RUNTIME_DIR/ungov/core.sock`; `None` without `XDG_RUNTIME_DIR` (no `/tmp` fallback,
/// where another user could squat the path).
pub fn default_socket() -> Option<PathBuf> {
    let dir = std::env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty())?;
    Some(PathBuf::from(dir).join("ungov/core.sock"))
}

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("cannot reach the daemon: {0}")]
    Io(#[from] io::Error),
    #[error("{0}")]
    Rpc(#[from] RpcError),
    #[error("bad response from the daemon: {0}")]
    Protocol(String),
}

/// What a `status.subscribe` connection carries after its reply (guide 10.6). Changes are
/// coalesced: at most one of each per second.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notification {
    /// `status.changed`: the vault or network state is now this.
    Status(Status),
    /// `data.changed`: something in the database changed; reload what is shown.
    Data,
}

/// Blocking client; one request at a time.
pub struct Client {
    reader: BufReader<UnixStream>,
    writer: UnixStream,
    next_id: u64,
}

impl Client {
    pub fn connect(path: &Path) -> io::Result<Self> {
        let writer = UnixStream::connect(path)?;
        Ok(Self {
            reader: BufReader::new(writer.try_clone()?),
            writer,
            next_id: 0,
        })
    }

    pub fn call<P: Serialize, R: DeserializeOwned>(
        &mut self,
        method: &str,
        params: &P,
    ) -> Result<R, ClientError> {
        #[derive(Serialize)]
        struct Out<'a, P> {
            jsonrpc: &'static str,
            id: u64,
            method: &'a str,
            params: &'a P,
        }
        #[derive(Deserialize)]
        struct In {
            id: Option<u64>,
            result: Option<Box<RawValue>>,
            error: Option<RpcError>,
        }
        self.next_id += 1;
        // Sized up front so a passphrase is not left behind in a freed smaller buffer.
        let mut buf = Zeroizing::new(Vec::with_capacity(4096));
        let out = Out {
            jsonrpc: "2.0",
            id: self.next_id,
            method,
            params,
        };
        serde_json::to_writer(&mut *buf, &out).map_err(|e| ClientError::Protocol(e.to_string()))?;
        buf.push(b'\n');
        self.writer.write_all(&buf)?;

        let line = self.line()?;
        let resp: In =
            serde_json::from_slice(&line).map_err(|e| ClientError::Protocol(e.to_string()))?;
        // The id first: a late answer to an earlier call (error or not) is never this one's.
        // Errors about a line the daemon could not read carry no id.
        if resp.id.is_some_and(|id| id != self.next_id)
            || (resp.id.is_none() && resp.error.is_none())
        {
            return Err(ClientError::Protocol("response id does not match".into()));
        }
        if let Some(e) = resp.error {
            return Err(e.into());
        }
        let raw = resp.result.as_deref().map_or("null", RawValue::get);
        serde_json::from_str(raw).map_err(|e| ClientError::Protocol(e.to_string()))
    }

    /// A call that waits longer than `t` for its answer fails with an I/O error; the
    /// connection must then be dropped, as the late answer would be read as the next one's.
    /// `None`: wait for ever.
    pub fn set_read_timeout(&self, t: Option<std::time::Duration>) -> io::Result<()> {
        // One socket under both halves: the option holds for the reader too.
        self.writer.set_read_timeout(t)
    }

    /// Another handle on the socket, so a reader blocked in [`Client::next_notification`]
    /// can be woken (`shutdown`) from elsewhere.
    pub fn try_clone_socket(&self) -> io::Result<UnixStream> {
        self.writer.try_clone()
    }

    /// Turn this connection into a notification stream; returns the status as of now.
    /// Afterwards use only [`Client::next_notification`].
    pub fn subscribe(&mut self) -> Result<Status, ClientError> {
        self.call("status.subscribe", &NoParams {})
    }

    /// Block until the next notification. Unknown ones are skipped.
    pub fn next_notification(&mut self) -> Result<Notification, ClientError> {
        #[derive(Deserialize)]
        struct In {
            method: String,
            #[serde(default)]
            params: Option<Box<RawValue>>,
        }
        loop {
            let line = self.line()?;
            let n: In =
                serde_json::from_slice(&line).map_err(|e| ClientError::Protocol(e.to_string()))?;
            match n.method.as_str() {
                "data.changed" => return Ok(Notification::Data),
                "status.changed" => {
                    let raw = n.params.as_deref().map_or("null", RawValue::get);
                    let s = serde_json::from_str(raw)
                        .map_err(|e| ClientError::Protocol(e.to_string()))?;
                    return Ok(Notification::Status(s));
                }
                _ => {}
            }
        }
    }

    /// One line from the daemon, at most [`MAX_LINE`] bytes.
    fn line(&mut self) -> Result<Vec<u8>, ClientError> {
        let mut line = Vec::new();
        (&mut self.reader)
            .take(MAX_LINE as u64 + 1)
            .read_until(b'\n', &mut line)?;
        if line.last() != Some(&b'\n') {
            return Err(ClientError::Protocol(if line.is_empty() {
                "connection closed".into()
            } else {
                "response too long or cut off".into()
            }));
        }
        Ok(line)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dm_debug_never_shows_the_text() {
        let send = DmSend {
            identity: 1,
            peer: "npub1x".into(),
            text: "secret words".into(),
            attachment: None,
        };
        let info = DmInfo {
            id: "ab".into(),
            from_me: true,
            created_at: 1,
            text: "secret words".into(),
            truncated: false,
            delivery: None,
            media: None,
        };
        assert!(!format!("{send:?}{info:?}").contains("secret"));
    }

    #[test]
    fn import_debug_never_shows_the_key_or_passphrase() {
        let p: IdentityImport = serde_json::from_str(
            r#"{"ncryptsec":"ncryptsec1secretkey","passphrase":"hunter2","label":"x"}"#,
        )
        .unwrap();
        let shown = format!("{p:?}");
        assert!(
            !shown.contains("ncryptsec1") && !shown.contains("hunter2"),
            "{shown}"
        );
    }
    use serde_json::{Value, json};

    fn author() -> Author {
        Author {
            npub: "npub1".into(),
            name: Some("n".into()),
            fingerprint: "abcd ef01".into(),
            picture: None,
        }
    }

    fn note() -> Note {
        Note {
            id: "i".into(),
            kind: 1,
            author: author(),
            created_at: 1,
            title: None,
            content_warning: None,
            content: "c".into(),
            media: Vec::new(),
            reply_to: Some("p".into()),
            root: Some("r".into()),
            likes_followed: 1,
            likes_total_unverified: 1,
            replies_followed: 1,
            replies_total_unverified: 1,
            liked_by_me: true,
            truncated: false,
            delivery: None,
        }
    }

    /// Phase 3 acceptance: no response type contains a secret-key field.
    #[test]
    fn no_result_type_has_a_secret_field() {
        let samples = [
            json!(Status {
                vault: VaultState::Unlocked,
                network: Network::Off,
                memlock_low: None,
            }),
            json!(Network::Bootstrapping { percent: 5 }),
            json!(Network::Ready),
            json!(Network::Offline { reason: "x".into() }),
            json!(IdentityInfo {
                id: 1,
                label: Some("a".into()),
                npub: "npub1".into(),
                fingerprint: "abcd 0123".into()
            }),
            json!(RelayInfo {
                url: "ws://x.onion".into(),
                read: true,
                write: true,
                inbox: false,
                last_synced_at: Some(1),
                queued: 1,
                failed: 1,
                last_error: Some("blocked: x".into()),
                fail_streak: 0,
                inbox_error: Some("login refused: x".into())
            }),
            json!(Exported {
                ncryptsec: "ncryptsec1".into()
            }),
            json!(RpcError::new(1, "m")),
            json!(ProfileInfo {
                author: author(),
                about: Some("a".into()),
                banner: None,
            }),
            json!(Page {
                notes: vec![note()],
                next: Some("c".into())
            }),
            json!(ThreadView {
                root: "r".into(),
                notes: vec![note()],
                more: false
            }),
            json!(Shared {
                nprofile: "nprofile1".into()
            }),
            json!(Followed {
                npub: "npub1".into(),
                hints: vec!["ws://x.onion".into()]
            }),
            json!(Published {
                id: Some("i".into())
            }),
            json!(Conversations {
                conversations: vec![ConversationInfo {
                    peer: author(),
                    last_at: 1
                }],
                more: false
            }),
            json!(Delivery {
                queued: 1,
                sent: 2,
                failed: 0
            }),
        ];
        fn keys(v: &Value, out: &mut Vec<String>) {
            match v {
                Value::Object(m) => {
                    for (k, v) in m {
                        out.push(k.to_lowercase());
                        keys(v, out);
                    }
                }
                Value::Array(a) => a.iter().for_each(|v| keys(v, out)),
                _ => {}
            }
        }
        let mut all = Vec::new();
        samples.iter().for_each(|s| keys(s, &mut all));
        assert!(all.contains(&"npub".to_string()), "walker sees fields");
        for k in all {
            for bad in ["secret", "seckey", "nsec", "private", "passphrase"] {
                assert!(!k.contains(bad), "result field {k:?}");
            }
            assert_ne!(k, "sk");
        }
    }

    #[test]
    fn passphrase_is_redacted_and_round_trips() {
        let p = PassParams {
            passphrase: Passphrase(SecretString::from("hunter2")),
        };
        assert!(!format!("{p:?}").contains("hunter2"));
        let line = serde_json::to_string(&p).unwrap();
        let back: PassParams = serde_json::from_str(&line).unwrap();
        assert_eq!(back.passphrase.0.expose_secret(), "hunter2");
    }

    #[test]
    fn request_borrows_params_and_refuses_extra_fields() {
        let line =
            r#"{"jsonrpc":"2.0","id":7,"method":"vault.unlock","params":{"passphrase":"p"}}"#;
        let r: Request = serde_json::from_str(line).unwrap();
        assert!(!format!("{r:?}").contains("passphrase"));
        assert_eq!((r.id, r.method), (7, "vault.unlock"));
        let p: PassParams = serde_json::from_str(r.params.unwrap().get()).unwrap();
        assert_eq!(p.passphrase.0.expose_secret(), "p");
        assert!(
            serde_json::from_str::<Request>(r#"{"jsonrpc":"2.0","id":1,"method":"a","x":1}"#)
                .is_err()
        );
        assert!(serde_json::from_str::<IdentityCreate>(r#"{"lable":"x"}"#).is_err());
    }

    #[test]
    fn notifications_and_read_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut w = s;
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            assert!(line.contains("status.subscribe"));
            let status = Status {
                vault: VaultState::Locked,
                network: Network::Off,
                memlock_low: None,
            };
            let lines = [
                response_line(Some(1), Ok(status)),
                r#"{"jsonrpc":"2.0","method":"later.thing","params":{}}"#.into(),
                r#"{"jsonrpc":"2.0","method":"data.changed"}"#.into(),
                r#"{"jsonrpc":"2.0","method":"status.changed","params":{"vault":"unlocked","network":{"state":"ready"}}}"#.into(),
            ];
            for l in lines {
                w.write_all(format!("{l}\n").as_bytes()).unwrap();
            }
            // Then silence, until the client gives up.
            let _ = r.read_line(&mut line);
        });
        let mut c = Client::connect(&path).unwrap();
        assert_eq!(c.subscribe().unwrap().vault, VaultState::Locked);
        assert_eq!(c.next_notification().unwrap(), Notification::Data);
        assert_eq!(
            c.next_notification().unwrap(),
            // A daemon from before `memlock_low` sends no such field.
            Notification::Status(Status {
                vault: VaultState::Unlocked,
                network: Network::Ready,
                memlock_low: None,
            })
        );
        c.set_read_timeout(Some(std::time::Duration::from_millis(100)))
            .unwrap();
        assert!(matches!(c.next_notification(), Err(ClientError::Io(_))));
        drop(c);
        server.join().unwrap();
    }

    #[test]
    fn client_reads_result_and_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut w = s;
            for reply in [
                response_line(
                    Some(1),
                    Ok(Exported {
                        ncryptsec: "n".into(),
                    }),
                ),
                response_line::<()>(Some(2), Err(RpcError::new(code::LOCKED, "locked"))),
            ] {
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                w.write_all(reply.as_bytes()).unwrap();
                w.write_all(b"\n").unwrap();
            }
        });
        let mut c = Client::connect(&path).unwrap();
        let e: Exported = c.call("identity.export", &NoParams {}).unwrap();
        assert_eq!(e.ncryptsec, "n");
        let err = c.call::<_, ()>("identity.list", &NoParams {}).unwrap_err();
        assert!(matches!(
            err,
            ClientError::Rpc(RpcError {
                code: code::LOCKED,
                ..
            })
        ));
        server.join().unwrap();
    }

    #[test]
    fn group_types_refuse_extra_fields_and_hide_text() {
        let send: GroupSend = serde_json::from_str(
            r#"{"identity":1,"group":"ab","channel":"cd","text":"secret words"}"#,
        )
        .unwrap();
        assert_eq!(send.channel.as_deref(), Some("cd"));
        assert!(!format!("{send:?}").contains("secret"));
        let page: GroupPage = serde_json::from_str(r#"{"identity":1,"group":"ab"}"#).unwrap();
        assert_eq!((page.channel, page.limit), (None, None));
        for bad in [
            r#"{"identity":1,"group":"ab","text":"x","extra":1}"#,
            r#"{"identity":1,"text":"x"}"#,
        ] {
            assert!(serde_json::from_str::<GroupSend>(bad).is_err(), "{bad}");
        }
        assert!(
            serde_json::from_str::<GroupCreate>(
                r#"{"identity":1,"name":"g","history":"keep","members":[],"x":0}"#
            )
            .is_err()
        );
        // The history rule has no default, and only the two rules parse.
        for bad in [
            r#"{"identity":1,"name":"g","members":[]}"#,
            r#"{"identity":1,"name":"g","history":"maybe","members":[]}"#,
        ] {
            assert!(serde_json::from_str::<GroupCreate>(bad).is_err(), "{bad}");
        }
        let create: GroupCreate =
            serde_json::from_str(r#"{"identity":1,"name":"g","history":"delete","members":[]}"#)
                .unwrap();
        assert_eq!(create.history, HistoryRule::Delete);
        let m = GroupMessageInfo {
            id: "00".into(),
            sender: Author {
                npub: "npub1x".into(),
                name: None,
                fingerprint: "f".into(),
                picture: None,
            },
            from_me: true,
            created_at: 5,
            text: "secret words".into(),
            delivery: None,
            media: Vec::new(),
        };
        assert!(!format!("{m:?}").contains("secret"));
        let page = GroupMessages {
            messages: vec![m],
            more: true,
            cursor: Some("5.0.00".into()),
        };
        let back: GroupMessages =
            serde_json::from_str(&serde_json::to_string(&page).unwrap()).unwrap();
        assert_eq!(back, page);
        let c = ChannelInfo {
            id: "a".repeat(32),
            name: "design".into(),
            private: false,
            joined: false,
            group: None,
        };
        assert!(!serde_json::to_string(&c).unwrap().contains("group"));
    }

    #[test]
    fn relay_info_from_an_older_daemon_still_parses() {
        let old = r#"{"url":"ws://x.onion","read":true,"write":true,"inbox":true,"last_synced_at":null,"queued":0,"failed":0,"last_error":null,"fail_streak":0}"#;
        let r: RelayInfo = serde_json::from_str(old).unwrap();
        assert!(r.inbox_error.is_none());
    }

    #[test]
    fn community_types_roundtrip_and_refuse_extra_fields() {
        let create: CommunityCreate =
            serde_json::from_str(r#"{"identity":1,"d":"rust","name":"Rust"}"#).unwrap();
        assert_eq!(create.description, None);
        assert!(create.moderators.is_empty());
        assert!(create.relays.is_empty());
        assert!(
            serde_json::from_str::<CommunityCreate>(
                r#"{"identity":1,"d":"rust","name":"Rust","extra":1}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<CommunityRef>(r#"{"identity":1,"community":"x","extra":1}"#)
                .is_err()
        );
        assert!(
            serde_json::from_str::<CommunityVote>(r#"{"identity":1,"target":"aa","vote":"maybe"}"#)
                .is_err()
        );
        let vote: CommunityVote =
            serde_json::from_str(r#"{"identity":1,"target":"aa","vote":"down"}"#).unwrap();
        assert_eq!(vote.vote, Vote::Down);
        let view: CommunityViewSet = serde_json::from_str(
            r#"{"identity":1,"community":"34550:aa:rust","view":"approved_only"}"#,
        )
        .unwrap();
        assert_eq!(view.view, ModerationView::ApprovedOnly);
        let rep: CommunityReport = serde_json::from_str(
            r#"{"identity":1,"community":"34550:aa:rust","post_id":"bb","reason":"spam"}"#,
        )
        .unwrap();
        assert_eq!(rep.reason, Some(ReportReason::Spam));
        assert_eq!(rep.note, None);
        let mod_set: CommunityModeratorSet = serde_json::from_str(
            r#"{"identity":1,"community":"34550:aa:rust","moderator":"npub1x"}"#,
        )
        .unwrap();
        assert_eq!(mod_set.trust, None);
        let author = Author {
            npub: "npub1x".into(),
            name: Some("Alice".into()),
            fingerprint: "dead beef".into(),
            picture: None,
        };
        let info = CommunityInfo {
            id: format!("34550:{}:rust", "a".repeat(64)),
            naddr: "naddr1x".into(),
            d: "rust".into(),
            owner: author.clone(),
            name: "Rust".into(),
            description: "Systems".into(),
            relays: vec!["ws://x.onion".into()],
            moderator_count: 1,
            view: ModerationView::AllExceptHidden,
            joined: true,
            updated_at: 42,
        };
        let detail = CommunityDetail {
            info: info.clone(),
            definition_moderators: vec![author.clone()],
            trusted_moderators: vec![author.clone()],
        };
        assert_eq!(
            serde_json::from_str::<CommunityDetail>(&serde_json::to_string(&detail).unwrap())
                .unwrap(),
            detail
        );
        let post = CommunityPost {
            id: "00".repeat(32),
            community: info.id.clone(),
            author,
            created_at: 100,
            content: "hello".into(),
            truncated: false,
            parent_id: None,
            depth: 0,
            score_followed: 2,
            score_total_unverified: 5,
            upvotes_total_unverified: 6,
            downvotes_total_unverified: 1,
            my_vote: Vote::Up,
            replies_total_unverified: 3,
            approved: true,
            reported: false,
            delivery: Some(Delivery {
                queued: 0,
                sent: 1,
                failed: 0,
            }),
            media: Vec::new(),
            content_warning: None,
        };
        let page = CommunityPage {
            posts: vec![post],
            next: Some("cur".into()),
        };
        assert_eq!(
            serde_json::from_str::<CommunityPage>(&serde_json::to_string(&page).unwrap()).unwrap(),
            page
        );
    }

    #[test]
    fn media_ipc_types_roundtrip_and_redact_debug() {
        assert_eq!(
            Settings::default().media_cache_max_mb,
            DEFAULT_MEDIA_CACHE_MAX_MB
        );
        assert_eq!(Settings::default().media_auto_fetch_max_bytes, 0);
        assert!(!Settings::default().media_auto_fetch_group_stream);

        let begin = MediaUploadBegin {
            identity: 1,
            filename: Some("secret-passport.jpg".into()),
        };
        assert!(!format!("{begin:?}").contains("secret-passport"));

        let dm_media = DmMediaInfo {
            url: "http://secretblossom.onion/aa".into(),
            fallbacks: vec!["http://secretfallback.onion/aa".into()],
            ciphertext_sha256: "aa".repeat(32),
            plaintext_sha256: "12345678".repeat(8),
            mime: "image/jpeg".into(),
            size: Some(456),
            dim: Some([10, 10]),
            cached: false,
        };
        let dm_dbg = format!("{dm_media:?}");
        assert!(
            !dm_dbg.contains("secretblossom")
                && !dm_dbg.contains("secretfallback")
                && !dm_dbg.contains("12345678"),
            "{dm_dbg}"
        );

        let chunk = MediaUploadChunk {
            upload_id: "00".repeat(16),
            seq: 0,
            data_b64: "SECRET_BASE64_PAYLOAD".into(),
        };
        assert!(!format!("{chunk:?}").contains("SECRET_BASE64"));

        let img = MediaImage {
            mime: "image/jpeg".into(),
            width: 320,
            height: 240,
            data_b64: "SECRET_IMAGE_BYTES".into(),
        };
        assert!(!format!("{img:?}").contains("SECRET_IMAGE"));

        let rchunk = MediaChunk {
            total_size: 100,
            offset: 0,
            mime: "image/png".into(),
            plaintext_sha256: "aa".repeat(32),
            eof: true,
            data_b64: "SECRET_EXPORT_BYTES".into(),
        };
        assert!(!format!("{rchunk:?}").contains("SECRET_EXPORT"));

        let gm = GroupMediaInfo {
            ord: 0,
            locators: vec!["http://x.onion/aa".into()],
            ciphertext_sha256: "aa".repeat(32),
            plaintext_sha256: "bb".repeat(32),
            mime: "image/png".into(),
            filename: "secret-meeting.png".into(),
            dim: Some([100, 100]),
            cached: false,
        };
        assert!(!format!("{gm:?}").contains("secret-meeting"));

        // `mode` is required: leaving it out must not count as a click (INV-4).
        assert!(serde_json::from_str::<MediaFetch>(
            r#"{"identity":1,"target":{"kind":"group_attachment","group":"aa","message_id":"bb","ord":0}}"#,
        )
        .is_err());
        let req: MediaFetch = serde_json::from_str(
            r#"{"identity":1,"target":{"kind":"group_attachment","group":"aa","message_id":"bb","ord":0},"mode":"explicit"}"#,
        )
        .unwrap();
        assert_eq!(req.mode, MediaFetchMode::Explicit);
        assert_eq!(
            req.target,
            MediaFetchTarget::GroupAttachment {
                group: "aa".into(),
                message_id: "bb".into(),
                ord: 0,
            }
        );

        let scope: MediaScope =
            serde_json::from_str(r#"{"kind":"dm","dm_id":"cc","sha256":"dd"}"#).unwrap();
        assert_eq!(
            serde_json::from_str::<MediaScope>(&serde_json::to_string(&scope).unwrap()).unwrap(),
            scope
        );

        // No media result type carries secret/key/nonce fields (INV-3).
        let media_results = [
            json!(MediaServerInfo {
                url: "http://x.onion".into(),
                auth_mode: BlossomAuthMode::Ephemeral,
            }),
            json!(MediaUploadStarted {
                upload_id: "aa".into(),
            }),
            json!(MediaUploadAck { received: 10 }),
            json!(MediaUploaded {
                upload_ref: UploadRef {
                    sha256: "aa".repeat(32),
                    alt: None,
                },
                sha256: "aa".repeat(32),
                url: "http://x.onion/aa".into(),
                fallbacks: vec![],
                mime: "image/jpeg".into(),
                size: 123,
                width: 10,
                height: 10,
                failed_servers: vec![],
            }),
            json!(MediaFetched {
                scope: MediaScope::Public {
                    sha256: "aa".repeat(32),
                },
                plaintext_sha256: "aa".repeat(32),
                mime: "image/jpeg".into(),
                size: 123,
                width: 10,
                height: 10,
                cached: true,
            }),
            json!(img),
            json!(rchunk),
            json!(MediaDeleted {
                removed_servers: 1,
                failed_servers: vec![],
            }),
            json!(MediaCacheStatsInfo {
                entries: 1,
                bytes: 123,
                max_mb: 256,
            }),
            json!(MediaCacheCleared { removed: 1 }),
            json!(GroupUpdateResult { queued: false }),
            json!(GroupAvatarInfo {
                image_hash: "aa".repeat(32),
                mime: "image/png".into(),
                cached: false,
            }),
            json!(gm),
            json!(DmMediaInfo {
                url: "http://x.onion/aa".into(),
                fallbacks: vec![],
                ciphertext_sha256: "aa".repeat(32),
                plaintext_sha256: "bb".repeat(32),
                mime: "image/jpeg".into(),
                size: Some(456),
                dim: Some([10, 10]),
                cached: false,
            }),
        ];
        fn check_keys(v: &serde_json::Value) {
            if let Some(map) = v.as_object() {
                for (k, val) in map {
                    let kl = k.to_lowercase();
                    assert!(
                        !kl.contains("secret")
                            && !kl.contains("nonce")
                            && !kl.contains("file_key")
                            && !kl.contains("image_key")
                            && !kl.contains("decryption_key"),
                        "unexpected secret key {k:?}"
                    );
                    check_keys(val);
                }
            } else if let Some(arr) = v.as_array() {
                for item in arr {
                    check_keys(item);
                }
            }
        }
        for v in media_results {
            check_keys(&v);
        }
    }
}
