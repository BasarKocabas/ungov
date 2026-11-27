//! IPC message types and a client. No network dependencies.
//!
//! JSON-RPC 2.0 over a Unix socket, one JSON object per line, at most [`MAX_LINE`] bytes
//! (guide 10.6). No result type carries a secret key (INV-3); a passphrase only ever travels
//! from client to daemon, as [`Passphrase`].

use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use secrecy::{ExposeSecret, SecretString};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use zeroize::Zeroizing;

/// Longest line either side accepts, newline excluded.
pub const MAX_LINE: usize = 1 << 20;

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
    pub text: String,
}

impl std::fmt::Debug for DmSend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DmSend")
            .field("identity", &self.identity)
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

/// `profile.set`: kind 0 with only these two fields.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileSet {
    pub identity: i64,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub about: Option<String>,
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
/// change. `settings.set` replaces all three at once.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub preset: Preset,
    /// Bridge lines, with or without the leading `Bridge`. Empty: connect to Tor directly.
    pub bridges: Vec<String>,
    /// Cached events by others older than this are pruned; one of [`RETENTION_DAYS`].
    /// `None`: keep everything.
    pub retention_days: Option<u32>,
}

// Not derived: a censor who learns a bridge line blocks it, so it stays out of logs.
impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settings")
            .field("preset", &self.preset)
            .field("bridges", &self.bridges.len())
            .field("retention_days", &self.retention_days)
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
}

/// `profile.get`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileInfo {
    pub author: Author,
    pub about: Option<String>,
}

/// One note with its counts. `*_followed` counts the identity's follows and itself;
/// `*_total_unverified` counts every author meeting the local PoW minimum.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Note {
    pub id: String,
    pub author: Author,
    pub created_at: u64,
    pub content: String,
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
        };
        let info = DmInfo {
            id: "ab".into(),
            from_me: true,
            created_at: 1,
            text: "secret words".into(),
            truncated: false,
            delivery: None,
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
        }
    }

    fn note() -> Note {
        Note {
            id: "i".into(),
            author: author(),
            created_at: 1,
            content: "c".into(),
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
                network: Network::Off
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
                about: Some("a".into())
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
            Notification::Status(Status {
                vault: VaultState::Unlocked,
                network: Network::Ready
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
    fn relay_info_from_an_older_daemon_still_parses() {
        let old = r#"{"url":"ws://x.onion","read":true,"write":true,"inbox":true,"last_synced_at":null,"queued":0,"failed":0,"last_error":null,"fail_streak":0}"#;
        let r: RelayInfo = serde_json::from_str(old).unwrap();
        assert!(r.inbox_error.is_none());
    }
}
