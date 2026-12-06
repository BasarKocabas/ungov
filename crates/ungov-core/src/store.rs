//! Client database (guide 10.3): SQLCipher, keyed with a sub-key of the vault's data key.
//!
//! Storage semantics (NIP-01 replacement, NIP-09 deletion) follow `ungov-relay`'s store; the
//! client schema differs (seen_on, derived tables), so the code is not shared.

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use nostr::event::{Event, EventId, Kind};
use nostr::filter::{Filter, MatchEventOptions};
use nostr::key::{Keys, PublicKey, SecretKey};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use secrecy::{ExposeSecret, SecretBox};
use ungov_proto::media::{
    KIND_BLOSSOM_SERVERS, MARMOT_LOCATOR_BLOSSOM_V1, MAX_BLOSSOM_SERVERS, MAX_IMETA_FALLBACKS,
    MAX_MARMOT_LOCATORS, is_allowed_image_mime, is_sha256_hex, parse_blossom_server_list,
};
use ungov_proto::{OnionBlobUrl, OnionHttpBase, OnionUrl};
use zeroize::Zeroizing;

use crate::Error;
use crate::groups::HistoryRule;
use crate::media::crypto::hex_decode_fixed;
use crate::media::{
    BlossomAuthMode, BlossomServerEntry, DeleteTarget, DmMediaAttachment, GroupMediaAttachment,
    MediaAttachment, ProfileMedia, ServerUploadSuccess,
};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS identity (
  id INTEGER PRIMARY KEY, pubkey BLOB NOT NULL UNIQUE, seckey BLOB NOT NULL,
  label TEXT, created_at INTEGER NOT NULL
);
-- Ids of deleted identities: never handed out again, so a new identity cannot inherit an old
-- one's isolation keys or sync state (INV-6/7).
CREATE TABLE IF NOT EXISTS identity_retired (id INTEGER PRIMARY KEY);
CREATE TABLE IF NOT EXISTS relay (
  id INTEGER PRIMARY KEY, url TEXT NOT NULL UNIQUE, info_json TEXT,
  last_ok_at INTEGER, fail_count INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS identity_relay (
  identity_id INTEGER NOT NULL REFERENCES identity(id) ON DELETE CASCADE,
  relay_id INTEGER NOT NULL REFERENCES relay(id) ON DELETE CASCADE,
  can_read INTEGER NOT NULL, can_write INTEGER NOT NULL, is_inbox INTEGER NOT NULL,
  PRIMARY KEY (identity_id, relay_id)
);

CREATE TABLE IF NOT EXISTS event (
  rowid INTEGER PRIMARY KEY, id BLOB NOT NULL UNIQUE, pubkey BLOB NOT NULL,
  created_at INTEGER NOT NULL, kind INTEGER NOT NULL, d_tag TEXT,
  pow INTEGER NOT NULL, raw TEXT NOT NULL, received_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS event_author ON event (pubkey, kind, created_at DESC);
CREATE INDEX IF NOT EXISTS event_kind   ON event (kind, created_at DESC);
-- Replaceable kinds use d_tag = '' so one index covers replaceable and addressable.
CREATE UNIQUE INDEX IF NOT EXISTS event_replaceable ON event (pubkey, kind, d_tag) WHERE d_tag IS NOT NULL;
CREATE TABLE IF NOT EXISTS tag (
  event_rowid INTEGER NOT NULL REFERENCES event(rowid) ON DELETE CASCADE,
  name TEXT NOT NULL, value TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS tag_lookup ON tag (name, value, event_rowid);
CREATE INDEX IF NOT EXISTS tag_event  ON tag (event_rowid);
CREATE TABLE IF NOT EXISTS seen_on (
  event_rowid INTEGER NOT NULL REFERENCES event(rowid) ON DELETE CASCADE,
  relay_id INTEGER NOT NULL, PRIMARY KEY (event_rowid, relay_id)
);
-- NIP-09: deleted IDs stay so the event cannot come back; `a` deletions cover versions up to `until`.
CREATE TABLE IF NOT EXISTS deleted (id BLOB NOT NULL, pubkey BLOB NOT NULL, PRIMARY KEY (id, pubkey));
CREATE TABLE IF NOT EXISTS deleted_coord (
  pubkey BLOB NOT NULL, kind INTEGER NOT NULL, d_tag TEXT NOT NULL, until INTEGER NOT NULL,
  PRIMARY KEY (pubkey, kind, d_tag)
);

CREATE TABLE IF NOT EXISTS follow (
  identity_id INTEGER NOT NULL REFERENCES identity(id) ON DELETE CASCADE,
  pubkey BLOB NOT NULL, petname TEXT, PRIMARY KEY (identity_id, pubkey)
);
CREATE TABLE IF NOT EXISTS mute (
  identity_id INTEGER NOT NULL REFERENCES identity(id) ON DELETE CASCADE,
  pubkey BLOB NOT NULL, PRIMARY KEY (identity_id, pubkey)
);
CREATE TABLE IF NOT EXISTS outbox (
  id INTEGER PRIMARY KEY, identity_id INTEGER NOT NULL, class TEXT NOT NULL,
  relay_id INTEGER NOT NULL, event_id BLOB NOT NULL, event_raw TEXT NOT NULL,
  not_before INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0, state TEXT NOT NULL, last_error TEXT
);
-- An event deleted (NIP-09) or replaced is never sent afterwards: its queued rows go.
CREATE TRIGGER IF NOT EXISTS outbox_cancel AFTER DELETE ON event BEGIN
  UPDATE outbox SET state = 'cancelled' WHERE event_id = old.id AND state = 'pending';
END;
-- Events re-mined after a `pow:` refusal: repair never offers either version (guide 10.5).
CREATE TABLE IF NOT EXISTS remined (
  old_id BLOB NOT NULL, new_id BLOB NOT NULL, PRIMARY KEY (old_id, new_id)
);
CREATE INDEX IF NOT EXISTS remined_new ON remined (new_id);
CREATE TABLE IF NOT EXISTS sync_state (
  identity_id INTEGER NOT NULL, relay_id INTEGER NOT NULL, class TEXT NOT NULL,
  filter_hash BLOB NOT NULL, last_synced_at INTEGER NOT NULL,
  PRIMARY KEY (identity_id, relay_id, class, filter_hash)
);

-- Direct messages (guide 10.3, 11.2): plaintext of opened gift wraps, deduplicated by rumor.
CREATE TABLE IF NOT EXISTS dm_message (
  id INTEGER PRIMARY KEY,
  identity_id INTEGER NOT NULL REFERENCES identity(id) ON DELETE CASCADE,
  peer BLOB NOT NULL, rumor_id BLOB NOT NULL, sender BLOB NOT NULL, created_at INTEGER NOT NULL,
  content TEXT NOT NULL, state TEXT NOT NULL, UNIQUE (identity_id, rumor_id)
);
CREATE INDEX IF NOT EXISTS dm_peer ON dm_message (identity_id, peer, created_at);
-- Our sent messages: the wrap addressed to the peer, whose outbox rows give the delivery state.
CREATE TABLE IF NOT EXISTS dm_sent (
  identity_id INTEGER NOT NULL REFERENCES identity(id) ON DELETE CASCADE,
  rumor_id BLOB NOT NULL, wrap_id BLOB NOT NULL, PRIMARY KEY (identity_id, rumor_id)
);
-- Gift wraps already seen: IDs only, for deduplication and inbox sync (guide 10.4).
CREATE TABLE IF NOT EXISTS dm_wrap (
  id BLOB PRIMARY KEY,
  identity_id INTEGER NOT NULL REFERENCES identity(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL, received_at INTEGER NOT NULL
);
-- Which inbox relay served which wrap: inbox negentropy offers a relay only those, so it never
-- sees a wrap of ours (the self-copy) before Oneshot delivers it there (INV-7, P-6).
CREATE TABLE IF NOT EXISTS dm_wrap_relay (
  wrap_id BLOB NOT NULL REFERENCES dm_wrap(id) ON DELETE CASCADE,
  relay_id INTEGER NOT NULL REFERENCES relay(id) ON DELETE CASCADE,
  PRIMARY KEY (wrap_id, relay_id)
);
-- Groups an identity is in (guide 11.3). The MLS state is MDK's, in `mls/<identity>.db`; this
-- is what sync needs: the group's `h` tag and its relays (onion URLs, one per line).
CREATE TABLE IF NOT EXISTS mls_group (
  identity_id INTEGER NOT NULL REFERENCES identity(id) ON DELETE CASCADE,
  group_id BLOB NOT NULL, nostr_group_id BLOB NOT NULL, relays TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  -- The history rule as the group was founded or joined ('delete' or 'keep'); later group
  -- state never changes it (owner, 2026-11-30).
  history TEXT NOT NULL DEFAULT 'keep',
  PRIMARY KEY (identity_id, group_id)
);
-- Groups this identity left or was removed from under the 'keep' rule: their messages stay
-- in `group_message`, read-only, until deleted. 'delete' groups leave no row.
-- Groups whose MDK copy must still be forgotten (delete rule): a failed forget is retried
-- on every pass rather than lost (invariant review, task 6).
CREATE TABLE IF NOT EXISTS mls_forget (
  identity_id INTEGER NOT NULL REFERENCES identity(id) ON DELETE CASCADE,
  group_id BLOB NOT NULL, PRIMARY KEY (identity_id, group_id)
);
CREATE TABLE IF NOT EXISTS group_past (
  identity_id INTEGER NOT NULL REFERENCES identity(id) ON DELETE CASCADE,
  group_id BLOB NOT NULL, name TEXT NOT NULL, voluntary INTEGER NOT NULL,
  ended_at INTEGER NOT NULL, PRIMARY KEY (identity_id, group_id)
);
-- Invites whose commit waits for a relay's OK before MDK applies it (publish-before-apply,
-- Marmot `protocol-core/publish-lifecycle.md`). `welcomes`: JSON [[placeholder, [inbox url…]]…],
-- handed to `group_welcome` once the commit is accepted.
CREATE TABLE IF NOT EXISTS mls_pending (
  identity_id INTEGER NOT NULL REFERENCES identity(id) ON DELETE CASCADE,
  pending_ref INTEGER NOT NULL, group_id BLOB NOT NULL, commit_id BLOB NOT NULL,
  welcomes TEXT NOT NULL, PRIMARY KEY (identity_id, pending_ref)
);
-- Welcomes released for sending, waiting to be mined outside the daemon's lock
-- (`Core::welcome_next`): `placeholder` is the unmined wrap (`groups::seal_welcome`),
-- `urls` JSON [inbox url…]. Never published as it is.
CREATE TABLE IF NOT EXISTS group_welcome (
  id INTEGER PRIMARY KEY,
  identity_id INTEGER NOT NULL REFERENCES identity(id) ON DELETE CASCADE,
  placeholder TEXT NOT NULL, urls TEXT NOT NULL
);
-- Kind 445 events from Groups connections, waiting for MDK (`Core::group_process`). MDK
-- sequences and deduplicates them; this queue only hands them over from the sync tasks.
CREATE TABLE IF NOT EXISTS mls_inbox (
  identity_id INTEGER NOT NULL REFERENCES identity(id) ON DELETE CASCADE,
  event_id BLOB NOT NULL, raw TEXT NOT NULL, created_at INTEGER NOT NULL,
  PRIMARY KEY (identity_id, event_id)
);
-- Kind 445s a Groups session received from a relay, by group `h`: the set NIP-77 reconciles
-- with that relay, so catch-up asks for what it lacks by ID, not by time (junk dated in a
-- commit's second could hide it from a `since`/`until` page). Per relay, as `dm_wrap_relay`:
-- a relay is only ever offered what it served. Pruned past the relays' 445 retention.
CREATE TABLE IF NOT EXISTS group_seen (
  identity_id INTEGER NOT NULL REFERENCES identity(id) ON DELETE CASCADE,
  relay_id INTEGER NOT NULL REFERENCES relay(id) ON DELETE CASCADE,
  h BLOB NOT NULL, id BLOB NOT NULL, created_at INTEGER NOT NULL,
  PRIMARY KEY (identity_id, relay_id, id)
);
-- Replaces `group_seen_h` (without the date), which `IF NOT EXISTS` would have kept.
DROP INDEX IF EXISTS group_seen_h;
CREATE INDEX IF NOT EXISTS group_seen_window ON group_seen (identity_id, relay_id, h, created_at);
CREATE INDEX IF NOT EXISTS group_seen_at ON group_seen (identity_id, created_at);
-- Kind 445s MDK failed to ingest: forgotten as received so reconciliation fetches them again,
-- at most `GROUP_RETRIES` times.
CREATE TABLE IF NOT EXISTS group_retry (
  identity_id INTEGER NOT NULL REFERENCES identity(id) ON DELETE CASCADE,
  id BLOB NOT NULL, tries INTEGER NOT NULL, at INTEGER NOT NULL,
  PRIMARY KEY (identity_id, id)
);
-- Groups whose whole relay history is wanted: MDK could not read an event because an epoch is
-- missing (`TransportDeferred`, uncontested). The Groups sessions fetch it, then clear the row.
CREATE TABLE IF NOT EXISTS mls_backfill (
  identity_id INTEGER NOT NULL REFERENCES identity(id) ON DELETE CASCADE,
  nostr_group_id BLOB NOT NULL, PRIMARY KEY (identity_id, nostr_group_id)
);
-- The epoch each group's last backfill was asked at: one per epoch, so an event that can never
-- be read (junk under a known `h`, which MDK defers for up to 30 days) cannot make every member
-- download the group's history again and again.
CREATE TABLE IF NOT EXISTS mls_backfill_epoch (
  identity_id INTEGER NOT NULL REFERENCES identity(id) ON DELETE CASCADE,
  nostr_group_id BLOB NOT NULL, epoch INTEGER NOT NULL,
  PRIMARY KEY (identity_id, nostr_group_id)
);
-- Decrypted application messages (MDK's inner app events). `message_id` is the transport
-- event's; `invalid` is set when MDK withdraws one (it was on a losing branch). `channel` is
-- the channel id of a chat message ('' for the default channel), the `d` tag of a kind 30078.
CREATE TABLE IF NOT EXISTS group_message (
  identity_id INTEGER NOT NULL REFERENCES identity(id) ON DELETE CASCADE,
  group_id BLOB NOT NULL, message_id BLOB NOT NULL, sender BLOB NOT NULL, epoch INTEGER NOT NULL,
  kind INTEGER NOT NULL, tags TEXT NOT NULL, content TEXT NOT NULL, created_at INTEGER NOT NULL,
  invalid INTEGER NOT NULL DEFAULT 0, channel TEXT NOT NULL DEFAULT '',
  ms INTEGER NOT NULL DEFAULT 0,
  -- Our own messages: the inner app event id, which names a send MDK held back once it goes
  -- out (its `message_id` is then replaced by the kind 445's id).
  app_id BLOB,
  PRIMARY KEY (identity_id, message_id)
);
DROP INDEX IF EXISTS group_message_at;
-- `ms` orders messages within one second (the sender's `ms` tag, inside the ciphertext).
DROP INDEX IF EXISTS group_message_channel;
CREATE INDEX IF NOT EXISTS group_message_order
  ON group_message (identity_id, group_id, kind, channel, created_at, ms);
CREATE INDEX IF NOT EXISTS group_message_sender
  ON group_message (identity_id, group_id, kind, channel, sender, created_at);
-- Welcomes (kind 444 in a gift wrap) waiting for the user to accept or decline them: nothing is
-- joined and no relay of the inviter's is contacted before that (owner, 2026-11-28).
-- Invitations held back by the caps (`dm::MAX_INVITES`, per inviter, bytes): their wraps stay
-- recorded so sync does not fetch them again and again; once the user accepts or declines one,
-- these wrap rows are forgotten and the next inbox sync brings them back.
CREATE TABLE IF NOT EXISTS mls_invite_held (
  wrap_id BLOB PRIMARY KEY REFERENCES dm_wrap(id) ON DELETE CASCADE,
  identity_id INTEGER NOT NULL REFERENCES identity(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS mls_invite (
  wrap_id BLOB PRIMARY KEY REFERENCES dm_wrap(id) ON DELETE CASCADE,
  identity_id INTEGER NOT NULL REFERENCES identity(id) ON DELETE CASCADE,
  inviter BLOB NOT NULL, raw TEXT NOT NULL, received_at INTEGER NOT NULL,
  -- Set once reviewed: the welcome is joined locally (MDK) but the group is not followed,
  -- subscribed or written to until confirmed.
  group_id BLOB
);

-- Derived data, rebuilt from `event` if lost. Rows go with their event (cascade).
CREATE TABLE IF NOT EXISTS profile (
  pubkey BLOB PRIMARY KEY, event_rowid INTEGER NOT NULL REFERENCES event(rowid) ON DELETE CASCADE,
  name TEXT, about TEXT, updated_at INTEGER NOT NULL,
  picture_url TEXT, picture_sha256 TEXT, banner_url TEXT, banner_sha256 TEXT
);
CREATE TABLE IF NOT EXISTS thread_edge (
  child_rowid INTEGER PRIMARY KEY REFERENCES event(rowid) ON DELETE CASCADE,
  parent_id BLOB, root_id BLOB
);
CREATE INDEX IF NOT EXISTS thread_parent ON thread_edge (parent_id);
CREATE INDEX IF NOT EXISTS thread_root   ON thread_edge (root_id);
CREATE TABLE IF NOT EXISTS reaction (
  event_rowid INTEGER PRIMARY KEY REFERENCES event(rowid) ON DELETE CASCADE,
  target BLOB NOT NULL, positive INTEGER NOT NULL,
  vote INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS reaction_target ON reaction (target);
-- Keyed by event ID, not rowid: likes and replies can arrive before their target.
CREATE TABLE IF NOT EXISTS note_stat (
  event_id BLOB PRIMARY KEY,
  reply_count INTEGER NOT NULL DEFAULT 0, like_count INTEGER NOT NULL DEFAULT 0
);

-- Communities (guide 11.4, NIP-72/NIP-22/NIP-56). Derived rows cascade-delete with `event`.
-- Kind 34550 community definitions (one row per active replaceable coordinate).
CREATE TABLE IF NOT EXISTS community_def (
  community TEXT PRIMARY KEY,
  event_rowid INTEGER NOT NULL UNIQUE REFERENCES event(rowid) ON DELETE CASCADE,
  owner BLOB NOT NULL, d_tag TEXT NOT NULL,
  name TEXT NOT NULL, description TEXT NOT NULL,
  relays TEXT NOT NULL, updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS community_def_mod (
  event_rowid INTEGER NOT NULL REFERENCES event(rowid) ON DELETE CASCADE,
  community TEXT NOT NULL, pubkey BLOB NOT NULL,
  PRIMARY KEY (event_rowid, pubkey)
);
CREATE INDEX IF NOT EXISTS community_def_mod_comm ON community_def_mod (community, pubkey);
-- Kind 1111 NIP-22 community posts (parent_id NULL) and replies (parent_id = parent EventId).
CREATE TABLE IF NOT EXISTS community_post (
  event_rowid INTEGER PRIMARY KEY REFERENCES event(rowid) ON DELETE CASCADE,
  community TEXT NOT NULL, parent_id BLOB
);
CREATE INDEX IF NOT EXISTS community_post_comm ON community_post (community, parent_id);
CREATE INDEX IF NOT EXISTS community_post_parent ON community_post (parent_id);
-- Kind 4550 NIP-72 approvals.
CREATE TABLE IF NOT EXISTS community_approval (
  event_rowid INTEGER NOT NULL REFERENCES event(rowid) ON DELETE CASCADE,
  community TEXT NOT NULL, target_id BLOB NOT NULL, moderator BLOB NOT NULL,
  PRIMARY KEY (event_rowid, community, target_id)
);
CREATE INDEX IF NOT EXISTS community_approval_lookup
  ON community_approval (community, target_id, moderator);
-- Kind 1984 NIP-56 post reports (moderator hide signals).
CREATE TABLE IF NOT EXISTS community_report (
  event_rowid INTEGER NOT NULL REFERENCES event(rowid) ON DELETE CASCADE,
  target_id BLOB NOT NULL, reporter BLOB NOT NULL, reason TEXT NOT NULL,
  PRIMARY KEY (event_rowid, target_id)
);
CREATE INDEX IF NOT EXISTS community_report_lookup
  ON community_report (target_id, reporter);
-- Per-identity tracked communities and local moderation view ('all_except_hidden',
-- 'approved_only', 'everything'). Moderation is a local view only, never deletion.
CREATE TABLE IF NOT EXISTS community_sub (
  identity_id INTEGER NOT NULL REFERENCES identity(id) ON DELETE CASCADE,
  community TEXT NOT NULL, view TEXT NOT NULL DEFAULT 'all_except_hidden',
  joined_at INTEGER NOT NULL,
  PRIMARY KEY (identity_id, community)
);
-- Per-identity local trusted-moderator overrides: trust = 1 (locally added), 0 (locally removed).
CREATE TABLE IF NOT EXISTS community_mod_override (
  identity_id INTEGER NOT NULL REFERENCES identity(id) ON DELETE CASCADE,
  community TEXT NOT NULL, pubkey BLOB NOT NULL, trust INTEGER NOT NULL,
  PRIMARY KEY (identity_id, community, pubkey)
);

-- Media (Phase 8, docs/MEDIA_DESIGN.md §8.1).
-- Per-identity configured onion Blossom servers (published as kind:10063).
CREATE TABLE IF NOT EXISTS blossom_server (
  identity_id INTEGER NOT NULL REFERENCES identity(id) ON DELETE CASCADE,
  url TEXT NOT NULL,
  ord INTEGER NOT NULL,
  auth_mode TEXT NOT NULL DEFAULT 'ephemeral',
  PRIMARY KEY (identity_id, url)
);
CREATE INDEX IF NOT EXISTS blossom_server_ord ON blossom_server (identity_id, ord);
-- Derived public media references from kind:20, kind:1, kind:1111, kind:0 (cascade with event).
CREATE TABLE IF NOT EXISTS event_media (
  event_rowid INTEGER NOT NULL REFERENCES event(rowid) ON DELETE CASCADE,
  event_id BLOB NOT NULL,
  ord INTEGER NOT NULL,
  role TEXT NOT NULL DEFAULT 'attachment',
  url TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  mime TEXT NOT NULL,
  size INTEGER,
  width INTEGER,
  height INTEGER,
  alt TEXT,
  fallbacks_json TEXT NOT NULL DEFAULT '[]',
  PRIMARY KEY (event_rowid, ord)
);
CREATE INDEX IF NOT EXISTS event_media_event_id ON event_media (event_id, ord);
-- Per-identity uploads and per-(blob, server) ephemeral delete keys (inside SQLCipher main.db).
CREATE TABLE IF NOT EXISTS media_upload (
  identity_id INTEGER NOT NULL REFERENCES identity(id) ON DELETE CASCADE,
  sha256 TEXT NOT NULL,
  server_url TEXT NOT NULL,
  blob_url TEXT NOT NULL,
  mime TEXT NOT NULL,
  size INTEGER NOT NULL,
  width INTEGER NOT NULL,
  height INTEGER NOT NULL,
  auth_mode TEXT NOT NULL DEFAULT 'ephemeral',
  delete_key BLOB,
  uploaded_at INTEGER NOT NULL,
  PRIMARY KEY (identity_id, sha256, server_url)
);
CREATE INDEX IF NOT EXISTS media_upload_lookup ON media_upload (identity_id, sha256);
-- Marmot encrypted-media-v2 per-message attachments (fork-safe: keyed by msg_id, not epoch).
CREATE TABLE IF NOT EXISTS group_message_media (
  identity_id INTEGER NOT NULL REFERENCES identity(id) ON DELETE CASCADE,
  group_id BLOB NOT NULL,
  msg_id BLOB NOT NULL,
  ord INTEGER NOT NULL,
  locator_urls_json TEXT NOT NULL,
  ciphertext_sha256 TEXT NOT NULL,
  plaintext_sha256 TEXT NOT NULL,
  nonce_hex TEXT NOT NULL,
  mime TEXT NOT NULL,
  filename TEXT NOT NULL,
  width INTEGER,
  height INTEGER,
  file_key_blob BLOB,
  PRIMARY KEY (identity_id, group_id, msg_id, ord)
);
CREATE INDEX IF NOT EXISTS group_message_media_msg
  ON group_message_media (identity_id, msg_id);
CREATE INDEX IF NOT EXISTS group_message_media_ct
  ON group_message_media (identity_id, group_id, ciphertext_sha256);
-- NIP-17 kind:15 encrypted DM file attachments (AES-256-GCM key + nonce inside SQLCipher main.db).
CREATE TABLE IF NOT EXISTS dm_media (
  identity_id INTEGER NOT NULL REFERENCES identity(id) ON DELETE CASCADE,
  rumor_id BLOB NOT NULL,
  url TEXT NOT NULL,
  fallbacks_json TEXT NOT NULL DEFAULT '[]',
  ciphertext_sha256 TEXT NOT NULL,
  plaintext_sha256 TEXT NOT NULL,
  mime TEXT NOT NULL,
  size INTEGER,
  width INTEGER,
  height INTEGER,
  key_blob BLOB NOT NULL,
  nonce_blob BLOB NOT NULL,
  PRIMARY KEY (identity_id, rumor_id)
);
";

pub struct Store {
    pub(crate) conn: Connection,
}

/// A staged group change waiting for its commit to be accepted (`mls_pending`).
#[derive(Clone, PartialEq, Eq)]
pub struct PendingCommit {
    pub identity: i64,
    pub pending_ref: u64,
    pub group_id: Vec<u8>,
    pub commit_id: EventId,
    pub welcomes: Vec<(String, Vec<String>)>,
}

impl std::fmt::Debug for PendingCommit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingCommit")
            .field("identity", &self.identity)
            .field("pending_ref", &self.pending_ref)
            .field("commit_id", &self.commit_id)
            .finish_non_exhaustive()
    }
}

/// A welcome released for sending (`group_welcome`), not yet mined.
#[derive(Clone, PartialEq, Eq)]
pub struct ReleasedWelcome {
    pub id: i64,
    pub identity: i64,
    /// The unmined wrap produced by `groups::seal_welcome`.
    pub placeholder: String,
    pub urls: Vec<String>,
}

impl std::fmt::Debug for ReleasedWelcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReleasedWelcome")
            .field("id", &self.id)
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

/// A pending invitation: the gift wrap's ID and who sealed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invite {
    pub wrap_id: EventId,
    pub inviter: PublicKey,
    pub received_at: u64,
    /// Reviewed: the MLS group id MDK joined locally; it is not followed until confirmed.
    pub group: Option<Vec<u8>>,
}

/// A decrypted group message: MDK's inner app event, with the transport message it came in.
#[derive(Clone, PartialEq, Eq)]
pub struct GroupMessage {
    pub group_id: Vec<u8>,
    pub message_id: Vec<u8>,
    /// MDK's member id: the sender's x-only identity key.
    pub sender: Vec<u8>,
    pub epoch: u64,
    pub kind: u16,
    pub tags: Vec<Vec<String>>,
    pub content: String,
    pub created_at: u64,
    /// A chat message's channel id (`""`: the default channel); a kind 30078's `d` tag.
    pub channel: String,
    /// Parsed Marmot `encrypted-media-v2` attachments (metadata only; never keys/nonces).
    pub media: Vec<GroupMediaAttachment>,
}

impl std::fmt::Debug for GroupMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupMessage")
            .field("epoch", &self.epoch)
            .field("kind", &self.kind)
            .field("created_at", &self.created_at)
            .field("channel", &self.channel)
            .finish_non_exhaustive()
    }
}

impl GroupMessage {
    /// Where a page that ends with this message continues ([`Store::group_messages`]).
    pub fn cursor(&self) -> MessageCursor {
        MessageCursor {
            created_at: self.created_at,
            ms: crate::groups::ms_of(&self.tags),
            message_id: self.message_id.clone(),
        }
    }
}

/// A position in a channel's messages, in their display order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageCursor {
    pub created_at: u64,
    pub ms: u16,
    pub message_id: Vec<u8>,
}

/// A group this identity left or was removed from under the keep rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PastGroup {
    pub group_id: Vec<u8>,
    pub name: String,
    /// We left; otherwise we were removed.
    pub voluntary: bool,
    pub ended_at: u64,
    /// Chat messages kept.
    pub messages: u64,
}

/// A group of one identity: MDK's group id, the `h` tag of its kind 445 events, its relays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRow {
    pub group_id: Vec<u8>,
    pub nostr_group_id: [u8; 32],
    pub relays: Vec<OnionUrl>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub id: i64,
    pub pubkey: PublicKey,
    pub label: Option<String>,
    pub created_at: u64,
}

/// What happened to an event handed to [`insert`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inserted {
    Stored(i64),
    /// A newer version of this replaceable/addressable event is stored.
    Superseded,
    /// The author deleted this event (NIP-09).
    Deleted,
}

impl Store {
    /// Open (or create) `main.db` with a raw 256-bit SQLCipher key.
    pub fn open(path: &Path, key: &SecretBox<[u8; 32]>) -> Result<Self, Error> {
        // SQLite would create the file with the umask's mode; make it 0600 first.
        fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path)?;
        let conn = Connection::open(path)?;
        // Without SQLCipher, `PRAGMA key` would be silently ignored and the file left plain.
        let cipher: Option<String> = conn
            .query_row("PRAGMA cipher_version", [], |r| r.get(0))
            .optional()?;
        if cipher.is_none_or(|v| v.is_empty()) {
            return Err(Error::NoEncryption);
        }
        // Wipe freed pages and key copies, so nothing decrypted outlives `lock()`.
        conn.execute_batch("PRAGMA cipher_memory_security = ON;")?;
        let mut pragma = Zeroizing::new(String::with_capacity(128));
        let cap = pragma.capacity();
        pragma.push_str("PRAGMA key = \"x'");
        crate::vault::hex_into(&mut pragma, key.expose_secret());
        pragma.push_str("'\";");
        debug_assert_eq!(
            pragma.capacity(),
            cap,
            "the key string must never reallocate"
        );
        // Mapped without its message: a rusqlite error can carry the SQL, which holds the key.
        conn.execute_batch(&pragma)
            .map_err(|_| Error::BadDatabase)?;
        // The first read fails if the key does not match the file.
        conn.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(()))
            .map_err(|_| Error::BadDatabase)?;
        // secure_delete: deleted rows (a deleted identity's key above all) are overwritten,
        // not left in free pages.
        conn.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON;
             PRAGMA temp_store = MEMORY; PRAGMA secure_delete = ON;",
        )?;
        migrate(&conn)?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self { conn })
    }

    pub fn identity_create(&mut self, label: Option<&str>, now: u64) -> Result<Identity, Error> {
        self.identity_add(&Keys::generate(), label, now)
    }

    /// Store an existing key as an identity (NIP-49 import, phase 4 task 4).
    #[doc(hidden)]
    pub fn identity_add(
        &mut self,
        keys: &Keys,
        label: Option<&str>,
        now: u64,
    ) -> Result<Identity, Error> {
        self.conn.execute(
            "INSERT INTO identity (id, pubkey, seckey, label, created_at) VALUES (
               1 + MAX((SELECT COALESCE(MAX(id), 0) FROM identity),
                       (SELECT COALESCE(MAX(id), 0) FROM identity_retired)), ?, ?, ?, ?)",
            params![
                keys.public_key().as_bytes().as_slice(),
                keys.secret_key().as_secret_bytes(),
                label,
                now as i64
            ],
        )?;
        Ok(Identity {
            id: self.conn.last_insert_rowid(),
            pubkey: keys.public_key(),
            label: label.map(str::to_owned),
            created_at: now,
        })
    }

    /// Delete an identity and everything this device holds for it: its secret key, relays,
    /// follows, mutes, DMs, unsent outbox rows, sync state, and every event it signed (a note
    /// never sent must not go out later through another identity's repair, and none should
    /// show it was written here). The WAL is truncated afterwards so no copy survives there.
    pub fn identity_delete(&mut self, id: i64) -> Result<(), Error> {
        let pubkey = self.identity_pubkey(id)?;
        let tx = self.conn.transaction()?;
        // No foreign key on these two; the rest cascade from `identity` and `event`.
        tx.execute("DELETE FROM outbox WHERE identity_id = ?", [id])?;
        tx.execute("DELETE FROM sync_state WHERE identity_id = ?", [id])?;
        let rows: Vec<i64> = tx
            .prepare("SELECT rowid FROM event WHERE pubkey = ?")?
            .query_map([pubkey.as_bytes().as_slice()], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        // Its replies and likes leave the counts of the notes they pointed at.
        let targets = crate::ingest::stat_targets_of(&tx, &rows)?;
        tx.execute(
            "DELETE FROM event WHERE pubkey = ?",
            [pubkey.as_bytes().as_slice()],
        )?;
        for target in &targets {
            crate::ingest::recount(&tx, target)?;
        }
        tx.execute("DELETE FROM identity WHERE id = ?", [id])?;
        tx.execute(
            "INSERT OR IGNORE INTO identity_retired (id) VALUES (?)",
            [id],
        )?;
        tx.commit()?;
        self.conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
        Ok(())
    }

    /// All identities, oldest first. Never includes secret keys.
    pub fn identity_list(&self) -> Result<Vec<Identity>, Error> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, pubkey, label, created_at FROM identity ORDER BY id")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get(2)?,
                r.get::<_, i64>(3)?,
            ))
        })?;
        rows.map(|row| {
            let (id, pk, label, at) = row?;
            Ok(Identity {
                id,
                pubkey: PublicKey::from_slice(&pk).map_err(|_| Error::BadDatabase)?,
                label,
                created_at: at as u64,
            })
        })
        .collect()
    }

    pub fn identity_pubkey(&self, id: i64) -> Result<PublicKey, Error> {
        let pk: Option<Vec<u8>> = self
            .conn
            .prepare_cached("SELECT pubkey FROM identity WHERE id = ?")?
            .query_row([id], |r| r.get(0))
            .optional()?;
        PublicKey::from_slice(&pk.ok_or(Error::NoSuchIdentity)?).map_err(|_| Error::BadDatabase)
    }

    /// The identity's secret key. Stays inside the core (INV-3).
    pub(crate) fn identity_secret(&self, id: i64) -> Result<SecretKey, Error> {
        let bytes: Option<Zeroizing<Vec<u8>>> = self
            .conn
            .query_row("SELECT seckey FROM identity WHERE id = ?", [id], |r| {
                r.get::<_, Vec<u8>>(0).map(Zeroizing::new)
            })
            .optional()?;
        let bytes = bytes.ok_or(Error::NoSuchIdentity)?;
        SecretKey::from_slice(&bytes).map_err(|_| Error::BadDatabase)
    }
}

/// A relay attached to an identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayRow {
    pub id: i64,
    pub url: OnionUrl,
    pub read: bool,
    pub write: bool,
    /// Listed in the identity's kind 10050: where others send it direct messages.
    pub inbox: bool,
}

/// Longest stored failure reason, in bytes (`relay_status` reads at most 200 characters).
pub const MAX_ERROR: usize = 200;
/// Kind 445 events queued for MDK per identity; more wait on the relay for the next catch-up.
pub const MAX_MLS_INBOX: i64 = 10_000;
/// What [`Store::mls_group_follow`] did with a group's new routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Follow {
    Unchanged,
    Moved,
    /// Another identity of the vault holds the new `h`; the routing was not followed.
    LinksIdentities,
}

/// Most bytes of kind 445 waiting for MDK per identity (events are up to 2 MiB each).
pub const MAX_MLS_INBOX_BYTES: i64 = 64 << 20;
/// Times a kind 445 MDK failed to ingest is fetched again ([`Store::group_ingest_failed`]).
pub const GROUP_RETRIES: i64 = 3;

/// How a relay is doing for one identity, from local records only (no probes).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Health {
    /// Unix seconds of the last completed sync.
    pub last_synced_at: Option<u64>,
    /// Outgoing events waiting for this relay.
    pub queued: u32,
    /// Outgoing events it refused or that were given up on, since the cut-off.
    pub failed: u32,
    /// The newest of those failures' reason: the relay's own words, outside text.
    pub last_error: Option<String>,
    /// Failed connections or publications in a row, any identity (reset by a success).
    pub fail_streak: u32,
}

/// One stored direct message. `Debug` leaves out the text (R-10).
#[derive(Clone, PartialEq, Eq)]
pub struct DmMessage {
    pub rumor_id: EventId,
    pub sender: PublicKey,
    pub created_at: u64,
    pub content: String,
    /// `received`, or `sent` (our own copy).
    pub state: String,
    /// `content` was cut (views only; see `dm::conversation`).
    pub truncated: bool,
    /// Our sent messages only (views only; see `dm::conversation`).
    pub delivery: Option<Delivery>,
    /// Parsed NIP-17 `kind:15` encrypted image attachment (metadata only; never key/nonce).
    pub media: Option<DmMediaAttachment>,
}

/// The peer's copy of a sent message, counted over the peer's inbox relays.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Delivery {
    pub queued: u32,
    pub sent: u32,
    /// Refused, given up on, or cancelled.
    pub failed: u32,
}

impl std::fmt::Debug for DmMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DmMessage")
            .field("rumor_id", &self.rumor_id)
            .field("created_at", &self.created_at)
            .field("state", &self.state)
            .field("truncated", &self.truncated)
            .finish_non_exhaustive()
    }
}

/// A queued publication (guide 10.5 "Outbox").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxRow {
    pub id: i64,
    pub identity_id: i64,
    pub class: String,
    pub relay_id: i64,
    pub event_raw: String,
    /// Unix milliseconds.
    pub not_before: u64,
    pub attempts: u32,
}

impl Store {
    /// Attach `url` to an identity (or update its read/write flags). Returns the relay ID.
    pub fn relay_add(
        &mut self,
        identity: i64,
        url: &OnionUrl,
        read: bool,
        write: bool,
        inbox: bool,
    ) -> Result<i64, Error> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT OR IGNORE INTO relay (url) VALUES (?)",
            [url.to_string()],
        )?;
        let id: i64 = tx.query_row(
            "SELECT id FROM relay WHERE url = ?",
            [url.to_string()],
            |r| r.get(0),
        )?;
        tx.execute(
            "INSERT INTO identity_relay (identity_id, relay_id, can_read, can_write, is_inbox)
             VALUES (?, ?, ?, ?, ?)
             ON CONFLICT (identity_id, relay_id) DO UPDATE
               SET can_read = excluded.can_read, can_write = excluded.can_write,
                   is_inbox = excluded.is_inbox",
            params![identity, id, read, write, inbox],
        )?;
        tx.commit()?;
        Ok(id)
    }

    /// The `relay` row for `url`, created if new, never attached to an identity: for Oneshot
    /// reads and sends to other people's relays.
    pub fn relay_row(&mut self, url: &OnionUrl) -> Result<RelayRow, Error> {
        self.conn.execute(
            "INSERT OR IGNORE INTO relay (url) VALUES (?)",
            [url.to_string()],
        )?;
        let id = self.conn.query_row(
            "SELECT id FROM relay WHERE url = ?",
            [url.to_string()],
            |r| r.get(0),
        )?;
        Ok(RelayRow {
            id,
            url: url.clone(),
            read: false,
            write: false,
            inbox: false,
        })
    }

    /// Detach a relay from an identity. Returns whether it was attached.
    /// Queued rows for that relay are cancelled, so re-adding it later sends nothing stale.
    pub fn relay_remove(&mut self, identity: i64, url: &OnionUrl) -> Result<bool, Error> {
        let tx = self.conn.transaction()?;
        let url = url.to_string();
        tx.execute(
            // Only the identity's own traffic: a DM wrap queued for a peer's inbox on the same
            // relay must still go out.
            "UPDATE outbox SET state = 'cancelled' WHERE identity_id = ? AND state = 'pending'
               AND class = 'identity' AND relay_id = (SELECT id FROM relay WHERE url = ?)",
            params![identity, url],
        )?;
        let n = tx.execute(
            "DELETE FROM identity_relay WHERE identity_id = ?
               AND relay_id = (SELECT id FROM relay WHERE url = ?)",
            params![identity, url],
        )?;
        tx.commit()?;
        Ok(n > 0)
    }

    pub fn relays(&self, identity: i64) -> Result<Vec<RelayRow>, Error> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT r.id, r.url, ir.can_read, ir.can_write, ir.is_inbox FROM identity_relay ir
             JOIN relay r ON r.id = ir.relay_id WHERE ir.identity_id = ? ORDER BY r.id",
        )?;
        let rows = stmt.query_map([identity], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
            ))
        })?;
        rows.map(|row| {
            let (id, url, read, write, inbox) = row?;
            let url = url.parse().map_err(|_| Error::BadDatabase)?;
            Ok(RelayRow {
                id,
                url,
                read,
                write,
                inbox,
            })
        })
        .collect()
    }

    /// Whether any identity follows, mutes, messages, tracks a community owned by, or locally
    /// trusts `pubkey` as a community moderator: making that key an identity too would tie the
    /// two together (INV-6).
    pub fn is_contact(&self, pubkey: &PublicKey) -> Result<bool, Error> {
        let k = pubkey.as_bytes().as_slice();
        let owner_prefix = format!("34550:{}:", pubkey.to_hex());
        Ok(self.conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM follow WHERE pubkey = ?1)
                 OR EXISTS (SELECT 1 FROM mute WHERE pubkey = ?1)
                 OR EXISTS (SELECT 1 FROM dm_message WHERE peer = ?1)
                 OR EXISTS (SELECT 1 FROM community_mod_override WHERE pubkey = ?1 AND trust != 0)
                 OR EXISTS (SELECT 1 FROM community_sub WHERE substr(community, 1, 71) = ?2)",
            params![k, owner_prefix],
            |r| r.get(0),
        )?)
    }

    /// Follow `pubkey`. Refuses the vault's own identities: the follow would put both keys in
    /// one Feed filter (INV-6).
    pub fn follow_add(&mut self, identity: i64, pubkey: &PublicKey) -> Result<(), Error> {
        if self.identity_by_pubkey(pubkey)?.is_some() {
            return Err(Error::LinksIdentities);
        }
        self.conn.execute(
            "INSERT OR IGNORE INTO follow (identity_id, pubkey) VALUES (?, ?)",
            params![identity, pubkey.as_bytes().as_slice()],
        )?;
        Ok(())
    }

    pub fn follow_remove(&mut self, identity: i64, pubkey: &PublicKey) -> Result<(), Error> {
        self.conn.execute(
            "DELETE FROM follow WHERE identity_id = ? AND pubkey = ?",
            params![identity, pubkey.as_bytes().as_slice()],
        )?;
        Ok(())
    }

    /// Mutes are local only (P-4): they hide authors from this identity's views.
    pub fn mute_add(&mut self, identity: i64, pubkey: &PublicKey) -> Result<(), Error> {
        self.conn.execute(
            "INSERT OR IGNORE INTO mute (identity_id, pubkey) VALUES (?, ?)",
            params![identity, pubkey.as_bytes().as_slice()],
        )?;
        Ok(())
    }

    pub fn mute_remove(&mut self, identity: i64, pubkey: &PublicKey) -> Result<(), Error> {
        self.conn.execute(
            "DELETE FROM mute WHERE identity_id = ? AND pubkey = ?",
            params![identity, pubkey.as_bytes().as_slice()],
        )?;
        Ok(())
    }

    pub fn mutes(&self, identity: i64) -> Result<Vec<PublicKey>, Error> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT pubkey FROM mute WHERE identity_id = ? ORDER BY pubkey")?;
        let rows = stmt.query_map([identity], |r| r.get::<_, Vec<u8>>(0))?;
        rows.map(|pk| PublicKey::from_slice(&pk?).map_err(|_| Error::BadDatabase))
            .collect()
    }

    pub fn follows(&self, identity: i64) -> Result<Vec<PublicKey>, Error> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT pubkey FROM follow WHERE identity_id = ? ORDER BY pubkey")?;
        let rows = stmt.query_map([identity], |r| r.get::<_, Vec<u8>>(0))?;
        rows.map(|pk| PublicKey::from_slice(&pk?).map_err(|_| Error::BadDatabase))
            .collect()
    }

    /// `(created_at, id)` of stored events matching `filter`, for NIP-77.
    // shortcut: narrows by kinds and authors in SQL, the rest in Rust; add tag SQL if feeds grow large.
    pub fn events_matching(&self, filter: &Filter) -> Result<Vec<(u64, [u8; 32])>, Error> {
        self.events_matching_inner(None, filter)
    }

    /// [`Self::events_matching`] scoped to `identity`: excludes events authored by other
    /// identities of this vault so NIP-77 reconciliation never hashes or offers them (INV-6).
    pub fn events_matching_for(
        &self,
        identity: i64,
        filter: &Filter,
    ) -> Result<Vec<(u64, [u8; 32])>, Error> {
        let me = self.identity_pubkey(identity)?;
        self.events_matching_inner(Some(me), filter)
    }

    fn events_matching_inner(
        &self,
        me: Option<PublicKey>,
        filter: &Filter,
    ) -> Result<Vec<(u64, [u8; 32])>, Error> {
        let mut sql = String::from("SELECT raw FROM event WHERE 1");
        let mut args: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(me) = me {
            sql.push_str(" AND (pubkey = ? OR pubkey NOT IN (SELECT pubkey FROM identity))");
            args.push(me.as_bytes().to_vec().into());
        }
        if let Some(kinds) = filter.kinds.as_ref().filter(|k| !k.is_empty()) {
            sql.push_str(&format!(
                " AND kind IN ({})",
                vec!["?"; kinds.len()].join(",")
            ));
            args.extend(kinds.iter().map(|k| i64::from(k.as_u16()).into()));
        }
        if let Some(authors) = filter.authors.as_ref().filter(|a| !a.is_empty()) {
            sql.push_str(&format!(
                " AND pubkey IN ({})",
                vec!["?"; authors.len()].join(",")
            ));
            args.extend(authors.iter().map(|a| a.as_bytes().to_vec().into()));
        }
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(args), |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for raw in rows {
            let event = Event::from_json(raw?).map_err(|_| Error::BadDatabase)?;
            if filter.match_event(&event, MatchEventOptions::new()) {
                out.push((event.created_at.as_secs(), event.id.to_bytes()));
            }
        }
        Ok(out)
    }

    pub fn event(&self, id: &EventId) -> Result<Option<Event>, Error> {
        let raw: Option<String> = self
            .conn
            .prepare_cached("SELECT raw FROM event WHERE id = ?")?
            .query_row([id.as_bytes().as_slice()], |r| r.get(0))
            .optional()?;
        raw.map(|r| Event::from_json(r).map_err(|_| Error::BadDatabase))
            .transpose()
    }

    /// The newest stored event of `kind` by `author`.
    /// Up to `limit` stored events of `author` and `kind`, newest first.
    pub fn events_by(
        &self,
        author: &PublicKey,
        kind: Kind,
        limit: u32,
    ) -> Result<Vec<Event>, Error> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT raw FROM event WHERE pubkey = ? AND kind = ? ORDER BY created_at DESC LIMIT ?",
        )?;
        let rows = stmt.query_map(
            params![
                author.as_bytes().as_slice(),
                i64::from(kind.as_u16()),
                limit
            ],
            |r| r.get::<_, String>(0),
        )?;
        rows.map(|raw| Event::from_json(raw?).map_err(|_| Error::BadDatabase))
            .collect()
    }

    pub fn mls_group_add(
        &mut self,
        identity: i64,
        group: &GroupRow,
        history: HistoryRule,
        now: u64,
    ) -> Result<(), Error> {
        let relays: Vec<String> = group.relays.iter().map(|u| u.to_string()).collect();
        self.conn.execute(
            "INSERT INTO mls_group (identity_id, group_id, nostr_group_id, relays, created_at,
             history)
             SELECT ?1, ?2, ?3, ?4, ?5, ?6 WHERE EXISTS (SELECT 1 FROM identity WHERE id = ?1)",
            params![
                identity,
                group.group_id,
                group.nostr_group_id.as_slice(),
                relays.join("\n"),
                now as i64,
                history.as_str()
            ],
        )?;
        Ok(())
    }

    /// The group's history rule as founded or joined; `None` if the identity holds no such
    /// group.
    pub fn mls_group_history(
        &self,
        identity: i64,
        group_id: &[u8],
    ) -> Result<Option<HistoryRule>, Error> {
        let rule: Option<String> = self
            .conn
            .prepare_cached("SELECT history FROM mls_group WHERE identity_id = ? AND group_id = ?")?
            .query_row(params![identity, group_id], |r| r.get(0))
            .optional()?;
        rule.map(|r| HistoryRule::parse(&r).ok_or(Error::BadDatabase))
            .transpose()
    }

    /// Delete everything this store holds of a group's history: its messages (chat, the
    /// channel directory), their encrypted-media rows, and its past-group row.
    /// `secure_delete` overwrites them.
    pub fn group_history_delete(&mut self, identity: i64, group_id: &[u8]) -> Result<u64, Error> {
        self.conn.execute(
            "DELETE FROM group_message_media WHERE identity_id = ? AND group_id = ?",
            params![identity, group_id],
        )?;
        let n = self.conn.execute(
            "DELETE FROM group_message WHERE identity_id = ? AND group_id = ?",
            params![identity, group_id],
        )?;
        self.conn.execute(
            "DELETE FROM group_past WHERE identity_id = ? AND group_id = ?",
            params![identity, group_id],
        )?;
        Ok(n as u64)
    }

    /// Everything else this store links to a group that ended under the delete rule: staged
    /// commits, our kind 445 outbox rows, 445s waiting for MDK, seen-ID reconciliation rows
    /// and backfill state. `h` is the group's tag (its 445s carry `["h", hex]`).
    pub fn group_purge(
        &mut self,
        identity: i64,
        group_id: &[u8],
        h: &[u8; 32],
    ) -> Result<(), Error> {
        let tag = format!("%[\"h\",\"{}\"]%", crate::vault::hex(h));
        self.conn.execute(
            "DELETE FROM mls_pending WHERE identity_id = ? AND group_id = ?",
            params![identity, group_id],
        )?;
        self.conn.execute(
            "DELETE FROM outbox WHERE identity_id = ? AND class = 'groups' AND event_raw LIKE ?",
            params![identity, tag],
        )?;
        self.conn.execute(
            "DELETE FROM mls_inbox WHERE identity_id = ? AND raw LIKE ?",
            params![identity, tag],
        )?;
        self.conn.execute(
            "DELETE FROM group_seen WHERE identity_id = ? AND h = ?",
            params![identity, h.as_slice()],
        )?;
        self.conn.execute(
            "DELETE FROM mls_backfill WHERE identity_id = ? AND nostr_group_id = ?",
            params![identity, h.as_slice()],
        )?;
        self.conn.execute(
            "DELETE FROM mls_backfill_epoch WHERE identity_id = ? AND nostr_group_id = ?",
            params![identity, h.as_slice()],
        )?;
        Ok(())
    }

    pub fn mls_forget_add(&mut self, identity: i64, group_id: &[u8]) -> Result<(), Error> {
        self.conn.execute(
            "INSERT OR IGNORE INTO mls_forget (identity_id, group_id) SELECT ?1, ?2
             WHERE EXISTS (SELECT 1 FROM identity WHERE id = ?1)",
            params![identity, group_id],
        )?;
        Ok(())
    }

    pub fn mls_forget_list(&self, identity: i64) -> Result<Vec<Vec<u8>>, Error> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT group_id FROM mls_forget WHERE identity_id = ?")?;
        let rows = stmt.query_map([identity], |r| r.get(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn mls_forget_done(&mut self, identity: i64, group_id: &[u8]) -> Result<(), Error> {
        self.conn.execute(
            "DELETE FROM mls_forget WHERE identity_id = ? AND group_id = ?",
            params![identity, group_id],
        )?;
        Ok(())
    }

    /// The group is ours again (re-invited and joined): no longer a past group. Its kept
    /// messages stay, now part of the live group's history.
    pub fn group_past_remove(&mut self, identity: i64, group_id: &[u8]) -> Result<(), Error> {
        self.conn.execute(
            "DELETE FROM group_past WHERE identity_id = ? AND group_id = ?",
            params![identity, group_id],
        )?;
        Ok(())
    }

    pub fn group_past_add(
        &mut self,
        identity: i64,
        group_id: &[u8],
        name: &str,
        voluntary: bool,
        now: u64,
    ) -> Result<(), Error> {
        self.conn.execute(
            "INSERT OR REPLACE INTO group_past (identity_id, group_id, name, voluntary, ended_at)
             SELECT ?1, ?2, ?3, ?4, ?5 WHERE EXISTS (SELECT 1 FROM identity WHERE id = ?1)",
            params![identity, group_id, name, voluntary, now as i64],
        )?;
        Ok(())
    }

    /// Past groups, most recently ended first.
    pub fn group_past(&self, identity: i64) -> Result<Vec<PastGroup>, Error> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT p.group_id, p.name, p.voluntary, p.ended_at,
               (SELECT count(*) FROM group_message m WHERE m.identity_id = p.identity_id
                AND m.group_id = p.group_id AND m.kind = 9 AND m.invalid = 0)
             FROM group_past p WHERE p.identity_id = ? ORDER BY p.ended_at DESC, p.group_id",
        )?;
        let rows = stmt.query_map([identity], |r| {
            Ok(PastGroup {
                group_id: r.get(0)?,
                name: r.get(1)?,
                voluntary: r.get(2)?,
                ended_at: r.get::<_, i64>(3)? as u64,
                messages: r.get::<_, i64>(4)? as u64,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn group_past_has(&self, identity: i64, group_id: &[u8]) -> Result<bool, Error> {
        Ok(self
            .conn
            .prepare_cached("SELECT 1 FROM group_past WHERE identity_id = ? AND group_id = ?")?
            .query_row(params![identity, group_id], |_| Ok(()))
            .optional()?
            .is_some())
    }

    pub fn mls_pending_add(
        &mut self,
        identity: i64,
        pending_ref: u64,
        group_id: &[u8],
        commit_id: &EventId,
        welcomes: &[(String, Vec<String>)],
    ) -> Result<(), Error> {
        let welcomes = serde_json::to_string(welcomes).map_err(|_| Error::BadDatabase)?;
        self.conn.execute(
            "INSERT INTO mls_pending (identity_id, pending_ref, group_id, commit_id, welcomes)
             VALUES (?, ?, ?, ?, ?)",
            params![
                identity,
                pending_ref as i64,
                group_id,
                commit_id.as_bytes().as_slice(),
                welcomes
            ],
        )?;
        Ok(())
    }

    /// Every staged group change of every identity.
    pub fn mls_pending_all(&self) -> Result<Vec<PendingCommit>, Error> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT identity_id, pending_ref, group_id, commit_id, welcomes FROM mls_pending
             ORDER BY identity_id, pending_ref",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, Vec<u8>>(3)?,
                r.get::<_, String>(4)?,
            ))
        })?;
        rows.map(|row| {
            let (identity, pending_ref, group_id, commit, welcomes) = row?;
            Ok(PendingCommit {
                identity,
                pending_ref: pending_ref as u64,
                group_id,
                commit_id: EventId::from_slice(&commit).map_err(|_| Error::BadDatabase)?,
                welcomes: serde_json::from_str(&welcomes).map_err(|_| Error::BadDatabase)?,
            })
        })
        .collect()
    }

    pub fn mls_pending_remove(&mut self, identity: i64, pending_ref: u64) -> Result<(), Error> {
        self.conn.execute(
            "DELETE FROM mls_pending WHERE identity_id = ? AND pending_ref = ?",
            params![identity, pending_ref as i64],
        )?;
        Ok(())
    }

    /// Release a welcome for mining ([`crate::Core::welcome_next`]).
    pub fn group_welcome_add(
        &mut self,
        identity: i64,
        placeholder: &str,
        urls: &[String],
    ) -> Result<(), Error> {
        let urls = serde_json::to_string(urls).map_err(|_| Error::BadDatabase)?;
        self.conn.execute(
            "INSERT INTO group_welcome (identity_id, placeholder, urls) VALUES (?, ?, ?)",
            params![identity, placeholder, urls],
        )?;
        Ok(())
    }

    /// The oldest released welcome.
    pub fn group_welcome_next(&self) -> Result<Option<ReleasedWelcome>, Error> {
        let row = self
            .conn
            .query_row(
                "SELECT id, identity_id, placeholder, urls FROM group_welcome ORDER BY id LIMIT 1",
                [],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                },
            )
            .optional()?;
        row.map(|(id, identity, placeholder, urls)| {
            let urls = serde_json::from_str(&urls).map_err(|_| Error::BadDatabase)?;
            Ok(ReleasedWelcome {
                id,
                identity,
                placeholder,
                urls,
            })
        })
        .transpose()
    }

    /// Run `f` as one unit: everything it wrote stays, or nothing does (a savepoint, so it
    /// nests inside other transactions).
    pub fn atomically<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.conn.execute_batch("SAVEPOINT atomically")?;
        match f(self) {
            Ok(v) => {
                self.conn.execute_batch("RELEASE atomically")?;
                Ok(v)
            }
            Err(e) => {
                let _ = self
                    .conn
                    .execute_batch("ROLLBACK TO atomically; RELEASE atomically");
                Err(e)
            }
        }
    }

    /// Forget a released welcome; whether it was still there.
    pub fn group_welcome_remove(&mut self, id: i64) -> Result<bool, Error> {
        Ok(self
            .conn
            .execute("DELETE FROM group_welcome WHERE id = ?", [id])?
            > 0)
    }

    /// Of one event's outbox rows of `class`: how many a relay accepted, how many are still
    /// queued.
    pub fn outbox_progress(
        &self,
        identity: i64,
        class: &str,
        id: &EventId,
    ) -> Result<(u32, u32), Error> {
        Ok(self
            .conn
            .prepare_cached(
                "SELECT coalesce(sum(state = 'sent'), 0), coalesce(sum(state = 'pending'), 0)
                 FROM outbox WHERE identity_id = ? AND class = ? AND event_id = ?",
            )?
            .query_row(params![identity, class, id.as_bytes().as_slice()], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?)
    }

    /// The identity's pending invitations, oldest first.
    pub fn mls_invites(&self, identity: i64) -> Result<Vec<Invite>, Error> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT wrap_id, inviter, received_at, group_id FROM mls_invite WHERE identity_id = ?
             ORDER BY received_at, wrap_id",
        )?;
        let rows = stmt.query_map([identity], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, Option<Vec<u8>>>(3)?,
            ))
        })?;
        rows.map(|row| {
            let (id, inviter, at, group) = row?;
            Ok(Invite {
                wrap_id: EventId::from_slice(&id).map_err(|_| Error::BadDatabase)?,
                inviter: PublicKey::from_slice(&inviter).map_err(|_| Error::BadDatabase)?,
                received_at: at as u64,
                group,
            })
        })
        .collect()
    }

    /// The gift wrap of one pending invitation.
    pub fn mls_invite_raw(
        &self,
        identity: i64,
        wrap_id: &EventId,
    ) -> Result<Option<String>, Error> {
        Ok(self
            .conn
            .prepare_cached("SELECT raw FROM mls_invite WHERE identity_id = ? AND wrap_id = ?")?
            .query_row(params![identity, wrap_id.as_bytes().as_slice()], |r| {
                r.get(0)
            })
            .optional()?)
    }

    /// Forget an answered invitation (accepted or declined; its own wrap ID stays in `dm_wrap`,
    /// so inbox sync does not bring it back). One place is free again, so the oldest invitation
    /// held back by the caps is forgotten and comes back with the next inbox sync: one, not all,
    /// so answering cannot be made to download every held wrap again.
    pub fn mls_invite_remove(&mut self, identity: i64, wrap_id: &EventId) -> Result<bool, Error> {
        self.atomically(|s| {
            let removed = s.conn.execute(
                "DELETE FROM mls_invite WHERE identity_id = ? AND wrap_id = ?",
                params![identity, wrap_id.as_bytes().as_slice()],
            )? > 0;
            if removed {
                let oldest: Option<Vec<u8>> = s
                    .conn
                    .query_row(
                        "SELECT wrap_id FROM mls_invite_held WHERE identity_id = ?
                         ORDER BY rowid LIMIT 1",
                        [identity],
                        |r| r.get(0),
                    )
                    .optional()?;
                if let Some(w) = oldest {
                    s.conn
                        .execute("DELETE FROM dm_wrap_relay WHERE wrap_id = ?", [&w])?;
                    // Cascades to its `mls_invite_held` row.
                    s.conn.execute("DELETE FROM dm_wrap WHERE id = ?", [&w])?;
                    s.conn
                        .execute("DELETE FROM mls_invite_held WHERE wrap_id = ?", [&w])?;
                }
            }
            Ok(removed)
        })
    }

    /// Invitations held back by the caps, waiting for room.
    pub fn mls_invites_held(&self, identity: i64) -> Result<u32, Error> {
        Ok(self.conn.query_row(
            "SELECT count(*) FROM mls_invite_held WHERE identity_id = ?",
            [identity],
            |r| r.get(0),
        )?)
    }

    /// The invitation's state: `None` if there is none, `Some(None)` not reviewed yet,
    /// `Some(Some(group))` reviewed (joined locally as `group`).
    pub fn mls_invite_group(
        &self,
        identity: i64,
        wrap_id: &EventId,
    ) -> Result<Option<Option<Vec<u8>>>, Error> {
        Ok(self
            .conn
            .prepare_cached(
                "SELECT group_id FROM mls_invite WHERE identity_id = ? AND wrap_id = ?",
            )?
            .query_row(params![identity, wrap_id.as_bytes().as_slice()], |r| {
                r.get(0)
            })
            .optional()?)
    }

    /// Mark an invitation reviewed: MDK joined it locally as `group`.
    pub fn mls_invite_reviewed(
        &mut self,
        identity: i64,
        wrap_id: &EventId,
        group: &[u8],
    ) -> Result<(), Error> {
        self.conn.execute(
            "UPDATE mls_invite SET group_id = ? WHERE identity_id = ? AND wrap_id = ?",
            params![group, identity, wrap_id.as_bytes().as_slice()],
        )?;
        Ok(())
    }

    /// Whether an identity other than `identity` is in this group (same MLS id or `h` tag).
    pub fn mls_group_held_elsewhere(
        &self,
        identity: i64,
        group: &[u8],
        h: &[u8; 32],
    ) -> Result<bool, Error> {
        Ok(self.conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM mls_group WHERE identity_id <> ?
             AND (group_id = ? OR nostr_group_id = ?))",
            params![identity, group, h.as_slice()],
            |r| r.get(0),
        )?)
    }

    /// Point a group at its current `h` and relays (routing may rotate with a commit), unless
    /// another identity of this vault holds that `h` (INV-6): then nothing changes.
    pub fn mls_group_follow(&mut self, identity: i64, group: &GroupRow) -> Result<Follow, Error> {
        if self.mls_group_held_elsewhere(identity, &group.group_id, &group.nostr_group_id)? {
            return Ok(Follow::LinksIdentities);
        }
        let relays: Vec<String> = group.relays.iter().map(|u| u.to_string()).collect();
        let moved = self.conn.execute(
            "UPDATE mls_group SET nostr_group_id = ?3, relays = ?4
             WHERE identity_id = ?1 AND group_id = ?2 AND (nostr_group_id <> ?3 OR relays <> ?4)",
            params![
                identity,
                group.group_id,
                group.nostr_group_id.as_slice(),
                relays.join("\n")
            ],
        )? > 0;
        Ok(if moved {
            Follow::Moved
        } else {
            Follow::Unchanged
        })
    }

    /// Forget a group this identity is no longer in. Its messages stay.
    pub fn mls_group_remove(&mut self, identity: i64, group_id: &[u8]) -> Result<bool, Error> {
        Ok(self.conn.execute(
            "DELETE FROM mls_group WHERE identity_id = ? AND group_id = ?",
            params![identity, group_id],
        )? > 0)
    }

    /// Queue a kind 445 for MDK. `false` if it is queued already or the queue is full
    /// ([`MAX_MLS_INBOX`] events or [`MAX_MLS_INBOX_BYTES`]; it is fetched again with the next
    /// catch-up).
    pub fn mls_inbox_add(&mut self, identity: i64, event: &Event) -> Result<bool, Error> {
        let raw = event.as_json();
        Ok(self.conn.execute(
            "INSERT OR IGNORE INTO mls_inbox (identity_id, event_id, raw, created_at)
             SELECT ?1, ?2, ?3, ?4 FROM (SELECT COUNT(*) AS n, COALESCE(SUM(length(raw)), 0) AS b
               FROM mls_inbox WHERE identity_id = ?1)
             WHERE n < ?5 AND b + length(?3) <= ?6",
            params![
                identity,
                event.id.as_bytes().as_slice(),
                raw,
                event.created_at.as_secs() as i64,
                MAX_MLS_INBOX,
                MAX_MLS_INBOX_BYTES
            ],
        )? > 0)
    }

    /// Record a kind 445 of group `h` as received from `relay`. `false` if it was already.
    pub fn group_seen_add(
        &mut self,
        identity: i64,
        relay: i64,
        h: &[u8; 32],
        event: &Event,
    ) -> Result<bool, Error> {
        Ok(self
            .conn
            .prepare_cached(
                "INSERT OR IGNORE INTO group_seen (identity_id, relay_id, h, id, created_at)
                 VALUES (?, ?, ?, ?, ?)",
            )?
            .execute(params![
                identity,
                relay,
                h.as_slice(),
                event.id.as_bytes().as_slice(),
                event.created_at.as_secs() as i64
            ])?
            > 0)
    }

    /// Whether this kind 445 was received from `relay` already.
    pub fn group_seen(&self, identity: i64, relay: i64, id: &EventId) -> Result<bool, Error> {
        Ok(self
            .conn
            .prepare_cached(
                "SELECT EXISTS (SELECT 1 FROM group_seen
                 WHERE identity_id = ? AND relay_id = ? AND id = ?)",
            )?
            .query_row(params![identity, relay, id.as_bytes().as_slice()], |r| {
                r.get(0)
            })?)
    }

    /// `(created_at, id)` of the kind 445s of groups `hs` received from `relay` and dated
    /// `since..=until` (the NIP-77 items of that window).
    pub fn group_seen_items(
        &self,
        identity: i64,
        relay: i64,
        hs: &[[u8; 32]],
        since: u64,
        until: u64,
    ) -> Result<Vec<(u64, [u8; 32])>, Error> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT created_at, id FROM group_seen
             WHERE identity_id = ? AND relay_id = ? AND h = ? AND created_at BETWEEN ? AND ?",
        )?;
        let mut out = Vec::new();
        for h in hs {
            let rows = stmt.query_map(
                params![identity, relay, h.as_slice(), since as i64, until as i64],
                |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, Vec<u8>>(1)?)),
            )?;
            for row in rows {
                let (at, id) = row?;
                out.push((at, id.try_into().map_err(|_| Error::BadDatabase)?));
            }
        }
        Ok(out)
    }

    /// Forget what every relay served for groups `hs`: a backfill (MDK missing an epoch) then
    /// gets everything again through each relay's reconciliation, over as many passes as it
    /// takes.
    pub fn group_seen_forget_groups(
        &mut self,
        identity: i64,
        hs: &[[u8; 32]],
    ) -> Result<(), Error> {
        let mut stmt = self
            .conn
            .prepare_cached("DELETE FROM group_seen WHERE identity_id = ? AND h = ?")?;
        for h in hs {
            stmt.execute(params![identity, h.as_slice()])?;
        }
        Ok(())
    }

    /// MDK failed to ingest this kind 445 (not a malformed one): forget it as received from
    /// every relay, so reconciliation fetches it again, unless it failed [`GROUP_RETRIES`]
    /// times already. `true` if it will be fetched again.
    pub fn group_ingest_failed(
        &mut self,
        identity: i64,
        id: &EventId,
        now: u64,
    ) -> Result<bool, Error> {
        let tries: i64 = self.conn.query_row(
            "INSERT INTO group_retry (identity_id, id, tries, at) VALUES (?1, ?2, 1, ?3)
             ON CONFLICT (identity_id, id) DO UPDATE SET tries = tries + 1, at = ?3
             RETURNING tries",
            params![identity, id.as_bytes().as_slice(), now as i64],
            |r| r.get(0),
        )?;
        if tries > GROUP_RETRIES {
            return Ok(false);
        }
        self.conn.execute(
            "DELETE FROM group_seen WHERE identity_id = ? AND id = ?",
            params![identity, id.as_bytes().as_slice()],
        )?;
        Ok(true)
    }

    /// Whether this kind 445 is waiting in MDK's queue.
    pub fn mls_inbox_has(&self, identity: i64, id: &EventId) -> Result<bool, Error> {
        Ok(self
            .conn
            .prepare_cached(
                "SELECT EXISTS (SELECT 1 FROM mls_inbox WHERE identity_id = ? AND event_id = ?)",
            )?
            .query_row(params![identity, id.as_bytes().as_slice()], |r| r.get(0))?)
    }

    /// Forget received-445 records of groups the identity no longer follows and older than
    /// `before` (relays keep kind 445 for 90 days).
    pub fn group_seen_prune(&mut self, identity: i64, before: u64) -> Result<(), Error> {
        self.conn.execute(
            "DELETE FROM group_seen WHERE identity_id = ?1 AND (created_at < ?2 OR h NOT IN
               (SELECT nostr_group_id FROM mls_group WHERE identity_id = ?1))",
            params![identity, before as i64],
        )?;
        self.conn.execute(
            "DELETE FROM group_retry WHERE identity_id = ? AND at < ?",
            params![identity, before as i64],
        )?;
        Ok(())
    }

    /// Identities with kind 445s waiting for MDK.
    pub fn mls_inbox_identities(&self) -> Result<Vec<i64>, Error> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT identity_id FROM mls_inbox UNION SELECT identity_id FROM mls_forget",
        )?;
        let rows = stmt.query_map([], |r| r.get(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// One identity's queued kind 445s in the order they arrived (MDK sequences them; the
    /// sender's own `created_at` is not trusted for order).
    pub fn mls_inbox_take(
        &self,
        identity: i64,
        limit: usize,
    ) -> Result<Vec<(EventId, String)>, Error> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT event_id, raw FROM mls_inbox WHERE identity_id = ? ORDER BY rowid LIMIT ?",
        )?;
        let rows = stmt.query_map(params![identity, limit as i64], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get(1)?))
        })?;
        rows.map(|row| {
            let (id, raw) = row?;
            let id = EventId::from_slice(&id).map_err(|_| Error::BadDatabase)?;
            Ok((id, raw))
        })
        .collect()
    }

    pub fn mls_inbox_remove(&mut self, identity: i64, id: &EventId) -> Result<(), Error> {
        self.conn.execute(
            "DELETE FROM mls_inbox WHERE identity_id = ? AND event_id = ?",
            params![identity, id.as_bytes().as_slice()],
        )?;
        Ok(())
    }

    pub fn mls_backfill_set(&mut self, identity: i64, h: &[u8; 32], on: bool) -> Result<(), Error> {
        let sql = if on {
            "INSERT OR IGNORE INTO mls_backfill (identity_id, nostr_group_id) VALUES (?, ?)"
        } else {
            "DELETE FROM mls_backfill WHERE identity_id = ? AND nostr_group_id = ?"
        };
        self.conn.execute(sql, params![identity, h.as_slice()])?;
        Ok(())
    }

    /// Ask for a group's history (MDK misses an epoch), once per epoch: `false` if a backfill
    /// was already asked at `epoch`.
    pub fn mls_backfill_request(
        &mut self,
        identity: i64,
        h: &[u8; 32],
        epoch: u64,
    ) -> Result<bool, Error> {
        self.atomically(|s| {
            let asked = s.conn.execute(
                "INSERT INTO mls_backfill_epoch (identity_id, nostr_group_id, epoch)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT (identity_id, nostr_group_id) DO UPDATE SET epoch = ?3
                 WHERE epoch != ?3",
                params![identity, h.as_slice(), epoch as i64],
            )? > 0;
            if asked {
                s.mls_backfill_set(identity, h, true)?;
            }
            Ok(asked)
        })
    }

    pub fn mls_backfill(&self, identity: i64) -> Result<Vec<[u8; 32]>, Error> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT nostr_group_id FROM mls_backfill WHERE identity_id = ?")?;
        let rows = stmt.query_map([identity], |r| r.get::<_, Vec<u8>>(0))?;
        rows.map(|h| h?.try_into().map_err(|_| Error::BadDatabase))
            .collect()
    }

    /// Store a decrypted message; `false` if it is stored already.
    pub fn group_message_add(&mut self, identity: i64, m: &GroupMessage) -> Result<bool, Error> {
        let tags = serde_json::to_string(&m.tags).map_err(|_| Error::BadDatabase)?;
        Ok(self.conn.execute(
            "INSERT OR IGNORE INTO group_message (identity_id, group_id, message_id, sender, epoch,
             kind, tags, content, created_at, channel, ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                identity,
                m.group_id,
                m.message_id.as_slice(),
                m.sender.as_slice(),
                m.epoch as i64,
                i64::from(m.kind),
                tags,
                m.content,
                m.created_at as i64,
                m.channel,
                i64::from(crate::groups::ms_of(&m.tags))
            ],
        )? > 0)
    }

    /// Our own message: remember its inner app event id (see `app_id` in the schema).
    pub fn group_message_app_id(
        &mut self,
        identity: i64,
        message_id: &[u8],
        app_id: &[u8],
    ) -> Result<(), Error> {
        self.conn.execute(
            "UPDATE group_message SET app_id = ? WHERE identity_id = ? AND message_id = ?",
            params![app_id, identity, message_id],
        )?;
        Ok(())
    }

    /// A send MDK held back went out as the kind 445 `message_id`: the row takes that id, so
    /// its delivery and a withdrawal by MDK find it. Sent again after a withdrawal (MDK
    /// regenerates a message whose epoch lost), it is shown again.
    pub fn group_message_sent(
        &mut self,
        identity: i64,
        app_id: &[u8],
        message_id: &[u8],
    ) -> Result<bool, Error> {
        Ok(self.conn.execute(
            "UPDATE OR IGNORE group_message SET message_id = ?, invalid = 0
             WHERE identity_id = ? AND app_id = ? AND message_id != ?",
            params![message_id, identity, app_id, message_id],
        )? > 0)
    }

    /// Withdraw a group message on fork/reorg rollback (`AppMessageInvalidated`): marks
    /// `group_message.invalid = 1`, deletes its `group_message_media` rows, and returns every
    /// `(group_id, ciphertext_sha256)` pair that is no longer referenced by any remaining row
    /// for `(identity, group_id)` so the caller can purge it from `MediaCache`.
    pub fn group_message_invalidate(
        &mut self,
        identity: i64,
        message_id: &[u8],
    ) -> Result<Vec<(Vec<u8>, String)>, Error> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "UPDATE group_message SET invalid = 1 WHERE identity_id = ? AND message_id = ?",
            params![identity, message_id],
        )?;
        let affected: Vec<(Vec<u8>, String)> = {
            let mut stmt = tx.prepare_cached(
                "SELECT DISTINCT group_id, ciphertext_sha256
                   FROM group_message_media
                  WHERE identity_id = ?1 AND msg_id = ?2",
            )?;
            let rows = stmt.query_map(params![identity, message_id], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, String>(1)?))
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        tx.execute(
            "DELETE FROM group_message_media WHERE identity_id = ?1 AND msg_id = ?2",
            params![identity, message_id],
        )?;
        let mut unreferenced = Vec::new();
        for (gid, ct_hash) in affected {
            let still_used: bool = tx
                .prepare_cached(
                    "SELECT EXISTS(
                       SELECT 1 FROM group_message_media
                        WHERE identity_id = ?1 AND group_id = ?2 AND ciphertext_sha256 = ?3
                     )",
                )?
                .query_row(params![identity, gid.as_slice(), ct_hash.as_str()], |r| {
                    r.get(0)
                })?;
            if !still_used {
                unreferenced.push((gid, ct_hash));
            }
        }
        tx.commit()?;
        Ok(unreferenced)
    }

    /// Store parsed Marmot `encrypted-media-v2` attachments for a group message.
    pub fn group_message_media_add(
        &mut self,
        identity: i64,
        group_id: &[u8],
        msg_id: &[u8],
        entries: &[NewGroupMessageMedia],
    ) -> Result<(), Error> {
        if entries.is_empty() {
            return Ok(());
        }
        let tx = self.conn.transaction()?;
        for e in entries {
            let loc_json = serde_json::to_string(&e.locators).map_err(|_| Error::BadDatabase)?;
            let (w, h) = match e.dim {
                Some((w, h)) => (Some(i64::from(w)), Some(i64::from(h))),
                None => (None, None),
            };
            let key_slice = e.file_key.as_ref().map(|k| k.as_slice());
            tx.prepare_cached(
                "INSERT OR REPLACE INTO group_message_media
                   (identity_id, group_id, msg_id, ord, locator_urls_json, ciphertext_sha256,
                    plaintext_sha256, nonce_hex, mime, filename, width, height, file_key_blob)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            )?
            .execute(params![
                identity,
                group_id,
                msg_id,
                i64::from(e.ord),
                loc_json,
                e.ciphertext_sha256,
                e.plaintext_sha256,
                e.nonce_hex,
                e.mime,
                e.filename,
                w,
                h,
                key_slice,
            ])?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Load public-view attachment metadata for one group message (no keys/nonces).
    pub fn group_message_media_for_msg(
        &self,
        identity: i64,
        group_id: &[u8],
        msg_id: &[u8],
    ) -> Result<Vec<GroupMediaAttachment>, Error> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT ord, locator_urls_json, ciphertext_sha256, plaintext_sha256,
                    mime, filename, width, height
               FROM group_message_media
              WHERE identity_id = ?1 AND group_id = ?2 AND msg_id = ?3
              ORDER BY ord",
        )?;
        let rows = stmt
            .query_map(params![identity, group_id, msg_id], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, Option<i64>>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut out = Vec::with_capacity(rows.len());
        for (ord, loc_json, ct_hash, pt_hash, mime, filename, w, h) in rows {
            let Ok(ord) = u32::try_from(ord) else {
                continue;
            };
            let pairs = parse_locator_pairs_json(&loc_json);
            let locators = onion_blossom_locators_from_pairs(&pairs, &ct_hash);
            let dim = match (w, h) {
                (Some(w), Some(h)) if w > 0 && h > 0 => {
                    Some((u32::try_from(w).unwrap_or(0), u32::try_from(h).unwrap_or(0)))
                        .filter(|(w, h)| *w > 0 && *h > 0)
                }
                _ => None,
            };
            out.push(GroupMediaAttachment {
                ord,
                locators,
                ciphertext_sha256: ct_hash,
                plaintext_sha256: pt_hash,
                mime,
                filename,
                dim,
            });
        }
        Ok(out)
    }

    /// Load one valid group message's attachment metadata + optional stored `file_key` for fetch.
    pub fn group_message_media_row(
        &self,
        identity: i64,
        group_id: &[u8],
        msg_id: &[u8],
        ord: u32,
    ) -> Result<Option<GroupMessageMediaSecretRow>, Error> {
        let row = self
            .conn
            .prepare_cached(
                "SELECT m.epoch, gm.locator_urls_json, gm.ciphertext_sha256, gm.plaintext_sha256,
                        gm.nonce_hex, gm.mime, gm.filename, gm.width, gm.height, gm.file_key_blob
                   FROM group_message_media gm
                   JOIN group_message m
                     ON m.identity_id = gm.identity_id
                    AND m.group_id = gm.group_id
                    AND m.message_id = gm.msg_id
                  WHERE gm.identity_id = ?1
                    AND gm.group_id = ?2
                    AND gm.msg_id = ?3
                    AND gm.ord = ?4
                    AND m.invalid = 0",
            )?
            .query_row(params![identity, group_id, msg_id, i64::from(ord)], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                    r.get::<_, Option<i64>>(8)?,
                    r.get::<_, Option<Vec<u8>>>(9)?,
                ))
            })
            .optional()?;
        let Some((epoch, loc_json, ct_hash, pt_hash, nonce_hex, mime, filename, w, h, key_raw)) =
            row
        else {
            return Ok(None);
        };
        let Some(nonce) = hex_decode_fixed::<12>(&nonce_hex) else {
            return Err(Error::BadDatabase);
        };
        let file_key = match key_raw {
            Some(bytes) => {
                let mut v = Zeroizing::new(bytes);
                let arr: [u8; 32] = v.as_slice().try_into().map_err(|_| Error::BadDatabase)?;
                v.clear();
                Some(Zeroizing::new(arr))
            }
            None => None,
        };
        let dim = match (w, h) {
            (Some(w), Some(h)) if w > 0 && h > 0 => {
                Some((u32::try_from(w).unwrap_or(0), u32::try_from(h).unwrap_or(0)))
                    .filter(|(w, h)| *w > 0 && *h > 0)
            }
            _ => None,
        };
        Ok(Some(GroupMessageMediaSecretRow {
            group_id: group_id.to_vec(),
            msg_id: msg_id.to_vec(),
            ord,
            epoch: epoch.max(0) as u64,
            locators: parse_locator_pairs_json(&loc_json),
            ciphertext_sha256: ct_hash,
            plaintext_sha256: pt_hash,
            nonce,
            mime,
            filename,
            dim,
            file_key,
        }))
    }

    /// True iff at least one non-invalidated group message for `(identity, group_id)` still
    /// references `ciphertext_sha256` (TOCTOU guard for off-lock fetches vs `AppMessageInvalidated`).
    pub fn group_message_media_has_valid(
        &self,
        identity: i64,
        group_id: &[u8],
        ciphertext_sha256: &str,
    ) -> Result<bool, Error> {
        Ok(self
            .conn
            .prepare_cached(
                "SELECT EXISTS(
                   SELECT 1
                     FROM group_message_media gm
                     JOIN group_message m
                       ON m.identity_id = gm.identity_id
                      AND m.group_id = gm.group_id
                      AND m.message_id = gm.msg_id
                    WHERE gm.identity_id = ?1
                      AND gm.group_id = ?2
                      AND gm.ciphertext_sha256 = ?3
                      AND m.invalid = 0
                 )",
            )?
            .query_row(params![identity, group_id, ciphertext_sha256], |r| r.get(0))?)
    }

    /// Backfill a lazily derived `file_key` for a stored group attachment row.
    pub fn group_message_media_set_key(
        &mut self,
        identity: i64,
        group_id: &[u8],
        msg_id: &[u8],
        ord: u32,
        key: &[u8; 32],
    ) -> Result<(), Error> {
        self.conn.execute(
            "UPDATE group_message_media
                SET file_key_blob = ?1
              WHERE identity_id = ?2 AND group_id = ?3 AND msg_id = ?4 AND ord = ?5",
            params![key.as_slice(), identity, group_id, msg_id, i64::from(ord)],
        )?;
        Ok(())
    }

    /// A channel's newest `limit` chat messages (kind 9) that MDK has not withdrawn, oldest
    /// first. `channel` `""` is the default channel.
    pub fn group_messages(
        &self,
        identity: i64,
        group_id: &[u8],
        channel: &str,
        before: Option<&MessageCursor>,
        limit: usize,
    ) -> Result<Vec<GroupMessage>, Error> {
        // Without a cursor, one past every message: (created_at, ms, message_id) compare as
        // a row, in the order the list is shown.
        let (at, ms, id) = match before {
            Some(c) => (c.created_at as i64, i64::from(c.ms), c.message_id.clone()),
            None => (i64::MAX, 0, Vec::new()),
        };
        let mut stmt = self.conn.prepare_cached(
            "SELECT message_id, sender, epoch, kind, tags, content, created_at FROM group_message
             WHERE identity_id = ? AND group_id = ? AND kind = 9 AND channel = ? AND invalid = 0
               AND (created_at, ms, message_id) < (?, ?, ?)
             ORDER BY created_at DESC, ms DESC, message_id DESC LIMIT ?",
        )?;
        let rows = stmt.query_map(
            params![identity, group_id, channel, at, ms, id, limit as i64],
            row_message,
        )?;
        let mut out = rows
            .map(|row| message_from(row?, group_id, channel))
            .collect::<Result<Vec<_>, Error>>()?;
        out.reverse();
        for m in &mut out {
            m.media = self.group_message_media_for_msg(identity, group_id, &m.message_id)?;
        }
        Ok(out)
    }

    /// `sender`'s newest chat message (kind 9) in a channel, withdrawn ones included, as
    /// `(created_at, ms)`: [`crate::Core::group_send`] orders the next one after it.
    pub fn group_last_sent(
        &self,
        identity: i64,
        group_id: &[u8],
        channel: &str,
        sender: &[u8],
    ) -> Result<Option<(u64, u16)>, Error> {
        let at: Option<(i64, i64)> = self
            .conn
            .prepare_cached(
                "SELECT created_at, ms FROM group_message
                 WHERE identity_id = ? AND group_id = ? AND kind = 9 AND channel = ? AND sender = ?
                 ORDER BY created_at DESC, ms DESC LIMIT 1",
            )?
            .query_row(params![identity, group_id, channel, sender], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?;
        Ok(at.map(|(t, ms)| (t.max(0) as u64, u16::try_from(ms).unwrap_or(0))))
    }

    /// The newest kind 30078 with `d` tag `d` from one of `senders`, dated at most `latest`,
    /// that MDK has not withdrawn (the channel directory: the newest from a current admin
    /// wins). One index lookup per sender, so others' events cost nothing here.
    pub fn group_app_data(
        &self,
        identity: i64,
        group_id: &[u8],
        d: &str,
        senders: &[[u8; 32]],
        latest: u64,
    ) -> Result<Option<GroupMessage>, Error> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT message_id, sender, epoch, kind, tags, content, created_at FROM group_message
             WHERE identity_id = ? AND group_id = ? AND kind = 30078 AND channel = ?
             AND sender = ? AND created_at <= ? AND invalid = 0
             ORDER BY created_at DESC, message_id DESC LIMIT 1",
        )?;
        let latest = i64::try_from(latest).unwrap_or(i64::MAX);
        let mut best: Option<MessageRow> = None;
        for sender in senders {
            let row = stmt
                .query_row(
                    params![identity, group_id, d, sender.as_slice(), latest],
                    row_message,
                )
                .optional()?;
            if let Some(row) = row
                && best.as_ref().is_none_or(|b| (row.6, &row.0) > (b.6, &b.0))
            {
                best = Some(row);
            }
        }
        best.map(|r| message_from(r, group_id, d)).transpose()
    }

    /// The identity's groups, oldest first.
    pub fn mls_groups(&self, identity: i64) -> Result<Vec<GroupRow>, Error> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT group_id, nostr_group_id, relays FROM mls_group WHERE identity_id = ?
             ORDER BY created_at, group_id",
        )?;
        let rows = stmt.query_map([identity], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        rows.map(|row| {
            let (group_id, h, relays) = row?;
            Ok(GroupRow {
                group_id,
                nostr_group_id: h.try_into().map_err(|_| Error::BadDatabase)?,
                relays: relays
                    .lines()
                    .map(|u| u.parse().map_err(|_| Error::BadDatabase))
                    .collect::<Result<_, _>>()?,
            })
        })
        .collect()
    }

    pub fn latest_event(&self, author: &PublicKey, kind: Kind) -> Result<Option<Event>, Error> {
        let raw: Option<String> = self
            .conn
            .prepare_cached(
                "SELECT raw FROM event WHERE pubkey = ? AND kind = ? ORDER BY created_at DESC LIMIT 1",
            )?
            .query_row(
                params![author.as_bytes().as_slice(), i64::from(kind.as_u16())],
                |r| r.get(0),
            )
            .optional()?;
        raw.map(|r| Event::from_json(r).map_err(|_| Error::BadDatabase))
            .transpose()
    }

    /// Write relays an author announced in their stored kind 10002 (NIP-65): `r` tags with
    /// no marker or with `write`.
    pub fn author_write_relays(&self, author: &PublicKey) -> Result<Vec<String>, Error> {
        let raw: Option<String> = self
            .conn
            .prepare_cached("SELECT raw FROM event WHERE pubkey = ? AND kind = 10002")?
            .query_row([author.as_bytes().as_slice()], |r| r.get(0))
            .optional()?;
        let Some(raw) = raw else { return Ok(vec![]) };
        let event = Event::from_json(raw).map_err(|_| Error::BadDatabase)?;
        Ok(event
            .tags
            .iter()
            .filter_map(|t| match t.as_slice() {
                [r, url] if r == "r" => Some(url.clone()),
                [r, url, m] if r == "r" && m == "write" => Some(url.clone()),
                _ => None,
            })
            .collect())
    }

    /// Inbox relays someone announced in their stored kind 10050 (NIP-17), onion URLs only
    /// (P-1, P-7).
    pub fn inbox_relays(&self, author: &PublicKey) -> Result<Vec<OnionUrl>, Error> {
        let raw: Option<String> = self
            .conn
            .prepare_cached("SELECT raw FROM event WHERE pubkey = ? AND kind = 10050")?
            .query_row([author.as_bytes().as_slice()], |r| r.get(0))
            .optional()?;
        let Some(raw) = raw else { return Ok(vec![]) };
        let event = Event::from_json(raw).map_err(|_| Error::BadDatabase)?;
        Ok(nostr::nips::nip17::extract_relay_list(&event)
            .filter_map(|u| u.as_str().trim_end_matches('/').parse().ok())
            .collect())
    }

    /// `(created_at, id)` of the gift wraps `relay` has served to `identity`, for inbox
    /// negentropy.
    pub fn dm_wrap_items(&self, identity: i64, relay: i64) -> Result<Vec<(u64, [u8; 32])>, Error> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT w.created_at, w.id FROM dm_wrap w JOIN dm_wrap_relay r ON r.wrap_id = w.id
             WHERE w.identity_id = ? AND r.relay_id = ?",
        )?;
        let rows = stmt.query_map([identity, relay], |r| {
            Ok((r.get::<_, i64>(0)? as u64, r.get::<_, Vec<u8>>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (at, id) = row?;
            out.push((at, id.try_into().map_err(|_| Error::BadDatabase)?));
        }
        Ok(out)
    }

    /// One conversation, oldest first.
    pub fn dm_messages(&self, identity: i64, peer: &PublicKey) -> Result<Vec<DmMessage>, Error> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT rumor_id, sender, created_at, content, state FROM dm_message
             WHERE identity_id = ? AND peer = ? ORDER BY created_at, id",
        )?;
        let rows = stmt.query_map(params![identity, peer.as_bytes().as_slice()], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, i64>(2)?,
                r.get(3)?,
                r.get(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, sender, at, content, state) = row?;
            let rumor_id = EventId::from_slice(&id).map_err(|_| Error::BadDatabase)?;
            let media = self.dm_media_for_msg(identity, &rumor_id)?;
            out.push(DmMessage {
                rumor_id,
                sender: PublicKey::from_slice(&sender).map_err(|_| Error::BadDatabase)?,
                created_at: at as u64,
                content,
                state,
                truncated: false,
                delivery: None,
                media,
            });
        }
        Ok(out)
    }

    /// Public-view attachment metadata for one NIP-17 `kind:15` DM message (no key/nonce).
    pub fn dm_media_for_msg(
        &self,
        identity: i64,
        rumor_id: &EventId,
    ) -> Result<Option<DmMediaAttachment>, Error> {
        let row = self
            .conn
            .prepare_cached(
                "SELECT url, fallbacks_json, ciphertext_sha256, plaintext_sha256,
                        mime, size, width, height
                   FROM dm_media
                  WHERE identity_id = ?1 AND rumor_id = ?2",
            )?
            .query_row(params![identity, rumor_id.as_bytes().as_slice()], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                    r.get::<_, Option<i64>>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                ))
            })
            .optional()?;
        let Some((raw_url, fb_json, ct_hash, pt_hash, mime, size, w, h)) = row else {
            return Ok(None);
        };
        let Ok(url) = raw_url.parse::<OnionBlobUrl>() else {
            return Ok(None);
        };
        let dim = match (w, h) {
            (Some(w), Some(h)) if w > 0 && h > 0 => {
                Some((u32::try_from(w).unwrap_or(0), u32::try_from(h).unwrap_or(0)))
                    .filter(|(w, h)| *w > 0 && *h > 0)
            }
            _ => None,
        };
        Ok(Some(DmMediaAttachment {
            url,
            fallbacks: parse_fallbacks_json(&fb_json),
            ciphertext_sha256: ct_hash,
            plaintext_sha256: pt_hash,
            mime,
            size: size.filter(|&n| n > 0).map(|n| n as u64),
            dim,
        }))
    }

    /// Load a NIP-17 `kind:15` DM media row including its AES-256-GCM key & nonce for fetch.
    pub fn dm_media_row(
        &self,
        identity: i64,
        rumor_id: &EventId,
    ) -> Result<Option<DmMediaSecretRow>, Error> {
        let row = self
            .conn
            .prepare_cached(
                "SELECT m.peer, m.sender, dm.url, dm.fallbacks_json, dm.ciphertext_sha256,
                        dm.plaintext_sha256, dm.mime, dm.size, dm.width, dm.height,
                        dm.key_blob, dm.nonce_blob
                   FROM dm_media dm
                   JOIN dm_message m
                     ON m.identity_id = dm.identity_id
                    AND m.rumor_id = dm.rumor_id
                  WHERE dm.identity_id = ?1 AND dm.rumor_id = ?2",
            )?
            .query_row(params![identity, rumor_id.as_bytes().as_slice()], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                    r.get::<_, Option<i64>>(8)?,
                    r.get::<_, Option<i64>>(9)?,
                    r.get::<_, Vec<u8>>(10)?,
                    r.get::<_, Vec<u8>>(11)?,
                ))
            })
            .optional()?;
        let Some((
            peer_raw,
            sender_raw,
            raw_url,
            fb_json,
            ct_hash,
            pt_hash,
            mime,
            size,
            w,
            h,
            key_raw,
            nonce_raw,
        )) = row
        else {
            return Ok(None);
        };
        let peer = PublicKey::from_slice(&peer_raw).map_err(|_| Error::BadDatabase)?;
        let sender = PublicKey::from_slice(&sender_raw).map_err(|_| Error::BadDatabase)?;
        let url: OnionBlobUrl = raw_url.parse().map_err(|_| Error::BadDatabase)?;
        let mut key_vec = Zeroizing::new(key_raw);
        let key_arr: [u8; 32] = key_vec
            .as_slice()
            .try_into()
            .map_err(|_| Error::BadDatabase)?;
        key_vec.clear();
        let mut nonce_vec = Zeroizing::new(nonce_raw);
        let nonce_arr: [u8; 12] = nonce_vec
            .as_slice()
            .try_into()
            .map_err(|_| Error::BadDatabase)?;
        nonce_vec.clear();
        let dim = match (w, h) {
            (Some(w), Some(h)) if w > 0 && h > 0 => {
                Some((u32::try_from(w).unwrap_or(0), u32::try_from(h).unwrap_or(0)))
                    .filter(|(w, h)| *w > 0 && *h > 0)
            }
            _ => None,
        };
        Ok(Some(DmMediaSecretRow {
            rumor_id: *rumor_id,
            peer,
            sender,
            url,
            fallbacks: parse_fallbacks_json(&fb_json),
            ciphertext_sha256: ct_hash,
            plaintext_sha256: pt_hash,
            mime,
            size: size.filter(|&n| n > 0).map(|n| n as u64),
            dim,
            key: Zeroizing::new(key_arr),
            nonce: nonce_arr,
        }))
    }

    /// Links a sent message to the wrap addressed to the peer.
    pub fn dm_sent_add(
        &mut self,
        identity: i64,
        rumor: &EventId,
        wrap: &EventId,
    ) -> Result<(), Error> {
        self.conn.execute(
            "INSERT OR IGNORE INTO dm_sent (identity_id, rumor_id, wrap_id) VALUES (?, ?, ?)",
            params![
                identity,
                rumor.as_bytes().as_slice(),
                wrap.as_bytes().as_slice()
            ],
        )?;
        Ok(())
    }

    /// Delivery of a sent message's peer wrap; `None` if it was sent before `dm_sent` existed.
    pub fn dm_delivery(&self, identity: i64, rumor: &EventId) -> Result<Option<Delivery>, Error> {
        let wrap: Option<Vec<u8>> = self
            .conn
            .prepare_cached("SELECT wrap_id FROM dm_sent WHERE identity_id = ? AND rumor_id = ?")?
            .query_row(params![identity, rumor.as_bytes().as_slice()], |r| r.get(0))
            .optional()?;
        let Some(wrap) = wrap else {
            return Ok(None);
        };
        let wrap = EventId::from_slice(&wrap).map_err(|_| Error::BadDatabase)?;
        Ok(Some(
            self.event_delivery(identity, &wrap, "oneshot")?
                .unwrap_or_default(),
        ))
    }

    /// Delivery of one of the identity's events per relay, from its outbox rows of `class`
    /// (a note: `identity`; repair copies on Oneshot are not counted). A relay counts once, by
    /// its best row: sent, else queued, else failed (repair may queue it there again).
    /// `None`: never queued.
    pub fn event_delivery(
        &self,
        identity: i64,
        id: &EventId,
        class: &str,
    ) -> Result<Option<Delivery>, Error> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT max(CASE state WHEN 'sent' THEN 2 WHEN 'pending' THEN 1 ELSE 0 END)
             FROM outbox WHERE identity_id = ? AND event_id = ? AND class = ?
             GROUP BY relay_id",
        )?;
        let mut d = None::<Delivery>;
        for best in stmt.query_map(params![identity, id.as_bytes().as_slice(), class], |r| {
            r.get::<_, i64>(0)
        })? {
            let d = d.get_or_insert_default();
            match best? {
                2 => d.sent += 1,
                1 => d.queued += 1,
                _ => d.failed += 1,
            }
        }
        Ok(d)
    }

    /// Peers this identity has messages with, newest conversation first, at most `limit`.
    pub fn dm_conversations(
        &self,
        identity: i64,
        limit: u32,
    ) -> Result<Vec<(PublicKey, u64)>, Error> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT peer, max(created_at) AS last FROM dm_message WHERE identity_id = ?
             GROUP BY peer ORDER BY last DESC, peer LIMIT ?",
        )?;
        let rows = stmt.query_map(params![identity, limit], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?))
        })?;
        rows.map(|row| {
            let (peer, last) = row?;
            Ok((
                PublicKey::from_slice(&peer).map_err(|_| Error::BadDatabase)?,
                last as u64,
            ))
        })
        .collect()
    }

    /// `created_at` of the stored version of a replaceable (`d_tag = ""`) or addressable event.
    pub fn latest_replaceable(
        &self,
        author: &PublicKey,
        kind: Kind,
        d_tag: &str,
    ) -> Result<Option<u64>, Error> {
        let at: Option<i64> = self
            .conn
            .prepare_cached(
                "SELECT max(created_at) FROM event WHERE pubkey = ? AND kind = ? AND d_tag = ?",
            )?
            .query_row(
                params![
                    author.as_bytes().as_slice(),
                    i64::from(kind.as_u16()),
                    d_tag
                ],
                |r| r.get(0),
            )?;
        Ok(at.map(|t| t as u64))
    }

    /// Whether `pubkey` belongs to one of this vault's identities.
    pub fn identity_by_pubkey(&self, pubkey: &PublicKey) -> Result<Option<i64>, Error> {
        Ok(self
            .conn
            .prepare_cached("SELECT id FROM identity WHERE pubkey = ?")?
            .query_row([pubkey.as_bytes().as_slice()], |r| r.get(0))
            .optional()?)
    }

    pub fn outbox_add(
        &mut self,
        identity: i64,
        class: &str,
        relay: i64,
        event: &Event,
        not_before: u64,
    ) -> Result<(), Error> {
        self.conn.execute(
            // Never for a deleted identity: a task stopping as it is deleted may still get here.
            "INSERT INTO outbox (identity_id, class, relay_id, event_id, event_raw, not_before, state)
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, 'pending' WHERE EXISTS (SELECT 1 FROM identity WHERE id = ?1)",
            params![
                identity,
                class,
                relay,
                event.id.as_bytes().as_slice(),
                event.as_json(),
                not_before as i64
            ],
        )?;
        Ok(())
    }

    /// Pending rows of one class for one relay, earliest `not_before` first.
    pub fn outbox_pending(
        &self,
        identity: i64,
        class: &str,
        relay: i64,
    ) -> Result<Vec<OutboxRow>, Error> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT id, identity_id, class, relay_id, event_raw, not_before, attempts FROM outbox
             WHERE identity_id = ? AND class = ? AND relay_id = ? AND state = 'pending'
             ORDER BY not_before, id",
        )?;
        let rows = stmt.query_map(params![identity, class, relay], |r| {
            Ok(OutboxRow {
                id: r.get(0)?,
                identity_id: r.get(1)?,
                class: r.get(2)?,
                relay_id: r.get(3)?,
                event_raw: r.get(4)?,
                not_before: r.get::<_, i64>(5)? as u64,
                attempts: r.get(6)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Due Oneshot rows of every identity, with their relay's URL, earliest first. The relay
    /// need not be attached to the identity (a peer's inbox relay).
    pub fn outbox_due_oneshot(
        &self,
        now_ms: u64,
        limit: usize,
    ) -> Result<Vec<(OutboxRow, OnionUrl)>, Error> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT o.id, o.identity_id, o.class, o.relay_id, o.event_raw, o.not_before,
                    o.attempts, r.url
             FROM outbox o JOIN relay r ON r.id = o.relay_id JOIN identity i ON i.id = o.identity_id
             WHERE o.class = 'oneshot' AND o.state = 'pending' AND o.not_before <= ?
             ORDER BY o.not_before, o.id LIMIT ?",
        )?;
        let rows = stmt.query_map(params![now_ms as i64, limit as i64], |r| {
            Ok((
                OutboxRow {
                    id: r.get(0)?,
                    identity_id: r.get(1)?,
                    class: r.get(2)?,
                    relay_id: r.get(3)?,
                    event_raw: r.get(4)?,
                    not_before: r.get::<_, i64>(5)? as u64,
                    attempts: r.get(6)?,
                },
                r.get::<_, String>(7)?,
            ))
        })?;
        rows.map(|row| {
            let (row, url) = row?;
            Ok((row, url.parse().map_err(|_| Error::BadDatabase)?))
        })
        .collect()
    }

    /// Whether repair may queue this event for this relay again: never while a row is pending
    /// or after one failed (the relay refused it), and at most `max` times in all (a relay may
    /// accept and drop, so a sent row alone does not prove it holds the event).
    pub fn outbox_may_offer(&self, relay: i64, id: &EventId, max: u32) -> Result<bool, Error> {
        let (total, blocking): (u32, u32) = self
            .conn
            .prepare_cached(
                "SELECT count(*), coalesce(sum(state != 'sent'), 0) FROM outbox
                 WHERE relay_id = ? AND event_id = ?",
            )?
            .query_row(params![relay, id.as_bytes().as_slice()], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
        Ok(blocking == 0 && total < max)
    }

    /// Swap a re-mined event into every pending row of the original, and remember the pair.
    pub fn remined(&mut self, old: &EventId, new: &Event) -> Result<(), Error> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "UPDATE outbox SET event_raw = ?, event_id = ? WHERE event_id = ? AND state = 'pending'",
            params![new.as_json(), new.id.as_bytes().as_slice(), old.as_bytes().as_slice()],
        )?;
        tx.execute(
            "INSERT OR IGNORE INTO remined (old_id, new_id) VALUES (?, ?)",
            params![old.as_bytes().as_slice(), new.id.as_bytes().as_slice()],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Own events still queued for this relay on the Identity class. A Feed connection to that
    /// relay must not mention them yet: only their author could know them (P-6, INV-6).
    pub fn pending_for(&self, identity: i64, relay: i64) -> Result<HashSet<[u8; 32]>, Error> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT event_id FROM outbox
             WHERE identity_id = ? AND relay_id = ? AND class = 'identity' AND state = 'pending'",
        )?;
        let rows = stmt.query_map(params![identity, relay], |r| r.get::<_, Vec<u8>>(0))?;
        let mut out = HashSet::new();
        for id in rows {
            out.extend(<[u8; 32]>::try_from(id?.as_slice()).ok());
        }
        Ok(out)
    }

    /// `id` and every copy it was re-mined from or into.
    pub fn remined_group(&self, id: &EventId) -> Result<Vec<EventId>, Error> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT new_id FROM remined WHERE old_id = ?1 UNION SELECT old_id FROM remined WHERE new_id = ?1",
        )?;
        let rows = stmt.query_map([id.as_bytes().as_slice()], |r| r.get::<_, Vec<u8>>(0))?;
        let mut out = vec![*id];
        for other in rows {
            out.extend(EventId::from_slice(&other?).ok());
        }
        Ok(out)
    }

    pub fn is_remined(&self, id: &EventId) -> Result<bool, Error> {
        let id = id.as_bytes().as_slice();
        Ok(self
            .conn
            .prepare_cached("SELECT 1 FROM remined WHERE old_id = ? OR new_id = ?")?
            .query_row([id, id], |_| Ok(()))
            .optional()?
            .is_some())
    }

    /// `state`: `sent`, `failed` (with `error`) or `pending` again at `not_before` (ms);
    /// `replace` swaps in a re-mined event.
    pub fn outbox_update(
        &mut self,
        id: i64,
        state: &str,
        not_before: Option<u64>,
        replace: Option<&Event>,
        error: Option<&str>,
    ) -> Result<(), Error> {
        // Often a relay's own words: bounded, so a hostile relay cannot grow the database or
        // push `relay.list` past the IPC line limit.
        let error = error.map(|e| &e[..e.floor_char_boundary(MAX_ERROR)]);
        self.conn.execute(
            "UPDATE outbox SET state = ?, attempts = attempts + 1, last_error = ?,
               not_before = coalesce(?, not_before), event_raw = coalesce(?, event_raw),
               event_id = coalesce(?, event_id)
             WHERE id = ?",
            params![
                state,
                error,
                not_before.map(|t| t as i64),
                replace.map(|e| e.as_json()),
                replace.map(|e| e.id.as_bytes().to_vec()),
                id
            ],
        )?;
        Ok(())
    }

    /// Relay health (guide 10.5): a success resets the failure count.
    pub fn relay_health(&mut self, relay: i64, ok: bool, now: u64) -> Result<(), Error> {
        if ok {
            self.conn.execute(
                "UPDATE relay SET last_ok_at = ?, fail_count = 0 WHERE id = ?",
                params![now as i64, relay],
            )?;
        } else {
            self.conn.execute(
                "UPDATE relay SET fail_count = fail_count + 1 WHERE id = ?",
                [relay],
            )?;
        }
        Ok(())
    }

    pub fn sync_state(
        &self,
        identity: i64,
        relay: i64,
        class: &str,
        filter_hash: &[u8],
    ) -> Result<Option<u64>, Error> {
        Ok(self
            .conn
            .prepare_cached(
                "SELECT last_synced_at FROM sync_state
                 WHERE identity_id = ? AND relay_id = ? AND class = ? AND filter_hash = ?",
            )?
            .query_row(params![identity, relay, class, filter_hash], |r| {
                r.get::<_, i64>(0)
            })
            .optional()?
            .map(|t| t as u64))
    }

    /// Track a community for `identity` with the default moderation view (`all_except_hidden`).
    pub fn community_join(
        &mut self,
        identity: i64,
        community: &str,
        now: u64,
    ) -> Result<(), Error> {
        self.conn.execute(
            "INSERT OR IGNORE INTO community_sub (identity_id, community, view, joined_at)
             VALUES (?, ?, 'all_except_hidden', ?)",
            params![identity, community, now as i64],
        )?;
        Ok(())
    }

    /// Stop tracking a community for `identity`. Stored events are never removed.
    pub fn community_leave(&mut self, identity: i64, community: &str) -> Result<bool, Error> {
        let n = self.conn.execute(
            "DELETE FROM community_sub WHERE identity_id = ? AND community = ?",
            params![identity, community],
        )?;
        Ok(n > 0)
    }

    /// Whether `identity` tracks `community`.
    pub fn community_is_joined(&self, identity: i64, community: &str) -> Result<bool, Error> {
        Ok(self
            .conn
            .prepare_cached("SELECT 1 FROM community_sub WHERE identity_id = ? AND community = ?")?
            .query_row(params![identity, community], |_| Ok(()))
            .optional()?
            .is_some())
    }

    /// Set `identity`'s local moderation view for `community` (also tracks it if not joined).
    pub fn community_view_set(
        &mut self,
        identity: i64,
        community: &str,
        view: &str,
        now: u64,
    ) -> Result<(), Error> {
        self.conn.execute(
            "INSERT INTO community_sub (identity_id, community, view, joined_at)
             VALUES (?, ?, ?, ?)
             ON CONFLICT (identity_id, community) DO UPDATE SET view = excluded.view",
            params![identity, community, view, now as i64],
        )?;
        Ok(())
    }

    /// `identity`'s local moderation view for `community` (defaults to `all_except_hidden`).
    pub fn community_view_get(&self, identity: i64, community: &str) -> Result<String, Error> {
        Ok(self
            .conn
            .prepare_cached(
                "SELECT view FROM community_sub WHERE identity_id = ? AND community = ?",
            )?
            .query_row(params![identity, community], |r| r.get(0))
            .optional()?
            .unwrap_or_else(|| "all_except_hidden".into()))
    }

    /// Locally add (`Some(true)`), remove (`Some(false)`), or reset (`None`) a trusted moderator
    /// override for `identity` in `community`.
    pub fn community_mod_set(
        &mut self,
        identity: i64,
        community: &str,
        pubkey: &PublicKey,
        trust: Option<bool>,
    ) -> Result<(), Error> {
        const MAX_MOD_OVERRIDES: i64 = 100;
        match trust {
            Some(t) => {
                let exists: bool = self
                    .conn
                    .prepare_cached(
                        "SELECT 1 FROM community_mod_override
                          WHERE identity_id = ? AND community = ? AND pubkey = ?",
                    )?
                    .query_row(
                        params![identity, community, pubkey.as_bytes().as_slice()],
                        |_| Ok(()),
                    )
                    .optional()?
                    .is_some();
                if !exists {
                    let count: i64 = self
                        .conn
                        .prepare_cached(
                            "SELECT COUNT(*) FROM community_mod_override
                              WHERE identity_id = ? AND community = ?",
                        )?
                        .query_row(params![identity, community], |r| r.get(0))?;
                    if count >= MAX_MOD_OVERRIDES {
                        return Err(Error::Invalid(
                            "too many local moderator overrides (at most 100)",
                        ));
                    }
                }
                self.conn.execute(
                    "INSERT INTO community_mod_override (identity_id, community, pubkey, trust)
                     VALUES (?, ?, ?, ?)
                     ON CONFLICT (identity_id, community, pubkey)
                     DO UPDATE SET trust = excluded.trust",
                    params![identity, community, pubkey.as_bytes().as_slice(), t],
                )?;
            }
            None => {
                self.conn.execute(
                    "DELETE FROM community_mod_override
                      WHERE identity_id = ? AND community = ? AND pubkey = ?",
                    params![identity, community, pubkey.as_bytes().as_slice()],
                )?;
            }
        }
        Ok(())
    }

    /// Moderators listed in the stored kind-34550 definition for `community`.
    pub fn community_def_mods(&self, community: &str) -> Result<Vec<PublicKey>, Error> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT pubkey FROM community_def_mod WHERE community = ? ORDER BY pubkey",
        )?;
        let rows = stmt.query_map([community], |r| r.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(PublicKey::from_slice(&row?).map_err(|_| Error::BadDatabase)?);
        }
        Ok(out)
    }

    /// Effective trusted moderators for `identity` in `community`:
    /// `(definition moderators ∪ locally added) \ locally removed`, excluding any pubkey that
    /// belongs to another identity of this vault (INV-6).
    pub fn community_trusted_mods(
        &self,
        identity: i64,
        community: &str,
    ) -> Result<Vec<PublicKey>, Error> {
        let me = self.identity_pubkey(identity)?;
        let mut mods: BTreeSet<PublicKey> =
            self.community_def_mods(community)?.into_iter().collect();
        let mut stmt = self.conn.prepare_cached(
            "SELECT pubkey, trust FROM community_mod_override
              WHERE identity_id = ? AND community = ?",
        )?;
        let rows = stmt.query_map(params![identity, community], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, bool>(1)?))
        })?;
        for row in rows {
            let (pk, trust) = row?;
            let pk = PublicKey::from_slice(&pk).map_err(|_| Error::BadDatabase)?;
            if trust {
                mods.insert(pk);
            } else {
                mods.remove(&pk);
            }
        }
        let mut out = Vec::with_capacity(mods.len());
        for pk in mods {
            if pk == me || self.identity_by_pubkey(&pk)?.is_none() {
                out.push(pk);
            }
        }
        Ok(out)
    }

    /// Tracked communities for `identity`, newest joined first, excluding any community owned by
    /// another identity of this vault (INV-6 defense in depth).
    pub fn communities_joined(
        &self,
        identity: i64,
        limit: usize,
    ) -> Result<Vec<crate::community::CommunityId>, Error> {
        let me = self.identity_pubkey(identity)?;
        let mut stmt = self.conn.prepare_cached(
            "SELECT community FROM community_sub
              WHERE identity_id = ?1
              ORDER BY joined_at DESC, community ASC
              LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![identity, limit as i64], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            let Some(id) = crate::community::CommunityId::parse_coord(&row?) else {
                continue;
            };
            if id.owner == me || self.identity_by_pubkey(&id.owner)?.is_none() {
                out.push(id);
            }
        }
        Ok(out)
    }

    /// Own events by `identity` that have never been delivered to or seen on any relay yet
    /// (still waiting out P-6 jitter, unrouted, or failed). Excluded from Feed and Oneshot
    /// filters so no relay learns an unpublished own ID or coordinate before publication (INV-6).
    pub fn unsent_own(&self, identity: i64) -> Result<HashSet<[u8; 32]>, Error> {
        let me = self.identity_pubkey(identity)?;
        let mut stmt = self.conn.prepare_cached(
            "SELECT e.id FROM event e
              WHERE e.pubkey = ?1
                AND NOT EXISTS (SELECT 1 FROM seen_on s WHERE s.event_rowid = e.rowid)
                AND NOT EXISTS (SELECT 1 FROM outbox o WHERE o.event_id = e.id AND o.state = 'sent')",
        )?;
        let rows = stmt.query_map([me.as_bytes().as_slice()], |r| r.get::<_, Vec<u8>>(0))?;
        let mut out = HashSet::new();
        for row in rows {
            let id: [u8; 32] = row?.try_into().map_err(|_| Error::BadDatabase)?;
            out.insert(id);
        }
        Ok(out)
    }

    /// Event ID of the stored kind-34550 definition for `community`, if any.
    pub fn community_def_event_id(&self, community: &str) -> Result<Option<[u8; 32]>, Error> {
        let row: Option<Vec<u8>> = self
            .conn
            .prepare_cached(
                "SELECT e.id FROM community_def d JOIN event e ON e.rowid = d.event_rowid
                  WHERE d.community = ?",
            )?
            .query_row([community], |r| r.get(0))
            .optional()?;
        row.map(|b| b.try_into().map_err(|_| Error::BadDatabase))
            .transpose()
    }

    /// Validated onion preferred relays stored in the latest kind-34550 definition for
    /// `community` (P-7: candidates for Oneshot lookups only).
    pub fn community_relays(&self, community: &str) -> Result<Vec<OnionUrl>, Error> {
        let raw: Option<String> = self
            .conn
            .prepare_cached("SELECT relays FROM community_def WHERE community = ?")?
            .query_row([community], |r| r.get(0))
            .optional()?;
        Ok(raw
            .map(|s| s.lines().filter_map(|l| l.parse().ok()).collect())
            .unwrap_or_default())
    }

    /// Up to `limit` newest stored kind-1111 event IDs belonging to `communities`, excluding
    /// re-mined old IDs and events authored by other vault identities (INV-6).
    pub fn community_recent_posts(
        &self,
        identity: i64,
        communities: &[String],
        limit: usize,
    ) -> Result<Vec<EventId>, Error> {
        if communities.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        let me = self.identity_pubkey(identity)?;
        let ph = vec!["?"; communities.len()].join(",");
        let sql = format!(
            "SELECT e.id FROM community_post cp
               JOIN event e ON e.rowid = cp.event_rowid
              WHERE cp.community IN ({ph})
                AND (e.pubkey = ? OR e.pubkey NOT IN (SELECT pubkey FROM identity))
                AND e.id NOT IN (SELECT old_id FROM remined)
              ORDER BY e.created_at DESC, e.rowid DESC
              LIMIT ?"
        );
        let mut args: Vec<rusqlite::types::Value> =
            communities.iter().cloned().map(Into::into).collect();
        args.push(me.as_bytes().to_vec().into());
        args.push((limit as i64).into());
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(args), |r| r.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(EventId::from_slice(&row?).map_err(|_| Error::BadDatabase)?);
        }
        Ok(out)
    }

    /// What `relay.list` shows. `since_ms`: failures queued before this are left out.
    /// Retention (guide 12.3): delete cached events by others created before `cutoff` (Unix
    /// seconds), with their derived rows. Kept: our identities' events and the replies and
    /// reactions to them (so their counts stay right), the latest replaceable and addressable
    /// events (profiles, relay lists), DMs, follows, mutes and deletion records.
    pub fn prune(&mut self, cutoff: u64) -> Result<usize, Error> {
        const OLD: &str = "created_at < ?1 AND d_tag IS NULL \
             AND pubkey NOT IN (SELECT pubkey FROM identity) \
             AND rowid NOT IN (SELECT child_rowid FROM thread_edge WHERE parent_id IN \
               (SELECT id FROM event WHERE pubkey IN (SELECT pubkey FROM identity)) \
               OR root_id IN (SELECT id FROM event WHERE pubkey IN (SELECT pubkey FROM identity))) \
             AND rowid NOT IN (SELECT event_rowid FROM community_post WHERE parent_id IN \
               (SELECT id FROM event WHERE pubkey IN (SELECT pubkey FROM identity))) \
             AND rowid NOT IN (SELECT event_rowid FROM reaction WHERE target IN \
               (SELECT id FROM event WHERE pubkey IN (SELECT pubkey FROM identity)))";
        let tx = self.conn.transaction()?;
        // Keyed by event ID, not rowid, so no cascade; counts for notes not yet here stay.
        tx.execute(
            &format!("DELETE FROM note_stat WHERE event_id IN (SELECT id FROM event WHERE {OLD})"),
            [cutoff as i64],
        )?;
        let n = tx.execute(&format!("DELETE FROM event WHERE {OLD}"), [cutoff as i64])?;
        tx.commit()?;
        Ok(n)
    }

    pub fn relay_status(&self, identity: i64, relay: i64, since_ms: u64) -> Result<Health, Error> {
        let fail_streak: i64 = self
            .conn
            .prepare_cached("SELECT fail_count FROM relay WHERE id = ?")?
            .query_row([relay], |r| r.get(0))?;
        let last: Option<i64> = self
            .conn
            .prepare_cached(
                "SELECT max(last_synced_at) FROM sync_state WHERE identity_id = ? AND relay_id = ?",
            )?
            .query_row(params![identity, relay], |r| r.get(0))?;
        let (queued, failed): (i64, i64) = self
            .conn
            .prepare_cached(
                "SELECT coalesce(sum(state = 'pending'), 0),
                        coalesce(sum(state = 'failed' AND not_before >= ?3), 0)
                 FROM outbox WHERE identity_id = ?1 AND relay_id = ?2",
            )?
            .query_row(params![identity, relay, since_ms as i64], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
        let last_error: Option<String> = self
            .conn
            .prepare_cached(
                "SELECT substr(last_error, 1, 200) FROM outbox
                 WHERE identity_id = ?1 AND relay_id = ?2 AND state = 'failed' AND not_before >= ?3
                   AND last_error IS NOT NULL
                 ORDER BY not_before DESC, id DESC LIMIT 1",
            )?
            .query_row(params![identity, relay, since_ms as i64], |r| r.get(0))
            .optional()?;
        let count = |n: i64| u32::try_from(n).unwrap_or(u32::MAX);
        Ok(Health {
            last_synced_at: last.map(|t| t as u64),
            queued: count(queued),
            failed: count(failed),
            last_error,
            fail_streak: count(fail_streak),
        })
    }

    pub fn set_sync_state(
        &mut self,
        identity: i64,
        relay: i64,
        class: &str,
        filter_hash: &[u8],
        at: u64,
    ) -> Result<(), Error> {
        self.conn.execute(
            "INSERT OR REPLACE INTO sync_state (identity_id, relay_id, class, filter_hash, last_synced_at)
             SELECT ?1, ?2, ?3, ?4, ?5 WHERE EXISTS (SELECT 1 FROM identity WHERE id = ?1)",
            params![identity, relay, class, filter_hash, at as i64],
        )?;
        Ok(())
    }

    // ── Media (Phase 8, docs/MEDIA_DESIGN.md §8.1) ──────────────────────────

    /// Configured onion Blossom servers for `identity`, ordered by `ord`.
    pub fn blossom_servers(&self, identity: i64) -> Result<Vec<BlossomServerEntry>, Error> {
        self.identity_pubkey(identity)?;
        let mut stmt = self.conn.prepare_cached(
            "SELECT url, auth_mode FROM blossom_server WHERE identity_id = ? ORDER BY ord, url",
        )?;
        let rows = stmt
            .query_map([identity], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut out = Vec::with_capacity(rows.len());
        for (raw_url, raw_mode) in rows {
            let url: OnionHttpBase = raw_url.parse().map_err(|_| Error::BadDatabase)?;
            let auth_mode = BlossomAuthMode::parse(&raw_mode).unwrap_or_default();
            out.push(BlossomServerEntry { url, auth_mode });
        }
        Ok(out)
    }

    /// Add or update one onion Blossom server for `identity` (capped at `MAX_BLOSSOM_SERVERS`).
    pub fn blossom_server_add(
        &mut self,
        identity: i64,
        url: &OnionHttpBase,
        auth_mode: BlossomAuthMode,
    ) -> Result<(), Error> {
        self.identity_pubkey(identity)?;
        let canonical = url.to_string();
        let existing: Option<i64> = self
            .conn
            .prepare_cached("SELECT ord FROM blossom_server WHERE identity_id = ?1 AND url = ?2")?
            .query_row(params![identity, &canonical], |r| r.get(0))
            .optional()?;
        if existing.is_some() {
            self.conn.execute(
                "UPDATE blossom_server SET auth_mode = ?1 WHERE identity_id = ?2 AND url = ?3",
                params![auth_mode.as_str(), identity, &canonical],
            )?;
            return Ok(());
        }
        let count: i64 = self.conn.query_row(
            "SELECT count(*) FROM blossom_server WHERE identity_id = ?",
            [identity],
            |r| r.get(0),
        )?;
        if count as usize >= MAX_BLOSSOM_SERVERS {
            return Err(Error::Invalid("too many Blossom servers configured"));
        }
        let next_ord: i64 = self.conn.query_row(
            "SELECT coalesce(max(ord) + 1, 0) FROM blossom_server WHERE identity_id = ?",
            [identity],
            |r| r.get(0),
        )?;
        self.conn.execute(
            "INSERT INTO blossom_server (identity_id, url, ord, auth_mode) VALUES (?1, ?2, ?3, ?4)",
            params![identity, &canonical, next_ord, auth_mode.as_str()],
        )?;
        Ok(())
    }

    /// Remove an onion Blossom server for `identity`. Returns whether a row was deleted.
    pub fn blossom_server_remove(
        &mut self,
        identity: i64,
        url: &OnionHttpBase,
    ) -> Result<bool, Error> {
        self.identity_pubkey(identity)?;
        let n = self.conn.execute(
            "DELETE FROM blossom_server WHERE identity_id = ?1 AND url = ?2",
            params![identity, url.to_string()],
        )?;
        Ok(n > 0)
    }

    /// Onion Blossom servers published in `author`'s latest stored `kind:10063` event.
    pub fn author_blossom_servers(&self, author: &PublicKey) -> Result<Vec<OnionHttpBase>, Error> {
        let raw: Option<String> = self
            .conn
            .prepare_cached("SELECT raw FROM event WHERE pubkey = ?1 AND kind = ?2")?
            .query_row(
                params![
                    author.as_bytes().as_slice(),
                    i64::from(KIND_BLOSSOM_SERVERS)
                ],
                |r| r.get(0),
            )
            .optional()?;
        let Some(raw) = raw else {
            return Ok(Vec::new());
        };
        let event = Event::from_json(raw).map_err(|_| Error::BadDatabase)?;
        Ok(parse_blossom_server_list(&event))
    }

    /// True if a `kind:10063` event for `author` is already stored locally (even if empty).
    pub fn has_author_blossom_list(&self, author: &PublicKey) -> Result<bool, Error> {
        let found: Option<i64> = self
            .conn
            .prepare_cached("SELECT 1 FROM event WHERE pubkey = ?1 AND kind = ?2")?
            .query_row(
                params![
                    author.as_bytes().as_slice(),
                    i64::from(KIND_BLOSSOM_SERVERS)
                ],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// Derived media attachments for one stored event rowid and role (`'attachment'`).
    pub fn event_media_for_rowid(
        &self,
        event_rowid: i64,
        role: &str,
    ) -> Result<Vec<MediaAttachment>, Error> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT ord, url, sha256, mime, size, width, height, alt, fallbacks_json
               FROM event_media
              WHERE event_rowid = ?1 AND role = ?2
              ORDER BY ord",
        )?;
        let rows = stmt
            .query_map(params![event_rowid, role], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<i64>>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                    r.get::<_, Option<i64>>(6)?,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, String>(8)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut out = Vec::with_capacity(rows.len());
        for (ord, raw_url, sha256, mime, size, w, h, alt, fb_json) in rows {
            let Ok(url) = raw_url.parse::<OnionBlobUrl>() else {
                continue;
            };
            let fallbacks = parse_fallbacks_json(&fb_json);
            let dim = match (w, h) {
                (Some(w), Some(h)) if w > 0 && h > 0 => Some((w as u32, h as u32)),
                _ => None,
            };
            out.push(MediaAttachment {
                ord: ord.max(0) as u32,
                url,
                sha256,
                mime,
                size: size.and_then(|s| (s > 0).then_some(s as u64)),
                dim,
                alt,
                fallbacks,
            });
        }
        Ok(out)
    }

    /// Look up one attachment by `(event_id, ord)` together with the event's author and whether
    /// the event carries a `content-warning` tag (used by `prepare_public_fetch`).
    pub fn event_media_by_id(
        &self,
        event_id: &EventId,
        ord: u32,
    ) -> Result<Option<(PublicKey, MediaAttachment, bool)>, Error> {
        struct Row {
            pk_bytes: Vec<u8>,
            raw: String,
            raw_url: String,
            sha256: String,
            mime: String,
            size: Option<i64>,
            w: Option<i64>,
            h: Option<i64>,
            alt: Option<String>,
            fb_json: String,
        }
        let row: Option<Row> = self
            .conn
            .prepare_cached(
                "SELECT e.pubkey, e.raw, m.url, m.sha256, m.mime, m.size, m.width, m.height,
                            m.alt, m.fallbacks_json
                       FROM event_media m
                       JOIN event e ON e.rowid = m.event_rowid
                      WHERE m.event_id = ?1 AND m.ord = ?2 AND m.role = 'attachment'",
            )?
            .query_row(
                params![event_id.as_bytes().as_slice(), i64::from(ord)],
                |r| {
                    Ok(Row {
                        pk_bytes: r.get(0)?,
                        raw: r.get(1)?,
                        raw_url: r.get(2)?,
                        sha256: r.get(3)?,
                        mime: r.get(4)?,
                        size: r.get(5)?,
                        w: r.get(6)?,
                        h: r.get(7)?,
                        alt: r.get(8)?,
                        fb_json: r.get(9)?,
                    })
                },
            )
            .optional()?;
        let Some(Row {
            pk_bytes,
            raw,
            raw_url,
            sha256,
            mime,
            size,
            w,
            h,
            alt,
            fb_json,
        }) = row
        else {
            return Ok(None);
        };
        let author = PublicKey::from_slice(&pk_bytes).map_err(|_| Error::BadDatabase)?;
        let url: OnionBlobUrl = raw_url.parse().map_err(|_| Error::BadDatabase)?;
        let ev = Event::from_json(&raw).map_err(|_| Error::BadDatabase)?;
        let has_cw = ev
            .tags
            .iter()
            .any(|t| t.as_slice().first().map(String::as_str) == Some("content-warning"));
        let dim = match (w, h) {
            (Some(w), Some(h)) if w > 0 && h > 0 => Some((w as u32, h as u32)),
            _ => None,
        };
        Ok(Some((
            author,
            MediaAttachment {
                ord,
                url,
                sha256,
                mime,
                size: size.and_then(|s| (s > 0).then_some(s as u64)),
                dim,
                alt,
                fallbacks: parse_fallbacks_json(&fb_json),
            },
            has_cw,
        )))
    }

    /// Validated onion-only profile `picture` or `banner` metadata for `pubkey`.
    pub fn profile_media(
        &self,
        pubkey: &PublicKey,
        role: &str,
    ) -> Result<Option<ProfileMedia>, Error> {
        let row: Option<(i64, Option<String>, Option<String>)> = match role {
            "picture" => self
                .conn
                .prepare_cached(
                    "SELECT event_rowid, picture_url, picture_sha256 FROM profile WHERE pubkey = ?",
                )?
                .query_row([pubkey.as_bytes().as_slice()], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })
                .optional()?,
            "banner" => self
                .conn
                .prepare_cached(
                    "SELECT event_rowid, banner_url, banner_sha256 FROM profile WHERE pubkey = ?",
                )?
                .query_row([pubkey.as_bytes().as_slice()], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })
                .optional()?,
            _ => return Ok(None),
        };
        let Some((event_rowid, Some(raw_url), Some(sha256))) = row else {
            return Ok(None);
        };
        let Ok(url) = raw_url.parse::<OnionBlobUrl>() else {
            return Ok(None);
        };
        if !is_sha256_hex(&sha256) {
            return Ok(None);
        }
        // Enrich with optional size/dim/fallbacks from matching event_media row (if present).
        let extra = self
            .event_media_for_rowid(event_rowid, role)?
            .into_iter()
            .next();
        Ok(Some(ProfileMedia {
            url,
            sha256,
            size: extra.as_ref().and_then(|m| m.size),
            dim: extra.as_ref().and_then(|m| m.dim),
            fallbacks: extra.map_or_else(Vec::new, |m| m.fallbacks),
        }))
    }

    /// Record a completed server upload and its per-(blob, server) ephemeral delete key.
    #[allow(clippy::too_many_arguments)]
    pub fn media_upload_record(
        &mut self,
        identity: i64,
        sha256: &str,
        mime: &str,
        size: u64,
        width: u32,
        height: u32,
        success: &ServerUploadSuccess,
        uploaded_at: u64,
    ) -> Result<(), Error> {
        self.identity_pubkey(identity)?;
        let delete_key: Option<&[u8]> = success.delete_key.as_ref().map(|k| &k[..]);
        self.conn.execute(
            "INSERT OR REPLACE INTO media_upload
               (identity_id, sha256, server_url, blob_url, mime, size, width, height, auth_mode, delete_key, uploaded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                identity,
                sha256,
                success.server.to_string(),
                success.descriptor.url.to_string(),
                mime,
                size as i64,
                i64::from(width),
                i64::from(height),
                success.auth_mode.as_str(),
                delete_key,
                uploaded_at as i64,
            ],
        )?;
        Ok(())
    }

    /// Resolve a caller's [`crate::media::UploadRef`] against `identity`'s own verified
    /// `media_upload` rows (INV-1, INV-6: refuses unknown, cross-identity, or non-onion refs).
    pub fn media_upload_resolve(
        &self,
        identity: i64,
        sha256: &str,
    ) -> Result<Option<ResolvedUpload>, Error> {
        if !is_sha256_hex(sha256) {
            return Ok(None);
        }
        let mut stmt = self.conn.prepare_cached(
            "SELECT u.blob_url, u.mime, u.size, u.width, u.height
               FROM media_upload u
               LEFT JOIN blossom_server s
                 ON s.identity_id = u.identity_id AND s.url = u.server_url
              WHERE u.identity_id = ?1 AND u.sha256 = ?2
              ORDER BY coalesce(s.ord, 999999), u.uploaded_at DESC, u.server_url",
        )?;
        let rows = stmt
            .query_map(params![identity, sha256], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut primary: Option<(OnionBlobUrl, String, u64, u32, u32)> = None;
        let mut fallbacks = Vec::new();
        for (raw_url, mime, size, w, h) in rows {
            if !is_allowed_image_mime(&mime) || size <= 0 || w <= 0 || h <= 0 {
                continue;
            }
            let Ok(url) = raw_url.parse::<OnionBlobUrl>() else {
                continue;
            };
            if url.extracted_sha256().is_some_and(|h| h != sha256) {
                continue;
            }
            match &primary {
                None => primary = Some((url, mime, size as u64, w as u32, h as u32)),
                Some((p, _, _, _, _)) => {
                    if &url != p
                        && !fallbacks.contains(&url)
                        && fallbacks.len() < MAX_IMETA_FALLBACKS
                    {
                        fallbacks.push(url);
                    }
                }
            }
        }
        Ok(
            primary.map(|(url, mime, size, width, height)| ResolvedUpload {
                sha256: sha256.to_owned(),
                url,
                fallbacks,
                mime,
                size,
                dim: (width, height),
            }),
        )
    }

    /// Return all Blossom servers and stored delete keys for `(identity, sha256)`.
    pub fn media_upload_delete_targets(
        &self,
        identity: i64,
        sha256: &str,
    ) -> Result<Vec<DeleteTarget>, Error> {
        if !is_sha256_hex(sha256) {
            return Ok(Vec::new());
        }
        let mut stmt = self.conn.prepare_cached(
            "SELECT server_url, auth_mode, delete_key
               FROM media_upload
              WHERE identity_id = ?1 AND sha256 = ?2
              ORDER BY server_url",
        )?;
        let rows = stmt
            .query_map(params![identity, sha256], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<Vec<u8>>>(2)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut out = Vec::with_capacity(rows.len());
        for (raw_server, raw_mode, raw_key) in rows {
            let Ok(server) = raw_server.parse::<OnionHttpBase>() else {
                continue;
            };
            let auth_mode = BlossomAuthMode::parse(&raw_mode).unwrap_or_default();
            let delete_key = raw_key.and_then(|bytes| {
                let mut v = Zeroizing::new(bytes);
                let arr: [u8; 32] = v.as_slice().try_into().ok()?;
                v.clear();
                Some(Zeroizing::new(arr))
            });
            out.push(DeleteTarget {
                server,
                auth_mode,
                delete_key,
            });
        }
        Ok(out)
    }

    /// Remove a `media_upload` row after successful server deletion.
    pub fn media_upload_remove_server(
        &mut self,
        identity: i64,
        sha256: &str,
        server: &OnionHttpBase,
    ) -> Result<(), Error> {
        self.conn.execute(
            "DELETE FROM media_upload WHERE identity_id = ?1 AND sha256 = ?2 AND server_url = ?3",
            params![identity, sha256, server.to_string()],
        )?;
        Ok(())
    }
}

/// Verified upload metadata resolved from `media_upload` for `UploadRef` publishing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedUpload {
    pub sha256: String,
    pub url: OnionBlobUrl,
    pub fallbacks: Vec<OnionBlobUrl>,
    pub mime: String,
    pub size: u64,
    pub dim: (u32, u32),
}

/// New Marmot `encrypted-media-v2` attachment row to store in `group_message_media`.
pub struct NewGroupMessageMedia {
    pub ord: u32,
    pub locators: Vec<(String, String)>,
    pub ciphertext_sha256: String,
    pub plaintext_sha256: String,
    pub nonce_hex: String,
    pub mime: String,
    pub filename: String,
    pub dim: Option<(u32, u32)>,
    pub file_key: Option<Zeroizing<[u8; 32]>>,
}

impl std::fmt::Debug for NewGroupMessageMedia {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewGroupMessageMedia")
            .field("ord", &self.ord)
            .field("ciphertext_sha256", &self.ciphertext_sha256)
            .field("mime", &self.mime)
            .field("has_file_key", &self.file_key.is_some())
            .finish()
    }
}

/// Stored group message attachment with secret `file_key` & `nonce` (redacted in `Debug`).
pub struct GroupMessageMediaSecretRow {
    pub group_id: Vec<u8>,
    pub msg_id: Vec<u8>,
    pub ord: u32,
    pub epoch: u64,
    pub locators: Vec<(String, String)>,
    pub ciphertext_sha256: String,
    pub plaintext_sha256: String,
    pub nonce: [u8; 12],
    pub mime: String,
    pub filename: String,
    pub dim: Option<(u32, u32)>,
    pub file_key: Option<Zeroizing<[u8; 32]>>,
}

impl std::fmt::Debug for GroupMessageMediaSecretRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupMessageMediaSecretRow")
            .field("ord", &self.ord)
            .field("epoch", &self.epoch)
            .field("ciphertext_sha256", &self.ciphertext_sha256)
            .field("mime", &self.mime)
            .field("has_file_key", &self.file_key.is_some())
            .finish()
    }
}

/// Stored NIP-17 `kind:15` DM attachment with secret AES-256-GCM key & nonce (redacted in `Debug`).
pub struct DmMediaSecretRow {
    pub rumor_id: EventId,
    pub peer: PublicKey,
    pub sender: PublicKey,
    pub url: OnionBlobUrl,
    pub fallbacks: Vec<OnionBlobUrl>,
    pub ciphertext_sha256: String,
    pub plaintext_sha256: String,
    pub mime: String,
    pub size: Option<u64>,
    pub dim: Option<(u32, u32)>,
    pub key: Zeroizing<[u8; 32]>,
    pub nonce: [u8; 12],
}

impl std::fmt::Debug for DmMediaSecretRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DmMediaSecretRow")
            .field("rumor_id", &self.rumor_id)
            .field("ciphertext_sha256", &self.ciphertext_sha256)
            .field("mime", &self.mime)
            .field("size", &self.size)
            .finish()
    }
}

/// Insert a NIP-17 `kind:15` DM attachment row inside `dm::ingest_wrap`'s transaction.
pub(crate) fn dm_media_add(
    tx: &Transaction,
    identity: i64,
    rumor_id: &EventId,
    att: &ungov_proto::media::DmFileAttachment,
) -> Result<(), Error> {
    let key = Zeroizing::new(hex_decode_fixed::<32>(&att.key_hex).ok_or(Error::BadDatabase)?);
    let nonce = hex_decode_fixed::<12>(&att.nonce_hex).ok_or(Error::BadDatabase)?;
    let fb_strings: Vec<String> = att.fallbacks.iter().map(ToString::to_string).collect();
    let fb_json = serde_json::to_string(&fb_strings).map_err(|_| Error::BadDatabase)?;
    let (w, h) = match att.dim {
        Some((w, h)) => (Some(i64::from(w)), Some(i64::from(h))),
        None => (None, None),
    };
    tx.prepare_cached(
        "INSERT OR IGNORE INTO dm_media
           (identity_id, rumor_id, url, fallbacks_json, ciphertext_sha256, plaintext_sha256,
            mime, size, width, height, key_blob, nonce_blob)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
    )?
    .execute(params![
        identity,
        rumor_id.as_bytes().as_slice(),
        att.url.to_string(),
        fb_json,
        att.ciphertext_sha256,
        att.plaintext_sha256,
        att.mime,
        att.size.map(|n| n as i64),
        w,
        h,
        key.as_slice(),
        nonce.as_slice(),
    ])?;
    Ok(())
}

fn parse_locator_pairs_json(json: &str) -> Vec<(String, String)> {
    serde_json::from_str::<Vec<(String, String)>>(json)
        .unwrap_or_default()
        .into_iter()
        .take(MAX_MARMOT_LOCATORS)
        .collect()
}

pub(crate) fn onion_blossom_locators_from_pairs(
    pairs: &[(String, String)],
    ciphertext_sha256: &str,
) -> Vec<OnionBlobUrl> {
    let mut out = Vec::new();
    for (kind, val) in pairs {
        if kind != MARMOT_LOCATOR_BLOSSOM_V1 {
            continue;
        }
        if let Ok(u) = val.parse::<OnionBlobUrl>()
            && u.extracted_sha256().is_none_or(|h| h == ciphertext_sha256)
            && !out.contains(&u)
        {
            out.push(u);
        }
    }
    out
}

fn parse_fallbacks_json(json: &str) -> Vec<OnionBlobUrl> {
    let Ok(raw) = serde_json::from_str::<Vec<String>>(json) else {
        return Vec::new();
    };
    raw.into_iter()
        .filter_map(|s| s.parse::<OnionBlobUrl>().ok())
        .take(MAX_IMETA_FALLBACKS)
        .collect()
}

/// The `d_tag` column: `Some("")` for replaceable kinds, the `d` value for addressable kinds.
fn d_tag(event: &Event) -> Option<String> {
    if event.kind.is_replaceable() {
        Some(String::new())
    } else if event.kind.is_addressable() {
        Some(event.tags.identifier().unwrap_or_default())
    } else {
        None
    }
}

pub(crate) fn rowid(conn: &Connection, id: &EventId) -> Result<Option<i64>, Error> {
    Ok(conn
        .prepare_cached("SELECT rowid FROM event WHERE id = ?")?
        .query_row([id.as_bytes().as_slice()], |r| r.get(0))
        .optional()?)
}

/// Store a verified, not yet stored event, applying NIP-01 replacement and NIP-09 deletion.
pub(crate) fn insert(
    tx: &Transaction,
    event: &Event,
    pow: u8,
    now: u64,
) -> Result<Inserted, Error> {
    let id = event.id.as_bytes().as_slice();
    let pubkey = event.pubkey.as_bytes().as_slice();
    let created_at = event.created_at.as_secs() as i64;
    let kind = event.kind.as_u16();

    // A deletion request against a deletion request has no effect (NIP-09).
    if event.kind != Kind::EventDeletion {
        let deleted = tx
            .prepare_cached("SELECT 1 FROM deleted WHERE id = ? AND pubkey = ?")?
            .query_row([id, pubkey], |_| Ok(()))
            .optional()?
            .is_some();
        if deleted {
            return Ok(Inserted::Deleted);
        }
    }

    let d = d_tag(event);
    if let Some(d) = &d {
        let until: Option<i64> = tx
            .prepare_cached(
                "SELECT until FROM deleted_coord WHERE pubkey = ? AND kind = ? AND d_tag = ?",
            )?
            .query_row(params![pubkey, kind, d], |r| r.get(0))
            .optional()?;
        if until.is_some_and(|u| created_at <= u) {
            return Ok(Inserted::Deleted);
        }
        let existing: Option<(i64, Vec<u8>)> = tx
            .prepare_cached(
                "SELECT created_at, id FROM event WHERE pubkey = ? AND kind = ? AND d_tag = ?",
            )?
            .query_row(params![pubkey, kind, d], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        if let Some((old_at, old_id)) = existing {
            // Newest wins; on a tie the lowest ID wins.
            if old_at > created_at || (old_at == created_at && old_id.as_slice() < id) {
                return Ok(Inserted::Superseded);
            }
            tx.prepare_cached("DELETE FROM event WHERE pubkey = ? AND kind = ? AND d_tag = ?")?
                .execute(params![pubkey, kind, d])?;
        }
    }

    tx.prepare_cached(
        "INSERT INTO event (id, pubkey, created_at, kind, d_tag, pow, raw, received_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )?
    .execute(params![
        id,
        pubkey,
        created_at,
        kind,
        d,
        pow,
        event.as_json(),
        now as i64
    ])?;
    let rowid = tx.last_insert_rowid();
    let mut tag_stmt =
        tx.prepare_cached("INSERT INTO tag (event_rowid, name, value) VALUES (?, ?, ?)")?;
    let mut seen = BTreeSet::new();
    for tag in event.tags.iter() {
        if let (Some(_), Some(value)) = (tag.single_letter_tag(), tag.content())
            && seen.insert((tag.kind(), value))
        {
            tag_stmt.execute(params![rowid, tag.kind(), value])?;
        }
    }
    Ok(Inserted::Stored(rowid))
}

/// Rowids a deletion request will remove, so the caller can read what they affect before
/// [`finish_deletion`] removes them.
pub(crate) fn deletion_targets(tx: &Transaction, event: &Event) -> Result<Vec<i64>, Error> {
    let pubkey = event.pubkey.as_bytes().as_slice();
    let mut out = Vec::new();
    for target in event.tags.event_ids() {
        let row: Option<i64> = tx
            .prepare_cached("SELECT rowid FROM event WHERE id = ? AND pubkey = ? AND kind != ?")?
            .query_row(
                params![
                    target.as_bytes().as_slice(),
                    pubkey,
                    Kind::EventDeletion.as_u16()
                ],
                |r| r.get(0),
            )
            .optional()?;
        out.extend(row);
    }
    let until = event.created_at.as_secs() as i64;
    for coord in event
        .tags
        .coordinates()
        .filter(|c| c.public_key == event.pubkey)
    {
        let mut stmt = tx.prepare_cached(
            "SELECT rowid FROM event WHERE pubkey = ? AND kind = ? AND d_tag = ? AND created_at <= ?",
        )?;
        let rows = stmt.query_map(
            params![pubkey, coord.kind.as_u16(), coord.identifier, until],
            |r| r.get(0),
        )?;
        for row in rows {
            out.push(row?);
        }
    }
    Ok(out)
}

/// Record the deletion so the targets cannot return, and remove them.
pub(crate) fn finish_deletion(tx: &Transaction, event: &Event) -> Result<(), Error> {
    let pubkey = event.pubkey.as_bytes().as_slice();
    for target in event.tags.event_ids() {
        let target = target.as_bytes().as_slice();
        tx.execute(
            "INSERT OR IGNORE INTO deleted (id, pubkey) VALUES (?, ?)",
            [target, pubkey],
        )?;
        tx.execute(
            "DELETE FROM event WHERE id = ? AND pubkey = ? AND kind != ?",
            params![target, pubkey, Kind::EventDeletion.as_u16()],
        )?;
    }
    let until = event.created_at.as_secs() as i64;
    for coord in event
        .tags
        .coordinates()
        .filter(|c| c.public_key == event.pubkey)
    {
        let kind = coord.kind.as_u16();
        tx.execute(
            "INSERT INTO deleted_coord (pubkey, kind, d_tag, until) VALUES (?, ?, ?, ?)
             ON CONFLICT (pubkey, kind, d_tag) DO UPDATE SET until = max(until, excluded.until)",
            params![pubkey, kind, coord.identifier, until],
        )?;
        tx.execute(
            "DELETE FROM event WHERE pubkey = ? AND kind = ? AND d_tag = ? AND created_at <= ?",
            params![pubkey, kind, coord.identifier, until],
        )?;
    }
    Ok(())
}

type MessageRow = (Vec<u8>, Vec<u8>, i64, i64, String, String, i64);

fn row_message(r: &rusqlite::Row<'_>) -> rusqlite::Result<MessageRow> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
    ))
}

fn message_from(row: MessageRow, group_id: &[u8], channel: &str) -> Result<GroupMessage, Error> {
    let (id, sender, epoch, kind, tags, content, at) = row;
    Ok(GroupMessage {
        group_id: group_id.to_vec(),
        message_id: id,
        sender,
        epoch: epoch as u64,
        kind: u16::try_from(kind).map_err(|_| Error::BadDatabase)?,
        tags: serde_json::from_str(&tags).map_err(|_| Error::BadDatabase)?,
        content,
        created_at: at as u64,
        channel: channel.to_owned(),
        media: Vec::new(),
    })
}

/// Bring a database made by an earlier build up to [`SCHEMA`] where `CREATE … IF NOT EXISTS`
/// cannot: columns added to existing tables. Runs before the schema (its indexes name them).
fn migrate(conn: &Connection) -> Result<(), Error> {
    let has = |table: &str, column: &str| -> Result<Option<bool>, Error> {
        let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
        let names = stmt
            .query_map([], |r| r.get::<_, String>(1))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok((!names.is_empty()).then(|| names.iter().any(|n| n == column)))
    };
    // Phase 6 task 4: channels.
    if has("group_message", "channel")? == Some(false) {
        conn.execute_batch(
            "ALTER TABLE group_message ADD COLUMN channel TEXT NOT NULL DEFAULT ''",
        )?;
    }
    // Phase 6 task 5: order within one second.
    if has("group_message", "ms")? == Some(false) {
        conn.execute_batch("ALTER TABLE group_message ADD COLUMN ms INTEGER NOT NULL DEFAULT 0")?;
    }
    // Phase 6 task 6: history rule, invitation review, held-back sends.
    if has("mls_group", "history")? == Some(false) {
        conn.execute_batch(
            "ALTER TABLE mls_group ADD COLUMN history TEXT NOT NULL DEFAULT 'keep'",
        )?;
    }
    if has("mls_invite", "group_id")? == Some(false) {
        conn.execute_batch("ALTER TABLE mls_invite ADD COLUMN group_id BLOB")?;
    }
    if has("group_message", "app_id")? == Some(false) {
        conn.execute_batch("ALTER TABLE group_message ADD COLUMN app_id BLOB")?;
    }
    // Phase 7 task 1: +/- vote polarity on reactions (1 = '+'/'', -1 = '-', 0 = other).
    // Atomic transaction so an interrupted run never leaves historical downvotes stuck at 0.
    if has("reaction", "vote")? == Some(false) {
        let tx = conn.unchecked_transaction()?;
        tx.execute_batch(
            "ALTER TABLE reaction ADD COLUMN vote INTEGER NOT NULL DEFAULT 0;
             UPDATE reaction SET vote = 1 WHERE positive != 0;",
        )?;
        let rows: Vec<(i64, String)> = {
            let mut stmt = tx.prepare(
                "SELECT r.event_rowid, e.raw FROM reaction r
                   JOIN event e ON e.rowid = r.event_rowid
                  WHERE r.positive = 0",
            )?;
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<_, _>>()?
        };
        {
            let mut upd = tx.prepare("UPDATE reaction SET vote = -1 WHERE event_rowid = ?")?;
            for (rowid, raw) in rows {
                if Event::from_json(&raw).is_ok_and(|ev| ev.content == "-") {
                    upd.execute([rowid])?;
                }
            }
        }
        tx.commit()?;
    }
    // Phase 8 task 3: onion-only profile picture & banner columns.
    if has("profile", "picture_url")? == Some(false) {
        conn.execute_batch(
            "ALTER TABLE profile ADD COLUMN picture_url TEXT;
             ALTER TABLE profile ADD COLUMN picture_sha256 TEXT;
             ALTER TABLE profile ADD COLUMN banner_url TEXT;
             ALTER TABLE profile ADD COLUMN banner_sha256 TEXT;",
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: u8) -> SecretBox<[u8; 32]> {
        SecretBox::new(Box::new([b; 32]))
    }

    #[test]
    fn received_group_events_are_windowed_retried_and_forgotten() {
        use nostr::event::{EventBuilder, FinalizeEvent, Kind};
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("main.db"), &key(1)).unwrap();
        let me = s.identity_create(None, 1).unwrap().id;
        let url: OnionUrl = format!(
            "ws://{}",
            ungov_proto::OnionV3Addr::from_public_key([5; 32])
        )
        .parse()
        .unwrap();
        let relay = s.relay_row(&url).unwrap().id;
        let h = [7u8; 32];
        let ev = |at: u64| {
            EventBuilder::new(Kind::Custom(445), at.to_string())
                .custom_created_at(nostr::types::Timestamp::from_secs(at))
                .finalize(&nostr::key::Keys::generate())
                .unwrap()
        };
        let (old, new) = (ev(100), ev(200));
        assert!(s.group_seen_add(me, relay, &h, &old).unwrap());
        assert!(!s.group_seen_add(me, relay, &h, &old).unwrap(), "once");
        s.group_seen_add(me, relay, &h, &new).unwrap();
        let items = |s: &Store, lo, hi| s.group_seen_items(me, relay, &[h], lo, hi).unwrap().len();
        assert_eq!((items(&s, 0, 1000), items(&s, 150, 1000)), (2, 1));
        // A failed ingest is fetched again GROUP_RETRIES times, then left.
        for _ in 0..GROUP_RETRIES {
            assert!(s.group_ingest_failed(me, &new.id, 5).unwrap());
            assert!(!s.group_seen(me, relay, &new.id).unwrap());
            s.group_seen_add(me, relay, &h, &new).unwrap();
        }
        assert!(!s.group_ingest_failed(me, &new.id, 5).unwrap());
        assert!(s.group_seen(me, relay, &new.id).unwrap());
        // A backfill forgets what every relay served for the group.
        s.group_seen_forget_groups(me, &[h]).unwrap();
        assert_eq!(items(&s, 0, 1000), 0);
        // One backfill per epoch.
        assert!(s.mls_backfill_request(me, &h, 4).unwrap());
        s.mls_backfill_set(me, &h, false).unwrap();
        assert!(!s.mls_backfill_request(me, &h, 4).unwrap(), "same epoch");
        assert!(s.mls_backfill(me).unwrap().is_empty());
        assert!(s.mls_backfill_request(me, &h, 5).unwrap());
        assert_eq!(s.mls_backfill(me).unwrap(), [h]);
    }

    #[test]
    fn wrong_key_fails_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("main.db");
        let mut store = Store::open(&path, &key(1)).unwrap();
        let id = store.identity_create(Some("a"), 1).unwrap();
        assert_eq!(store.identity_list().unwrap(), vec![id.clone()]);
        assert!(store.identity_secret(id.id).is_ok());
        assert!(matches!(
            store.identity_secret(99),
            Err(Error::NoSuchIdentity)
        ));
        drop(store);

        assert!(matches!(
            Store::open(&path, &key(2)),
            Err(Error::BadDatabase)
        ));
        let store = Store::open(&path, &key(1)).unwrap();
        let on: String = store
            .conn
            .query_row("PRAGMA cipher_memory_security", [], |r| r.get(0))
            .unwrap();
        assert_eq!(on, "1");
        drop(store);
        let store = Store::open(&path, &key(1)).unwrap();
        assert_eq!(store.identity_list().unwrap(), vec![id]);
    }

    #[test]
    fn group_inbox_messages_and_routing() {
        use nostr::event::FinalizeEvent;
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("main.db"), &key(1)).unwrap();
        let a = s.identity_create(None, 1).unwrap();
        let keys = Keys::generate();
        let ev = |at| {
            nostr::event::EventBuilder::new(Kind::Custom(445), "x")
                .custom_created_at(nostr::types::Timestamp::from_secs(at))
                .finalize(&keys)
                .unwrap()
        };
        let (late, early) = (ev(20), ev(10));
        assert!(s.mls_inbox_add(a.id, &late).unwrap());
        assert!(s.mls_inbox_add(a.id, &early).unwrap());
        assert!(!s.mls_inbox_add(a.id, &early).unwrap(), "queued once");
        let ids: Vec<_> = s
            .mls_inbox_take(a.id, 10)
            .unwrap()
            .into_iter()
            .map(|r| r.0)
            .collect();
        assert_eq!(
            ids,
            vec![late.id, early.id],
            "in arrival order, not by created_at"
        );
        assert_eq!(s.mls_inbox_identities().unwrap(), vec![a.id]);
        let b = s.identity_create(None, 1).unwrap();
        assert!(
            s.mls_inbox_take(b.id, 10).unwrap().is_empty(),
            "per identity"
        );
        s.mls_inbox_remove(a.id, &early.id).unwrap();
        assert_eq!(s.mls_inbox_take(a.id, 10).unwrap().len(), 1);

        let h = [7; 32];
        s.mls_backfill_set(a.id, &h, true).unwrap();
        assert_eq!(s.mls_backfill(a.id).unwrap(), vec![h]);
        s.mls_backfill_set(a.id, &h, false).unwrap();
        assert!(s.mls_backfill(a.id).unwrap().is_empty());

        let relay: OnionUrl = format!(
            "ws://{}",
            ungov_proto::OnionV3Addr::from_public_key([9; 32])
        )
        .parse()
        .unwrap();
        let mut g = GroupRow {
            group_id: vec![1],
            nostr_group_id: h,
            relays: vec![relay],
        };
        s.mls_group_add(a.id, &g, HistoryRule::Keep, 1).unwrap();
        assert_eq!(s.mls_group_follow(a.id, &g).unwrap(), Follow::Unchanged);
        g.nostr_group_id = [8; 32];
        assert_eq!(s.mls_group_follow(a.id, &g).unwrap(), Follow::Moved);
        assert_eq!(s.mls_groups(a.id).unwrap(), vec![g.clone()]);
        // A rotation onto the `h` another identity of the vault follows is not followed
        // (INV-6): it would link the two by timing.
        let other = GroupRow {
            group_id: vec![2],
            nostr_group_id: [5; 32],
            relays: g.relays.clone(),
        };
        s.mls_group_add(b.id, &other, HistoryRule::Keep, 1).unwrap();
        let onto = GroupRow {
            nostr_group_id: other.nostr_group_id,
            ..g.clone()
        };
        assert_eq!(
            s.mls_group_follow(a.id, &onto).unwrap(),
            Follow::LinksIdentities
        );
        assert_eq!(
            s.mls_groups(a.id).unwrap(),
            vec![g.clone()],
            "kept as it was"
        );

        let m = |id: u8, at| GroupMessage {
            group_id: g.group_id.clone(),
            message_id: vec![id],
            sender: vec![9; 32],
            epoch: 1,
            kind: 9,
            tags: vec![vec!["channel".into(), "c".into()]],
            content: "hi".into(),
            created_at: at,
            channel: "c".into(),
            media: Vec::new(),
        };
        assert!(s.group_message_add(a.id, &m(2, 20)).unwrap());
        assert!(s.group_message_add(a.id, &m(1, 10)).unwrap());
        assert!(!s.group_message_add(a.id, &m(1, 10)).unwrap());
        let general = GroupMessage {
            message_id: vec![3],
            tags: Vec::new(),
            channel: String::new(),
            ..m(3, 30)
        };
        assert!(s.group_message_add(a.id, &general).unwrap());
        assert_eq!(
            s.group_messages(a.id, &g.group_id, "c", None, 10).unwrap(),
            vec![m(1, 10), m(2, 20)]
        );
        assert_eq!(
            s.group_messages(a.id, &g.group_id, "", None, 10).unwrap(),
            vec![general],
            "filtered by channel"
        );
        assert_eq!(
            s.group_messages(a.id, &g.group_id, "c", None, 1).unwrap(),
            vec![m(2, 20)],
            "newest"
        );
        s.group_message_invalidate(a.id, &[2]).unwrap();
        assert_eq!(
            s.group_messages(a.id, &g.group_id, "c", None, 10).unwrap(),
            vec![m(1, 10)]
        );

        // App data (the channel directory): the newest from one of the given senders wins.
        let dir = |id: u8, sender: u8, at| GroupMessage {
            message_id: vec![id],
            sender: vec![sender; 32],
            kind: 30078,
            tags: vec![vec!["d".into(), "x".into()]],
            content: format!("dir {id}"),
            channel: "x".into(),
            ..m(id, at)
        };
        for d in [dir(10, 1, 100), dir(11, 2, 200), dir(12, 1, 150)] {
            s.group_message_add(a.id, &d).unwrap();
        }
        let newest = |s: &Store, senders: &[[u8; 32]]| {
            s.group_app_data(a.id, &g.group_id, "x", senders, u64::MAX)
                .unwrap()
                .map(|d| d.message_id)
        };
        assert_eq!(
            newest(&s, &[[1; 32]]),
            Some(vec![12]),
            "sender 2 is not trusted"
        );
        assert_eq!(newest(&s, &[[1; 32], [2; 32]]), Some(vec![11]));
        assert_eq!(newest(&s, &[]), None);
        assert_eq!(
            s.group_app_data(a.id, &g.group_id, "y", &[[1; 32]], u64::MAX)
                .unwrap(),
            None,
            "another d tag"
        );
        assert!(
            s.group_messages(a.id, &g.group_id, "x", None, 10)
                .unwrap()
                .is_empty(),
            "app data is not chat"
        );
        assert_eq!(
            s.group_app_data(a.id, &g.group_id, "x", &[[1; 32], [2; 32]], 160)
                .unwrap()
                .map(|d| d.message_id),
            Some(vec![12]),
            "dated too far ahead"
        );
        s.group_message_invalidate(a.id, &[12]).unwrap();
        assert_eq!(newest(&s, &[[1; 32]]), Some(vec![10]), "withdrawn");

        assert!(s.mls_group_remove(a.id, &g.group_id).unwrap());
        assert_eq!(
            s.group_messages(a.id, &g.group_id, "c", None, 10)
                .unwrap()
                .len(),
            1,
            "messages stay"
        );
    }

    #[test]
    fn migrate_adds_the_columns_of_later_tasks() {
        let conn = Connection::open_in_memory().unwrap();
        // group_message as task 3 made it.
        conn.execute_batch(
            "CREATE TABLE group_message (identity_id INTEGER, group_id BLOB, message_id BLOB,
             sender BLOB, epoch INTEGER, kind INTEGER, tags TEXT, content TEXT,
             created_at INTEGER, invalid INTEGER NOT NULL DEFAULT 0);
             INSERT INTO group_message VALUES (1, x'01', x'02', x'03', 1, 9, '[]', 'hi', 5, 0);
             CREATE TABLE mls_group (identity_id INTEGER, group_id BLOB, nostr_group_id BLOB,
             relays TEXT, created_at INTEGER);
             INSERT INTO mls_group VALUES (1, x'01', x'02', '', 5);
             CREATE TABLE mls_invite (wrap_id BLOB, identity_id INTEGER, inviter BLOB, raw TEXT,
             received_at INTEGER);
             INSERT INTO mls_invite VALUES (x'01', 1, x'02', '{}', 5);
             CREATE TABLE profile (pubkey BLOB PRIMARY KEY, event_rowid INTEGER, name TEXT,
             about TEXT, updated_at INTEGER);
             INSERT INTO profile VALUES (x'01', 1, 'alice', 'hi', 5);",
        )
        .unwrap();
        migrate(&conn).unwrap();
        migrate(&conn).unwrap();
        let channel: String = conn
            .query_row("SELECT channel FROM group_message", [], |r| r.get(0))
            .unwrap();
        assert_eq!(channel, "");
        let ms: i64 = conn
            .query_row("SELECT ms FROM group_message", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ms, 0);
        // Task 6: groups made before the history rule read as keep, which deletes nothing.
        let row: (String, Option<Vec<u8>>, Option<Vec<u8>>) = conn
            .query_row(
                "SELECT history, (SELECT group_id FROM mls_invite),
                 (SELECT app_id FROM group_message) FROM mls_group",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(row, ("keep".to_owned(), None, None));
        let pic: (
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
        ) = conn
            .query_row(
                "SELECT picture_url, picture_sha256, banner_url, banner_sha256 FROM profile",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(pic, (None, None, None, None));
        // A fresh database: nothing to migrate.
        let fresh = Connection::open_in_memory().unwrap();
        migrate(&fresh).unwrap();
    }

    #[test]
    fn messages_of_one_second_are_ordered_by_their_ms_tag() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("main.db"), &key(1)).unwrap();
        let a = s.identity_create(None, 1).unwrap();
        // Ids against the order, one second: only `ms` puts them right; a bad tag counts as 0.
        let m = |id: u8, ms: &str| GroupMessage {
            group_id: vec![1],
            message_id: vec![id],
            sender: vec![2],
            epoch: 1,
            kind: 9,
            tags: vec![vec!["ms".into(), ms.into()]],
            content: format!("m{id}"),
            created_at: 7,
            channel: String::new(),
            media: Vec::new(),
        };
        for (id, ms) in [(9, "5"), (8, "40"), (7, "999"), (6, "x"), (5, "1000")] {
            assert!(s.group_message_add(a.id, &m(id, ms)).unwrap());
        }
        let order: Vec<_> = s
            .group_messages(a.id, &[1], "", None, 10)
            .unwrap()
            .into_iter()
            .map(|m| m.content)
            .collect();
        assert_eq!(order, ["m5", "m6", "m9", "m8", "m7"]);
        assert_eq!(
            s.group_last_sent(a.id, &[1], "", &[2]).unwrap(),
            Some((7, 999))
        );

        // Pages of two, each continuing from the oldest shown: every message once, in order,
        // though all five share one second.
        let mut seen = Vec::new();
        let mut before = None;
        loop {
            let page = s
                .group_messages(a.id, &[1], "", before.as_ref(), 2)
                .unwrap();
            let Some(oldest) = page.first() else { break };
            before = Some(oldest.cursor());
            seen.splice(0..0, page.into_iter().map(|m| m.content));
        }
        assert_eq!(seen, ["m5", "m6", "m9", "m8", "m7"]);
    }

    #[test]
    fn past_groups_keep_their_history_until_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("main.db"), &key(1)).unwrap();
        let a = s.identity_create(None, 1).unwrap();
        let msg = |group: u8, id: u8, kind: u16| GroupMessage {
            group_id: vec![group],
            message_id: vec![group, id],
            sender: vec![2],
            epoch: 1,
            kind,
            tags: Vec::new(),
            content: "x".into(),
            created_at: u64::from(id),
            channel: String::new(),
            media: Vec::new(),
        };
        for m in [msg(1, 1, 9), msg(1, 2, 9), msg(1, 3, 30078), msg(2, 1, 9)] {
            s.group_message_add(a.id, &m).unwrap();
        }
        s.group_past_add(a.id, &[1], "Old team", false, 50).unwrap();
        assert!(s.group_past_has(a.id, &[1]).unwrap());
        let past = s.group_past(a.id).unwrap();
        assert_eq!(past.len(), 1);
        assert_eq!((past[0].name.as_str(), past[0].messages), ("Old team", 2));
        assert!(!past[0].voluntary);

        // Everything of group 1 goes, the directory included; group 2 is untouched.
        assert_eq!(s.group_history_delete(a.id, &[1]).unwrap(), 3);
        assert!(s.group_past(a.id).unwrap().is_empty());
        assert!(
            s.group_messages(a.id, &[1], "", None, 10)
                .unwrap()
                .is_empty()
        );
        assert_eq!(s.group_messages(a.id, &[2], "", None, 10).unwrap().len(), 1);
    }

    #[test]
    fn a_purged_group_leaves_no_queued_work() {
        use nostr::event::{EventBuilder, FinalizeEvent, Tag};
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("main.db"), &key(1)).unwrap();
        let a = s.identity_create(None, 1).unwrap().id;
        let url = format!(
            "ws://{}",
            ungov_proto::OnionV3Addr::from_public_key([9; 32])
        )
        .parse()
        .unwrap();
        let relay = s.relay_add(a, &url, true, true, false).unwrap();
        let (h, other) = ([3u8; 32], [4u8; 32]);
        let ev = |h: &[u8; 32]| {
            EventBuilder::new(Kind::Custom(445), "x")
                .tags([Tag::custom("h", [crate::vault::hex(h)])])
                .finalize(&Keys::generate())
                .unwrap()
        };
        let (mine, theirs) = (ev(&h), ev(&other));
        s.outbox_add(a, "groups", relay, &mine, 0).unwrap();
        s.outbox_add(a, "groups", relay, &theirs, 0).unwrap();
        s.mls_inbox_add(a, &ev(&h)).unwrap();
        s.mls_inbox_add(a, &ev(&other)).unwrap();
        s.mls_backfill_set(a, &h, true).unwrap();
        s.mls_pending_add(a, 1, &[1], &mine.id, &[]).unwrap();
        s.group_purge(a, &[1], &h).unwrap();
        let left = s.outbox_pending(a, "groups", relay).unwrap();
        assert_eq!(left.len(), 1, "only the other group's 445");
        assert_eq!(s.mls_inbox_take(a, 10).unwrap().len(), 1);
        assert!(s.mls_backfill(a).unwrap().is_empty());
        assert!(s.mls_pending_all().unwrap().is_empty());
    }

    #[test]
    fn a_held_back_send_takes_the_id_it_went_out_with() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("main.db"), &key(1)).unwrap();
        let a = s.identity_create(None, 1).unwrap();
        let m = GroupMessage {
            group_id: vec![1],
            message_id: vec![7; 32], // MDK's intent id while held back
            sender: vec![2],
            epoch: 1,
            kind: 9,
            tags: Vec::new(),
            content: "x".into(),
            created_at: 1,
            channel: String::new(),
            media: Vec::new(),
        };
        s.group_message_add(a.id, &m).unwrap();
        s.group_message_app_id(a.id, &m.message_id, &[9; 32])
            .unwrap();
        assert!(!s.group_message_sent(a.id, &[8; 32], &[5; 32]).unwrap());
        assert!(s.group_message_sent(a.id, &[9; 32], &[5; 32]).unwrap());
        let got = s.group_messages(a.id, &[1], "", None, 10).unwrap();
        assert_eq!(got[0].message_id, vec![5; 32]);
        // Sent again under the same id: nothing to change.
        assert!(!s.group_message_sent(a.id, &[9; 32], &[5; 32]).unwrap());
        // Withdrawn (its epoch lost), then regenerated under a new id: shown again.
        s.group_message_invalidate(a.id, &[5; 32]).unwrap();
        assert!(
            s.group_messages(a.id, &[1], "", None, 10)
                .unwrap()
                .is_empty()
        );
        assert!(s.group_message_sent(a.id, &[9; 32], &[6; 32]).unwrap());
        let got = s.group_messages(a.id, &[1], "", None, 10).unwrap();
        assert_eq!(got[0].message_id, vec![6; 32]);
    }

    #[test]
    fn follows_and_repair_offers() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("main.db"), &key(1)).unwrap();
        let a = s.identity_create(None, 1).unwrap();
        let b = s.identity_create(None, 1).unwrap();
        assert!(matches!(
            s.follow_add(a.id, &b.pubkey),
            Err(Error::LinksIdentities)
        ));
        let other = Keys::generate().public_key();
        s.follow_add(a.id, &other).unwrap();
        assert_eq!(s.follows(a.id).unwrap(), vec![other]);

        let url = format!(
            "ws://{}",
            ungov_proto::OnionV3Addr::from_public_key([9; 32])
        );
        let relay = s
            .relay_add(a.id, &url.parse().unwrap(), true, true, false)
            .unwrap();
        let e = {
            use nostr::event::FinalizeEvent;
            nostr::event::EventBuilder::new(Kind::TextNote, "x")
                .finalize(&Keys::generate())
                .unwrap()
        };
        let may = |s: &Store| s.outbox_may_offer(relay, &e.id, 2).unwrap();
        assert!(may(&s));
        s.outbox_add(a.id, "oneshot", relay, &e, 0).unwrap();
        assert!(!may(&s), "pending");
        let row = s.outbox_pending(a.id, "oneshot", relay).unwrap()[0].id;
        s.outbox_update(row, "sent", None, None, None).unwrap();
        assert!(may(&s), "sent once: may offer again");
        s.outbox_add(a.id, "oneshot", relay, &e, 0).unwrap();
        let row = s.outbox_pending(a.id, "oneshot", relay).unwrap()[0].id;
        s.outbox_update(row, "sent", None, None, None).unwrap();
        assert!(!may(&s), "cap reached");
    }

    /// `relay.list` health: per identity, refusals inside the window, newest reason.
    #[test]
    fn identity_delete_removes_its_rows_and_its_id_is_never_reused() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("main.db"), &key(1)).unwrap();
        let (a, b) = (
            s.identity_create(None, 1).unwrap().id,
            s.identity_create(None, 1).unwrap().id,
        );
        let url = format!(
            "ws://{}",
            ungov_proto::OnionV3Addr::from_public_key([9; 32])
        )
        .parse()
        .unwrap();
        let other = Keys::generate().public_key();
        for who in [a, b] {
            let relay = s.relay_add(who, &url, true, true, true).unwrap();
            s.follow_add(who, &other).unwrap();
            s.mute_add(who, &other).unwrap();
            use nostr::event::FinalizeEvent;
            let ev = nostr::event::EventBuilder::new(Kind::TextNote, "q")
                .finalize(&Keys::generate())
                .unwrap();
            s.outbox_add(who, "identity", relay, &ev, 0).unwrap();
            s.set_sync_state(who, relay, "feed", b"h", 7).unwrap();
        }
        let count = |s: &Store, table: &str, id: i64| -> i64 {
            s.conn
                .query_row(
                    &format!("SELECT count(*) FROM {table} WHERE identity_id = ?"),
                    [id],
                    |r| r.get(0),
                )
                .unwrap()
        };

        // A note b signed but never sent, and one by a.
        let signed = |s: &Store, who| {
            use nostr::event::FinalizeEvent;
            nostr::event::EventBuilder::new(Kind::TextNote, "unsent")
                .finalize(&Keys::new(s.identity_secret(who).unwrap()))
                .unwrap()
        };
        let (note_b, note_a) = (signed(&s, b), signed(&s, a));
        {
            let tx = s.conn.transaction().unwrap();
            insert(&tx, &note_b, 0, 1).unwrap();
            insert(&tx, &note_a, 0, 1).unwrap();
            tx.commit().unwrap();
        }
        // b likes a's note; once b is gone, the count no longer includes it.
        let like = {
            use nostr::event::FinalizeEvent;
            let t = |v: &[&str]| nostr::event::Tag::parse(v.iter().copied()).unwrap();
            nostr::event::EventBuilder::new(Kind::Reaction, "+")
                .tags([
                    t(&["e", &note_a.id.to_hex()]),
                    t(&["p", &note_a.pubkey.to_hex()]),
                    t(&["k", "1"]),
                ])
                .finalize(&Keys::new(s.identity_secret(b).unwrap()))
                .unwrap()
        };
        crate::ingest::ingest(&mut s, &like.as_json(), None, crate::now_ms() / 1000).unwrap();
        let likes = |s: &Store| -> i64 {
            s.conn
                .query_row(
                    "SELECT like_count FROM note_stat WHERE event_id = ?",
                    [note_a.id.as_bytes().as_slice()],
                    |r| r.get(0),
                )
                .unwrap_or(0)
        };
        // Unmined, so not counted by `recount`; as if it were, to see the delete recount it.
        s.conn
            .execute(
                "INSERT OR REPLACE INTO note_stat (event_id, reply_count, like_count) VALUES (?, 0, 1)",
                [note_a.id.as_bytes().as_slice()],
            )
            .unwrap();
        assert_eq!(likes(&s), 1);
        let relay = s.relays(a).unwrap()[0].id;

        s.identity_delete(b).unwrap();
        assert!(matches!(s.identity_pubkey(b), Err(Error::NoSuchIdentity)));
        assert_eq!(s.event(&note_b.id).unwrap(), None);
        assert!(s.event(&note_a.id).unwrap().is_some());
        assert_eq!(likes(&s), 0);
        // A task of b's still stopping cannot queue or record anything for it.
        s.outbox_add(b, "oneshot", relay, &note_a, 0).unwrap();
        s.set_sync_state(b, relay, "feed", b"h", 9).unwrap();
        assert!(matches!(s.identity_delete(b), Err(Error::NoSuchIdentity)));
        for t in ["identity_relay", "follow", "mute", "outbox", "sync_state"] {
            assert_eq!(count(&s, t, b), 0, "{t}");
            assert_eq!(count(&s, t, a), 1, "{t} of the other identity");
        }
        // b was the newest: SQLite alone would hand its id out again.
        let c = s.identity_create(None, 2).unwrap().id;
        assert!(c > b);
        assert_eq!(
            s.identity_list()
                .unwrap()
                .iter()
                .map(|i| i.id)
                .collect::<Vec<_>>(),
            [a, c]
        );
    }

    #[test]
    fn relay_status_counts_only_this_identitys_recent_rows() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("main.db"), &key(1)).unwrap();
        let (a, b) = (
            s.identity_create(None, 1).unwrap().id,
            s.identity_create(None, 1).unwrap().id,
        );
        let url = format!(
            "ws://{}",
            ungov_proto::OnionV3Addr::from_public_key([9; 32])
        )
        .parse()
        .unwrap();
        let relay = s.relay_add(a, &url, true, true, false).unwrap();
        s.relay_add(b, &url, true, true, false).unwrap();
        assert_eq!(s.relay_status(a, relay, 0).unwrap(), Health::default());

        let event = |text: &str| {
            use nostr::event::FinalizeEvent;
            nostr::event::EventBuilder::new(Kind::TextNote, text)
                .finalize(&Keys::generate())
                .unwrap()
        };
        let fail = |s: &mut Store, who, at, why: &str| {
            s.outbox_add(who, "identity", relay, &event(why), at)
                .unwrap();
            let row = s.outbox_pending(who, "identity", relay).unwrap()[0].id;
            s.outbox_update(row, "failed", None, None, Some(why))
                .unwrap();
        };
        fail(&mut s, a, 1_000, "blocked: old");
        fail(&mut s, a, 5_000, "blocked: newest");
        fail(&mut s, a, 3_000, "blocked: middle");
        fail(&mut s, b, 9_000, "blocked: b's");
        s.outbox_add(a, "identity", relay, &event("q"), 0).unwrap();
        s.outbox_add(b, "identity", relay, &event("q"), 0).unwrap();
        s.set_sync_state(a, relay, "feed", b"h", 77).unwrap();
        s.set_sync_state(a, relay, "identity", b"h", 88).unwrap();
        s.relay_health(relay, false, 1).unwrap();
        s.relay_health(relay, false, 2).unwrap();

        let h = s.relay_status(a, relay, 2_000).unwrap();
        assert_eq!(
            h,
            Health {
                last_synced_at: Some(88),
                queued: 1,
                failed: 2,
                last_error: Some("blocked: newest".into()),
                fail_streak: 2,
            }
        );
        assert_eq!(s.relay_status(b, relay, 0).unwrap().last_synced_at, None);

        // A relay's reason is bounded however long it was, on a char boundary.
        let long = format!("blocked: {}", "é".repeat(1 << 19));
        let row = s.outbox_pending(a, "identity", relay).unwrap()[0].id;
        s.outbox_update(row, "failed", None, None, Some(&long))
            .unwrap();
        let stored: String = s
            .conn
            .query_row("SELECT last_error FROM outbox WHERE id = ?", [row], |r| {
                r.get(0)
            })
            .unwrap();
        assert!(stored.len() <= MAX_ERROR && stored.starts_with("blocked: é"));
        s.relay_health(relay, true, 3).unwrap();
        assert_eq!(s.relay_status(a, relay, 0).unwrap().fail_streak, 0);
    }

    /// A note's "queued / sent to n relays": its Identity rows only, this identity only.
    #[test]
    fn event_delivery_counts_one_class_for_one_identity() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("main.db"), &key(1)).unwrap();
        let (a, b) = (
            s.identity_create(None, 1).unwrap().id,
            s.identity_create(None, 1).unwrap().id,
        );
        let relay = |s: &mut Store, n: u8| {
            let url = format!(
                "ws://{}",
                ungov_proto::OnionV3Addr::from_public_key([n; 32])
            );
            s.relay_add(a, &url.parse().unwrap(), true, true, false)
                .unwrap()
        };
        let (r1, r2) = (relay(&mut s, 1), relay(&mut s, 2));
        let e = {
            use nostr::event::FinalizeEvent;
            nostr::event::EventBuilder::new(Kind::TextNote, "x")
                .finalize(&Keys::generate())
                .unwrap()
        };
        assert_eq!(s.event_delivery(a, &e.id, "identity").unwrap(), None);
        s.outbox_add(a, "identity", r1, &e, 0).unwrap();
        s.outbox_add(a, "identity", r2, &e, 0).unwrap();
        s.outbox_add(a, "oneshot", r2, &e, 0).unwrap(); // a repair copy: not counted
        s.outbox_add(b, "identity", r1, &e, 0).unwrap(); // another identity's row
        let d = |s: &Store| s.event_delivery(a, &e.id, "identity").unwrap().unwrap();
        assert_eq!(
            d(&s),
            Delivery {
                queued: 2,
                sent: 0,
                failed: 0
            }
        );
        let row = s.outbox_pending(a, "identity", r1).unwrap()[0].id;
        s.outbox_update(row, "sent", None, None, None).unwrap();
        assert_eq!(
            d(&s),
            Delivery {
                queued: 1,
                sent: 1,
                failed: 0
            }
        );
        // r2 refuses, then a repair copy reaches it; r1 gets a second (repair) copy: each relay
        // still counts once, by its best row.
        let row = s.outbox_pending(a, "identity", r2).unwrap()[0].id;
        s.outbox_update(row, "failed", None, None, Some("x"))
            .unwrap();
        for r in [r1, r2] {
            s.outbox_add(a, "identity", r, &e, 0).unwrap();
            let row = s.outbox_pending(a, "identity", r).unwrap()[0].id;
            s.outbox_update(row, "sent", None, None, None).unwrap();
        }
        assert_eq!(
            d(&s),
            Delivery {
                queued: 0,
                sent: 2,
                failed: 0
            }
        );
    }

    #[test]
    fn group_types_hide_sensitive_fields_in_debug() {
        let secret_text = "group-secret-canary";
        let secret_tag = "tag-secret-canary";
        let secret_onion = "ws://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion";
        let msg = GroupMessage {
            group_id: vec![1; 16],
            message_id: vec![2; 32],
            sender: vec![3; 32],
            epoch: 4,
            kind: 9,
            tags: vec![vec!["x".into(), secret_tag.into()]],
            content: secret_text.into(),
            created_at: 100,
            channel: String::new(),
            media: Vec::new(),
        };
        let d = format!("{msg:?}");
        assert!(!d.contains(secret_text), "{d}");
        assert!(!d.contains(secret_tag), "{d}");

        let pending = PendingCommit {
            identity: 1,
            pending_ref: 2,
            group_id: vec![1; 16],
            commit_id: EventId::from_byte_array([0x11; 32]),
            welcomes: vec![(secret_text.into(), vec![secret_onion.into()])],
        };
        let d = format!("{pending:?}");
        assert!(!d.contains(secret_text), "{d}");
        assert!(!d.contains(secret_onion), "{d}");

        let welcome = ReleasedWelcome {
            id: 1,
            identity: 1,
            placeholder: secret_text.into(),
            urls: vec![secret_onion.into()],
        };
        let d = format!("{welcome:?}");
        assert!(!d.contains(secret_text), "{d}");
        assert!(!d.contains(secret_onion), "{d}");
    }

    #[test]
    fn group_purge_removes_seen_backfill_epoch_and_sent_outbox() {
        use nostr::event::{FinalizeEvent, Tag};
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("main.db"), &key(1)).unwrap();
        let a = s.identity_create(None, 0).unwrap().id;
        let url: OnionUrl = format!(
            "ws://{}",
            ungov_proto::OnionV3Addr::from_public_key([1; 32])
        )
        .parse()
        .unwrap();
        let r = s.relay_add(a, &url, true, true, false).unwrap();
        let h1 = [0xaa; 32];
        let h2 = [0xbb; 32];
        let ev = |h: [u8; 32]| {
            nostr::event::EventBuilder::new(Kind::Custom(445), "ct")
                .tag(Tag::parse(["h", &crate::vault::hex(&h)]).unwrap())
                .finalize(&Keys::generate())
                .unwrap()
        };
        let e1 = ev(h1);
        let e2 = ev(h2);
        s.outbox_add(a, "groups", r, &e1, 0).unwrap();
        let row = s.outbox_pending(a, "groups", r).unwrap()[0].id;
        s.outbox_update(row, "sent", None, None, None).unwrap();
        s.outbox_add(a, "groups", r, &e2, 0).unwrap();
        assert!(s.group_seen_add(a, r, &h1, &e1).unwrap());
        assert!(s.group_seen_add(a, r, &h2, &e2).unwrap());
        assert!(s.mls_backfill_request(a, &h1, 3).unwrap());
        assert!(s.mls_backfill_request(a, &h2, 3).unwrap());

        s.group_purge(a, b"g1", &h1).unwrap();
        assert!(!s.group_seen(a, r, &e1.id).unwrap());
        assert!(s.group_seen(a, r, &e2.id).unwrap());
        assert_eq!(s.event_delivery(a, &e1.id, "groups").unwrap(), None);
        assert!(s.event_delivery(a, &e2.id, "groups").unwrap().is_some());
        assert!(s.mls_backfill_request(a, &h1, 3).unwrap());
        assert!(!s.mls_backfill_request(a, &h2, 3).unwrap());
    }

    #[test]
    fn reaction_vote_migration_backfills_up_down_and_other() {
        use nostr::event::{EventBuilder, FinalizeEvent, Tag};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("main.db");
        let k = key(5);
        // Simulate a pre-Phase-7 database whose `reaction` table has no `vote` column.
        let s = Store::open(&path, &k).unwrap();
        let keys = Keys::generate();
        let target = EventId::from_byte_array([0x42; 32]);
        let up = EventBuilder::new(Kind::Reaction, "+")
            .tag(Tag::event(target))
            .finalize(&keys)
            .unwrap();
        let down = EventBuilder::new(Kind::Reaction, "-")
            .tag(Tag::event(target))
            .finalize(&keys)
            .unwrap();
        let other = EventBuilder::new(Kind::Reaction, "🔥")
            .tag(Tag::event(target))
            .finalize(&keys)
            .unwrap();
        s.conn
            .execute_batch(
                "DROP TABLE reaction;
                 CREATE TABLE reaction (
                   event_rowid INTEGER PRIMARY KEY REFERENCES event(rowid) ON DELETE CASCADE,
                   target BLOB NOT NULL, positive INTEGER NOT NULL
                 );",
            )
            .unwrap();
        for (ev, positive) in [(&up, 1), (&down, 0), (&other, 0)] {
            s.conn
                .execute(
                    "INSERT INTO event (id, pubkey, created_at, kind, d_tag, pow, raw, received_at)
                     VALUES (?, ?, ?, 7, NULL, 16, ?, 1)",
                    params![
                        ev.id.as_bytes().as_slice(),
                        ev.pubkey.as_bytes().as_slice(),
                        ev.created_at.as_secs() as i64,
                        ev.as_json()
                    ],
                )
                .unwrap();
            let rowid = s.conn.last_insert_rowid();
            s.conn
                .execute(
                    "INSERT INTO reaction (event_rowid, target, positive) VALUES (?, ?, ?)",
                    params![rowid, target.as_bytes().as_slice(), positive],
                )
                .unwrap();
        }
        drop(s);

        // Reopen: `migrate()` adds `vote` and backfills +1, -1, 0 accurately.
        let s = Store::open(&path, &k).unwrap();
        let vote_of = |id: &EventId| -> i64 {
            s.conn
                .query_row(
                    "SELECT r.vote FROM reaction r JOIN event e ON e.rowid = r.event_rowid
                      WHERE e.id = ?",
                    [id.as_bytes().as_slice()],
                    |r| r.get(0),
                )
                .unwrap()
        };
        assert_eq!(vote_of(&up.id), 1);
        assert_eq!(vote_of(&down.id), -1);
        assert_eq!(vote_of(&other.id), 0);
    }

    #[test]
    fn group_message_media_invalidate_and_history_delete() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("main.db"), &key(1)).unwrap();
        let a = s.identity_create(None, 1).unwrap();
        let gid = vec![0x11; 16];
        let h1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let h2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let h3 = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        let nonce = "00112233445566778899aabb";
        let onion = format!(
            "http://{}/{h1}",
            ungov_proto::OnionV3Addr::from_public_key([9; 32])
        );
        let mk_msg = |id: u8| GroupMessage {
            group_id: gid.clone(),
            message_id: vec![id; 32],
            sender: vec![2; 32],
            epoch: 3,
            kind: 9,
            tags: Vec::new(),
            content: format!("msg {id}"),
            created_at: u64::from(id),
            channel: String::new(),
            media: Vec::new(),
        };
        s.group_message_add(a.id, &mk_msg(1)).unwrap();
        s.group_message_add(a.id, &mk_msg(2)).unwrap();

        let mk_entry = |ord: u32, ct: &str, key_opt: Option<[u8; 32]>| NewGroupMessageMedia {
            ord,
            locators: vec![("blossom-v1".into(), onion.clone())],
            ciphertext_sha256: ct.into(),
            plaintext_sha256: h3.into(),
            nonce_hex: nonce.into(),
            mime: "image/jpeg".into(),
            filename: "photo.jpg".into(),
            dim: Some((640, 480)),
            file_key: key_opt.map(Zeroizing::new),
        };
        // msg 1 has unique h1 and shared h2; msg 2 also references h2.
        s.group_message_media_add(
            a.id,
            &gid,
            &[1; 32],
            &[mk_entry(0, h1, None), mk_entry(1, h2, Some([0x55; 32]))],
        )
        .unwrap();
        s.group_message_media_add(a.id, &gid, &[2; 32], &[mk_entry(0, h2, Some([0x55; 32]))])
            .unwrap();

        // Backfill lazy key on msg 1 ord 0.
        assert!(
            s.group_message_media_row(a.id, &gid, &[1; 32], 0)
                .unwrap()
                .unwrap()
                .file_key
                .is_none()
        );
        s.group_message_media_set_key(a.id, &gid, &[1; 32], 0, &[0x44; 32])
            .unwrap();
        assert_eq!(
            *s.group_message_media_row(a.id, &gid, &[1; 32], 0)
                .unwrap()
                .unwrap()
                .file_key
                .unwrap(),
            [0x44; 32]
        );

        // group_messages populates media views (without exposing keys).
        let msgs = s.group_messages(a.id, &gid, "", None, 10).unwrap();
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0].media.len(), 2);
        assert_eq!(msgs[0].media[0].ciphertext_sha256, h1);
        assert_eq!(msgs[0].media[0].dim, Some((640, 480)));

        // Invalidating msg 1 deletes its rows and returns ONLY h1 (h2 is still used by msg 2).
        let unref = s.group_message_invalidate(a.id, &[1; 32]).unwrap();
        assert_eq!(unref, vec![(gid.clone(), h1.to_owned())]);
        assert!(
            s.group_message_media_row(a.id, &gid, &[1; 32], 0)
                .unwrap()
                .is_none()
        );
        assert!(
            s.group_message_media_row(a.id, &gid, &[2; 32], 0)
                .unwrap()
                .is_some()
        );

        // group_history_delete removes remaining group_message_media rows too.
        s.group_history_delete(a.id, &gid).unwrap();
        assert!(
            s.group_message_media_for_msg(a.id, &gid, &[2; 32])
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn dm_media_crud_and_cascade_on_identity_delete() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("main.db"), &key(1)).unwrap();
        let a = s.identity_create(None, 1).unwrap();
        let peer = Keys::generate().public_key();
        let rumor_id = EventId::from_byte_array([0x33; 32]);
        let h1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let h2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let khex = "1111111111111111111111111111111111111111111111111111111111111111";
        let nhex = "00112233445566778899aabb";
        let onion = format!(
            "http://{}/{h1}",
            ungov_proto::OnionV3Addr::from_public_key([7; 32])
        );
        let att = ungov_proto::media::DmFileAttachment {
            url: onion.parse().unwrap(),
            mime: "image/png".into(),
            ciphertext_sha256: h1.into(),
            plaintext_sha256: h2.into(),
            key_hex: khex.into(),
            nonce_hex: nhex.into(),
            size: Some(2048),
            dim: Some((320, 240)),
            fallbacks: Vec::new(),
        };
        {
            let tx = s.conn.transaction().unwrap();
            tx.execute(
                "INSERT INTO dm_message (identity_id, peer, rumor_id, sender, created_at, content, state)
                 VALUES (?1, ?2, ?3, ?4, 100, '', 'received')",
                params![
                    a.id,
                    peer.as_bytes().as_slice(),
                    rumor_id.as_bytes().as_slice(),
                    peer.as_bytes().as_slice(),
                ],
            )
            .unwrap();
            dm_media_add(&tx, a.id, &rumor_id, &att).unwrap();
            tx.commit().unwrap();
        }

        let msgs = s.dm_messages(a.id, &peer).unwrap();
        assert_eq!(msgs.len(), 1);
        let view = msgs[0].media.as_ref().unwrap();
        assert_eq!(view.ciphertext_sha256, h1);
        assert_eq!(view.plaintext_sha256, h2);
        assert_eq!(view.mime, "image/png");
        assert_eq!(view.size, Some(2048));
        assert_eq!(view.dim, Some((320, 240)));

        let secret = s.dm_media_row(a.id, &rumor_id).unwrap().unwrap();
        assert_eq!(*secret.key, [0x11; 32]);
        assert_eq!(
            secret.nonce,
            [
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb
            ]
        );
        let dbg = format!("{secret:?}");
        assert!(!dbg.contains("111111"));

        // Identity deletion cascades to dm_media.
        s.identity_delete(a.id).unwrap();
        assert!(s.dm_media_row(a.id, &rumor_id).unwrap().is_none());
    }
}
