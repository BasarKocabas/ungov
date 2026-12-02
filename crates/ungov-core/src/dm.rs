//! Direct messages (guide 11.2): NIP-44 v2 payloads, NIP-59 seals and gift wraps, NIP-17
//! chat messages. All cryptography is the `nostr` crate's (R-3); this module only frames it
//! (base64 and the version byte) and composes the layers.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use nostr::event::{
    Event, EventBuilder, EventId, FinalizeEvent, FinalizeUnsignedEvent, Kind, SignEvent, Tag,
    UnsignedEvent,
};
use nostr::key::{Keys, PublicKey, SecretKey};
use nostr::nips::nip44::v2::{self, ConversationKey};
use nostr::nips::nip59::{GiftWrapSealBuilder, UnwrappedGift};
use nostr::types::Timestamp;
use rusqlite::{OptionalExtension, Transaction, params};
use ungov_proto::OnionUrl;
use ungov_proto::media::{DmFileAttachment, KIND_DM_FILE};
use ungov_proto::policy::Preset;
use ungov_proto::pow;
use zeroize::Zeroizing;

use crate::Error;
use crate::ingest::{self, Ingested};
use crate::store::{DmMessage, Store};
use crate::sync::isolation::Class;
use crate::sync::outbox::{os_rng, uniform_ms};

/// The only NIP-44 version (`0x02`).
const VERSION: u8 = 2;
/// Largest plaintext we encrypt. Above 65,535 bytes NIP-44 uses its extended 6-byte length
/// prefix, which Marmot requires for welcomes (`transports/nostr.md`, "NIP-44 and event
/// size"): a welcome carries the group's ratchet tree. DMs stay far below it
/// ([`MAX_RUMOR_JSON`]), so every NIP-44 reader takes them. Whether a welcome's wrap fits a
/// relay is checked on the whole event (`groups::welcomes_fit`).
pub const MAX_PLAINTEXT: usize = 1536 * 1024;
/// Largest base64 payload we try to decrypt: the largest gift wrap relays accept.
const MAX_PAYLOAD: usize = ungov_proto::MAX_BIG_EVENT;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Nip44Error {
    #[error("unsupported encryption version")]
    Version,
    #[error("invalid payload")]
    Payload,
    #[error("plaintext empty or too long")]
    Length,
    #[error("invalid key")]
    Key,
    #[error("no system randomness")]
    Random,
}

/// Shared key of a sender and receiver (NIP-44 `get_conversation_key`).
pub fn conversation_key(sk: &SecretKey, pk: &PublicKey) -> Result<ConversationKey, Nip44Error> {
    ConversationKey::derive(sk, pk).map_err(|_| Nip44Error::Key)
}

/// Encrypt `plaintext` from `sk` to `pk` with a fresh random nonce.
pub fn encrypt(sk: &SecretKey, pk: &PublicKey, plaintext: &[u8]) -> Result<String, Nip44Error> {
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|_| Nip44Error::Random)?;
    encrypt_with(&conversation_key(sk, pk)?, plaintext, nonce)
}

pub fn decrypt(sk: &SecretKey, pk: &PublicKey, payload: &str) -> Result<Vec<u8>, Nip44Error> {
    decrypt_with(&conversation_key(sk, pk)?, payload)
}

/// The one encryption path; `encrypt` and the test vectors both use it.
fn encrypt_with(
    key: &ConversationKey,
    plaintext: &[u8],
    nonce: [u8; 32],
) -> Result<String, Nip44Error> {
    if plaintext.is_empty() || plaintext.len() > MAX_PLAINTEXT {
        return Err(Nip44Error::Length);
    }
    let bytes =
        v2::encrypt_to_bytes_with_nonce(key, plaintext, nonce).map_err(|_| Nip44Error::Payload)?;
    Ok(STANDARD.encode(bytes))
}

/// NIP-44 decryption steps 1-2 (version and base64), then the library's v2 decryption, which
/// checks the MAC before anything else.
fn decrypt_with(key: &ConversationKey, payload: &str) -> Result<Vec<u8>, Nip44Error> {
    // `#` marks a non-base64 future encoding.
    if payload.is_empty() || payload.starts_with('#') {
        return Err(Nip44Error::Version);
    }
    if payload.len() > MAX_PAYLOAD {
        return Err(Nip44Error::Payload);
    }
    let bytes = STANDARD.decode(payload).map_err(|_| Nip44Error::Payload)?;
    match bytes.first() {
        Some(&VERSION) => v2::decrypt_to_bytes(key, &bytes).map_err(|_| Nip44Error::Payload),
        Some(_) => Err(Nip44Error::Version),
        None => Err(Nip44Error::Payload),
    }
}

/// PoW on every wrap: what relays require for kind 1059 by default (guide 9.6).
pub const WRAP_POW: u8 = 20;
/// Longest message text we send.
pub const MAX_TEXT: usize = 16 * 1024;
/// Largest rumor JSON: once encrypted into the seal (base64, padding up to 1/8) and the seal
/// encrypted again, it must stay within [`MAX_PLAINTEXT`]. Escaping can make JSON 6× the text.
const MAX_RUMOR_JSON: usize = 40_000;
/// Inbox relays a message is sent to, per recipient. The peer writes the list; a long one
/// must not make us open hundreds of circuits or clog the shared Oneshot queue.
pub const MAX_INBOXES: usize = 5;
/// Wraps and seals are backdated by up to this much (NIP-59).
pub const BACKDATE: u64 = 2 * 24 * 3600;
/// A rumor dated further ahead than this is dropped.
const FUTURE_SECS: u64 = 15 * 60;

/// A kind-14 chat message to `peer`, dated exactly (P-5 covers public events only; the rumor
/// is never public).
pub fn rumor(
    sender: &PublicKey,
    peer: &PublicKey,
    text: &str,
    now: u64,
) -> Result<UnsignedEvent, Error> {
    if text.trim().is_empty() || text.len() > MAX_TEXT {
        return Err(Error::Invalid("message text is empty or too long"));
    }
    let mut r = EventBuilder::new(Kind::PrivateDirectMessage, text)
        .tag(Tag::public_key(*peer))
        .custom_created_at(Timestamp::from_secs(now))
        .finalize_unsigned(*sender);
    if r.as_json().len() > MAX_RUMOR_JSON {
        return Err(Error::Invalid("message text is too long once encoded"));
    }
    r.ensure_id();
    Ok(r)
}

/// A NIP-17 `kind:15` encrypted file message to `peer`, dated exactly.
pub fn file_rumor(
    sender: &PublicKey,
    peer: &PublicKey,
    att: &DmFileAttachment,
    now: u64,
) -> Result<UnsignedEvent, Error> {
    let mut tags = Vec::with_capacity(1 + 9 + att.fallbacks.len());
    tags.push(Tag::public_key(*peer));
    tags.extend(att.to_tags());
    let mut r = EventBuilder::new(Kind::Custom(KIND_DM_FILE), att.url.to_string())
        .tags(tags)
        .custom_created_at(Timestamp::from_secs(now))
        .finalize_unsigned(*sender);
    if r.as_json().len() > MAX_RUMOR_JSON {
        return Err(Error::Invalid("file message is too long once encoded"));
    }
    r.ensure_id();
    Ok(r)
}

/// Seal `rumor` by `sender` for `receiver`, then gift-wrap it with a fresh one-time key, a
/// random `created_at` up to [`BACKDATE`] back and `pow_bits` of PoW (guide 11.2 steps 3-4).
/// The library's own wrap builder signs with a key it hides, so it cannot carry PoW.
pub fn wrap(
    sender: &Keys,
    rumor: &UnsignedEvent,
    receiver: &PublicKey,
    pow_bits: u8,
    now: u64,
    rng: &mut dyn FnMut() -> u64,
) -> Result<Event, Error> {
    gift_wrap(
        &seal(sender, rumor, receiver)?,
        receiver,
        pow_bits,
        now,
        rng,
    )
}

/// Seal `rumor` by `sender` for `receiver` (NIP-59 kind 13).
pub fn seal(sender: &Keys, rumor: &UnsignedEvent, receiver: &PublicKey) -> Result<Event, Error> {
    GiftWrapSealBuilder::new(rumor.clone(), *receiver)
        .finalize(sender)
        .map_err(|_| Error::Sign)
}

/// Gift-wrap a seal with a fresh one-time key, a random `created_at` up to [`BACKDATE`] back
/// and `pow_bits` of PoW, relaxed for a large wrap as relays relax it
/// ([`pow::required_bits`]: a welcome to a big group). Blocking and slow; needs no lock.
pub fn gift_wrap(
    seal: &Event,
    receiver: &PublicKey,
    pow_bits: u8,
    now: u64,
    rng: &mut dyn FnMut() -> u64,
) -> Result<Event, Error> {
    let one_time = Keys::generate();
    let content = encrypt(one_time.secret_key(), receiver, seal.as_json().as_bytes())
        .map_err(|_| Error::Sign)?;
    let at = now.saturating_sub(rng() % (BACKDATE + 1));
    let pow_bits = pow::required_bits(pow_bits, content.len());
    let unsigned = EventBuilder::new(Kind::GiftWrap, content)
        .tag(Tag::public_key(*receiver))
        .custom_created_at(Timestamp::from_secs(at))
        .finalize_unsigned(one_time.public_key());
    one_time
        .sign_event(pow::mine(unsigned, pow_bits))
        .map_err(|_| Error::Sign)
}

/// Decoded body of an unwrapped NIP-17 direct message (`kind:14` text or `kind:15` image).
#[derive(Clone, PartialEq, Eq)]
pub enum OpenedBody {
    Text(String),
    File(Box<DmFileAttachment>),
}

/// A received or self-copied chat message. `Debug` leaves out the text and attachment secrets (R-10).
#[derive(Clone, PartialEq, Eq)]
pub struct Opened {
    pub sender: PublicKey,
    /// The other side of the 1:1 conversation.
    pub peer: PublicKey,
    /// Recomputed from the rumor, never taken from it.
    pub rumor_id: EventId,
    pub created_at: u64,
    pub body: OpenedBody,
}

impl std::fmt::Debug for Opened {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Opened")
            .field("rumor_id", &self.rumor_id)
            .field("created_at", &self.created_at)
            .finish_non_exhaustive()
    }
}

/// Why a wrap addressed to us was not turned into a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dropped {
    /// Bad wrap or seal signature, wrong key, tampered payload, or rumor author ≠ seal author.
    Unreadable,
    /// Not a kind-14 chat message or kind-15 file message.
    NotChat,
    /// Kind-15 file message failed onion/MIME/AES-GCM/hash validation.
    InvalidFile,
    /// More than one other participant.
    Group,
    TooNew,
}

/// Unwrap and check (guide 11.2 "Receiving"). The library verifies the wrap's and the seal's
/// signatures and that the rumor's author is the seal's.
pub fn open(me: &Keys, wrap: &Event, now: u64) -> Result<Opened, Dropped> {
    let gift = UnwrappedGift::from_gift_wrap(me, wrap).map_err(|_| Dropped::Unreadable)?;
    let rumor = gift.rumor;
    let is_file = if rumor.kind == Kind::PrivateDirectMessage {
        false
    } else if rumor.kind == Kind::Custom(KIND_DM_FILE) {
        true
    } else {
        return Err(Dropped::NotChat);
    };
    if rumor.created_at.as_secs() > now + FUTURE_SECS {
        return Err(Dropped::TooNew);
    }
    let mine = me.public_key();
    let mut others: Vec<PublicKey> = rumor.tags.public_keys().filter(|p| *p != mine).collect();
    others.sort();
    others.dedup();
    // shortcut: 1:1 only; NIP-17 chat rooms (several `p`) when the UI needs them.
    let peer = if gift.sender == mine {
        match others.as_slice() {
            [peer] => *peer,
            _ => return Err(Dropped::Group),
        }
    } else {
        let to_me = rumor.tags.public_keys().any(|p| p == mine);
        if !to_me || !others.iter().all(|p| *p == gift.sender) {
            return Err(Dropped::Group);
        }
        gift.sender
    };
    let rumor_id = rumor.compute_id();
    let created_at = rumor.created_at.as_secs();
    let body = if is_file {
        let tag_vecs: Vec<Vec<String>> = rumor.tags.iter().map(|t| t.as_slice().to_vec()).collect();
        let att =
            DmFileAttachment::parse(&rumor.content, &tag_vecs).map_err(|_| Dropped::InvalidFile)?;
        OpenedBody::File(Box::new(att))
    } else {
        OpenedBody::Text(rumor.content)
    };
    Ok(Opened {
        sender: gift.sender,
        peer,
        rumor_id,
        created_at,
        body,
    })
}

/// Ingest step for kind 1059 (guide 10.4: encrypted kinds branch after the signature check).
/// The wrap itself is not stored; its ID is remembered for deduplication and inbox sync.
/// `inbox`: the (identity, relay) whose inbox connection delivered the wrap; a wrap naming
/// another identity is not stored.
pub(crate) fn ingest_wrap(
    tx: &Transaction,
    wrap: &Event,
    inbox: Option<(i64, i64)>,
    now: u64,
) -> Result<Ingested, Error> {
    let mut to = wrap.tags.public_keys();
    let (Some(to), None) = (to.next(), to.next()) else {
        return Ok(Ingested::Unsupported);
    };
    let row: Option<(i64, Zeroizing<Vec<u8>>)> = tx
        .prepare_cached("SELECT id, seckey FROM identity WHERE pubkey = ?")?
        .query_row([to.as_bytes().as_slice()], |r| {
            Ok((r.get(0)?, Zeroizing::new(r.get::<_, Vec<u8>>(1)?)))
        })
        .optional()?;
    let Some((identity, secret)) = row.filter(|(id, _)| inbox.is_none_or(|(o, _)| o == *id)) else {
        return Ok(Ingested::Unsupported);
    };
    let new = tx
        .prepare_cached(
            "INSERT OR IGNORE INTO dm_wrap (id, identity_id, created_at, received_at)
             VALUES (?, ?, ?, ?)",
        )?
        .execute(params![
            wrap.id.as_bytes().as_slice(),
            identity,
            wrap.created_at.as_secs() as i64,
            now as i64
        ])?;
    if let Some((_, relay)) = inbox {
        tx.prepare_cached("INSERT OR IGNORE INTO dm_wrap_relay (wrap_id, relay_id) VALUES (?, ?)")?
            .execute(params![wrap.id.as_bytes().as_slice(), relay])?;
    }
    if new == 0 {
        return Ok(Ingested::Duplicate);
    }
    let me = Keys::new(SecretKey::from_slice(&secret).map_err(|_| Error::BadDatabase)?);
    let m = match open(&me, wrap, now) {
        Ok(m) => m,
        Err(Dropped::NotChat) => return invite(tx, identity, &me, wrap, now),
        Err(_) => return Ok(Ingested::Dropped),
    };
    let state = if m.sender == me.public_key() {
        "sent"
    } else {
        "received"
    };
    let (content, file_att) = match m.body {
        OpenedBody::Text(mut content) => {
            // A wrap can now carry about 1.1 MiB of text; we keep at most MAX_STORED_TEXT of it.
            if content.len() > MAX_STORED_TEXT {
                let mut end = MAX_STORED_TEXT;
                while !content.is_char_boundary(end) {
                    end -= 1;
                }
                content.truncate(end);
                // Said in the text, so a cut message never reads as the whole one.
                content.push_str(CUT_MARK);
            }
            (content, None)
        }
        OpenedBody::File(att) => (String::new(), Some(att)),
    };
    let stored = tx
        .prepare_cached(
            "INSERT OR IGNORE INTO dm_message
               (identity_id, peer, rumor_id, sender, created_at, content, state)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )?
        .execute(params![
            identity,
            m.peer.as_bytes().as_slice(),
            m.rumor_id.as_bytes().as_slice(),
            m.sender.as_bytes().as_slice(),
            m.created_at as i64,
            content,
            state
        ])?;
    if stored > 0
        && let Some(att) = &file_att
    {
        crate::store::dm_media_add(tx, identity, &m.rumor_id, att)?;
    }
    Ok(if stored == 0 {
        Ingested::Duplicate
    } else {
        Ingested::Message {
            identity,
            peer: m.peer,
        }
    })
}

/// Most invitations one identity keeps waiting for accept or decline.
pub const MAX_INVITES: i64 = 50;
/// Most bytes of waiting invitations per identity (a welcome to a large group is up to 2 MiB).
pub const MAX_INVITE_BYTES: usize = 32 * 1024 * 1024;
/// Most waiting invitations from one inviter.
pub const MAX_INVITES_PER_INVITER: i64 = 5;
/// Most invitations held back (wrap IDs only) per identity; beyond, they are dropped.
pub const MAX_HELD: i64 = 1_000;
/// Most text kept of a received message: four times what we send ([`MAX_TEXT`]).
pub const MAX_STORED_TEXT: usize = 4 * MAX_TEXT;
/// Appended to a received message cut at [`MAX_STORED_TEXT`].
pub const CUT_MARK: &str = "\n[… message too long, cut here]";

/// A wrap that opened into something other than a chat message: keep it as an invitation if
/// its rumor is a Marmot welcome (kind 444), sealed by someone not in this vault (INV-6).
/// MDK checks the welcome itself when the user accepts.
fn invite(
    tx: &Transaction,
    identity: i64,
    me: &Keys,
    wrap: &Event,
    now: u64,
) -> Result<Ingested, Error> {
    let Ok(gift) = UnwrappedGift::from_gift_wrap(me, wrap) else {
        return Ok(Ingested::Dropped);
    };
    let ours: bool = tx
        .prepare_cached("SELECT EXISTS (SELECT 1 FROM identity WHERE pubkey = ?)")?
        .query_row([gift.sender.as_bytes().as_slice()], |r| r.get(0))?;
    if gift.rumor.kind != Kind::Custom(transport_nostr_peeler::KIND_MARMOT_WELCOME_RUMOR) || ours {
        return Ok(Ingested::Dropped);
    }
    // Anyone can send invitations, each up to 2 MiB: past the caps new ones are held back
    // (only their wrap ID kept) until the user accepts or declines some, so a stranger cannot
    // fill the disk, and one inviter cannot take every place.
    let (count, bytes, from_inviter): (i64, i64, i64) = tx
        .prepare_cached(
            "SELECT count(*), coalesce(sum(octet_length(raw)), 0),
                    coalesce(sum(inviter = ?), 0)
             FROM mls_invite WHERE identity_id = ?",
        )?
        .query_row(params![gift.sender.as_bytes().as_slice(), identity], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?;
    let raw = wrap.as_json();
    if count >= MAX_INVITES
        || from_inviter >= MAX_INVITES_PER_INVITER
        || bytes as usize + raw.len() > MAX_INVITE_BYTES
    {
        tx.prepare_cached(
            "INSERT OR IGNORE INTO mls_invite_held (wrap_id, identity_id)
             SELECT ?1, ?2 WHERE (SELECT count(*) FROM mls_invite_held WHERE identity_id = ?2) < ?3",
        )?
        .execute(params![wrap.id.as_bytes().as_slice(), identity, MAX_HELD])?;
        return Ok(Ingested::Dropped);
    }
    tx.prepare_cached(
        "INSERT OR IGNORE INTO mls_invite (wrap_id, identity_id, inviter, raw, received_at)
         VALUES (?, ?, ?, ?, ?)",
    )?
    .execute(params![
        wrap.id.as_bytes().as_slice(),
        identity,
        gift.sender.as_bytes().as_slice(),
        raw,
        now as i64
    ])?;
    Ok(Ingested::Invite { identity })
}

/// A message ready to wrap: everything that needs the store is done (guide 11.2 steps 1-2).
pub struct Pending {
    identity: i64,
    keys: Keys,
    peer: PublicKey,
    rumor: UnsignedEvent,
    to_peer: Vec<OnionUrl>,
    to_self: Vec<OnionUrl>,
    pow_bits: u8,
}

/// Both wraps, not yet stored or queued.
pub struct Mined {
    identity: i64,
    rumor_id: EventId,
    to_peer: (Event, Vec<OnionUrl>),
    to_self: (Event, Vec<OnionUrl>),
}

impl Mined {
    pub(crate) fn identity(&self) -> i64 {
        self.identity
    }
}

/// Check the peer can receive (their kind 10050 must already be stored: [`crate::Core`]
/// fetches it first) and build a `kind:14` text rumor.
pub(crate) fn prepare(
    store: &Store,
    identity: i64,
    peer: &PublicKey,
    text: &str,
    pow_bits: u8,
    now: u64,
) -> Result<Pending, Error> {
    let keys = Keys::new(store.identity_secret(identity)?);
    let r = rumor(&keys.public_key(), peer, text, now)?;
    prepare_rumor(store, identity, keys, peer, r, pow_bits)
}

/// Check the peer can receive and build a `kind:15` encrypted file rumor.
pub(crate) fn prepare_file(
    store: &Store,
    identity: i64,
    peer: &PublicKey,
    att: &DmFileAttachment,
    pow_bits: u8,
    now: u64,
) -> Result<Pending, Error> {
    let keys = Keys::new(store.identity_secret(identity)?);
    let r = file_rumor(&keys.public_key(), peer, att, now)?;
    prepare_rumor(store, identity, keys, peer, r, pow_bits)
}

fn prepare_rumor(
    store: &Store,
    identity: i64,
    keys: Keys,
    peer: &PublicKey,
    rumor: UnsignedEvent,
    pow_bits: u8,
) -> Result<Pending, Error> {
    // Our own other identity: the message would tie the two together (INV-6).
    if store.identity_by_pubkey(peer)?.is_some() {
        return Err(Error::LinksIdentities);
    }
    let mut to_peer = store.inbox_relays(peer)?;
    to_peer.truncate(MAX_INBOXES);
    if to_peer.is_empty() {
        return Err(Error::Invalid(
            "this contact has no inbox relays and cannot receive messages yet",
        ));
    }
    let to_self = store
        .relays(identity)?
        .into_iter()
        .filter(|r| r.inbox)
        .map(|r| r.url)
        .take(MAX_INBOXES)
        .collect();
    Ok(Pending {
        identity,
        rumor,
        keys,
        peer: *peer,
        to_peer,
        to_self,
        pow_bits,
    })
}

impl Pending {
    /// Seal and wrap for the peer and for ourselves (steps 3-5). Blocking: mines two wraps.
    pub fn mine(self) -> Result<Mined, Error> {
        let now = self.rumor.created_at.as_secs();
        let w = |to: &PublicKey| wrap(&self.keys, &self.rumor, to, self.pow_bits, now, &mut os_rng);
        Ok(Mined {
            identity: self.identity,
            rumor_id: self.rumor.compute_id(),
            to_peer: (w(&self.peer)?, self.to_peer.clone()),
            to_self: (w(&self.keys.public_key())?, self.to_self.clone()),
        })
    }
}

/// Store our copy (as `sent`, its wrap ID remembered so the inbox sync skips it), then queue
/// each wrap for each inbox relay on the Oneshot class with its own delay (step 6, P-6).
/// Without inbox relays of our own, the copy stays local.
pub(crate) fn finish(
    store: &mut Store,
    m: Mined,
    preset: Preset,
    now_ms: u64,
    rng: &mut dyn FnMut() -> u64,
) -> Result<EventId, Error> {
    // Deleted while this was being mined: nothing of it is stored or queued.
    store.identity_pubkey(m.identity)?;
    match ingest::ingest(store, &m.to_self.0.as_json(), None, now_ms / 1000)? {
        Ingested::Message { .. } | Ingested::Duplicate => {}
        other => return Err(Error::NotStored(format!("{other:?}"))),
    }
    for (wrap, urls) in [&m.to_peer, &m.to_self] {
        for url in urls {
            let relay = store.relay_row(url)?;
            let at = now_ms + uniform_ms(preset.private_delay(), rng);
            store.outbox_add(m.identity, Class::Oneshot.as_str(), relay.id, wrap, at)?;
        }
    }
    store.dm_sent_add(m.identity, &m.rumor_id, &m.to_peer.0.id)?;
    Ok(m.rumor_id)
}

/// Most conversations listed at once.
pub const MAX_CONVERSATIONS: u32 = 200;

/// Peers with messages, newest conversation first; `more`: some were left out.
// shortcut: no cursor past MAX_CONVERSATIONS; add one if anyone has that many.
pub fn conversations(store: &Store, identity: i64) -> Result<(Vec<(PublicKey, u64)>, bool), Error> {
    store.identity_pubkey(identity)?;
    let mut list = store.dm_conversations(identity, MAX_CONVERSATIONS + 1)?;
    let more = list.len() > MAX_CONVERSATIONS as usize;
    list.truncate(MAX_CONVERSATIONS as usize);
    Ok((list, more))
}

/// The newest messages of one conversation, oldest first, within the response budget; each
/// text cut to [`MAX_TEXT`]. `more`: older messages were left out.
// shortcut: no cursor for older messages; add one with the phase 5 chat view.
pub fn conversation(
    store: &Store,
    identity: i64,
    peer: &PublicKey,
) -> Result<(Vec<DmMessage>, bool), Error> {
    store.identity_pubkey(identity)?;
    let mut out = Vec::new();
    let mut used = 0;
    for mut m in store.dm_messages(identity, peer)?.into_iter().rev() {
        if m.content.len() > MAX_TEXT {
            m.content.truncate(m.content.floor_char_boundary(MAX_TEXT));
            m.truncated = true;
        }
        let media_bytes = m.media.as_ref().map_or(0, |att| {
            att.url.to_string().len()
                + att.ciphertext_sha256.len()
                + att.plaintext_sha256.len()
                + att.mime.len()
                + att
                    .fallbacks
                    .iter()
                    .map(|u| u.to_string().len())
                    .sum::<usize>()
        });
        let cost = m.content.len() + media_bytes;
        if !out.is_empty() && used + cost > crate::social::RESPONSE_TEXT {
            out.reverse();
            return Ok((out, true));
        }
        used += cost;
        if m.state == "sent" {
            m.delivery = store.dm_delivery(identity, &m.rumor_id)?;
        }
        out.push(m);
    }
    out.reverse();
    Ok((out, false))
}

#[cfg(test)]
mod tests {
    use serde_json::Value;
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::vault::{hex, unhex};

    const VECTORS: &str = include_str!("../../../docs/specs/nips/nip44.vectors.json");
    /// The checksum `docs/specs/nips/44.md` publishes for the vectors file.
    const VECTORS_SHA256: &str = "269ed0f69e4c192512cc779e78c555090cebc7c785b609e338a62afc3ce25040";

    fn s(v: &Value, k: &str) -> String {
        v[k].as_str().unwrap().to_owned()
    }
    fn sk(v: &Value, k: &str) -> SecretKey {
        SecretKey::from_hex(&s(v, k)).unwrap()
    }
    fn ck(v: &Value) -> ConversationKey {
        ConversationKey::new(
            unhex(&s(v, "conversation_key"))
                .unwrap()
                .try_into()
                .unwrap(),
        )
    }
    fn nonce(v: &Value) -> [u8; 32] {
        unhex(&s(v, "nonce")).unwrap().try_into().unwrap()
    }
    fn sha(b: &[u8]) -> String {
        hex(&Sha256::digest(b))
    }

    /// Phase 4 acceptance: the official NIP-44 vectors pass through our wrappers.
    #[test]
    fn nip44_official_vectors() {
        assert_eq!(
            sha(VECTORS.as_bytes()),
            VECTORS_SHA256,
            "vendored file is the official one"
        );
        let all: Value = serde_json::from_str(VECTORS).unwrap();
        let (valid, invalid) = (&all["v2"]["valid"], &all["v2"]["invalid"]);

        for v in valid["get_conversation_key"].as_array().unwrap() {
            let pk = PublicKey::from_hex(&s(v, "pub2")).unwrap();
            let got = conversation_key(&sk(v, "sec1"), &pk).unwrap();
            assert_eq!(hex(got.as_bytes()), s(v, "conversation_key"));
        }
        for v in valid["encrypt_decrypt"].as_array().unwrap() {
            let (sec1, sec2) = (sk(v, "sec1"), sk(v, "sec2"));
            let pubkey = |k: &SecretKey| nostr::key::Keys::new(k.clone()).public_key();
            let (pub1, pub2) = (pubkey(&sec1), pubkey(&sec2));
            let key = conversation_key(&sec1, &pub2).unwrap();
            assert_eq!(hex(key.as_bytes()), s(v, "conversation_key"));
            let payload = encrypt_with(&key, s(v, "plaintext").as_bytes(), nonce(v)).unwrap();
            assert_eq!(payload, s(v, "payload"));
            let back = decrypt(&sec2, &pub1, &payload).unwrap();
            assert_eq!(String::from_utf8(back).unwrap(), s(v, "plaintext"));
        }
        for v in valid["encrypt_decrypt_long_msg"].as_array().unwrap() {
            let n = v["repeat"].as_u64().unwrap() as usize;
            let plaintext = s(v, "pattern").repeat(n);
            assert_eq!(sha(plaintext.as_bytes()), s(v, "plaintext_sha256"));
            let payload = encrypt_with(&ck(v), plaintext.as_bytes(), nonce(v)).unwrap();
            assert_eq!(sha(payload.as_bytes()), s(v, "payload_sha256"));
            assert_eq!(
                decrypt_with(&ck(v), &payload).unwrap(),
                plaintext.as_bytes()
            );
        }
        for v in invalid["get_conversation_key"].as_array().unwrap() {
            let bad = SecretKey::from_hex(&s(v, "sec1"))
                .ok()
                .zip(PublicKey::from_hex(&s(v, "pub2")).ok())
                .map(|(sk, pk)| conversation_key(&sk, &pk));
            assert!(!matches!(bad, Some(Ok(_))), "{}", s(v, "note"));
        }
        for v in invalid["decrypt"].as_array().unwrap() {
            assert!(
                decrypt_with(&ck(v), &s(v, "payload")).is_err(),
                "{}",
                s(v, "note")
            );
        }
        // The official file predates the extended prefix, which makes 65,536 and 100,000
        // valid (`44.md`); they round-trip, and longer ones fail by our own limit
        // (MAX_PLAINTEXT). 0 is invalid everywhere.
        let key = ConversationKey::new([1; 32]);
        for n in invalid["encrypt_msg_lengths"].as_array().unwrap() {
            let n = n.as_u64().unwrap() as usize;
            let plain = vec![b'a'; n];
            let payload = encrypt_with(&key, &plain, [1; 32]);
            if n == 0 || n > MAX_PLAINTEXT {
                assert_eq!(payload, Err(Nip44Error::Length), "{n}");
            } else {
                assert_eq!(decrypt_with(&key, &payload.unwrap()).unwrap(), plain, "{n}");
            }
        }
    }

    /// The extended-prefix rows of `44.md` (lengths ≥ 65536), which welcomes need: our
    /// encryption gives the spec's payloads and our decryption reads them.
    #[test]
    fn nip44_extended_prefix_rows() {
        let key = ConversationKey::new(
            unhex("c41c775356fd92eadc63ff5a0dc1da211b268cbea22316767095b2871ea1412d")
                .unwrap()
                .try_into()
                .unwrap(),
        );
        let mut nonce = [0u8; 32];
        nonce[31] = 1;
        for (len, plain_sha, payload_sha) in [
            (
                65535,
                "6e1bebca6a8229364a162a72ef064826c4cd7457bf54f190ef782bd9deff3e42",
                "6d8c2810d1e870fbaa1f0a0937126cca837a15f9260e27060c331d70a3c0bc84",
            ),
            (
                65536,
                "bf718b6f653bebc184e1479f1935b8da974d701b893afcf49e701f3e2f9f9c5a",
                "b7b4edb36ba92e267d322d56d9aebc22e7fa96ff52e3c12adc07f07a43cbc616",
            ),
            (
                65537,
                "008ffc88d3c96a9f307524eb361e47c5222a887fc45fa0c1fb8d429c5c23b430",
                "eeb7c7c5373894ea2c1547cfd3ccb15d5a0b2d619da852e5c79df792dcc9e435",
            ),
        ] {
            let plain = vec![b'a'; len];
            assert_eq!(sha(&plain), plain_sha);
            let payload = encrypt_with(&key, &plain, nonce).unwrap();
            assert_eq!(sha(payload.as_bytes()), payload_sha, "{len}");
            assert_eq!(decrypt_with(&key, &payload).unwrap(), plain, "{len}");
        }
    }

    #[test]
    fn random_nonce_round_trip() {
        let (a, b) = (nostr::key::Keys::generate(), nostr::key::Keys::generate());
        let p1 = encrypt(a.secret_key(), &b.public_key(), b"hi").unwrap();
        let p2 = encrypt(a.secret_key(), &b.public_key(), b"hi").unwrap();
        assert_ne!(p1, p2, "fresh nonce each time");
        assert_eq!(
            decrypt(b.secret_key(), &a.public_key(), &p1).unwrap(),
            b"hi"
        );
        assert_eq!(
            decrypt(b.secret_key(), &a.public_key(), "#x"),
            Err(Nip44Error::Version)
        );
        assert_eq!(
            decrypt(b.secret_key(), &a.public_key(), "AQ=="),
            Err(Nip44Error::Version)
        );
    }

    // --- Gift wraps (NIP-59) and ingest ---

    use std::cell::RefCell;

    use secrecy::SecretBox;

    use crate::ingest::{Rejected, ingest};
    use crate::store::Store;

    const NOW: u64 = 1_700_000_000;

    fn rng() -> impl FnMut() -> u64 {
        let mut x = 0x9e37_79b9_7f4a_7c15_u64;
        move || {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            x
        }
    }

    /// A store holding `keys` as its one identity.
    fn vault(keys: &Keys) -> (tempfile::TempDir, Store, i64) {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(
            &dir.path().join("main.db"),
            &SecretBox::new(Box::new([7; 32])),
        )
        .unwrap();
        let id = s.identity_add(keys, None, NOW).unwrap().id;
        (dir, s, id)
    }

    fn deliver(s: &mut Store, e: &Event) -> Result<Ingested, Error> {
        ingest(s, &e.as_json(), None, NOW)
    }

    fn wrap0(sender: &Keys, r: &UnsignedEvent, to: &PublicKey) -> Event {
        wrap(sender, r, to, 0, NOW, &mut rng()).unwrap()
    }

    fn messages(s: &Store) -> i64 {
        s.conn
            .query_row("SELECT count(*) FROM dm_message", [], |r| r.get(0))
            .unwrap()
    }

    /// Phase 4 acceptance: A's message opens at B, and a second vault holding A's key opens
    /// A's self-copy.
    #[test]
    fn message_round_trip_and_self_copy() {
        let (a, b) = (Keys::generate(), Keys::generate());
        let (_d1, mut at_b, b_id) = vault(&b);
        let (_d2, mut a_elsewhere, a_id) = vault(&a);
        let r = rumor(&a.public_key(), &b.public_key(), "hello B", NOW).unwrap();

        let to_b = wrap(&a, &r, &b.public_key(), WRAP_POW, NOW, &mut rng()).unwrap();
        assert!(pow::meets(&to_b, WRAP_POW));
        assert!((NOW - BACKDATE..=NOW).contains(&to_b.created_at.as_secs()));
        assert!(to_b.pubkey != a.public_key() && to_b.pubkey != b.public_key());
        assert_eq!(
            to_b.tags.public_keys().collect::<Vec<_>>(),
            [b.public_key()]
        );

        let got = deliver(&mut at_b, &to_b).unwrap();
        assert!(
            matches!(got, Ingested::Message { identity, peer } if identity == b_id && peer == a.public_key())
        );
        let m = at_b.dm_messages(b_id, &a.public_key()).unwrap();
        assert_eq!(m.len(), 1);
        assert_eq!(
            (
                m[0].rumor_id,
                m[0].sender,
                m[0].created_at,
                m[0].content.as_str()
            ),
            (r.id.unwrap(), a.public_key(), NOW, "hello B")
        );
        assert_eq!(m[0].state, "received");

        let self_copy = wrap0(&a, &r, &a.public_key());
        assert!(matches!(
            deliver(&mut a_elsewhere, &self_copy).unwrap(),
            Ingested::Message { peer, .. } if peer == b.public_key()
        ));
        let m = a_elsewhere.dm_messages(a_id, &b.public_key()).unwrap();
        assert_eq!((m.len(), m[0].state.as_str()), (1, "sent"));

        // Same wrap again, and a new wrap of the same rumor: both deduplicated.
        assert!(matches!(
            deliver(&mut at_b, &to_b).unwrap(),
            Ingested::Duplicate
        ));
        let again = wrap0(&a, &r, &b.public_key());
        assert!(matches!(
            deliver(&mut at_b, &again).unwrap(),
            Ingested::Duplicate
        ));
        assert_eq!(messages(&at_b), 1);
    }

    /// Phase 4 acceptance: forged, tampered and unsupported wraps are dropped, never stored.
    #[test]
    fn bad_wraps_are_dropped() {
        let (a, b, c) = (Keys::generate(), Keys::generate(), Keys::generate());
        let (_d, mut at_b, _) = vault(&b);
        let r = rumor(&a.public_key(), &b.public_key(), "hi", NOW).unwrap();
        let open_b = |w: &Event| open(&b, w, NOW);

        // Seal signed by C around a rumor claiming A as author.
        let forged = GiftWrapSealBuilder::new(r.clone(), b.public_key())
            .finalize(&c)
            .unwrap();
        let w = gift_wrap(&forged, &b.public_key(), 0, NOW, &mut rng()).unwrap();
        assert_eq!(open_b(&w), Err(Dropped::Unreadable));
        assert!(matches!(deliver(&mut at_b, &w).unwrap(), Ingested::Dropped));

        // A's seal with its content swapped: the signature no longer matches.
        let mut seal = GiftWrapSealBuilder::new(r.clone(), b.public_key())
            .finalize(&a)
            .unwrap();
        let other = rumor(&a.public_key(), &b.public_key(), "changed", NOW).unwrap();
        seal.content =
            encrypt(a.secret_key(), &b.public_key(), other.as_json().as_bytes()).unwrap();
        let w = gift_wrap(&seal, &b.public_key(), 0, NOW, &mut rng()).unwrap();
        assert_eq!(open_b(&w), Err(Dropped::Unreadable));

        // A flipped byte in the wrap's payload: its ID and signature no longer match.
        let mut w = wrap0(&a, &r, &b.public_key());
        let mut bytes = w.content.into_bytes();
        bytes[10] ^= 1;
        w.content = String::from_utf8(bytes).unwrap();
        assert_eq!(open_b(&w), Err(Dropped::Unreadable));
        assert!(matches!(
            deliver(&mut at_b, &w),
            Err(Error::Rejected(Rejected::BadId))
        ));

        // Addressed to C: not ours to open or keep.
        let w = wrap0(&a, &r, &c.public_key());
        assert_eq!(open_b(&w), Err(Dropped::Unreadable));
        assert!(matches!(
            deliver(&mut at_b, &w).unwrap(),
            Ingested::Unsupported
        ));

        // Malformed kind-15 file message is dropped as InvalidFile; non-DM kinds as NotChat.
        let mut file = r.clone();
        file.kind = Kind::Custom(15);
        file.id = None;
        file.ensure_id();
        assert_eq!(
            open_b(&wrap0(&a, &file, &b.public_key())),
            Err(Dropped::InvalidFile)
        );
        let mut note = r.clone();
        note.kind = Kind::TextNote;
        note.id = None;
        note.ensure_id();
        assert_eq!(
            open_b(&wrap0(&a, &note, &b.public_key())),
            Err(Dropped::NotChat)
        );

        // A group message (B and C).
        let group = EventBuilder::new(Kind::PrivateDirectMessage, "all")
            .tags([
                Tag::public_key(b.public_key()),
                Tag::public_key(c.public_key()),
            ])
            .custom_created_at(Timestamp::from_secs(NOW))
            .finalize_unsigned(a.public_key());
        let w = wrap0(&a, &group, &b.public_key());
        assert_eq!(open_b(&w), Err(Dropped::Group));
        assert!(matches!(deliver(&mut at_b, &w).unwrap(), Ingested::Dropped));

        let late = rumor(&a.public_key(), &b.public_key(), "x", NOW + FUTURE_SECS + 1).unwrap();
        assert_eq!(
            open_b(&wrap0(&a, &late, &b.public_key())),
            Err(Dropped::TooNew)
        );

        assert_eq!(messages(&at_b), 0);
    }

    #[test]
    fn byte_flips_never_panic_or_store() {
        use proptest::test_runner::{Config, TestRunner};

        let (a, b) = (Keys::generate(), Keys::generate());
        let (_d, s, _) = vault(&b);
        let s = RefCell::new(s);
        let r = rumor(&a.public_key(), &b.public_key(), "hi", NOW).unwrap();
        let wrapped = wrap0(&a, &r, &b.public_key());
        let json = wrapped.as_json().into_bytes();
        let mut runner = TestRunner::new(Config {
            cases: 256,
            failure_persistence: None,
            ..Config::default()
        });
        runner
            .run(&(0..json.len(), 0u8..7), |(i, bit)| {
                let mut j = json.clone();
                j[i] ^= 1 << bit; // stays ASCII
                let raw = String::from_utf8(j).unwrap();
                // A hex case flip still parses to the very same signed wrap.
                let same = Event::from_json(&raw).is_ok_and(|e| e == wrapped);
                let _ = ingest(&mut s.borrow_mut(), &raw, None, NOW);
                if !same {
                    assert_eq!(messages(&s.borrow()), 0, "flip at {i}: {raw}");
                }
                s.borrow()
                    .conn
                    .execute("DELETE FROM dm_message", [])
                    .unwrap();
                s.borrow().conn.execute("DELETE FROM dm_wrap", []).unwrap();
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn longest_texts_still_wrap() {
        let (a, b) = (Keys::generate(), Keys::generate());
        let plain = "a".repeat(MAX_TEXT);
        let r = rumor(&a.public_key(), &b.public_key(), &plain, NOW).unwrap();
        assert!(open(&b, &wrap0(&a, &r, &b.public_key()), NOW).is_ok());
        // Control characters escape to 6 bytes each in JSON.
        let escaped = "\u{1}".repeat(MAX_TEXT);
        assert!(matches!(
            rumor(&a.public_key(), &b.public_key(), &escaped, NOW),
            Err(Error::Invalid(_))
        ));
        let worst = "\u{1}".repeat(MAX_RUMOR_JSON / 6 - 100);
        let r = rumor(&a.public_key(), &b.public_key(), &worst, NOW).unwrap();
        assert!(open(&b, &wrap0(&a, &r, &b.public_key()), NOW).is_ok());
    }

    /// A rumor of `kind` from `a` to `b` with `content`, built directly (no length checks).
    fn raw_rumor(a: &Keys, b: &Keys, kind: Kind, content: &str) -> UnsignedEvent {
        let mut r = EventBuilder::new(kind, content)
            .tag(Tag::public_key(b.public_key()))
            .custom_created_at(Timestamp::from_secs(NOW))
            .finalize_unsigned(a.public_key());
        r.ensure_id();
        r
    }

    #[test]
    fn a_long_received_message_is_kept_cut() {
        let (a, b) = (Keys::generate(), Keys::generate());
        let (_d, mut s, bob) = vault(&b);
        // Another client's 100 KB message, with a multi-byte character across the cut.
        let text = format!("{}é{}", "a".repeat(MAX_STORED_TEXT - 1), "b".repeat(40_000));
        let r = raw_rumor(&a, &b, Kind::PrivateDirectMessage, &text);
        deliver(&mut s, &wrap0(&a, &r, &b.public_key())).unwrap();
        let stored: String = s
            .conn
            .query_row(
                "SELECT content FROM dm_message WHERE identity_id = ?",
                [bob],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            stored,
            format!("{}{CUT_MARK}", "a".repeat(MAX_STORED_TEXT - 1))
        );
    }

    #[test]
    fn waiting_invitations_are_capped_by_count_and_bytes() {
        let b = Keys::generate();
        let invite = |content: &str| {
            let a = Keys::generate();
            let r = raw_rumor(&a, &b, Kind::Custom(444), content);
            wrap0(&a, &r, &b.public_key())
        };
        let (_d, mut s, _) = vault(&b);
        for i in 0..MAX_INVITES {
            let got = deliver(&mut s, &invite(&i.to_string())).unwrap();
            assert!(matches!(got, Ingested::Invite { .. }), "{i}");
        }
        let held = invite("one more");
        assert!(matches!(deliver(&mut s, &held).unwrap(), Ingested::Dropped));
        let bob = s.identity_by_pubkey(&b.public_key()).unwrap().unwrap();
        assert_eq!(s.mls_invites_held(bob).unwrap(), 1);
        // Held, not forgotten: the same wrap again is a duplicate (not fetched over and over)…
        assert!(matches!(
            deliver(&mut s, &held).unwrap(),
            Ingested::Duplicate
        ));
        // …until an answer frees a place: then it comes back as an invitation. One answer
        // releases one held wrap, the oldest, not all of them.
        let later = invite("and another");
        assert!(matches!(
            deliver(&mut s, &later).unwrap(),
            Ingested::Dropped
        ));
        assert_eq!(s.mls_invites_held(bob).unwrap(), 2);
        let first = s.mls_invites(bob).unwrap()[0].wrap_id;
        assert!(s.mls_invite_remove(bob, &first).unwrap());
        assert_eq!(s.mls_invites_held(bob).unwrap(), 1);
        assert!(matches!(
            deliver(&mut s, &later).unwrap(),
            Ingested::Duplicate
        ));
        assert!(matches!(
            deliver(&mut s, &held).unwrap(),
            Ingested::Invite { .. }
        ));
        // One inviter has at most MAX_INVITES_PER_INVITER places.
        let (_d, mut s, bob) = vault(&b);
        let a = Keys::generate();
        for i in 0..=MAX_INVITES_PER_INVITER {
            let r = raw_rumor(&a, &b, Kind::Custom(444), &i.to_string());
            let got = deliver(&mut s, &wrap0(&a, &r, &b.public_key())).unwrap();
            assert_eq!(
                matches!(got, Ingested::Invite { .. }),
                i < MAX_INVITES_PER_INVITER,
                "{i}"
            );
        }
        assert_eq!(s.mls_invites_held(bob).unwrap(), 1);
        // Large ones stop at the byte cap well before the count.
        let (_d, mut s, bob) = vault(&b);
        let big = "x".repeat(500_000);
        let mut kept = 0;
        while matches!(
            deliver(&mut s, &invite(&big)).unwrap(),
            Ingested::Invite { .. }
        ) {
            kept += 1;
        }
        let bytes: i64 = s
            .conn
            .query_row(
                "SELECT sum(octet_length(raw)) FROM mls_invite WHERE identity_id = ?",
                [bob],
                |r| r.get(0),
            )
            .unwrap();
        assert!(kept > 10 && kept < MAX_INVITES, "{kept}");
        assert!(bytes as usize <= MAX_INVITE_BYTES);
    }

    #[test]
    fn dm_debug_never_shows_the_text() {
        let (a, b) = (Keys::generate(), Keys::generate());
        let r = rumor(&a.public_key(), &b.public_key(), "secret words", NOW).unwrap();
        let opened = open(&b, &wrap0(&a, &r, &b.public_key()), NOW).unwrap();
        let (_d, mut s, bob) = vault(&b);
        deliver(&mut s, &wrap0(&a, &r, &b.public_key())).unwrap();
        let stored = s.dm_messages(bob, &a.public_key()).unwrap();
        let shown = format!("{opened:?}{stored:?}");
        assert!(!shown.contains("secret"), "{shown}");
    }

    #[test]
    fn kind15_file_message_round_trips_and_redacts_secrets() {
        let (a, b) = (Keys::generate(), Keys::generate());
        let h1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let h2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let khex = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
        let nhex = "0102030405060708090a0b0c";
        let url = format!(
            "http://{}/{h1}",
            ungov_proto::OnionV3Addr::from_public_key([4; 32])
        );
        let att = DmFileAttachment {
            url: url.parse().unwrap(),
            mime: "image/jpeg".into(),
            ciphertext_sha256: h1.into(),
            plaintext_sha256: h2.into(),
            key_hex: khex.into(),
            nonce_hex: nhex.into(),
            size: Some(1234),
            dim: Some((320, 240)),
            fallbacks: Vec::new(),
        };
        let r = file_rumor(&a.public_key(), &b.public_key(), &att, NOW).unwrap();
        let w = wrap0(&a, &r, &b.public_key());
        let opened = open(&b, &w, NOW).unwrap();
        assert!(matches!(opened.body, OpenedBody::File(_)));

        let (_d, mut s, bob) = vault(&b);
        assert!(matches!(
            deliver(&mut s, &w).unwrap(),
            Ingested::Message { .. }
        ));
        let msgs = s.dm_messages(bob, &a.public_key()).unwrap();
        assert_eq!(msgs.len(), 1);
        assert!(msgs[0].content.is_empty());
        let media = msgs[0].media.as_ref().unwrap();
        assert_eq!(media.ciphertext_sha256, h1);
        assert_eq!(media.plaintext_sha256, h2);
        assert_eq!(media.dim, Some((320, 240)));

        let shown = format!("{opened:?}{msgs:?}");
        assert!(!shown.contains(khex), "{shown}");
        assert!(!shown.contains(nhex), "{shown}");

        let secret = s.dm_media_row(bob, &msgs[0].rumor_id).unwrap().unwrap();
        assert_eq!(crate::media::crypto::hex_encode(&secret.key[..]), khex);
        assert_eq!(crate::media::crypto::hex_encode(&secret.nonce), nhex);
    }

    #[test]
    fn relay_wraps_count_only_on_their_identitys_inbox() {
        let (a, b, c) = (Keys::generate(), Keys::generate(), Keys::generate());
        let (_d, mut s, bob) = vault(&b);
        let carol = s.identity_add(&c, None, NOW).unwrap().id;
        let (r1, r2) = (
            s.relay_row(&onion(1)).unwrap().id,
            s.relay_row(&onion(2)).unwrap().id,
        );
        let r = rumor(&a.public_key(), &b.public_key(), "hi", NOW).unwrap();
        let w = wrap0(&a, &r, &b.public_key());
        let seen = |s: &Store| -> i64 {
            s.conn
                .query_row("SELECT count(*) FROM dm_wrap", [], |r| r.get(0))
                .unwrap()
        };
        // On a Feed or Oneshot connection, or on carol's inbox connection (INV-6): ignored.
        assert!(matches!(
            ingest(&mut s, &w.as_json(), Some(1), NOW).unwrap(),
            Ingested::Unsupported
        ));
        assert!(matches!(
            crate::ingest::ingest_inbox(&mut s, &w.as_json(), carol, r1, 0, NOW).unwrap(),
            Ingested::Unsupported
        ));
        assert_eq!((seen(&s), messages(&s)), (0, 0));
        // Anything but a wrap on an inbox connection is not stored either.
        let note = EventBuilder::new(Kind::TextNote, "x").finalize(&a).unwrap();
        assert!(matches!(
            crate::ingest::ingest_inbox(&mut s, &note.as_json(), bob, r1, 0, NOW).unwrap(),
            Ingested::Unsupported
        ));
        assert!(s.event(&note.id).unwrap().is_none());
        // Below the wrap PoW floor (P-10): not opened, not remembered.
        assert!(matches!(
            crate::ingest::ingest_inbox(&mut s, &w.as_json(), bob, r1, 64, NOW).unwrap(),
            Ingested::Unsupported
        ));
        assert_eq!((seen(&s), messages(&s)), (0, 0));
        // On bob's own inbox connection: opened, and remembered for negentropy.
        assert!(matches!(
            crate::ingest::ingest_inbox(&mut s, &w.as_json(), bob, r1, 0, NOW).unwrap(),
            Ingested::Message { .. }
        ));
        let item = vec![(w.created_at.as_secs(), w.id.to_bytes())];
        assert_eq!(s.dm_wrap_items(bob, r1).unwrap(), item);
        assert!(s.dm_wrap_items(carol, r1).unwrap().is_empty());
        // Offered only to the relay that served it; a local copy is offered nowhere.
        assert!(s.dm_wrap_items(bob, r2).unwrap().is_empty());
        let mine = rumor(&b.public_key(), &a.public_key(), "mine", NOW).unwrap();
        deliver(&mut s, &wrap0(&b, &mine, &b.public_key())).unwrap();
        assert_eq!(s.dm_wrap_items(bob, r1).unwrap(), item);
        // Served again by relay 2 (a duplicate): now offered there too.
        crate::ingest::ingest_inbox(&mut s, &w.as_json(), bob, r2, 0, NOW).unwrap();
        assert_eq!(s.dm_wrap_items(bob, r2).unwrap(), item);
    }

    fn onion(n: u8) -> OnionUrl {
        format!(
            "ws://{}",
            ungov_proto::OnionV3Addr::from_public_key([n; 32])
        )
        .parse()
        .unwrap()
    }

    fn inbox_list(keys: &Keys, urls: &[OnionUrl]) -> Event {
        EventBuilder::new(Kind::InboxRelays, "")
            .tags(
                urls.iter()
                    .map(|u| Tag::parse(["relay", &u.to_string()]).unwrap()),
            )
            .custom_created_at(Timestamp::from_secs(NOW))
            .finalize(keys)
            .unwrap()
    }

    /// Guide 11.2 steps 1-6: B's wrap goes to B's inbox relays, our copy to ours, both on the
    /// Oneshot class; our copy is stored at once as `sent`.
    #[test]
    fn send_queues_each_wrap_for_its_own_inboxes() {
        let (a, b) = (Keys::generate(), Keys::generate());
        let (_d, mut s, me) = vault(&a);
        s.relay_add(me, &onion(1), true, true, true).unwrap();
        s.relay_add(me, &onion(2), true, true, false).unwrap();

        let refused = prepare(&s, me, &b.public_key(), "hi", 0, NOW);
        assert!(matches!(refused, Err(Error::Invalid(_))), "no 10050 yet");
        deliver(&mut s, &inbox_list(&b, &[onion(3), onion(4)])).unwrap();

        let pending = prepare(&s, me, &b.public_key(), "hi B", 0, NOW).unwrap();
        let id = finish(
            &mut s,
            pending.mine().unwrap(),
            Preset::Fast,
            NOW * 1000,
            &mut rng(),
        )
        .unwrap();
        let mine = s.dm_messages(me, &b.public_key()).unwrap();
        assert_eq!((mine[0].rumor_id, mine[0].state.as_str()), (id, "sent"));

        let mut queued = |url: OnionUrl| {
            let relay = s.relay_row(&url).unwrap();
            assert!(
                s.outbox_pending(me, "identity", relay.id)
                    .unwrap()
                    .is_empty()
            );
            s.outbox_pending(me, "oneshot", relay.id)
                .unwrap()
                .iter()
                .map(|r| {
                    let w = Event::from_json(&r.event_raw).unwrap();
                    assert_eq!(w.kind, Kind::GiftWrap);
                    assert!(r.not_before <= NOW * 1000 + 500, "Fast private delay");
                    w.tags.public_keys().next().unwrap()
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(queued(onion(3)), [b.public_key()]);
        assert_eq!(queued(onion(4)), [b.public_key()]);
        assert_eq!(
            queued(onion(1)),
            [a.public_key()],
            "our inbox gets our copy"
        );
        assert!(queued(onion(2)).is_empty(), "not an inbox");
    }

    /// "Queued / sent to n relays" (rule 12.3) counts only the peer's copy.
    #[test]
    fn delivery_follows_the_peers_wrap() {
        let (a, b) = (Keys::generate(), Keys::generate());
        let (_d, mut s, me) = vault(&a);
        s.relay_add(me, &onion(1), true, true, true).unwrap();
        deliver(&mut s, &inbox_list(&b, &[onion(3), onion(4)])).unwrap();
        let pending = prepare(&s, me, &b.public_key(), "hi B", 0, NOW).unwrap();
        let id = finish(
            &mut s,
            pending.mine().unwrap(),
            Preset::Fast,
            NOW * 1000,
            &mut rng(),
        )
        .unwrap();
        use crate::store::Delivery;
        let d = |s: &Store| s.dm_delivery(me, &id).unwrap().unwrap();
        assert_eq!(
            d(&s),
            Delivery {
                queued: 2,
                sent: 0,
                failed: 0
            }
        );

        let at = |s: &mut Store, n| s.relay_row(&onion(n)).unwrap().id;
        let relay = at(&mut s, 3);
        let row = s.outbox_pending(me, "oneshot", relay).unwrap()[0].id;
        s.outbox_update(row, "sent", None, None, None).unwrap();
        let relay = at(&mut s, 4);
        let row = s.outbox_pending(me, "oneshot", relay).unwrap()[0].id;
        s.outbox_update(row, "failed", None, None, Some("blocked: x"))
            .unwrap();
        assert_eq!(
            d(&s),
            Delivery {
                queued: 0,
                sent: 1,
                failed: 1
            }
        );

        // Our own copy, delivered to our inbox, does not count.
        let relay = at(&mut s, 1);
        let row = s.outbox_pending(me, "oneshot", relay).unwrap()[0].id;
        s.outbox_update(row, "sent", None, None, None).unwrap();
        assert_eq!(
            d(&s),
            Delivery {
                queued: 0,
                sent: 1,
                failed: 1
            }
        );

        let (msgs, _) = conversation(&s, me, &b.public_key()).unwrap();
        assert_eq!(msgs[0].delivery, Some(d(&s)));
        // Received messages and unknown IDs have none.
        assert_eq!(
            s.dm_delivery(me, &EventId::from_byte_array([0; 32]))
                .unwrap(),
            None
        );
    }

    #[test]
    fn conversations_are_per_identity_newest_first() {
        let (a, b, c) = (Keys::generate(), Keys::generate(), Keys::generate());
        let (_d, mut s, me) = vault(&a);
        let other = s.identity_create(None, NOW).unwrap();
        let send = |s: &mut Store, from: &Keys, to: &PublicKey, at: u64| {
            let r = EventBuilder::new(Kind::PrivateDirectMessage, "hi")
                .tag(Tag::public_key(*to))
                .custom_created_at(Timestamp::from_secs(at))
                .finalize_unsigned(from.public_key());
            deliver(s, &wrap0(from, &r, to)).unwrap();
        };
        send(&mut s, &b, &a.public_key(), NOW - 50);
        send(&mut s, &c, &a.public_key(), NOW - 10);
        send(&mut s, &b, &a.public_key(), NOW - 40);
        send(&mut s, &c, &other.pubkey, NOW);
        let (list, more) = conversations(&s, me).unwrap();
        assert!(!more);
        assert_eq!(
            list,
            [(c.public_key(), NOW - 10), (b.public_key(), NOW - 40)]
        );
        let (list, _) = conversations(&s, other.id).unwrap();
        assert_eq!(list, [(c.public_key(), NOW)], "the other identity's only");
        assert!(matches!(conversations(&s, 999), Err(Error::NoSuchIdentity)));
    }

    #[test]
    fn a_long_inbox_list_is_capped() {
        let (a, b) = (Keys::generate(), Keys::generate());
        let (_d, mut s, me) = vault(&a);
        let many: Vec<OnionUrl> = (10..30).map(onion).collect();
        deliver(&mut s, &inbox_list(&b, &many)).unwrap();
        let pending = prepare(&s, me, &b.public_key(), "hi", 0, NOW).unwrap();
        finish(
            &mut s,
            pending.mine().unwrap(),
            Preset::Fast,
            NOW * 1000,
            &mut rng(),
        )
        .unwrap();
        let rows: i64 = s
            .conn
            .query_row("SELECT count(*) FROM outbox", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, MAX_INBOXES as i64);
    }

    #[test]
    fn no_message_to_our_own_other_identity() {
        let a = Keys::generate();
        let (_d, mut s, me) = vault(&a);
        let other = s.identity_create(None, NOW).unwrap();
        deliver(&mut s, &inbox_list(&a, &[onion(1)])).unwrap();
        assert!(matches!(
            prepare(&s, me, &other.pubkey, "hi", 0, NOW),
            Err(Error::LinksIdentities)
        ));
    }

    #[test]
    fn conversation_keeps_the_newest_within_budget() {
        let (a, b) = (Keys::generate(), Keys::generate());
        let (_d, mut s, me) = vault(&b);
        // Others may send more than we would (up to the NIP-44 limit).
        let big = "x".repeat(20_000);
        for i in 0..10 {
            let r = EventBuilder::new(Kind::PrivateDirectMessage, format!("{i}{big}"))
                .tag(Tag::public_key(b.public_key()))
                .custom_created_at(Timestamp::from_secs(NOW + i))
                .finalize_unsigned(a.public_key());
            deliver(&mut s, &wrap0(&a, &r, &b.public_key())).unwrap();
        }
        let (msgs, more) = conversation(&s, me, &a.public_key()).unwrap();
        assert!(more);
        assert_eq!(msgs.len(), 8, "128 KiB of 16 KiB texts");
        assert!(
            msgs.iter()
                .all(|m| m.truncated && m.content.len() == MAX_TEXT)
        );
        assert!(msgs.last().unwrap().content.starts_with('9'), "newest last");
    }

    #[test]
    fn nip04_dms_are_rejected() {
        let (a, b) = (Keys::generate(), Keys::generate());
        let (_d, mut s, _) = vault(&b);
        let dm = EventBuilder::new(Kind::EncryptedDirectMessage, "x")
            .tag(Tag::public_key(b.public_key()))
            .custom_created_at(Timestamp::from_secs(NOW))
            .finalize(&a)
            .unwrap();
        assert!(matches!(
            deliver(&mut s, &dm),
            Err(Error::Rejected(Rejected::KindNotAllowed(4)))
        ));
    }

    #[test]
    fn inbox_relays_are_onion_only() {
        let a = Keys::generate();
        let (_d, mut s, _) = vault(&Keys::generate());
        let onion = format!(
            "ws://{}",
            ungov_proto::OnionV3Addr::from_public_key([7; 32])
        );
        let list = EventBuilder::new(Kind::InboxRelays, "")
            .tags([
                Tag::parse(["relay", "wss://relay.example.com"]).unwrap(),
                Tag::parse(["relay", &onion]).unwrap(),
            ])
            .custom_created_at(Timestamp::from_secs(NOW))
            .finalize(&a)
            .unwrap();
        assert!(matches!(
            deliver(&mut s, &list).unwrap(),
            Ingested::Stored(_)
        ));
        let got: Vec<String> = s
            .inbox_relays(&a.public_key())
            .unwrap()
            .iter()
            .map(|u| u.to_string())
            .collect();
        assert_eq!(got, [onion]);
    }
}
