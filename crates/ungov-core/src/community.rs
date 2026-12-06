//! Public, client-moderated communities (guide 11.4, NIP-72 + NIP-22 + NIP-56).
//!
//! Communities are public: every event travels on the Identity class and is stored locally
//! once verified. Moderation is strictly a local client-side view over stored events — never
//! deletion.

use std::collections::{BTreeSet, HashSet};
use std::str::FromStr;

use nostr::event::{Event, EventId, Kind, Tag};
use nostr::key::PublicKey;
use nostr::nips::nip01::Coordinate;
use nostr::nips::nip19::{FromBech32, Nip19Coordinate, ToBech32};
use nostr::types::RelayUrl;
use rusqlite::{OptionalExtension, Transaction, params, params_from_iter};
use ungov_proto::OnionUrl;
use ungov_proto::media::MAX_NOTE_ATTACHMENTS;

use crate::Error;
use crate::ingest::LOCAL_MIN_POW;
use crate::media::{MediaAttachment, UploadRef};
use crate::social::{self, Author, MAX_NOTE, MAX_PAGE, MAX_THREAD, RESPONSE_TEXT};
use crate::store::{self, Store};
use crate::sync::Draft;

/// NIP-72 community definition (addressable, `30000..40000`).
pub const KIND_COMMUNITY_DEF: Kind = Kind::Custom(34550);
/// NIP-72 moderator approval of a post in a community.
pub const KIND_COMMUNITY_APPROVAL: Kind = Kind::Custom(4550);
/// NIP-22 comment (community top-level posts and nested replies).
pub const KIND_COMMENT: Kind = Kind::Comment;
/// NIP-56 report (moderator hide signal).
pub const KIND_REPORT: Kind = Kind::Reporting;

/// Limits for communities we create.
pub const MAX_COMMUNITY_D: usize = 64;
pub const MAX_COMMUNITY_NAME: usize = 64;
pub const MAX_COMMUNITY_DESC: usize = 1024;
pub const MAX_COMMUNITY_MODS: usize = 50;
pub const MAX_COMMUNITY_RELAYS: usize = 5;
pub const MAX_REPORT_NOTE: usize = 1024;

/// Bounds applied on ingest so a crafted foreign event cannot fan out database rows.
const MAX_COMMUNITY_D_INGEST: usize = 128;
const MAX_COMMUNITY_MODS_INGEST: usize = 100;
const MAX_COMMUNITY_RELAYS_INGEST: usize = 10;
const MAX_COMMUNITY_RELAY_LEN: usize = 256;
const MAX_APPROVAL_TARGETS: usize = 16;
const MAX_REPORT_TARGETS: usize = 16;
const MAX_REPORT_REASON: usize = 32;
/// Serialized-JSON byte budget for `posts()` and `thread()` so IPC responses stay well under
/// `MAX_LINE` (1 MiB) even with worst-case JSON escaping (`\u00xx`) and fixed field overhead.
const RESPONSE_JSON_BUDGET: usize = 512 * 1024;
const POST_JSON_OVERHEAD: usize = 768;

/// Cap for embedding the approved post JSON inside kind 4550 `.content` (well under the
/// relay's 65,536-byte `max_event_bytes` even after JSON escaping).
const MAX_APPROVAL_CONTENT: usize = 48 * 1024;

/// Maximum reply nesting depth walked in [`thread`].
pub const MAX_DEPTH: u32 = 64;

/// Canonical community coordinate (`34550:<owner_hex>:<d>`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CommunityId {
    pub owner: PublicKey,
    pub d: String,
}

impl CommunityId {
    pub fn new(owner: PublicKey, d: impl Into<String>) -> Result<Self, Error> {
        let d = d.into();
        validate_d(&d, MAX_COMMUNITY_D)?;
        Ok(Self { owner, d })
    }

    /// Canonical NIP-01 addressable coordinate string `"34550:<64-hex>:<d>"`.
    pub fn coord(&self) -> String {
        format!("34550:{}:{}", self.owner.to_hex(), self.d)
    }

    /// Shareable NIP-19 `naddr1…` encoding with optional onion relay hints.
    pub fn to_naddr(&self, relays: &[OnionUrl]) -> Result<String, Error> {
        let coord = Coordinate::new(KIND_COMMUNITY_DEF, self.owner).identifier(self.d.clone());
        let urls: Vec<RelayUrl> = relays
            .iter()
            .filter_map(|u| RelayUrl::parse(&u.to_string()).ok())
            .collect();
        Nip19Coordinate::new(coord, urls)
            .to_bech32()
            .map_err(|_| Error::Invalid("cannot encode community address"))
    }

    /// Parse a canonical coordinate `"34550:<64-lowercase-hex>:<d>"`.
    pub fn parse_coord(s: &str) -> Option<Self> {
        parse_coord_with_limit(s, MAX_COMMUNITY_D_INGEST)
    }

    /// Parse either `"34550:<hex>:<d>"` or a NIP-19 `naddr1…` (returning any valid onion relay
    /// hints; clearnet hints are dropped per INV-1/P-7).
    pub fn parse_ref(s: &str) -> Result<(Self, Vec<OnionUrl>), Error> {
        let s = s.trim();
        if let Some(id) = Self::parse_coord(s) {
            return Ok((id, Vec::new()));
        }
        if let Ok(nc) = Nip19Coordinate::from_bech32(s)
            && nc.coordinate.kind == KIND_COMMUNITY_DEF
        {
            let d = nc.coordinate.identifier;
            if !valid_d_ingest(&d) {
                return Err(Error::Invalid("bad community identifier"));
            }
            let mut relays = Vec::new();
            for r in nc.relays {
                if let Ok(u) = r.as_str().trim_end_matches('/').parse::<OnionUrl>()
                    && !relays.contains(&u)
                {
                    relays.push(u);
                    if relays.len() == MAX_COMMUNITY_RELAYS_INGEST {
                        break;
                    }
                }
            }
            return Ok((
                Self {
                    owner: nc.coordinate.public_key,
                    d,
                },
                relays,
            ));
        }
        Err(Error::Invalid("expected a community coordinate or naddr"))
    }
}

/// Per-community client-side moderation view (guide 11.4).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ModerationView {
    /// Everything minus posts reported (kind 1984) by a trusted moderator and reader's mutes.
    #[default]
    AllExceptHidden,
    /// Only posts with a kind 4550 approval from a trusted moderator (minus reader's mutes).
    ApprovedOnly,
    /// No moderation filtering; only reader's mutes and PoW minimum.
    Everything,
}

impl ModerationView {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AllExceptHidden => "all_except_hidden",
            Self::ApprovedOnly => "approved_only",
            Self::Everything => "everything",
        }
    }
}

impl FromStr for ModerationView {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "all_except_hidden" => Ok(Self::AllExceptHidden),
            "approved_only" => Ok(Self::ApprovedOnly),
            "everything" => Ok(Self::Everything),
            _ => Err(Error::Invalid(
                "moderation view must be all_except_hidden, approved_only, or everything",
            )),
        }
    }
}

/// Vote direction on a community post or reply (guide 11.4, NIP-25).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Vote {
    Up,
    Down,
    None,
}

impl Vote {
    fn as_i8(self) -> i8 {
        match self {
            Self::Up => 1,
            Self::Down => -1,
            Self::None => 0,
        }
    }

    fn content(self) -> Option<&'static str> {
        match self {
            Self::Up => Some("+"),
            Self::Down => Some("-"),
            Self::None => None,
        }
    }
}

/// NIP-56 report type string (3rd entry on the reported `e` tag).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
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

impl ReportReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Nudity => "nudity",
            Self::Malware => "malware",
            Self::Profanity => "profanity",
            Self::Illegal => "illegal",
            Self::Spam => "spam",
            Self::Impersonation => "impersonation",
            Self::Other => "other",
        }
    }
}

impl FromStr for ReportReason {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "nudity" => Ok(Self::Nudity),
            "malware" => Ok(Self::Malware),
            "profanity" => Ok(Self::Profanity),
            "illegal" => Ok(Self::Illegal),
            "spam" => Ok(Self::Spam),
            "impersonation" => Ok(Self::Impersonation),
            "other" => Ok(Self::Other),
            _ => Err(Error::Invalid("unknown NIP-56 report reason")),
        }
    }
}

/// Summary of a known or tracked community for one identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommunitySummary {
    pub id: CommunityId,
    pub name: String,
    pub description: String,
    pub relays: Vec<OnionUrl>,
    /// Moderators declared by the owner's latest kind-34550 definition.
    pub definition_moderators: Vec<PublicKey>,
    /// Effective local trusted moderators: `(definition ∪ added) \ removed`.
    pub trusted_moderators: Vec<PublicKey>,
    pub view: ModerationView,
    pub joined: bool,
    pub updated_at: u64,
}

/// A community post or nested reply, enriched with local vote tallies and moderation flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostView {
    pub id: EventId,
    pub community: CommunityId,
    pub author: Author,
    pub created_at: u64,
    pub content: String,
    pub truncated: bool,
    pub parent_id: Option<EventId>,
    pub depth: u32,
    /// Net vote score (`+1`/`-1`) from authors this identity follows (and itself).
    pub score_followed: i64,
    /// Net vote score (`+1`/`-1`) from all non-muted authors meeting the local PoW floor.
    pub score_total: i64,
    pub upvotes_total: u32,
    pub downvotes_total: u32,
    /// This identity's current vote: `Some(1)`, `Some(-1)`, or `None`.
    pub my_vote: Option<i8>,
    pub replies_total: u32,
    /// Approved (kind 4550) by at least one effective trusted moderator.
    pub approved: bool,
    /// Reported (kind 1984) by at least one effective trusted moderator.
    pub reported: bool,
    /// Validated public onion media attachments from `event_media`.
    pub media: Vec<MediaAttachment>,
    /// Optional NIP-36 `content-warning` tag (untrusted text, truncated): its images never
    /// load without a click.
    pub content_warning: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommunityPage {
    pub posts: Vec<PostView>,
    /// Per-post opaque ranked cursor matching `posts` 1:1 for IPC JSON-budget paging.
    pub cursors: Vec<String>,
    pub next: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommunityThread {
    pub community: CommunityId,
    pub root: EventId,
    pub posts: Vec<PostView>,
    pub more: bool,
}

fn tag(parts: &[&str]) -> Tag {
    Tag::parse(parts.iter().copied()).expect("non-empty tag")
}

fn validate_d(d: &str, max_len: usize) -> Result<(), Error> {
    if d.is_empty()
        || d.len() > max_len
        || d.chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == ':')
    {
        return Err(Error::Invalid(
            "community id must be 1 to 64 non-whitespace characters without ':'",
        ));
    }
    Ok(())
}

fn valid_d_ingest(d: &str) -> bool {
    !d.is_empty() && d.len() <= MAX_COMMUNITY_D_INGEST && !d.contains('\0')
}

fn parse_coord_with_limit(s: &str, max_d: usize) -> Option<CommunityId> {
    let mut parts = s.splitn(3, ':');
    let kind = parts.next()?;
    let hex = parts.next()?;
    let d = parts.next()?;
    if kind != "34550"
        || hex.len() != 64
        || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        || d.is_empty()
        || d.len() > max_d
        || d.contains('\0')
    {
        return None;
    }
    let owner = PublicKey::from_hex(hex).ok()?;
    Some(CommunityId {
        owner,
        d: d.to_owned(),
    })
}

fn first_tag_value<'a>(event: &'a Event, name: &str) -> Option<&'a str> {
    event
        .tags
        .iter()
        .find(|t| t.kind() == name)
        .and_then(|t| t.content())
}

fn cut_chars(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// Upper bound on the byte length of `s` when JSON-escaped (`\u00xx` for ASCII controls,
/// `\"` / `\\` for quote and backslash).
fn json_escaped_len(s: &str) -> usize {
    let mut n = s.len();
    for b in s.bytes() {
        if b < 0x20 {
            n += 5;
        } else if b == b'"' || b == b'\\' {
            n += 1;
        }
    }
    n
}

/// Refuse to point one of this vault's identities at another (INV-6, P-11).
pub(crate) fn not_linking(store: &Store, me: &PublicKey, other: &PublicKey) -> Result<(), Error> {
    if other != me && store.identity_by_pubkey(other)?.is_some() {
        return Err(Error::LinksIdentities);
    }
    Ok(())
}

// ── Ingest derivation (called only from ingest::derive inside its transaction) ──

/// Derive `community_def` and `community_def_mod` from a verified kind-34550 event.
pub(crate) fn derive_definition(tx: &Transaction, rowid: i64, event: &Event) -> Result<(), Error> {
    let Some(d) = event.tags.identifier().filter(|d| valid_d_ingest(d)) else {
        return Ok(());
    };
    let coord = format!("34550:{}:{d}", event.pubkey.to_hex());
    let name = first_tag_value(event, "name")
        .filter(|n| !n.trim().is_empty())
        .unwrap_or(&d);
    let name = cut_chars(name, MAX_COMMUNITY_NAME);
    let description = first_tag_value(event, "description")
        .map(|s| cut_chars(s, MAX_COMMUNITY_DESC))
        .unwrap_or_default();
    // Preferred relays: onion-only, bounded URL length, deduplicated, capped (INV-1, INV-4,
    // INV-5, P-7). `image` ignored.
    let mut relays = Vec::new();
    for t in event.tags.iter() {
        if let [k, url, ..] = t.as_slice()
            && k == "relay"
            && let Ok(u) = url.trim_end_matches('/').parse::<OnionUrl>()
        {
            let s = u.to_string();
            if s.len() <= MAX_COMMUNITY_RELAY_LEN && !relays.contains(&s) {
                relays.push(s);
                if relays.len() == MAX_COMMUNITY_RELAYS_INGEST {
                    break;
                }
            }
        }
    }
    tx.execute(
        "INSERT OR REPLACE INTO community_def
           (community, event_rowid, owner, d_tag, name, description, relays, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        params![
            coord,
            rowid,
            event.pubkey.as_bytes().as_slice(),
            d,
            name,
            description,
            relays.join("\n"),
            event.created_at.as_secs() as i64,
        ],
    )?;
    let mut seen_mods = BTreeSet::new();
    let mut mod_stmt = tx.prepare_cached(
        "INSERT OR IGNORE INTO community_def_mod (event_rowid, community, pubkey)
         VALUES (?, ?, ?)",
    )?;
    for t in event.tags.iter() {
        // NIP-72: ["p", "<hex-pubkey>", "<optional-relay>", "moderator"]
        if let [p, hex, _, role, ..] = t.as_slice()
            && p == "p"
            && role == "moderator"
            && hex.len() == 64
            && let Ok(pk) = PublicKey::from_hex(hex)
            && seen_mods.insert(pk)
        {
            mod_stmt.execute(params![rowid, coord, pk.as_bytes().as_slice()])?;
            if seen_mods.len() == MAX_COMMUNITY_MODS_INGEST {
                break;
            }
        }
    }
    Ok(())
}

/// Derive `community_post` from a verified kind-1111 NIP-22 event. Returns the parent ID if
/// this is a reply, so `ingest` recounts direct replies.
pub(crate) fn derive_post(
    tx: &Transaction,
    rowid: i64,
    event: &Event,
) -> Result<Option<EventId>, Error> {
    // Uppercase A and K must scope to a kind-34550 community definition.
    if first_tag_value(event, "K") != Some("34550") {
        return Ok(None);
    }
    let Some(comm) = first_tag_value(event, "A").and_then(CommunityId::parse_coord) else {
        return Ok(None);
    };
    let coord = comm.coord();
    let lower_k = first_tag_value(event, "k");
    let lower_a = first_tag_value(event, "a").and_then(CommunityId::parse_coord);
    let lower_e = first_tag_value(event, "e").and_then(|s| EventId::from_hex(s).ok());

    let parent_id = match lower_k {
        // Top-level community post: lowercase `a` points to the same community.
        // Per NIP-22, addressable roots may also carry an optional `e` tag for the 34550 event ID.
        Some("34550") if lower_a.as_ref() == Some(&comm) => None,
        // Nested reply: lowercase `e` points to the parent kind-1111 post/reply.
        Some("1111") => match lower_e {
            Some(pid) if pid != event.id => Some(pid),
            _ => return Ok(None),
        },
        _ => return Ok(None),
    };
    tx.execute(
        "INSERT INTO community_post (event_rowid, community, parent_id) VALUES (?, ?, ?)",
        params![
            rowid,
            coord,
            parent_id.as_ref().map(|id| id.as_bytes().as_slice()),
        ],
    )?;
    Ok(parent_id)
}

/// Derive `community_approval` from a verified kind-4550 NIP-72 approval event.
/// Does not parse or trust `.content` (INV-5).
pub(crate) fn derive_approval(tx: &Transaction, rowid: i64, event: &Event) -> Result<(), Error> {
    let mut comms = Vec::new();
    let mut targets = Vec::new();
    for t in event.tags.iter() {
        match t.as_slice() {
            [k, v, ..] if k == "a" => {
                if let Some(c) = CommunityId::parse_coord(v) {
                    let s = c.coord();
                    if !comms.contains(&s) && comms.len() < MAX_APPROVAL_TARGETS {
                        comms.push(s);
                    }
                }
            }
            [k, v, ..] if k == "e" => {
                if let Ok(id) = EventId::from_hex(v)
                    && !targets.contains(&id)
                    && targets.len() < MAX_APPROVAL_TARGETS
                {
                    targets.push(id);
                }
            }
            _ => {}
        }
    }
    if comms.is_empty() || targets.is_empty() {
        return Ok(());
    }
    let mut stmt = tx.prepare_cached(
        "INSERT OR IGNORE INTO community_approval (event_rowid, community, target_id, moderator)
         VALUES (?, ?, ?, ?)",
    )?;
    let moderator = event.pubkey.as_bytes().as_slice();
    for c in &comms {
        for target in &targets {
            stmt.execute(params![rowid, c, target.as_bytes().as_slice(), moderator])?;
        }
    }
    Ok(())
}

/// Derive `community_report` from a verified kind-1984 NIP-56 report event.
pub(crate) fn derive_report(tx: &Transaction, rowid: i64, event: &Event) -> Result<(), Error> {
    let mut seen = BTreeSet::new();
    let mut stmt = tx.prepare_cached(
        "INSERT OR IGNORE INTO community_report (event_rowid, target_id, reporter, reason)
         VALUES (?, ?, ?, ?)",
    )?;
    let reporter = event.pubkey.as_bytes().as_slice();
    for t in event.tags.iter() {
        if let [k, v, rest @ ..] = t.as_slice()
            && k == "e"
            && let Ok(id) = EventId::from_hex(v)
            && seen.insert(id)
        {
            let reason = rest
                .first()
                .map(|s| cut_chars(s.trim(), MAX_REPORT_REASON))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "other".into());
            stmt.execute(params![rowid, id.as_bytes().as_slice(), reporter, reason])?;
            if seen.len() == MAX_REPORT_TARGETS {
                break;
            }
        }
    }
    Ok(())
}

// ── Draft builders ──────────────────────────────────────────────────────────────

/// Kind 34550 community definition (NIP-72). Includes the creator as a moderator by default
/// alongside any additional `moderators`. Onion relays only (INV-1, P-7).
pub(crate) fn definition_draft(
    store: &Store,
    identity: i64,
    d: &str,
    name: &str,
    description: &str,
    moderators: &[PublicKey],
    relays: &[OnionUrl],
) -> Result<(CommunityId, Draft), Error> {
    let d = d.trim();
    validate_d(d, MAX_COMMUNITY_D)?;
    let name = name.trim();
    if name.is_empty() || name.chars().count() > MAX_COMMUNITY_NAME {
        return Err(Error::Invalid("community name must be 1 to 64 characters"));
    }
    if description.chars().count() > MAX_COMMUNITY_DESC {
        return Err(Error::Invalid(
            "community description is at most 1024 characters",
        ));
    }
    let me = store.identity_pubkey(identity)?;
    let mut mods = vec![me];
    for &pk in moderators {
        not_linking(store, &me, &pk)?;
        if !mods.contains(&pk) {
            mods.push(pk);
        }
    }
    if mods.len() > MAX_COMMUNITY_MODS {
        return Err(Error::Invalid("too many moderators (at most 50)"));
    }
    let mut clean_relays = Vec::new();
    for r in relays {
        if r.to_string().len() > MAX_COMMUNITY_RELAY_LEN {
            return Err(Error::Invalid("preferred relay URL is too long"));
        }
        if !clean_relays.contains(r) {
            clean_relays.push(r.clone());
        }
    }
    if clean_relays.len() > MAX_COMMUNITY_RELAYS {
        return Err(Error::Invalid("too many preferred relays (at most 5)"));
    }

    let mut tags = vec![tag(&["d", d]), tag(&["name", name])];
    if !description.is_empty() {
        tags.push(tag(&["description", description]));
    }
    for pk in &mods {
        tags.push(tag(&["p", &pk.to_hex(), "", "moderator"]));
    }
    for r in &clean_relays {
        tags.push(tag(&["relay", &r.to_string()]));
    }
    let id = CommunityId {
        owner: me,
        d: d.to_owned(),
    };
    Ok((
        id,
        Draft {
            kind: KIND_COMMUNITY_DEF,
            content: String::new(),
            tags,
        },
    ))
}

/// Kind 1111 community post or nested reply with optional NIP-92 `imeta` attachments (`<= 4`).
pub(crate) fn post_draft_with_media(
    store: &Store,
    identity: i64,
    community: &CommunityId,
    text: &str,
    reply_to: Option<&EventId>,
    attachments: &[UploadRef],
) -> Result<Draft, Error> {
    if attachments.len() > MAX_NOTE_ATTACHMENTS {
        return Err(Error::Invalid("too many image attachments"));
    }
    if attachments.is_empty() && (text.trim().is_empty() || text.len() > MAX_NOTE) {
        return Err(Error::Invalid("post text is empty or too long"));
    }
    let me = store.identity_pubkey(identity)?;
    not_linking(store, &me, &community.owner)?;
    let mut imetas = Vec::with_capacity(attachments.len());
    for uref in attachments {
        imetas.push(social::resolve_upload_imeta(store, identity, uref)?);
    }
    let content = social::append_attachment_urls(text, &imetas)?;
    let coord = community.coord();
    let owner_hex = community.owner.to_hex();
    let mut tags = match reply_to {
        None => vec![
            tag(&["A", &coord]),
            tag(&["a", &coord]),
            tag(&["P", &owner_hex]),
            tag(&["p", &owner_hex]),
            tag(&["K", "34550"]),
            tag(&["k", "34550"]),
        ],
        Some(parent_id) => {
            let parent = store.event(parent_id)?.ok_or(Error::NoSuchEvent)?;
            let parent_comm = post_community(store, parent_id)?;
            if parent_comm.as_deref() != Some(coord.as_str()) {
                return Err(Error::Invalid(
                    "parent post does not belong to this community",
                ));
            }
            not_linking(store, &me, &parent.pubkey)?;
            let parent_pk = parent.pubkey.to_hex();
            vec![
                tag(&["A", &coord]),
                tag(&["P", &owner_hex]),
                tag(&["K", "34550"]),
                tag(&["e", &parent.id.to_hex(), "", &parent_pk]),
                tag(&["p", &parent_pk]),
                tag(&["k", "1111"]),
            ]
        }
    };
    for im in &imetas {
        tags.push(im.to_tag());
    }
    Ok(Draft {
        kind: KIND_COMMENT,
        content,
        tags,
    })
}

/// Drafts to set `identity`'s vote on `target` (`Up`, `Down`, or `None` to withdraw).
/// Returns 0 drafts if unchanged, a NIP-09 deletion of prior votes if replacing/withdrawing,
/// and a new kind-7 reaction when voting `Up` or `Down`.
pub(crate) fn vote_drafts(
    store: &Store,
    identity: i64,
    target: &EventId,
    vote: Vote,
) -> Result<Vec<Draft>, Error> {
    let me = store.identity_pubkey(identity)?;
    let ev = store.event(target)?.ok_or(Error::NoSuchEvent)?;
    not_linking(store, &me, &ev.pubkey)?;
    // INV-6: also refuse voting on a third-party post belonging to a sibling identity's community.
    if let Some(coord) = post_community(store, target)?
        && let Some(comm) = CommunityId::parse_coord(&coord)
    {
        not_linking(store, &me, &comm.owner)?;
    }

    let mut stmt = store.conn.prepare_cached(
        "SELECT e.id, r.vote FROM reaction r JOIN event e ON e.rowid = r.event_rowid
          WHERE r.target = ?1 AND r.vote != 0 AND e.pubkey = ?2
            AND e.id NOT IN (SELECT old_id FROM remined)
          ORDER BY e.created_at DESC, e.id ASC",
    )?;
    let existing: Vec<(EventId, i8)> = stmt
        .query_map(
            params![target.as_bytes().as_slice(), me.as_bytes().as_slice()],
            |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?)),
        )?
        .map(|row| {
            let (id, v) = row?;
            Ok((
                EventId::from_slice(&id).map_err(|_| Error::BadDatabase)?,
                v as i8,
            ))
        })
        .collect::<Result<_, Error>>()?;

    let current = existing.first().map_or(0i8, |(_, v)| *v);
    if current == vote.as_i8() && existing.len() <= 1 {
        return Ok(Vec::new());
    }

    let mut drafts = Vec::new();
    if !existing.is_empty() {
        // Expand every copy: a re-mined vote exists under two IDs on different relays (NIP-09).
        let mut to_delete = BTreeSet::new();
        for (id, _) in &existing {
            for copy in store.remined_group(id)? {
                to_delete.insert(copy);
            }
        }
        let mut del_tags: Vec<Tag> = to_delete
            .into_iter()
            .map(|id| tag(&["e", &id.to_hex()]))
            .collect();
        del_tags.push(tag(&["k", &Kind::Reaction.as_u16().to_string()]));
        drafts.push(Draft {
            kind: Kind::EventDeletion,
            content: String::new(),
            tags: del_tags,
        });
    }
    if let Some(content) = vote.content() {
        drafts.push(Draft {
            kind: Kind::Reaction,
            content: content.to_owned(),
            tags: vec![
                tag(&["e", &ev.id.to_hex()]),
                tag(&["p", &ev.pubkey.to_hex()]),
                tag(&["k", &ev.kind.as_u16().to_string()]),
            ],
        });
    }
    Ok(drafts)
}

/// Kind 4550 moderator approval for a post/reply inside `community` (NIP-72).
pub(crate) fn approve_draft(
    store: &Store,
    identity: i64,
    community: &CommunityId,
    post_id: &EventId,
) -> Result<Draft, Error> {
    let me = store.identity_pubkey(identity)?;
    not_linking(store, &me, &community.owner)?;
    let coord = community.coord();
    let post = store.event(post_id)?.ok_or(Error::NoSuchEvent)?;
    if post_community(store, post_id)?.as_deref() != Some(coord.as_str()) {
        return Err(Error::Invalid("post does not belong to this community"));
    }
    not_linking(store, &me, &post.pubkey)?;
    // NIP-72 SHOULD include the JSON-encoded approved event when it fits safely under relay caps.
    let raw = post.as_json();
    let content = if raw.len() <= MAX_APPROVAL_CONTENT {
        raw
    } else {
        String::new()
    };
    Ok(Draft {
        kind: KIND_COMMUNITY_APPROVAL,
        content,
        tags: vec![
            tag(&["a", &coord]),
            tag(&["e", &post.id.to_hex()]),
            tag(&["p", &post.pubkey.to_hex()]),
            tag(&["k", &post.kind.as_u16().to_string()]),
        ],
    })
}

/// Kind 1984 NIP-56 report (moderator hide signal) for a post/reply inside `community`.
pub(crate) fn report_draft(
    store: &Store,
    identity: i64,
    community: &CommunityId,
    post_id: &EventId,
    reason: ReportReason,
    note: &str,
) -> Result<Draft, Error> {
    if note.len() > MAX_REPORT_NOTE {
        return Err(Error::Invalid("report note is too long"));
    }
    let me = store.identity_pubkey(identity)?;
    not_linking(store, &me, &community.owner)?;
    let coord = community.coord();
    let post = store.event(post_id)?.ok_or(Error::NoSuchEvent)?;
    if post_community(store, post_id)?.as_deref() != Some(coord.as_str()) {
        return Err(Error::Invalid("post does not belong to this community"));
    }
    not_linking(store, &me, &post.pubkey)?;
    Ok(Draft {
        kind: KIND_REPORT,
        content: note.to_owned(),
        tags: vec![
            tag(&["e", &post.id.to_hex(), reason.as_str()]),
            tag(&["p", &post.pubkey.to_hex()]),
            tag(&["a", &coord]),
        ],
    })
}

// ── Local views & ranking (never delete events) ─────────────────────────────────

fn post_community(store: &Store, id: &EventId) -> Result<Option<String>, Error> {
    Ok(store
        .conn
        .prepare_cached(
            "SELECT cp.community FROM community_post cp JOIN event e ON e.rowid = cp.event_rowid
              WHERE e.id = ?",
        )?
        .query_row([id.as_bytes().as_slice()], |r| r.get(0))
        .optional()?)
}

fn summary(
    store: &Store,
    identity: i64,
    me: &PublicKey,
    id: CommunityId,
) -> Result<CommunitySummary, Error> {
    let coord = id.coord();
    let def: Option<(String, String, String, i64)> = store
        .conn
        .prepare_cached(
            "SELECT name, description, relays, updated_at
               FROM community_def WHERE community = ?",
        )?
        .query_row([&coord], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })
        .optional()?;
    let (name, description, relays, updated_at) = match def {
        Some((n, desc, rel, at)) => (
            n,
            desc,
            rel.lines()
                .filter(|l| l.len() <= MAX_COMMUNITY_RELAY_LEN)
                .filter_map(|l| l.parse::<OnionUrl>().ok())
                .collect(),
            at.max(0) as u64,
        ),
        None => (id.d.clone(), String::new(), Vec::new(), 0),
    };
    let view = store
        .community_view_get(identity, &coord)?
        .parse::<ModerationView>()
        .unwrap_or_default();
    let joined = store.community_is_joined(identity, &coord)?;
    // INV-6: never reveal another identity of this vault in `definition_moderators`.
    let mut definition_moderators = Vec::new();
    for pk in store.community_def_mods(&coord)? {
        if &pk == me || store.identity_by_pubkey(&pk)?.is_none() {
            definition_moderators.push(pk);
        }
    }
    let trusted_moderators = store.community_trusted_mods(identity, &coord)?;
    Ok(CommunitySummary {
        id,
        name,
        description,
        relays,
        definition_moderators,
        trusted_moderators,
        view,
        joined,
        updated_at,
    })
}

/// Summary and moderator lists for one community as seen by `identity` (INV-6: refuses
/// communities owned by another identity of the same vault).
pub fn get(store: &Store, identity: i64, id: &CommunityId) -> Result<CommunitySummary, Error> {
    let me = store.identity_pubkey(identity)?;
    not_linking(store, &me, &id.owner)?;
    summary(store, identity, &me, id.clone())
}

/// All communities known to this vault for `identity` (stored definitions plus any tracked in
/// `community_sub`), excluding communities owned by other identities of this vault (INV-6).
pub fn list(store: &Store, identity: i64) -> Result<Vec<CommunitySummary>, Error> {
    let me = store.identity_pubkey(identity)?;
    let mut coords: BTreeSet<String> = BTreeSet::new();
    {
        let mut stmt = store.conn.prepare_cached(
            "SELECT community FROM community_def
              WHERE owner = ?1 OR owner NOT IN (SELECT pubkey FROM identity)
             UNION
             SELECT community FROM community_sub WHERE identity_id = ?2",
        )?;
        for row in stmt.query_map(params![me.as_bytes().as_slice(), identity], |r| {
            r.get::<_, String>(0)
        })? {
            coords.insert(row?);
        }
    }
    let mut out = Vec::with_capacity(coords.len());
    for coord in coords {
        let Some(id) = CommunityId::parse_coord(&coord) else {
            continue;
        };
        out.push(summary(store, identity, &me, id)?);
    }
    out.sort_by(|a, b| {
        b.joined
            .cmp(&a.joined)
            .then_with(|| b.updated_at.cmp(&a.updated_at))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.id.cmp(&b.id))
    });
    Ok(out)
}

struct VoteTally {
    score_followed: i64,
    score_total: i64,
    upvotes_total: u32,
    downvotes_total: u32,
    my_vote: Option<i8>,
}

fn vote_tally(
    store: &Store,
    identity: i64,
    me: &PublicKey,
    target: &EventId,
) -> Result<VoteTally, Error> {
    let mut stmt = store.conn.prepare_cached(
        "SELECT e.pubkey, r.vote, e.pow,
                (e.pubkey = ?2 OR e.pubkey IN (SELECT pubkey FROM follow WHERE identity_id = ?3))
           FROM reaction r
           JOIN event e ON e.rowid = r.event_rowid
          WHERE r.target = ?1 AND r.vote != 0
            AND (e.pubkey = ?2 OR e.pubkey NOT IN (SELECT pubkey FROM identity))
            AND e.pubkey NOT IN (SELECT pubkey FROM mute WHERE identity_id = ?3)
            AND e.id NOT IN (SELECT old_id FROM remined)
          ORDER BY e.pubkey ASC, e.created_at DESC, e.id ASC",
    )?;
    let rows = stmt.query_map(
        params![
            target.as_bytes().as_slice(),
            me.as_bytes().as_slice(),
            identity
        ],
        |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, bool>(3)?,
            ))
        },
    )?;
    let mut tally = VoteTally {
        score_followed: 0,
        score_total: 0,
        upvotes_total: 0,
        downvotes_total: 0,
        my_vote: None,
    };
    let me_bytes = me.as_bytes().as_slice();
    let mut last_pk: Option<Vec<u8>> = None;
    for row in rows {
        let (pk, vote, pow, is_followed) = row?;
        // Only each author's latest vote counts (ordered by created_at DESC, id ASC).
        if last_pk.as_deref() == Some(pk.as_slice()) {
            continue;
        }
        last_pk = Some(pk.clone());
        let vote = vote.clamp(-1, 1) as i8;
        if pk.as_slice() == me_bytes {
            tally.my_vote = Some(vote);
        }
        if is_followed {
            tally.score_followed += i64::from(vote);
        }
        if pow >= i64::from(LOCAL_MIN_POW) {
            tally.score_total += i64::from(vote);
            if vote > 0 {
                tally.upvotes_total += 1;
            } else if vote < 0 {
                tally.downvotes_total += 1;
            }
        }
    }
    Ok(tally)
}

fn mod_flags(
    store: &Store,
    coord: &str,
    post_id: &EventId,
    trusted: &HashSet<[u8; 32]>,
) -> Result<(bool, bool), Error> {
    if trusted.is_empty() {
        return Ok((false, false));
    }
    let mut approved = false;
    {
        let mut stmt = store.conn.prepare_cached(
            "SELECT moderator FROM community_approval
              WHERE community = ?1 AND target_id = ?2",
        )?;
        for row in stmt.query_map(params![coord, post_id.as_bytes().as_slice()], |r| {
            r.get::<_, Vec<u8>>(0)
        })? {
            if let Ok(k) = <[u8; 32]>::try_from(row?.as_slice())
                && trusted.contains(&k)
            {
                approved = true;
                break;
            }
        }
    }
    let mut reported = false;
    {
        let mut stmt = store
            .conn
            .prepare_cached("SELECT reporter FROM community_report WHERE target_id = ?1")?;
        for row in stmt.query_map([post_id.as_bytes().as_slice()], |r| r.get::<_, Vec<u8>>(0))? {
            if let Ok(k) = <[u8; 32]>::try_from(row?.as_slice())
                && trusted.contains(&k)
            {
                reported = true;
                break;
            }
        }
    }
    Ok((approved, reported))
}

struct ViewCtx<'a> {
    store: &'a Store,
    identity: i64,
    me: &'a PublicKey,
    community: &'a CommunityId,
    coord: &'a str,
    trusted: &'a HashSet<[u8; 32]>,
}

impl ViewCtx<'_> {
    fn post_view(
        &self,
        raw: &str,
        parent_id: Option<EventId>,
        depth: u32,
    ) -> Result<PostView, Error> {
        let e = Event::from_json(raw).map_err(|_| Error::BadDatabase)?;
        let tally = vote_tally(self.store, self.identity, self.me, &e.id)?;
        let (approved, reported) = mod_flags(self.store, self.coord, &e.id, self.trusted)?;
        let replies_total: i64 = self
            .store
            .conn
            .prepare_cached("SELECT reply_count FROM note_stat WHERE event_id = ?")?
            .query_row([e.id.as_bytes().as_slice()], |r| r.get(0))
            .optional()?
            .unwrap_or(0);
        let media = match store::rowid(&self.store.conn, &e.id)? {
            Some(rowid) => self.store.event_media_for_rowid(rowid, "attachment")?,
            None => Vec::new(),
        };
        let content_warning = e.tags.iter().find_map(|t| match t.as_slice() {
            [k, v, ..] if k == "content-warning" => {
                Some(v[..v.floor_char_boundary(crate::media::MAX_CONTENT_WARNING_BYTES)].to_owned())
            }
            [k] if k == "content-warning" => Some(String::new()),
            _ => None,
        });
        Ok(PostView {
            content_warning,
            id: e.id,
            community: self.community.clone(),
            author: social::author(self.store, &e.pubkey)?,
            created_at: e.created_at.as_secs(),
            truncated: e.content.len() > MAX_NOTE,
            content: e.content[..e.content.floor_char_boundary(MAX_NOTE)].to_owned(),
            parent_id,
            depth,
            score_followed: tally.score_followed,
            score_total: tally.score_total,
            upvotes_total: tally.upvotes_total,
            downvotes_total: tally.downvotes_total,
            my_vote: tally.my_vote,
            replies_total: replies_total.max(0) as u32,
            approved,
            reported,
            media,
        })
    }
}

/// Public only for the fuzz targets in `fuzz/`.
#[doc(hidden)]
pub fn parse_ranked_cursor(cursor: Option<&str>) -> Result<(i64, i64, i64, i64), Error> {
    let Some(c) = cursor else {
        return Ok((i64::MAX, i64::MAX, i64::MAX, i64::MAX));
    };
    let parts: Vec<&str> = c.split('.').collect();
    if parts.len() != 4 {
        return Err(Error::Invalid("bad cursor"));
    }
    let p = |i: usize| {
        parts[i]
            .parse::<i64>()
            .map_err(|_| Error::Invalid("bad cursor"))
    };
    Ok((p(0)?, p(1)?, p(2)?, p(3)?))
}

const _: () = assert!(LOCAL_MIN_POW == 16, "update TRUSTED_POW SQL constant");

/// Top-level posts in `community` filtered by `identity`'s active moderation view, ranked by
/// followed votes first, then PoW-qualified total votes, then newest (guide 11.4).
pub fn posts(
    store: &Store,
    identity: i64,
    community: &CommunityId,
    cursor: Option<&str>,
    limit: usize,
) -> Result<CommunityPage, Error> {
    let me = store.identity_pubkey(identity)?;
    not_linking(store, &me, &community.owner)?;
    let coord = community.coord();
    let view = store
        .community_view_get(identity, &coord)?
        .parse::<ModerationView>()
        .unwrap_or_default();
    let mods = store.community_trusted_mods(identity, &coord)?;
    let trusted: HashSet<[u8; 32]> = mods.iter().map(|pk| pk.to_bytes()).collect();
    if view == ModerationView::ApprovedOnly && mods.is_empty() {
        return Ok(CommunityPage {
            posts: Vec::new(),
            cursors: Vec::new(),
            next: None,
        });
    }
    let (c_sf, c_st, c_at, c_row) = parse_ranked_cursor(cursor)?;
    let limit = limit.clamp(1, MAX_PAGE);

    let mut args: Vec<rusqlite::types::Value> = vec![
        me.as_bytes().to_vec().into(), // ?1
        identity.into(),               // ?2
        coord.clone().into(),          // ?3
        c_sf.into(),                   // ?4
        c_st.into(),                   // ?5
        c_at.into(),                   // ?6
        c_row.into(),                  // ?7
        (limit as i64).into(),         // ?8
    ];

    let mod_clause = match view {
        ModerationView::Everything => {
            "(e.pow >= 16 OR e.pubkey = ?1 OR e.pubkey IN (SELECT pubkey FROM follow WHERE identity_id = ?2))"
                .to_owned()
        }
        ModerationView::AllExceptHidden => {
            let base = "(e.pow >= 16 OR e.pubkey = ?1 OR e.pubkey IN (SELECT pubkey FROM follow WHERE identity_id = ?2))";
            if mods.is_empty() {
                base.to_owned()
            } else {
                let ph = placeholders(args.len() + 1, mods.len());
                for pk in &mods {
                    args.push(pk.as_bytes().to_vec().into());
                }
                format!(
                    "{base} AND NOT EXISTS (
                        SELECT 1 FROM community_report cr
                         WHERE cr.target_id = e.id AND cr.reporter IN ({ph})
                    )"
                )
            }
        }
        ModerationView::ApprovedOnly => {
            let ph = placeholders(args.len() + 1, mods.len());
            for pk in &mods {
                args.push(pk.as_bytes().to_vec().into());
            }
            format!(
                "EXISTS (
                    SELECT 1 FROM community_approval ca
                     WHERE ca.community = ?3 AND ca.target_id = e.id
                       AND ca.moderator IN ({ph})
                )"
            )
        }
    };

    let sql = format!(
        "WITH latest_votes AS (
           SELECT r.target, e.pubkey, r.vote, e.pow,
                  ROW_NUMBER() OVER (
                    PARTITION BY r.target, e.pubkey
                    ORDER BY e.created_at DESC, e.id ASC
                  ) AS rn
             FROM reaction r
             JOIN event e ON e.rowid = r.event_rowid
            WHERE r.vote != 0
              AND r.target IN (
                SELECT e2.id FROM community_post cp2
                  JOIN event e2 ON e2.rowid = cp2.event_rowid
                 WHERE cp2.community = ?3 AND cp2.parent_id IS NULL
              )
              AND (e.pubkey = ?1 OR e.pubkey NOT IN (SELECT pubkey FROM identity))
              AND e.pubkey NOT IN (SELECT pubkey FROM mute WHERE identity_id = ?2)
              AND e.id NOT IN (SELECT old_id FROM remined)
         ),
         scores AS (
           SELECT target,
                  COALESCE(SUM(CASE
                    WHEN pubkey = ?1 OR pubkey IN (SELECT pubkey FROM follow WHERE identity_id = ?2)
                    THEN vote ELSE 0 END), 0) AS sf,
                  COALESCE(SUM(CASE WHEN pow >= 16 THEN vote ELSE 0 END), 0) AS st
             FROM latest_votes
            WHERE rn = 1
            GROUP BY target
         )
         SELECT e.rowid, e.created_at, e.raw,
                COALESCE(sc.sf, 0) AS sf,
                COALESCE(sc.st, 0) AS st
           FROM community_post cp
           JOIN event e ON e.rowid = cp.event_rowid
           LEFT JOIN scores sc ON sc.target = e.id
          WHERE cp.community = ?3 AND cp.parent_id IS NULL
            AND (e.pubkey = ?1 OR e.pubkey NOT IN (SELECT pubkey FROM identity))
            AND e.pubkey NOT IN (SELECT pubkey FROM mute WHERE identity_id = ?2)
            AND e.id NOT IN (SELECT old_id FROM remined)
            AND {mod_clause}
            AND (COALESCE(sc.sf, 0), COALESCE(sc.st, 0), e.created_at, e.rowid) < (?4, ?5, ?6, ?7)
          ORDER BY sf DESC, st DESC, e.created_at DESC, e.rowid DESC
          LIMIT ?8"
    );

    let mut stmt = store.conn.prepare(&sql)?;
    let rows: Vec<(i64, i64, String, i64, i64)> = stmt
        .query_map(params_from_iter(args), |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })?
        .collect::<Result<_, _>>()?;

    let ctx = ViewCtx {
        store,
        identity,
        me: &me,
        community,
        coord: &coord,
        trusted: &trusted,
    };
    let mut out = Vec::new();
    let mut used = 0usize;
    let mut json_used = 0usize;
    let coord_json = json_escaped_len(&coord);
    let mut cut = false;
    for (_, _, raw, _, _) in &rows {
        let v = ctx.post_view(raw, None, 0)?;
        let media_json: usize = v
            .media
            .iter()
            .map(|m| 320 + m.alt.as_deref().map_or(0, json_escaped_len) + m.fallbacks.len() * 160)
            .sum();
        let size = v.content.len() + v.author.name.as_ref().map_or(0, String::len) + media_json;
        let json_size = POST_JSON_OVERHEAD
            + coord_json
            + json_escaped_len(&v.content)
            + v.author.name.as_deref().map_or(0, json_escaped_len)
            + media_json;
        if !out.is_empty()
            && (used + size > RESPONSE_TEXT || json_used + json_size > RESPONSE_JSON_BUDGET)
        {
            cut = true;
            break;
        }
        used += size;
        json_used += json_size;
        out.push(v);
    }
    let cursors: Vec<String> = rows
        .iter()
        .take(out.len())
        .map(|(rowid, at, _, sf, st)| format!("{sf}.{st}.{at}.{rowid}"))
        .collect();
    let next = (cut || rows.len() == limit)
        .then(|| cursors.last().cloned())
        .flatten();
    Ok(CommunityPage {
        posts: out,
        cursors,
        next,
    })
}

/// Walk up from `id` within `community` to its top-level post (depth 0), bounded by [`MAX_DEPTH`].
pub fn root_post_of(
    store: &Store,
    community: &CommunityId,
    id: &EventId,
) -> Result<EventId, Error> {
    let coord = community.coord();
    let mut cur = *id;
    let mut seen = HashSet::from([cur]);
    let mut stmt = store.conn.prepare_cached(
        "SELECT cp.parent_id FROM community_post cp JOIN event e ON e.rowid = cp.event_rowid
          WHERE e.id = ?1 AND cp.community = ?2",
    )?;
    for _ in 0..MAX_DEPTH {
        let parent: Option<Option<Vec<u8>>> = stmt
            .query_row(params![cur.as_bytes().as_slice(), &coord], |r| r.get(0))
            .optional()?;
        match parent.flatten() {
            Some(bytes) => {
                let Ok(pid) = EventId::from_slice(&bytes) else {
                    break;
                };
                if !seen.insert(pid) {
                    break;
                }
                cur = pid;
            }
            None => break,
        }
    }
    Ok(cur)
}

/// Walk up from `id` within `community` to its top-level post (depth 0), bounded by [`MAX_DEPTH`],
/// never walking onto a parent authored by another identity of this vault (INV-6).
fn root_post_of_for(
    store: &Store,
    me: &PublicKey,
    community: &CommunityId,
    id: &EventId,
) -> Result<EventId, Error> {
    let coord = community.coord();
    let mut cur = *id;
    let mut seen = HashSet::from([cur]);
    let mut stmt = store.conn.prepare_cached(
        "SELECT cp.parent_id FROM community_post cp JOIN event e ON e.rowid = cp.event_rowid
          WHERE e.id = ?1 AND cp.community = ?2
            AND (e.pubkey = ?3 OR e.pubkey NOT IN (SELECT pubkey FROM identity))",
    )?;
    for _ in 0..MAX_DEPTH {
        let parent: Option<Option<Vec<u8>>> = stmt
            .query_row(
                params![cur.as_bytes().as_slice(), &coord, me.as_bytes().as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        match parent.flatten() {
            Some(bytes) => {
                let Ok(pid) = EventId::from_slice(&bytes) else {
                    break;
                };
                if let Some(ev) = store.event(&pid)?
                    && &ev.pubkey != me
                    && store.identity_by_pubkey(&ev.pubkey)?.is_some()
                {
                    break;
                }
                if !seen.insert(pid) {
                    break;
                }
                cur = pid;
            }
            None => break,
        }
    }
    Ok(cur)
}

/// A community post and all nested replies under it (up to [`MAX_DEPTH`]), filtered by
/// `identity`'s active moderation view. Structural traversal runs before filtering so a hidden
/// intermediate reply never silently drops visible deeper replies.
pub fn thread(
    store: &Store,
    identity: i64,
    community: &CommunityId,
    post_id: &EventId,
) -> Result<CommunityThread, Error> {
    let me = store.identity_pubkey(identity)?;
    not_linking(store, &me, &community.owner)?;
    if let Some(ev) = store.event(post_id)? {
        not_linking(store, &me, &ev.pubkey)?;
    }
    let coord = community.coord();
    let root = root_post_of_for(store, &me, community, post_id)?;
    let view = store
        .community_view_get(identity, &coord)?
        .parse::<ModerationView>()
        .unwrap_or_default();
    let mods = store.community_trusted_mods(identity, &coord)?;
    let trusted: HashSet<[u8; 32]> = mods.iter().map(|pk| pk.to_bytes()).collect();
    if view == ModerationView::ApprovedOnly && mods.is_empty() {
        return Ok(CommunityThread {
            community: community.clone(),
            root,
            posts: Vec::new(),
            more: false,
        });
    }

    let mut args: Vec<rusqlite::types::Value> = vec![
        me.as_bytes().to_vec().into(),   // ?1
        identity.into(),                 // ?2
        coord.clone().into(),            // ?3
        root.as_bytes().to_vec().into(), // ?4
        i64::from(MAX_DEPTH).into(),     // ?5
        (MAX_THREAD as i64 + 1).into(),  // ?6
    ];

    let mod_clause = match view {
        ModerationView::Everything => {
            "(e.pow >= 16 OR e.pubkey = ?1 OR e.pubkey IN (SELECT pubkey FROM follow WHERE identity_id = ?2))"
                .to_owned()
        }
        ModerationView::AllExceptHidden => {
            let base = "(e.pow >= 16 OR e.pubkey = ?1 OR e.pubkey IN (SELECT pubkey FROM follow WHERE identity_id = ?2))";
            if mods.is_empty() {
                base.to_owned()
            } else {
                let ph = placeholders(args.len() + 1, mods.len());
                for pk in &mods {
                    args.push(pk.as_bytes().to_vec().into());
                }
                format!(
                    "{base} AND NOT EXISTS (
                        SELECT 1 FROM community_report cr
                         WHERE cr.target_id = e.id AND cr.reporter IN ({ph})
                    )"
                )
            }
        }
        ModerationView::ApprovedOnly => {
            let ph = placeholders(args.len() + 1, mods.len());
            for pk in &mods {
                args.push(pk.as_bytes().to_vec().into());
            }
            format!(
                "EXISTS (
                    SELECT 1 FROM community_approval ca
                     WHERE ca.community = ?3 AND ca.target_id = e.id
                       AND ca.moderator IN ({ph})
                )"
            )
        }
    };

    let sql = format!(
        "WITH RECURSIVE tree(rowid, id, parent_id, depth) AS (
           SELECT e.rowid, e.id, cp.parent_id, 0
             FROM community_post cp
             JOIN event e ON e.rowid = cp.event_rowid
            WHERE e.id = ?4 AND cp.community = ?3
           UNION ALL
           SELECT e.rowid, e.id, cp.parent_id, t.depth + 1
             FROM community_post cp
             JOIN event e ON e.rowid = cp.event_rowid
             JOIN tree t ON cp.parent_id = t.id
            WHERE cp.community = ?3 AND t.depth < ?5
         )
         SELECT e.raw, t.parent_id, t.depth
           FROM tree t
           JOIN event e ON e.rowid = t.rowid
          WHERE (e.pubkey = ?1 OR e.pubkey NOT IN (SELECT pubkey FROM identity))
            AND e.pubkey NOT IN (SELECT pubkey FROM mute WHERE identity_id = ?2)
            AND e.id NOT IN (SELECT old_id FROM remined)
            AND {mod_clause}
          ORDER BY t.depth ASC, e.created_at ASC, e.rowid ASC
          LIMIT ?6"
    );

    let mut stmt = store.conn.prepare(&sql)?;
    let mut rows: Vec<(String, Option<Vec<u8>>, u32)> = stmt
        .query_map(params_from_iter(args), |r| {
            Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? as u32))
        })?
        .collect::<Result<_, _>>()?;
    let mut more = rows.len() > MAX_THREAD;
    rows.truncate(MAX_THREAD);

    let ctx = ViewCtx {
        store,
        identity,
        me: &me,
        community,
        coord: &coord,
        trusted: &trusted,
    };
    let mut out = Vec::new();
    let mut used = 0usize;
    let mut json_used = 0usize;
    let coord_json = json_escaped_len(&coord);
    for (raw, parent, depth) in &rows {
        let parent_id = parent
            .as_deref()
            .map(|b| EventId::from_slice(b).map_err(|_| Error::BadDatabase))
            .transpose()?;
        let v = ctx.post_view(raw, parent_id, *depth)?;
        let media_json: usize = v
            .media
            .iter()
            .map(|m| 320 + m.alt.as_deref().map_or(0, json_escaped_len) + m.fallbacks.len() * 160)
            .sum();
        let size = v.content.len() + v.author.name.as_ref().map_or(0, String::len) + media_json;
        let json_size = POST_JSON_OVERHEAD
            + coord_json
            + json_escaped_len(&v.content)
            + v.author.name.as_deref().map_or(0, json_escaped_len)
            + media_json;
        if !out.is_empty()
            && (used + size > RESPONSE_TEXT || json_used + json_size > RESPONSE_JSON_BUDGET)
        {
            more = true;
            break;
        }
        used += size;
        json_used += json_size;
        out.push(v);
    }
    Ok(CommunityThread {
        community: community.clone(),
        root,
        posts: out,
        more,
    })
}

fn placeholders(start: usize, count: usize) -> String {
    (start..start + count)
        .map(|i| format!("?{i}"))
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
mod tests {
    use nostr::event::{EventBuilder, FinalizeUnsignedEvent, SignEvent};
    use nostr::key::Keys;
    use nostr::types::Timestamp;
    use secrecy::{SecretBox, SecretString};
    use ungov_proto::pow;

    use super::*;
    use crate::ingest::{self, Ingested};
    use crate::{Core, Policy, vault};

    const NOW: u64 = 1_700_000_000;

    fn open_core(dir: &std::path::Path) -> Core {
        let mut core = Core::new(dir).unwrap();
        let pass = SecretString::from("test-passphrase");
        core.create(&pass, vault::FLOOR).unwrap();
        core.set_policy(Policy {
            pow_bits: LOCAL_MIN_POW,
            ..Policy::default()
        });
        core
    }

    fn onion(byte: u8) -> OnionUrl {
        format!(
            "ws://{}",
            ungov_proto::OnionV3Addr::from_public_key([byte; 32])
        )
        .parse()
        .unwrap()
    }

    fn signed(keys: &Keys, kind: Kind, content: &str, tags: Vec<Tag>, at: u64, bits: u8) -> Event {
        let unsigned = EventBuilder::new(kind, content)
            .tags(tags)
            .custom_created_at(Timestamp::from_secs(at))
            .finalize_unsigned(keys.public_key());
        let mined = if bits > 0 {
            pow::mine(unsigned, bits)
        } else {
            unsigned
        };
        keys.sign_event(mined).unwrap()
    }

    fn ingest_ev(store: &mut Store, ev: &Event, now: u64) -> Ingested {
        ingest::ingest(store, &ev.as_json(), None, now).unwrap()
    }

    fn top_post_ev(keys: &Keys, comm: &CommunityId, text: &str, at: u64, bits: u8) -> Event {
        let coord = comm.coord();
        let owner = comm.owner.to_hex();
        signed(
            keys,
            KIND_COMMENT,
            text,
            vec![
                tag(&["A", &coord]),
                tag(&["a", &coord]),
                tag(&["P", &owner]),
                tag(&["p", &owner]),
                tag(&["K", "34550"]),
                tag(&["k", "34550"]),
            ],
            at,
            bits,
        )
    }

    fn reply_ev(
        keys: &Keys,
        comm: &CommunityId,
        parent: &Event,
        text: &str,
        at: u64,
        bits: u8,
    ) -> Event {
        let coord = comm.coord();
        let owner = comm.owner.to_hex();
        let ppk = parent.pubkey.to_hex();
        signed(
            keys,
            KIND_COMMENT,
            text,
            vec![
                tag(&["A", &coord]),
                tag(&["P", &owner]),
                tag(&["K", "34550"]),
                tag(&["e", &parent.id.to_hex(), "", &ppk]),
                tag(&["p", &ppk]),
                tag(&["k", "1111"]),
            ],
            at,
            bits,
        )
    }

    fn approve_ev(mod_keys: &Keys, comm: &CommunityId, target: &Event, at: u64) -> Event {
        signed(
            mod_keys,
            KIND_COMMUNITY_APPROVAL,
            &target.as_json(),
            vec![
                tag(&["a", &comm.coord()]),
                tag(&["e", &target.id.to_hex()]),
                tag(&["p", &target.pubkey.to_hex()]),
                tag(&["k", "1111"]),
            ],
            at,
            LOCAL_MIN_POW,
        )
    }

    fn report_ev(mod_keys: &Keys, comm: &CommunityId, target: &Event, at: u64) -> Event {
        signed(
            mod_keys,
            KIND_REPORT,
            "spam",
            vec![
                tag(&["e", &target.id.to_hex(), "spam"]),
                tag(&["p", &target.pubkey.to_hex()]),
                tag(&["a", &comm.coord()]),
            ],
            at,
            LOCAL_MIN_POW,
        )
    }

    fn vote_ev(keys: &Keys, target: &Event, content: &str, at: u64, bits: u8) -> Event {
        signed(
            keys,
            Kind::Reaction,
            content,
            vec![
                tag(&["e", &target.id.to_hex()]),
                tag(&["p", &target.pubkey.to_hex()]),
                tag(&["k", &target.kind.as_u16().to_string()]),
            ],
            at,
            bits,
        )
    }

    fn event_count(store: &Store) -> i64 {
        store
            .conn
            .query_row("SELECT count(*) FROM event", [], |r| r.get(0))
            .unwrap()
    }

    #[test]
    fn create_post_reply_to_depth_five_and_out_of_order() {
        let dir = tempfile::tempdir().unwrap();
        let mut core = open_core(dir.path());
        let owner = core.identity_create(Some("owner")).unwrap();
        let extra_mod = Keys::generate();
        let r1 = onion(1);

        let (comm, _) = core
            .community_create(
                owner.id,
                "rust-anon",
                "Rust Anonymous",
                "Public community",
                &[extra_mod.public_key()],
                std::slice::from_ref(&r1),
            )
            .unwrap();
        assert_eq!(comm.owner, owner.pubkey);
        assert_eq!(comm.d, "rust-anon");

        // Shareable naddr round-trips and drops clearnet relay hints.
        let naddr = comm.to_naddr(std::slice::from_ref(&r1)).unwrap();
        let (parsed, hints) = CommunityId::parse_ref(&naddr).unwrap();
        assert_eq!(parsed, comm);
        assert_eq!(hints, vec![r1.clone()]);
        let mixed_naddr = Nip19Coordinate::new(
            Coordinate::new(KIND_COMMUNITY_DEF, owner.pubkey).identifier("rust-anon"),
            [
                RelayUrl::parse("wss://clearnet.example").unwrap(),
                RelayUrl::parse(&r1.to_string()).unwrap(),
            ],
        )
        .to_bech32()
        .unwrap();
        let (_, filtered_hints) = CommunityId::parse_ref(&mixed_naddr).unwrap();
        assert_eq!(filtered_hints, vec![r1.clone()]);

        let list = core.community_list(owner.id).unwrap();
        assert_eq!(list.len(), 1);
        assert!(list[0].joined);
        assert_eq!(list[0].name, "Rust Anonymous");
        assert_eq!(list[0].view, ModerationView::AllExceptHidden);
        assert!(list[0].trusted_moderators.contains(&owner.pubkey));
        assert!(list[0].trusted_moderators.contains(&extra_mod.public_key()));

        // Post and reply to depth 5 (d0 -> d1 -> d2 -> d3 -> d4 -> d5).
        let d0 = core
            .community_post(owner.id, &comm, "depth 0", None)
            .unwrap();
        let mut chain = vec![d0];
        for depth in 1..=5 {
            let parent = *chain.last().unwrap();
            let id = core
                .community_post(owner.id, &comm, &format!("depth {depth}"), Some(&parent))
                .unwrap();
            chain.push(id);
        }

        // Thread from root and from depth-5 leaf both resolve the full 6-node chain.
        for query in [chain[0], chain[5]] {
            let t = core.community_thread(owner.id, &comm, &query).unwrap();
            assert_eq!(t.root, chain[0]);
            assert!(!t.more);
            assert_eq!(t.posts.len(), 6);
            for (depth, p) in t.posts.iter().enumerate() {
                assert_eq!(p.id, chain[depth]);
                assert_eq!(p.depth, depth as u32);
                assert_eq!(p.parent_id, depth.checked_sub(1).map(|i| chain[i]));
            }
        }

        // Out-of-order ingest (depth 5 arrived before depth 0) still reconstructs exact depths.
        let dir2 = tempfile::tempdir().unwrap();
        let mut s2 = Store::open(
            &dir2.path().join("main.db"),
            &SecretBox::new(Box::new([9; 32])),
        )
        .unwrap();
        let reader = s2.identity_create(None, NOW).unwrap();
        let author = Keys::generate();
        let mut evs = vec![top_post_ev(&author, &comm, "r0", NOW - 60, LOCAL_MIN_POW)];
        for depth in 1..=5 {
            let prev = evs.last().unwrap();
            evs.push(reply_ev(
                &author,
                &comm,
                prev,
                &format!("r{depth}"),
                NOW - 60 + depth as u64,
                LOCAL_MIN_POW,
            ));
        }
        for ev in evs.iter().rev() {
            ingest_ev(&mut s2, ev, NOW);
        }
        let t = thread(&s2, reader.id, &comm, &evs[5].id).unwrap();
        assert_eq!(t.root, evs[0].id);
        assert_eq!(t.posts.len(), 6);
        for (depth, p) in t.posts.iter().enumerate() {
            assert_eq!(p.id, evs[depth].id);
            assert_eq!(p.depth, depth as u32);
        }
        assert!(t.posts.iter().all(|p| p.content_warning.is_none()));

        // A content warning comes with the post, so its images can be gated (MEDIA_DESIGN §9).
        let coord = comm.coord();
        let owner_hex = comm.owner.to_hex();
        let warned = signed(
            &author,
            KIND_COMMENT,
            "behind a warning",
            vec![
                tag(&["A", &coord]),
                tag(&["a", &coord]),
                tag(&["P", &owner_hex]),
                tag(&["p", &owner_hex]),
                tag(&["K", "34550"]),
                tag(&["k", "34550"]),
                tag(&["content-warning", "spoilers"]),
            ],
            NOW - 30,
            LOCAL_MIN_POW,
        );
        ingest_ev(&mut s2, &warned, NOW);
        let t = thread(&s2, reader.id, &comm, &warned.id).unwrap();
        assert_eq!(t.posts[0].content_warning.as_deref(), Some("spoilers"));
    }

    #[test]
    fn votes_rank_followed_first_then_pow_totals_and_handle_changes() {
        let dir = tempfile::tempdir().unwrap();
        let mut core = open_core(dir.path());
        let reader = core.identity_create(Some("reader")).unwrap();
        let followed = Keys::generate();
        let stranger1 = Keys::generate();
        let stranger2 = Keys::generate();
        let owner = Keys::generate();
        let comm = CommunityId::new(owner.public_key(), "board").unwrap();
        core.follow_add(reader.id, &followed.public_key().to_hex())
            .unwrap();

        let p_low_followed =
            top_post_ev(&stranger1, &comm, "followed-down", NOW - 40, LOCAL_MIN_POW);
        let p_pow_only = top_post_ev(&stranger1, &comm, "pow-up", NOW - 30, LOCAL_MIN_POW);
        let p_followed_up = top_post_ev(&stranger1, &comm, "followed-up", NOW - 20, LOCAL_MIN_POW);
        let p_tie_newer = top_post_ev(&stranger1, &comm, "tie-newer", NOW - 10, LOCAL_MIN_POW);
        {
            let mut s = core.store().unwrap();
            for p in [&p_low_followed, &p_pow_only, &p_followed_up, &p_tie_newer] {
                ingest_ev(&mut s, p, NOW);
            }
            // Followed user upvotes p_followed_up (sf=+1) even though it has 0 stranger votes.
            ingest_ev(
                &mut s,
                &vote_ev(&followed, &p_followed_up, "+", NOW - 5, 0),
                NOW,
            );
            // Followed user downvotes p_low_followed (sf=-1), even with 2 PoW stranger upvotes!
            ingest_ev(
                &mut s,
                &vote_ev(&followed, &p_low_followed, "-", NOW - 5, 0),
                NOW,
            );
            ingest_ev(
                &mut s,
                &vote_ev(&stranger1, &p_low_followed, "+", NOW - 4, LOCAL_MIN_POW),
                NOW,
            );
            ingest_ev(
                &mut s,
                &vote_ev(&stranger2, &p_low_followed, "+", NOW - 4, LOCAL_MIN_POW),
                NOW,
            );
            // p_pow_only gets 1 PoW upvote (sf=0, st=+1); p_tie_newer gets a low-PoW upvote
            // (ignored in st) + an emoji reaction (ignored in votes) -> sf=0, st=0.
            ingest_ev(
                &mut s,
                &vote_ev(&stranger1, &p_pow_only, "+", NOW - 3, LOCAL_MIN_POW),
                NOW,
            );
            ingest_ev(
                &mut s,
                &vote_ev(&stranger1, &p_tie_newer, "+", NOW - 3, 0),
                NOW,
            );
            ingest_ev(
                &mut s,
                &vote_ev(&stranger2, &p_tie_newer, "🔥", NOW - 2, LOCAL_MIN_POW),
                NOW,
            );
            // Same stranger votes + then - on p_pow_only -> latest (-) replaces + (Wait: test
            // latest-wins on p_tie_newer: + then - -> st = -1, below p_pow_only!).
            ingest_ev(
                &mut s,
                &vote_ev(&stranger2, &p_tie_newer, "+", NOW - 4, LOCAL_MIN_POW),
                NOW,
            );
            ingest_ev(
                &mut s,
                &vote_ev(&stranger2, &p_tie_newer, "-", NOW - 1, LOCAL_MIN_POW),
                NOW,
            );
        }

        // Expected rank:
        // 1. p_followed_up (sf=+1, st=0)
        // 2. p_pow_only    (sf=0,  st=+1)
        // 3. p_tie_newer   (sf=0,  st=-1)
        // 4. p_low_followed(sf=-1, st=+2)
        let page1 = core.community_posts(reader.id, &comm, None, 2).unwrap();
        assert_eq!(
            page1.posts.iter().map(|p| p.id).collect::<Vec<_>>(),
            vec![p_followed_up.id, p_pow_only.id]
        );
        assert_eq!(page1.posts[0].score_followed, 1);
        assert_eq!(page1.posts[0].score_total, 0);
        assert_eq!(page1.posts[1].score_total, 1);
        assert_eq!(page1.posts[1].upvotes_total, 1);
        assert!(page1.next.is_some());

        let page2 = core
            .community_posts(reader.id, &comm, page1.next.as_deref(), 2)
            .unwrap();
        assert_eq!(
            page2.posts.iter().map(|p| p.id).collect::<Vec<_>>(),
            vec![p_tie_newer.id, p_low_followed.id]
        );
        assert_eq!(page2.posts[0].score_total, -1);
        assert_eq!(page2.posts[0].downvotes_total, 1);
        assert_eq!(page2.posts[1].score_followed, -1);
        assert_eq!(page2.posts[1].score_total, 2);

        // Reader votes Up, switches to Down, then withdraws (Vote::None).
        let ids = core
            .community_vote(reader.id, &p_pow_only.id, Vote::Up)
            .unwrap();
        assert_eq!(ids.len(), 1);
        // Same vote again is a no-op.
        assert!(
            core.community_vote(reader.id, &p_pow_only.id, Vote::Up)
                .unwrap()
                .is_empty()
        );
        let p = core.community_posts(reader.id, &comm, None, 10).unwrap();
        let row = p.posts.iter().find(|x| x.id == p_pow_only.id).unwrap();
        assert_eq!(row.my_vote, Some(1));
        assert_eq!(row.score_followed, 1);
        assert_eq!(row.score_total, 2);

        let ids = core
            .community_vote(reader.id, &p_pow_only.id, Vote::Down)
            .unwrap();
        assert_eq!(ids.len(), 2); // kind 5 delete + kind 7 '-'
        let p = core.community_posts(reader.id, &comm, None, 10).unwrap();
        let row = p.posts.iter().find(|x| x.id == p_pow_only.id).unwrap();
        assert_eq!(row.my_vote, Some(-1));
        assert_eq!(row.score_followed, -1);
        assert_eq!(row.score_total, 0);

        let ids = core
            .community_vote(reader.id, &p_pow_only.id, Vote::None)
            .unwrap();
        assert_eq!(ids.len(), 1); // kind 5 delete only
        let p = core.community_posts(reader.id, &comm, None, 10).unwrap();
        let row = p.posts.iter().find(|x| x.id == p_pow_only.id).unwrap();
        assert_eq!(row.my_vote, None);
        assert_eq!(row.score_followed, 0);
        assert_eq!(row.score_total, 1);
    }

    #[test]
    fn three_moderation_views_and_nip09_retraction() {
        let dir = tempfile::tempdir().unwrap();
        let mut core = open_core(dir.path());
        let reader = core.identity_create(Some("reader")).unwrap();
        let owner = Keys::generate();
        let mod1 = Keys::generate();
        let author = Keys::generate();
        let muted = Keys::generate();
        let comm = CommunityId::new(owner.public_key(), "town").unwrap();

        let def = signed(
            &owner,
            KIND_COMMUNITY_DEF,
            "",
            vec![
                tag(&["d", "town"]),
                tag(&["name", "Town Square"]),
                tag(&["p", &mod1.public_key().to_hex(), "", "moderator"]),
            ],
            NOW - 100,
            LOCAL_MIN_POW,
        );
        let p_plain = top_post_ev(&author, &comm, "plain", NOW - 50, LOCAL_MIN_POW);
        let p_approved = top_post_ev(&author, &comm, "approved", NOW - 40, LOCAL_MIN_POW);
        let p_approved_low_pow = top_post_ev(&author, &comm, "approved-low-pow", NOW - 35, 0);
        let p_approved_muted =
            top_post_ev(&muted, &comm, "approved-muted", NOW - 32, LOCAL_MIN_POW);
        let p_reported = top_post_ev(&author, &comm, "reported", NOW - 30, LOCAL_MIN_POW);
        let p_muted = top_post_ev(&muted, &comm, "muted", NOW - 20, LOCAL_MIN_POW);
        let p_low_pow = top_post_ev(&author, &comm, "low-pow", NOW - 10, 0);

        let ap1 = approve_ev(&mod1, &comm, &p_approved, NOW - 5);
        let ap2 = approve_ev(&mod1, &comm, &p_approved_low_pow, NOW - 5);
        let ap3 = approve_ev(&mod1, &comm, &p_approved_muted, NOW - 5);
        let rep = report_ev(&mod1, &comm, &p_reported, NOW - 4);

        {
            let mut s = core.store().unwrap();
            s.mute_add(reader.id, &muted.public_key()).unwrap();
            for e in [
                &def,
                &p_plain,
                &p_approved,
                &p_approved_low_pow,
                &p_approved_muted,
                &p_reported,
                &p_muted,
                &p_low_pow,
                &ap1,
                &ap2,
                &ap3,
                &rep,
            ] {
                ingest_ev(&mut s, e, NOW);
            }
        }

        let ids_of = |core: &Core| -> BTreeSet<EventId> {
            core.community_posts(reader.id, &comm, None, 50)
                .unwrap()
                .posts
                .into_iter()
                .map(|p| p.id)
                .collect()
        };

        // 1. Default: AllExceptHidden -> plain + approved (reported, muted, low-pow hidden).
        assert_eq!(ids_of(&core), BTreeSet::from([p_plain.id, p_approved.id]));

        // 2. ApprovedOnly -> approved + approved_low_pow (muted still excluded).
        core.community_view_set(reader.id, &comm, ModerationView::ApprovedOnly)
            .unwrap();
        assert_eq!(
            ids_of(&core),
            BTreeSet::from([p_approved.id, p_approved_low_pow.id])
        );

        // 3. Everything -> plain + approved + reported (only muted and low-pow excluded).
        core.community_view_set(reader.id, &comm, ModerationView::Everything)
            .unwrap();
        let all = core.community_posts(reader.id, &comm, None, 50).unwrap();
        assert_eq!(
            all.posts.iter().map(|p| p.id).collect::<BTreeSet<_>>(),
            BTreeSet::from([p_plain.id, p_approved.id, p_reported.id])
        );
        assert!(
            all.posts
                .iter()
                .find(|p| p.id == p_approved.id)
                .unwrap()
                .approved
        );
        assert!(
            all.posts
                .iter()
                .find(|p| p.id == p_reported.id)
                .unwrap()
                .reported
        );

        // NIP-09 deletion of approval removes approval; deletion of report unhides post.
        let del_ap = signed(
            &mod1,
            Kind::EventDeletion,
            "",
            vec![tag(&["e", &ap1.id.to_hex()])],
            NOW - 1,
            LOCAL_MIN_POW,
        );
        let del_rep = signed(
            &mod1,
            Kind::EventDeletion,
            "",
            vec![tag(&["e", &rep.id.to_hex()])],
            NOW - 1,
            LOCAL_MIN_POW,
        );
        {
            let mut s = core.store().unwrap();
            ingest_ev(&mut s, &del_ap, NOW);
            ingest_ev(&mut s, &del_rep, NOW);
        }
        core.community_view_set(reader.id, &comm, ModerationView::ApprovedOnly)
            .unwrap();
        assert_eq!(ids_of(&core), BTreeSet::from([p_approved_low_pow.id]));

        core.community_view_set(reader.id, &comm, ModerationView::AllExceptHidden)
            .unwrap();
        assert_eq!(
            ids_of(&core),
            BTreeSet::from([p_plain.id, p_approved.id, p_reported.id])
        );
    }

    #[test]
    fn changing_trusted_moderators_updates_view_without_deleting_events() {
        let dir = tempfile::tempdir().unwrap();
        let mut core = open_core(dir.path());
        let reader = core.identity_create(Some("reader")).unwrap();
        let owner = Keys::generate();
        let mod1 = Keys::generate();
        let mod2 = Keys::generate();
        let mod3 = Keys::generate();
        let author = Keys::generate();
        let comm = CommunityId::new(owner.public_key(), "mods").unwrap();

        let def1 = signed(
            &owner,
            KIND_COMMUNITY_DEF,
            "",
            vec![
                tag(&["d", "mods"]),
                tag(&["name", "Mods Test"]),
                tag(&["p", &mod1.public_key().to_hex(), "", "moderator"]),
            ],
            NOW - 100,
            LOCAL_MIN_POW,
        );
        let p1 = top_post_ev(&author, &comm, "p1", NOW - 50, LOCAL_MIN_POW);
        let p2 = top_post_ev(&author, &comm, "p2", NOW - 40, LOCAL_MIN_POW);
        let p3 = top_post_ev(&author, &comm, "p3", NOW - 30, LOCAL_MIN_POW);

        let rep_m1 = report_ev(&mod1, &comm, &p1, NOW - 10);
        let ap_m1 = approve_ev(&mod1, &comm, &p2, NOW - 10);
        let rep_m2 = report_ev(&mod2, &comm, &p2, NOW - 10);
        let ap_m3 = approve_ev(&mod3, &comm, &p3, NOW - 10);

        {
            let mut s = core.store().unwrap();
            for e in [&def1, &p1, &p2, &p3, &rep_m1, &ap_m1, &rep_m2, &ap_m3] {
                ingest_ev(&mut s, e, NOW);
            }
        }
        let before_events = event_count(&core.store().unwrap());

        let ids_of = |core: &Core| -> BTreeSet<EventId> {
            core.community_posts(reader.id, &comm, None, 50)
                .unwrap()
                .posts
                .into_iter()
                .map(|p| p.id)
                .collect()
        };

        // Initially only mod1 is trusted: p1 hidden, p2 & p3 visible.
        assert_eq!(ids_of(&core), BTreeSet::from([p2.id, p3.id]));

        // Locally untrust mod1 -> p1 reappears, ApprovedOnly is now empty.
        core.community_moderator_set(reader.id, &comm, &mod1.public_key(), Some(false))
            .unwrap();
        assert_eq!(ids_of(&core), BTreeSet::from([p1.id, p2.id, p3.id]));
        core.community_view_set(reader.id, &comm, ModerationView::ApprovedOnly)
            .unwrap();
        assert!(ids_of(&core).is_empty());

        // Owner updates 34550 keeping mod1 and adding mod2: local removal of mod1 persists,
        // while mod2 automatically becomes trusted.
        let def2 = signed(
            &owner,
            KIND_COMMUNITY_DEF,
            "",
            vec![
                tag(&["d", "mods"]),
                tag(&["name", "Mods Test"]),
                tag(&["p", &mod1.public_key().to_hex(), "", "moderator"]),
                tag(&["p", &mod2.public_key().to_hex(), "", "moderator"]),
            ],
            NOW - 50,
            LOCAL_MIN_POW,
        );
        ingest_ev(&mut core.store().unwrap(), &def2, NOW);
        core.community_view_set(reader.id, &comm, ModerationView::AllExceptHidden)
            .unwrap();
        // mod1 is still locally removed (p1 visible), mod2 is trusted (p2 hidden).
        assert_eq!(ids_of(&core), BTreeSet::from([p1.id, p3.id]));

        // Locally add mod3 -> p3 becomes approved in ApprovedOnly.
        core.community_moderator_set(reader.id, &comm, &mod3.public_key(), Some(true))
            .unwrap();
        core.community_view_set(reader.id, &comm, ModerationView::ApprovedOnly)
            .unwrap();
        assert_eq!(ids_of(&core), BTreeSet::from([p3.id]));

        // Reset mod1 override -> mod1 returns to trusted, p2 is also approved.
        core.community_moderator_set(reader.id, &comm, &mod1.public_key(), None)
            .unwrap();
        assert_eq!(ids_of(&core), BTreeSet::from([p2.id, p3.id]));

        // No event was ever removed from the store by moderation (def2 replaced def1, so count equal).
        assert_eq!(event_count(&core.store().unwrap()), before_events);
    }

    #[test]
    fn hidden_intermediate_reply_does_not_drop_visible_descendants() {
        let dir = tempfile::tempdir().unwrap();
        let mut core = open_core(dir.path());
        let reader = core.identity_create(None).unwrap();
        let owner = Keys::generate();
        let mod1 = Keys::generate();
        let author = Keys::generate();
        let comm = CommunityId::new(owner.public_key(), "deep").unwrap();

        let def = signed(
            &owner,
            KIND_COMMUNITY_DEF,
            "",
            vec![
                tag(&["d", "deep"]),
                tag(&["p", &mod1.public_key().to_hex(), "", "moderator"]),
            ],
            NOW - 100,
            LOCAL_MIN_POW,
        );
        let mut chain = vec![top_post_ev(&author, &comm, "d0", NOW - 60, LOCAL_MIN_POW)];
        for d in 1..=5 {
            let prev = chain.last().unwrap();
            chain.push(reply_ev(
                &author,
                &comm,
                prev,
                &format!("d{d}"),
                NOW - 60 + d as u64,
                LOCAL_MIN_POW,
            ));
        }
        // Moderator reports depth-2 reply only.
        let rep = report_ev(&mod1, &comm, &chain[2], NOW - 5);
        {
            let mut s = core.store().unwrap();
            ingest_ev(&mut s, &def, NOW);
            for e in &chain {
                ingest_ev(&mut s, e, NOW);
            }
            ingest_ev(&mut s, &rep, NOW);
        }

        let t = core
            .community_thread(reader.id, &comm, &chain[0].id)
            .unwrap();
        let depths: Vec<u32> = t.posts.iter().map(|p| p.depth).collect();
        assert_eq!(depths, vec![0, 1, 3, 4, 5]);

        core.community_view_set(reader.id, &comm, ModerationView::Everything)
            .unwrap();
        let t = core
            .community_thread(reader.id, &comm, &chain[0].id)
            .unwrap();
        let depths: Vec<u32> = t.posts.iter().map(|p| p.depth).collect();
        assert_eq!(depths, vec![0, 1, 2, 3, 4, 5]);
    }

    #[test]
    fn invariants_not_linking_onion_only_and_no_embedded_ingest() {
        let dir = tempfile::tempdir().unwrap();
        let mut core = open_core(dir.path());
        let id_a = core.identity_create(Some("a")).unwrap();
        let id_b = core.identity_create(Some("b")).unwrap();

        // INV-6: identity A cannot name vault identity B as moderator.
        assert!(matches!(
            core.community_create(id_a.id, "c", "C", "", &[id_b.pubkey], &[]),
            Err(Error::LinksIdentities)
        ));

        let (comm, _) = core
            .community_create(id_a.id, "c", "C", "", &[], &[])
            .unwrap();
        let post_a = core.community_post(id_a.id, &comm, "hi", None).unwrap();

        // INV-6: identity B cannot post, reply, vote, approve, report, join, set view, or
        // trust A as moderator.
        assert!(matches!(
            core.community_post(id_b.id, &comm, "cross", None),
            Err(Error::LinksIdentities)
        ));
        assert!(matches!(
            core.community_post(id_b.id, &comm, "reply", Some(&post_a)),
            Err(Error::LinksIdentities)
        ));
        assert!(matches!(
            core.community_vote(id_b.id, &post_a, Vote::Up),
            Err(Error::LinksIdentities)
        ));
        assert!(matches!(
            core.community_approve(id_b.id, &comm, &post_a),
            Err(Error::LinksIdentities)
        ));
        assert!(matches!(
            core.community_report(id_b.id, &comm, &post_a, ReportReason::Spam, ""),
            Err(Error::LinksIdentities)
        ));
        assert!(matches!(
            core.community_join(id_b.id, &comm),
            Err(Error::LinksIdentities)
        ));
        assert!(matches!(
            core.community_view_set(id_b.id, &comm, ModerationView::Everything),
            Err(Error::LinksIdentities)
        ));
        assert!(matches!(
            core.community_moderator_set(id_b.id, &comm, &id_a.pubkey, Some(true)),
            Err(Error::LinksIdentities)
        ));
        // INV-6: A's community does not leak into B's community_list.
        assert!(core.community_list(id_b.id).unwrap().is_empty());

        // INV-6: third-party community listing A as moderator does not put A into B's trusted
        // moderators, and A's unsent posts/votes in it are invisible to B.
        let third_owner = Keys::generate();
        let third_comm = CommunityId::new(third_owner.public_key(), "shared").unwrap();
        let third_def = signed(
            &third_owner,
            KIND_COMMUNITY_DEF,
            "",
            vec![
                tag(&["d", "shared"]),
                tag(&["name", "Shared"]),
                tag(&["p", &id_a.pubkey.to_hex(), "", "moderator"]),
            ],
            NOW - 20,
            LOCAL_MIN_POW,
        );
        let third_post = top_post_ev(&third_owner, &third_comm, "hello", NOW - 15, LOCAL_MIN_POW);
        {
            let mut s = core.store().unwrap();
            ingest_ev(&mut s, &third_def, NOW);
            ingest_ev(&mut s, &third_post, NOW);
        }
        assert!(matches!(
            core.community_moderator_set(id_b.id, &third_comm, &id_a.pubkey, Some(true)),
            Err(Error::LinksIdentities)
        ));
        let b_mods = core
            .store()
            .unwrap()
            .community_trusted_mods(id_b.id, &third_comm.coord())
            .unwrap();
        assert!(!b_mods.contains(&id_a.pubkey));
        let a_post_in_third = core
            .community_post(id_a.id, &third_comm, "a-post", None)
            .unwrap();
        core.community_vote(id_a.id, &third_post.id, Vote::Up)
            .unwrap();
        let b_posts = core
            .community_posts(id_b.id, &third_comm, None, 20)
            .unwrap();
        assert_eq!(b_posts.posts.len(), 1);
        assert_eq!(b_posts.posts[0].id, third_post.id);
        assert_eq!(b_posts.posts[0].score_total, 0);
        assert!(b_posts.posts.iter().all(|p| p.id != a_post_in_third));

        // INV-6: is_contact recognizes community owner and locally trusted moderator.
        let mod_candidate = Keys::generate();
        core.community_join(id_b.id, &third_comm).unwrap();
        core.community_moderator_set(
            id_b.id,
            &third_comm,
            &mod_candidate.public_key(),
            Some(true),
        )
        .unwrap();
        {
            let s = core.store().unwrap();
            assert!(s.is_contact(&third_owner.public_key()).unwrap());
            assert!(s.is_contact(&mod_candidate.public_key()).unwrap());
        }

        // P-5: creating two distinct communities within one rounding window does not bump the
        // second community's timestamp past the rounded slot.
        let (_, ev_c1) = core
            .community_create(id_a.id, "comm-one", "One", "", &[], &[])
            .unwrap();
        let (_, ev_c2) = core
            .community_create(id_a.id, "comm-two", "Two", "", &[], &[])
            .unwrap();
        {
            let s = core.store().unwrap();
            let t1 = s.event(&ev_c1).unwrap().unwrap().created_at.as_secs();
            let t2 = s.event(&ev_c2).unwrap().unwrap().created_at.as_secs();
            assert_eq!(t1, t2);
        }

        // NIP-22: top-level post carrying optional addressable `e` tag for the 34550 event ID
        // is still indexed as a top-level post.
        let nip22_with_e = signed(
            &third_owner,
            KIND_COMMENT,
            "with-e-tag",
            vec![
                tag(&["A", &third_comm.coord()]),
                tag(&["a", &third_comm.coord()]),
                tag(&["e", &third_def.id.to_hex()]),
                tag(&["P", &third_owner.public_key().to_hex()]),
                tag(&["p", &third_owner.public_key().to_hex()]),
                tag(&["K", "34550"]),
                tag(&["k", "34550"]),
            ],
            NOW - 12,
            LOCAL_MIN_POW,
        );
        ingest_ev(&mut core.store().unwrap(), &nip22_with_e, NOW);
        let b_posts = core
            .community_posts(id_b.id, &third_comm, None, 20)
            .unwrap();
        assert!(b_posts.posts.iter().any(|p| p.id == nip22_with_e.id));

        // NIP-09: withdrawing a re-mined vote deletes both old_id and new_id.
        let v_ids = core
            .community_vote(id_b.id, &third_post.id, Vote::Up)
            .unwrap();
        let new_vote_id = v_ids[0];
        let prior_old = EventId::from_byte_array([0x88; 32]);
        core.store()
            .unwrap()
            .conn
            .execute(
                "INSERT INTO remined (old_id, new_id) VALUES (?, ?)",
                params![
                    prior_old.as_bytes().as_slice(),
                    new_vote_id.as_bytes().as_slice()
                ],
            )
            .unwrap();
        let del_ids = core
            .community_vote(id_b.id, &third_post.id, Vote::None)
            .unwrap();
        assert_eq!(del_ids.len(), 1);
        let del_ev = core.store().unwrap().event(&del_ids[0]).unwrap().unwrap();
        let deleted: BTreeSet<EventId> = del_ev.tags.event_ids().collect();
        assert!(deleted.contains(&new_vote_id));
        assert!(deleted.contains(&prior_old));

        // INV-1 / INV-4: clearnet relays and image tags in incoming 34550 are dropped/ignored.
        let foreign = Keys::generate();
        let good_onion = onion(7);
        let foreign_def = signed(
            &foreign,
            KIND_COMMUNITY_DEF,
            "",
            vec![
                tag(&["d", "ext"]),
                tag(&["name", "External"]),
                tag(&["image", "https://evil.example/track.png", "640x480"]),
                tag(&["relay", "wss://clearnet.example"]),
                tag(&["relay", &good_onion.to_string()]),
            ],
            NOW - 10,
            LOCAL_MIN_POW,
        );
        // INV-5: kind-4550 approval with a forged event JSON in .content must not ingest it.
        let unstored_post = top_post_ev(
            &foreign,
            &CommunityId::new(foreign.public_key(), "ext").unwrap(),
            "ghost",
            NOW - 5,
            LOCAL_MIN_POW,
        );
        let ap = approve_ev(
            &foreign,
            &CommunityId::new(foreign.public_key(), "ext").unwrap(),
            &unstored_post,
            NOW - 4,
        );
        {
            let mut s = core.store().unwrap();
            ingest_ev(&mut s, &foreign_def, NOW);
            ingest_ev(&mut s, &ap, NOW);
            assert!(s.event(&unstored_post.id).unwrap().is_none());
        }
        let ext = core
            .community_list(id_a.id)
            .unwrap()
            .into_iter()
            .find(|c| c.id.owner == foreign.public_key())
            .unwrap();
        assert_eq!(ext.relays, vec![good_onion]);

        // INV-6: sibling identity B cannot vote on a third-party post inside A's community.
        let comm_a = CommunityId::new(id_a.pubkey, "a-only").unwrap();
        let _ = core
            .community_create(id_a.id, "a-only", "A Only", "", &[], &[])
            .unwrap();
        let stranger_post_in_a = top_post_ev(&foreign, &comm_a, "hi a", NOW - 3, LOCAL_MIN_POW);
        {
            let mut s = core.store().unwrap();
            ingest_ev(&mut s, &stranger_post_in_a, NOW);
        }
        assert!(matches!(
            core.community_vote(id_b.id, &stranger_post_in_a.id, Vote::Up),
            Err(Error::LinksIdentities)
        ));
    }
}
