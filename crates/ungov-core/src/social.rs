//! Feature 11.1: notes, replies, likes, profiles, relay lists, and the views over them.
//!
//! Drafts here go through [`crate::sync::publish`] (rounded time, no `client` tag, PoW,
//! outbox). Views read only the local database; counts come from the derived tables that
//! ingest maintains.

use nostr::event::{Event, EventId, Kind, Tag};
use nostr::key::PublicKey;
use nostr::nips::nip19::{FromBech32, Nip19Profile, ToBech32};
use nostr::types::RelayUrl;
use rusqlite::{OptionalExtension, params};
use ungov_proto::OnionUrl;
use ungov_proto::media::{
    KIND_BLOSSOM_SERVERS, KIND_PICTURE, MAX_IMETA_ALT_BYTES, MAX_NOTE_ATTACHMENTS,
    MAX_PICTURE_IMAGES, PublicImeta,
};

use crate::Error;
use crate::ingest::marked;
use crate::media::{
    MAX_CONTENT_WARNING_BYTES, MAX_PICTURE_TITLE_BYTES, MediaAttachment, ProfileMedia, UploadRef,
};
use crate::store::Store;
use crate::sync::Draft;

/// Longest note text, in bytes.
pub const MAX_NOTE: usize = 16 * 1024;
/// Most notes per page.
pub const MAX_PAGE: usize = 100;
/// Most notes returned for one thread.
pub const MAX_THREAD: usize = 1000;
/// Profile field limits, for our own profile and (cut) for received ones.
pub(crate) const MAX_NAME: usize = 64;
pub(crate) const MAX_ABOUT: usize = 1024;

/// Who wrote something. Names are not unique, so the UI always shows the fingerprint (and an
/// identicon drawn from the key) next to the name (guide 11.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Author {
    pub pubkey: PublicKey,
    pub name: Option<String>,
    pub fingerprint: String,
    /// Validated onion-only avatar reference from `kind:0`, if any.
    pub picture: Option<ProfileMedia>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub author: Author,
    pub about: Option<String>,
    /// Validated onion-only banner reference from `kind:0`, if any.
    pub banner: Option<ProfileMedia>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoteView {
    pub id: EventId,
    /// Event kind (`1` = text note, `20` = NIP-68 picture post).
    pub kind: u16,
    pub author: Author,
    pub created_at: u64,
    /// Optional NIP-68 `title` tag (truncated to `MAX_PICTURE_TITLE_BYTES`).
    pub title: Option<String>,
    /// Optional `content-warning` tag (truncated to `MAX_CONTENT_WARNING_BYTES`).
    pub content_warning: Option<String>,
    pub content: String,
    /// Validated public onion media attachments from `event_media`.
    pub media: Vec<MediaAttachment>,
    pub reply_to: Option<EventId>,
    pub root: Option<EventId>,
    /// Distinct likers among the people this identity follows (and itself).
    pub likes_followed: u32,
    /// All likers meeting the local PoW minimum; unverified (guide 11.1 "Counts").
    pub likes_total: u32,
    pub replies_followed: u32,
    pub replies_total: u32,
    pub liked_by_me: bool,
    /// `content` was cut to [`MAX_NOTE`] bytes.
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    pub notes: Vec<NoteView>,
    /// Per-note opaque cursor (`"{created_at}.{rowid}"`), matching `notes` 1:1 so an IPC layer
    /// that cuts a page on serialized JSON byte budget can still emit a valid `next` cursor.
    pub cursors: Vec<String>,
    /// Pass back to get the next (older) page; `None` at the end.
    pub next: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Thread {
    pub root: EventId,
    /// Root first (if stored), then replies oldest first.
    pub notes: Vec<NoteView>,
    /// Replies were left out to keep the response small.
    pub more: bool,
}

/// Short key fingerprint shown next to every name.
pub fn fingerprint(pk: &PublicKey) -> String {
    let h = pk.to_hex();
    format!("{} {}", &h[..4], &h[4..8])
}

fn tag(parts: &[&str]) -> Tag {
    Tag::parse(parts.iter().copied()).expect("non-empty tag")
}

/// Refuse to point one of this vault's identities at another (INV-6, P-11).
fn not_linking(store: &Store, me: &PublicKey, other: &PublicKey) -> Result<(), Error> {
    if other != me && store.identity_by_pubkey(other)?.is_some() {
        return Err(Error::LinksIdentities);
    }
    Ok(())
}

fn stored(store: &Store, id: &EventId) -> Result<Event, Error> {
    store.event(id)?.ok_or(Error::NoSuchEvent)
}

/// Validate one caller [`UploadRef`] against `identity`'s own `media_upload` rows (INV-1, INV-6).
pub(crate) fn resolve_upload_imeta(
    store: &Store,
    identity: i64,
    uref: &UploadRef,
) -> Result<PublicImeta, Error> {
    if let Some(alt) = &uref.alt
        && (alt.len() > MAX_IMETA_ALT_BYTES || alt.chars().any(|c| c.is_control() && c != '\n'))
    {
        return Err(Error::Invalid(
            "image alt text is too long or contains control characters",
        ));
    }
    let resolved = store
        .media_upload_resolve(identity, &uref.sha256)?
        .ok_or(Error::Invalid("unknown or unowned media upload"))?;
    Ok(PublicImeta {
        url: resolved.url,
        mime: resolved.mime,
        sha256: resolved.sha256,
        size: Some(resolved.size),
        dim: Some(resolved.dim),
        alt: uref.alt.clone().filter(|s| !s.is_empty()),
        fallbacks: resolved.fallbacks,
    })
}

/// Append primary onion blob URLs to `.content` per NIP-92, ensuring final length <= `MAX_NOTE`.
pub(crate) fn append_attachment_urls(text: &str, imetas: &[PublicImeta]) -> Result<String, Error> {
    let mut content = text.to_owned();
    for im in imetas {
        let url_str = im.url.to_string();
        if !content.contains(&url_str) {
            if !content.is_empty() && !content.ends_with('\n') {
                content.push('\n');
            }
            content.push_str(&url_str);
        }
    }
    if content.trim().is_empty() || content.len() > MAX_NOTE {
        return Err(Error::Invalid("note text is empty or too long"));
    }
    Ok(content)
}

/// Kind 1, optionally a NIP-10 reply: marked `root` and `reply` tags, and `p` tags for the
/// parent's author and everyone the parent tagged (minus ourselves). A reply that would tag or
/// point at another identity of this vault is refused rather than trimmed: a missing key in
/// an otherwise copied tag set is itself a sign of who wrote it (INV-6, P-11).
#[cfg(test)]
pub(crate) fn note(
    store: &Store,
    identity: i64,
    text: &str,
    reply_to: Option<&EventId>,
) -> Result<Draft, Error> {
    note_with_media(store, identity, text, reply_to, &[])
}

/// Kind 1 note or reply with optional NIP-92 `imeta` image attachments (`<= 4`).
pub(crate) fn note_with_media(
    store: &Store,
    identity: i64,
    text: &str,
    reply_to: Option<&EventId>,
    attachments: &[UploadRef],
) -> Result<Draft, Error> {
    if attachments.len() > MAX_NOTE_ATTACHMENTS {
        return Err(Error::Invalid("too many image attachments"));
    }
    if attachments.is_empty() && (text.trim().is_empty() || text.len() > MAX_NOTE) {
        return Err(Error::Invalid("note text is empty or too long"));
    }
    let me = store.identity_pubkey(identity)?;
    let mut imetas = Vec::with_capacity(attachments.len());
    for uref in attachments {
        imetas.push(resolve_upload_imeta(store, identity, uref)?);
    }
    let content = append_attachment_urls(text, &imetas)?;
    let mut tags = Vec::new();
    if let Some(parent) = reply_to {
        let parent = stored(store, parent)?;
        not_linking(store, &me, &parent.pubkey)?;
        let root = marked(&parent, "root").unwrap_or(parent.id);
        if let Some(r) = store.event(&root)? {
            not_linking(store, &me, &r.pubkey)?;
        }
        tags.push(tag(&["e", &root.to_hex(), "", "root"]));
        if root != parent.id {
            tags.push(tag(&["e", &parent.id.to_hex(), "", "reply"]));
        }
        let mut people = vec![parent.pubkey];
        people.extend(parent.tags.public_keys());
        people.sort();
        people.dedup();
        for pk in people {
            not_linking(store, &me, &pk)?;
            if pk != me {
                tags.push(tag(&["p", &pk.to_hex()]));
            }
        }
    }
    for im in &imetas {
        tags.push(im.to_tag());
    }
    Ok(Draft {
        kind: Kind::TextNote,
        content,
        tags,
    })
}

/// Kind 20 NIP-68 picture post (`title`, caption, `1..=10` verified `imeta` tags, optional
/// `content-warning`, plus deduplicated top-level `m` and `x` tags).
pub(crate) fn picture_draft(
    store: &Store,
    identity: i64,
    title: &str,
    content: &str,
    images: &[UploadRef],
    content_warning: Option<&str>,
) -> Result<Draft, Error> {
    let title = title.trim();
    if title.is_empty()
        || title.len() > MAX_PICTURE_TITLE_BYTES
        || title.chars().any(|c| c.is_control())
    {
        return Err(Error::Invalid(
            "picture title must be 1 to 200 bytes without control characters",
        ));
    }
    if content.len() > MAX_NOTE {
        return Err(Error::Invalid("picture caption is too long"));
    }
    if images.is_empty() || images.len() > MAX_PICTURE_IMAGES {
        return Err(Error::Invalid(
            "picture post must include between 1 and 10 images",
        ));
    }
    if let Some(cw) = content_warning
        && (cw.len() > MAX_CONTENT_WARNING_BYTES || cw.chars().any(|c| c.is_control()))
    {
        return Err(Error::Invalid(
            "content-warning must be at most 200 bytes without control characters",
        ));
    }
    store.identity_pubkey(identity)?;
    let mut imetas = Vec::with_capacity(images.len());
    for uref in images {
        imetas.push(resolve_upload_imeta(store, identity, uref)?);
    }
    let mut tags = Vec::with_capacity(2 + imetas.len() * 3);
    tags.push(tag(&["title", title]));
    if let Some(cw) = content_warning {
        tags.push(tag(&["content-warning", cw]));
    }
    let mut mimes = Vec::new();
    let mut hashes = Vec::new();
    for im in &imetas {
        tags.push(im.to_tag());
        if !mimes.contains(&im.mime) {
            mimes.push(im.mime.clone());
        }
        if !hashes.contains(&im.sha256) {
            hashes.push(im.sha256.clone());
        }
    }
    for m in &mimes {
        tags.push(tag(&["m", m]));
    }
    for x in &hashes {
        tags.push(tag(&["x", x]));
    }
    Ok(Draft {
        kind: Kind::Custom(KIND_PICTURE),
        content: content.to_owned(),
        tags,
    })
}

/// Kind 10063 NIP-B7 / BUD-03 user Blossom server list (onion URLs only).
pub(crate) fn blossom_server_list(store: &Store, identity: i64) -> Result<Draft, Error> {
    let tags = store
        .blossom_servers(identity)?
        .into_iter()
        .map(|s| tag(&["server", &s.url.to_string()]))
        .collect();
    Ok(Draft {
        kind: Kind::Custom(KIND_BLOSSOM_SERVERS),
        content: String::new(),
        tags,
    })
}

/// IDs of this identity's stored likes of `target`.
fn my_likes(store: &Store, me: &PublicKey, target: &EventId) -> Result<Vec<EventId>, Error> {
    let mut stmt = store.conn.prepare_cached(
        "SELECT e.id FROM reaction r JOIN event e ON e.rowid = r.event_rowid
          WHERE r.target = ? AND r.positive AND e.pubkey = ?",
    )?;
    let rows = stmt.query_map(
        params![target.as_bytes().as_slice(), me.as_bytes().as_slice()],
        |r| r.get::<_, Vec<u8>>(0),
    )?;
    rows.map(|id| EventId::from_slice(&id?).map_err(|_| Error::BadDatabase))
        .collect()
}

/// Kind 7 `+` on `target`, or `None` if this identity already likes it.
pub(crate) fn like(store: &Store, identity: i64, target: &EventId) -> Result<Option<Draft>, Error> {
    let me = store.identity_pubkey(identity)?;
    let target = stored(store, target)?;
    not_linking(store, &me, &target.pubkey)?;
    if !my_likes(store, &me, &target.id)?.is_empty() {
        return Ok(None);
    }
    Ok(Some(Draft {
        kind: Kind::Reaction,
        content: "+".into(),
        tags: vec![
            tag(&["e", &target.id.to_hex()]),
            tag(&["p", &target.pubkey.to_hex()]),
            tag(&["k", &target.kind.as_u16().to_string()]),
        ],
    }))
}

/// Deletion request for this identity's likes of `target`, or `None` if there are none.
pub(crate) fn unlike(
    store: &Store,
    identity: i64,
    target: &EventId,
) -> Result<Option<Draft>, Error> {
    let me = store.identity_pubkey(identity)?;
    let likes = my_likes(store, &me, target)?;
    if likes.is_empty() {
        return Ok(None);
    }
    Ok(Some(deletion_of(&likes, Kind::Reaction)))
}

fn deletion_of(ids: &[EventId], kind: Kind) -> Draft {
    let mut tags: Vec<Tag> = ids.iter().map(|id| tag(&["e", &id.to_hex()])).collect();
    tags.push(tag(&["k", &kind.as_u16().to_string()]));
    Draft {
        kind: Kind::EventDeletion,
        content: String::new(),
        tags,
    }
}

/// NIP-09 deletion of one of this identity's own events.
pub(crate) fn deletion(store: &Store, identity: i64, id: &EventId) -> Result<Draft, Error> {
    let me = store.identity_pubkey(identity)?;
    let event = stored(store, id)?;
    if event.pubkey != me {
        return Err(Error::NotYours);
    }
    // Every copy: a re-mined note exists under two IDs on different relays.
    Ok(deletion_of(&store.remined_group(&event.id)?, event.kind))
}

/// Kind 0 with `name`, `about`, and optional verified onion `picture`/`banner` + `imeta` tags.
pub(crate) fn profile_draft_with_media(
    store: &Store,
    identity: i64,
    name: Option<&str>,
    about: Option<&str>,
    picture: Option<&UploadRef>,
    banner: Option<&UploadRef>,
) -> Result<Draft, Error> {
    let bad = |s: Option<&str>, max: usize| {
        s.is_some_and(|s| s.chars().count() > max || s.chars().any(|c| c.is_control() && c != '\n'))
    };
    if bad(name, MAX_NAME) || bad(about, MAX_ABOUT) {
        return Err(Error::Invalid(
            "name or about too long or has control characters",
        ));
    }
    let mut json = serde_json::Map::new();
    if let Some(n) = name {
        json.insert("name".into(), n.into());
    }
    if let Some(a) = about {
        json.insert("about".into(), a.into());
    }
    let mut tags = Vec::new();
    if let Some(pic) = picture {
        let im = resolve_upload_imeta(store, identity, pic)?;
        json.insert("picture".into(), im.url.to_string().into());
        tags.push(im.to_tag());
    }
    if let Some(ban) = banner {
        let im = resolve_upload_imeta(store, identity, ban)?;
        json.insert("banner".into(), im.url.to_string().into());
        tags.push(im.to_tag());
    }
    Ok(Draft {
        kind: Kind::Metadata,
        content: serde_json::Value::Object(json).to_string(),
        tags,
    })
}

/// Kind 0 with only `name` and `about` (guide 11.1).
pub(crate) fn profile_draft(name: Option<&str>, about: Option<&str>) -> Result<Draft, Error> {
    let bad = |s: Option<&str>, max: usize| {
        s.is_some_and(|s| s.chars().count() > max || s.chars().any(|c| c.is_control() && c != '\n'))
    };
    if bad(name, MAX_NAME) || bad(about, MAX_ABOUT) {
        return Err(Error::Invalid(
            "name or about too long or has control characters",
        ));
    }
    let mut json = serde_json::Map::new();
    if let Some(n) = name {
        json.insert("name".into(), n.into());
    }
    if let Some(a) = about {
        json.insert("about".into(), a.into());
    }
    Ok(Draft {
        kind: Kind::Metadata,
        content: serde_json::Value::Object(json).to_string(),
        tags: vec![],
    })
}

/// Kind 10002 listing the identity's relays (onion URLs only, NIP-65 markers).
pub(crate) fn relay_list(store: &Store, identity: i64) -> Result<Draft, Error> {
    let tags = store
        .relays(identity)?
        .into_iter()
        .map(|r| {
            let url = r.url.to_string();
            match (r.read, r.write) {
                (true, false) => tag(&["r", &url, "read"]),
                (false, true) => tag(&["r", &url, "write"]),
                _ => tag(&["r", &url]),
            }
        })
        .collect();
    Ok(Draft {
        kind: Kind::RelayList,
        content: String::new(),
        tags,
    })
}

/// The identity's DM inbox relays (kind 10050, NIP-17), sorted.
pub(crate) fn inbox_urls(store: &Store, identity: i64) -> Result<Vec<String>, Error> {
    let mut urls: Vec<String> = store
        .relays(identity)?
        .into_iter()
        .filter(|r| r.inbox)
        .map(|r| r.url.to_string())
        .collect();
    urls.sort();
    Ok(urls)
}

pub(crate) fn inbox_list(urls: &[String]) -> Draft {
    Draft {
        kind: Kind::InboxRelays,
        content: String::new(),
        tags: urls.iter().map(|u| tag(&["relay", u])).collect(),
    }
}

/// `nprofile` for sharing an identity: its key and its write relays as hints.
pub fn share(store: &Store, identity: i64) -> Result<String, Error> {
    let me = store.identity_pubkey(identity)?;
    let hints = store
        .relays(identity)?
        .into_iter()
        .filter(|r| r.write)
        .filter_map(|r| RelayUrl::parse(&r.url.to_string()).ok());
    Nip19Profile::new(me, hints)
        .to_bech32()
        .map_err(|_| Error::Invalid("cannot encode nprofile"))
}

/// A key given as `npub`, hex or `nprofile`. Relay hints come back as candidates only; only
/// onion URLs survive (P-7).
pub fn parse_contact(s: &str) -> Result<(PublicKey, Vec<OnionUrl>), Error> {
    let s = s.trim();
    if s.starts_with("nprofile1") {
        let p = Nip19Profile::from_bech32(s).map_err(|_| Error::Invalid("bad nprofile"))?;
        let hints = p
            .relays
            .iter()
            .filter_map(|u| u.as_str().trim_end_matches('/').parse().ok())
            .collect();
        return Ok((p.public_key, hints));
    }
    let pk = PublicKey::parse(s).map_err(|_| Error::Invalid("bad public key"))?;
    Ok((pk, vec![]))
}

pub fn author(store: &Store, pk: &PublicKey) -> Result<Author, Error> {
    Ok(profile(store, pk)?.author)
}

pub fn profile(store: &Store, pk: &PublicKey) -> Result<Profile, Error> {
    let row: Option<(Option<String>, Option<String>)> = store
        .conn
        .prepare_cached("SELECT name, about FROM profile WHERE pubkey = ?")?
        .query_row([pk.as_bytes().as_slice()], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    let (name, about) = row.unwrap_or_default();
    let picture = store.profile_media(pk, "picture")?;
    let banner = store.profile_media(pk, "banner")?;
    Ok(Profile {
        author: Author {
            pubkey: *pk,
            name,
            fingerprint: fingerprint(pk),
            picture,
        },
        about,
        banner,
    })
}

/// Authors this identity counts as "people you follow": its follows and itself.
const FOLLOWED: &str =
    "(e.pubkey = ?2 OR e.pubkey IN (SELECT pubkey FROM follow WHERE identity_id = ?3))";

fn view(
    store: &Store,
    identity: i64,
    me: &PublicKey,
    rowid: i64,
    raw: &str,
) -> Result<NoteView, Error> {
    let e = Event::from_json(raw).map_err(|_| Error::BadDatabase)?;
    let c = &store.conn;
    let id = |b: Option<Vec<u8>>| b.and_then(|b| EventId::from_slice(&b).ok());
    let (reply_to, root) = c
        .prepare_cached("SELECT parent_id, root_id FROM thread_edge WHERE child_rowid = ?")?
        .query_row([rowid], |r| Ok((id(r.get(0)?), id(r.get(1)?))))
        .optional()?
        .unwrap_or_default();
    let (replies_total, likes_total): (i64, i64) = c
        .prepare_cached("SELECT reply_count, like_count FROM note_stat WHERE event_id = ?")?
        .query_row([e.id.as_bytes().as_slice()], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?
        .unwrap_or((0, 0));
    let args = params![
        e.id.as_bytes().as_slice(),
        me.as_bytes().as_slice(),
        identity
    ];
    let likes_followed: i64 = c
        .prepare_cached(&format!(
            "SELECT count(DISTINCT e.pubkey) FROM reaction r JOIN event e ON e.rowid = r.event_rowid
              WHERE r.target = ?1 AND r.positive AND {FOLLOWED}"
        ))?
        .query_row(args, |r| r.get(0))?;
    let replies_followed: i64 = c
        .prepare_cached(&format!(
            "SELECT count(*) FROM thread_edge t JOIN event e ON e.rowid = t.child_rowid
              WHERE t.parent_id = ?1 AND {FOLLOWED}
                AND e.id NOT IN (SELECT old_id FROM remined)"
        ))?
        .query_row(args, |r| r.get(0))?;
    let liked_by_me = !my_likes(store, me, &e.id)?.is_empty();
    let kind = e.kind.as_u16();
    let tag_val = |name: &str, max: usize| {
        e.tags.iter().find_map(|t| match t.as_slice() {
            [k, v, ..] if k == name => Some(v[..v.floor_char_boundary(max)].to_owned()),
            [k] if k == name && name == "content-warning" => Some(String::new()),
            _ => None,
        })
    };
    let title = (kind == KIND_PICTURE)
        .then(|| tag_val("title", MAX_PICTURE_TITLE_BYTES))
        .flatten();
    let content_warning = tag_val("content-warning", MAX_CONTENT_WARNING_BYTES);
    let media = store.event_media_for_rowid(rowid, "attachment")?;
    Ok(NoteView {
        id: e.id,
        kind,
        author: author(store, &e.pubkey)?,
        created_at: e.created_at.as_secs(),
        title,
        content_warning,
        truncated: e.content.len() > MAX_NOTE,
        content: e.content[..e.content.floor_char_boundary(MAX_NOTE)].to_owned(),
        media,
        reply_to,
        root,
        likes_followed: likes_followed as u32,
        likes_total: likes_total as u32,
        replies_followed: replies_followed as u32,
        replies_total: replies_total as u32,
        liked_by_me,
    })
}

/// Public only for the fuzz targets in `fuzz/`.
#[doc(hidden)]
pub fn parse_cursor(cursor: Option<&str>) -> Result<(i64, i64), Error> {
    let Some(c) = cursor else {
        return Ok((i64::MAX, i64::MAX));
    };
    c.split_once('.')
        .and_then(|(t, r)| Some((t.parse().ok()?, r.parse().ok()?)))
        .ok_or(Error::Invalid("bad cursor"))
}

/// Run a page query whose `?1` is the identity's key, `?2` the identity, `?3`/`?4` the cursor,
/// `?5` the limit and (optionally) `?6` a relay; rows are `(rowid, created_at, raw)`.
fn page(
    store: &Store,
    identity: i64,
    sql: &str,
    // `?6` in `sql`, if any.
    extra: Option<rusqlite::types::Value>,
    cursor: Option<&str>,
    limit: usize,
) -> Result<Page, Error> {
    let me = store.identity_pubkey(identity)?;
    let (t, r) = parse_cursor(cursor)?;
    let limit = limit.clamp(1, MAX_PAGE);
    let mut args: Vec<rusqlite::types::Value> = vec![
        me.as_bytes().to_vec().into(),
        identity.into(),
        t.into(),
        r.into(),
        (limit as i64).into(),
    ];
    args.extend(extra);
    let mut stmt = store.conn.prepare_cached(sql)?;
    let rows: Vec<(i64, i64, String)> = stmt
        .query_map(rusqlite::params_from_iter(args), |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?
        .collect::<Result<_, _>>()?;
    let (notes, cut) = within_budget(&rows, |(rowid, _, raw)| {
        view(store, identity, &me, *rowid, raw)
    })?;
    let cursors: Vec<String> = rows
        .iter()
        .take(notes.len())
        .map(|(rowid, at, _)| format!("{at}.{rowid}"))
        .collect();
    let next = (cut || rows.len() == limit)
        .then(|| cursors.last().cloned())
        .flatten();
    Ok(Page {
        notes,
        cursors,
        next,
    })
}

/// Bytes of text one response may carry (content, names, abouts), so a page stays well under
/// the IPC line limit even with JSON escaping (6 bytes per control character at worst).
pub(crate) const RESPONSE_TEXT: usize = 128 * 1024;

/// Views of `rows` until their text exceeds [`RESPONSE_TEXT`] (always at least one).
/// Returns whether rows were left out.
fn within_budget<R>(
    rows: &[R],
    view: impl Fn(&R) -> Result<NoteView, Error>,
) -> Result<(Vec<NoteView>, bool), Error> {
    let mut out = Vec::new();
    let mut used = 0;
    for row in rows {
        let v = view(row)?;
        let media_bytes: usize = v
            .media
            .iter()
            .map(|m| 256 + m.alt.as_ref().map_or(0, String::len) + m.fallbacks.len() * 140)
            .sum();
        let size = v.content.len()
            + v.author.name.as_ref().map_or(0, String::len)
            + v.title.as_ref().map_or(0, String::len)
            + v.content_warning.as_ref().map_or(0, String::len)
            + media_bytes;
        if !out.is_empty() && used + size > RESPONSE_TEXT {
            return Ok((out, true));
        }
        used += size;
        out.push(v);
    }
    Ok((out, false))
}

/// Not muted, and not the original of a re-mined copy (that copy is shown instead).
const NOT_MUTED: &str = "e.pubkey NOT IN (SELECT pubkey FROM mute WHERE identity_id = ?2)
    AND e.id NOT IN (SELECT old_id FROM remined)";

/// Strangers' notes need the local PoW minimum to be shown (P-10); the identity's own and
/// followed authors' do not. `?1` is the identity's key, `?2` the identity.
const _: () = assert!(crate::ingest::LOCAL_MIN_POW == 16, "update TRUSTED");
const TRUSTED: &str = "(e.pow >= 16 OR e.pubkey = ?1
    OR e.pubkey IN (SELECT pubkey FROM follow WHERE identity_id = ?2))";

/// Home feed: notes and picture posts by the people this identity follows and by itself,
/// newest first.
pub fn home(
    store: &Store,
    identity: i64,
    cursor: Option<&str>,
    limit: usize,
) -> Result<Page, Error> {
    let sql = format!(
        "SELECT e.rowid, e.created_at, e.raw FROM event e
          WHERE e.kind IN (1, 20)
            AND (e.pubkey = ?1 OR e.pubkey IN (SELECT pubkey FROM follow WHERE identity_id = ?2))
            AND {NOT_MUTED} AND (e.created_at, e.rowid) < (?3, ?4)
          ORDER BY e.created_at DESC, e.rowid DESC LIMIT ?5"
    );
    page(store, identity, &sql, None, cursor, limit)
}

/// Relay view: notes and picture posts received from one relay, newest first (guide 11.1).
pub fn relay_view(
    store: &Store,
    identity: i64,
    relay: i64,
    cursor: Option<&str>,
    limit: usize,
) -> Result<Page, Error> {
    let sql = format!(
        "SELECT e.rowid, e.created_at, e.raw FROM event e
           JOIN seen_on s ON s.event_rowid = e.rowid AND s.relay_id = ?6
          WHERE e.kind IN (1, 20) AND {NOT_MUTED} AND {TRUSTED}
            AND (e.created_at, e.rowid) < (?3, ?4)
          ORDER BY e.created_at DESC, e.rowid DESC LIMIT ?5"
    );
    page(store, identity, &sql, Some(relay.into()), cursor, limit)
}

/// Profile notes: what this device holds by one author, newest first, with the relay view's
/// rules (muted authors and strangers below the PoW minimum left out). Nothing is fetched.
/// Another identity of this vault shows none: its unsent notes are in the store too (INV-6).
// shortcut: local only, nothing fetched; add a Oneshot read of the author's relays (as
// `fetch_thread`) if profiles look empty in practice.
pub fn author_notes(
    store: &Store,
    identity: i64,
    author: &PublicKey,
    cursor: Option<&str>,
    limit: usize,
) -> Result<Page, Error> {
    let sql = format!(
        "SELECT e.rowid, e.created_at, e.raw FROM event e
          WHERE e.kind IN (1, 20) AND e.pubkey = ?6 AND {NOT_MUTED} AND {TRUSTED}
            AND (e.pubkey = ?1 OR e.pubkey NOT IN (SELECT pubkey FROM identity))
            AND (e.created_at, e.rowid) < (?3, ?4)
          ORDER BY e.created_at DESC, e.rowid DESC LIMIT ?5"
    );
    let key = author.as_bytes().to_vec();
    page(store, identity, &sql, Some(key.into()), cursor, limit)
}

/// The thread `id` belongs to: its root, then every stored reply under that root.
pub fn root_of(store: &Store, id: &EventId) -> Result<EventId, Error> {
    let root: Option<Vec<u8>> = store
        .conn
        .prepare_cached(
            "SELECT t.root_id FROM thread_edge t JOIN event e ON e.rowid = t.child_rowid
              WHERE e.id = ?",
        )?
        .query_row([id.as_bytes().as_slice()], |r| r.get(0))
        .optional()?;
    Ok(root
        .and_then(|r| EventId::from_slice(&r).ok())
        .unwrap_or(*id))
}

pub fn thread(store: &Store, identity: i64, id: &EventId) -> Result<Thread, Error> {
    let me = store.identity_pubkey(identity)?;
    let root = root_of(store, id)?;
    let mut stmt = store.conn.prepare_cached(&format!(
        "SELECT e.rowid, e.raw FROM event e
          WHERE e.kind IN (1, 20) AND {NOT_MUTED}
            AND (e.id = ?3 OR (e.rowid IN (SELECT child_rowid FROM thread_edge WHERE root_id = ?3)
                               AND {TRUSTED}))
          ORDER BY e.id = ?3 DESC, e.created_at, e.rowid LIMIT ?4"
    ))?;
    let rows: Vec<(i64, String)> = stmt
        .query_map(
            params![
                me.as_bytes().as_slice(),
                identity,
                root.as_bytes().as_slice(),
                MAX_THREAD as i64
            ],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?
        .collect::<Result<_, _>>()?;
    let (notes, more) = within_budget(&rows, |(rowid, raw)| {
        view(store, identity, &me, *rowid, raw)
    })?;
    Ok(Thread { root, notes, more })
}

#[cfg(test)]
mod tests {
    use nostr::key::Keys;
    use secrecy::SecretBox;

    use super::*;
    use crate::ingest::{self, Ingested, LOCAL_MIN_POW};
    use crate::sync::outbox::sign;

    const NOW: u64 = 1_700_000_000;

    struct T {
        _dir: tempfile::TempDir,
        s: Store,
        at: u64,
    }

    impl T {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let s = Store::open(
                &dir.path().join("main.db"),
                &SecretBox::new(Box::new([7; 32])),
            )
            .unwrap();
            Self {
                _dir: dir,
                s,
                at: NOW - 1000,
            }
        }

        fn identity(&mut self) -> (i64, Keys) {
            let id = self.s.identity_create(None, NOW).unwrap().id;
            (id, Keys::new(self.s.identity_secret(id).unwrap()))
        }

        /// Sign and ingest; each call one second later than the last.
        fn put(&mut self, keys: &Keys, draft: Draft, bits: u8) -> EventId {
            self.at += 1;
            let e = sign(keys, draft, self.at, bits).unwrap();
            let r = ingest::ingest(&mut self.s, &e.as_json(), None, NOW).unwrap();
            assert!(matches!(r, Ingested::Stored(_)), "{r:?}");
            e.id
        }

        fn note(&mut self, keys: &Keys, text: &str, tags: Vec<Tag>, bits: u8) -> EventId {
            let d = Draft {
                kind: Kind::TextNote,
                content: text.into(),
                tags,
            };
            self.put(keys, d, bits)
        }

        fn view(&self, identity: i64, id: &EventId) -> NoteView {
            let t = thread(&self.s, identity, id).unwrap();
            t.notes.into_iter().find(|n| &n.id == id).unwrap()
        }
    }

    fn values(d: &Draft, name: &str) -> Vec<Vec<String>> {
        d.tags
            .iter()
            .filter(|t| t.kind() == name)
            .map(|t| t.as_slice().to_vec())
            .collect()
    }

    #[test]
    fn replies_mark_root_and_parent_and_copy_p_tags() {
        let mut t = T::new();
        let (alice, ak) = t.identity();
        let (_, alice2) = t.identity();
        let (bob, carol) = (Keys::generate(), Keys::generate());
        let root = t.note(&bob, "root", vec![], 0);
        let mid = t.note(
            &carol,
            "mid",
            vec![
                tag(&["e", &root.to_hex(), "", "root"]),
                tag(&["p", &bob.public_key().to_hex()]),
                tag(&["p", &ak.public_key().to_hex()]),
            ],
            0,
        );

        let to_root = note(&t.s, alice, "hi", Some(&root)).unwrap();
        assert_eq!(values(&to_root, "e"), [["e", &root.to_hex(), "", "root"]]);

        let d = note(&t.s, alice, "hi", Some(&mid)).unwrap();
        assert_eq!(
            values(&d, "e"),
            [
                ["e", &root.to_hex(), "", "root"],
                ["e", &mid.to_hex(), "", "reply"]
            ]
        );
        let mut want = vec![bob.public_key().to_hex(), carol.public_key().to_hex()];
        want.sort();
        let mut got: Vec<String> = values(&d, "p").into_iter().map(|t| t[1].clone()).collect();
        got.sort();
        assert_eq!(got, want, "parent author and its p tags, minus ourselves");

        // A parent that tags another identity of this vault: refused, not silently trimmed.
        let tags_a2 = t.note(
            &carol,
            "tags a2",
            vec![
                tag(&["e", &root.to_hex(), "", "root"]),
                tag(&["p", &alice2.public_key().to_hex()]),
            ],
            0,
        );
        assert!(matches!(
            note(&t.s, alice, "x", Some(&tags_a2)),
            Err(Error::LinksIdentities)
        ));
        // A thread rooted at another identity's note: refused too.
        let a2_root = t.note(&alice2, "a2 root", vec![], 0);
        let under = t.note(
            &carol,
            "under",
            vec![tag(&["e", &a2_root.to_hex(), "", "root"])],
            0,
        );
        assert!(matches!(
            note(&t.s, alice, "x", Some(&under)),
            Err(Error::LinksIdentities)
        ));

        assert!(matches!(
            note(&t.s, alice, " ", None),
            Err(Error::Invalid(_))
        ));
        let long = "x".repeat(MAX_NOTE + 1);
        assert!(matches!(
            note(&t.s, alice, &long, None),
            Err(Error::Invalid(_))
        ));
        let missing = EventId::from_byte_array([9; 32]);
        assert!(matches!(
            note(&t.s, alice, "x", Some(&missing)),
            Err(Error::NoSuchEvent)
        ));
    }

    #[test]
    fn strangers_need_pow_and_big_texts_are_cut() {
        let mut t = T::new();
        let (alice, _) = t.identity();
        let (bob, spam, honest) = (Keys::generate(), Keys::generate(), Keys::generate());
        t.s.follow_add(alice, &bob.public_key()).unwrap();
        let root = t.note(&bob, "root", vec![], 0);
        let re = |id: &EventId| vec![tag(&["e", &id.to_hex(), "", "root"])];
        let junk = t.note(&spam, "junk", re(&root), 0);
        let fine = t.note(&honest, "fine", re(&root), LOCAL_MIN_POW);
        let ids: Vec<EventId> = thread(&t.s, alice, &root)
            .unwrap()
            .notes
            .iter()
            .map(|n| n.id)
            .collect();
        assert_eq!(ids, [root, fine], "zero-PoW stranger hidden");
        assert!(!ids.contains(&junk));

        // Huge notes: each cut to MAX_NOTE, and a response stops at the text budget.
        let big = "é".repeat(MAX_NOTE); // 2 bytes each: twice the limit
        for _ in 0..20 {
            t.note(&bob, &big, vec![], 0);
        }
        let page = home(&t.s, alice, None, 100).unwrap();
        assert!(
            page.notes
                .iter()
                .all(|n| n.content.len() <= MAX_NOTE && n.truncated)
        );
        assert!(
            page.notes.len() < 20 && page.next.is_some(),
            "{}",
            page.notes.len()
        );
        let rest = home(&t.s, alice, page.next.as_deref(), 100).unwrap();
        assert!(!rest.notes.is_empty());
        assert!(rest.notes.iter().all(|n| !page.notes.contains(n)));
    }

    #[test]
    fn nothing_links_two_identities_of_the_vault() {
        let mut t = T::new();
        let (alice, _) = t.identity();
        let (alice2_id, alice2) = t.identity();
        let theirs = t.note(&alice2, "mine", vec![], 0);
        assert!(matches!(
            note(&t.s, alice, "x", Some(&theirs)),
            Err(Error::LinksIdentities)
        ));
        assert!(matches!(
            like(&t.s, alice, &theirs),
            Err(Error::LinksIdentities)
        ));
        assert!(matches!(
            deletion(&t.s, alice, &theirs),
            Err(Error::NotYours)
        ));
        assert!(deletion(&t.s, alice2_id, &theirs).is_ok());
        // Replying to oneself is fine.
        assert!(note(&t.s, alice2_id, "x", Some(&theirs)).is_ok());
    }

    #[test]
    fn like_once_unlike_deletes_and_counts_follow_the_rules() {
        let mut t = T::new();
        let (alice, ak) = t.identity();
        let (bob, dave, erin) = (Keys::generate(), Keys::generate(), Keys::generate());
        t.s.follow_add(alice, &bob.public_key()).unwrap();
        let root = t.note(&bob, "root", vec![], 0);

        let d = like(&t.s, alice, &root).unwrap().unwrap();
        assert_eq!(d.content, "+");
        assert_eq!(values(&d, "k"), [["k", "1"]]);
        assert_eq!(values(&d, "p"), [["p", &bob.public_key().to_hex()]]);
        t.put(&ak, d, LOCAL_MIN_POW);
        assert!(
            like(&t.s, alice, &root).unwrap().is_none(),
            "liking again is a no-op"
        );

        // Not followed, with PoW: total only. Without PoW: neither.
        let plus = |target: &EventId| Draft {
            kind: Kind::Reaction,
            content: "+".into(),
            tags: vec![tag(&["e", &target.to_hex()])],
        };
        t.put(&dave, plus(&root), LOCAL_MIN_POW);
        t.put(&erin, plus(&root), 0);
        // A followed reply with PoW counts in both.
        t.note(
            &bob,
            "re",
            vec![tag(&["e", &root.to_hex(), "", "root"])],
            LOCAL_MIN_POW,
        );

        let v = t.view(alice, &root);
        assert_eq!(
            (
                v.likes_followed,
                v.likes_total,
                v.replies_followed,
                v.replies_total
            ),
            (1, 2, 1, 1)
        );
        assert!(v.liked_by_me);

        let undo = unlike(&t.s, alice, &root).unwrap().unwrap();
        assert_eq!(undo.kind, Kind::EventDeletion);
        assert_eq!(values(&undo, "k"), [["k", "7"]]);
        t.put(&ak, undo, LOCAL_MIN_POW);
        let v = t.view(alice, &root);
        assert_eq!(
            (v.likes_followed, v.likes_total, v.liked_by_me),
            (0, 1, false)
        );
        assert!(unlike(&t.s, alice, &root).unwrap().is_none());
    }

    #[test]
    fn home_is_newest_first_paged_and_muted() {
        let mut t = T::new();
        let (alice, ak) = t.identity();
        let (bob, carol, dave) = (Keys::generate(), Keys::generate(), Keys::generate());
        t.s.follow_add(alice, &bob.public_key()).unwrap();
        t.s.follow_add(alice, &carol.public_key()).unwrap();
        let mut want = vec![];
        for (k, text) in [
            (&bob, "b1"),
            (&carol, "c1"),
            (&dave, "d1"),
            (&bob, "b2"),
            (&ak, "a1"),
        ] {
            let id = t.note(k, text, vec![], 0);
            if text != "d1" {
                want.push(id);
            }
        }
        want.reverse();

        let mut got = vec![];
        let mut cursor = None;
        loop {
            let p = home(&t.s, alice, cursor.as_deref(), 2).unwrap();
            got.extend(p.notes.iter().map(|n| n.id));
            match p.next {
                Some(c) => cursor = Some(c),
                None => break,
            }
        }
        assert_eq!(got, want);
        assert!(matches!(
            home(&t.s, alice, Some("x"), 2),
            Err(Error::Invalid(_))
        ));

        t.s.mute_add(alice, &carol.public_key()).unwrap();
        assert_eq!(home(&t.s, alice, None, 100).unwrap().notes.len(), 3);
    }

    #[test]
    fn author_notes_follow_the_relay_view_rules_and_page() {
        let mut t = T::new();
        let (alice, ak) = t.identity();
        let (_, other) = t.identity();
        t.note(&other, "never sent", vec![], LOCAL_MIN_POW);
        let (stranger, friend) = (Keys::generate(), Keys::generate());
        t.note(&stranger, "weak", vec![], 0);
        let strong = t.note(&stranger, "strong", vec![], LOCAL_MIN_POW);
        let f: Vec<EventId> = (0..3)
            .map(|i| t.note(&friend, &i.to_string(), vec![], 0))
            .collect();
        t.note(&ak, "mine", vec![], 0);
        let ids = |s: &Store, pk: &PublicKey, cursor: Option<&str>, limit| {
            let p = author_notes(s, alice, pk, cursor, limit).unwrap();
            (p.notes.iter().map(|n| n.id).collect::<Vec<_>>(), p.next)
        };
        assert_eq!(ids(&t.s, &stranger.public_key(), None, 50).0, [strong]);
        assert!(
            ids(&t.s, &friend.public_key(), None, 50).0.is_empty(),
            "not followed, no PoW"
        );

        t.s.follow_add(alice, &friend.public_key()).unwrap();
        let (first, next) = ids(&t.s, &friend.public_key(), None, 2);
        assert_eq!(first, [f[2], f[1]]);
        let (rest, end) = ids(&t.s, &friend.public_key(), next.as_deref(), 2);
        assert_eq!((rest, end), (vec![f[0]], None));
        assert_eq!(ids(&t.s, &ak.public_key(), None, 50).0.len(), 1);
        assert!(
            ids(&t.s, &other.public_key(), None, 50).0.is_empty(),
            "another identity's"
        );

        t.s.mute_add(alice, &stranger.public_key()).unwrap();
        assert!(ids(&t.s, &stranger.public_key(), None, 50).0.is_empty());
    }

    #[test]
    fn profile_has_only_name_and_about() {
        let mut t = T::new();
        let (alice, ak) = t.identity();
        let d = profile_draft(Some("Al"), Some("hello")).unwrap();
        assert_eq!(d.content, r#"{"about":"hello","name":"Al"}"#);
        t.put(&ak, d, 0);
        let p = profile(&t.s, &ak.public_key()).unwrap();
        assert_eq!(
            (p.author.name.as_deref(), p.about.as_deref()),
            (Some("Al"), Some("hello"))
        );
        assert_eq!(p.author.fingerprint.len(), 9);
        assert!(profile_draft(Some(&"n".repeat(65)), None).is_err());
        assert!(profile_draft(Some("a\u{7}"), None).is_err());
        let _ = alice;
    }

    #[test]
    fn share_and_follow_round_trip_with_onion_hints_only() {
        let mut t = T::new();
        let (alice, ak) = t.identity();
        let url: OnionUrl = format!(
            "ws://{}",
            ungov_proto::OnionV3Addr::from_public_key([3; 32])
        )
        .parse()
        .unwrap();
        t.s.relay_add(alice, &url, true, true, false).unwrap();
        let s = share(&t.s, alice).unwrap();
        let (pk, hints) = parse_contact(&s).unwrap();
        assert_eq!((pk, hints), (ak.public_key(), vec![url.clone()]));

        let clearnet = Nip19Profile::new(
            ak.public_key(),
            [RelayUrl::parse("wss://example.com").unwrap()],
        )
        .to_bech32()
        .unwrap();
        assert_eq!(
            parse_contact(&clearnet).unwrap().1,
            vec![],
            "P-7: onion hints only"
        );
        let npub = ak.public_key().to_bech32().unwrap();
        assert_eq!(parse_contact(&npub).unwrap().0, ak.public_key());
        assert!(parse_contact("nope").is_err());

        let list = relay_list(&t.s, alice).unwrap();
        assert_eq!(values(&list, "r"), [["r", &url.to_string()]]);
    }

    #[test]
    fn a_remined_note_shows_once_and_deletes_everywhere() {
        let mut t = T::new();
        let (alice, ak) = t.identity();
        let bob = Keys::generate();
        t.s.follow_add(alice, &bob.public_key()).unwrap();
        let root = t.note(&bob, "root", vec![], 0);
        let re = vec![tag(&["e", &root.to_hex(), "", "root"])];
        let old = t.note(&ak, "reply", re.clone(), 0);
        // The re-mined copy, as the engine records it: pair first, then ingest.
        t.at += 1;
        let copy = sign(
            &ak,
            Draft {
                kind: Kind::TextNote,
                content: "reply".into(),
                tags: re,
            },
            t.at,
            LOCAL_MIN_POW,
        )
        .unwrap();
        t.s.remined(&old, &copy).unwrap();
        ingest::ingest(&mut t.s, &copy.as_json(), None, NOW).unwrap();

        let ids: Vec<EventId> = home(&t.s, alice, None, 100)
            .unwrap()
            .notes
            .iter()
            .map(|n| n.id)
            .collect();
        assert_eq!(ids, [copy.id, root], "one copy only");
        let v = t.view(alice, &root);
        assert_eq!(
            (v.replies_followed, v.replies_total),
            (1, 1),
            "counted once"
        );

        let d = deletion(&t.s, alice, &copy.id).unwrap();
        let mut tagged: Vec<String> = values(&d, "e").into_iter().map(|t| t[1].clone()).collect();
        tagged.sort();
        let mut want = vec![old.to_hex(), copy.id.to_hex()];
        want.sort();
        assert_eq!(tagged, want, "both copies deleted");
    }

    /// Measurement, not a check (guide 16.2: ingest ≥ 2,000 verified events/s):
    /// `cargo test --release -p ungov-core ingest_rate -- --ignored --nocapture`.
    #[test]
    #[ignore = "measurement; prints ingest and feed timings"]
    fn ingest_rate_and_feed_page_on_this_machine() {
        use std::time::Instant;
        let mut t = T::new();
        let (alice, _) = t.identity();
        let authors: Vec<Keys> = (0..50).map(|_| Keys::generate()).collect();
        for k in &authors[..25] {
            t.s.follow_add(alice, &k.public_key()).unwrap();
        }
        let n = 20_000;
        let raws: Vec<String> = (0..n)
            .map(|i| {
                let d = Draft {
                    kind: Kind::TextNote,
                    content: format!("note {i}"),
                    tags: vec![],
                };
                sign(&authors[i % authors.len()], d, NOW - 100_000 + i as u64, 0)
                    .unwrap()
                    .as_json()
            })
            .collect();
        let start = Instant::now();
        for raw in &raws {
            ingest::ingest(&mut t.s, raw, Some(1), NOW).unwrap();
        }
        let secs = start.elapsed().as_secs_f64();
        println!(
            "ingest: {n} events in {secs:.2} s = {:.0} events/s",
            n as f64 / secs
        );
        let start = Instant::now();
        let page = home(&t.s, alice, None, 50).unwrap();
        println!(
            "home feed, first page of {} at {n} stored events: {:.1} ms",
            page.notes.len(),
            start.elapsed().as_secs_f64() * 1000.0
        );
        let start = Instant::now();
        let deep = home(&t.s, alice, page.next.as_deref(), 50).unwrap();
        println!(
            "next page ({}): {:.1} ms",
            deep.notes.len(),
            start.elapsed().as_secs_f64() * 1000.0
        );
    }
}
