//! Images (Phase 8, `docs/MEDIA_DESIGN.md` §9). The app never loads a URL: it asks the daemon to
//! fetch a target it names by local ID (`media.fetch`), then for display bytes of the verified
//! cached blob (`media.image`, re-encoded PNG/JPEG `<= 600 KiB`), and decodes those here.
//!
//! Nothing is fetched because content arrived (INV-4). A card loads when the user clicks it, or,
//! with auto-fetch on, once it has been on screen for a moment in a followed or joined view; the
//! daemon applies its own rules again (strangers, content warnings, sizeless media, the cap).
//! Already cached images are shown when on screen: the daemon answers those from its cache
//! before any download rule, so they cost no network.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Cursor, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use iced::widget::image::Handle;
use iced::widget::{
    Space, button, column, container, image, mouse_area, opaque, row, sensor, text as label,
    text_input,
};
use iced::{Alignment, Color, ContentFit, Element, Length, Task};
use ungov_ipc::upload::{self, MAX_LOCAL_UPLOAD_BYTES, StageError};
use ungov_ipc::{
    Client, DmMediaInfo, GroupAvatarInfo, GroupMediaInfo, MAX_DISPLAY_DIM, MAX_READ_CHUNK_BYTES,
    MIN_DISPLAY_DIM, MediaAttachmentInfo, MediaChunk, MediaFetch, MediaFetchMode, MediaFetchTarget,
    MediaFetched, MediaImage, MediaImageReq, MediaReadChunk, MediaScope, MediaUploadCommit,
    MediaUploaded, ProfileMediaInfo, UploadPurpose, UploadRef,
};

use crate::theme as t;
use crate::{Fail, Message, REASON_CHARS, WORKER_GONE, off_ui, text, user};

/// Inline cards and banners.
pub const INLINE_DIM: u32 = 512;
/// Avatars beside the identicon.
pub const AVATAR_DIM: u32 = MIN_DISPLAY_DIM;
/// The lightbox.
pub const LIGHTBOX_DIM: u32 = MAX_DISPLAY_DIM;
/// The daemon's display limit (`ungov_core::media::sanitize::MAX_DISPLAY_BYTES`).
const MAX_DISPLAY_BYTES: usize = 600 * 1024;
/// Fetches and renders running at once; more wait their turn.
const MAX_IN_FLIGHT: usize = 3;
/// Decoded pixels kept for cards; past it the least recently shown go back to unloaded.
const BUDGET: usize = 96 << 20;
/// On screen this long before an automatic load: scrolling past fetches nothing.
const SEEN_DELAY: Duration = Duration::from_millis(400);
/// Card box: this wide, as tall as the image's aspect gives within the bounds.
pub const CARD_W: f32 = 420.0;
const CARD_MIN_H: f32 = 140.0;
const CARD_MAX_H: f32 = 420.0;
/// Largest file "Save full size" writes (the daemon's blob cap).
const MAX_SAVE: u64 = 16 * 1024 * 1024;
const ALT_CHARS: usize = 1000;
const ALT_LINES: usize = 3;
const NAME_CHARS: usize = 120;
const WARNING_CHARS: usize = 200;
const PATH_CHARS: usize = 4096;

/// Tells one `Media` (one identity, one unlock) from the next, so late results are dropped.
static TAGS: AtomicU64 = AtomicU64::new(1);

/// Where a card is drawn. Auto-fetch only ever runs in followed or joined views; strangers
/// (Discover, communities not joined, profiles of people not followed) always need a click.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    Followed,
    Stranger,
}

/// One image as a screen shows it: outside text sanitised once, on arrival. `Debug` leaves the
/// text out (R-10).
#[derive(Clone, PartialEq, Eq)]
pub struct Attach {
    pub target: MediaFetchTarget,
    pub kind: &'static str,
    pub size: Option<u64>,
    pub dim: Option<(u32, u32)>,
    pub alt: Option<String>,
    /// A group attachment's name, as the sender typed it.
    pub name: Option<String>,
    /// The blob server, shortened.
    pub server: Option<String>,
    /// The post's content warning: never auto-fetched.
    pub warning: Option<String>,
    pub cached: bool,
}

impl std::fmt::Debug for Attach {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Attach")
            .field("kind", &self.kind)
            .field("size", &self.size)
            .field("dim", &self.dim)
            .field("warning", &self.warning.is_some())
            .field("cached", &self.cached)
            .finish_non_exhaustive()
    }
}

impl Attach {
    /// A public post's image (`kind:20`, or `imeta` on a note or community post).
    pub fn public(event_id: &str, m: &MediaAttachmentInfo, warning: Option<&str>) -> Self {
        Attach {
            target: MediaFetchTarget::EventAttachment {
                event_id: event_id.to_owned(),
                ord: m.ord,
            },
            kind: kind(&m.mime),
            size: m.size,
            dim: m.dim.map(|[w, h]| (w, h)),
            alt: m.alt.as_deref().and_then(alt),
            name: None,
            server: Some(server(&m.url)),
            warning: warning.map(|w| text::line(w, WARNING_CHARS)),
            cached: m.cached,
        }
    }

    /// A group message's encrypted image.
    pub fn group(group: &str, message_id: &str, m: &GroupMediaInfo) -> Self {
        Attach {
            target: MediaFetchTarget::GroupAttachment {
                group: group.to_owned(),
                message_id: message_id.to_owned(),
                ord: m.ord,
            },
            kind: kind(&m.mime),
            size: None,
            dim: m.dim.map(|[w, h]| (w, h)),
            alt: None,
            name: Some(text::line(&m.filename, NAME_CHARS)).filter(|s| !s.is_empty()),
            server: m.locators.first().map(|u| server(u)),
            warning: None,
            cached: m.cached,
        }
    }

    /// A direct message's encrypted image (NIP-17 `kind:15`).
    pub fn dm(rumor_id: &str, m: &DmMediaInfo) -> Self {
        Attach {
            target: MediaFetchTarget::DmAttachment {
                rumor_id: rumor_id.to_owned(),
            },
            kind: kind(&m.mime),
            size: m.size,
            dim: m.dim.map(|[w, h]| (w, h)),
            alt: None,
            name: None,
            server: Some(server(&m.url)),
            warning: None,
            cached: m.cached,
        }
    }

    /// A profile's picture (`banner: false`) or banner.
    pub fn profile(npub: &str, banner: bool, p: &ProfileMediaInfo) -> Self {
        let pubkey = npub.to_owned();
        Attach {
            target: if banner {
                MediaFetchTarget::ProfileBanner { pubkey }
            } else {
                MediaFetchTarget::ProfilePicture { pubkey }
            },
            kind: "Image",
            size: p.size,
            dim: p.dim.map(|[w, h]| (w, h)),
            alt: None,
            name: None,
            server: Some(server(&p.url)),
            warning: None,
            cached: p.cached,
        }
    }

    /// A group's encrypted avatar.
    pub fn group_avatar(group: &str, a: &GroupAvatarInfo) -> Self {
        Attach {
            target: MediaFetchTarget::GroupAvatar {
                group: group.to_owned(),
            },
            kind: kind(&a.mime),
            size: None,
            dim: None,
            alt: None,
            name: None,
            server: None,
            warning: None,
            cached: a.cached,
        }
    }

    /// May load without a click once on screen here: never behind a content warning (even
    /// from the cache); otherwise when cached already, or auto-fetch is on and the view is
    /// followed or joined.
    fn auto(&self, auto_on: bool, place: Place) -> bool {
        self.warning.is_none() && (self.cached || (auto_on && place == Place::Followed))
    }
}

fn alt(s: &str) -> Option<String> {
    Some(text::block(s, ALT_CHARS, ALT_LINES)).filter(|s| !s.is_empty())
}

fn kind(mime: &str) -> &'static str {
    match mime {
        "image/jpeg" => "JPEG",
        "image/png" => "PNG",
        "image/webp" => "WebP",
        _ => "Image",
    }
}

/// `http://abcdef…wxyz.onion/<hash>` → `abcdef…wxyz.onion`: enough to tell servers apart.
fn server(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let host = rest.split(['/', ':', '?', '#']).next().unwrap_or("");
    let short = match host.strip_suffix(".onion") {
        Some(l) if l.len() > 12 && l.is_ascii() => {
            format!("{}…{}.onion", &l[..6], &l[l.len() - 4..])
        }
        _ => host.to_owned(),
    };
    text::line(&short, 40)
}

/// Decimal units, as file managers show them.
pub fn bytes(n: u64) -> String {
    match n {
        0..1_000 => format!("{n} bytes"),
        1_000..1_000_000 => format!("{} KB", n.div_ceil(1_000)),
        _ => format!("{:.1} MB", n as f64 / 1e6),
    }
}

/// Decoded pixels ready to draw. `Debug` leaves the pixels out.
#[derive(Clone)]
pub struct Loaded {
    pub scope: MediaScope,
    pub handle: Handle,
    pub w: u32,
    pub h: u32,
}

impl std::fmt::Debug for Loaded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Loaded")
            .field("w", &self.w)
            .field("h", &self.h)
            .finish_non_exhaustive()
    }
}

enum Card {
    Busy(MediaFetchMode),
    Shown(Loaded),
    Failed(String),
}

pub struct Lightbox {
    pub target: MediaFetchTarget,
    alt: Option<String>,
    image: Option<Loaded>,
    error: Option<String>,
    path: String,
    saving: bool,
    note: Option<(String, bool)>,
}

#[derive(Debug, Clone)]
pub enum MediaMsg {
    /// Load on a click (`media.fetch`, explicit).
    Load(MediaFetchTarget),
    /// On screen long enough to load without a click (`media.fetch`, auto).
    Seen(MediaFetchTarget),
    /// Off screen again: an automatic load still waiting its turn is dropped.
    Unseen(MediaFetchTarget),
    Done(u64, MediaFetchTarget, Result<Loaded, Fail>),
    /// Open the lightbox on a shown image, with its alt text.
    Open(MediaFetchTarget, Option<text::Hidden>),
    Big(u64, MediaFetchTarget, Result<Loaded, Fail>),
    Close,
    SavePath(text::Hidden),
    Save,
    Saved(u64, Result<u64, Fail>),
}

/// Images of the active identity. Replaced on every identity switch and lock.
pub struct Media {
    tag: u64,
    identity: i64,
    socket: PathBuf,
    cards: HashMap<MediaFetchTarget, Card>,
    /// Shown cards, least recently loaded first, and their decoded size.
    order: VecDeque<MediaFetchTarget>,
    pixels: usize,
    queue: VecDeque<(MediaFetchTarget, MediaFetchMode)>,
    running: usize,
    /// Asked once without a click; not again until evicted or the setting changes.
    tried: HashSet<MediaFetchTarget>,
    /// `media_auto_fetch_max_bytes > 0`.
    auto_on: bool,
    pub lightbox: Option<Lightbox>,
}

impl std::fmt::Debug for Media {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Media")
    }
}

impl Media {
    pub fn new(socket: PathBuf, identity: i64, auto_on: bool) -> Self {
        Media {
            tag: TAGS.fetch_add(1, Ordering::Relaxed),
            identity,
            socket,
            cards: HashMap::new(),
            order: VecDeque::new(),
            pixels: 0,
            queue: VecDeque::new(),
            running: 0,
            tried: HashSet::new(),
            auto_on,
            lightbox: None,
        }
    }

    /// The auto-fetch setting changed: cards left unloaded may be asked again.
    pub fn set_auto(&mut self, on: bool) {
        if self.auto_on != on {
            self.auto_on = on;
            self.tried.clear();
        }
    }

    pub fn identity(&self) -> i64 {
        self.identity
    }

    pub fn update(&mut self, m: MediaMsg) -> Task<Message> {
        match m {
            MediaMsg::Load(target) => {
                if matches!(
                    self.cards.get(&target),
                    Some(Card::Busy(_) | Card::Shown(_))
                ) {
                    return Task::none();
                }
                self.cards
                    .insert(target.clone(), Card::Busy(MediaFetchMode::Explicit));
                // A click goes before anything waiting to load on its own.
                self.queue.push_front((target, MediaFetchMode::Explicit));
                self.pump()
            }
            MediaMsg::Seen(target) => {
                if self.cards.contains_key(&target) || !self.tried.insert(target.clone()) {
                    return Task::none();
                }
                self.cards
                    .insert(target.clone(), Card::Busy(MediaFetchMode::Auto));
                self.queue.push_back((target, MediaFetchMode::Auto));
                self.pump()
            }
            MediaMsg::Unseen(target) => {
                let before = self.queue.len();
                self.queue
                    .retain(|(t, m)| !(t == &target && *m == MediaFetchMode::Auto));
                if self.queue.len() != before {
                    self.cards.remove(&target);
                    self.tried.remove(&target);
                }
                Task::none()
            }
            MediaMsg::Done(tag, target, r) => {
                if tag != self.tag {
                    return Task::none();
                }
                self.running = self.running.saturating_sub(1);
                let mode = match self.cards.get(&target) {
                    Some(Card::Busy(m)) => *m,
                    _ => return self.pump(),
                };
                match (r, mode) {
                    (Ok(l), _) => self.show(target, l),
                    // Not loading on its own (refused, not cached, failed) is no news: the
                    // card stays as it was, waiting for a click.
                    (Err(_), MediaFetchMode::Auto) => {
                        self.cards.remove(&target);
                    }
                    (Err(e), MediaFetchMode::Explicit) => {
                        self.cards.insert(target, Card::Failed(reason(&e)));
                    }
                }
                self.pump()
            }
            MediaMsg::Open(target, alt) => {
                let Some(Card::Shown(l)) = self.cards.get(&target) else {
                    return Task::none();
                };
                let scope = l.scope.clone();
                self.lightbox = Some(Lightbox {
                    target: target.clone(),
                    alt: alt.map(|a| a.0),
                    image: None,
                    error: None,
                    path: String::new(),
                    saving: false,
                    note: None,
                });
                let (socket, identity, tag) = (self.socket.clone(), self.identity, self.tag);
                Task::perform(
                    worker(move || {
                        let mut c = connect(&socket)?;
                        render(&mut c, identity, scope, LIGHTBOX_DIM)
                    }),
                    move |r| Message::Media(MediaMsg::Big(tag, target.clone(), r)),
                )
            }
            MediaMsg::Big(tag, target, r) => {
                if tag == self.tag
                    && let Some(lb) = self.lightbox.as_mut().filter(|lb| lb.target == target)
                {
                    match r {
                        Ok(l) => lb.image = Some(l),
                        Err(e) => lb.error = Some(reason(&e)),
                    }
                }
                Task::none()
            }
            MediaMsg::Close => {
                if !self.lightbox.as_ref().is_some_and(|lb| lb.saving) {
                    self.lightbox = None;
                }
                Task::none()
            }
            MediaMsg::SavePath(text::Hidden(p)) => {
                if let Some(lb) = self.lightbox.as_mut().filter(|lb| !lb.saving) {
                    lb.path = p.chars().take(PATH_CHARS).collect();
                    lb.note = None;
                }
                Task::none()
            }
            MediaMsg::Save => {
                let Some(lb) = self.lightbox.as_mut().filter(|lb| !lb.saving) else {
                    return Task::none();
                };
                let Some(scope) = lb.image.as_ref().map(|l| l.scope.clone()) else {
                    return Task::none();
                };
                let path = PathBuf::from(lb.path.trim());
                if !path.is_absolute() {
                    lb.note = Some((
                        "Type the full path of a new file, starting with /.".into(),
                        false,
                    ));
                    return Task::none();
                }
                lb.saving = true;
                lb.note = None;
                let (socket, identity, tag) = (self.socket.clone(), self.identity, self.tag);
                Task::perform(
                    worker(move || save(&socket, identity, scope, &path)),
                    move |r| Message::Media(MediaMsg::Saved(tag, r)),
                )
            }
            MediaMsg::Saved(tag, r) => {
                if tag == self.tag
                    && let Some(lb) = self.lightbox.as_mut()
                {
                    lb.saving = false;
                    lb.note = Some(match r {
                        Ok(n) => (
                            format!(
                                "Saved full size ({}). The saved file is not encrypted.",
                                bytes(n)
                            ),
                            true,
                        ),
                        Err(e) => (reason(&e), false),
                    });
                }
                Task::none()
            }
        }
    }

    fn show(&mut self, target: MediaFetchTarget, l: Loaded) {
        self.pixels += pixels(&l);
        self.order.retain(|t| t != &target);
        self.order.push_back(target.clone());
        if let Some(Card::Shown(old)) = self.cards.insert(target, Card::Shown(l)) {
            self.pixels = self.pixels.saturating_sub(pixels(&old));
        }
        while self.pixels > BUDGET {
            let Some(old) = self.order.pop_front() else {
                break;
            };
            if let Some(Card::Shown(l)) = self.cards.remove(&old) {
                self.pixels = self.pixels.saturating_sub(pixels(&l));
            }
            // Back on screen, it loads again from the daemon's cache.
            self.tried.remove(&old);
        }
    }

    fn pump(&mut self) -> Task<Message> {
        let mut tasks = Vec::new();
        while self.running < MAX_IN_FLIGHT {
            let Some((target, mode)) = self.queue.pop_front() else {
                break;
            };
            self.running += 1;
            let (socket, identity, tag) = (self.socket.clone(), self.identity, self.tag);
            let dim = dim_for(&target);
            let back = target.clone();
            tasks.push(Task::perform(
                worker(move || {
                    let mut c = connect(&socket)?;
                    let f: MediaFetched = c.call(
                        "media.fetch",
                        &MediaFetch {
                            identity,
                            target,
                            mode,
                        },
                    )?;
                    render(&mut c, identity, f.scope, dim)
                }),
                move |r| Message::Media(MediaMsg::Done(tag, back.clone(), r)),
            ));
        }
        Task::batch(tasks)
    }

    #[cfg(test)]
    fn shown(&self) -> usize {
        self.cards
            .values()
            .filter(|c| matches!(c, Card::Shown(_)))
            .count()
    }
}

fn pixels(l: &Loaded) -> usize {
    l.w as usize * l.h as usize * 4
}

fn dim_for(t: &MediaFetchTarget) -> u32 {
    match t {
        MediaFetchTarget::ProfilePicture { .. } | MediaFetchTarget::GroupAvatar { .. } => {
            AVATAR_DIM
        }
        _ => INLINE_DIM,
    }
}

fn reason(e: &Fail) -> String {
    text::line(&e.to_string(), REASON_CHARS)
}

fn worker<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, Fail> + Send + 'static,
) -> impl Future<Output = Result<T, Fail>> {
    let work = off_ui(f);
    async move {
        work.await
            .unwrap_or_else(|| Err(Fail::Gone(WORKER_GONE.into())))
    }
}

/// A connection of its own: a fetch over Tor never holds up the shared one.
fn connect(socket: &Path) -> Result<Client, Fail> {
    Client::connect(socket).map_err(|e| Fail::Gone(e.to_string()))
}

fn render(c: &mut Client, identity: i64, scope: MediaScope, dim: u32) -> Result<Loaded, Fail> {
    let img: MediaImage = c.call(
        "media.image",
        &MediaImageReq {
            identity,
            scope: scope.clone(),
            max_dim: dim,
        },
    )?;
    let (handle, w, h) = decode(&img, dim).map_err(|e| Fail::Other(e.into()))?;
    Ok(Loaded {
        scope,
        handle,
        w,
        h,
    })
}

/// Export the verified full-size image to a new file the user named (never overwrites).
fn save(socket: &Path, identity: i64, scope: MediaScope, path: &Path) -> Result<u64, Fail> {
    let mut c = connect(socket)?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| Fail::Other(format!("Can't create that file: {e}")))?;
    let mut offset = 0u64;
    let r = (|| loop {
        let chunk: MediaChunk = c.call(
            "media.read_chunk",
            &MediaReadChunk {
                identity,
                scope: scope.clone(),
                offset,
                len: MAX_READ_CHUNK_BYTES as u32,
            },
        )?;
        if chunk.offset != offset || chunk.total_size > MAX_SAVE {
            return Err(Fail::Other("The daemon sent an unexpected chunk.".into()));
        }
        let data = B64
            .decode(&chunk.data_b64)
            .map_err(|_| Fail::Other("The daemon sent an unexpected chunk.".into()))?;
        if data.len() > MAX_READ_CHUNK_BYTES || offset + data.len() as u64 > chunk.total_size {
            return Err(Fail::Other("The daemon sent an unexpected chunk.".into()));
        }
        file.write_all(&data)
            .map_err(|e| Fail::Other(format!("Can't write the file: {e}")))?;
        offset += data.len() as u64;
        if chunk.eof || data.is_empty() {
            // A short export is a failure, never "Saved".
            return if offset == chunk.total_size {
                Ok(offset)
            } else {
                Err(Fail::Other("The export ended early.".into()))
            };
        }
    })();
    if r.is_err() {
        drop(file);
        let _ = std::fs::remove_file(path);
    }
    r
}

/// Decodes the daemon's display bytes, refusing anything but what `media.image` promises.
pub fn decode(img: &MediaImage, max_dim: u32) -> Result<(Handle, u32, u32), &'static str> {
    if img.data_b64.len() > MAX_DISPLAY_BYTES.div_ceil(3) * 4 {
        return Err("The image from the daemon is too large.");
    }
    let ok = |n: u32| (1..=max_dim).contains(&n);
    if !ok(img.width) || !ok(img.height) {
        return Err("The image from the daemon has an unexpected size.");
    }
    let raw = B64
        .decode(&img.data_b64)
        .map_err(|_| "The image from the daemon is not readable.")?;
    let (w, h, rgba) = match img.mime.as_str() {
        "image/png" => png_rgba(&raw, max_dim)?,
        "image/jpeg" => jpeg_rgba(&raw, max_dim)?,
        _ => return Err("The image from the daemon has an unexpected type."),
    };
    if (w, h) != (img.width, img.height) {
        return Err("The image from the daemon has an unexpected size.");
    }
    Ok((Handle::from_rgba(w, h, rgba), w, h))
}

const UNREADABLE: &str = "The image from the daemon is not readable.";

fn png_rgba(raw: &[u8], max_dim: u32) -> Result<(u32, u32, Vec<u8>), &'static str> {
    let limits = png::Limits {
        bytes: 4 * (max_dim as usize).pow(2) + (1 << 20),
    };
    let mut d = png::Decoder::new_with_limits(Cursor::new(raw), limits);
    d.set_transformations(png::Transformations::normalize_to_color8());
    let mut r = d.read_info().map_err(|_| UNREADABLE)?;
    let (w, h) = (r.info().width, r.info().height);
    if w == 0 || h == 0 || w > max_dim || h > max_dim {
        return Err("The image from the daemon has an unexpected size.");
    }
    let mut buf = vec![0; r.output_buffer_size().ok_or(UNREADABLE)?];
    let out = r.next_frame(&mut buf).map_err(|_| UNREADABLE)?;
    buf.truncate(out.buffer_size());
    let rgba = match out.color_type {
        png::ColorType::Rgba => buf,
        png::ColorType::Rgb => buf
            .as_chunks::<3>()
            .0
            .iter()
            .flat_map(|&[r, g, b]| [r, g, b, 255])
            .collect(),
        png::ColorType::GrayscaleAlpha => buf
            .as_chunks::<2>()
            .0
            .iter()
            .flat_map(|&[g, a]| [g, g, g, a])
            .collect(),
        png::ColorType::Grayscale => buf.iter().flat_map(|&g| [g, g, g, 255]).collect(),
        png::ColorType::Indexed => return Err(UNREADABLE),
    };
    if rgba.len() != w as usize * h as usize * 4 {
        return Err(UNREADABLE);
    }
    Ok((w, h, rgba))
}

fn jpeg_rgba(raw: &[u8], max_dim: u32) -> Result<(u32, u32, Vec<u8>), &'static str> {
    use zune_jpeg::zune_core::bytestream::ZCursor;
    use zune_jpeg::zune_core::colorspace::ColorSpace;
    use zune_jpeg::zune_core::options::DecoderOptions;
    let opts = DecoderOptions::default()
        .set_max_width(max_dim as usize)
        .set_max_height(max_dim as usize)
        .jpeg_set_out_colorspace(ColorSpace::RGBA);
    let mut d = zune_jpeg::JpegDecoder::new_with_options(ZCursor::new(raw), opts);
    let rgba = d.decode().map_err(|_| UNREADABLE)?;
    let info = d.info().ok_or(UNREADABLE)?;
    let (w, h) = (u32::from(info.width), u32::from(info.height));
    if rgba.len() != w as usize * h as usize * 4 {
        return Err(UNREADABLE);
    }
    Ok((w, h, rgba))
}

/// The card's box: `CARD_W` wide, the image's aspect within bounds; 16:9 when unknown.
pub fn box_size(dim: Option<(u32, u32)>) -> (f32, f32) {
    let h = match dim {
        Some((w, h)) if w > 0 && h > 0 => CARD_W * h as f32 / w as f32,
        _ => CARD_W * 9.0 / 16.0,
    };
    (CARD_W, h.clamp(CARD_MIN_H, CARD_MAX_H))
}

fn well(_: &iced::Theme) -> container::Style {
    container::Style {
        background: Some(t::WELL.into()),
        text_color: Some(t::TEXT),
        border: iced::Border {
            color: t::LINE,
            width: 1.0,
            radius: t::RADIUS.into(),
        },
        ..container::Style::default()
    }
}

/// One image in a post or message: the unloaded card until loaded, then the image in the same
/// box (nothing below it moves).
pub fn card<'a>(m: &'a Media, a: &'a Attach, place: Place, accent: Color) -> Element<'a, Message> {
    let (w, h) = box_size(a.dim);
    let state = m.cards.get(&a.target);
    if let Some(Card::Shown(l)) = state {
        let open = Message::Media(MediaMsg::Open(
            a.target.clone(),
            a.alt.clone().map(text::Hidden),
        ));
        return container(
            mouse_area(
                image(l.handle.clone())
                    .content_fit(ContentFit::Contain)
                    .width(Length::Fill)
                    .height(Length::Fill),
            )
            .on_press(open)
            .interaction(iced::mouse::Interaction::Pointer),
        )
        .width(w)
        .height(h)
        .style(well)
        .into();
    }

    let mut facts = column![].spacing(t::S1);
    if let Some(warn) = &a.warning {
        facts = facts.push(label("Content warning").size(t::META).color(t::QUEUED));
        facts = facts.push(user(label(warn).size(t::BODY).line_height(t::LEADING)));
    } else if let Some(alt) = &a.alt {
        facts = facts.push(user(label(alt).size(t::BODY).line_height(t::LEADING)));
    }
    if let Some(n) = &a.name {
        facts = facts.push(user(
            label(n)
                .size(t::META)
                .wrapping(iced::widget::text::Wrapping::None),
        ));
    }
    let mut what = String::from(a.kind);
    what.push_str(", ");
    what.push_str(&a.size.map_or_else(|| "size unknown".into(), bytes));
    if let Some(s) = &a.server {
        what.push_str(", from ");
        what.push_str(s);
    }
    facts = facts.push(label(what).size(t::META).color(t::QUIET));

    let go = |words: &'static str| {
        button(label(words).size(t::META))
            .padding([t::S1, t::S3])
            .style(t::primary(accent))
            .on_press(Message::Media(MediaMsg::Load(a.target.clone())))
    };
    let action: Element<'a, Message> = match state {
        Some(Card::Busy(_)) => label(if a.cached {
            "Loading…"
        } else {
            "Fetching over Tor…"
        })
        .size(t::META)
        .color(t::QUIET)
        .into(),
        Some(Card::Failed(e)) => column![
            label(e.as_str()).size(t::META).color(t::FAILED),
            go("Try again")
        ]
        .spacing(t::S1)
        .into(),
        _ if a.warning.is_some() => go("Show sensitive image").into(),
        _ if a.cached => go("Show image").into(),
        _ => go("Load image").into(),
    };
    let body = container(column![facts, action].spacing(t::S2))
        .padding(t::S3)
        .width(w)
        .height(h)
        .clip(true)
        .style(well);
    let waiting = matches!(state, Some(Card::Busy(MediaFetchMode::Auto)));
    let eligible = state.is_none() && !m.tried.contains(&a.target) && a.auto(m.auto_on, place);
    if eligible || waiting {
        let target = a.target.clone();
        sensor(body)
            .delay(SEEN_DELAY)
            .on_show(move |_| Message::Media(MediaMsg::Seen(target.clone())))
            .on_hide(Message::Media(MediaMsg::Unseen(a.target.clone())))
            .into()
    } else {
        body.into()
    }
}

/// A profile picture or group avatar beside the identicon, once loaded; on screen it loads by
/// the same rules as a card. Never replaces the identicon or the fingerprint.
pub fn avatar<'a>(m: &'a Media, a: &'a Attach, size: f32, place: Place) -> Element<'a, Message> {
    match m.cards.get(&a.target) {
        Some(Card::Shown(l)) => container(
            image(l.handle.clone())
                .content_fit(ContentFit::Cover)
                .width(size)
                .height(size),
        )
        .clip(true)
        .style(|_| container::Style {
            border: iced::Border {
                color: t::LINE,
                width: 1.0,
                radius: 4.0.into(),
            },
            ..container::Style::default()
        })
        .into(),
        None if !m.tried.contains(&a.target) && a.auto(m.auto_on, place) => {
            let target = a.target.clone();
            sensor(Space::new().width(0).height(size))
                .delay(SEEN_DELAY)
                .on_show(move |_| Message::Media(MediaMsg::Seen(target.clone())))
                .into()
        }
        _ => Space::new().width(0).into(),
    }
}

/// The button that loads a picture shown only as an avatar (on a profile page).
pub fn load_button<'a>(
    m: &'a Media,
    a: &'a Attach,
    words: &'static str,
    accent: Color,
) -> Option<Element<'a, Message>> {
    match m.cards.get(&a.target) {
        Some(Card::Shown(_)) => None,
        Some(Card::Busy(_)) => Some(
            label("Fetching over Tor…")
                .size(t::META)
                .color(t::QUIET)
                .into(),
        ),
        state => {
            let mut r = row![
                button(label(words).size(t::META))
                    .padding([2.0, t::S2])
                    .style(t::rail_item(false, accent))
                    .on_press(Message::Media(MediaMsg::Load(a.target.clone())))
            ]
            .spacing(t::S2)
            .align_y(Alignment::Center);
            if let Some(Card::Failed(e)) = state {
                r = r.push(label(e.as_str()).size(t::META).color(t::FAILED));
            }
            Some(r.into())
        }
    }
}

/// The full-window view of one image, over everything else.
pub fn lightbox<'a>(m: &'a Media, accent: Color) -> Option<Element<'a, Message>> {
    let lb = m.lightbox.as_ref()?;
    let picture: Element<'a, Message> = match (&lb.image, &lb.error) {
        (Some(l), _) => image(l.handle.clone())
            .content_fit(ContentFit::ScaleDown)
            .width(Length::Fill)
            .height(Length::Fill)
            .into(),
        (None, Some(e)) => label(e.as_str()).color(t::FAILED).into(),
        (None, None) => label("Loading…").color(t::QUIET).into(),
    };
    let mut col = column![
        container(picture)
            .center(Length::Fill)
            .height(Length::FillPortion(5))
    ]
    .spacing(t::S2)
    .max_width(t::WIDE);
    if let Some(alt) = &lb.alt {
        col = col.push(user(label(alt).size(t::BODY).line_height(t::LEADING)));
    }
    let save_on = lb.image.is_some() && !lb.saving;
    let mut path = text_input("Save as: full path of a new file (not encrypted)", &lb.path)
        .padding(t::S2)
        .size(t::META)
        .style(t::input(accent));
    if !lb.saving {
        path = path
            .on_input(|s| Message::Media(MediaMsg::SavePath(text::Hidden(s))))
            .on_submit(Message::Media(MediaMsg::Save));
    }
    col = col.push(
        row![
            path,
            button(label(if lb.saving {
                "Saving…"
            } else {
                "Save full size"
            }))
            .padding([t::S1, t::S3])
            .style(t::rail_item(false, accent))
            .on_press_maybe(save_on.then_some(Message::Media(MediaMsg::Save))),
            button(label("Close"))
                .padding([t::S1, t::S3])
                .style(t::primary(accent))
                .on_press_maybe((!lb.saving).then_some(Message::Media(MediaMsg::Close))),
        ]
        .spacing(t::S2)
        .align_y(Alignment::Center),
    );
    if let Some((note, ok)) = &lb.note {
        col = col.push(label(note.as_str()).size(t::META).color(if *ok {
            t::QUIET
        } else {
            t::FAILED
        }));
    }
    Some(opaque(
        container(col)
            .padding(t::S4)
            .center(Length::Fill)
            .style(|_| container::Style {
                background: Some(
                    Color {
                        a: 0.96,
                        ..t::GROUND
                    }
                    .into(),
                ),
                text_color: Some(t::TEXT),
                ..container::Style::default()
            }),
    ))
}

/// Images chosen for a post or message, before upload. The file's own name is shown here
/// only: it is never sent (DECISIONS 2026-12-03).
#[derive(Clone, Default)]
pub struct Picks {
    pub path: String,
    pub items: Vec<Pick>,
    pub error: Option<String>,
}

#[derive(Clone)]
pub struct Pick {
    pub path: PathBuf,
    /// The local file name, sanitised, for this screen only.
    pub shown: String,
    pub size: u64,
    /// Alt text (public images) or a name others see (group images), as typed.
    pub words: String,
}

impl std::fmt::Debug for Picks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Picks")
            .field("items", &self.items)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Pick {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pick")
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
pub enum PickMsg {
    Path(text::Hidden),
    Add,
    Words(usize, text::Hidden),
    Remove(usize),
}

/// What the per-image field is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Words {
    /// Alt text, public with the image.
    Alt,
    /// A name group members see; empty sends `image.<ext>`.
    Name,
    None,
}

pub const STRIP_NOTICE: &str = "Metadata is removed and the image is re-encoded before upload.";
/// The daemon's limits, in bytes: alt text (`imeta` `alt`) and a group image's name.
const ALT_BYTES: usize = 1000;
const NAME_BYTES: usize = 256;

impl Picks {
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn update(&mut self, m: PickMsg, max: usize) {
        match m {
            PickMsg::Path(text::Hidden(p)) => {
                self.path = p.chars().take(PATH_CHARS).collect();
                self.error = None;
            }
            PickMsg::Add => match pick(self.path.trim()) {
                Ok(_) if self.items.len() >= max => {
                    self.error = Some(if max == 1 {
                        "One image per message.".into()
                    } else {
                        format!("At most {max} images.")
                    });
                }
                Ok(p) => {
                    self.items.push(p);
                    self.path.clear();
                    self.error = None;
                }
                Err(e) => self.error = Some(e.into()),
            },
            PickMsg::Words(i, text::Hidden(w)) => {
                if let Some(p) = self.items.get_mut(i) {
                    p.words = text::cap_bytes(&w, ALT_BYTES);
                }
            }
            PickMsg::Remove(i) => {
                if i < self.items.len() {
                    self.items.remove(i);
                }
            }
        }
    }
}

/// Checks a typed path before anything is read from it.
fn pick(path: &str) -> Result<Pick, &'static str> {
    let path = PathBuf::from(path);
    if !path.is_absolute() {
        return Err("Type the full path of an image file, starting with /.");
    }
    let meta = std::fs::metadata(&path).map_err(|_| "No file at that path.")?;
    if !meta.is_file() {
        return Err("That path is not a file.");
    }
    if meta.len() == 0 {
        return Err("That file is empty.");
    }
    if meta.len() > MAX_LOCAL_UPLOAD_BYTES {
        return Err("Images can be at most 16 MiB.");
    }
    let shown = path
        .file_name()
        .map(|n| text::line(&n.to_string_lossy(), NAME_CHARS))
        .unwrap_or_default();
    Ok(Pick {
        path,
        shown,
        size: meta.len(),
        words: String::new(),
    })
}

/// The chosen images with their fields, and a path field to add another.
pub fn picks_view<'a, F>(
    p: &'a Picks,
    max: usize,
    words: Words,
    busy: bool,
    wrap: F,
    accent: Color,
) -> Element<'a, Message>
where
    F: Fn(PickMsg) -> Message + Copy + 'a,
{
    let mut col = column![].spacing(t::S1);
    for (i, item) in p.items.iter().enumerate() {
        let mut r = row![
            label(format!("{} ({})", item.shown, bytes(item.size)))
                .size(t::META)
                .wrapping(iced::widget::text::Wrapping::None)
                .width(Length::FillPortion(2)),
        ]
        .spacing(t::S2)
        .align_y(Alignment::Center);
        let hint = match words {
            Words::Alt => Some("Describe the image (optional, public)"),
            Words::Name => Some("Name others see (optional)"),
            Words::None => None,
        };
        if let Some(hint) = hint {
            let mut field = text_input(hint, &item.words)
                .padding(t::S1)
                .size(t::META)
                .style(t::input(accent))
                .width(Length::FillPortion(3));
            if !busy {
                field = field.on_input(move |s| wrap(PickMsg::Words(i, text::Hidden(s))));
            }
            r = r.push(field);
        }
        r = r.push(
            button(label("Remove").size(t::META))
                .padding([2.0, t::S2])
                .style(t::rail_item(false, accent))
                .on_press_maybe((!busy).then(|| wrap(PickMsg::Remove(i)))),
        );
        col = col.push(r);
    }
    if p.items.len() < max {
        let can = !busy && !p.path.trim().is_empty();
        let mut field = text_input("Add an image: full path of the file", &p.path)
            .padding(t::S1)
            .size(t::META)
            .style(t::input(accent));
        if !busy {
            field = field
                .on_input(move |s| wrap(PickMsg::Path(text::Hidden(s))))
                .on_submit_maybe(can.then(|| wrap(PickMsg::Add)));
        }
        col = col.push(
            row![
                field,
                button(label("Add image").size(t::META))
                    .padding([2.0, t::S2])
                    .style(t::rail_item(false, accent))
                    .on_press_maybe(can.then(|| wrap(PickMsg::Add))),
            ]
            .spacing(t::S2)
            .align_y(Alignment::Center),
        );
    }
    if let Some(e) = &p.error {
        col = col.push(label(e.as_str()).size(t::META).color(t::FAILED));
    }
    if !p.items.is_empty() {
        col = col.push(label(STRIP_NOTICE).size(t::META).color(t::QUIET));
    }
    col.into()
}

fn stage_fail(e: StageError) -> Fail {
    match e {
        StageError::Client(c) => Fail::from(c),
        e => Fail::Other(e.to_string()),
    }
}

/// Stages each image on one connection (`group.send`, `dm.send`, `group.avatar_set` must run
/// on it too) and hands the staged ids to `then`. Names are sent only as typed (`named`).
pub fn staged_then<R: Send + 'static>(
    socket: PathBuf,
    identity: i64,
    picks: Vec<Pick>,
    named: bool,
    then: impl FnOnce(&mut Client, Vec<String>) -> Result<R, Fail> + Send + 'static,
) -> impl Future<Output = Result<R, Fail>> {
    worker(move || {
        let mut c = connect(&socket)?;
        let mut ids = Vec::with_capacity(picks.len());
        for p in &picks {
            let name = Some(text::cap_bytes(p.words.trim(), NAME_BYTES))
                .filter(|w| named && !w.is_empty());
            ids.push(upload::stage(&mut c, identity, &p.path, name).map_err(stage_fail)?);
        }
        then(&mut c, ids)
    })
}

/// Uploads each image to the identity's servers (stripped and re-encoded by the daemon), then
/// hands `then` the references to publish with.
pub fn uploaded_then<R: Send + 'static>(
    socket: PathBuf,
    identity: i64,
    picks: Vec<Pick>,
    purpose: UploadPurpose,
    then: impl FnOnce(&mut Client, Vec<UploadRef>) -> Result<R, Fail> + Send + 'static,
) -> impl Future<Output = Result<R, Fail>> {
    worker(move || {
        let mut c = connect(&socket)?;
        let refs = upload_on(&mut c, identity, &picks, purpose)?;
        then(&mut c, refs)
    })
}

/// Stages and uploads each image on `c`; the alt text typed with it goes in its reference.
pub fn upload_on(
    c: &mut Client,
    identity: i64,
    picks: &[Pick],
    purpose: UploadPurpose,
) -> Result<Vec<UploadRef>, Fail> {
    let mut refs = Vec::with_capacity(picks.len());
    for p in picks {
        let upload_id = upload::stage(c, identity, &p.path, None).map_err(stage_fail)?;
        let up: MediaUploaded = c
            .call(
                "media.upload_commit",
                &MediaUploadCommit {
                    identity,
                    upload_id,
                    purpose,
                },
            )
            .map_err(|e| no_server_hint(Fail::from(e)))?;
        refs.push(UploadRef {
            sha256: up.sha256,
            alt: Some(p.words.trim().to_owned()).filter(|w| !w.is_empty()),
        });
    }
    Ok(refs)
}

/// Points to where the missing servers are set.
fn no_server_hint(e: Fail) -> Fail {
    match e {
        Fail::Other(m) if m.contains("no Blossom servers") => Fail::Other(
            "This identity has no image server yet. Add one in Settings, Images.".into(),
        ),
        e => e,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn png_bytes(w: u32, h: u32, ct: png::ColorType) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut e = png::Encoder::new(&mut out, w, h);
            e.set_color(ct);
            e.set_depth(png::BitDepth::Eight);
            let mut wr = e.write_header().unwrap();
            let n = match ct {
                png::ColorType::Rgba => 4,
                png::ColorType::Rgb => 3,
                png::ColorType::GrayscaleAlpha => 2,
                _ => 1,
            };
            wr.write_image_data(&vec![200; (w * h * n) as usize])
                .unwrap();
        }
        out
    }

    fn img(mime: &str, w: u32, h: u32, raw: &[u8]) -> MediaImage {
        MediaImage {
            mime: mime.into(),
            width: w,
            height: h,
            data_b64: B64.encode(raw),
        }
    }

    #[test]
    fn decodes_png_of_every_colour_type_to_rgba() {
        for ct in [
            png::ColorType::Rgba,
            png::ColorType::Rgb,
            png::ColorType::GrayscaleAlpha,
            png::ColorType::Grayscale,
        ] {
            let (_, w, h) =
                decode(&img("image/png", 7, 5, &png_bytes(7, 5, ct)), INLINE_DIM).unwrap();
            assert_eq!((w, h), (7, 5));
        }
    }

    #[test]
    fn refuses_what_media_image_does_not_promise() {
        let p = png_bytes(8, 8, png::ColorType::Rgb);
        // Declared size differs from the decoded one.
        assert!(decode(&img("image/png", 8, 9, &p), INLINE_DIM).is_err());
        // Larger than asked for.
        let big = png_bytes(80, 8, png::ColorType::Rgb);
        assert!(decode(&img("image/png", 80, 8, &big), 64).is_err());
        // Type not offered by the daemon, or bytes of another type.
        assert!(decode(&img("image/webp", 8, 8, &p), INLINE_DIM).is_err());
        assert!(decode(&img("image/jpeg", 8, 8, &p), INLINE_DIM).is_err());
        // Garbage and oversize payloads.
        assert!(decode(&img("image/png", 8, 8, b"not a png"), INLINE_DIM).is_err());
        let huge = img("image/png", 8, 8, &vec![0u8; MAX_DISPLAY_BYTES + 1]);
        assert!(decode(&huge, INLINE_DIM).is_err());
        let mut bad = img("image/png", 8, 8, &p);
        bad.data_b64.push('!');
        assert!(decode(&bad, INLINE_DIM).is_err());
    }

    #[test]
    fn decodes_jpeg() {
        let mut jpeg = Vec::new();
        ::image::codecs::jpeg::JpegEncoder::new(&mut jpeg)
            .encode(&[90u8; 9 * 4 * 3], 9, 4, ::image::ExtendedColorType::Rgb8)
            .unwrap();
        let (_, w, h) = decode(&img("image/jpeg", 9, 4, &jpeg), INLINE_DIM).unwrap();
        assert_eq!((w, h), (9, 4));
        assert!(decode(&img("image/jpeg", 9, 5, &jpeg), INLINE_DIM).is_err());
    }

    fn loaded(n: u32) -> Loaded {
        Loaded {
            scope: MediaScope::Public {
                sha256: format!("{n:064x}"),
            },
            handle: Handle::from_rgba(1, 1, vec![0u8; 4]),
            w: 1024,
            h: 1024,
        }
    }

    fn target(n: u32) -> MediaFetchTarget {
        MediaFetchTarget::EventAttachment {
            event_id: format!("{n:064x}"),
            ord: 0,
        }
    }

    #[test]
    fn decoded_pixels_stay_within_the_budget() {
        let mut m = Media::new(PathBuf::from("/nonexistent"), 1, false);
        for n in 0..64 {
            m.show(target(n), loaded(n));
            assert!(m.pixels <= BUDGET);
        }
        assert_eq!(m.shown(), BUDGET / (1024 * 1024 * 4));
        // The newest stays; the oldest went back to unloaded and may load again.
        assert!(matches!(m.cards.get(&target(63)), Some(Card::Shown(_))));
        assert!(!m.cards.contains_key(&target(0)));
    }

    #[test]
    fn results_for_another_media_are_dropped() {
        let mut m = Media::new(PathBuf::from("/nonexistent"), 1, true);
        let old = m.tag;
        m.cards
            .insert(target(1), Card::Busy(MediaFetchMode::Explicit));
        let mut next = Media::new(PathBuf::from("/nonexistent"), 1, true);
        next.cards = std::mem::take(&mut m.cards);
        let _ = next.update(MediaMsg::Done(old, target(1), Ok(loaded(1))));
        assert_eq!(next.shown(), 0);
    }

    fn attach(cached: bool, warning: Option<&str>) -> Attach {
        Attach {
            target: target(1),
            kind: "JPEG",
            size: Some(1000),
            dim: None,
            alt: None,
            name: None,
            server: None,
            warning: warning.map(str::to_owned),
            cached,
        }
    }

    #[test]
    fn loads_without_a_click_only_where_allowed() {
        use Place::*;
        // (cached, warning, auto on, place) → may load on screen
        let rows = [
            (false, None, false, Followed, false),
            (false, None, true, Followed, true),
            (false, None, true, Stranger, false),
            (false, Some("gore"), true, Followed, false),
            // Cached images cost no network: the daemon answers from its cache first.
            (true, None, false, Stranger, true),
            // A content warning gates even a cached image: every time, a click.
            (true, Some("gore"), false, Followed, false),
            (true, Some("gore"), true, Followed, false),
        ];
        for (cached, warning, on, place, want) in rows {
            assert_eq!(
                attach(cached, warning).auto(on, place),
                want,
                "{cached} {warning:?} {on} {place:?}"
            );
        }
    }

    #[test]
    fn outside_text_is_sanitised_and_servers_shortened() {
        let m = MediaAttachmentInfo {
            ord: 0,
            url: "http://abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwx.onion/aa".into(),
            sha256: "aa".into(),
            mime: "image/png".into(),
            size: Some(1_234_567),
            dim: Some([100, 50]),
            alt: Some("a\u{202e}b\u{2066}c".into()),
            fallbacks: vec![],
            cached: false,
        };
        let a = Attach::public("e1", &m, Some("x\u{202e}y"));
        assert_eq!(a.alt.as_deref(), Some("abc"));
        assert_eq!(a.warning.as_deref(), Some("xy"));
        assert_eq!(a.server.as_deref(), Some("abcdef…uvwx.onion"));
        assert_eq!(bytes(1_234_567), "1.2 MB");
        assert_eq!(box_size(Some((100, 50))), (CARD_W, CARD_W / 2.0));
        assert_eq!(box_size(Some((1, 100))).1, CARD_MAX_H);
        assert_eq!(box_size(Some((100, 1))).1, CARD_MIN_H);
    }

    #[test]
    fn picks_check_the_path_and_keep_the_name_local() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("IMG_20261201_143022.jpg");
        std::fs::write(&f, b"not really a jpeg").unwrap();
        let mut p = Picks::default();
        for (path, why) in [
            ("relative/x.jpg", "full path"),
            ("/nonexistent/x.jpg", "No file"),
            (dir.path().to_str().unwrap(), "not a file"),
        ] {
            p.update(PickMsg::Path(text::Hidden(path.into())), 1);
            p.update(PickMsg::Add, 1);
            assert!(p.error.as_deref().unwrap().contains(why), "{path}");
            assert!(p.is_empty());
        }
        let empty = dir.path().join("empty.png");
        std::fs::write(&empty, b"").unwrap();
        p.update(
            PickMsg::Path(text::Hidden(empty.to_str().unwrap().into())),
            1,
        );
        p.update(PickMsg::Add, 1);
        assert!(p.is_empty());

        p.update(PickMsg::Path(text::Hidden(f.to_str().unwrap().into())), 1);
        p.update(PickMsg::Add, 1);
        assert_eq!(p.items.len(), 1);
        assert_eq!(p.items[0].shown, "IMG_20261201_143022.jpg");
        // The name is for this screen: what is sent is only what was typed.
        assert!(p.items[0].words.is_empty());
        assert!(!format!("{:?}", p.items[0]).contains("IMG_"));
        // One at most here.
        p.update(PickMsg::Path(text::Hidden(f.to_str().unwrap().into())), 1);
        p.update(PickMsg::Add, 1);
        assert_eq!(p.items.len(), 1);
        assert!(p.error.is_some());
        // Capped in bytes, at a character boundary: "é" is two.
        p.update(PickMsg::Words(0, text::Hidden("é".repeat(ALT_BYTES))), 1);
        assert_eq!(p.items[0].words.len(), ALT_BYTES);
        assert!(
            !format!("{:?}", PickMsg::Words(0, text::Hidden("secret".into()))).contains("secret")
        );
        assert!(!format!("{p:?}").contains("IMG_"));
        p.update(PickMsg::Remove(0), 1);
        assert!(p.is_empty());
    }
}
