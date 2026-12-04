//! Media protocol primitives (Phase 8, `docs/MEDIA_DESIGN.md` §3):
//! - NIP-68 (`kind:20`) picture posts and NIP-92 public `imeta` tags
//! - NIP-B7 / BUD-03 (`kind:10063`) Blossom server lists
//! - BUD-11 (`kind:24242`) constants
//! - Marmot `encrypted-media-v2` (`imeta` tags and canonical media-type algorithm)
//!
//! Pure protocol types and parsers; zero I/O.

use std::collections::HashSet;
use std::fmt;

use nostr::event::{Event, Tag};
use zeroize::Zeroize;

use crate::onion::{OnionBlobUrl, OnionHttpBase};

/// NIP-17 encrypted DM file message kind (inner NIP-59 rumor only; relays MUST reject bare).
pub const KIND_DM_FILE: u16 = 15;
/// NIP-68 picture-first post kind (regular, visible on relays).
pub const KIND_PICTURE: u16 = 20;
/// NIP-B7 / BUD-03 user Blossom server list kind (replaceable, visible on relays).
pub const KIND_BLOSSOM_SERVERS: u16 = 10063;
/// BUD-11 Blossom HTTP authorization token kind (HTTP header only; relays MUST reject).
pub const KIND_BLOSSOM_AUTH: u16 = 24242;

/// Encryption algorithm identifier required in NIP-17 `kind:15` DM file messages.
pub const DM_ENCRYPTION_AES_GCM: &str = "aes-gcm";

/// Hard maximum blob size in bytes (8 MiB, `docs/MEDIA_DESIGN.md` §3–§5).
pub const MAX_BLOB_BYTES: usize = 8 * 1024 * 1024;
/// Maximum accepted image width or height in pixels.
pub const MAX_IMAGE_DIM: u32 = 4096;
/// Maximum accepted pixel count (`width * height`, 8 MP).
pub const MAX_IMAGE_PIXELS: u64 = 8_388_608;
/// Maximum UTF-8 byte length of an `imeta` `alt` description.
pub const MAX_IMETA_ALT_BYTES: usize = 1_000;
/// Maximum fallback URLs stored per `imeta` tag.
pub const MAX_IMETA_FALLBACKS: usize = 4;
/// Maximum Blossom servers kept from a `kind:10063` server list.
pub const MAX_BLOSSOM_SERVERS: usize = 5;
/// Maximum `imeta` attachments accepted on a `kind:20` picture post.
pub const MAX_PICTURE_IMAGES: usize = 10;
/// Maximum `imeta` attachments accepted on a `kind:1` or `kind:1111` post.
pub const MAX_NOTE_ATTACHMENTS: usize = 4;
/// Maximum locators parsed in a Marmot `encrypted-media-v2` `imeta` tag.
pub const MAX_MARMOT_LOCATORS: usize = 4;

/// Static image MIME types allowed for public posts, avatars, and client decoding.
pub const ALLOWED_IMAGE_MIMES: &[&str] = &["image/jpeg", "image/png", "image/webp"];

/// Version string required in Marmot `encrypted-media-v2` `imeta` tags.
pub const MARMOT_MEDIA_V2: &str = "encrypted-media-v2";
/// Initial locator kind in Marmot `encrypted-media-v2`.
pub const MARMOT_LOCATOR_BLOSSOM_V1: &str = "blossom-v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MediaError {
    NotImeta,
    MissingField(&'static str),
    DuplicateField(&'static str),
    InvalidField(&'static str),
    UnsupportedVersion,
    UnsupportedMime,
    HashMismatch,
    ForbiddenField(&'static str),
}

impl fmt::Display for MediaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotImeta => f.write_str("tag is not an imeta tag"),
            Self::MissingField(k) => write!(f, "missing required imeta field `{k}`"),
            Self::DuplicateField(k) => write!(f, "duplicate imeta field `{k}`"),
            Self::InvalidField(k) => write!(f, "invalid imeta field `{k}`"),
            Self::UnsupportedVersion => f.write_str("unsupported encrypted-media version"),
            Self::UnsupportedMime => f.write_str("unsupported media type"),
            Self::HashMismatch => f.write_str("URL hash does not match `x` hash"),
            Self::ForbiddenField(k) => write!(f, "forbidden imeta field `{k}`"),
        }
    }
}

impl std::error::Error for MediaError {}

/// True iff `s` is exactly 64 lowercase hexadecimal ASCII characters (32-byte SHA-256).
pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// True iff `s` is exactly 24 lowercase hexadecimal ASCII characters (12-byte AEAD nonce).
pub fn is_nonce12_hex(s: &str) -> bool {
    s.len() == 24
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// True iff `mime` is one of the allowed static image types (`image/jpeg`, `image/png`, `image/webp`).
pub fn is_allowed_image_mime(mime: &str) -> bool {
    ALLOWED_IMAGE_MIMES.contains(&mime)
}

/// Canonical file extension (without leading dot) for Blossom URLs and display filenames.
pub fn ext_for_mime(mime: &str) -> &'static str {
    match mime {
        "image/jpeg" => "jpg",
        "image/png" => "png",
        "image/webp" => "webp",
        _ => "bin",
    }
}

/// Parse `<width>x<height>` with strict ASCII digits, each `>= 1`.
pub fn parse_positive_dim(s: &str) -> Option<(u32, u32)> {
    let (w, h) = s.split_once('x')?;
    if w.is_empty()
        || h.is_empty()
        || !w.bytes().all(|b| b.is_ascii_digit())
        || !h.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let w: u32 = w.parse().ok()?;
    let h: u32 = h.parse().ok()?;
    if w == 0 || h == 0 {
        return None;
    }
    Some((w, h))
}

/// Parse `<width>x<height>` with strict ASCII digits, each in `1..=MAX_IMAGE_DIM`
/// (public `imeta` render-hint cap; the 8 MP decode ceiling is enforced during image decoding).
pub fn parse_dim(s: &str) -> Option<(u32, u32)> {
    let (w, h) = parse_positive_dim(s)?;
    if w > MAX_IMAGE_DIM || h > MAX_IMAGE_DIM {
        return None;
    }
    Some((w, h))
}

fn is_ascii_marmot_ws(b: u8) -> bool {
    matches!(b, 0x09 | 0x0a | 0x0c | 0x0d | 0x20)
}

fn is_http_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Canonicalize a MIME media type per `docs/specs/marmot/foundation/canonical-encoding.md`
/// ("Media type canonicalization").
///
/// Frozen algorithm:
/// 1. take substring before first `;`;
/// 2. trim leading/trailing ASCII whitespace (`0x09`, `0x0a`, `0x0c`, `0x0d`, `0x20` only);
/// 3. ASCII lowercase;
/// 4. require exactly one `/`, non-empty type and subtype, each `<= 64` bytes, total `<= 128` bytes;
/// 5. require every type/subtype byte to be an ASCII HTTP token byte;
/// 6. apply alias `image/jpg` -> `image/jpeg`.
pub fn canonicalize_marmot_media_type(input: &str) -> Result<String, MediaError> {
    let head = input.split(';').next().unwrap_or("");
    let bytes = head.as_bytes();
    let start = bytes
        .iter()
        .position(|&b| !is_ascii_marmot_ws(b))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|&b| !is_ascii_marmot_ws(b))
        .map_or(start, |i| i + 1);
    let trimmed = &bytes[start..end];
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(MediaError::InvalidField("m"));
    }
    let lowered: Vec<u8> = trimmed.iter().map(u8::to_ascii_lowercase).collect();
    let s = std::str::from_utf8(&lowered).map_err(|_| MediaError::InvalidField("m"))?;
    let (ty, sub) = s.split_once('/').ok_or(MediaError::InvalidField("m"))?;
    if ty.is_empty() || sub.is_empty() || sub.contains('/') || ty.len() > 64 || sub.len() > 64 {
        return Err(MediaError::InvalidField("m"));
    }
    if !ty.bytes().all(is_http_token_byte) || !sub.bytes().all(is_http_token_byte) {
        return Err(MediaError::InvalidField("m"));
    }
    if s == "image/jpg" {
        Ok("image/jpeg".to_owned())
    } else {
        Ok(s.to_owned())
    }
}

/// Sanitize a user-supplied filename for Marmot `encrypted-media-v2` `filename` metadata:
/// strips any OS directory prefix (`/` or `\`), drops control/NUL characters, aligns the
/// extension to `mime`, and enforces `1..=255` UTF-8 bytes.
pub fn sanitize_filename(raw: &str, mime: &str) -> String {
    let ext = ext_for_mime(mime);
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let cleaned: String = base
        .chars()
        .filter(|c| !c.is_control() && *c != '\0')
        .collect();
    let stem = cleaned.trim().trim_matches('.');
    // Strip an existing image-like extension so the filename always matches the re-encoded type.
    let stem = match stem.rsplit_once('.') {
        Some((prefix, existing))
            if !prefix.is_empty()
                && existing.len() <= 5
                && existing.bytes().all(|b| b.is_ascii_alphanumeric()) =>
        {
            prefix
        }
        _ => stem,
    };
    let stem = stem.trim().trim_matches('.');
    let stem = if stem.is_empty() { "image" } else { stem };
    let max_stem = 255 - 1 - ext.len();
    let mut end = stem.len().min(max_stem);
    while end > 0 && !stem.is_char_boundary(end) {
        end -= 1;
    }
    let stem = if end == 0 { "image" } else { &stem[..end] };
    format!("{stem}.{ext}")
}

/// Validated public media attachment from a NIP-68 (`kind:20`) or NIP-92 (`imeta`) tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicImeta {
    pub url: OnionBlobUrl,
    pub mime: String,
    pub sha256: String,
    pub size: Option<u64>,
    pub dim: Option<(u32, u32)>,
    pub alt: Option<String>,
    pub fallbacks: Vec<OnionBlobUrl>,
}

impl PublicImeta {
    /// Parse a single `imeta` tag (`["imeta", "url ...", "m ...", ...]`).
    ///
    /// Enforces onion-only URLs, allowlisted static image MIME types, lowercase SHA-256
    /// matching any hash embedded in `url` or `fallback`, and size/dimension/length caps.
    pub fn parse(tag: &[String]) -> Result<Self, MediaError> {
        if tag.first().map(String::as_str) != Some("imeta") {
            return Err(MediaError::NotImeta);
        }
        let mut url: Option<OnionBlobUrl> = None;
        let mut mime: Option<String> = None;
        let mut sha256: Option<String> = None;
        let mut size: Option<u64> = None;
        let mut dim: Option<(u32, u32)> = None;
        let mut alt: Option<String> = None;
        let mut alt_seen = false;
        let mut fallbacks: Vec<OnionBlobUrl> = Vec::new();

        for item in &tag[1..] {
            let Some((k, v)) = item.split_once(' ') else {
                continue;
            };
            match k {
                "url" => {
                    if url.is_some() {
                        return Err(MediaError::DuplicateField("url"));
                    }
                    let parsed: OnionBlobUrl =
                        v.parse().map_err(|_| MediaError::InvalidField("url"))?;
                    url = Some(parsed);
                }
                "m" => {
                    if mime.is_some() {
                        return Err(MediaError::DuplicateField("m"));
                    }
                    if !is_allowed_image_mime(v) {
                        return Err(MediaError::UnsupportedMime);
                    }
                    mime = Some(v.to_owned());
                }
                "x" => {
                    if sha256.is_some() {
                        return Err(MediaError::DuplicateField("x"));
                    }
                    if !is_sha256_hex(v) {
                        return Err(MediaError::InvalidField("x"));
                    }
                    sha256 = Some(v.to_owned());
                }
                "size" => {
                    if size.is_some() {
                        return Err(MediaError::DuplicateField("size"));
                    }
                    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(MediaError::InvalidField("size"));
                    }
                    let n: u64 = v.parse().map_err(|_| MediaError::InvalidField("size"))?;
                    if n == 0 || n > MAX_BLOB_BYTES as u64 {
                        return Err(MediaError::InvalidField("size"));
                    }
                    size = Some(n);
                }
                "dim" => {
                    if dim.is_some() {
                        return Err(MediaError::DuplicateField("dim"));
                    }
                    dim = Some(parse_dim(v).ok_or(MediaError::InvalidField("dim"))?);
                }
                "alt" => {
                    if alt_seen {
                        return Err(MediaError::DuplicateField("alt"));
                    }
                    alt_seen = true;
                    if v.len() > MAX_IMETA_ALT_BYTES {
                        return Err(MediaError::InvalidField("alt"));
                    }
                    // An empty `alt` is no alt text (`to_tag` never writes one).
                    alt = (!v.is_empty()).then(|| v.to_owned());
                }
                "fallback" => {
                    if let Ok(fb) = v.parse::<OnionBlobUrl>()
                        && !fallbacks.contains(&fb)
                    {
                        fallbacks.push(fb);
                    }
                }
                // Unknown or ignored fields (`blurhash`, `thumbhash`, `annotate-user`, etc.)
                _ => {}
            }
        }

        let url = url.ok_or(MediaError::MissingField("url"))?;
        let mime = mime.ok_or(MediaError::MissingField("m"))?;
        let sha256 = sha256.ok_or(MediaError::MissingField("x"))?;

        if let Some(url_hash) = url.extracted_sha256()
            && url_hash != sha256
        {
            return Err(MediaError::HashMismatch);
        }
        // Keep only fallbacks whose embedded hash (if any) matches `x` and differ from primary,
        // then cap so invalid fallbacks listed first cannot crowd out valid later ones.
        fallbacks
            .retain(|fb| *fb != url && fb.extracted_sha256().is_none_or(|h| h == sha256.as_str()));
        fallbacks.truncate(MAX_IMETA_FALLBACKS);

        Ok(Self {
            url,
            mime,
            sha256,
            size,
            dim,
            alt,
            fallbacks,
        })
    }

    /// Encode back into a NIP-92/NIP-68 `imeta` tag.
    pub fn to_tag(&self) -> Tag {
        let mut fields = Vec::with_capacity(6 + self.fallbacks.len());
        fields.push("imeta".to_owned());
        fields.push(format!("url {}", self.url));
        fields.push(format!("m {}", self.mime));
        fields.push(format!("x {}", self.sha256));
        if let Some(size) = self.size {
            fields.push(format!("size {size}"));
        }
        if let Some((w, h)) = self.dim {
            fields.push(format!("dim {w}x{h}"));
        }
        if let Some(alt) = &self.alt
            && !alt.is_empty()
        {
            fields.push(format!("alt {alt}"));
        }
        for fb in &self.fallbacks {
            fields.push(format!("fallback {fb}"));
        }
        Tag::parse(fields).expect("valid imeta tag")
    }
}

/// Validated Marmot `encrypted-media-v2` attachment from an inner `kind:9` `imeta` tag
/// (`docs/specs/marmot/features/encrypted-media.md`). `Debug` omits the filename (R-10).
#[derive(Clone, PartialEq, Eq)]
pub struct MarmotImetaV2 {
    /// Ordered `(locator_kind, value)` pairs; at least one.
    pub locators: Vec<(String, String)>,
    pub ciphertext_sha256: String,
    pub plaintext_sha256: String,
    pub nonce_hex: String,
    pub mime: String,
    pub filename: String,
    pub dim: Option<(u32, u32)>,
    pub thumbhash: Option<String>,
}

impl fmt::Debug for MarmotImetaV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MarmotImetaV2")
            .field("locators", &self.locators.len())
            .field("ciphertext_sha256", &self.ciphertext_sha256)
            .field("plaintext_sha256", &self.plaintext_sha256)
            .field("mime", &self.mime)
            .field("filename_len", &self.filename.len())
            .field("dim", &self.dim)
            .finish_non_exhaustive()
    }
}

fn is_valid_locator_kind(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

fn is_structural_url(s: &str) -> bool {
    if s.is_empty() || s.len() > 2048 || !s.bytes().all(|b| b.is_ascii_graphic()) {
        return false;
    }
    let Some((scheme, rest)) = s.split_once(':') else {
        return false;
    };
    let mut sb = scheme.bytes();
    let Some(first) = sb.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic()
        || !sb.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return false;
    }
    if let Some(after) = rest.strip_prefix("//") {
        let authority = after.split(['/', '?', '#']).next().unwrap_or("");
        let host = authority.rsplit('@').next().unwrap_or("");
        let host_only = host.split(':').next().unwrap_or("");
        !host_only.is_empty()
    } else {
        !rest.is_empty()
    }
}

fn is_structural_http_or_https_url(s: &str) -> bool {
    if !is_structural_url(s) {
        return false;
    }
    let rest = if s
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        &s[7..]
    } else if s
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        &s[8..]
    } else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host = if authority.starts_with('[') {
        authority
            .split(']')
            .next()
            .unwrap_or("")
            .trim_start_matches('[')
    } else {
        authority.split(':').next().unwrap_or("")
    };
    !host.is_empty()
}

impl MarmotImetaV2 {
    /// Parse a single Marmot `encrypted-media-v2` `imeta` tag with full spec validation:
    /// - Rejects `blurhash`
    /// - Rejects duplicate single-occurrence fields (`v`, `ciphertext_sha256`,
    ///   `plaintext_sha256`, `nonce`, `m`, `filename`, `dim`, `thumbhash`)
    /// - Requires `m` to be byte-for-byte canonical (never silently normalized)
    /// - Validates `filename` (`1..=255` UTF-8 bytes, no NUL)
    /// - Validates `blossom-v1` locators structurally (`http`/`https` URL)
    pub fn parse(tag: &[String]) -> Result<Self, MediaError> {
        if tag.first().map(String::as_str) != Some("imeta") {
            return Err(MediaError::NotImeta);
        }
        let mut version: Option<&str> = None;
        let mut locators: Vec<(String, String)> = Vec::new();
        let mut ciphertext_sha256: Option<String> = None;
        let mut plaintext_sha256: Option<String> = None;
        let mut nonce_hex: Option<String> = None;
        let mut mime: Option<String> = None;
        let mut filename: Option<String> = None;
        let mut dim: Option<(u32, u32)> = None;
        let mut thumbhash: Option<String> = None;

        for item in &tag[1..] {
            let Some((k, v)) = item.split_once(' ') else {
                return Err(MediaError::InvalidField("imeta"));
            };
            match k {
                "blurhash" => return Err(MediaError::ForbiddenField("blurhash")),
                "v" => {
                    if version.is_some() {
                        return Err(MediaError::DuplicateField("v"));
                    }
                    if v != MARMOT_MEDIA_V2 {
                        return Err(MediaError::UnsupportedVersion);
                    }
                    version = Some(v);
                }
                "locator" => {
                    let (kind, val) = v
                        .split_once(' ')
                        .ok_or(MediaError::InvalidField("locator"))?;
                    if !is_valid_locator_kind(kind) || val.is_empty() || val.len() > 2048 {
                        return Err(MediaError::InvalidField("locator"));
                    }
                    if kind == MARMOT_LOCATOR_BLOSSOM_V1 {
                        if !is_structural_http_or_https_url(val) {
                            return Err(MediaError::InvalidField("locator"));
                        }
                    } else if !is_structural_url(val) {
                        return Err(MediaError::InvalidField("locator"));
                    }
                    if locators.len() < MAX_MARMOT_LOCATORS {
                        locators.push((kind.to_owned(), val.to_owned()));
                    }
                }
                "ciphertext_sha256" => {
                    if ciphertext_sha256.is_some() {
                        return Err(MediaError::DuplicateField("ciphertext_sha256"));
                    }
                    if !is_sha256_hex(v) {
                        return Err(MediaError::InvalidField("ciphertext_sha256"));
                    }
                    ciphertext_sha256 = Some(v.to_owned());
                }
                "plaintext_sha256" => {
                    if plaintext_sha256.is_some() {
                        return Err(MediaError::DuplicateField("plaintext_sha256"));
                    }
                    if !is_sha256_hex(v) {
                        return Err(MediaError::InvalidField("plaintext_sha256"));
                    }
                    plaintext_sha256 = Some(v.to_owned());
                }
                "nonce" => {
                    if nonce_hex.is_some() {
                        return Err(MediaError::DuplicateField("nonce"));
                    }
                    if !is_nonce12_hex(v) {
                        return Err(MediaError::InvalidField("nonce"));
                    }
                    nonce_hex = Some(v.to_owned());
                }
                "m" => {
                    if mime.is_some() {
                        return Err(MediaError::DuplicateField("m"));
                    }
                    // Spec: receiver MUST reject unless stored bytes equal canonical form.
                    let canonical = canonicalize_marmot_media_type(v)?;
                    if canonical != v {
                        return Err(MediaError::InvalidField("m"));
                    }
                    mime = Some(canonical);
                }
                "filename" => {
                    if filename.is_some() {
                        return Err(MediaError::DuplicateField("filename"));
                    }
                    if v.is_empty() || v.len() > 255 || v.contains('\0') {
                        return Err(MediaError::InvalidField("filename"));
                    }
                    filename = Some(v.to_owned());
                }
                "dim" => {
                    if dim.is_some() {
                        return Err(MediaError::DuplicateField("dim"));
                    }
                    dim = Some(parse_positive_dim(v).ok_or(MediaError::InvalidField("dim"))?);
                }
                "thumbhash" => {
                    if thumbhash.is_some() {
                        return Err(MediaError::DuplicateField("thumbhash"));
                    }
                    if v.is_empty() || v.len() > 128 {
                        return Err(MediaError::InvalidField("thumbhash"));
                    }
                    thumbhash = Some(v.to_owned());
                }
                _ => {}
            }
        }

        if version.is_none() {
            return Err(MediaError::MissingField("v"));
        }
        if locators.is_empty() {
            return Err(MediaError::MissingField("locator"));
        }
        let ciphertext_sha256 =
            ciphertext_sha256.ok_or(MediaError::MissingField("ciphertext_sha256"))?;
        let plaintext_sha256 =
            plaintext_sha256.ok_or(MediaError::MissingField("plaintext_sha256"))?;
        let nonce_hex = nonce_hex.ok_or(MediaError::MissingField("nonce"))?;
        let mime = mime.ok_or(MediaError::MissingField("m"))?;
        let filename = filename.ok_or(MediaError::MissingField("filename"))?;

        Ok(Self {
            locators,
            ciphertext_sha256,
            plaintext_sha256,
            nonce_hex,
            mime,
            filename,
            dim,
            thumbhash,
        })
    }

    /// Filter `blossom-v1` locators down to onion-only URLs whose embedded hash (if any)
    /// matches `ciphertext_sha256` (INV-1, `docs/specs/marmot/features/encrypted-media.md`).
    pub fn onion_blossom_locators(&self) -> Vec<OnionBlobUrl> {
        let mut out = Vec::new();
        for (kind, val) in &self.locators {
            if kind != MARMOT_LOCATOR_BLOSSOM_V1 {
                continue;
            }
            if let Ok(url) = val.parse::<OnionBlobUrl>()
                && url
                    .extracted_sha256()
                    .is_none_or(|h| h == self.ciphertext_sha256)
                && !out.contains(&url)
            {
                out.push(url);
            }
        }
        out
    }

    /// Encode into an ordered Marmot `encrypted-media-v2` `imeta` tag.
    pub fn to_tag(&self) -> Tag {
        let mut fields = Vec::with_capacity(8 + self.locators.len());
        fields.push("imeta".to_owned());
        fields.push(format!("v {MARMOT_MEDIA_V2}"));
        for (kind, val) in &self.locators {
            fields.push(format!("locator {kind} {val}"));
        }
        fields.push(format!("ciphertext_sha256 {}", self.ciphertext_sha256));
        fields.push(format!("plaintext_sha256 {}", self.plaintext_sha256));
        fields.push(format!("nonce {}", self.nonce_hex));
        fields.push(format!("m {}", self.mime));
        fields.push(format!("filename {}", self.filename));
        if let Some((w, h)) = self.dim {
            fields.push(format!("dim {w}x{h}"));
        }
        if let Some(th) = &self.thumbhash {
            fields.push(format!("thumbhash {th}"));
        }
        Tag::parse(fields).expect("valid marmot imeta tag")
    }
}

/// Validated NIP-17 `kind:15` encrypted DM image attachment (`docs/specs/nips/17.md`,
/// `docs/MEDIA_DESIGN.md` §7).
///
/// Key and nonce material are redacted in `Debug` (INV-3, R-10) and zeroized on drop.
/// `thumb` is never emitted and always ignored on receive to prevent AES-GCM nonce reuse.
#[derive(Clone, PartialEq, Eq)]
pub struct DmFileAttachment {
    pub url: OnionBlobUrl,
    pub mime: String,
    pub ciphertext_sha256: String,
    pub plaintext_sha256: String,
    pub key_hex: String,
    pub nonce_hex: String,
    pub size: Option<u64>,
    pub dim: Option<(u32, u32)>,
    pub fallbacks: Vec<OnionBlobUrl>,
}

impl fmt::Debug for DmFileAttachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DmFileAttachment")
            .field("url", &self.url)
            .field("mime", &self.mime)
            .field("ciphertext_sha256", &self.ciphertext_sha256)
            .field("plaintext_sha256", &self.plaintext_sha256)
            .field("key_hex", &"[redacted]")
            .field("nonce_hex", &"[redacted]")
            .field("size", &self.size)
            .field("dim", &self.dim)
            .field("fallbacks", &self.fallbacks)
            .finish()
    }
}

impl Drop for DmFileAttachment {
    fn drop(&mut self) {
        self.key_hex.zeroize();
        self.nonce_hex.zeroize();
    }
}

impl DmFileAttachment {
    /// Parse a NIP-17 `kind:15` rumor's `content` (primary onion blob URL) and `tags`.
    ///
    /// Enforces onion-only URLs (INV-1), allowlisted static image MIME types, `aes-gcm`,
    /// 32-byte key + 12-byte nonce lowercase hex, required `x` and `ox` SHA-256 hashes,
    /// duplicate-tag rejection, and URL-hash consistency. `thumb` is explicitly ignored.
    pub fn parse(content: &str, tags: &[Vec<String>]) -> Result<Self, MediaError> {
        let url: OnionBlobUrl = content
            .trim()
            .parse()
            .map_err(|_| MediaError::InvalidField("url"))?;

        let mut mime: Option<String> = None;
        let mut algo: Option<&str> = None;
        let mut key_hex: Option<String> = None;
        let mut nonce_hex: Option<String> = None;
        let mut ciphertext_sha256: Option<String> = None;
        let mut plaintext_sha256: Option<String> = None;
        let mut size: Option<u64> = None;
        let mut dim: Option<(u32, u32)> = None;

        for tag in tags {
            let Some(name) = tag.first().map(String::as_str) else {
                continue;
            };
            match name {
                "file-type" => {
                    if mime.is_some() {
                        return Err(MediaError::DuplicateField("file-type"));
                    }
                    let v = tag
                        .get(1)
                        .map(String::as_str)
                        .ok_or(MediaError::InvalidField("file-type"))?;
                    if !is_allowed_image_mime(v) {
                        return Err(MediaError::UnsupportedMime);
                    }
                    mime = Some(v.to_owned());
                }
                "encryption-algorithm" => {
                    if algo.is_some() {
                        return Err(MediaError::DuplicateField("encryption-algorithm"));
                    }
                    let v = tag
                        .get(1)
                        .map(String::as_str)
                        .ok_or(MediaError::InvalidField("encryption-algorithm"))?;
                    if v != DM_ENCRYPTION_AES_GCM {
                        return Err(MediaError::InvalidField("encryption-algorithm"));
                    }
                    algo = Some(DM_ENCRYPTION_AES_GCM);
                }
                "decryption-key" => {
                    if key_hex.is_some() {
                        return Err(MediaError::DuplicateField("decryption-key"));
                    }
                    let v = tag
                        .get(1)
                        .map(String::as_str)
                        .ok_or(MediaError::InvalidField("decryption-key"))?;
                    if !is_sha256_hex(v) {
                        return Err(MediaError::InvalidField("decryption-key"));
                    }
                    key_hex = Some(v.to_owned());
                }
                "decryption-nonce" => {
                    if nonce_hex.is_some() {
                        return Err(MediaError::DuplicateField("decryption-nonce"));
                    }
                    let v = tag
                        .get(1)
                        .map(String::as_str)
                        .ok_or(MediaError::InvalidField("decryption-nonce"))?;
                    if !is_nonce12_hex(v) {
                        return Err(MediaError::InvalidField("decryption-nonce"));
                    }
                    nonce_hex = Some(v.to_owned());
                }
                "x" => {
                    if ciphertext_sha256.is_some() {
                        return Err(MediaError::DuplicateField("x"));
                    }
                    let v = tag
                        .get(1)
                        .map(String::as_str)
                        .ok_or(MediaError::InvalidField("x"))?;
                    if !is_sha256_hex(v) {
                        return Err(MediaError::InvalidField("x"));
                    }
                    ciphertext_sha256 = Some(v.to_owned());
                }
                "ox" => {
                    if plaintext_sha256.is_some() {
                        return Err(MediaError::DuplicateField("ox"));
                    }
                    let v = tag
                        .get(1)
                        .map(String::as_str)
                        .ok_or(MediaError::InvalidField("ox"))?;
                    if !is_sha256_hex(v) {
                        return Err(MediaError::InvalidField("ox"));
                    }
                    plaintext_sha256 = Some(v.to_owned());
                }
                "size" => {
                    if size.is_some() {
                        return Err(MediaError::DuplicateField("size"));
                    }
                    let v = tag
                        .get(1)
                        .map(String::as_str)
                        .ok_or(MediaError::InvalidField("size"))?;
                    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(MediaError::InvalidField("size"));
                    }
                    let n: u64 = v.parse().map_err(|_| MediaError::InvalidField("size"))?;
                    if n == 0 || n > MAX_BLOB_BYTES as u64 {
                        return Err(MediaError::InvalidField("size"));
                    }
                    size = Some(n);
                }
                "dim" => {
                    if dim.is_some() {
                        return Err(MediaError::DuplicateField("dim"));
                    }
                    let v = tag
                        .get(1)
                        .map(String::as_str)
                        .ok_or(MediaError::InvalidField("dim"))?;
                    dim = Some(parse_dim(v).ok_or(MediaError::InvalidField("dim"))?);
                }
                // `fallback` is collected in the bounded second pass below once `x` is known;
                // `thumb` is intentionally ignored (AES-GCM nonce reuse hazard in NIP-17);
                // `p`, `e`, `subject`, `blurhash`, `thumbhash`, and unknown tags are ignored here.
                _ => {}
            }
        }

        let mime = mime.ok_or(MediaError::MissingField("file-type"))?;
        if algo.is_none() {
            return Err(MediaError::MissingField("encryption-algorithm"));
        }
        let key_hex = key_hex.ok_or(MediaError::MissingField("decryption-key"))?;
        let nonce_hex = nonce_hex.ok_or(MediaError::MissingField("decryption-nonce"))?;
        let ciphertext_sha256 = ciphertext_sha256.ok_or(MediaError::MissingField("x"))?;
        let plaintext_sha256 = plaintext_sha256.ok_or(MediaError::MissingField("ox"))?;

        if let Some(url_hash) = url.extracted_sha256()
            && url_hash != ciphertext_sha256
        {
            return Err(MediaError::HashMismatch);
        }

        // Collect at most MAX_IMETA_FALLBACKS valid, hash-matching onion fallbacks in O(N) time
        // and O(1) memory so a hostile 2 MiB wrap cannot trigger quadratic parsing (INV-5).
        let mut fallbacks: Vec<OnionBlobUrl> = Vec::with_capacity(MAX_IMETA_FALLBACKS);
        let mut seen: HashSet<OnionBlobUrl> = HashSet::with_capacity(MAX_IMETA_FALLBACKS + 1);
        seen.insert(url.clone());
        for tag in tags {
            if fallbacks.len() >= MAX_IMETA_FALLBACKS {
                break;
            }
            if tag.first().map(String::as_str) != Some("fallback") {
                continue;
            }
            if let Some(v) = tag.get(1)
                && let Ok(fb) = v.parse::<OnionBlobUrl>()
                && fb
                    .extracted_sha256()
                    .is_none_or(|h| h == ciphertext_sha256.as_str())
                && seen.insert(fb.clone())
            {
                fallbacks.push(fb);
            }
        }

        Ok(Self {
            url,
            mime,
            ciphertext_sha256,
            plaintext_sha256,
            key_hex,
            nonce_hex,
            size,
            dim,
            fallbacks,
        })
    }

    /// Encode into NIP-17 `kind:15` tags (excluding the caller's `p` tag). Never emits `thumb`.
    pub fn to_tags(&self) -> Vec<Tag> {
        let mut out = Vec::with_capacity(8 + self.fallbacks.len());
        out.push(Tag::parse(["file-type", &self.mime]).expect("valid file-type tag"));
        out.push(
            Tag::parse(["encryption-algorithm", DM_ENCRYPTION_AES_GCM])
                .expect("valid encryption-algorithm tag"),
        );
        out.push(Tag::parse(["decryption-key", &self.key_hex]).expect("valid decryption-key tag"));
        out.push(
            Tag::parse(["decryption-nonce", &self.nonce_hex]).expect("valid decryption-nonce tag"),
        );
        out.push(Tag::parse(["x", &self.ciphertext_sha256]).expect("valid x tag"));
        out.push(Tag::parse(["ox", &self.plaintext_sha256]).expect("valid ox tag"));
        if let Some(size) = self.size {
            out.push(Tag::parse(["size", &size.to_string()]).expect("valid size tag"));
        }
        if let Some((w, h)) = self.dim {
            out.push(Tag::parse(["dim", &format!("{w}x{h}")]).expect("valid dim tag"));
        }
        for fb in &self.fallbacks {
            out.push(Tag::parse(["fallback", &fb.to_string()]).expect("valid fallback tag"));
        }
        out
    }
}

/// Extract up to [`MAX_BLOSSOM_SERVERS`] unique, ordered onion Blossom server roots from a
/// `kind:10063` event (NIP-B7 / BUD-03). Non-onion or malformed `server` tags are ignored.
pub fn parse_blossom_server_list(event: &Event) -> Vec<OnionHttpBase> {
    if event.kind.as_u16() != KIND_BLOSSOM_SERVERS {
        return Vec::new();
    }
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for tag in event.tags.iter() {
        let s = tag.as_slice();
        if s.first().map(String::as_str) != Some("server") {
            continue;
        }
        let Some(raw) = s.get(1) else {
            continue;
        };
        if let Ok(base) = raw.parse::<OnionHttpBase>()
            && seen.insert(base.clone())
        {
            out.push(base);
            if out.len() >= MAX_BLOSSOM_SERVERS {
                break;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use nostr::event::{EventBuilder, FinalizeEvent, Kind};
    use nostr::key::Keys;

    use super::*;

    const DDG: &str = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad";
    const TOR: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid";
    const H1: &str = "b1674191a88ec5cdd733e4240a81803105dc412d6c6708d53ab94fc248f4f553";
    const H2: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const NONCE: &str = "00112233445566778899aabb";

    #[test]
    fn empty_alt_is_no_alt_and_round_trips() {
        let tag = |alts: &[&str]| -> Vec<String> {
            let mut t = vec![
                "imeta".to_owned(),
                format!("url http://{DDG}.onion/{H1}.png"),
                "m image/png".to_owned(),
                format!("x {H1}"),
            ];
            t.extend(alts.iter().map(|a| format!("alt {a}")));
            t
        };
        let p = PublicImeta::parse(&tag(&[""])).unwrap();
        assert_eq!(p.alt, None);
        assert_eq!(PublicImeta::parse(p.to_tag().as_slice()).unwrap(), p);
        assert!(matches!(
            PublicImeta::parse(&tag(&["", "x"])),
            Err(MediaError::DuplicateField("alt"))
        ));
        assert_eq!(
            PublicImeta::parse(&tag(&["a b"])).unwrap().alt.as_deref(),
            Some("a b")
        );
    }

    #[test]
    fn canonicalize_marmot_media_type_follows_spec() {
        assert_eq!(
            canonicalize_marmot_media_type("  Image/JPG ; charset=utf-8").unwrap(),
            "image/jpeg"
        );
        assert_eq!(
            canonicalize_marmot_media_type("\t\r\nimage/PNG\x0c").unwrap(),
            "image/png"
        );
        assert_eq!(
            canonicalize_marmot_media_type("application/octet-stream").unwrap(),
            "application/octet-stream"
        );
        // Vertical tab 0x0b is NOT trimmed per spec.
        assert!(canonicalize_marmot_media_type("\x0bimage/png").is_err());
        assert!(canonicalize_marmot_media_type("image/png/extra").is_err());
        assert!(canonicalize_marmot_media_type("image/").is_err());
        assert!(canonicalize_marmot_media_type("/png").is_err());
        assert!(canonicalize_marmot_media_type("image/p ng").is_err());
    }

    #[test]
    fn sanitize_filename_strips_paths_and_aligns_extension() {
        assert_eq!(
            sanitize_filename("/home/alice/secret/photo.HEIC", "image/jpeg"),
            "photo.jpg"
        );
        assert_eq!(
            sanitize_filename(r"C:\Users\bob\pic.png", "image/png"),
            "pic.png"
        );
        assert_eq!(
            sanitize_filename("../..\0/.hidden", "image/png"),
            "hidden.png"
        );
        assert_eq!(sanitize_filename("...", "image/jpeg"), "image.jpg");
        let long = "a".repeat(300);
        let out = sanitize_filename(&long, "image/png");
        assert!(out.len() <= 255);
        assert!(out.ends_with(".png"));
    }

    #[test]
    fn public_imeta_round_trips_and_enforces_rules() {
        let tag = vec![
            "imeta".into(),
            format!("url http://{DDG}.onion/{H1}.jpg"),
            "m image/jpeg".into(),
            format!("x {H1}"),
            "size 12345".into(),
            "dim 800x600".into(),
            "alt A quiet photo".into(),
            format!("fallback http://{TOR}.onion/{H1}.jpg"),
            "fallback https://clearnet.example/bad.jpg".into(),
            format!("fallback http://{TOR}.onion/{H2}.jpg"),
        ];
        let parsed = PublicImeta::parse(&tag).unwrap();
        assert_eq!(parsed.sha256, H1);
        assert_eq!(parsed.dim, Some((800, 600)));
        assert_eq!(parsed.fallbacks.len(), 1);
        assert_eq!(
            parsed.fallbacks[0].to_string(),
            format!("http://{TOR}.onion/{H1}.jpg")
        );

        let encoded = parsed.to_tag();
        let reparsed = PublicImeta::parse(encoded.as_slice()).unwrap();
        assert_eq!(reparsed, parsed);

        // Hash mismatch between URL and x rejected.
        let bad_hash = vec![
            "imeta".into(),
            format!("url http://{DDG}.onion/{H2}.jpg"),
            "m image/jpeg".into(),
            format!("x {H1}"),
        ];
        assert_eq!(PublicImeta::parse(&bad_hash), Err(MediaError::HashMismatch));

        // Clearnet URL rejected.
        let clearnet = vec![
            "imeta".into(),
            format!("url https://example.com/{H1}.jpg"),
            "m image/jpeg".into(),
            format!("x {H1}"),
        ];
        assert_eq!(
            PublicImeta::parse(&clearnet),
            Err(MediaError::InvalidField("url"))
        );

        // Disallowed MIME (e.g. image/svg+xml, image/gif) rejected.
        let bad_mime = vec![
            "imeta".into(),
            format!("url http://{DDG}.onion/{H1}.gif"),
            "m image/gif".into(),
            format!("x {H1}"),
        ];
        assert_eq!(
            PublicImeta::parse(&bad_mime),
            Err(MediaError::UnsupportedMime)
        );
    }

    #[test]
    fn marmot_imeta_v2_enforces_strict_spec_rules() {
        let tag = vec![
            "imeta".into(),
            "v encrypted-media-v2".into(),
            format!("locator blossom-v1 http://{DDG}.onion/{H1}.bin"),
            format!("locator blossom-v1 https://clearnet.example/{H1}.bin"),
            format!("ciphertext_sha256 {H1}"),
            format!("plaintext_sha256 {H2}"),
            format!("nonce {NONCE}"),
            "m image/jpeg".into(),
            "filename photo.jpg".into(),
            "dim 1200x900".into(),
        ];
        let parsed = MarmotImetaV2::parse(&tag).unwrap();
        assert_eq!(parsed.locators.len(), 2);
        // Only the onion locator is returned for fetching (INV-1).
        let onions = parsed.onion_blossom_locators();
        assert_eq!(onions.len(), 1);
        assert_eq!(
            onions[0].to_string(),
            format!("http://{DDG}.onion/{H1}.bin")
        );

        let reparsed = MarmotImetaV2::parse(parsed.to_tag().as_slice()).unwrap();
        assert_eq!(reparsed, parsed);
        // R-10: `Debug` never shows the attachment name.
        let dbg = format!("{parsed:?}");
        assert!(
            !dbg.contains("photo") && dbg.contains("filename_len"),
            "{dbg}"
        );

        // blurhash is forbidden in v2.
        let mut with_blur = tag.clone();
        with_blur.push("blurhash L6PZfSi_.AyE_3t7t7R**0o#DgR4".into());
        assert_eq!(
            MarmotImetaV2::parse(&with_blur),
            Err(MediaError::ForbiddenField("blurhash"))
        );

        // Duplicate single-occurrence field rejected.
        let mut dup_m = tag.clone();
        dup_m.push("m image/png".into());
        assert_eq!(
            MarmotImetaV2::parse(&dup_m),
            Err(MediaError::DuplicateField("m"))
        );

        // Non-canonical m rejected (never silently normalized).
        let mut non_canon = tag.clone();
        non_canon[7] = "m Image/JPEG".into();
        assert_eq!(
            MarmotImetaV2::parse(&non_canon),
            Err(MediaError::InvalidField("m"))
        );

        // Non-URL non-blossom locator rejected; malformed blossom URLs rejected.
        let mut bad_other = tag.clone();
        bad_other[2] = "locator ipfs-v1 not a url".into();
        assert_eq!(
            MarmotImetaV2::parse(&bad_other),
            Err(MediaError::InvalidField("locator"))
        );
        let mut bad_http = tag.clone();
        bad_http[2] = "locator blossom-v1 http://?foo".into();
        assert_eq!(
            MarmotImetaV2::parse(&bad_http),
            Err(MediaError::InvalidField("locator"))
        );

        // Large dim (>8 MP) is accepted as a render hint in Marmot v2 (enforced at decode time).
        let mut big_dim = tag.clone();
        big_dim[9] = "dim 4000x3000".into();
        assert_eq!(
            MarmotImetaV2::parse(&big_dim).unwrap().dim,
            Some((4000, 3000))
        );
    }

    #[test]
    fn parse_blossom_server_list_filters_onion_dedups_and_caps() {
        let keys = Keys::generate();
        let ev = EventBuilder::new(Kind::Custom(KIND_BLOSSOM_SERVERS), "")
            .tags([
                Tag::parse(["server", &format!("http://{DDG}.onion/")]).unwrap(),
                Tag::parse(["server", "https://clearnet.example"]).unwrap(),
                Tag::parse(["server", &format!("http://{DDG}.onion:80")]).unwrap(),
                Tag::parse(["server", &format!("http://{TOR}.onion:8080")]).unwrap(),
            ])
            .finalize(&keys)
            .unwrap();
        let servers = parse_blossom_server_list(&ev);
        assert_eq!(servers.len(), 2);
        assert_eq!(servers[0].to_string(), format!("http://{DDG}.onion"));
        assert_eq!(
            servers[0].to_whatwg_string(),
            format!("http://{DDG}.onion/")
        );
        assert_eq!(servers[1].to_string(), format!("http://{TOR}.onion:8080"));
    }

    #[test]
    fn dm_file_attachment_round_trips_and_enforces_rules() {
        const KEY: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let content = format!("http://{DDG}.onion/{H1}");
        let tags = vec![
            vec!["p".into(), H2.into()],
            vec!["file-type".into(), "image/jpeg".into()],
            vec!["encryption-algorithm".into(), "aes-gcm".into()],
            vec!["decryption-key".into(), KEY.into()],
            vec!["decryption-nonce".into(), NONCE.into()],
            vec!["x".into(), H1.into()],
            vec!["ox".into(), H2.into()],
            vec!["size".into(), "4096".into()],
            vec!["dim".into(), "640x480".into()],
            vec!["fallback".into(), format!("http://{TOR}.onion/{H1}")],
            vec!["fallback".into(), format!("https://clearnet.example/{H1}")],
            vec!["fallback".into(), format!("http://{TOR}.onion/{H2}")],
            vec!["thumb".into(), format!("http://{DDG}.onion/{H2}")],
        ];
        let parsed = DmFileAttachment::parse(&content, &tags).unwrap();
        assert_eq!(parsed.mime, "image/jpeg");
        assert_eq!(parsed.ciphertext_sha256, H1);
        assert_eq!(parsed.plaintext_sha256, H2);
        assert_eq!(parsed.size, Some(4096));
        assert_eq!(parsed.dim, Some((640, 480)));
        assert_eq!(parsed.fallbacks.len(), 1);
        assert_eq!(
            parsed.fallbacks[0].to_string(),
            format!("http://{TOR}.onion/{H1}")
        );

        // Debug redacts secret key and nonce (INV-3, R-10).
        let dbg = format!("{parsed:?}");
        assert!(!dbg.contains(KEY), "key leaked in Debug: {dbg}");
        assert!(!dbg.contains(NONCE), "nonce leaked in Debug: {dbg}");

        // Round-trip through to_tags; `thumb` is never emitted.
        let encoded: Vec<Vec<String>> = parsed
            .to_tags()
            .into_iter()
            .map(|t| t.as_slice().to_vec())
            .collect();
        assert!(
            encoded
                .iter()
                .all(|t| t.first().map(String::as_str) != Some("thumb"))
        );
        let reparsed = DmFileAttachment::parse(&parsed.url.to_string(), &encoded).unwrap();
        assert_eq!(reparsed, parsed);

        // Clearnet primary URL rejected (INV-1).
        assert_eq!(
            DmFileAttachment::parse(&format!("https://example.com/{H1}"), &tags),
            Err(MediaError::InvalidField("url"))
        );

        // Non-aes-gcm rejected.
        let mut bad_algo = tags.clone();
        bad_algo[2] = vec!["encryption-algorithm".into(), "chacha20".into()];
        assert_eq!(
            DmFileAttachment::parse(&content, &bad_algo),
            Err(MediaError::InvalidField("encryption-algorithm"))
        );

        // Disallowed MIME rejected.
        let mut bad_mime = tags.clone();
        bad_mime[1] = vec!["file-type".into(), "image/svg+xml".into()];
        assert_eq!(
            DmFileAttachment::parse(&content, &bad_mime),
            Err(MediaError::UnsupportedMime)
        );

        // URL hash mismatch against `x` rejected.
        assert_eq!(
            DmFileAttachment::parse(&format!("http://{DDG}.onion/{H2}"), &tags),
            Err(MediaError::HashMismatch)
        );

        // Missing `ox` rejected.
        let no_ox: Vec<Vec<String>> = tags.iter().filter(|t| t[0] != "ox").cloned().collect();
        assert_eq!(
            DmFileAttachment::parse(&content, &no_ox),
            Err(MediaError::MissingField("ox"))
        );

        // Duplicate single-occurrence tag rejected.
        let mut dup_x = tags.clone();
        dup_x.push(vec!["x".into(), H1.into()]);
        assert_eq!(
            DmFileAttachment::parse(&content, &dup_x),
            Err(MediaError::DuplicateField("x"))
        );
    }
}
