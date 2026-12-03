//! Client media subsystem (Phase 8, `docs/MEDIA_DESIGN.md` §5 & §8):
//! - `sanitize`: strict decode, EXIF orientation, metadata stripping, re-encode, display scaling
//! - `blossom`: onion-only `Oneshot` Blossom HTTP/1.1 client (BUD-01/02/11/12)
//! - `cache`: per-identity SQLCipher encrypted media cache (`<data_dir>/media/<id>.db`)

pub mod blossom;
pub mod cache;
pub mod crypto;
pub mod sanitize;

use std::fmt;
use std::sync::Arc;

use cgka_traits::app_components::GroupBlossomImageV1;
use cgka_traits::engine::EpochPin;
use nostr::event::EventId;
use nostr::key::{Keys, PublicKey, SecretKey};
use ungov_proto::media::{
    DmFileAttachment, MARMOT_LOCATOR_BLOSSOM_V1, MAX_BLOB_BYTES, MAX_BLOSSOM_SERVERS,
    MAX_IMETA_FALLBACKS, MAX_MARMOT_LOCATORS, MAX_NOTE_ATTACHMENTS, MarmotImetaV2,
    canonicalize_marmot_media_type, is_sha256_hex, sanitize_filename,
};
use ungov_proto::{OnionBlobUrl, OnionHttpBase};
use ungov_transport::Transport;
use zeroize::{Zeroize, Zeroizing};

pub use blossom::{
    BlobDescriptor, BlossomAuthMode, BlossomError, DEFAULT_UPLOAD_POW_BITS, HeadInfo,
    MAX_CLIENT_POW_BITS, MultiUploadOutcome, ServerUploadSuccess,
};
pub use cache::{
    CacheScope, CachedBlob, CachedBlobMeta, DEFAULT_CACHE_MAX_MB, MAX_CACHE_MAX_MB,
    MIN_CACHE_MAX_MB, MediaCache, MediaCacheStats, NewCacheEntry,
};
pub use sanitize::{
    CleanImage, DisplayImage, MAX_CONCURRENT_IMAGE_JOBS, MAX_DECODE_ALLOC_BYTES, MAX_DISPLAY_BYTES,
    MAX_DISPLAY_DIM, MAX_UPLOAD_INPUT_BYTES, MIN_DISPLAY_DIM, SanitizeError, UploadPurpose,
    VerifiedImage,
};

/// Maximum candidate onion URLs attempted sequentially for one media fetch (§5.2).
pub const MAX_FETCH_CANDIDATES: usize = 6;
/// Maximum UTF-8 byte length of a NIP-68 picture `title` tag (§3.4).
pub const MAX_PICTURE_TITLE_BYTES: usize = 200;
/// Maximum UTF-8 byte length of a NIP-68 `content-warning` tag (§3.4).
pub const MAX_CONTENT_WARNING_BYTES: usize = 200;

/// Error returned by the media pipeline (sanitize, crypto, Blossom HTTP, fetch gating).
#[derive(Debug, thiserror::Error)]
pub enum MediaError {
    #[error(transparent)]
    Sanitize(#[from] SanitizeError),
    #[error(transparent)]
    Crypto(#[from] crypto::MediaCryptoError),
    #[error(transparent)]
    Blossom(#[from] BlossomError),
    #[error("media fetch refused: {0}")]
    Denied(FetchDenyReason),
    #[error("no reachable Blossom server had the verified blob")]
    NotFound,
}

/// Configured Blossom server entry for an identity (`blossom_server` table).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlossomServerEntry {
    pub url: OnionHttpBase,
    pub auth_mode: BlossomAuthMode,
}

/// Caller reference to an image previously uploaded by the active identity.
///
/// Only `sha256` and optional `alt` come from the caller; URLs, fallbacks, MIME, size, and
/// dimensions are always resolved from `main.db`'s `media_upload` rows for the active identity
/// so cross-identity refs, non-onion URLs, or forged metadata are impossible (INV-1, INV-6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadRef {
    pub sha256: String,
    pub alt: Option<String>,
}

/// Returned after uploading a sanitized image to the identity's Blossom server(s).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadedMedia {
    pub sha256: String,
    pub url: OnionBlobUrl,
    pub fallbacks: Vec<OnionBlobUrl>,
    pub mime: String,
    pub size: u64,
    pub width: u32,
    pub height: u32,
    pub failed_servers: Vec<(OnionHttpBase, String)>,
}

/// Parsed public media attachment stored in `event_media` and surfaced on `NoteView` / `PostView`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaAttachment {
    pub ord: u32,
    pub url: OnionBlobUrl,
    pub sha256: String,
    pub mime: String,
    pub size: Option<u64>,
    pub dim: Option<(u32, u32)>,
    pub alt: Option<String>,
    pub fallbacks: Vec<OnionBlobUrl>,
}

/// Validated onion-only profile avatar or banner reference from `kind:0`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileMedia {
    pub url: OnionBlobUrl,
    pub sha256: String,
    pub size: Option<u64>,
    pub dim: Option<(u32, u32)>,
    pub fallbacks: Vec<OnionBlobUrl>,
}

/// Parsed Marmot `encrypted-media-v2` attachment metadata surfaced on `GroupMessage` views.
/// Never contains decryption keys or exporter secrets (INV-3, R-10); `Debug` omits the filename.
#[derive(Clone, PartialEq, Eq)]
pub struct GroupMediaAttachment {
    pub ord: u32,
    pub locators: Vec<OnionBlobUrl>,
    pub ciphertext_sha256: String,
    pub plaintext_sha256: String,
    pub mime: String,
    pub filename: String,
    pub dim: Option<(u32, u32)>,
}

impl fmt::Debug for GroupMediaAttachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupMediaAttachment")
            .field("ord", &self.ord)
            .field("locators", &self.locators.len())
            .field("ciphertext_sha256", &self.ciphertext_sha256)
            .field("mime", &self.mime)
            .field("filename_len", &self.filename.len())
            .field("dim", &self.dim)
            .finish_non_exhaustive()
    }
}

/// Public metadata of a group's encrypted `0x8002` Blossom avatar surfaced on `GroupSummary`.
/// Never contains `image_key`, `image_nonce`, or `image_upload_key` (INV-3, R-10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupAvatarInfo {
    pub image_hash: String,
    pub mime: String,
}

/// Parsed NIP-17 `kind:15` encrypted DM image metadata surfaced on `DmMessage` views.
/// Never contains `decryption-key` or `decryption-nonce` (INV-3, R-10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmMediaAttachment {
    pub url: OnionBlobUrl,
    pub fallbacks: Vec<OnionBlobUrl>,
    pub ciphertext_sha256: String,
    pub plaintext_sha256: String,
    pub mime: String,
    pub size: Option<u64>,
    pub dim: Option<(u32, u32)>,
}

/// Local reference to a public media item to fetch (never an arbitrary client-supplied URL, §8.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicFetchTarget {
    EventAttachment { event_id: EventId, ord: u32 },
    ProfilePicture { pubkey: PublicKey },
    ProfileBanner { pubkey: PublicKey },
}

/// Whether a fetch was explicitly clicked by the user or triggered by UI-view auto-fetch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchMode {
    /// Explicit user action ("Load image"): cap = `MAX_BLOB_BYTES`, allows bounded `Oneshot`
    /// `kind:10063` lookup if the author has no local Blossom server list.
    Explicit,
    /// UI-view auto-fetch only (never background ingest): requires `max_bytes > 0`, followed or
    /// own author, no `content-warning`, declared `size <= max_bytes`, never looks up `10063`,
    /// and enforces `min(MAX_BLOB_BYTES, max_bytes)` on the wire.
    Auto { max_bytes: u64 },
}

/// Why `FetchMode::Auto` refused to contact the network (INV-4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchDenyReason {
    AutoFetchDisabled,
    ContentWarningRequiresClick,
    StrangerRequiresClick,
    SizeUnknownRequiresClick,
    ExceedsAutoFetchCap,
}

impl fmt::Display for FetchDenyReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AutoFetchDisabled => "auto-fetch is disabled",
            Self::ContentWarningRequiresClick => "content-warning post requires explicit click",
            Self::StrangerRequiresClick => "unfollowed author requires explicit click",
            Self::SizeUnknownRequiresClick => "image without declared size requires explicit click",
            Self::ExceedsAutoFetchCap => "declared image size exceeds auto-fetch cap",
        })
    }
}

/// Prepared off-lock public upload job (created under brief `Core` lock).
pub struct PublicUploadJob {
    pub identity: i64,
    pub purpose: UploadPurpose,
    pub servers: Vec<(OnionHttpBase, BlossomAuthMode)>,
    /// Present only when at least one configured server uses `BlossomAuthMode::Identity`.
    pub identity_keys: Option<Keys>,
    pub default_pow_bits: u8,
}

impl fmt::Debug for PublicUploadJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicUploadJob")
            .field("identity", &self.identity)
            .field("purpose", &self.purpose)
            .field("servers", &self.servers.len())
            .field("has_identity_keys", &self.identity_keys.is_some())
            .field("default_pow_bits", &self.default_pow_bits)
            .finish()
    }
}

/// Completed off-lock public upload, ready for [`crate::Core::finish_media_upload`].
#[derive(Debug)]
pub struct PublicUploadDone {
    pub identity: i64,
    pub clean: CleanImage,
    pub outcome: MultiUploadOutcome,
}

/// Prepared off-lock public download job (created under brief `Core` lock).
#[derive(Debug, Clone)]
pub struct PublicFetchJob {
    pub identity: i64,
    pub author: PublicKey,
    pub sha256: String,
    pub candidates: Vec<OnionBlobUrl>,
    pub max_bytes: usize,
    /// True iff `FetchMode::Explicit` and `author` had no locally stored `kind:10063`.
    pub allow_10063_lookup: bool,
}

/// Plan returned by [`crate::Core::prepare_public_fetch`].
#[derive(Debug)]
pub enum FetchPlan {
    /// Already in `<data_dir>/media/<identity>.db`; zero network needed.
    Cached(CachedBlobMeta),
    /// Refused by auto-fetch gating rules (INV-4); zero network contacted.
    Denied(FetchDenyReason),
    /// Ready to download off-lock via [`run_public_fetch_candidates`].
    Download(PublicFetchJob),
}

/// Verified image downloaded off-lock, ready for [`crate::Core::finish_public_fetch`].
pub struct PublicFetchDone {
    pub identity: i64,
    pub sha256: String,
    pub bytes: Vec<u8>,
    pub verified: VerifiedImage,
}

impl fmt::Debug for PublicFetchDone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicFetchDone")
            .field("identity", &self.identity)
            .field("sha256", &self.sha256)
            .field("len", &self.bytes.len())
            .field("verified", &self.verified)
            .finish()
    }
}

/// One Blossom server deletion target prepared under lock (key redacts in `Debug`).
pub struct DeleteTarget {
    pub server: OnionHttpBase,
    pub auth_mode: BlossomAuthMode,
    pub delete_key: Option<Zeroizing<[u8; 32]>>,
}

impl fmt::Debug for DeleteTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeleteTarget")
            .field("server", &self.server)
            .field("auth_mode", &self.auth_mode)
            .field("has_delete_key", &self.delete_key.is_some())
            .finish()
    }
}

/// Prepared off-lock delete job.
pub struct MediaDeleteJob {
    pub identity: i64,
    pub sha256: String,
    pub targets: Vec<DeleteTarget>,
    pub identity_keys: Option<Keys>,
}

/// Execute a prepared public image upload off-lock: strip/re-encode behind the 2-job semaphore,
/// then upload to every configured server over fresh `Oneshot` circuits.
pub async fn run_public_upload(
    transport: &Arc<dyn Transport>,
    job: PublicUploadJob,
    raw: Vec<u8>,
) -> Result<PublicUploadDone, MediaError> {
    let clean = sanitize::sanitize_upload(raw, job.purpose).await?;
    let outcome = blossom::upload_to_servers(
        transport,
        &job.servers,
        &clean.bytes,
        &clean.sha256,
        &clean.mime,
        job.identity_keys.as_ref(),
        job.default_pow_bits,
    )
    .await?;
    Ok(PublicUploadDone {
        identity: job.identity,
        clean,
        outcome,
    })
}

/// Try `candidates` sequentially over fresh `Oneshot` circuits, returning the first verified
/// image (SHA-256 + strict `image::Limits` decode). Falls through to remaining candidates on
/// transport/HTTP/`TooLarge`/`HashMismatch` errors; aborts immediately on `SanitizeError`
/// (valid SHA-256 of an invalid or bomb image) without caching.
pub async fn run_public_fetch_candidates(
    transport: &Arc<dyn Transport>,
    identity: i64,
    sha256: &str,
    candidates: &[OnionBlobUrl],
    max_bytes: usize,
) -> Result<PublicFetchDone, MediaError> {
    if !is_sha256_hex(sha256) {
        return Err(MediaError::Blossom(BlossomError::Invalid(
            "sha256 must be 64 lowercase hex",
        )));
    }
    let cap = max_bytes.min(MAX_BLOB_BYTES);
    let mut last_err: Option<MediaError> = None;
    for url in candidates.iter().take(MAX_FETCH_CANDIDATES) {
        match blossom::get_blob(transport, url, sha256, cap).await {
            Ok(bytes) => {
                let verified = sanitize::verify_downloaded_image(bytes.clone()).await?;
                return Ok(PublicFetchDone {
                    identity,
                    sha256: sha256.to_owned(),
                    bytes,
                    verified,
                });
            }
            Err(e) => {
                last_err = Some(MediaError::Blossom(e));
            }
        }
    }
    Err(last_err.unwrap_or(MediaError::NotFound))
}

/// Execute Blossom `DELETE /<sha256>` requests off-lock, returning `(deleted_servers, failed)`.
pub async fn run_media_delete(
    transport: &Arc<dyn Transport>,
    job: &MediaDeleteJob,
) -> (Vec<OnionHttpBase>, Vec<(OnionHttpBase, String)>) {
    let mut removed = Vec::new();
    let mut failed = Vec::new();
    for target in &job.targets {
        let signer = match target.auth_mode {
            BlossomAuthMode::Ephemeral => {
                let Some(raw) = &target.delete_key else {
                    failed.push((target.server.clone(), "missing ephemeral delete key".into()));
                    continue;
                };
                match SecretKey::from_slice(&raw[..]) {
                    Ok(sk) => Keys::new(sk),
                    Err(_) => {
                        failed.push((target.server.clone(), "corrupt delete key".into()));
                        continue;
                    }
                }
            }
            BlossomAuthMode::Identity => {
                let Some(k) = &job.identity_keys else {
                    failed.push((target.server.clone(), "missing identity key".into()));
                    continue;
                };
                k.clone()
            }
        };
        match blossom::delete_blob(transport, &target.server, &job.sha256, &signer).await {
            Ok(_) => removed.push(target.server.clone()),
            Err(e) => failed.push((target.server.clone(), e.to_string())),
        }
    }
    (removed, failed)
}

/// Build deduplicated candidate onion URLs (capped at [`MAX_FETCH_CANDIDATES`]) in §5.2 order:
/// primary `url` → explicit `fallbacks` → author's `kind:10063` onion servers (`/<sha256>`).
pub fn build_public_candidates(
    primary: &OnionBlobUrl,
    fallbacks: &[OnionBlobUrl],
    author_servers: &[OnionHttpBase],
    sha256: &str,
) -> Vec<OnionBlobUrl> {
    let mut out = Vec::with_capacity(MAX_FETCH_CANDIDATES);
    out.push(primary.clone());
    for fb in fallbacks {
        if out.len() >= MAX_FETCH_CANDIDATES {
            break;
        }
        if !out.contains(fb) {
            out.push(fb.clone());
        }
    }
    for srv in author_servers.iter().take(MAX_BLOSSOM_SERVERS) {
        if out.len() >= MAX_FETCH_CANDIDATES {
            break;
        }
        if let Ok(u) = srv.blob_url(sha256, None)
            && !out.contains(&u)
        {
            out.push(u);
        }
    }
    out
}

// ============================================================================
// Marmot Encrypted Group Media (`0x800b`, `encrypted-media-v2`)
// ============================================================================

/// Raw image attachment staged by a caller for `group_send_media`.
/// Zeroizes raw bytes and filename on drop (INV-3, §8.2).
#[derive(Clone)]
pub struct StagedAttachment {
    pub raw: Vec<u8>,
    pub filename: String,
}

impl Drop for StagedAttachment {
    fn drop(&mut self) {
        self.raw.zeroize();
        self.filename.zeroize();
    }
}

impl fmt::Debug for StagedAttachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StagedAttachment")
            .field("len", &self.raw.len())
            .finish_non_exhaustive()
    }
}

/// Sanitized image ready for epoch-pinned Marmot `encrypted-media-v2` encryption & upload.
/// Preserves plaintext bytes in memory so an epoch-drift retry can re-encrypt without re-decoding.
pub struct SanitizedAttachment {
    pub clean: CleanImage,
    pub plaintext_sha256_bytes: [u8; 32],
    pub canonical_mime: String,
    pub filename: String,
}

impl fmt::Debug for SanitizedAttachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SanitizedAttachment")
            .field("plaintext_sha256", &self.clean.sha256)
            .field("mime", &self.canonical_mime)
            .field("filename_len", &self.filename.len())
            .field("dim", &(self.clean.width, self.clean.height))
            .finish()
    }
}

/// Brief-lock snapshot of a group's live epoch pin, `MLS-Exporter("marmot", "encrypted-media", 32)`
/// secret, and `0x800b` onion Blossom endpoints.
pub struct GroupMediaSendCtx {
    pub identity: i64,
    pub group_id: Vec<u8>,
    pub epoch_pin: EpochPin,
    pub media_secret: Zeroizing<[u8; 32]>,
    pub endpoints: Vec<OnionHttpBase>,
    pub default_pow_bits: u8,
}

impl fmt::Debug for GroupMediaSendCtx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupMediaSendCtx")
            .field("identity", &self.identity)
            .field("epoch", &self.epoch_pin.epoch.0)
            .field("endpoints", &self.endpoints.len())
            .field("media_secret", &"[redacted]")
            .finish()
    }
}

/// Encrypted + uploaded Marmot `encrypted-media-v2` attachment ready to embed as an `imeta` tag.
pub struct UploadedGroupAttachment {
    pub imeta: MarmotImetaV2,
    pub file_key: Zeroizing<[u8; 32]>,
    pub plaintext_bytes: Vec<u8>,
    pub plaintext_sha256: String,
    pub width: u32,
    pub height: u32,
}

impl fmt::Debug for UploadedGroupAttachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UploadedGroupAttachment")
            .field("ciphertext_sha256", &self.imeta.ciphertext_sha256)
            .field("mime", &self.imeta.mime)
            .field("filename_len", &self.imeta.filename.len())
            .field("file_key", &"[redacted]")
            .finish()
    }
}

/// Result of [`crate::Core::finish_group_media_send`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupMediaSendOutcome {
    /// Encrypted and published at the pinned epoch; carries the kind-445 message id.
    Sent(Vec<u8>),
    /// Group epoch advanced or forked while uploading; caller should re-prepare, re-encrypt
    /// with a fresh nonce + new epoch secret, re-upload, and retry (at most once).
    EpochChanged,
}

/// Local reference to a stored group message attachment (never an arbitrary URL, §8.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupMediaTarget {
    pub group_id: Vec<u8>,
    pub message_id: Vec<u8>,
    pub ord: u32,
}

/// Fetch gating mode for Marmot `encrypted-media-v2` attachments (§9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupFetchMode {
    /// Explicit user click ("Load image"): cap = `MAX_BLOB_BYTES`.
    Explicit,
    /// Auto-fetch: because `encrypted-media-v2` omits `size`, refused unless `allow_stream_cap`
    /// is explicitly enabled and `max_bytes > 0`, in which case the wire download is hard-capped.
    Auto {
        max_bytes: u64,
        allow_stream_cap: bool,
    },
}

/// Prepared off-lock download + decrypt job for a Marmot group attachment.
pub struct GroupMediaFetchJob {
    pub identity: i64,
    pub group_id: Vec<u8>,
    pub message_id: Vec<u8>,
    pub ord: u32,
    pub ciphertext_sha256: String,
    pub plaintext_sha256: String,
    pub plaintext_sha256_bytes: [u8; 32],
    pub file_key: Zeroizing<[u8; 32]>,
    pub nonce: [u8; 12],
    pub mime: String,
    pub filename: String,
    pub candidates: Vec<OnionBlobUrl>,
    pub max_bytes: usize,
}

impl fmt::Debug for GroupMediaFetchJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupMediaFetchJob")
            .field("identity", &self.identity)
            .field("ord", &self.ord)
            .field("ciphertext_sha256", &self.ciphertext_sha256)
            .field("mime", &self.mime)
            .field("candidates", &self.candidates.len())
            .field("file_key", &"[redacted]")
            .finish()
    }
}

/// Plan returned by [`crate::Core::prepare_group_media_fetch`].
#[derive(Debug)]
pub enum GroupFetchPlan {
    Cached(CachedBlobMeta),
    Denied(FetchDenyReason),
    Download(GroupMediaFetchJob),
}

/// Verified plaintext image decrypted off-lock for a group message attachment.
pub struct GroupMediaFetchDone {
    pub identity: i64,
    pub group_id: Vec<u8>,
    pub ciphertext_sha256: String,
    pub plaintext_sha256: String,
    pub bytes: Vec<u8>,
    pub verified: VerifiedImage,
}

impl fmt::Debug for GroupMediaFetchDone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupMediaFetchDone")
            .field("identity", &self.identity)
            .field("ciphertext_sha256", &self.ciphertext_sha256)
            .field("len", &self.bytes.len())
            .field("verified", &self.verified)
            .finish()
    }
}

/// Sanitize 1..=[`MAX_NOTE_ATTACHMENTS`] raw group attachments off-lock (decode, orient, strip,
/// re-encode, canonicalize MIME, sanitize filename). Run once before any epoch-retry loop.
pub async fn sanitize_group_attachments(
    attachments: Vec<StagedAttachment>,
) -> Result<Vec<SanitizedAttachment>, MediaError> {
    if attachments.is_empty() || attachments.len() > MAX_NOTE_ATTACHMENTS {
        return Err(MediaError::Blossom(BlossomError::Invalid(
            "group media send requires 1 to 4 attachments",
        )));
    }
    let mut out = Vec::with_capacity(attachments.len());
    for mut att in attachments {
        let raw = std::mem::take(&mut att.raw);
        let clean = sanitize::sanitize_upload(raw, UploadPurpose::Post).await?;
        let canonical_mime = canonicalize_marmot_media_type(&clean.mime)
            .map_err(|_| MediaError::Sanitize(SanitizeError::UnsupportedFormat))?;
        let filename = sanitize_filename(&att.filename, &canonical_mime);
        let pt_bytes = crypto::sha256_bytes(&clean.bytes);
        out.push(SanitizedAttachment {
            clean,
            plaintext_sha256_bytes: pt_bytes,
            canonical_mime,
            filename,
        });
    }
    Ok(out)
}

/// Encrypt sanitized attachments with `ctx.media_secret` (fresh CSPRNG nonce per attachment) and
/// upload ciphertexts to `ctx.endpoints` using fresh ephemeral BUD-11 keys (`application/octet-stream`).
pub async fn run_group_media_upload(
    transport: &Arc<dyn Transport>,
    ctx: &GroupMediaSendCtx,
    sanitized: &[SanitizedAttachment],
) -> Result<Vec<UploadedGroupAttachment>, MediaError> {
    let servers: Vec<(OnionHttpBase, BlossomAuthMode)> = ctx
        .endpoints
        .iter()
        .take(MAX_BLOSSOM_SERVERS)
        .cloned()
        .map(|s| (s, BlossomAuthMode::Ephemeral))
        .collect();
    if servers.is_empty() {
        return Err(MediaError::Blossom(BlossomError::Invalid(
            "no onion Blossom servers in group 0x800b policy",
        )));
    }

    let mut uploaded = Vec::with_capacity(sanitized.len());
    for att in sanitized {
        let enc = crypto::encrypt_marmot_v2(
            &ctx.media_secret[..],
            &att.clean.bytes,
            &att.plaintext_sha256_bytes,
            &att.canonical_mime,
            &att.filename,
        )?;
        if enc.ciphertext.len() > MAX_BLOB_BYTES {
            return Err(MediaError::Sanitize(SanitizeError::OutputTooLarge {
                max: MAX_BLOB_BYTES,
            }));
        }
        let outcome = blossom::upload_to_servers(
            transport,
            &servers,
            &enc.ciphertext,
            &enc.ciphertext_sha256,
            "application/octet-stream",
            None,
            ctx.default_pow_bits,
        )
        .await?;

        let mut locators = Vec::new();
        for s in &outcome.succeeded {
            if locators.len() >= MAX_MARMOT_LOCATORS {
                break;
            }
            if let Ok(u) = s.server.blob_url(&enc.ciphertext_sha256, None) {
                let entry = (MARMOT_LOCATOR_BLOSSOM_V1.to_owned(), u.to_string());
                if !locators.contains(&entry) {
                    locators.push(entry);
                }
            }
        }
        if locators.is_empty() {
            return Err(MediaError::Blossom(BlossomError::AllUploadsFailed));
        }
        let imeta = MarmotImetaV2 {
            locators,
            ciphertext_sha256: enc.ciphertext_sha256,
            plaintext_sha256: enc.plaintext_sha256.clone(),
            nonce_hex: enc.nonce_hex,
            mime: att.canonical_mime.clone(),
            filename: att.filename.clone(),
            dim: Some((att.clean.width, att.clean.height)),
            thumbhash: None,
        };
        uploaded.push(UploadedGroupAttachment {
            imeta,
            file_key: enc.file_key,
            plaintext_bytes: att.clean.bytes.clone(),
            plaintext_sha256: enc.plaintext_sha256,
            width: att.clean.width,
            height: att.clean.height,
        });
    }
    Ok(uploaded)
}

/// Build deduplicated onion candidate URLs for a Marmot `encrypted-media-v2` attachment:
/// explicit onion `blossom-v1` locators first, then `0x800b` `default_blob_endpoints` using
/// `<server_root>/<ciphertext_sha256>` (NO extension per spec), capped at [`MAX_FETCH_CANDIDATES`].
pub fn build_group_candidates(
    locators: &[OnionBlobUrl],
    policy_endpoints: &[OnionHttpBase],
    ciphertext_sha256: &str,
) -> Vec<OnionBlobUrl> {
    let mut out = Vec::with_capacity(MAX_FETCH_CANDIDATES);
    for loc in locators {
        if out.len() >= MAX_FETCH_CANDIDATES {
            break;
        }
        if !out.contains(loc) {
            out.push(loc.clone());
        }
    }
    for srv in policy_endpoints.iter().take(MAX_BLOSSOM_SERVERS) {
        if out.len() >= MAX_FETCH_CANDIDATES {
            break;
        }
        if let Ok(u) = srv.blob_url(ciphertext_sha256, None)
            && !out.contains(&u)
        {
            out.push(u);
        }
    }
    out
}

/// Off-lock download, AEAD decrypt, plaintext SHA-256 check, and strict image decode verification
/// for a Marmot `encrypted-media-v2` attachment.
pub async fn run_group_media_fetch(
    transport: &Arc<dyn Transport>,
    job: GroupMediaFetchJob,
) -> Result<GroupMediaFetchDone, MediaError> {
    let cap = job.max_bytes.min(MAX_BLOB_BYTES);
    let mut last_err: Option<MediaError> = None;
    for url in job.candidates.iter().take(MAX_FETCH_CANDIDATES) {
        match blossom::get_blob(transport, url, &job.ciphertext_sha256, cap).await {
            Ok(ciphertext) => {
                // Ciphertext SHA-256 verified! Any decrypt or image failure is terminal (every
                // mirror with this hash holds identical bytes).
                let plaintext = crypto::decrypt_marmot_v2(
                    &job.file_key,
                    &job.nonce,
                    &ciphertext,
                    &job.plaintext_sha256_bytes,
                    &job.mime,
                    &job.filename,
                )?;
                let verified = sanitize::verify_downloaded_image(plaintext.clone()).await?;
                if verified.mime != job.mime {
                    return Err(MediaError::Sanitize(SanitizeError::UnsupportedFormat));
                }
                return Ok(GroupMediaFetchDone {
                    identity: job.identity,
                    group_id: job.group_id,
                    ciphertext_sha256: job.ciphertext_sha256,
                    plaintext_sha256: job.plaintext_sha256,
                    bytes: plaintext,
                    verified,
                });
            }
            Err(e) => {
                last_err = Some(MediaError::Blossom(e));
            }
        }
    }
    Err(last_err.unwrap_or(MediaError::NotFound))
}

// ============================================================================
// Marmot Encrypted Group Avatar (`0x8002`, `marmot.group.blossom.image.v1`)
// ============================================================================

/// Prepared off-lock upload job for a group's encrypted `0x8002` avatar.
#[derive(Debug, Clone)]
pub struct GroupAvatarUploadJob {
    pub identity: i64,
    pub group_id: Vec<u8>,
    pub endpoints: Vec<OnionHttpBase>,
    pub default_pow_bits: u8,
}

/// Completed off-lock group avatar upload ready to commit into `0x8002` via `UpdateAppComponents`.
pub struct GroupAvatarUploadDone {
    pub identity: i64,
    pub group_id: Vec<u8>,
    pub component: GroupBlossomImageV1,
    pub image_hash_hex: String,
    pub clean: CleanImage,
}

impl fmt::Debug for GroupAvatarUploadDone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupAvatarUploadDone")
            .field("identity", &self.identity)
            .field("image_hash_hex", &self.image_hash_hex)
            .field("mime", &self.clean.mime)
            .finish()
    }
}

/// Prepared off-lock download + decrypt job for a group's `0x8002` avatar.
pub struct GroupAvatarFetchJob {
    pub identity: i64,
    pub group_id: Vec<u8>,
    pub image_hash_hex: String,
    pub image_key: Zeroizing<[u8; 32]>,
    pub image_nonce: [u8; 12],
    pub mime: String,
    pub candidates: Vec<OnionBlobUrl>,
    pub max_bytes: usize,
}

impl fmt::Debug for GroupAvatarFetchJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupAvatarFetchJob")
            .field("identity", &self.identity)
            .field("image_hash_hex", &self.image_hash_hex)
            .field("mime", &self.mime)
            .field("candidates", &self.candidates.len())
            .field("max_bytes", &self.max_bytes)
            .field("image_key", &"[redacted]")
            .finish()
    }
}

/// Plan returned by [`crate::Core::prepare_group_avatar_fetch`].
#[derive(Debug)]
pub enum GroupAvatarFetchPlan {
    Cached(CachedBlobMeta),
    Denied(FetchDenyReason),
    Download(GroupAvatarFetchJob),
}

/// Verified plaintext group avatar decrypted off-lock.
pub struct GroupAvatarFetchDone {
    pub identity: i64,
    pub group_id: Vec<u8>,
    pub image_hash_hex: String,
    pub plaintext_sha256: String,
    pub bytes: Vec<u8>,
    pub verified: VerifiedImage,
}

impl fmt::Debug for GroupAvatarFetchDone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupAvatarFetchDone")
            .field("identity", &self.identity)
            .field("image_hash_hex", &self.image_hash_hex)
            .field("len", &self.bytes.len())
            .field("verified", &self.verified)
            .finish()
    }
}

/// Off-lock sanitize (`UploadPurpose::Avatar`), encrypt (`0x8002` with fresh `image_key`,
/// `image_nonce`, `image_upload_key`), and upload to `job.endpoints` signed with `image_upload_key`.
pub async fn run_group_avatar_upload(
    transport: &Arc<dyn Transport>,
    job: GroupAvatarUploadJob,
    raw: Vec<u8>,
) -> Result<GroupAvatarUploadDone, MediaError> {
    if job.endpoints.is_empty() {
        return Err(MediaError::Blossom(BlossomError::Invalid(
            "no onion Blossom servers in group 0x800b policy",
        )));
    }
    let clean = sanitize::sanitize_upload(raw, UploadPurpose::Avatar).await?;
    let canonical_mime = canonicalize_marmot_media_type(&clean.mime)
        .map_err(|_| MediaError::Sanitize(SanitizeError::UnsupportedFormat))?;
    let enc = crypto::encrypt_group_avatar_v1(&clean.bytes, &canonical_mime)?;
    if enc.ciphertext.len() > MAX_BLOB_BYTES {
        return Err(MediaError::Sanitize(SanitizeError::OutputTooLarge {
            max: MAX_BLOB_BYTES,
        }));
    }

    let mut any_ok = false;
    let mut last_err: Option<BlossomError> = None;
    for srv in job.endpoints.iter().take(MAX_BLOSSOM_SERVERS) {
        match blossom::upload_blob(
            transport,
            srv,
            &enc.ciphertext,
            &enc.image_hash_hex,
            "application/octet-stream",
            &enc.upload_keys,
            job.default_pow_bits,
        )
        .await
        {
            Ok(_) => any_ok = true,
            Err(e) => last_err = Some(e),
        }
    }
    if !any_ok {
        return Err(MediaError::Blossom(
            last_err.unwrap_or(BlossomError::AllUploadsFailed),
        ));
    }
    let component = GroupBlossomImageV1 {
        image_hash: enc.image_hash.to_vec(),
        image_key: enc.image_key.to_vec(),
        image_nonce: enc.image_nonce.to_vec(),
        image_upload_key: enc.upload_secret.to_vec(),
        media_type: canonical_mime,
    };
    Ok(GroupAvatarUploadDone {
        identity: job.identity,
        group_id: job.group_id,
        component,
        image_hash_hex: enc.image_hash_hex,
        clean,
    })
}

/// Off-lock download, AEAD decrypt, and strict image decode verification for a `0x8002` avatar.
pub async fn run_group_avatar_fetch(
    transport: &Arc<dyn Transport>,
    job: GroupAvatarFetchJob,
) -> Result<GroupAvatarFetchDone, MediaError> {
    let cap = job.max_bytes.min(MAX_BLOB_BYTES);
    let mut last_err: Option<MediaError> = None;
    for url in job.candidates.iter().take(MAX_FETCH_CANDIDATES) {
        match blossom::get_blob(transport, url, &job.image_hash_hex, cap).await {
            Ok(ciphertext) => {
                let plaintext = crypto::decrypt_group_avatar_v1(
                    &job.image_key,
                    &job.image_nonce,
                    &ciphertext,
                    &job.mime,
                )?;
                let verified = sanitize::verify_downloaded_image(plaintext.clone()).await?;
                if verified.mime != job.mime {
                    return Err(MediaError::Sanitize(SanitizeError::UnsupportedFormat));
                }
                let pt_hash = crypto::hex_encode(&crypto::sha256_bytes(&plaintext));
                return Ok(GroupAvatarFetchDone {
                    identity: job.identity,
                    group_id: job.group_id,
                    image_hash_hex: job.image_hash_hex,
                    plaintext_sha256: pt_hash,
                    bytes: plaintext,
                    verified,
                });
            }
            Err(e) => {
                last_err = Some(MediaError::Blossom(e));
            }
        }
    }
    Err(last_err.unwrap_or(MediaError::NotFound))
}

// ============================================================================
// NIP-17 `kind:15` Encrypted DM Image Attachments (AES-256-GCM)
// ============================================================================

/// Prepared off-lock upload job for a NIP-17 `kind:15` DM image attachment.
#[derive(Debug, Clone)]
pub struct DmMediaUploadJob {
    pub identity: i64,
    pub servers: Vec<OnionHttpBase>,
    pub default_pow_bits: u8,
}

/// Completed off-lock DM image encrypt + upload ready for `Core::prepare_dm_media_wrap`.
pub struct DmMediaUploadDone {
    pub identity: i64,
    pub attachment: DmFileAttachment,
    pub clean: CleanImage,
}

impl fmt::Debug for DmMediaUploadDone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DmMediaUploadDone")
            .field("identity", &self.identity)
            .field("attachment", &self.attachment)
            .finish()
    }
}

/// Local reference to a stored NIP-17 `kind:15` DM image (never an arbitrary URL, §8.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmMediaTarget {
    pub rumor_id: EventId,
}

/// Prepared off-lock download + decrypt job for a NIP-17 `kind:15` DM image.
pub struct DmMediaFetchJob {
    pub identity: i64,
    pub rumor_id: EventId,
    pub author: PublicKey,
    pub ciphertext_sha256: String,
    pub plaintext_sha256: String,
    pub plaintext_sha256_bytes: [u8; 32],
    pub key: Zeroizing<[u8; 32]>,
    pub nonce: [u8; 12],
    pub mime: String,
    pub candidates: Vec<OnionBlobUrl>,
    pub max_bytes: usize,
    pub allow_10063_lookup: bool,
}

impl fmt::Debug for DmMediaFetchJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DmMediaFetchJob")
            .field("identity", &self.identity)
            .field("rumor_id", &self.rumor_id)
            .field("ciphertext_sha256", &self.ciphertext_sha256)
            .field("mime", &self.mime)
            .field("candidates", &self.candidates.len())
            .field("key", &"[redacted]")
            .finish()
    }
}

/// Plan returned by [`crate::Core::prepare_dm_media_fetch`].
#[derive(Debug)]
pub enum DmFetchPlan {
    Cached(CachedBlobMeta),
    Denied(FetchDenyReason),
    Download(DmMediaFetchJob),
}

/// Verified plaintext DM image decrypted off-lock.
pub struct DmMediaFetchDone {
    pub identity: i64,
    pub rumor_id: EventId,
    pub ciphertext_sha256: String,
    pub plaintext_sha256: String,
    pub bytes: Vec<u8>,
    pub verified: VerifiedImage,
}

impl fmt::Debug for DmMediaFetchDone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DmMediaFetchDone")
            .field("identity", &self.identity)
            .field("rumor_id", &self.rumor_id)
            .field("ciphertext_sha256", &self.ciphertext_sha256)
            .field("len", &self.bytes.len())
            .field("verified", &self.verified)
            .finish()
    }
}

/// Off-lock sanitize, AES-256-GCM encrypt (empty AAD, fresh 32 B key + 12 B nonce), and upload
/// to the sender's Blossom servers using fresh ephemeral BUD-11 keys (`application/octet-stream`).
pub async fn run_dm_media_upload(
    transport: &Arc<dyn Transport>,
    job: DmMediaUploadJob,
    raw: Vec<u8>,
) -> Result<DmMediaUploadDone, MediaError> {
    if job.servers.is_empty() {
        return Err(MediaError::Blossom(BlossomError::Invalid(
            "no Blossom servers configured for this identity",
        )));
    }
    let clean = sanitize::sanitize_upload(raw, UploadPurpose::Post).await?;
    let enc = crypto::encrypt_dm_file_aes_gcm(&clean.bytes)?;
    if enc.ciphertext.len() > MAX_BLOB_BYTES {
        return Err(MediaError::Sanitize(SanitizeError::OutputTooLarge {
            max: MAX_BLOB_BYTES,
        }));
    }
    // Always ephemeral auth for private DM uploads (INV-6, never identity pubkey).
    let servers: Vec<(OnionHttpBase, BlossomAuthMode)> = job
        .servers
        .into_iter()
        .take(MAX_BLOSSOM_SERVERS)
        .map(|s| (s, BlossomAuthMode::Ephemeral))
        .collect();
    let outcome = blossom::upload_to_servers(
        transport,
        &servers,
        &enc.ciphertext,
        &enc.ciphertext_sha256,
        "application/octet-stream",
        None,
        job.default_pow_bits,
    )
    .await?;

    let mut urls: Vec<OnionBlobUrl> = Vec::new();
    for s in &outcome.succeeded {
        if let Ok(u) = s.server.blob_url(&enc.ciphertext_sha256, None)
            && !urls.contains(&u)
        {
            urls.push(u);
        }
    }
    let Some(primary) = urls.first().cloned() else {
        return Err(MediaError::Blossom(BlossomError::AllUploadsFailed));
    };
    let fallbacks: Vec<OnionBlobUrl> = urls.into_iter().skip(1).take(MAX_IMETA_FALLBACKS).collect();

    let attachment = DmFileAttachment {
        url: primary,
        mime: clean.mime.clone(),
        ciphertext_sha256: enc.ciphertext_sha256,
        plaintext_sha256: enc.plaintext_sha256,
        key_hex: (*enc.key_hex).clone(),
        nonce_hex: (*enc.nonce_hex).clone(),
        size: Some(enc.ciphertext.len() as u64),
        dim: Some((clean.width, clean.height)),
        fallbacks,
    };
    Ok(DmMediaUploadDone {
        identity: job.identity,
        attachment,
        clean,
    })
}

/// Off-lock download, AES-256-GCM decrypt, `ox` check, and strict image decode verification
/// for a NIP-17 `kind:15` DM image attachment.
pub async fn run_dm_media_fetch(
    transport: &Arc<dyn Transport>,
    job: &DmMediaFetchJob,
    candidates: &[OnionBlobUrl],
) -> Result<DmMediaFetchDone, MediaError> {
    let cap = job.max_bytes.min(MAX_BLOB_BYTES);
    let mut last_err: Option<MediaError> = None;
    for url in candidates.iter().take(MAX_FETCH_CANDIDATES) {
        match blossom::get_blob(transport, url, &job.ciphertext_sha256, cap).await {
            Ok(ciphertext) => {
                let plaintext = crypto::decrypt_dm_file_aes_gcm(
                    &job.key,
                    &job.nonce,
                    &ciphertext,
                    &job.plaintext_sha256_bytes,
                )?;
                let verified = sanitize::verify_downloaded_image(plaintext.clone()).await?;
                if verified.mime != job.mime {
                    return Err(MediaError::Sanitize(SanitizeError::UnsupportedFormat));
                }
                return Ok(DmMediaFetchDone {
                    identity: job.identity,
                    rumor_id: job.rumor_id,
                    ciphertext_sha256: job.ciphertext_sha256.clone(),
                    plaintext_sha256: job.plaintext_sha256.clone(),
                    bytes: plaintext,
                    verified,
                });
            }
            Err(e) => {
                last_err = Some(MediaError::Blossom(e));
            }
        }
    }
    Err(last_err.unwrap_or(MediaError::NotFound))
}
