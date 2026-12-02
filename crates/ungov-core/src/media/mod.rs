//! Client media subsystem (Phase 8, `docs/MEDIA_DESIGN.md` §5 & §8):
//! - `sanitize`: strict decode, EXIF orientation, metadata stripping, re-encode, display scaling
//! - `blossom`: onion-only `Oneshot` Blossom HTTP/1.1 client (BUD-01/02/11/12)
//! - `cache`: per-identity SQLCipher encrypted media cache (`<data_dir>/media/<id>.db`)

pub mod blossom;
pub mod cache;
pub mod sanitize;

use std::fmt;
use std::sync::Arc;

use nostr::event::EventId;
use nostr::key::{Keys, PublicKey, SecretKey};
use ungov_proto::media::{MAX_BLOB_BYTES, MAX_BLOSSOM_SERVERS, is_sha256_hex};
use ungov_proto::{OnionBlobUrl, OnionHttpBase};
use ungov_transport::Transport;
use zeroize::Zeroizing;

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

/// Error returned by the media pipeline (sanitize, Blossom HTTP, fetch gating).
#[derive(Debug, thiserror::Error)]
pub enum MediaError {
    #[error(transparent)]
    Sanitize(#[from] SanitizeError),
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
