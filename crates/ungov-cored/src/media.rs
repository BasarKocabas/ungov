//! Daemon media subsystem (Phase 8 Task 5, `docs/MEDIA_DESIGN.md` §8.2 & §8.3):
//! - Bounded, connection-scoped, zeroized staged upload sessions (`UploadPool`)
//! - Off-lock media RPC handlers (`media.*`, `picture.publish`, `group.media_servers_set`,
//!   `group.avatar_set`, `group.send` with attachments, `dm.send` with attachment), every
//!   network/CPU step abortable immediately on `vault.lock` / `vault.wipe`
//! - Conversion helpers from `ungov-core` media views to `ungov-ipc` metadata types (zero keys).

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::Mutex as StdMutex;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use nostr::event::EventId;
use serde_json::Value;
use serde_json::value::RawValue;
use tokio::sync::watch;
use ungov_core::media::{
    self, BlossomError, CacheScope, CachedBlobMeta, DmFetchPlan, DmMediaTarget, FetchMode,
    FetchPlan, GroupAvatarFetchPlan, GroupFetchMode, GroupFetchPlan, GroupMediaSendOutcome,
    GroupMediaTarget, MAX_UPLOAD_INPUT_BYTES, MediaError, PublicFetchTarget, StagedAttachment,
};
use ungov_core::{Core, Error, social};
use ungov_ipc::{
    BlossomAuthMode, DmMediaInfo, DmSend, GroupAvatarInfo, GroupAvatarSet, GroupMediaInfo,
    GroupMediaServersSet, GroupSend, GroupUpdateResult, MAX_DISPLAY_DIM, MAX_READ_CHUNK_BYTES,
    MAX_UPLOAD_CHUNK_BYTES, MIN_DISPLAY_DIM, MediaAttachmentInfo, MediaCacheCleared,
    MediaCacheStatsInfo, MediaChunk, MediaDelete, MediaDeleted, MediaFetch, MediaFetchMode,
    MediaFetchTarget, MediaFetched, MediaImage, MediaImageReq, MediaReadChunk, MediaScope,
    MediaServerAdd, MediaServerError, MediaServerInfo, MediaServerRemove, MediaUploadCommit,
    MediaUploaded, PicturePublish, ProfileMediaInfo, RpcError, UploadPurpose, UploadRef, code,
};
use ungov_proto::OnionHttpBase;
use ungov_proto::media::{MAX_BLOSSOM_SERVERS, MAX_NOTE_ATTACHMENTS, is_sha256_hex};
use zeroize::Zeroizing;

use crate::{Daemon, append_wiped, err, event_id, group_id, hex, json, params, published, rpc};

/// Max concurrent staged upload sessions per IPC connection (matches `MAX_NOTE_ATTACHMENTS = 4`).
const MAX_UPLOAD_SESSIONS_PER_CONN: usize = MAX_NOTE_ATTACHMENTS;
/// Max concurrent staged upload sessions across all IPC connections.
const MAX_UPLOAD_SESSIONS_TOTAL: usize = 8;
/// Max total RAM across all active staged upload sessions daemon-wide (64 MiB, INV-5).
const MAX_UPLOAD_BYTES_TOTAL: usize = 64 * 1024 * 1024;
/// Idle timeout for a staged upload session before automatic erasure.
const UPLOAD_IDLE_TTL: Duration = Duration::from_secs(300);
/// Max raw filename bytes accepted on `media.upload_begin`.
const MAX_FILENAME_BYTES: usize = 256;
/// Max length of one sanitized server error reason string returned over IPC.
const MAX_REASON_CHARS: usize = 200;
/// Maximum raw base64 string length for one `MAX_UPLOAD_CHUNK_BYTES` chunk (with padding).
const MAX_CHUNK_B64_LEN: usize = MAX_UPLOAD_CHUNK_BYTES.div_ceil(3) * 4;

struct UploadSession {
    conn_id: u64,
    identity: i64,
    filename: Zeroizing<String>,
    next_seq: u32,
    data: Zeroizing<Vec<u8>>,
    last_active: Instant,
}

#[derive(Default)]
struct PoolInner {
    sessions: HashMap<String, UploadSession>,
    total_bytes: usize,
}

impl PoolInner {
    fn sweep(&mut self, now: Instant) {
        let mut removed_bytes = 0usize;
        self.sessions.retain(|_, s| {
            let keep = now.saturating_duration_since(s.last_active) < UPLOAD_IDLE_TTL;
            if !keep {
                removed_bytes += s.data.len();
            }
            keep
        });
        self.total_bytes = self.total_bytes.saturating_sub(removed_bytes);
    }
}

pub(crate) type StagedData = (Zeroizing<Vec<u8>>, Zeroizing<String>);

/// Bounded, connection-scoped pool of zeroized staged image uploads.
#[derive(Default)]
pub(crate) struct UploadPool {
    inner: StdMutex<PoolInner>,
}

impl UploadPool {
    fn lock(&self) -> std::sync::MutexGuard<'_, PoolInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn begin(
        &self,
        conn_id: u64,
        identity: i64,
        filename: Option<&str>,
    ) -> Result<String, RpcError> {
        let now = Instant::now();
        let clean_name = match filename {
            Some(f) if f.len() <= MAX_FILENAME_BYTES => {
                let s: String = f.chars().filter(|c| !c.is_control()).collect();
                if s.is_empty() { "image".to_owned() } else { s }
            }
            Some(_) => return Err(err(code::INVALID, "filename too long")),
            None => "image".to_owned(),
        };

        let mut raw_id = [0u8; 16];
        getrandom::fill(&mut raw_id).map_err(|_| err(code::INTERNAL, "internal error"))?;
        let upload_id = hex(&raw_id);

        let mut guard = self.lock();
        guard.sweep(now);
        if guard.sessions.len() >= MAX_UPLOAD_SESSIONS_TOTAL {
            return Err(err(
                code::INVALID,
                "too many active uploads daemon-wide; finish or abort one first",
            ));
        }
        let conn_count = guard
            .sessions
            .values()
            .filter(|s| s.conn_id == conn_id)
            .count();
        if conn_count >= MAX_UPLOAD_SESSIONS_PER_CONN {
            return Err(err(
                code::INVALID,
                "too many concurrent uploads on this connection",
            ));
        }
        guard.sessions.insert(
            upload_id.clone(),
            UploadSession {
                conn_id,
                identity,
                filename: Zeroizing::new(clean_name),
                next_seq: 0,
                data: Zeroizing::new(Vec::new()),
                last_active: now,
            },
        );
        Ok(upload_id)
    }

    pub(crate) fn chunk(
        &self,
        conn_id: u64,
        upload_id: &str,
        seq: u32,
        data_b64: &str,
    ) -> Result<u64, RpcError> {
        if data_b64.is_empty() || data_b64.len() > MAX_CHUNK_B64_LEN {
            return Err(err(code::INVALID, "chunk must be 1 to 524288 bytes"));
        }
        let decoded = Zeroizing::new(
            B64.decode(data_b64.as_bytes())
                .map_err(|_| err(code::INVALID, "invalid base64 chunk"))?,
        );
        if decoded.is_empty() || decoded.len() > MAX_UPLOAD_CHUNK_BYTES {
            return Err(err(code::INVALID, "chunk must be 1 to 524288 bytes"));
        }

        let now = Instant::now();
        let mut guard = self.lock();
        guard.sweep(now);
        let new_total = guard
            .total_bytes
            .checked_add(decoded.len())
            .ok_or_else(|| err(code::INVALID, "upload pool capacity exceeded"))?;
        let Some(sess) = guard.sessions.get_mut(upload_id) else {
            return Err(err(code::INVALID, "no such upload session"));
        };
        if sess.conn_id != conn_id {
            return Err(err(code::INVALID, "no such upload session"));
        }
        if sess.next_seq != seq {
            return Err(err(code::INVALID, "out-of-order upload chunk sequence"));
        }
        let new_len = sess
            .data
            .len()
            .checked_add(decoded.len())
            .ok_or_else(|| err(code::INVALID, "upload exceeds 16 MiB limit"))?;
        if new_len > MAX_UPLOAD_INPUT_BYTES {
            return Err(err(code::INVALID, "upload exceeds 16 MiB limit"));
        }
        if new_total > MAX_UPLOAD_BYTES_TOTAL {
            return Err(err(
                code::INVALID,
                "daemon staged upload memory limit reached",
            ));
        }
        append_wiped(&mut sess.data, &decoded);
        sess.next_seq = sess
            .next_seq
            .checked_add(1)
            .ok_or_else(|| err(code::INVALID, "too many chunks"))?;
        sess.last_active = now;
        let received = sess.data.len() as u64;
        guard.total_bytes = new_total;
        Ok(received)
    }

    pub(crate) fn abort(&self, conn_id: u64, upload_id: &str) -> Result<(), RpcError> {
        let now = Instant::now();
        let mut guard = self.lock();
        guard.sweep(now);
        let owned = guard
            .sessions
            .get(upload_id)
            .is_some_and(|s| s.conn_id == conn_id);
        if !owned {
            return Err(err(code::INVALID, "no such upload session"));
        }
        if let Some(s) = guard.sessions.remove(upload_id) {
            guard.total_bytes = guard.total_bytes.saturating_sub(s.data.len());
        }
        Ok(())
    }

    pub(crate) fn take(
        &self,
        conn_id: u64,
        identity: i64,
        upload_id: &str,
    ) -> Result<StagedData, RpcError> {
        let now = Instant::now();
        let mut guard = self.lock();
        guard.sweep(now);
        match guard.sessions.get(upload_id) {
            Some(s) if s.conn_id == conn_id && s.identity == identity => {
                if s.data.is_empty() {
                    return Err(err(code::INVALID, "upload session has no data"));
                }
            }
            Some(s) if s.conn_id == conn_id => {
                return Err(err(
                    code::INVALID,
                    "upload session belongs to another identity",
                ));
            }
            _ => return Err(err(code::INVALID, "no such upload session")),
        }
        let s = guard.sessions.remove(upload_id).expect("verified present");
        guard.total_bytes = guard.total_bytes.saturating_sub(s.data.len());
        Ok((s.data, s.filename))
    }

    /// Atomically validate and remove `1..=MAX_NOTE_ATTACHMENTS` distinct staged sessions.
    pub(crate) fn take_many(
        &self,
        conn_id: u64,
        identity: i64,
        ids: &[String],
    ) -> Result<Vec<StagedData>, RpcError> {
        if ids.is_empty() || ids.len() > MAX_NOTE_ATTACHMENTS {
            return Err(err(code::INVALID, "attach 1 to 4 images"));
        }
        let mut seen = HashSet::with_capacity(ids.len());
        for id in ids {
            if !seen.insert(id.as_str()) {
                return Err(err(code::INVALID, "duplicate upload_id in attachments"));
            }
        }
        let now = Instant::now();
        let mut guard = self.lock();
        guard.sweep(now);
        for id in ids {
            match guard.sessions.get(id) {
                Some(s) if s.conn_id == conn_id && s.identity == identity => {
                    if s.data.is_empty() {
                        return Err(err(code::INVALID, "upload session has no data"));
                    }
                }
                Some(s) if s.conn_id == conn_id => {
                    return Err(err(
                        code::INVALID,
                        "upload session belongs to another identity",
                    ));
                }
                _ => return Err(err(code::INVALID, "no such upload session")),
            }
        }
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            let s = guard.sessions.remove(id).expect("verified present");
            guard.total_bytes = guard.total_bytes.saturating_sub(s.data.len());
            out.push((s.data, s.filename));
        }
        Ok(out)
    }

    pub(crate) fn clear_connection(&self, conn_id: u64) {
        let mut guard = self.lock();
        let mut removed = 0usize;
        guard.sessions.retain(|_, s| {
            let keep = s.conn_id != conn_id;
            if !keep {
                removed += s.data.len();
            }
            keep
        });
        guard.total_bytes = guard.total_bytes.saturating_sub(removed);
    }

    pub(crate) fn clear_identity(&self, identity: i64) {
        let mut guard = self.lock();
        let mut removed = 0usize;
        guard.sessions.retain(|_, s| {
            let keep = s.identity != identity;
            if !keep {
                removed += s.data.len();
            }
            keep
        });
        guard.total_bytes = guard.total_bytes.saturating_sub(removed);
    }

    pub(crate) fn sweep_now(&self) {
        self.lock().sweep(Instant::now());
    }

    pub(crate) fn clear_all(&self) {
        let mut guard = self.lock();
        guard.sessions.clear();
        guard.total_bytes = 0;
    }
}

/// Run an off-lock async step, aborting immediately with `LOCKED` if `vault.lock`/`vault.wipe` fires.
pub(crate) async fn abortable<T>(
    lock_rx: &mut watch::Receiver<u64>,
    fut: impl Future<Output = T>,
) -> Result<T, RpcError> {
    tokio::select! {
        biased;
        _ = lock_rx.changed() => Err(rpc(Error::Locked)),
        res = fut => Ok(res),
    }
}

fn ensure_still_unlocked(lock_rx: &watch::Receiver<u64>) -> Result<(), RpcError> {
    if lock_rx.has_changed().unwrap_or(true) {
        Err(rpc(Error::Locked))
    } else {
        Ok(())
    }
}

/// Safe IPC error mapping for [`MediaError`] — never leaks host paths or internal transport state.
pub(crate) fn media_rpc(e: MediaError) -> RpcError {
    match e {
        MediaError::Denied(r) => err(code::INVALID, &format!("media fetch refused: {r}")),
        MediaError::Sanitize(s) => err(code::INVALID, &s.to_string()),
        MediaError::Crypto(c) => err(code::INVALID, &c.to_string()),
        MediaError::NotFound => err(
            code::INVALID,
            "no reachable Blossom server had the verified blob",
        ),
        MediaError::Blossom(b) => match b {
            BlossomError::Timeout
            | BlossomError::RedirectRefused(_)
            | BlossomError::HttpStatus(_)
            | BlossomError::PowTooHigh(_)
            | BlossomError::TooLarge { .. }
            | BlossomError::HashMismatch
            | BlossomError::BadDescriptor(_)
            | BlossomError::Invalid(_)
            | BlossomError::AllUploadsFailed => err(code::INVALID, &b.to_string()),
            BlossomError::Transport(_)
            | BlossomError::Http(_)
            | BlossomError::AuthSign
            | BlossomError::Random => {
                tracing::warn!(error = %b, "Blossom request failed");
                err(code::INVALID, "Blossom request failed")
            }
        },
    }
}

// ---- conversion helpers ----

pub(crate) fn auth_mode_in(m: BlossomAuthMode) -> media::BlossomAuthMode {
    match m {
        BlossomAuthMode::Ephemeral => media::BlossomAuthMode::Ephemeral,
        BlossomAuthMode::Identity => media::BlossomAuthMode::Identity,
    }
}

pub(crate) fn auth_mode_out(m: media::BlossomAuthMode) -> BlossomAuthMode {
    match m {
        media::BlossomAuthMode::Ephemeral => BlossomAuthMode::Ephemeral,
        media::BlossomAuthMode::Identity => BlossomAuthMode::Identity,
    }
}

pub(crate) fn purpose_in(p: UploadPurpose) -> media::UploadPurpose {
    match p {
        UploadPurpose::Post => media::UploadPurpose::Post,
        UploadPurpose::Avatar => media::UploadPurpose::Avatar,
        UploadPurpose::Banner => media::UploadPurpose::Banner,
    }
}

pub(crate) fn upload_ref_in(u: &UploadRef) -> Result<media::UploadRef, RpcError> {
    if !is_sha256_hex(&u.sha256) {
        return Err(err(code::INVALID, "sha256 must be 64 lowercase hex"));
    }
    Ok(media::UploadRef {
        sha256: u.sha256.clone(),
        alt: u.alt.clone(),
    })
}

pub(crate) fn onion_http_base(url: &str) -> Result<OnionHttpBase, RpcError> {
    url.parse()
        .map_err(|_| err(code::INVALID, "not an onion Blossom HTTP URL"))
}

fn check_sha256(s: &str) -> Result<String, RpcError> {
    if !is_sha256_hex(s) {
        return Err(err(code::INVALID, "sha256 must be 64 lowercase hex"));
    }
    Ok(s.to_owned())
}

pub(crate) fn scope_in(s: MediaScope) -> Result<CacheScope, RpcError> {
    match s {
        MediaScope::Public { sha256 } => Ok(CacheScope::Public {
            sha256: check_sha256(&sha256)?,
        }),
        MediaScope::Group { group, sha256 } => {
            let gid = group_id(&group)?;
            Ok(CacheScope::Group {
                group_id_hex: hex(&gid),
                ciphertext_sha256: check_sha256(&sha256)?,
            })
        }
        MediaScope::GroupAvatar { group, sha256 } => {
            let gid = group_id(&group)?;
            Ok(CacheScope::GroupAvatar {
                group_id_hex: hex(&gid),
                image_hash: check_sha256(&sha256)?,
            })
        }
        MediaScope::Dm { dm_id, sha256 } => {
            let id = event_id(&dm_id)?;
            Ok(CacheScope::Dm {
                dm_id_hex: id.to_hex(),
                ciphertext_sha256: check_sha256(&sha256)?,
            })
        }
    }
}

pub(crate) fn scope_out(s: &CacheScope) -> MediaScope {
    match s {
        CacheScope::Public { sha256 } => MediaScope::Public {
            sha256: sha256.clone(),
        },
        CacheScope::Group {
            group_id_hex,
            ciphertext_sha256,
        } => MediaScope::Group {
            group: group_id_hex.clone(),
            sha256: ciphertext_sha256.clone(),
        },
        CacheScope::GroupAvatar {
            group_id_hex,
            image_hash,
        } => MediaScope::GroupAvatar {
            group: group_id_hex.clone(),
            sha256: image_hash.clone(),
        },
        CacheScope::Dm {
            dm_id_hex,
            ciphertext_sha256,
        } => MediaScope::Dm {
            dm_id: dm_id_hex.clone(),
            sha256: ciphertext_sha256.clone(),
        },
    }
}

fn sanitize_reason(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(MAX_REASON_CHARS)
        .collect()
}

fn server_errors(list: Vec<(OnionHttpBase, String)>) -> Vec<MediaServerError> {
    list.into_iter()
        .map(|(srv, reason)| MediaServerError {
            server: srv.to_string(),
            reason: sanitize_reason(&reason),
        })
        .collect()
}

fn fetched_out(meta: CachedBlobMeta, cached: bool) -> MediaFetched {
    MediaFetched {
        scope: scope_out(&meta.scope),
        plaintext_sha256: meta.plaintext_sha256,
        mime: meta.mime,
        size: meta.size,
        width: meta.width,
        height: meta.height,
        cached,
    }
}

pub(crate) fn is_cached(core: &Core, identity: Option<i64>, scope: &CacheScope) -> bool {
    let Some(id) = identity else {
        return false;
    };
    core.media_cache_meta(id, scope).ok().flatten().is_some()
}

pub(crate) fn profile_media_out(
    core: Option<&Core>,
    identity: Option<i64>,
    pm: &media::ProfileMedia,
) -> ProfileMediaInfo {
    let cached = core.is_some_and(|c| {
        is_cached(
            c,
            identity,
            &CacheScope::Public {
                sha256: pm.sha256.clone(),
            },
        )
    });
    ProfileMediaInfo {
        url: pm.url.to_string(),
        sha256: pm.sha256.clone(),
        size: pm.size,
        dim: pm.dim.map(|(w, h)| [w, h]),
        fallbacks: pm.fallbacks.iter().map(ToString::to_string).collect(),
        cached,
    }
}

pub(crate) fn attachment_out(
    core: &Core,
    identity: i64,
    att: &media::MediaAttachment,
) -> MediaAttachmentInfo {
    let cached = is_cached(
        core,
        Some(identity),
        &CacheScope::Public {
            sha256: att.sha256.clone(),
        },
    );
    MediaAttachmentInfo {
        ord: att.ord,
        url: att.url.to_string(),
        sha256: att.sha256.clone(),
        mime: att.mime.clone(),
        size: att.size,
        dim: att.dim.map(|(w, h)| [w, h]),
        alt: att.alt.clone(),
        fallbacks: att.fallbacks.iter().map(ToString::to_string).collect(),
        cached,
    }
}

pub(crate) fn group_avatar_out(
    core: &Core,
    identity: i64,
    group_id_hex: &str,
    av: &media::GroupAvatarInfo,
) -> GroupAvatarInfo {
    let cached = is_cached(
        core,
        Some(identity),
        &CacheScope::GroupAvatar {
            group_id_hex: group_id_hex.to_owned(),
            image_hash: av.image_hash.clone(),
        },
    );
    GroupAvatarInfo {
        image_hash: av.image_hash.clone(),
        mime: av.mime.clone(),
        cached,
    }
}

pub(crate) fn group_media_out(
    core: &Core,
    identity: i64,
    group_id_hex: &str,
    att: &media::GroupMediaAttachment,
) -> GroupMediaInfo {
    let cached = is_cached(
        core,
        Some(identity),
        &CacheScope::Group {
            group_id_hex: group_id_hex.to_owned(),
            ciphertext_sha256: att.ciphertext_sha256.clone(),
        },
    );
    GroupMediaInfo {
        ord: att.ord,
        locators: att.locators.iter().map(ToString::to_string).collect(),
        ciphertext_sha256: att.ciphertext_sha256.clone(),
        plaintext_sha256: att.plaintext_sha256.clone(),
        mime: att.mime.clone(),
        filename: att.filename.clone(),
        dim: att.dim.map(|(w, h)| [w, h]),
        cached,
    }
}

pub(crate) fn dm_media_out(
    core: &Core,
    identity: i64,
    rumor_id: &EventId,
    att: &media::DmMediaAttachment,
) -> DmMediaInfo {
    let cached = is_cached(
        core,
        Some(identity),
        &CacheScope::Dm {
            dm_id_hex: rumor_id.to_hex(),
            ciphertext_sha256: att.ciphertext_sha256.clone(),
        },
    );
    DmMediaInfo {
        url: att.url.to_string(),
        fallbacks: att.fallbacks.iter().map(ToString::to_string).collect(),
        ciphertext_sha256: att.ciphertext_sha256.clone(),
        plaintext_sha256: att.plaintext_sha256.clone(),
        mime: att.mime.clone(),
        size: att.size,
        dim: att.dim.map(|(w, h)| [w, h]),
        cached,
    }
}

// ---- Daemon off-lock RPC handlers ----

impl Daemon {
    pub(crate) async fn media_server_add(&self, p: Option<&RawValue>) -> Result<Value, RpcError> {
        self.publish(|core| {
            let p: MediaServerAdd = params(p)?;
            let url = onion_http_base(&p.url)?;
            core.prepare_media_server_add(p.identity, &url, auth_mode_in(p.auth_mode))
                .map(Some)
                .map_err(rpc)
        })
        .await
    }

    pub(crate) async fn media_server_remove(
        &self,
        p: Option<&RawValue>,
    ) -> Result<Value, RpcError> {
        self.publish(|core| {
            let p: MediaServerRemove = params(p)?;
            let url = onion_http_base(&p.url)?;
            core.prepare_media_server_remove(p.identity, &url)
                .map_err(rpc)
        })
        .await
    }

    pub(crate) async fn picture_publish(&self, p: Option<&RawValue>) -> Result<Value, RpcError> {
        self.publish(|core| {
            let p: PicturePublish = params(p)?;
            let images: Vec<media::UploadRef> = p
                .images
                .iter()
                .map(upload_ref_in)
                .collect::<Result<_, _>>()?;
            core.prepare_picture(
                p.identity,
                &p.title,
                &p.content,
                &images,
                p.content_warning.as_deref(),
            )
            .map(Some)
            .map_err(rpc)
        })
        .await
    }

    pub(crate) async fn media_upload_commit(
        &self,
        conn_id: u64,
        p: Option<&RawValue>,
    ) -> Result<Value, RpcError> {
        let p: MediaUploadCommit = params(p)?;
        let (job, transport, mut lock_rx) = {
            let st = self.state.lock().await;
            let lock_rx = self.lock_gen.subscribe();
            let job = st
                .core
                .prepare_media_upload(p.identity, purpose_in(p.purpose))
                .map_err(rpc)?;
            let transport = st
                .core
                .transport()
                .map_err(rpc)?
                .ok_or_else(|| err(code::INVALID, "sync transport is not running"))?;
            (job, transport, lock_rx)
        };
        let (mut raw, _filename) = self.uploads.take(conn_id, p.identity, &p.upload_id)?;
        let raw_bytes = std::mem::take(&mut *raw);
        drop(raw);
        let done = abortable(
            &mut lock_rx,
            media::run_public_upload(&transport, job, raw_bytes),
        )
        .await?
        .map_err(media_rpc)?;
        let uploaded = {
            let st = self.state.lock().await;
            ensure_still_unlocked(&lock_rx)?;
            st.core.finish_media_upload(done).map_err(rpc)?
        };
        json(MediaUploaded {
            upload_ref: UploadRef {
                sha256: uploaded.sha256.clone(),
                alt: None,
            },
            sha256: uploaded.sha256,
            url: uploaded.url.to_string(),
            fallbacks: uploaded.fallbacks.iter().map(ToString::to_string).collect(),
            mime: uploaded.mime,
            size: uploaded.size,
            width: uploaded.width,
            height: uploaded.height,
            failed_servers: server_errors(uploaded.failed_servers),
        })
    }

    pub(crate) async fn media_fetch(&self, p: Option<&RawValue>) -> Result<Value, RpcError> {
        let p: MediaFetch = params(p)?;
        match p.target {
            MediaFetchTarget::EventAttachment { event_id: id, ord } => {
                let target = PublicFetchTarget::EventAttachment {
                    event_id: event_id(&id)?,
                    ord,
                };
                self.media_fetch_public(p.identity, &target, p.mode).await
            }
            MediaFetchTarget::ProfilePicture { pubkey } => {
                let (pk, _) = social::parse_contact(&pubkey).map_err(rpc)?;
                let target = PublicFetchTarget::ProfilePicture { pubkey: pk };
                self.media_fetch_public(p.identity, &target, p.mode).await
            }
            MediaFetchTarget::ProfileBanner { pubkey } => {
                let (pk, _) = social::parse_contact(&pubkey).map_err(rpc)?;
                let target = PublicFetchTarget::ProfileBanner { pubkey: pk };
                self.media_fetch_public(p.identity, &target, p.mode).await
            }
            MediaFetchTarget::GroupAttachment {
                group,
                message_id,
                ord,
            } => {
                let target = GroupMediaTarget {
                    group_id: group_id(&group)?,
                    message_id: group_id(&message_id)?,
                    ord,
                };
                self.media_fetch_group(p.identity, &target, p.mode).await
            }
            MediaFetchTarget::GroupAvatar { group } => {
                let gid = group_id(&group)?;
                self.media_fetch_group_avatar(p.identity, &gid, p.mode)
                    .await
            }
            MediaFetchTarget::DmAttachment { rumor_id } => {
                let target = DmMediaTarget {
                    rumor_id: event_id(&rumor_id)?,
                };
                self.media_fetch_dm(p.identity, &target, p.mode).await
            }
        }
    }

    async fn media_fetch_public(
        &self,
        identity: i64,
        target: &PublicFetchTarget,
        mode: MediaFetchMode,
    ) -> Result<Value, RpcError> {
        let (job, transport, mut lock_rx) = {
            let st = self.state.lock().await;
            let lock_rx = self.lock_gen.subscribe();
            let core_mode = match mode {
                MediaFetchMode::Explicit => FetchMode::Explicit,
                MediaFetchMode::Auto => FetchMode::Auto {
                    max_bytes: st.config.media_auto_fetch_max_bytes,
                },
            };
            match st
                .core
                .prepare_public_fetch(identity, target, core_mode)
                .map_err(rpc)?
            {
                FetchPlan::Cached(meta) => return json(fetched_out(meta, true)),
                FetchPlan::Denied(reason) => return Err(media_rpc(MediaError::Denied(reason))),
                FetchPlan::Download(job) => {
                    let transport = st
                        .core
                        .transport()
                        .map_err(rpc)?
                        .ok_or_else(|| err(code::INVALID, "sync transport is not running"))?;
                    (job, transport, lock_rx)
                }
            }
        };
        let done = match abortable(
            &mut lock_rx,
            media::run_public_fetch_candidates(
                &transport,
                job.identity,
                &job.sha256,
                &job.candidates,
                job.max_bytes,
            ),
        )
        .await?
        {
            Ok(done) => done,
            Err(first_err) => {
                if !job.allow_10063_lookup || matches!(first_err, MediaError::Sanitize(_)) {
                    return Err(media_rpc(first_err));
                }
                let rx = {
                    let mut st = self.state.lock().await;
                    ensure_still_unlocked(&lock_rx)?;
                    st.core
                        .fetch_author_blossom_servers(identity, &job.author)
                        .map_err(rpc)?
                };
                if let Some(rx) = rx {
                    let _ = abortable(&mut lock_rx, rx).await?;
                }
                let extra = {
                    let st = self.state.lock().await;
                    ensure_still_unlocked(&lock_rx)?;
                    st.core
                        .blossom_fallback_candidates(&job.author, &job.sha256, &job.candidates)
                        .map_err(rpc)?
                };
                if extra.is_empty() {
                    return Err(media_rpc(first_err));
                }
                abortable(
                    &mut lock_rx,
                    media::run_public_fetch_candidates(
                        &transport,
                        job.identity,
                        &job.sha256,
                        &extra,
                        job.max_bytes,
                    ),
                )
                .await?
                .map_err(media_rpc)?
            }
        };
        let meta = {
            let st = self.state.lock().await;
            ensure_still_unlocked(&lock_rx)?;
            st.core.finish_public_fetch(done).map_err(rpc)?
        };
        json(fetched_out(meta, false))
    }

    async fn media_fetch_group(
        &self,
        identity: i64,
        target: &GroupMediaTarget,
        mode: MediaFetchMode,
    ) -> Result<Value, RpcError> {
        let (job, transport, mut lock_rx) = {
            let mut st = self.state.lock().await;
            let lock_rx = self.lock_gen.subscribe();
            let core_mode = match mode {
                MediaFetchMode::Explicit => GroupFetchMode::Explicit,
                MediaFetchMode::Auto => GroupFetchMode::Auto {
                    max_bytes: st.config.media_auto_fetch_max_bytes,
                    allow_stream_cap: st.config.media_auto_fetch_group_stream,
                },
            };
            match st
                .core
                .prepare_group_media_fetch(identity, target, core_mode)
                .map_err(rpc)?
            {
                GroupFetchPlan::Cached(meta) => return json(fetched_out(meta, true)),
                GroupFetchPlan::Denied(reason) => {
                    return Err(media_rpc(MediaError::Denied(reason)));
                }
                GroupFetchPlan::Download(job) => {
                    let transport = st
                        .core
                        .transport()
                        .map_err(rpc)?
                        .ok_or_else(|| err(code::INVALID, "sync transport is not running"))?;
                    (job, transport, lock_rx)
                }
            }
        };
        let done = abortable(&mut lock_rx, media::run_group_media_fetch(&transport, job))
            .await?
            .map_err(media_rpc)?;
        let meta = {
            let st = self.state.lock().await;
            ensure_still_unlocked(&lock_rx)?;
            st.core.finish_group_media_fetch(done).map_err(rpc)?
        };
        json(fetched_out(meta, false))
    }

    async fn media_fetch_group_avatar(
        &self,
        identity: i64,
        gid: &[u8],
        mode: MediaFetchMode,
    ) -> Result<Value, RpcError> {
        let (job, transport, mut lock_rx) = {
            let mut st = self.state.lock().await;
            let lock_rx = self.lock_gen.subscribe();
            let core_mode = match mode {
                MediaFetchMode::Explicit => GroupFetchMode::Explicit,
                MediaFetchMode::Auto => GroupFetchMode::Auto {
                    max_bytes: st.config.media_auto_fetch_max_bytes,
                    allow_stream_cap: st.config.media_auto_fetch_group_stream,
                },
            };
            match st
                .core
                .prepare_group_avatar_fetch(identity, gid, core_mode)
                .map_err(rpc)?
            {
                GroupAvatarFetchPlan::Cached(meta) => return json(fetched_out(meta, true)),
                GroupAvatarFetchPlan::Denied(reason) => {
                    return Err(media_rpc(MediaError::Denied(reason)));
                }
                GroupAvatarFetchPlan::Download(job) => {
                    let transport = st
                        .core
                        .transport()
                        .map_err(rpc)?
                        .ok_or_else(|| err(code::INVALID, "sync transport is not running"))?;
                    (job, transport, lock_rx)
                }
            }
        };
        let done = abortable(&mut lock_rx, media::run_group_avatar_fetch(&transport, job))
            .await?
            .map_err(media_rpc)?;
        let meta = {
            let mut st = self.state.lock().await;
            ensure_still_unlocked(&lock_rx)?;
            st.core.finish_group_avatar_fetch(done).map_err(rpc)?
        };
        json(fetched_out(meta, false))
    }

    async fn media_fetch_dm(
        &self,
        identity: i64,
        target: &DmMediaTarget,
        mode: MediaFetchMode,
    ) -> Result<Value, RpcError> {
        let (job, transport, mut lock_rx) = {
            let st = self.state.lock().await;
            let lock_rx = self.lock_gen.subscribe();
            let core_mode = match mode {
                MediaFetchMode::Explicit => FetchMode::Explicit,
                MediaFetchMode::Auto => FetchMode::Auto {
                    max_bytes: st.config.media_auto_fetch_max_bytes,
                },
            };
            match st
                .core
                .prepare_dm_media_fetch(identity, target, core_mode)
                .map_err(rpc)?
            {
                DmFetchPlan::Cached(meta) => return json(fetched_out(meta, true)),
                DmFetchPlan::Denied(reason) => return Err(media_rpc(MediaError::Denied(reason))),
                DmFetchPlan::Download(job) => {
                    let transport = st
                        .core
                        .transport()
                        .map_err(rpc)?
                        .ok_or_else(|| err(code::INVALID, "sync transport is not running"))?;
                    (job, transport, lock_rx)
                }
            }
        };
        let done = match abortable(
            &mut lock_rx,
            media::run_dm_media_fetch(&transport, &job, &job.candidates),
        )
        .await?
        {
            Ok(done) => done,
            Err(first_err) => {
                if !job.allow_10063_lookup || matches!(first_err, MediaError::Sanitize(_)) {
                    return Err(media_rpc(first_err));
                }
                let rx = {
                    let mut st = self.state.lock().await;
                    ensure_still_unlocked(&lock_rx)?;
                    st.core
                        .fetch_author_blossom_servers(identity, &job.author)
                        .map_err(rpc)?
                };
                if let Some(rx) = rx {
                    let _ = abortable(&mut lock_rx, rx).await?;
                }
                let extra = {
                    let st = self.state.lock().await;
                    ensure_still_unlocked(&lock_rx)?;
                    st.core
                        .blossom_fallback_candidates(
                            &job.author,
                            &job.ciphertext_sha256,
                            &job.candidates,
                        )
                        .map_err(rpc)?
                };
                if extra.is_empty() {
                    return Err(media_rpc(first_err));
                }
                abortable(
                    &mut lock_rx,
                    media::run_dm_media_fetch(&transport, &job, &extra),
                )
                .await?
                .map_err(media_rpc)?
            }
        };
        let meta = {
            let st = self.state.lock().await;
            ensure_still_unlocked(&lock_rx)?;
            st.core.finish_dm_media_fetch(done).map_err(rpc)?
        };
        json(fetched_out(meta, false))
    }

    pub(crate) async fn media_image(&self, p: Option<&RawValue>) -> Result<Value, RpcError> {
        let p: MediaImageReq = params(p)?;
        if !(MIN_DISPLAY_DIM..=MAX_DISPLAY_DIM).contains(&p.max_dim) {
            return Err(err(
                code::INVALID,
                "max_dim must be between 64 and 1024 pixels",
            ));
        }
        let scope = scope_in(p.scope)?;
        let (blob, mut lock_rx) = {
            let st = self.state.lock().await;
            let lock_rx = self.lock_gen.subscribe();
            let blob = st
                .core
                .media_cache_get(p.identity, &scope)
                .map_err(rpc)?
                .ok_or_else(|| err(code::INVALID, "media not cached"))?;
            (blob, lock_rx)
        };
        let display = abortable(
            &mut lock_rx,
            media::sanitize::render_display(blob.bytes, p.max_dim),
        )
        .await?
        .map_err(|e| media_rpc(e.into()))?;
        let data_b64 = B64.encode(&display.bytes);
        json(MediaImage {
            mime: display.mime,
            width: display.width,
            height: display.height,
            data_b64,
        })
    }

    pub(crate) async fn media_read_chunk(&self, p: Option<&RawValue>) -> Result<Value, RpcError> {
        let p: MediaReadChunk = params(p)?;
        if p.len == 0 || (p.len as usize) > MAX_READ_CHUNK_BYTES {
            return Err(err(code::INVALID, "len must be 1 to 524288 bytes"));
        }
        let scope = scope_in(p.scope)?;
        let blob = {
            let st = self.state.lock().await;
            st.core
                .media_cache_get(p.identity, &scope)
                .map_err(rpc)?
                .ok_or_else(|| err(code::INVALID, "media not cached"))?
        };
        let total = blob.bytes.len() as u64;
        if p.offset > total {
            return Err(err(code::INVALID, "offset past end of cached media"));
        }
        let start = p.offset as usize;
        let end = start.saturating_add(p.len as usize).min(blob.bytes.len());
        let eof = end >= blob.bytes.len();
        let data_b64 = B64.encode(&blob.bytes[start..end]);
        json(MediaChunk {
            total_size: total,
            offset: p.offset,
            mime: blob.meta.mime,
            plaintext_sha256: blob.meta.plaintext_sha256,
            eof,
            data_b64,
        })
    }

    pub(crate) async fn media_delete(&self, p: Option<&RawValue>) -> Result<Value, RpcError> {
        let p: MediaDelete = params(p)?;
        let sha256 = check_sha256(&p.sha256)?;
        let (job, transport, mut lock_rx) = {
            let st = self.state.lock().await;
            let lock_rx = self.lock_gen.subscribe();
            let job = st
                .core
                .prepare_media_delete(p.identity, &sha256)
                .map_err(rpc)?;
            if job.targets.is_empty() {
                return json(MediaDeleted {
                    removed_servers: 0,
                    failed_servers: Vec::new(),
                });
            }
            let transport = st
                .core
                .transport()
                .map_err(rpc)?
                .ok_or_else(|| err(code::INVALID, "sync transport is not running"))?;
            (job, transport, lock_rx)
        };
        let (deleted, failed) =
            abortable(&mut lock_rx, media::run_media_delete(&transport, &job)).await?;
        let removed_servers = deleted.len() as u32;
        if !deleted.is_empty() {
            let st = self.state.lock().await;
            ensure_still_unlocked(&lock_rx)?;
            st.core
                .finish_media_delete(p.identity, &sha256, &deleted)
                .map_err(rpc)?;
        }
        json(MediaDeleted {
            removed_servers,
            failed_servers: server_errors(failed),
        })
    }

    pub(crate) async fn group_media_servers_set(
        &self,
        p: Option<&RawValue>,
    ) -> Result<Value, RpcError> {
        let p: GroupMediaServersSet = params(p)?;
        let gid = group_id(&p.group)?;
        if p.servers.is_empty() || p.servers.len() > MAX_BLOSSOM_SERVERS {
            return Err(err(code::INVALID, "provide 1 to 5 onion Blossom servers"));
        }
        let mut servers = Vec::with_capacity(p.servers.len());
        for raw in &p.servers {
            let base = onion_http_base(raw)?;
            if !servers.contains(&base) {
                servers.push(base);
            }
        }
        let queued = {
            let mut st = self.state.lock().await;
            st.core
                .group_media_servers_set(p.identity, &gid, &servers)
                .await
                .map_err(rpc)?
        };
        json(GroupUpdateResult { queued })
    }

    pub(crate) async fn group_avatar_set(
        &self,
        conn_id: u64,
        p: Option<&RawValue>,
    ) -> Result<Value, RpcError> {
        let p: GroupAvatarSet = params(p)?;
        let gid = group_id(&p.group)?;
        let Some(upload_id) = p.upload_id else {
            let queued = {
                let mut st = self.state.lock().await;
                st.core
                    .group_avatar_clear(p.identity, &gid)
                    .await
                    .map_err(rpc)?
            };
            return json(GroupUpdateResult { queued });
        };
        let (job, transport, mut lock_rx) = {
            let mut st = self.state.lock().await;
            let lock_rx = self.lock_gen.subscribe();
            let job = st
                .core
                .prepare_group_avatar_set(p.identity, &gid)
                .map_err(rpc)?;
            let transport = st
                .core
                .transport()
                .map_err(rpc)?
                .ok_or_else(|| err(code::INVALID, "sync transport is not running"))?;
            (job, transport, lock_rx)
        };
        let (mut raw, _) = self.uploads.take(conn_id, p.identity, &upload_id)?;
        let raw_bytes = std::mem::take(&mut *raw);
        drop(raw);
        let done = abortable(
            &mut lock_rx,
            media::run_group_avatar_upload(&transport, job, raw_bytes),
        )
        .await?
        .map_err(media_rpc)?;
        let queued = {
            let mut st = self.state.lock().await;
            ensure_still_unlocked(&lock_rx)?;
            st.core.finish_group_avatar_set(done).await.map_err(rpc)?
        };
        json(GroupUpdateResult { queued })
    }

    pub(crate) async fn group_send(
        &self,
        conn_id: u64,
        p: Option<&RawValue>,
    ) -> Result<Value, RpcError> {
        let p: GroupSend = params(p)?;
        let gid = group_id(&p.group)?;
        if p.attachments.is_empty() {
            let mut st = self.state.lock().await;
            st.core
                .group_send(p.identity, &gid, p.channel.as_deref(), &p.text)
                .await
                .map_err(rpc)?;
            return json(());
        }
        if p.text.len() > ungov_core::dm::MAX_TEXT {
            return Err(err(code::INVALID, "a message is at most 16384 bytes"));
        }
        if p.attachments.len() > MAX_NOTE_ATTACHMENTS {
            return Err(err(code::INVALID, "attach 1 to 4 images"));
        }
        // Snapshot epoch + 0x800b endpoints BEFORE consuming staged sessions so misconfigured
        // groups don't discard the user's staged uploads.
        let (mut ctx, transport, mut lock_rx) = {
            let mut st = self.state.lock().await;
            let lock_rx = self.lock_gen.subscribe();
            if let Some(ch) = p.channel.as_deref()
                && !ch.is_empty()
            {
                let dir = st.core.group_channels(p.identity, &gid).map_err(rpc)?;
                if dir.get(ch).is_none_or(|c| c.private_group.is_some()) {
                    return Err(err(code::INVALID, "no such channel"));
                }
            }
            let ctx = st
                .core
                .prepare_group_media_send(p.identity, &gid)
                .map_err(rpc)?;
            let transport = st
                .core
                .transport()
                .map_err(rpc)?
                .ok_or_else(|| err(code::INVALID, "sync transport is not running"))?;
            (ctx, transport, lock_rx)
        };
        let staged_raw = self
            .uploads
            .take_many(conn_id, p.identity, &p.attachments)?;
        let staged: Vec<StagedAttachment> = staged_raw
            .into_iter()
            .map(|(mut buf, mut filename)| {
                let raw = std::mem::take(&mut *buf);
                let filename = std::mem::take(&mut *filename);
                StagedAttachment { raw, filename }
            })
            .collect();
        let sanitized = abortable(&mut lock_rx, media::sanitize_group_attachments(staged))
            .await?
            .map_err(media_rpc)?;

        // Up to 2 attempts: if the MLS epoch advanced while uploading ciphertexts, re-prepare
        // and re-encrypt with the new epoch secret + fresh CSPRNG nonce.
        for attempt in 0..2 {
            if attempt > 0 {
                let mut st = self.state.lock().await;
                ensure_still_unlocked(&lock_rx)?;
                ctx = st
                    .core
                    .prepare_group_media_send(p.identity, &gid)
                    .map_err(rpc)?;
            }
            let uploaded = abortable(
                &mut lock_rx,
                media::run_group_media_upload(&transport, &ctx, &sanitized),
            )
            .await?
            .map_err(media_rpc)?;
            let outcome = {
                let mut st = self.state.lock().await;
                ensure_still_unlocked(&lock_rx)?;
                st.core
                    .finish_group_media_send(
                        p.identity,
                        &gid,
                        p.channel.as_deref(),
                        &p.text,
                        ctx.epoch_pin,
                        &uploaded,
                    )
                    .await
                    .map_err(rpc)?
            };
            match outcome {
                GroupMediaSendOutcome::Sent(_) => return json(()),
                GroupMediaSendOutcome::EpochChanged => continue,
            }
        }
        Err(err(
            code::INVALID,
            "group epoch changed while uploading; try again",
        ))
    }

    pub(crate) async fn dm_send_media(
        &self,
        conn_id: u64,
        p: DmSend,
        upload_id: String,
    ) -> Result<Value, RpcError> {
        if !p.text.is_empty() {
            return Err(err(
                code::INVALID,
                "DM image attachments cannot carry text; send text and image separately",
            ));
        }
        let (peer, rx, mut lock_rx) = {
            let mut st = self.state.lock().await;
            let lock_rx = self.lock_gen.subscribe();
            let (peer, rx) = st.core.dm_lookup(p.identity, &p.peer).map_err(rpc)?;
            (peer, rx, lock_rx)
        };
        if let Some(rx) = rx {
            let _ = abortable(&mut lock_rx, rx).await?;
        }
        let (job, transport) = {
            let st = self.state.lock().await;
            ensure_still_unlocked(&lock_rx)?;
            let job = st
                .core
                .prepare_dm_media_upload_for(p.identity, &peer)
                .map_err(rpc)?;
            let transport = st
                .core
                .transport()
                .map_err(rpc)?
                .ok_or_else(|| err(code::INVALID, "sync transport is not running"))?;
            (job, transport)
        };
        let (mut raw, _) = self.uploads.take(conn_id, p.identity, &upload_id)?;
        let raw_bytes = std::mem::take(&mut *raw);
        drop(raw);
        let done = abortable(
            &mut lock_rx,
            media::run_dm_media_upload(&transport, job, raw_bytes),
        )
        .await?
        .map_err(media_rpc)?;
        let pending = {
            let st = self.state.lock().await;
            ensure_still_unlocked(&lock_rx)?;
            st.core
                .prepare_dm_media_wrap(p.identity, &peer, &done.attachment)
                .map_err(rpc)?
        };
        let mined = abortable(
            &mut lock_rx,
            tokio::task::spawn_blocking(move || pending.mine()),
        )
        .await?
        .map_err(|_| err(code::INTERNAL, "internal error"))?
        .map_err(rpc)?;
        let id = {
            let st = self.state.lock().await;
            ensure_still_unlocked(&lock_rx)?;
            st.core
                .dm_finish_media(mined, done.attachment.ciphertext_sha256.clone(), done.clean)
                .map_err(rpc)?
        };
        json(published(Some(id)))
    }

    pub(crate) fn media_cache_stats_info(
        core: &Core,
        identity: i64,
    ) -> Result<MediaCacheStatsInfo, RpcError> {
        let stats = core.media_cache_stats(identity).map_err(rpc)?;
        Ok(MediaCacheStatsInfo {
            entries: stats.count,
            bytes: stats.total_bytes,
            max_mb: core.media_cache_max_mb(),
        })
    }

    pub(crate) fn media_cache_cleared(
        core: &Core,
        identity: i64,
    ) -> Result<MediaCacheCleared, RpcError> {
        let removed = core.media_cache_clear(identity).map_err(rpc)? as u64;
        Ok(MediaCacheCleared { removed })
    }

    pub(crate) fn media_server_list_info(
        core: &Core,
        identity: i64,
    ) -> Result<Vec<MediaServerInfo>, RpcError> {
        let list = core.media_server_list(identity).map_err(rpc)?;
        Ok(list
            .into_iter()
            .map(|e| MediaServerInfo {
                url: e.url.to_string(),
                auth_mode: auth_mode_out(e.auth_mode),
            })
            .collect())
    }
}
