//! Content-addressed blob storage on disk + SQLite metadata (`docs/MEDIA_DESIGN.md` §4.3).
//!
//! All SQLite operations run on one dedicated WAL writer thread so concurrent HTTP requests
//! never collide on `SQLITE_BUSY` and never block Tokio workers. Blob bytes live in
//! `<dir>/blobs/<aa>/<bb>/<sha256>` (mode 0600) written via temp file + `sync_all` + atomic rename.

use std::fs::{self, DirBuilder};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use nostr::key::PublicKey;
use rusqlite::{Connection, OptionalExtension, params};
use thiserror::Error;
use tokio::sync::{mpsc, oneshot};
use ungov_proto::media::is_sha256_hex;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("sqlite: {0}")]
    Sql(#[from] rusqlite::Error),
    #[error("invalid sha256")]
    InvalidHash,
    #[error("blob hash is banned")]
    Banned,
    #[error("store closed")]
    Closed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobMeta {
    pub sha256: String,
    pub size: u64,
    pub mime: String,
    pub uploaded_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsertOutcome {
    Created,
    Existed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteOutcome {
    DeletedBlob,
    RemovedOwner,
    NotOwner,
    NotFound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreStats {
    pub blobs_total: u64,
    pub stored_bytes: u64,
    pub banned_keys: u64,
    pub banned_hashes: u64,
}

/// Atomic tracker for `stored_bytes + inflight_tmp_bytes <= max_total_bytes`.
pub struct InflightQuota {
    stored: AtomicU64,
    inflight: AtomicU64,
}

impl InflightQuota {
    fn new(initial_stored: u64) -> Self {
        Self {
            stored: AtomicU64::new(initial_stored),
            inflight: AtomicU64::new(0),
        }
    }

    pub fn stored_bytes(&self) -> u64 {
        self.stored.load(Ordering::Acquire)
    }

    pub fn inflight_bytes(&self) -> u64 {
        self.inflight.load(Ordering::Acquire)
    }

    /// Reserve `bytes` of temporary upload space if `stored + inflight + bytes <= max_total`.
    pub fn try_reserve(self: &Arc<Self>, bytes: u64, max_total: u64) -> Option<QuotaGuard> {
        let mut cur = self.inflight.load(Ordering::Acquire);
        loop {
            let stored = self.stored.load(Ordering::Acquire);
            let next_inflight = cur.checked_add(bytes)?;
            if stored.saturating_add(next_inflight) > max_total {
                return None;
            }
            match self.inflight.compare_exchange_weak(
                cur,
                next_inflight,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(QuotaGuard {
                        quota: self.clone(),
                        bytes,
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }

    /// Check whether `bytes` would fit right now (used by `HEAD /upload` preflight).
    pub fn fits(&self, bytes: u64, max_total: u64) -> bool {
        let total = self
            .stored
            .load(Ordering::Acquire)
            .saturating_add(self.inflight.load(Ordering::Acquire))
            .saturating_add(bytes);
        total <= max_total
    }

    fn set_stored(&self, bytes: u64) {
        self.stored.store(bytes, Ordering::Release);
    }
}

/// RAII reservation guard: releases `bytes` from `inflight` when dropped.
pub struct QuotaGuard {
    quota: Arc<InflightQuota>,
    bytes: u64,
}

impl Drop for QuotaGuard {
    fn drop(&mut self) {
        self.quota.inflight.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

/// RAII temp-file guard: deletes the temporary file on drop unless disarmed.
pub struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    pub fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    pub fn path(&self) -> &Path {
        self.path.as_deref().expect("temp path active")
    }

    pub fn disarm(&mut self) -> PathBuf {
        self.path.take().expect("temp path active")
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = fs::remove_file(p);
        }
    }
}

type Job = Box<dyn FnOnce(&mut Connection, &Path, &InflightQuota) + Send>;

pub struct Store {
    dir: PathBuf,
    tx: mpsc::Sender<Job>,
    quota: Arc<InflightQuota>,
}

impl Store {
    pub fn open(dir: PathBuf) -> Result<Arc<Self>, StoreError> {
        ensure_dir(&dir, 0o700)?;
        ensure_dir(&dir.join("blobs"), 0o700)?;
        let tmp_dir = dir.join("tmp");
        ensure_dir(&tmp_dir, 0o700)?;
        // Sweep leftover temp files from any prior crash.
        if let Ok(entries) = fs::read_dir(&tmp_dir) {
            for e in entries.flatten() {
                let _ = fs::remove_file(e.path());
            }
        }

        let db_path = dir.join("blob.db");
        let conn = Connection::open(&db_path)?;
        let _ = fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600));
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;
             PRAGMA trusted_schema = OFF;

             CREATE TABLE IF NOT EXISTS blobs (
                 sha256        TEXT PRIMARY KEY,
                 size          INTEGER NOT NULL,
                 mime          TEXT NOT NULL,
                 uploaded_at   INTEGER NOT NULL,
                 last_accessed INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS blob_owners (
                 sha256      TEXT NOT NULL REFERENCES blobs(sha256) ON DELETE CASCADE,
                 pubkey      TEXT NOT NULL,
                 uploaded_at INTEGER NOT NULL,
                 PRIMARY KEY (sha256, pubkey)
             );
             CREATE INDEX IF NOT EXISTS idx_blob_owners_pk ON blob_owners(pubkey);
             CREATE TABLE IF NOT EXISTS banned_keys (
                 pubkey    TEXT PRIMARY KEY,
                 banned_at INTEGER NOT NULL,
                 reason    TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS banned_hashes (
                 sha256    TEXT PRIMARY KEY,
                 banned_at INTEGER NOT NULL,
                 reason    TEXT NOT NULL
             );",
        )?;

        let initial_stored: i64 =
            conn.query_row("SELECT COALESCE(SUM(size), 0) FROM blobs", [], |r| r.get(0))?;
        let quota = Arc::new(InflightQuota::new(
            u64::try_from(initial_stored).unwrap_or(0),
        ));

        let (tx, mut rx) = mpsc::channel::<Job>(256);
        let worker_dir = dir.clone();
        let worker_quota = quota.clone();
        std::thread::Builder::new()
            .name("ungov-blob-store".into())
            .spawn(move || {
                let mut conn = conn;
                while let Some(job) = rx.blocking_recv() {
                    job(&mut conn, &worker_dir, &worker_quota);
                }
            })?;

        Ok(Arc::new(Self { dir, tx, quota }))
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn quota(&self) -> &Arc<InflightQuota> {
        &self.quota
    }

    /// Validated path `<dir>/blobs/<aa>/<bb>/<sha256>`.
    pub fn blob_path(&self, sha256: &str) -> Result<PathBuf, StoreError> {
        blob_path_in(&self.dir, sha256)
    }

    /// Generate a unique path inside `<dir>/tmp/`.
    pub fn new_temp_path(&self) -> Result<PathBuf, StoreError> {
        let mut rnd = [0u8; 16];
        getrandom::fill(&mut rnd)
            .map_err(|e| StoreError::Io(std::io::Error::other(e.to_string())))?;
        let mut hex = String::with_capacity(32);
        for b in rnd {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{b:02x}");
        }
        Ok(self.dir.join("tmp").join(format!("up-{hex}.tmp")))
    }

    async fn run<T, F>(&self, f: F) -> Result<T, StoreError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection, &Path, &InflightQuota) -> Result<T, StoreError> + Send + 'static,
    {
        let (reply_tx, reply_rx) = oneshot::channel();
        let job: Job = Box::new(move |conn, dir, quota| {
            let _ = reply_tx.send(f(conn, dir, quota));
        });
        self.tx.send(job).await.map_err(|_| StoreError::Closed)?;
        reply_rx.await.map_err(|_| StoreError::Closed)?
    }

    pub async fn is_key_banned(&self, pk: PublicKey) -> Result<bool, StoreError> {
        let hex = pk.to_hex();
        self.run(move |conn, _, _| {
            let found: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM banned_keys WHERE pubkey = ?1",
                    params![hex],
                    |r| r.get(0),
                )
                .optional()?;
            Ok(found.is_some())
        })
        .await
    }

    pub async fn is_hash_banned(&self, sha256: String) -> Result<bool, StoreError> {
        if !is_sha256_hex(&sha256) {
            return Err(StoreError::InvalidHash);
        }
        self.run(move |conn, _, _| {
            let found: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM banned_hashes WHERE sha256 = ?1",
                    params![sha256],
                    |r| r.get(0),
                )
                .optional()?;
            Ok(found.is_some())
        })
        .await
    }

    pub async fn get_blob(&self, sha256: String) -> Result<Option<BlobMeta>, StoreError> {
        if !is_sha256_hex(&sha256) {
            return Err(StoreError::InvalidHash);
        }
        self.run(move |conn, _, _| {
            let banned: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM banned_hashes WHERE sha256 = ?1",
                    params![sha256],
                    |r| r.get(0),
                )
                .optional()?;
            if banned.is_some() {
                return Ok(None);
            }
            let row = conn
                .query_row(
                    "SELECT sha256, size, mime, uploaded_at FROM blobs WHERE sha256 = ?1",
                    params![sha256],
                    |r| {
                        Ok(BlobMeta {
                            sha256: r.get(0)?,
                            size: u64::try_from(r.get::<_, i64>(1)?).unwrap_or(0),
                            mime: r.get(2)?,
                            uploaded_at: u64::try_from(r.get::<_, i64>(3)?).unwrap_or(0),
                        })
                    },
                )
                .optional()?;
            Ok(row)
        })
        .await
    }

    /// Atomically move `tmp_guard`'s file into `<dir>/blobs/<aa>/<bb>/<sha256>` (if new) and
    /// record metadata + uploader ownership in SQLite. `tmp_guard` is disarmed only after
    /// `fs::rename` succeeds, so cancellation or errors never leave orphan temp files.
    pub async fn commit_upload(
        &self,
        mut tmp_guard: TempFileGuard,
        sha256: String,
        size: u64,
        mime: String,
        owner: Option<PublicKey>,
    ) -> Result<(InsertOutcome, BlobMeta), StoreError> {
        if !is_sha256_hex(&sha256) {
            return Err(StoreError::InvalidHash);
        }
        let owner_hex = owner.map(|k| k.to_hex());
        self.run(move |conn, dir, quota| {
            let now = now_secs();

            // Re-check hash ban right before committing (TOCTOU defence).
            let banned: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM banned_hashes WHERE sha256 = ?1",
                    params![sha256],
                    |r| r.get(0),
                )
                .optional()?;
            if banned.is_some() {
                return Err(StoreError::Banned);
            }

            let existing = conn
                .query_row(
                    "SELECT sha256, size, mime, uploaded_at FROM blobs WHERE sha256 = ?1",
                    params![sha256],
                    |r| {
                        Ok(BlobMeta {
                            sha256: r.get(0)?,
                            size: u64::try_from(r.get::<_, i64>(1)?).unwrap_or(0),
                            mime: r.get(2)?,
                            uploaded_at: u64::try_from(r.get::<_, i64>(3)?).unwrap_or(0),
                        })
                    },
                )
                .optional()?;

            if let Some(meta) = existing {
                if let Some(pk) = owner_hex {
                    conn.execute(
                        "INSERT OR IGNORE INTO blob_owners(sha256, pubkey, uploaded_at)
                         VALUES (?1, ?2, ?3)",
                        params![sha256, pk, now as i64],
                    )?;
                }
                // `tmp_guard` drops and removes the redundant temp file.
                return Ok((InsertOutcome::Existed, meta));
            }

            let dest = blob_path_in(dir, &sha256)?;
            if let Some(parent) = dest.parent() {
                ensure_dir(parent, 0o700)?;
            }
            // Disarm ONLY after `fs::rename` succeeds so any rename error unlinks the temp file.
            fs::rename(tmp_guard.path(), &dest)?;
            let _ = tmp_guard.disarm();
            let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o600));

            let tx = conn.transaction()?;
            let db_res = (|| -> Result<(), rusqlite::Error> {
                tx.execute(
                    "INSERT INTO blobs(sha256, size, mime, uploaded_at, last_accessed)
                     VALUES (?1, ?2, ?3, ?4, ?4)",
                    params![sha256, size as i64, mime, now as i64],
                )?;
                if let Some(pk) = owner_hex {
                    tx.execute(
                        "INSERT OR IGNORE INTO blob_owners(sha256, pubkey, uploaded_at)
                         VALUES (?1, ?2, ?3)",
                        params![sha256, pk, now as i64],
                    )?;
                }
                tx.commit()
            })();
            if let Err(e) = db_res {
                let _ = fs::remove_file(&dest);
                return Err(StoreError::Sql(e));
            }

            refresh_stored_bytes(conn, quota)?;
            Ok((
                InsertOutcome::Created,
                BlobMeta {
                    sha256,
                    size,
                    mime,
                    uploaded_at: now,
                },
            ))
        })
        .await
    }

    /// Remove `owner`'s ownership row; delete the blob file & row if zero owners remain.
    pub async fn delete_owner_or_blob(
        &self,
        sha256: String,
        owner: PublicKey,
    ) -> Result<DeleteOutcome, StoreError> {
        if !is_sha256_hex(&sha256) {
            return Err(StoreError::InvalidHash);
        }
        let pk_hex = owner.to_hex();
        self.run(move |conn, dir, quota| {
            let exists: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM blobs WHERE sha256 = ?1",
                    params![sha256],
                    |r| r.get(0),
                )
                .optional()?;
            if exists.is_none() {
                return Ok(DeleteOutcome::NotFound);
            }
            let removed = conn.execute(
                "DELETE FROM blob_owners WHERE sha256 = ?1 AND pubkey = ?2",
                params![sha256, pk_hex],
            )?;
            if removed == 0 {
                return Ok(DeleteOutcome::NotOwner);
            }
            let remaining: i64 = conn.query_row(
                "SELECT COUNT(*) FROM blob_owners WHERE sha256 = ?1",
                params![sha256],
                |r| r.get(0),
            )?;
            if remaining == 0 {
                conn.execute("DELETE FROM blobs WHERE sha256 = ?1", params![sha256])?;
                if let Ok(p) = blob_path_in(dir, &sha256) {
                    let _ = fs::remove_file(p);
                }
                refresh_stored_bytes(conn, quota)?;
                Ok(DeleteOutcome::DeletedBlob)
            } else {
                Ok(DeleteOutcome::RemovedOwner)
            }
        })
        .await
    }

    /// Operator deletion: unconditionally remove a blob and its ownership rows.
    pub async fn admin_delete_blob(&self, sha256: String) -> Result<bool, StoreError> {
        if !is_sha256_hex(&sha256) {
            return Err(StoreError::InvalidHash);
        }
        self.run(move |conn, dir, quota| {
            let n = conn.execute("DELETE FROM blobs WHERE sha256 = ?1", params![sha256])?;
            if let Ok(p) = blob_path_in(dir, &sha256) {
                let _ = fs::remove_file(p);
            }
            refresh_stored_bytes(conn, quota)?;
            Ok(n > 0)
        })
        .await
    }

    /// Operator key ban: refuse future uploads and delete blobs solely owned by `pk`.
    pub async fn ban_key(&self, pk: PublicKey, reason: String) -> Result<u64, StoreError> {
        let hex = pk.to_hex();
        self.run(move |conn, dir, quota| {
            let now = now_secs() as i64;
            conn.execute(
                "INSERT INTO banned_keys(pubkey, banned_at, reason) VALUES (?1, ?2, ?3)
                 ON CONFLICT(pubkey) DO UPDATE SET banned_at = excluded.banned_at, reason = excluded.reason",
                params![hex, now, reason],
            )?;
            // Find blobs owned by this key and remove its ownership; delete blobs left with 0 owners.
            let mut stmt = conn.prepare(
                "SELECT sha256 FROM blob_owners WHERE pubkey = ?1",
            )?;
            let hashes: Vec<String> = stmt
                .query_map(params![hex], |r| r.get(0))?
                .collect::<Result<_, _>>()?;
            drop(stmt);
            conn.execute("DELETE FROM blob_owners WHERE pubkey = ?1", params![hex])?;
            let mut deleted = 0u64;
            for h in hashes {
                let remaining: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM blob_owners WHERE sha256 = ?1",
                    params![h],
                    |r| r.get(0),
                )?;
                if remaining == 0 {
                    conn.execute("DELETE FROM blobs WHERE sha256 = ?1", params![h])?;
                    if let Ok(p) = blob_path_in(dir, &h) {
                        let _ = fs::remove_file(p);
                    }
                    deleted += 1;
                }
            }
            refresh_stored_bytes(conn, quota)?;
            Ok(deleted)
        })
        .await
    }

    pub async fn unban_key(&self, pk: PublicKey) -> Result<bool, StoreError> {
        let hex = pk.to_hex();
        self.run(move |conn, _, _| {
            let n = conn.execute("DELETE FROM banned_keys WHERE pubkey = ?1", params![hex])?;
            Ok(n > 0)
        })
        .await
    }

    /// Operator hash ban: immediately delete existing blob and block future uploads/reads.
    pub async fn ban_hash(&self, sha256: String, reason: String) -> Result<bool, StoreError> {
        if !is_sha256_hex(&sha256) {
            return Err(StoreError::InvalidHash);
        }
        self.run(move |conn, dir, quota| {
            let now = now_secs() as i64;
            conn.execute(
                "INSERT INTO banned_hashes(sha256, banned_at, reason) VALUES (?1, ?2, ?3)
                 ON CONFLICT(sha256) DO UPDATE SET banned_at = excluded.banned_at, reason = excluded.reason",
                params![sha256, now, reason],
            )?;
            let n = conn.execute("DELETE FROM blobs WHERE sha256 = ?1", params![sha256])?;
            if let Ok(p) = blob_path_in(dir, &sha256) {
                let _ = fs::remove_file(p);
            }
            refresh_stored_bytes(conn, quota)?;
            Ok(n > 0)
        })
        .await
    }

    pub async fn unban_hash(&self, sha256: String) -> Result<bool, StoreError> {
        if !is_sha256_hex(&sha256) {
            return Err(StoreError::InvalidHash);
        }
        self.run(move |conn, _, _| {
            let n = conn.execute(
                "DELETE FROM banned_hashes WHERE sha256 = ?1",
                params![sha256],
            )?;
            Ok(n > 0)
        })
        .await
    }

    /// Purge blobs older than `retention_days` (0 = keep forever). Returns count deleted.
    pub async fn purge_expired(&self, retention_days: u64) -> Result<u64, StoreError> {
        if retention_days == 0 {
            return Ok(0);
        }
        let cutoff = now_secs().saturating_sub(retention_days.saturating_mul(86_400));
        self.run(move |conn, dir, quota| {
            let mut stmt = conn.prepare("SELECT sha256 FROM blobs WHERE uploaded_at < ?1")?;
            let expired: Vec<String> = stmt
                .query_map(params![cutoff as i64], |r| r.get(0))?
                .collect::<Result<_, _>>()?;
            drop(stmt);
            if expired.is_empty() {
                return Ok(0);
            }
            conn.execute(
                "DELETE FROM blobs WHERE uploaded_at < ?1",
                params![cutoff as i64],
            )?;
            for h in &expired {
                if let Ok(p) = blob_path_in(dir, h) {
                    let _ = fs::remove_file(p);
                }
            }
            refresh_stored_bytes(conn, quota)?;
            Ok(expired.len() as u64)
        })
        .await
    }

    pub async fn stats(&self) -> Result<StoreStats, StoreError> {
        self.run(|conn, _, _| {
            let (blobs_total, stored_bytes): (i64, i64) = conn.query_row(
                "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM blobs",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let banned_keys: i64 =
                conn.query_row("SELECT COUNT(*) FROM banned_keys", [], |r| r.get(0))?;
            let banned_hashes: i64 =
                conn.query_row("SELECT COUNT(*) FROM banned_hashes", [], |r| r.get(0))?;
            Ok(StoreStats {
                blobs_total: u64::try_from(blobs_total).unwrap_or(0),
                stored_bytes: u64::try_from(stored_bytes).unwrap_or(0),
                banned_keys: u64::try_from(banned_keys).unwrap_or(0),
                banned_hashes: u64::try_from(banned_hashes).unwrap_or(0),
            })
        })
        .await
    }
}

fn ensure_dir(path: &Path, mode: u32) -> std::io::Result<()> {
    if !path.exists() {
        DirBuilder::new().recursive(true).mode(mode).create(path)?;
    }
    Ok(())
}

fn blob_path_in(dir: &Path, sha256: &str) -> Result<PathBuf, StoreError> {
    if !is_sha256_hex(sha256) {
        return Err(StoreError::InvalidHash);
    }
    Ok(dir
        .join("blobs")
        .join(&sha256[..2])
        .join(&sha256[2..4])
        .join(sha256))
}

fn refresh_stored_bytes(conn: &Connection, quota: &InflightQuota) -> Result<(), rusqlite::Error> {
    let total: i64 =
        conn.query_row("SELECT COALESCE(SUM(size), 0) FROM blobs", [], |r| r.get(0))?;
    quota.set_stored(u64::try_from(total).unwrap_or(0));
    Ok(())
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
