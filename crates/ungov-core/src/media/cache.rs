//! Per-identity encrypted SQLCipher media cache (`<data_dir>/media/<identity_id>.db`)
//! (`docs/MEDIA_DESIGN.md` §8.1, INV-5, INV-6, INV-8).
//!
//! Every cached blob lives inside its owner identity's SQLCipher database, keyed by a
//! domain-separated HKDF sub-key from the vault data key (`MEDIA_DB_LABEL` -> `identity_id`).
//! Cache entries are strictly scoped by `(scope_kind, scope_id, content_hash)` so public cache
//! hits can never bypass group/DM AEAD verification or leak across identities.

use std::collections::HashMap;
use std::fmt;
use std::fs::{DirBuilder, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use hkdf::Hkdf;
use rusqlite::{Connection, OptionalExtension, params};
use secrecy::{ExposeSecret, SecretBox};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::Error;

/// Default per-identity encrypted media cache budget (256 MiB).
pub const DEFAULT_CACHE_MAX_MB: u32 = 256;
/// Minimum configurable per-identity cache budget (16 MiB).
pub const MIN_CACHE_MAX_MB: u32 = 16;
/// Maximum configurable per-identity cache budget (4096 MiB).
pub const MAX_CACHE_MAX_MB: u32 = 4096;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS media_cache (
  scope_kind TEXT NOT NULL,
  scope_id TEXT NOT NULL,
  content_hash TEXT NOT NULL,
  plaintext_sha256 TEXT NOT NULL,
  mime TEXT NOT NULL,
  size INTEGER NOT NULL,
  width INTEGER NOT NULL,
  height INTEGER NOT NULL,
  bytes BLOB NOT NULL,
  last_used INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (scope_kind, scope_id, content_hash)
);
CREATE INDEX IF NOT EXISTS media_cache_lru ON media_cache (last_used, created_at);
";

/// Strictly scoped cache key preventing cross-scope verification bypasses and probing (INV-5/6).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CacheScope {
    /// Public posts, inline attachments, and profile avatars/banners.
    Public { sha256: String },
    /// Marmot encrypted group chat attachment (keyed by group + ciphertext hash).
    Group {
        group_id_hex: String,
        ciphertext_sha256: String,
    },
    /// Marmot encrypted group avatar (keyed by group + ciphertext image hash).
    GroupAvatar {
        group_id_hex: String,
        image_hash: String,
    },
    /// NIP-17 encrypted DM attachment (keyed by DM rumor id + ciphertext hash).
    Dm {
        dm_id_hex: String,
        ciphertext_sha256: String,
    },
}

impl CacheScope {
    pub fn parts(&self) -> (&'static str, &str, &str) {
        match self {
            Self::Public { sha256 } => ("public", "", sha256.as_str()),
            Self::Group {
                group_id_hex,
                ciphertext_sha256,
            } => ("group", group_id_hex.as_str(), ciphertext_sha256.as_str()),
            Self::GroupAvatar {
                group_id_hex,
                image_hash,
            } => ("group_avatar", group_id_hex.as_str(), image_hash.as_str()),
            Self::Dm {
                dm_id_hex,
                ciphertext_sha256,
            } => ("dm", dm_id_hex.as_str(), ciphertext_sha256.as_str()),
        }
    }
}

/// Metadata of a cached blob (without loading the image payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedBlobMeta {
    pub scope: CacheScope,
    pub plaintext_sha256: String,
    pub mime: String,
    pub size: u64,
    pub width: u32,
    pub height: u32,
}

/// A verified image entry read from `<data_dir>/media/<identity_id>.db`.
#[derive(Clone, PartialEq, Eq)]
pub struct CachedBlob {
    pub meta: CachedBlobMeta,
    pub bytes: Vec<u8>,
}

impl fmt::Debug for CachedBlob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedBlob")
            .field("meta", &self.meta)
            .field("len", &self.bytes.len())
            .finish()
    }
}

/// Entry to store in the encrypted cache.
pub struct NewCacheEntry {
    pub scope: CacheScope,
    pub plaintext_sha256: String,
    pub mime: String,
    pub width: u32,
    pub height: u32,
    pub bytes: Vec<u8>,
}

/// Cache usage counters for one identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MediaCacheStats {
    pub count: u64,
    pub total_bytes: u64,
}

/// Open per-identity SQLCipher media caches of an unlocked vault (opened lazily on first use).
pub struct MediaCache {
    dir: PathBuf,
    /// Domain-separated `MEDIA_DB_LABEL` sub-key from the vault.
    root: SecretBox<[u8; 32]>,
    dbs: HashMap<i64, Connection>,
}

impl MediaCache {
    pub fn new(dir: PathBuf, root: SecretBox<[u8; 32]>) -> Self {
        Self {
            dir,
            root,
            dbs: HashMap::new(),
        }
    }

    fn path(&self, identity: i64) -> PathBuf {
        self.dir.join(format!("{identity}.db"))
    }

    fn key(&self, identity: i64) -> Zeroizing<[u8; 32]> {
        let hk = Hkdf::<Sha256>::new(None, self.root.expose_secret());
        let mut okm = Zeroizing::new([0u8; 32]);
        hk.expand(&identity.to_le_bytes(), okm.as_mut())
            .expect("32 bytes is a valid HKDF-SHA256 length");
        okm
    }

    fn open_db(&mut self, identity: i64) -> Result<&mut Connection, Error> {
        if !self.dbs.contains_key(&identity) {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&self.dir)?;
            let path = self.path(identity);
            OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(false)
                .mode(0o600)
                .open(&path)?;

            let conn = Connection::open(&path)?;
            let cipher: Option<String> = conn
                .query_row("PRAGMA cipher_version", [], |r| r.get(0))
                .optional()?;
            if cipher.is_none_or(|v| v.is_empty()) {
                return Err(Error::NoEncryption);
            }
            conn.execute_batch("PRAGMA cipher_memory_security = ON;")?;

            let key = self.key(identity);
            let mut pragma = Zeroizing::new(String::with_capacity(128));
            let cap = pragma.capacity();
            pragma.push_str("PRAGMA key = \"x'");
            crate::vault::hex_into(&mut pragma, &key[..]);
            pragma.push_str("'\";");
            debug_assert_eq!(
                pragma.capacity(),
                cap,
                "the key string must never reallocate"
            );
            conn.execute_batch(&pragma)
                .map_err(|_| Error::BadDatabase)?;
            conn.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(()))
                .map_err(|_| Error::BadDatabase)?;

            // Set auto_vacuum=INCREMENTAL before table creation so fresh DBs enable it.
            conn.execute_batch(
                "PRAGMA auto_vacuum = INCREMENTAL;
                 PRAGMA journal_mode = WAL;
                 PRAGMA synchronous = FULL;
                 PRAGMA trusted_schema = OFF;
                 PRAGMA temp_store = MEMORY;
                 PRAGMA secure_delete = ON;",
            )?;
            conn.execute_batch(SCHEMA)?;
            self.dbs.insert(identity, conn);
        }
        Ok(self.dbs.get_mut(&identity).expect("inserted above"))
    }

    /// Look up a cached blob and refresh its `last_used` timestamp.
    pub fn get(
        &mut self,
        identity: i64,
        scope: &CacheScope,
        now: u64,
    ) -> Result<Option<CachedBlob>, Error> {
        let path = self.path(identity);
        if !self.dbs.contains_key(&identity) && !path.exists() {
            return Ok(None);
        }
        let conn = self.open_db(identity)?;
        let (kind, scope_id, hash) = scope.parts();
        let row: Option<(String, String, i64, i64, i64, Vec<u8>)> = conn
            .prepare_cached(
                "SELECT plaintext_sha256, mime, size, width, height, bytes
                   FROM media_cache
                  WHERE scope_kind = ?1 AND scope_id = ?2 AND content_hash = ?3",
            )?
            .query_row(params![kind, scope_id, hash], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            })
            .optional()?;
        let Some((plaintext_sha256, mime, size, width, height, bytes)) = row else {
            return Ok(None);
        };
        conn.prepare_cached(
            "UPDATE media_cache SET last_used = ?1
              WHERE scope_kind = ?2 AND scope_id = ?3 AND content_hash = ?4",
        )?
        .execute(params![now as i64, kind, scope_id, hash])?;
        Ok(Some(CachedBlob {
            meta: CachedBlobMeta {
                scope: scope.clone(),
                plaintext_sha256,
                mime,
                size: size.max(0) as u64,
                width: width.max(0) as u32,
                height: height.max(0) as u32,
            },
            bytes,
        }))
    }

    /// Check whether a blob is cached and return its metadata without reading `bytes`.
    pub fn get_meta(
        &mut self,
        identity: i64,
        scope: &CacheScope,
    ) -> Result<Option<CachedBlobMeta>, Error> {
        let path = self.path(identity);
        if !self.dbs.contains_key(&identity) && !path.exists() {
            return Ok(None);
        }
        let conn = self.open_db(identity)?;
        let (kind, scope_id, hash) = scope.parts();
        let row: Option<(String, String, i64, i64, i64)> = conn
            .prepare_cached(
                "SELECT plaintext_sha256, mime, size, width, height
                   FROM media_cache
                  WHERE scope_kind = ?1 AND scope_id = ?2 AND content_hash = ?3",
            )?
            .query_row(params![kind, scope_id, hash], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })
            .optional()?;
        Ok(row.map(
            |(plaintext_sha256, mime, size, width, height)| CachedBlobMeta {
                scope: scope.clone(),
                plaintext_sha256,
                mime,
                size: size.max(0) as u64,
                width: width.max(0) as u32,
                height: height.max(0) as u32,
            },
        ))
    }

    /// Insert or replace a verified blob and enforce `max_bytes` via LRU eviction.
    pub fn put(
        &mut self,
        identity: i64,
        entry: NewCacheEntry,
        max_bytes: u64,
        now: u64,
    ) -> Result<(), Error> {
        let conn = self.open_db(identity)?;
        let (kind, scope_id, hash) = entry.scope.parts();
        let size = entry.bytes.len() as i64;
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO media_cache
               (scope_kind, scope_id, content_hash, plaintext_sha256, mime, size, width, height, bytes, last_used, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)",
            params![
                kind,
                scope_id,
                hash,
                entry.plaintext_sha256,
                entry.mime,
                size,
                i64::from(entry.width),
                i64::from(entry.height),
                entry.bytes,
                now as i64
            ],
        )?;
        let evicted = enforce_budget_tx(&tx, max_bytes, Some((kind, scope_id, hash)))?;
        tx.commit()?;
        if evicted > 0 {
            conn.execute_batch("PRAGMA incremental_vacuum;")?;
        }
        Ok(())
    }

    /// Delete one cached entry for `identity`.
    pub fn delete_one(&mut self, identity: i64, scope: &CacheScope) -> Result<bool, Error> {
        let path = self.path(identity);
        if !self.dbs.contains_key(&identity) && !path.exists() {
            return Ok(false);
        }
        let conn = self.open_db(identity)?;
        let (kind, scope_id, hash) = scope.parts();
        let n = conn.execute(
            "DELETE FROM media_cache
              WHERE scope_kind = ?1 AND scope_id = ?2 AND content_hash = ?3",
            params![kind, scope_id, hash],
        )?;
        if n > 0 {
            vacuum_and_checkpoint(conn)?;
        }
        Ok(n > 0)
    }

    /// Delete all entries matching any of `scope_kinds` and `scope_id` (e.g. group purge).
    pub fn delete_scope_prefix(
        &mut self,
        identity: i64,
        scope_kinds: &[&str],
        scope_id: &str,
    ) -> Result<usize, Error> {
        if scope_kinds.is_empty() {
            return Ok(0);
        }
        let path = self.path(identity);
        if !self.dbs.contains_key(&identity) && !path.exists() {
            return Ok(0);
        }
        let conn = self.open_db(identity)?;
        let tx = conn.transaction()?;
        let mut total = 0usize;
        for &kind in scope_kinds {
            total += tx.execute(
                "DELETE FROM media_cache WHERE scope_kind = ?1 AND scope_id = ?2",
                params![kind, scope_id],
            )?;
        }
        tx.commit()?;
        if total > 0 {
            vacuum_and_checkpoint(conn)?;
        }
        Ok(total)
    }

    /// Clear all cached blobs for `identity` and truncate the WAL.
    pub fn clear(&mut self, identity: i64) -> Result<usize, Error> {
        let path = self.path(identity);
        if !self.dbs.contains_key(&identity) && !path.exists() {
            return Ok(0);
        }
        let conn = self.open_db(identity)?;
        let n = conn.execute("DELETE FROM media_cache", [])?;
        if n > 0 {
            vacuum_and_checkpoint(conn)?;
        }
        Ok(n)
    }

    /// Retention pruning for `identity`: evict entries older than `cutoff` and enforce `max_bytes`.
    pub fn prune(&mut self, identity: i64, cutoff: u64, max_bytes: u64) -> Result<usize, Error> {
        let path = self.path(identity);
        if !self.dbs.contains_key(&identity) && !path.exists() {
            return Ok(0);
        }
        let conn = self.open_db(identity)?;
        let tx = conn.transaction()?;
        let mut removed = tx.execute(
            "DELETE FROM media_cache WHERE created_at < ?1",
            [cutoff as i64],
        )?;
        removed += enforce_budget_tx(&tx, max_bytes, None)?;
        tx.commit()?;
        if removed > 0 {
            vacuum_and_checkpoint(conn)?;
        }
        Ok(removed)
    }

    /// Current entry count and total cached bytes for `identity`.
    pub fn stats(&mut self, identity: i64) -> Result<MediaCacheStats, Error> {
        let path = self.path(identity);
        if !self.dbs.contains_key(&identity) && !path.exists() {
            return Ok(MediaCacheStats::default());
        }
        let conn = self.open_db(identity)?;
        let (count, total_bytes): (i64, i64) = conn.query_row(
            "SELECT count(*), coalesce(sum(size), 0) FROM media_cache",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok(MediaCacheStats {
            count: count.max(0) as u64,
            total_bytes: total_bytes.max(0) as u64,
        })
    }

    /// Close and delete an identity's media cache database (`identity.delete`, INV-8).
    pub fn remove(&mut self, identity: i64) -> Result<(), Error> {
        self.dbs.remove(&identity);
        let path = self.path(identity);
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let mut p = path.clone().into_os_string();
            p.push(suffix);
            remove_if_exists(Path::new(&p))?;
        }
        Ok(())
    }

    /// Delete media caches belonging to identities that no longer exist (called at unlock,
    /// mirroring `groups::Mls::sweep`).
    pub fn sweep(&mut self, keep: &[i64]) -> Result<(), Error> {
        let entries = match std::fs::read_dir(&self.dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            entries => entries?,
        };
        for entry in entries {
            let name = entry?.file_name();
            let id = name
                .to_str()
                .and_then(|n| n.split('.').next()?.parse::<i64>().ok());
            if let Some(id) = id.filter(|id| !keep.contains(id)) {
                self.remove(id)?;
            }
        }
        Ok(())
    }
}

fn enforce_budget_tx(
    tx: &rusqlite::Transaction<'_>,
    max_bytes: u64,
    keep: Option<(&str, &str, &str)>,
) -> Result<usize, Error> {
    let mut total: u64 =
        tx.query_row("SELECT coalesce(sum(size), 0) FROM media_cache", [], |r| {
            Ok(r.get::<_, i64>(0)?.max(0) as u64)
        })?;
    if total <= max_bytes {
        return Ok(0);
    }
    let victims: Vec<(String, String, String, u64)> = {
        let mut stmt = tx.prepare(
            "SELECT scope_kind, scope_id, content_hash, size
               FROM media_cache
              ORDER BY last_used ASC, created_at ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?.max(0) as u64,
            ))
        })?;
        rows.collect::<Result<Vec<_>, _>>()?
    };
    let mut evicted = 0usize;
    let mut del = tx.prepare(
        "DELETE FROM media_cache WHERE scope_kind = ?1 AND scope_id = ?2 AND content_hash = ?3",
    )?;
    for (k, sid, h, sz) in victims {
        if total <= max_bytes {
            break;
        }
        if keep.is_some_and(|(kk, ks, kh)| kk == k && ks == sid && kh == h) {
            continue;
        }
        del.execute(params![k, sid, h])?;
        total = total.saturating_sub(sz);
        evicted += 1;
    }
    Ok(evicted)
}

fn vacuum_and_checkpoint(conn: &Connection) -> Result<(), Error> {
    conn.execute_batch("PRAGMA incremental_vacuum;")?;
    let _ = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
    Ok(())
}

fn remove_if_exists(path: &Path) -> Result<(), Error> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(byte: u8) -> SecretBox<[u8; 32]> {
        SecretBox::new(Box::new([byte; 32]))
    }

    fn entry(scope: CacheScope, payload: &[u8]) -> NewCacheEntry {
        NewCacheEntry {
            scope,
            plaintext_sha256: "a".repeat(64),
            mime: "image/png".to_owned(),
            width: 10,
            height: 10,
            bytes: payload.to_vec(),
        }
    }

    #[test]
    fn cache_is_encrypted_at_rest_and_rejects_wrong_key() {
        let dir = tempfile::tempdir().unwrap();
        let media_dir = dir.path().join("media");
        let sentinel = b"\x89PNG\r\n\x1a\nPLAINTEXT_MEDIA_SECRET_MARKER_1234567890";
        let scope = CacheScope::Public {
            sha256: "b".repeat(64),
        };
        {
            let mut cache = MediaCache::new(media_dir.clone(), root(7));
            cache
                .put(1, entry(scope.clone(), sentinel), 10 * 1024 * 1024, 100)
                .unwrap();
            let got = cache.get(1, &scope, 101).unwrap().unwrap();
            assert_eq!(got.bytes, sentinel);
        }

        // Scan every file in media/ for plaintext bytes (INV-8).
        for entry in std::fs::read_dir(&media_dir).unwrap() {
            let bytes = std::fs::read(entry.unwrap().path()).unwrap();
            assert!(
                !bytes
                    .windows(b"PLAINTEXT_MEDIA_SECRET_MARKER".len())
                    .any(|w| w == b"PLAINTEXT_MEDIA_SECRET_MARKER"),
                "plaintext image bytes found on disk!"
            );
        }

        // Opening with a different vault sub-key fails cleanly.
        let mut wrong = MediaCache::new(media_dir, root(8));
        assert!(matches!(wrong.get(1, &scope, 102), Err(Error::BadDatabase)));
    }

    #[test]
    fn cache_scopes_and_identities_are_strictly_isolated() {
        let dir = tempfile::tempdir().unwrap();
        let mut cache = MediaCache::new(dir.path().join("media"), root(3));
        let h = "c".repeat(64);
        let pub_scope = CacheScope::Public { sha256: h.clone() };
        let grp_scope = CacheScope::Group {
            group_id_hex: "0102".to_owned(),
            ciphertext_sha256: h.clone(),
        };
        let dm_scope = CacheScope::Dm {
            dm_id_hex: "deadbeef".to_owned(),
            ciphertext_sha256: h,
        };

        cache
            .put(
                1,
                entry(pub_scope.clone(), b"public-bytes"),
                1024 * 1024,
                10,
            )
            .unwrap();

        // Public hit must never satisfy group or DM scopes, nor another identity (INV-5, INV-6).
        assert!(cache.get(1, &grp_scope, 11).unwrap().is_none());
        assert!(cache.get(1, &dm_scope, 11).unwrap().is_none());
        assert!(cache.get(2, &pub_scope, 11).unwrap().is_none());

        cache
            .put(1, entry(grp_scope.clone(), b"group-bytes"), 1024 * 1024, 12)
            .unwrap();
        assert_eq!(
            cache.get(1, &pub_scope, 13).unwrap().unwrap().bytes,
            b"public-bytes"
        );
        assert_eq!(
            cache.get(1, &grp_scope, 13).unwrap().unwrap().bytes,
            b"group-bytes"
        );

        // Group prefix purge removes group rows while leaving public cache intact.
        assert_eq!(
            cache
                .delete_scope_prefix(1, &["group", "group_avatar"], "0102")
                .unwrap(),
            1
        );
        assert!(cache.get(1, &grp_scope, 14).unwrap().is_none());
        assert!(cache.get(1, &pub_scope, 14).unwrap().is_some());
    }

    #[test]
    fn lru_eviction_pruning_remove_and_sweep_work() {
        let dir = tempfile::tempdir().unwrap();
        let media_dir = dir.path().join("media");
        let mut cache = MediaCache::new(media_dir.clone(), root(9));
        let s1 = CacheScope::Public {
            sha256: "1".repeat(64),
        };
        let s2 = CacheScope::Public {
            sha256: "2".repeat(64),
        };
        let s3 = CacheScope::Public {
            sha256: "3".repeat(64),
        };

        // Budget = 25 bytes; each entry is 10 bytes.
        cache
            .put(1, entry(s1.clone(), &[1u8; 10]), 25, 100)
            .unwrap();
        cache
            .put(1, entry(s2.clone(), &[2u8; 10]), 25, 101)
            .unwrap();
        // Touch s1 so s2 becomes the LRU victim.
        assert!(cache.get(1, &s1, 105).unwrap().is_some());
        cache
            .put(1, entry(s3.clone(), &[3u8; 10]), 25, 106)
            .unwrap();

        assert!(cache.get_meta(1, &s2).unwrap().is_none(), "s2 evicted");
        assert!(cache.get_meta(1, &s1).unwrap().is_some(), "s1 kept");
        assert!(cache.get_meta(1, &s3).unwrap().is_some(), "s3 kept");
        assert_eq!(cache.stats(1).unwrap().total_bytes, 20);

        // Prune drops entries created before cutoff=105 (drops s1 created at 100, keeps s3 at 106).
        assert_eq!(cache.prune(1, 105, 25).unwrap(), 1);
        assert!(cache.get_meta(1, &s1).unwrap().is_none());
        assert!(cache.get_meta(1, &s3).unwrap().is_some());

        // Identity 2 file created, then swept when not in keep list.
        cache
            .put(2, entry(s1.clone(), &[9u8; 10]), 25, 200)
            .unwrap();
        assert!(media_dir.join("2.db").exists());
        cache.sweep(&[1]).unwrap();
        assert!(!media_dir.join("2.db").exists());
        assert!(media_dir.join("1.db").exists());

        cache.remove(1).unwrap();
        assert!(!media_dir.join("1.db").exists());
    }
}
