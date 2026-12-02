//! Shared blob server state: config, storage, connection caps, rate limiters, and stats.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use nostr::event::EventId;
use nostr::key::PublicKey;
use tokio::sync::Semaphore;

use crate::config::Config;
use crate::store::{InflightQuota, Store, StoreError};

const HOUR: Duration = Duration::from_secs(3600);
const MINUTE: Duration = Duration::from_secs(60);
/// Hard cap on tracked per-key rate-limit entries so unlimited random keys cannot exhaust RAM.
const MAX_TRACKED_KEYS: usize = 65_536;

#[derive(Default)]
pub struct Stats {
    pub connections: AtomicU64,
    pub uploads_ok: AtomicU64,
    pub uploads_rejected: AtomicU64,
    pub downloads_ok: AtomicU64,
    pub deletes_ok: AtomicU64,
}

/// Sliding-window byte counter coalesced into 1-second buckets (bounded memory).
#[derive(Default)]
pub struct ByteWindow {
    buckets: VecDeque<(Instant, u64)>,
    total: u64,
}

impl ByteWindow {
    pub fn prune(&mut self, now: Instant, window: Duration) {
        while let Some(&(at, bytes)) = self.buckets.front() {
            if now.saturating_duration_since(at) >= window {
                self.buckets.pop_front();
                self.total = self.total.saturating_sub(bytes);
            } else {
                break;
            }
        }
    }

    pub fn try_consume(&mut self, now: Instant, window: Duration, limit: u64, bytes: u64) -> bool {
        if limit == 0 {
            return true;
        }
        self.prune(now, window);
        if self.total.saturating_add(bytes) > limit {
            return false;
        }
        self.total = self.total.saturating_add(bytes);
        if let Some((at, sum)) = self.buckets.back_mut()
            && now.saturating_duration_since(*at) < Duration::from_secs(1)
        {
            *sum = sum.saturating_add(bytes);
        } else {
            self.buckets.push_back((now, bytes));
        }
        true
    }

    pub fn would_fit(&mut self, now: Instant, window: Duration, limit: u64, bytes: u64) -> bool {
        if limit == 0 {
            return true;
        }
        self.prune(now, window);
        self.total.saturating_add(bytes) <= limit
    }
}

pub struct BlobServer {
    cfg: RwLock<Config>,
    store: Arc<Store>,
    conns: Arc<Semaphore>,
    key_uploads: Mutex<HashMap<PublicKey, VecDeque<Instant>>>,
    /// Spent `PUT /upload` BUD-11 token IDs (mapped to their expiration unix seconds) so a
    /// single PoW token cannot be replayed repeatedly against `PUT /upload`. Never mutated
    /// by `HEAD /upload` preflight.
    spent_upload_tokens: Mutex<HashMap<EventId, u64>>,
    server_upload_bytes: Mutex<ByteWindow>,
    pub stats: Stats,
}

impl BlobServer {
    pub fn open(cfg: Config) -> Result<Arc<Self>, StoreError> {
        cfg.validate().map_err(|e| {
            StoreError::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, e))
        })?;
        let max_conns = cfg.limits.max_connections;
        let store = Store::open(cfg.storage.dir.clone())?;
        Ok(Arc::new(Self {
            cfg: RwLock::new(cfg),
            store,
            conns: Arc::new(Semaphore::new(max_conns)),
            key_uploads: Mutex::new(HashMap::new()),
            spent_upload_tokens: Mutex::new(HashMap::new()),
            server_upload_bytes: Mutex::new(ByteWindow::default()),
            stats: Stats::default(),
        }))
    }

    pub fn config(&self) -> Config {
        self.cfg.read().expect("config lock").clone()
    }

    pub fn set_config(&self, cfg: Config) {
        *self.cfg.write().expect("config lock") = cfg;
    }

    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    pub fn quota(&self) -> &Arc<InflightQuota> {
        self.store.quota()
    }

    pub fn try_acquire_conn(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.conns.clone().try_acquire_owned().ok()
    }

    /// Check (without consuming) whether `pk` is within `uploads_per_key_per_hour`.
    pub fn key_upload_allowed(&self, pk: &PublicKey, limit: u32) -> bool {
        if limit == 0 {
            return true;
        }
        let now = Instant::now();
        let mut map = self.key_uploads.lock().expect("rate lock");
        let Some(q) = map.get_mut(pk) else {
            return true;
        };
        while q
            .front()
            .is_some_and(|&t| now.saturating_duration_since(t) >= HOUR)
        {
            q.pop_front();
        }
        q.len() < limit as usize
    }

    /// Consume one hourly upload slot for `pk`.
    pub fn take_key_upload(&self, pk: PublicKey, limit: u32) -> bool {
        if limit == 0 {
            return true;
        }
        let now = Instant::now();
        let mut map = self.key_uploads.lock().expect("rate lock");
        if map.len() >= MAX_TRACKED_KEYS && !map.contains_key(&pk) {
            map.retain(|_, q| {
                while q
                    .front()
                    .is_some_and(|&t| now.saturating_duration_since(t) >= HOUR)
                {
                    q.pop_front();
                }
                !q.is_empty()
            });
            if map.len() >= MAX_TRACKED_KEYS {
                // Evict oldest arbitrary entry to remain strictly bounded (INV-5).
                if let Some(k) = map.keys().next().copied() {
                    map.remove(&k);
                }
            }
        }
        let q = map.entry(pk).or_default();
        while q
            .front()
            .is_some_and(|&t| now.saturating_duration_since(t) >= HOUR)
        {
            q.pop_front();
        }
        if q.len() >= limit as usize {
            return false;
        }
        q.push_back(now);
        true
    }

    /// Check (without consuming) whether a `PUT /upload` token ID was already spent.
    pub fn upload_token_is_spent(&self, id: &EventId, now: u64) -> bool {
        let map = self.spent_upload_tokens.lock().expect("token lock");
        map.get(id).is_some_and(|&exp| exp > now)
    }

    /// Atomically mark a `PUT /upload` token ID spent until `expiration`. Returns `false` if
    /// already spent (replay). Bounded to `MAX_TRACKED_KEYS` entries (INV-5).
    pub fn consume_upload_token(&self, id: EventId, expiration: u64, now: u64) -> bool {
        let mut map = self.spent_upload_tokens.lock().expect("token lock");
        if map.get(&id).is_some_and(|&exp| exp > now) {
            return false;
        }
        if map.len() >= MAX_TRACKED_KEYS {
            map.retain(|_, &mut exp| exp > now);
            if map.len() >= MAX_TRACKED_KEYS
                && let Some(oldest) = map.iter().min_by_key(|(_, exp)| **exp).map(|(k, _)| *k)
            {
                map.remove(&oldest);
            }
        }
        map.insert(id, expiration);
        true
    }

    pub fn server_upload_bytes_fits(&self, bytes: u64, limit: u64) -> bool {
        let mut win = self.server_upload_bytes.lock().expect("byte rate lock");
        win.would_fit(Instant::now(), HOUR, limit, bytes)
    }

    pub fn take_server_upload_bytes(&self, bytes: u64, limit: u64) -> bool {
        let mut win = self.server_upload_bytes.lock().expect("byte rate lock");
        win.try_consume(Instant::now(), HOUR, limit, bytes)
    }

    pub fn conn_window() -> Duration {
        MINUTE
    }

    pub async fn purge(&self) -> Result<u64, StoreError> {
        let days = self.config().retention.days;
        self.store.purge_expired(days).await
    }
}
