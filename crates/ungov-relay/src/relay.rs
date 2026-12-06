//! Shared relay state and the event acceptance pipeline (guide 9.3, 9.7).

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, Hash, RandomState};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use nostr::event::{Event, EventId, Kind};
use nostr::filter::Filter;
use nostr::key::PublicKey;
use nostr::types::Timestamp;
use rusqlite::Connection;
use tokio::sync::{mpsc, oneshot};
use ungov_proto::policy::NEVER_BARE_KINDS;
use ungov_proto::pow;

use crate::config::Config;
use crate::live::LiveIndex;
use crate::store::{self, DbError, Inserted};

const SEEN_CAP: usize = 100_000;
/// Most raw event text one `REQ` returns (a client pages on with `until`).
pub const QUERY_BYTES: usize = 32 * 1024 * 1024;
/// `REQ` queries the relay runs at once; the rest wait.
const QUERIES: usize = 8;
/// Most event text a `REQ` reads from the store at a time while sending its answer.
pub const READ_BATCH_BYTES: usize = 1024 * 1024;

fn cfg_large_hour(cfg: &Config) -> f64 {
    cfg.rate.large_bytes_per_hour as f64
}
const REJECTED_CAP: usize = 100_000;
const AUTHORS_CAP: usize = 100_000;
const WRITE_BATCH: usize = 512;

/// Reply to an `EVENT` message: `["OK", id, accepted, message]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventReply {
    pub id: EventId,
    pub accepted: bool,
    pub message: String,
}

impl EventReply {
    fn ok(id: EventId, message: impl Into<String>) -> Self {
        Self {
            id,
            accepted: true,
            message: message.into(),
        }
    }
    fn reject(id: EventId, message: impl Into<String>) -> Self {
        Self {
            id,
            accepted: false,
            message: message.into(),
        }
    }
}

/// Token bucket. Parameters come from the live config on every call.
#[derive(Debug, Clone)]
pub struct Bucket {
    tokens: f64,
    last: Instant,
}

impl Bucket {
    pub fn full(burst: u32) -> Self {
        Self {
            tokens: f64::from(burst),
            last: Instant::now(),
        }
    }

    /// Take one token; `per_sec` is the refill rate.
    pub fn take(&mut self, per_sec: f64, burst: u32) -> bool {
        self.take_n(1.0, per_sec, f64::from(burst))
    }

    /// Take `n` tokens (bytes, for the byte limits) out of at most `cap`.
    pub fn take_n(&mut self, n: f64, per_sec: f64, cap: f64) -> bool {
        let now = Instant::now();
        let refill = now.duration_since(self.last).as_secs_f64() * per_sec;
        self.tokens = (self.tokens + refill).min(cap);
        self.last = now;
        if self.tokens >= n {
            self.tokens -= n;
            true
        } else {
            false
        }
    }

    /// Give back `n` tokens taken for something that did not happen.
    pub fn give(&mut self, n: f64, cap: f64) {
        self.tokens = (self.tokens + n).min(cap);
    }

    fn full_of(cap: f64) -> Self {
        Self {
            tokens: cap,
            last: Instant::now(),
        }
    }
}

/// Per-connection rate state.
#[derive(Debug, Clone)]
pub struct ConnLimits {
    pub events: Bucket,
    pub reqs: Bucket,
    /// Bytes of large-kind events.
    pub large: Bucket,
}

impl ConnLimits {
    pub fn new(cfg: &Config) -> Self {
        Self {
            events: Bucket::full(cfg.rate.events_burst),
            reqs: Bucket::full(cfg.rate.reqs_per_minute_per_connection),
            large: Bucket::full_of(cfg.rate.large_bytes_per_minute_per_connection as f64),
        }
    }
}

/// FIFO-evicting set with a fixed capacity.
struct BoundedSet<T> {
    set: HashSet<T>,
    order: VecDeque<T>,
    cap: usize,
}

impl<T: Hash + Eq + Clone> BoundedSet<T> {
    fn new(cap: usize) -> Self {
        Self {
            set: HashSet::new(),
            order: VecDeque::new(),
            cap,
        }
    }
    fn contains(&self, x: &T) -> bool {
        self.set.contains(x)
    }
    fn insert(&mut self, x: T) {
        if self.set.insert(x.clone()) {
            self.order.push_back(x);
            if self.order.len() > self.cap
                && let Some(old) = self.order.pop_front()
            {
                self.set.remove(&old);
            }
        }
    }
    fn remove(&mut self, x: &T) {
        self.set.remove(x);
    }
}

/// Aggregate counters only (guide 9.7: no per-connection logging).
#[derive(Debug, Default)]
pub struct Stats {
    pub events_received: AtomicU64,
    pub events_stored: AtomicU64,
    pub events_rejected: AtomicU64,
    pub reqs: AtomicU64,
    pub connections: AtomicUsize,
    /// Negentropy items held by open NIP-77 sessions, across all connections.
    pub negentropy_items: AtomicUsize,
}

/// Load behind the adaptive PoW minimum (`pow.adaptive`).
#[derive(Debug, Default)]
pub struct PowLoad {
    /// Bits added to every adapting kind's minimum now.
    pub extra: AtomicU8,
    /// Events of adapting kinds that reached the signature check in this window.
    window: AtomicU64,
    /// The same, for the last full window.
    pub last_window: AtomicU64,
    /// Quiet windows in a row.
    quiet: AtomicU32,
}

/// One window's step of the adaptive minimum: `(extra, quiet)` after a window that counted
/// `count` events. A busy window adds a bit (up to [`Config::pow_headroom`]); `cooldown_windows`
/// quiet ones in a row take one away. Off, it is 0.
pub fn pow_step(extra: u8, quiet: u32, count: u64, cfg: &Config) -> (u8, u32) {
    let a = &cfg.pow.adaptive;
    if !a.enabled {
        return (0, 0);
    }
    let top = cfg.pow_headroom();
    if count > a.raise_above {
        return (extra.saturating_add(1).min(top), 0);
    }
    // The operator may have lowered the ceiling since.
    let extra = extra.min(top);
    if count >= a.lower_below {
        return (extra, 0);
    }
    let quiet = quiet.saturating_add(1);
    if extra > 0 && quiet >= a.cooldown_windows.max(1) {
        (extra - 1, 0)
    } else {
        (extra, quiet)
    }
}

enum Job {
    Insert(Event, oneshot::Sender<Result<Inserted, String>>),
    Exec(Box<dyn FnOnce(&mut Connection) + Send>),
}

/// The one task that owns the write connection; consecutive inserts share a transaction.
fn writer_loop(mut conn: Connection, mut rx: mpsc::Receiver<Job>) {
    let mut pending: Option<Job> = None;
    loop {
        let job = match pending.take() {
            Some(j) => j,
            None => match rx.blocking_recv() {
                Some(j) => j,
                None => return,
            },
        };
        match job {
            Job::Exec(f) => f(&mut conn),
            Job::Insert(event, reply) => {
                let mut batch = vec![(event, reply)];
                while batch.len() < WRITE_BATCH {
                    match rx.try_recv() {
                        Ok(Job::Insert(e, r)) => batch.push((e, r)),
                        Ok(other) => {
                            pending = Some(other);
                            break;
                        }
                        Err(_) => break,
                    }
                }
                let result = (|| {
                    let tx = conn.transaction()?;
                    let out = batch
                        .iter()
                        .map(|(e, _)| store::insert(&tx, e))
                        .collect::<Result<Vec<_>, DbError>>()?;
                    tx.commit()?;
                    Ok::<_, DbError>(out)
                })();
                match result {
                    Ok(out) => {
                        for ((_, reply), r) in batch.into_iter().zip(out) {
                            let _ = reply.send(Ok(r));
                        }
                    }
                    Err(e) => {
                        for (_, reply) in batch {
                            let _ = reply.send(Err(e.to_string()));
                        }
                    }
                }
            }
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RelayError {
    #[error("database: {0}")]
    Db(#[from] DbError),
    #[error("relay is shutting down")]
    Closed,
}

pub struct Relay {
    cfg: RwLock<Arc<Config>>,
    db_path: PathBuf,
    writer: mpsc::Sender<Job>,
    readers: Mutex<Vec<Connection>>,
    /// Live subscriptions of every connection, indexed (guide 9.4: push after `EOSE`).
    pub live: LiveIndex,
    seen: Mutex<BoundedSet<EventId>>,
    /// Hashes of whole rejected events, not IDs: keying on the claimed ID would let
    /// anyone block a real event by first sending a forgery with the same ID.
    rejected: Mutex<BoundedSet<u64>>,
    reject_hasher: RandomState,
    authors: Mutex<HashMap<PublicKey, Bucket>>,
    banned: RwLock<HashSet<PublicKey>>,
    /// Bytes of large-kind events the relay may still store this hour.
    large: Mutex<Bucket>,
    /// `REQ` queries running at once ([`QUERIES`]).
    queries: tokio::sync::Semaphore,
    pub stats: Stats,
    pub pow_load: PowLoad,
}

impl Relay {
    /// Open the database at `cfg.storage.path` and start the writer thread.
    pub fn open(cfg: Config) -> Result<Arc<Self>, RelayError> {
        let db_path = cfg.storage.path.clone();
        let conn = store::open(&db_path)?;
        let banned = store::banned_keys(&conn)?.into_iter().collect();
        let (tx, rx) = mpsc::channel(4096);
        std::thread::Builder::new()
            .name("relay-writer".into())
            .spawn(move || writer_loop(conn, rx))
            .map_err(|_| RelayError::Closed)?;
        let large_hour = cfg_large_hour(&cfg);
        Ok(Arc::new(Self {
            cfg: RwLock::new(Arc::new(cfg)),
            db_path,
            writer: tx,
            readers: Mutex::new(Vec::new()),
            live: LiveIndex::new(),
            seen: Mutex::new(BoundedSet::new(SEEN_CAP)),
            rejected: Mutex::new(BoundedSet::new(REJECTED_CAP)),
            reject_hasher: RandomState::new(),
            authors: Mutex::new(HashMap::new()),
            banned: RwLock::new(banned),
            large: Mutex::new(Bucket::full_of(large_hour)),
            queries: tokio::sync::Semaphore::new(QUERIES),
            stats: Stats::default(),
            pow_load: PowLoad::default(),
        }))
    }

    pub fn config(&self) -> Arc<Config> {
        self.cfg.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Close the adaptive PoW window: count it and move the minimum (`pow.adaptive`).
    /// [`Relay::adapt_pow`] calls it every `window_secs`.
    pub fn pow_tick(&self) {
        let cfg = self.config();
        let load = &self.pow_load;
        let count = load.window.swap(0, Ordering::Relaxed);
        load.last_window.store(count, Ordering::Relaxed);
        let before = load.extra.load(Ordering::Relaxed);
        let (extra, quiet) = pow_step(before, load.quiet.load(Ordering::Relaxed), count, &cfg);
        load.extra.store(extra, Ordering::Relaxed);
        load.quiet.store(quiet, Ordering::Relaxed);
        if extra != before {
            tracing::info!(
                pow_extra_bits = extra,
                window_events = count,
                "adaptive PoW minimum changed"
            );
        }
    }

    /// Run [`Relay::pow_tick`] every `pow.adaptive.window_secs` (read again each time), forever.
    pub async fn adapt_pow(self: Arc<Self>) {
        loop {
            let secs = self.config().pow.adaptive.window_secs.max(1);
            tokio::time::sleep(Duration::from_secs(secs)).await;
            self.pow_tick();
        }
    }

    /// Jobs waiting for the writer thread.
    pub fn writer_queue(&self) -> usize {
        self.writer.max_capacity() - self.writer.capacity()
    }

    pub fn set_config(&self, cfg: Config) {
        *self.cfg.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(cfg);
    }

    /// Run `f` on a read-only connection from the pool, on a blocking thread.
    pub async fn read<R: Send + 'static>(
        self: &Arc<Self>,
        f: impl FnOnce(&Connection) -> Result<R, DbError> + Send + 'static,
    ) -> Result<R, RelayError> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            let pooled = this.readers.lock().unwrap_or_else(|e| e.into_inner()).pop();
            let conn = match pooled {
                Some(c) => c,
                None => store::open_read_only(&this.db_path)?,
            };
            let r = f(&conn);
            // shortcut: the pool grows to the peak number of concurrent readers; cap it if that hurts.
            this.readers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(conn);
            Ok(r?)
        })
        .await
        .map_err(|_| RelayError::Closed)?
    }

    /// Run `f` on the write connection, in order with inserts.
    pub async fn write<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Connection) -> Result<R, DbError> + Send + 'static,
    ) -> Result<R, RelayError> {
        let (tx, rx) = oneshot::channel();
        self.writer
            .send(Job::Exec(Box::new(move |c| {
                let _ = tx.send(f(c));
            })))
            .await
            .map_err(|_| RelayError::Closed)?;
        Ok(rx.await.map_err(|_| RelayError::Closed)??)
    }

    async fn insert(&self, event: Event) -> Result<Inserted, String> {
        let (tx, rx) = oneshot::channel();
        self.writer
            .send(Job::Insert(event, tx))
            .await
            .map_err(|_| "relay is shutting down".to_string())?;
        rx.await.map_err(|_| "relay is shutting down".to_string())?
    }

    /// `(id, size)` of the stored events matching `filters`, newest first, with limits clamped
    /// (guide 9.4) and the answer bounded by [`QUERY_BYTES`]. Only IDs: the caller reads the
    /// events in small batches ([`Self::events`]) as it sends them, so a reader that does not
    /// read holds at most one batch and its queue, not a whole answer.
    pub async fn query_refs(
        self: &Arc<Self>,
        mut filters: Vec<Filter>,
    ) -> Result<Vec<([u8; 32], usize)>, RelayError> {
        let cfg = self.config();
        for f in &mut filters {
            f.limit = Some(
                f.limit
                    .unwrap_or(cfg.limits.default_limit)
                    .min(cfg.limits.max_limit),
            );
        }
        let _permit = self
            .queries
            .acquire()
            .await
            .map_err(|_| RelayError::Closed)?;
        self.read(move |c| store::query_refs(c, &filters, Timestamp::now(), QUERY_BYTES))
            .await
    }

    /// The stored events with these IDs, in order (deleted ones skipped).
    pub async fn events(self: &Arc<Self>, ids: Vec<[u8; 32]>) -> Result<Vec<Event>, RelayError> {
        self.read(move |c| store::events_by_id(c, &ids, Timestamp::now()))
            .await
    }

    /// The acceptance pipeline of guide 9.3. `raw` is the event object as received.
    /// `(created_at, id)` of events matching `filter` for NIP-77, or `None` over the cap.
    pub async fn query_ids(
        self: &Arc<Self>,
        filter: Filter,
    ) -> Result<Option<Vec<store::IdItem>>, RelayError> {
        let cap = self.config().limits.max_negentropy_records;
        self.read(move |c| store::query_ids(c, &filter, Timestamp::now(), cap))
            .await
    }

    pub async fn handle_event(
        self: &Arc<Self>,
        text: &str,
        event: Event,
        limits: &mut ConnLimits,
    ) -> EventReply {
        self.stats.events_received.fetch_add(1, Ordering::Relaxed);
        let reply = self.accept(text, event, limits).await;
        if !reply.accepted {
            self.stats.events_rejected.fetch_add(1, Ordering::Relaxed);
        }
        reply
    }

    /// Steps 3–13. Steps 1–2 are done by [`crate::message::parse`]; `text` is the
    /// event object exactly as received.
    async fn accept(
        self: &Arc<Self>,
        text: &str,
        event: Event,
        limits: &mut ConnLimits,
    ) -> EventReply {
        let cfg = self.config();
        let id = event.id;
        let kind = event.kind.as_u16();

        // 3. Kind allowlist.
        if NEVER_BARE_KINDS.contains(&kind) || !cfg.policy.allowed_kinds.contains(&kind) {
            return EventReply::reject(id, format!("blocked: kind {kind} is not accepted here"));
        }
        // 4. Size, content and tag limits.
        if text.len() > cfg.max_event_bytes(kind) {
            return EventReply::reject(id, "invalid: event too large");
        }
        if cfg
            .max_content_bytes(kind)
            .is_some_and(|max| event.content.len() > max)
        {
            return EventReply::reject(id, "invalid: content too large");
        }
        if event.tags.len() > cfg.limits.max_event_tags {
            return EventReply::reject(id, "invalid: too many tags");
        }
        // 5. Not too far in the future. No lower bound.
        let now = Timestamp::now();
        if event.created_at.as_secs() > now.as_secs() + cfg.limits.created_at_future_secs {
            return EventReply::reject(id, "invalid: created_at is too far in the future");
        }
        // 6. NIP-40.
        if event.tags.expiration().is_some_and(|t| t <= now) {
            return EventReply::reject(id, "invalid: event has expired");
        }
        // 7. Already known.
        if self
            .seen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&id)
            || self
                .read(move |c| store::exists(c, &id))
                .await
                .unwrap_or(false)
        {
            return EventReply::ok(id, "duplicate: already have this event");
        }
        // 8. These exact bytes were rejected recently.
        let fingerprint = self.reject_hasher.hash_one(text);
        if self
            .rejected
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&fingerprint)
        {
            return EventReply::reject(id, "invalid: recently rejected");
        }
        let remember = |reply: EventReply| {
            self.rejected
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(fingerprint);
            reply
        };
        // 9. Proof of work, from the ID and from any committed target; the kind's minimum
        // rises under load (`pow.adaptive`) and relaxes for large content
        // (`pow::required_bits`, owner 2026-11-30).
        let extra = self.pow_load.extra.load(Ordering::Relaxed);
        let size = event.content.len();
        let min = pow::required_bits(cfg.min_pow_under_load(kind, extra), size);
        if !pow::meets(&event, min) {
            let reply = EventReply::reject(
                id,
                format!(
                    "pow: difficulty {} is less than {min}",
                    pow::difficulty(&id)
                ),
            );
            // Refused only for the load: the same bytes may pass once it falls, so they are
            // not remembered.
            if pow::meets(&event, pow::required_bits(cfg.min_pow(kind), size)) {
                return reply;
            }
            return remember(reply);
        }
        // Operator bans (guide 9.8).
        if self
            .banned
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&event.pubkey)
        {
            return EventReply::reject(id, "blocked: this key is banned on this relay");
        }
        // 10. Rate limits: connection, then author.
        if !limits.events.take(
            f64::from(cfg.rate.events_per_minute_per_connection) / 60.0,
            cfg.rate.events_burst,
        ) {
            return EventReply::reject(id, "rate-limited: too many events on this connection");
        }
        if !self.take_author(&event.pubkey, &cfg) {
            return EventReply::reject(id, "rate-limited: too many events from this key");
        }
        // Bytes of large kinds, per connection (PoW prices events, not bytes).
        let large = cfg.is_large(kind);
        let per_conn = cfg.rate.large_bytes_per_minute_per_connection as f64;
        if large
            && !limits
                .large
                .take_n(text.len() as f64, per_conn / 60.0, per_conn)
        {
            return EventReply::reject(id, "rate-limited: too many bytes on this connection");
        }
        // 11, 12. ID and signature.
        if !event.verify_id() {
            return remember(EventReply::reject(id, "invalid: bad event id"));
        }
        if !event.verify_signature() {
            return remember(EventReply::reject(id, "invalid: bad signature"));
        }
        // Load for the adaptive minimum: signed events only, so a claimed ID full of zeros
        // without work or signature counts for nothing.
        if cfg.pow_adapts(kind) {
            self.pow_load.window.fetch_add(1, Ordering::Relaxed);
        }
        // The relay-wide byte budget, charged only for verified events so forgeries cannot
        // drain it, and given back unless the event is stored (a replayed deleted event must
        // not drain it either).
        let per_hour = cfg_large_hour(&cfg);
        let charged = if large { text.len() as f64 } else { 0.0 };
        if large
            && !self.large.lock().unwrap_or_else(|e| e.into_inner()).take_n(
                charged,
                per_hour / 3600.0,
                per_hour,
            )
        {
            return EventReply::reject(
                id,
                "rate-limited: relay is taking no more large events now",
            );
        }
        // 13. Store (or only relay, for ephemeral kinds).
        let event = Arc::new(event);
        if event.kind.is_ephemeral() {
            self.live.publish(event, text.len());
            return EventReply::ok(id, "");
        }
        let inserted = self.insert((*event).clone()).await;
        if charged > 0.0 && !matches!(inserted, Ok(Inserted::Stored)) {
            self.large
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .give(charged, per_hour);
        }
        match inserted {
            Ok(Inserted::Stored) => {
                self.note_stored(&event);
                self.stats.events_stored.fetch_add(1, Ordering::Relaxed);
                self.live.publish(event, text.len());
                EventReply::ok(id, "")
            }
            Ok(Inserted::Duplicate) => EventReply::ok(id, "duplicate: already have this event"),
            Ok(Inserted::Superseded) => EventReply::ok(id, "duplicate: a newer version is stored"),
            // Remembered, so replaying a deleted event is refused at step 8, before another
            // signature check (its budget charge is given back above).
            Ok(Inserted::Deleted) => {
                remember(EventReply::reject(id, "blocked: deleted by its author"))
            }
            Err(e) => {
                tracing::warn!(error = %e, "insert failed");
                EventReply::reject(id, "error: could not store event")
            }
        }
    }

    fn note_stored(&self, event: &Event) {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        seen.insert(event.id);
        // Re-sends of events this deletion removed must reach the store and get `blocked:`.
        if event.kind == Kind::EventDeletion {
            for id in event.tags.event_ids() {
                seen.remove(&id);
            }
        }
    }

    fn take_author(&self, pubkey: &PublicKey, cfg: &Config) -> bool {
        let per_hour = cfg.rate.events_per_hour_per_key;
        let mut authors = self.authors.lock().unwrap_or_else(|e| e.into_inner());
        if authors.len() >= AUTHORS_CAP && !authors.contains_key(pubkey) {
            // shortcut: wholesale reset when full; an author that hit the cap gets a fresh bucket.
            authors.clear();
        }
        authors
            .entry(*pubkey)
            .or_insert_with(|| Bucket::full(per_hour))
            .take(f64::from(per_hour) / 3600.0, per_hour)
    }

    pub async fn ban_key(&self, pubkey: PublicKey, note: String) -> Result<(), RelayError> {
        self.write(move |c| store::ban_key(c, &pubkey, &note))
            .await?;
        self.banned
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(pubkey);
        Ok(())
    }

    pub async fn unban_key(&self, pubkey: PublicKey) -> Result<bool, RelayError> {
        let r = self.write(move |c| store::unban_key(c, &pubkey)).await?;
        self.banned
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&pubkey);
        Ok(r)
    }

    pub async fn delete_event(&self, id: EventId) -> Result<bool, RelayError> {
        self.seen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id);
        self.write(move |c| store::delete_event(c, &id)).await
    }

    /// Store an operator-supplied event: signature checked, limits and PoW skipped.
    pub async fn import(&self, event: Event) -> Result<Inserted, String> {
        event.verify().map_err(|e| format!("invalid: {e}"))?;
        if event.kind.is_ephemeral() {
            return Err("invalid: ephemeral event".into());
        }
        self.insert(event).await
    }

    /// Delete expired events and events past retention (guide 9.7).
    pub async fn purge(&self) -> Result<usize, RelayError> {
        let (default_secs, kinds) = self.config().retention_secs();
        self.write(move |c| store::purge(c, Timestamp::now(), default_secs, &kinds))
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_allows_burst_then_refuses() {
        let mut b = Bucket::full(3);
        assert!((0..3).all(|_| b.take(0.0, 3)));
        assert!(!b.take(0.0, 3));
        b.last -= std::time::Duration::from_secs(2);
        assert!(b.take(1.0, 3));
    }

    #[test]
    fn pow_step_rises_when_busy_and_falls_after_quiet_windows() {
        let mut cfg = Config::default();
        let a = cfg.pow.adaptive.clone();
        // Busy: one bit per window, up to 24 - 16.
        let mut st = (0, 0);
        for _ in 0..20 {
            st = pow_step(st.0, st.1, a.raise_above + 1, &cfg);
        }
        assert_eq!(st, (8, 0));
        // Between the thresholds: holds, and the quiet count resets.
        assert_eq!(pow_step(8, 2, a.lower_below, &cfg), (8, 0));
        // Quiet: one bit down per `cooldown_windows`.
        let mut st = (8, 0);
        for _ in 0..a.cooldown_windows {
            st = pow_step(st.0, st.1, 0, &cfg);
        }
        assert_eq!(st, (7, 0));
        // At zero it stays at zero.
        assert_eq!(pow_step(0, 5, 0, &cfg).0, 0);
        // A lowered ceiling takes effect at the next step.
        cfg.pow.adaptive.max_bits = 18;
        assert_eq!(pow_step(8, 0, a.lower_below, &cfg), (2, 0));
        // Off: nothing added.
        cfg.pow.adaptive.enabled = false;
        assert_eq!(pow_step(8, 0, a.raise_above + 1, &cfg), (0, 0));
    }

    #[test]
    fn adapting_kinds_and_ceiling() {
        let cfg = Config::default();
        assert_eq!(cfg.min_pow_under_load(1, 3), 19);
        assert_eq!(cfg.min_pow_under_load(1, 30), 24);
        // Gift wraps and the unminable kind 445 never rise.
        assert_eq!(cfg.min_pow_under_load(1059, 4), 20);
        assert_eq!(cfg.min_pow_under_load(445, 4), 0);
        assert_eq!(cfg.default_min_pow_under_load(2), 18);
        let mut hi = Config::default();
        hi.pow.kind.insert(0, 26);
        // Never below the configured minimum, even past the ceiling.
        assert_eq!(hi.min_pow_under_load(0, 4), 26);
    }

    #[test]
    fn bounded_set_evicts_oldest() {
        let mut s = BoundedSet::new(2);
        s.insert(1);
        s.insert(2);
        s.insert(3);
        assert!(!s.contains(&1) && s.contains(&2) && s.contains(&3));
    }
}
