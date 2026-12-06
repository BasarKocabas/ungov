//! The sync engine: per (identity, relay) an Identity task (publishes the outbox), an inbox
//! task on inbox relays (authenticates and reads the identity's gift wraps, same Identity key)
//! and a Feed task (reads; never publishes, never authenticates); and one Oneshot sender for
//! repair and DM wraps, a fresh connection and key per event (guide 10.5, section 7).

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nostr::event::{Event, EventId, Kind};
use nostr::filter::{Filter, SingleLetterTag};
use nostr::key::{Keys, PublicKey};
use std::collections::{BTreeSet, HashMap, HashSet};

use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;

use tokio::sync::{oneshot, watch};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::sleep;
use ungov_proto::OnionUrl;
use ungov_proto::media::{KIND_BLOSSOM_SERVERS, KIND_PICTURE};
use ungov_proto::policy::Preset;
use ungov_transport::Transport;

use crate::Error;
use crate::community::{KIND_COMMENT, KIND_COMMUNITY_APPROVAL, KIND_COMMUNITY_DEF, KIND_REPORT};
use crate::groups::KIND_GROUP_EVENT;
use crate::ingest;
use crate::store::{OutboxRow, RelayRow, Store};
use crate::sync::conn::{ConnError, RelayConn};
use crate::sync::fetch;
use crate::sync::isolation::{Class, Isolation};
use crate::sync::outbox::{os_rng, remine, uniform_ms};

#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub preset: Preset,
    /// How often a Feed connection reconciles again while it stays open.
    pub resync: Duration,
    /// How often the outbox workers look for due rows.
    pub poll: Duration,
    /// PoW a gift wrap from an inbox relay needs before we open or record it (P-10); set
    /// from [`crate::Policy::wrap_pow_bits`] by `Core::start_sync`.
    pub wrap_pow_bits: u8,
    /// Retention: followed authors' events older than this many days are not fetched again
    /// once pruned. `None`: no limit.
    pub retention_days: Option<u32>,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            preset: Preset::default(),
            resync: Duration::from_secs(600),
            poll: Duration::from_secs(1),
            wrap_pow_bits: crate::dm::WRAP_POW,
            retention_days: None,
        }
    }
}

/// Most PoW bits a relay may ask for in a `pow:` refusal before we give up on it
/// (2^24 hashes: seconds, not minutes).
const MAX_REMINE_BITS: u8 = 24;
/// Re-mining attempts per outbox row.
const MAX_REMINES: u32 = 2;
/// Times repair offers one event to one relay that keeps accepting and dropping it.
const MAX_OFFERS: u32 = 3;
/// Most Oneshot sends in flight at once.
const ONESHOT_PARALLEL: usize = 8;
/// Connection attempts per Oneshot row before it is marked failed.
const ONESHOT_ATTEMPTS: u32 = 5;
/// IDs per `REQ` when fetching what negentropy says we lack (the relay's `max_limit`).
const FETCH_BATCH: usize = 500;
/// Newest own notes and community posts whose replies and reactions are followed.
const OWN_NOTES: usize = 1_000;
/// Most tracked communities reconciled on a Feed connection (bounded filter tag size).
const MAX_SYNC_COMMUNITIES: usize = 50;
/// Most trusted moderator pubkeys named in one Feed filter across all tracked communities.
const MAX_SYNC_MODS: usize = 500;
/// Most recent stored community posts/replies whose votes are followed on a Feed connection.
pub(crate) const COMMUNITY_VOTE_TARGETS: usize = 500;

pub type SharedStore = Arc<Mutex<Store>>;

pub fn lock(store: &Mutex<Store>) -> MutexGuard<'_, Store> {
    // A panic inside a transaction rolled it back; the store itself is still consistent.
    store.lock().unwrap_or_else(|e| e.into_inner())
}

/// Seconds before "now" that live subscriptions start: twice the coarsest rounding.
const LIVE_OVERLAP: u64 = 600;

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// 2 s doubling to 5 min.
fn backoff(failures: u32) -> Duration {
    Duration::from_secs((2u64 << failures.min(8)).min(300))
}

/// Inbox reconnect backoff cap (Phase 8 §10): 90 s with jitter so a transient Arti onion-circuit
/// failure does not stall DM or group-invite delivery for 10 minutes.
const INBOX_BACKOFF_CAP_MS: u64 = 90_000;

/// Exponential backoff starting at 2 s, capped at 90 s, with uniform `[75%, 100%]` jitter.
fn inbox_backoff_with(failures: u32, rng: &mut impl FnMut() -> u64) -> Duration {
    let base_ms = (2_000u64 << failures.min(6)).min(INBOX_BACKOFF_CAP_MS);
    let spread = base_ms / 4;
    let jitter = if spread > 0 { rng() % (spread + 1) } else { 0 };
    Duration::from_millis(base_ms - spread + jitter)
}

type GroupSessionHandle = (AbortHandle, watch::Sender<Vec<[u8; 32]>>);

pub struct Engine {
    tasks: JoinSet<()>,
    /// Running tasks per (identity, relay, read, write, inbox), so [`Engine::sync`] touches
    /// only what changed.
    running: HashMap<(i64, i64, bool, bool, bool), Vec<AbortHandle>>,
    /// Groups sessions per (identity, relay): one for each relay of the identity's groups.
    /// Updating the `h` tags notifies the live session via `watch` to re-subscribe in place
    /// instead of tearing down and rebuilding its Tor onion circuit (Phase 8 §10).
    groups: HashMap<(i64, i64), GroupSessionHandle>,
    ctx: Arc<Ctx>,
}

struct Ctx {
    store: SharedStore,
    transport: Arc<dyn Transport>,
    iso: Isolation,
    cfg: EngineConfig,
    /// Per (identity, relay): bumped to make that Feed session recompute its filters. Never
    /// shared, so one change does not move unrelated connections in step (INV-6).
    wakes: Mutex<HashMap<(i64, i64), watch::Sender<u64>>>,
    /// Per (identity, inbox relay): why the inbox can't be read right now (a refused login,
    /// an unreachable relay). The current connection's state, so memory only.
    inbox_errors: Mutex<HashMap<(i64, i64), String>>,
}

/// Longest inbox error kept; the relay writes the reason.
const INBOX_ERROR_CHARS: usize = 120;

impl Ctx {
    fn inbox_state(&self, identity: i64, relay: i64, error: Option<String>) {
        let mut map = lock_map(&self.inbox_errors);
        match error {
            // The relay writes part of it: controls out here too, for every client.
            Some(e) => {
                let clean = e
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(INBOX_ERROR_CHARS);
                map.insert((identity, relay), clean.collect());
            }
            None => {
                map.remove(&(identity, relay));
            }
        }
    }

    /// Wake this identity's Feed sessions: all of them, or only the one on `relay`.
    fn wake(&self, identity: i64, relay: Option<i64>) {
        for ((i, r), tx) in lock_map(&self.wakes).iter() {
            if *i == identity && relay.is_none_or(|x| x == *r) {
                tx.send_modify(|n| *n = n.wrapping_add(1));
            }
        }
    }

    fn wake_rx(&self, identity: i64, relay: i64) -> watch::Receiver<u64> {
        lock_map(&self.wakes)
            .entry((identity, relay))
            .or_insert_with(|| watch::Sender::new(0))
            .subscribe()
    }
}

fn lock_map<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Engine {
    /// Start tasks for every identity and relay in the store.
    pub fn start(
        store: SharedStore,
        transport: Arc<dyn Transport>,
        cfg: EngineConfig,
    ) -> Result<Self, Error> {
        let ctx = Arc::new(Ctx {
            store,
            transport,
            iso: Isolation::new()?,
            cfg,
            wakes: Mutex::default(),
            inbox_errors: Mutex::default(),
        });
        let mut tasks = JoinSet::new();
        tasks.spawn(oneshot_task(ctx.clone()));
        let mut engine = Self {
            tasks,
            running: HashMap::new(),
            groups: HashMap::new(),
            ctx,
        };
        engine.sync()?;
        Ok(engine)
    }

    /// Match the running tasks to the store's identities and relays: start tasks for new or
    /// changed (identity, relay) pairs, stop those that are gone. Every other connection stays
    /// as it is, so one identity's change is not visible on another's connections.
    pub fn sync(&mut self) -> Result<(), Error> {
        let mut want = HashMap::new();
        let mut want_groups = HashMap::new();
        let mut store = lock(&self.ctx.store);
        for identity in store.identity_list()? {
            for relay in store.relays(identity.id)? {
                let key = (identity.id, relay.id, relay.read, relay.write, relay.inbox);
                want.insert(key, (identity.pubkey, relay));
            }
            let mut on: HashMap<i64, (RelayRow, Vec<[u8; 32]>)> = HashMap::new();
            for group in store.mls_groups(identity.id)? {
                for url in &group.relays {
                    let relay = store.relay_row(url)?;
                    let entry = on.entry(relay.id).or_insert_with(|| (relay, Vec::new()));
                    entry.1.push(group.nostr_group_id);
                }
            }
            for (relay_id, (relay, mut hs)) in on {
                hs.sort_unstable();
                hs.dedup();
                want_groups.insert((identity.id, relay_id), (identity.pubkey, relay, hs));
            }
        }
        drop(store);
        self.groups.retain(|key, (handle, _)| {
            let keep = want_groups.contains_key(key);
            if !keep {
                handle.abort();
            }
            keep
        });
        for (key, (pubkey, relay, hs)) in want_groups {
            if let Some((_, tx)) = self.groups.get(&key) {
                tx.send_if_modified(|cur| {
                    if *cur != hs {
                        *cur = hs;
                        true
                    } else {
                        false
                    }
                });
            } else {
                let (tx, rx) = watch::channel(hs);
                let task = groups_task(self.ctx.clone(), key.0, pubkey, relay, rx);
                self.groups.insert(key, (self.tasks.spawn(task), tx));
            }
        }
        let ctx = &self.ctx;
        self.running.retain(|key, handles| {
            let keep = want.contains_key(key);
            if !keep {
                handles.iter().for_each(AbortHandle::abort);
                // Ids are reused: a stopped inbox's error must not show under a new one.
                lock_map(&ctx.inbox_errors).remove(&(key.0, key.1));
            }
            keep
        });
        for (key, (pubkey, relay)) in want {
            if self.running.contains_key(&key) {
                continue;
            }
            let (ctx, id) = (&self.ctx, key.0);
            let mut handles = Vec::new();
            if relay.write {
                handles.push(
                    self.tasks
                        .spawn(send_task(ctx.clone(), id, pubkey, relay.clone())),
                );
            }
            if relay.inbox {
                handles.push(
                    self.tasks
                        .spawn(inbox_task(ctx.clone(), id, pubkey, relay.clone())),
                );
            }
            if relay.read {
                handles.push(self.tasks.spawn(feed_task(ctx.clone(), id, pubkey, relay)));
            }
            self.running.insert(key, handles);
        }
        Ok(())
    }

    /// Make this identity's Feed sessions recompute their standing filters and catch up now,
    /// instead of at the next resync (after a follow change).
    pub fn wake(&self, identity: i64) {
        self.ctx.wake(identity, None);
    }

    /// The active transport shared by sync and on-demand Blossom media requests.
    pub fn transport(&self) -> Arc<dyn Transport> {
        self.ctx.transport.clone()
    }

    /// Why this identity's inbox on `relay` can't be read now, if it can't.
    pub fn inbox_error(&self, identity: i64, relay: i64) -> Option<String> {
        lock_map(&self.ctx.inbox_errors)
            .get(&(identity, relay))
            .cloned()
    }

    /// Run an on-demand read (see [`crate::sync::fetch`]) as an engine task, so shutting the
    /// engine down (lock) also stops it. The receiver yields how many relays answered, or an
    /// error if the read was stopped.
    pub fn fetch(
        &mut self,
        relays: Vec<RelayRow>,
        filters: Vec<Filter>,
    ) -> oneshot::Receiver<usize> {
        let (tx, rx) = oneshot::channel();
        let ctx = self.ctx.clone();
        self.tasks.spawn(async move {
            let n = fetch::oneshot(&ctx.store, &ctx.transport, &relays, &filters).await;
            let _ = tx.send(n);
        });
        rx
    }

    /// Stop every task and wait until they are gone, so no connection and no store handle
    /// survives (guide 10.2: locked means no network I/O).
    pub async fn shutdown(mut self) {
        self.tasks.abort_all();
        while self.tasks.join_next().await.is_some() {}
    }
}

/// Send this identity's own events (Identity class, guide 10.5 "Outbox") to `relay` in order,
/// on one long-lived connection that never answers `AUTH` (section 7 rule 2).
async fn send_task(ctx: Arc<Ctx>, identity: i64, pubkey: PublicKey, relay: RelayRow) {
    let class = Class::Identity;
    let key = ctx.iso.key(identity, class, &relay.url.to_string());
    let mut conn: Option<RelayConn> = None;
    let mut failures = 0;
    loop {
        let Some(row) = due_row(&ctx, class, identity, relay.id) else {
            sleep(ctx.cfg.poll).await;
            continue;
        };
        if conn.is_none() {
            conn = RelayConn::open(ctx.transport.as_ref(), &relay.url, &key)
                .await
                .ok();
        }
        let sent = match conn.as_mut() {
            Some(c) => publish_row(&ctx, c, class, identity, pubkey, &relay, row).await,
            None => Err(ConnError::Closed),
        };
        match sent {
            Ok(()) => failures = 0,
            Err(_) => {
                conn = None;
                let _ = lock(&ctx.store).relay_health(relay.id, false, now_ms() / 1000);
                sleep(backoff(failures)).await;
                failures += 1;
            }
        }
    }
}

/// The identity's next queued row of `class` for `relay`, if it is due.
fn due_row(ctx: &Ctx, class: Class, identity: i64, relay: i64) -> Option<OutboxRow> {
    lock(&ctx.store)
        .outbox_pending(identity, class.as_str(), relay)
        .ok()
        .and_then(|rows| rows.into_iter().next())
        .filter(|r| r.not_before <= now_ms())
}

/// Publish one outbox row on `conn` and record the outcome. `Err` only when the connection
/// broke (the row stays queued).
async fn publish_row(
    ctx: &Ctx,
    conn: &mut RelayConn,
    class: Class,
    identity: i64,
    pubkey: PublicKey,
    relay: &RelayRow,
    row: OutboxRow,
) -> Result<(), ConnError> {
    let Ok(event) = Event::from_json(&row.event_raw) else {
        let _ = lock(&ctx.store).outbox_update(row.id, "failed", None, None, Some("bad event"));
        return Ok(());
    };
    // INV-7 / section 7: the Identity class only ever carries this identity's own events,
    // and never a gift wrap (signed by a one-time key, so the first check already holds).
    // The Groups class carries only group events, never one signed by the identity key.
    let fits = match class {
        Class::Groups => event.kind == KIND_GROUP_EVENT && event.pubkey != pubkey,
        _ => event.pubkey == pubkey && event.kind != Kind::GiftWrap,
    };
    if !fits {
        let _ = lock(&ctx.store).outbox_update(
            row.id,
            "failed",
            None,
            None,
            Some("not an event of this class"),
        );
        return Ok(());
    }
    let sent = conn.publish(&row.event_raw, &event.id).await?;
    let now = now_ms();
    match sent {
        Ok(()) => {
            let mut s = lock(&ctx.store);
            let _ = s.outbox_update(row.id, "sent", None, None, None);
            let _ = s.relay_health(relay.id, true, now / 1000);
            drop(s);
            // A new own note, community post, or community definition: subscribe to replies,
            // votes, or community traffic on this relay now that it holds the event. Other
            // relays wait for their own copy (see `standing_filters`).
            if event.kind == Kind::TextNote
                || event.kind == Kind::Custom(KIND_PICTURE)
                || event.kind == KIND_COMMENT
                || event.kind == KIND_COMMUNITY_DEF
            {
                ctx.wake(identity, Some(relay.id));
            }
        }
        Err(reason) => {
            if let Some(bits) = refused(ctx, &row, &event, &reason, now) {
                remine_row(ctx, identity, &row, event, bits, &reason).await;
            }
        }
    }
    Ok(())
}

/// Seconds a Groups catch-up reaches back before the last one started (clock skew between
/// group members; kind 445 carries the sender's own time).
const GROUP_OVERLAP: u64 = 3_600;
/// Largest kind 445 queued for MDK: Marmot's 2 MiB, what our relays accept (owner, 2026-11-30).
const MAX_GROUP_EVENT: usize = ungov_proto::MAX_BIG_EVENT;

/// Build the kind-445 `#h` filter and its sync-state hash for one Groups session.
fn group_filter(hs: &[[u8; 32]]) -> (Filter, Vec<u8>) {
    let h = SingleLetterTag::from_char('h').expect("a letter");
    let filter = Filter::new()
        .kind(KIND_GROUP_EVENT)
        .custom_tags(h, hs.iter().map(|x| crate::vault::hex(x)));
    let hash = filter_hash(&filter);
    (filter, hash)
}

/// One identity's Groups session on one relay (guide 11.3, section 7): publishes its queued
/// kind 445 events and follows `kinds:[445] #h:[its groups on this relay]`, handing what
/// arrives to MDK through `mls_inbox`. Never answers `AUTH`. When [`Engine::sync`] updates the
/// identity's groups on this relay, `hs_rx` notifies the live session to reconcile and
/// re-subscribe in place over the existing WebSocket (Phase 8 §10).
async fn groups_task(
    ctx: Arc<Ctx>,
    identity: i64,
    pubkey: PublicKey,
    relay: RelayRow,
    mut hs_rx: watch::Receiver<Vec<[u8; 32]>>,
) {
    let key = ctx.iso.key(identity, Class::Groups, &relay.url.to_string());
    let mut failures = 0;
    loop {
        if hs_rx.borrow().is_empty() {
            return;
        }
        if let Ok(mut conn) = RelayConn::open(ctx.transport.as_ref(), &relay.url, &key).await {
            let _ = groups_session(
                &ctx,
                &mut conn,
                identity,
                pubkey,
                &relay,
                &mut hs_rx,
                &mut failures,
            )
            .await;
            if hs_rx.borrow().is_empty() {
                return;
            }
        }
        let _ = lock(&ctx.store).relay_health(relay.id, false, now_ms() / 1000);
        sleep(backoff(failures)).await;
        failures += 1;
    }
}

async fn groups_session(
    ctx: &Ctx,
    conn: &mut RelayConn,
    identity: i64,
    pubkey: PublicKey,
    relay: &RelayRow,
    hs_rx: &mut watch::Receiver<Vec<[u8; 32]>>,
    failures: &mut u32,
) -> Result<(), ConnError> {
    let mut hs = hs_rx.borrow_and_update().clone();
    if hs.is_empty() {
        return Ok(());
    }
    let (mut filter, mut hash) = group_filter(&hs);
    let mut hs_updated = false;
    // Queue a group event for MDK and record it as received from this relay (the NIP-77 set);
    // one received already is skipped. `full`: MDK's queue refused it for room, so it is not
    // recorded (the next reconciliation asks again) and fetching stops for this pass.
    let full = std::sync::atomic::AtomicBool::new(false);
    let mut pruned_at = 0u64;
    // Work a pass left because the relay's request budget ran out, resumed by the next pass
    // rather than redone: windows still to reconcile, IDs found but not fetched, crowded
    // seconds not yet paged; on a relay without NIP-77, where time paging stopped.
    let mut todo: Vec<(u64, u64)> = Vec::new();
    let mut need_left: Vec<EventId> = Vec::new();
    let mut crowded_left: Vec<u64> = Vec::new();
    let mut page_cursor: Option<Option<u64>> = None;
    // Whether the work left belongs to a full pass (its end records the sync and schedules
    // the next full pass).
    let mut in_full = false;
    // When that full pass began: what its end records, however many resumes it took.
    let mut full_started = 0u64;
    // Whether this relay does NIP-77; until known, yes.
    let mut nip77 = true;
    // Refusals for being busy in a row: the wait before trying again doubles, up to 80 s.
    let mut busy = 0u32;
    // The next full catch-up (the whole kept window); the first is now.
    let mut next_full = tokio::time::Instant::now();
    // Work left resumes then (`None`: nothing left).
    let mut resume_at: Option<tokio::time::Instant> = None;
    // When the live subscription last closed: its reopening asks for what was stored since.
    let mut closed_at = now_ms() / 1000;
    let mut poll =
        tokio::time::interval_at(tokio::time::Instant::now() + ctx.cfg.poll, ctx.cfg.poll);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        if hs_updated || hs_rx.has_changed().unwrap_or(false) {
            hs_updated = false;
            hs = hs_rx.borrow_and_update().clone();
            if hs.is_empty() {
                return Ok(());
            }
            (filter, hash) = group_filter(&hs);
            todo.clear();
            need_left.clear();
            crowded_left.clear();
            page_cursor = None;
            resume_at = None;
            in_full = false;
            next_full = tokio::time::Instant::now();
        }
        let take = |raw: &str| {
            let Some(event) = group_event(raw, pubkey, &hs) else {
                return;
            };
            let mut s = lock(&ctx.store);
            if s.group_seen(identity, relay.id, &event.id).unwrap_or(false) {
                return;
            }
            let queued = s.mls_inbox_add(identity, &event).unwrap_or(false)
                || s.mls_inbox_has(identity, &event.id).unwrap_or(false);
            if !queued {
                full.store(true, std::sync::atomic::Ordering::Relaxed);
                return;
            }
            if let Some(h) = h_of(&event, &hs) {
                let _ = s.group_seen_add(identity, relay.id, &h, &event);
            }
        };
        // Publish only while no subscription is open: `RelayConn::publish` skips anything
        // but its `OK`. A pass never waits on the relay, so nothing due waits long behind one.
        while let Some(row) = due_row(ctx, Class::Groups, identity, relay.id) {
            publish_row(ctx, conn, Class::Groups, identity, pubkey, relay, row).await?;
        }
        let now_i = tokio::time::Instant::now();
        let started = now_ms() / 1000;
        // Reconciled and kept for the same window, so nothing pruned comes back every time.
        let since = started.saturating_sub(GROUP_SEEN_KEEP);
        if started >= pruned_at + 86_400 {
            let _ = lock(&ctx.store).group_seen_prune(identity, since);
            pruned_at = started;
        }
        // MDK misses an epoch: forget what every relay served for those groups, so each
        // relay's reconciliation fetches all of it again (over several passes if need be).
        let wanted = lock(&ctx.store).mls_backfill(identity).unwrap_or_default();
        let backfill: Vec<_> = wanted.into_iter().filter(|w| hs.contains(w)).collect();
        if !backfill.is_empty() {
            let mut s = lock(&ctx.store);
            let _ = s.group_seen_forget_groups(identity, &backfill);
            for w in &backfill {
                let _ = s.mls_backfill_set(identity, w, false);
            }
            todo.clear();
            need_left.clear();
            crowded_left.clear();
            page_cursor = None;
            resume_at = None;
            next_full = now_i;
        }
        let leftover = left_over(&todo, &need_left, &crowded_left, &page_cursor);
        // Work left waits for its resume time (the relay's budget refills); a new full pass
        // waits for its own. Never both at once, so a cut pass cannot restart at once.
        let run = if leftover {
            resume_at.is_none_or(|t| now_i >= t)
        } else {
            now_i >= next_full
        };
        let mut gap_from = closed_at;
        if run {
            if !leftover {
                in_full = true;
                full_started = started;
                if nip77 {
                    todo.push((since, started + GROUP_FUTURE));
                } else {
                    page_cursor = Some(None);
                }
            }
            full.store(false, std::sync::atomic::Ordering::Relaxed);
            let mut complete = if nip77 {
                group_pass(
                    ctx,
                    conn,
                    identity,
                    relay,
                    &filter,
                    &hs,
                    &take,
                    &full,
                    (&mut todo, &mut need_left, &mut crowded_left),
                )
                .await?
            } else {
                Some(true)
            };
            if complete.is_none() {
                // No NIP-77 here (or refused for good): by time from now on.
                nip77 = false;
                todo.clear();
                need_left.clear();
                crowded_left.clear();
                page_cursor = Some(None);
            }
            if let Some(cursor) = page_cursor.as_mut() {
                // A group new on this relay: its whole history (commits before we joined
                // included); then from an hour before the last full pass.
                let last = lock(&ctx.store)
                    .sync_state(identity, relay.id, Class::Groups.as_str(), &hash)
                    .ok()
                    .flatten();
                let page = match last.map(|t| t.saturating_sub(GROUP_OVERLAP)) {
                    Some(t) => filter.clone().since(nostr::types::Timestamp::from_secs(t)),
                    None => filter.clone(),
                };
                let done = pages_unless_busy(conn, &page, &take, cursor).await?;
                if done {
                    page_cursor = None;
                }
                complete = Some(done);
            }
            if complete == Some(true) {
                resume_at = None;
                busy = 0;
                if in_full {
                    in_full = false;
                    // Full passes by ID are cheap (IDs only) and run often for groups; by
                    // time they download events, so at the usual resync.
                    let every = if nip77 {
                        ctx.cfg.resync.min(GROUP_FULL_EVERY)
                    } else {
                        ctx.cfg.resync
                    };
                    next_full = now_i + every;
                    let _ = lock(&ctx.store).set_sync_state(
                        identity,
                        relay.id,
                        Class::Groups.as_str(),
                        &hash,
                        full_started,
                    );
                }
            } else {
                // Cut short by the relay's budget: resumed in a minute.
                resume_at = Some(now_i + GROUP_RESUME);
            }
            *failures = 0;
            let _ = lock(&ctx.store).relay_health(relay.id, true, now_ms() / 1000);
            gap_from = gap_from.min(started);
        }
        // Two filters: new events whatever their date (members' clocks differ), and what was
        // stored while it was closed: dated from a little before then up to now, so neither
        // the moment after a pass nor a publish leaves a gap, and junk dated ahead (accepted up
        // to 15 minutes) is not downloaded again with every reopening. A sender dated further
        // back arrives by the next full pass.
        let now_s = now_ms() / 1000;
        let gap = filter
            .clone()
            .since(nostr::types::Timestamp::from_secs(
                gap_from.saturating_sub(GROUP_GAP_MARGIN),
            ))
            .until(nostr::types::Timestamp::from_secs(now_s))
            .limit(GROUP_PAGE);
        let sub = conn.subscribe(&[filter.clone().limit(0), gap]).await?;
        // "Held a while" counts from now, not from a tick missed during a wait.
        poll.reset();
        let mut heard = false;
        let leftover = left_over(&todo, &need_left, &crowded_left, &page_cursor);
        let wake = match resume_at {
            Some(t) if leftover => t,
            _ => next_full,
        };
        let timer = tokio::time::sleep_until(wake);
        tokio::pin!(timer);
        let mut refused_at = None;
        loop {
            tokio::select! {
                raw = conn.next_event() => match raw {
                    Ok(raw) => {
                        heard = true;
                        take(&raw);
                    }
                    // The relay's request budget is spent: wait (longer each time in a row),
                    // publishing what falls due meanwhile, then go round again.
                    Err(ConnError::Refused(why)) if why.starts_with("rate-limited") => {
                        // Refused before it served anything (as it opened): its gap was never
                        // asked, so the next one starts where this one would have.
                        refused_at = Some(if heard { now_ms() / 1000 } else { closed_at });
                        busy += 1;
                        let until = tokio::time::Instant::now()
                            + GROUP_WAIT * 2u32.pow((busy - 1).min(4));
                        while tokio::time::Instant::now() < until {
                            while let Some(row) = due_row(ctx, Class::Groups, identity, relay.id) {
                                publish_row(ctx, conn, Class::Groups, identity, pubkey, relay, row)
                                    .await?;
                            }
                            tokio::time::sleep_until(until.min(
                                tokio::time::Instant::now() + ctx.cfg.poll,
                            ))
                            .await;
                        }
                        break;
                    }
                    Err(e) => return Err(e),
                },
                changed = hs_rx.changed() => {
                    if changed.is_err() {
                        return Ok(());
                    }
                    hs_updated = true;
                    break;
                }
                _ = &mut timer => break,
                _ = poll.tick() => {
                    // The subscription held a while: the relay is not refusing us any more.
                    busy = 0;
                    heard = true;
                    let backfill = lock(&ctx.store).mls_backfill(identity).unwrap_or_default();
                    if backfill.iter().any(|w| hs.contains(w)) {
                        break;
                    }
                    if due_row(ctx, Class::Groups, identity, relay.id).is_some() {
                        break;
                    }
                }
            }
        }
        conn.unsubscribe(&sub).await?;
        // When it really closed: a refused subscription closed before the wait.
        closed_at = refused_at.unwrap_or_else(|| now_ms() / 1000);
    }
}

/// Whether a pass left work for the next one.
fn left_over(
    todo: &[(u64, u64)],
    need_left: &[EventId],
    crowded_left: &[u64],
    page_cursor: &Option<Option<u64>>,
) -> bool {
    !(todo.is_empty() && need_left.is_empty() && crowded_left.is_empty() && page_cursor.is_none())
}

/// One catch-up pass: fetch what an earlier pass left, then reconcile the windows in `todo`,
/// fetch what they lack, and page the crowded seconds. `Some(true)` when nothing is left,
/// `Some(false)` when the relay's request budget ran out first (the rest stays in `left` for
/// the next pass), `None` when the relay does not do NIP-77.
#[allow(clippy::too_many_arguments)]
async fn group_pass(
    ctx: &Ctx,
    conn: &mut RelayConn,
    identity: i64,
    relay: &RelayRow,
    filter: &Filter,
    hs: &[[u8; 32]],
    take: &impl Fn(&str),
    full: &std::sync::atomic::AtomicBool,
    left: (&mut Vec<(u64, u64)>, &mut Vec<EventId>, &mut Vec<u64>),
) -> Result<Option<bool>, ConnError> {
    let (todo, need_left, crowded_left) = left;
    let is_full = || full.load(std::sync::atomic::Ordering::Relaxed);
    let ids = std::mem::take(need_left);
    let n = fetch_ids(conn, &ids, take, full).await?;
    need_left.extend_from_slice(&ids[n..]);
    if !need_left.is_empty() {
        return Ok(Some(false));
    }
    // MDK's queue is full: reconciling now would only spend the relay's budget.
    if !is_full() {
        let Some((need, crowded)) =
            reconcile_groups(ctx, conn, identity, relay.id, filter, hs, todo).await?
        else {
            return Ok(None);
        };
        let n = fetch_ids(conn, &need, take, full).await?;
        need_left.extend_from_slice(&need[n..]);
        crowded_left.extend(crowded);
    }
    // Seconds holding more events than the relay reconciles at once: one page by time each
    // (the most it can give; known limit, DECISIONS).
    while let Some(t) = crowded_left.pop() {
        if is_full() {
            break;
        }
        let at = nostr::types::Timestamp::from_secs(t);
        let mut cursor = None;
        if !pages_unless_busy(conn, &filter.clone().since(at).until(at), take, &mut cursor).await? {
            crowded_left.push(t);
            return Ok(Some(false));
        }
    }
    Ok(Some(
        todo.is_empty() && need_left.is_empty() && crowded_left.is_empty(),
    ))
}

/// [`fetch_pages`] from `cursor` (an `until`; `None`: the newest), but `false` instead of an
/// error when the relay's request budget runs out, with `cursor` where it stopped, so the next
/// pass resumes there instead of starting over.
async fn pages_unless_busy(
    conn: &mut RelayConn,
    filter: &Filter,
    take: &impl Fn(&str),
    cursor: &mut Option<u64>,
) -> Result<bool, ConnError> {
    match fetch_pages(conn, filter, take, cursor).await {
        Err(ConnError::Refused(why)) if why.starts_with("rate-limited") => Ok(false),
        other => other.map(|()| true),
    }
}

/// Kind 445s per catch-up page: few, as each may be up to [`crate::sync::conn::MAX_MESSAGE`].
const GROUP_PAGE: usize = 100;
/// Most distinct events one Groups catch-up hands over; the inbox holds far fewer
/// ([`crate::store::MAX_MLS_INBOX`]).
const MAX_GROUP_CATCHUP: usize = 100_000;
/// Most pages one Groups catch-up asks for (each moves `until` back or brings something new).
const MAX_GROUP_PAGES: usize = 10_000;

/// Kind 445s fetched by ID per request: at 2 MiB each, what a relay answers at once (32 MiB).
const GROUP_FETCH_BATCH: usize = 16;
/// Most missing group events one reconciliation fetches; the rest come with the next resync
/// (MDK's queue holds [`crate::store::MAX_MLS_INBOX`]).
const MAX_GROUP_NEED: usize = 10_000;
/// How long a received kind 445 stays in the reconciled set: past the relays' 90-day retention.
const GROUP_SEEN_KEEP: u64 = 100 * 86_400;

/// The group `h` of a kind 445 that [`group_event`] accepted.
fn h_of(event: &Event, hs: &[[u8; 32]]) -> Option<[u8; 32]> {
    let one = event.tags.iter().find_map(|t| match t.as_slice() {
        [name, value, ..] if name == "h" => Some(value.as_str()),
        _ => None,
    })?;
    hs.iter().copied().find(|x| crate::vault::hex(x) == one)
}

/// Fetch group events by ID (what NIP-77 found missing), a few at a time. Yields how many of
/// `need` are dealt with: it stops early when the relay's request budget runs out (the caller
/// keeps the rest for its next pass); past MDK's queue being `full` or [`MAX_GROUP_NEED`] the
/// rest count as dealt with, as the next reconciliation finds them again.
async fn fetch_ids(
    conn: &mut RelayConn,
    need: &[EventId],
    take: &impl Fn(&str),
    full: &std::sync::atomic::AtomicBool,
) -> Result<usize, ConnError> {
    let mut done = 0;
    for batch in need[..need.len().min(MAX_GROUP_NEED)].chunks(GROUP_FETCH_BATCH) {
        if full.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        let ids = Filter::new()
            .kind(KIND_GROUP_EVENT)
            .ids(batch.iter().copied())
            .limit(batch.len());
        match conn.fetch_each(&[ids], batch.len(), take).await {
            Err(ConnError::Refused(why)) if why.starts_with("rate-limited") => return Ok(done),
            other => {
                other?;
            }
        }
        done += batch.len();
    }
    Ok(need.len())
}

/// How far ahead of now reconciliation looks: past the relays' own 15 minutes, so a local
/// clock running a few days slow does not leave the newest events out.
const GROUP_FUTURE: u64 = 7 * 86_400;
/// Most reconciliations one catch-up pass runs (the relay's request budget is about 60 a
/// minute); the windows left wait for the next pass.
const MAX_GROUP_WINDOWS: usize = 40;
/// How far before the live subscription last closed its reopening asks for stored events: a
/// group event is dated when written and published after the outbox delay (up to a minute in
/// the Paranoid preset). Dated further back (held back by MDK, a member's offline backlog), it
/// arrives by the next full pass, every [`GROUP_FULL_EVERY`].
const GROUP_GAP_MARGIN: u64 = 120;
/// Full passes for groups at least this often (IDs only: cheap when nothing is missing).
const GROUP_FULL_EVERY: Duration = Duration::from_secs(120);
/// A pass cut short resumes after this, not at the next full resync.
const GROUP_RESUME: Duration = Duration::from_secs(60);
/// First wait after the relay refuses us for being busy; it doubles each time in a row.
const GROUP_WAIT: Duration = Duration::from_secs(5);

/// NIP-77 over `filter`, window by window from `todo` (newest first): the IDs this relay holds
/// and we did not receive from it, and the seconds it would not reconcile even alone
/// (`blocked:`, more records than it takes; one page by time). A window refused as too big is
/// split in halves, the newer reconciled first, so a budget spent on old junk never leaves
/// the recent past unchecked. When the relay's request budget runs out (`rate-limited:`) or
/// after [`MAX_GROUP_WINDOWS`] reconciliations, the pass stops: what was found is kept and the
/// windows left stay in `todo` for the next pass. Never time pages for the whole range, which
/// could be steered. `None`: the relay does not speak NIP-77.
#[allow(clippy::too_many_arguments)]
async fn reconcile_groups(
    ctx: &Ctx,
    conn: &mut RelayConn,
    identity: i64,
    relay: i64,
    filter: &Filter,
    hs: &[[u8; 32]],
    todo: &mut Vec<(u64, u64)>,
) -> Result<Option<(Vec<EventId>, Vec<u64>)>, ConnError> {
    use crate::sync::conn::Neg;
    let (mut need, mut crowded) = (Vec::new(), Vec::new());
    let mut runs = 0;
    while let Some((lo, hi)) = todo.pop() {
        if runs >= MAX_GROUP_WINDOWS || need.len() >= MAX_GROUP_NEED {
            todo.push((lo, hi));
            break;
        }
        runs += 1;
        let items = lock(&ctx.store)
            .group_seen_items(identity, relay, hs, lo, hi)
            .map_err(|e| ConnError::Protocol(e.to_string()))?;
        let window = filter
            .clone()
            .since(nostr::types::Timestamp::from_secs(lo))
            .until(nostr::types::Timestamp::from_secs(hi));
        match conn.negentropy(&window, items).await? {
            Neg::Done(_, n) => need.extend(n),
            Neg::Unsupported => return Ok(None),
            Neg::Refused(why) if why.starts_with("blocked") => {
                if lo < hi {
                    let mid = lo + (hi - lo) / 2;
                    // Popped next: the newer half.
                    todo.push((lo, mid));
                    todo.push((mid + 1, hi));
                } else {
                    crowded.push(lo);
                }
            }
            Neg::Refused(why) if why.starts_with("rate-limited") => {
                todo.push((lo, hi));
                break;
            }
            // Refused for another reason (`restricted:`, `error:`, …): as a relay without
            // NIP-77, by time; retrying would never get a live subscription opened.
            Neg::Refused(_) => return Ok(None),
        }
    }
    Ok(Some((need, crowded)))
}

/// Every stored event matching `filter`, newest first in pages of [`GROUP_PAGE`], each new
/// one handed to `take`. Paging goes on while a page brings anything: a relay may end a page
/// early by bytes (ours stop at 32 MiB), so a short page does not mean the end. A relay's
/// `until` is inclusive, so a page holding nothing new (many events in one second, as anyone
/// who knows the `h` can post) moves on to the second before it instead of stopping there.
async fn fetch_pages(
    conn: &mut RelayConn,
    filter: &Filter,
    take: &impl Fn(&str),
    until: &mut Option<u64>,
) -> Result<(), ConnError> {
    let mut seen: HashSet<EventId> = HashSet::new();
    let mut pages = 0usize;
    loop {
        pages += 1;
        let mut page = filter.clone().limit(GROUP_PAGE);
        if let Some(u) = *until {
            page = page.until(nostr::types::Timestamp::from_secs(u));
        }
        let (mut fresh, mut oldest) = (0usize, None::<u64>);
        let got = conn
            .fetch_each(&[page], GROUP_PAGE, |raw| {
                let Ok(e) = Event::from_json(raw) else {
                    return;
                };
                let t = e.created_at.as_secs();
                oldest = Some(oldest.map_or(t, |o: u64| o.min(t)));
                if seen.len() < MAX_GROUP_CATCHUP && seen.insert(e.id) {
                    fresh += 1;
                    take(raw);
                }
            })
            .await?;
        let next = match oldest {
            Some(t) if got > 0 && seen.len() < MAX_GROUP_CATCHUP => {
                if fresh == 0 {
                    t.checked_sub(1)
                } else {
                    Some(t)
                }
            }
            _ => None,
        };
        match next {
            // No progress: a page with nothing new that would ask the same `until` again (a
            // relay ignoring `until` answers every page alike). Pages are capped as well.
            Some(n) if fresh == 0 && until.is_some_and(|u| n >= u) => return Ok(()),
            Some(_) if pages >= MAX_GROUP_PAGES => return Ok(()),
            Some(n) => *until = Some(n),
            None => return Ok(()),
        }
    }
}

/// A kind 445 for one of `hs`, as Marmot shapes it (one `h` tag), not signed by the identity
/// key, not oversized, and with a valid ID and signature (INV-5: verified before it is
/// stored, so a relay cannot fill the inbox with forgeries or shadow a real event's ID).
/// Public only for the fuzz targets in `fuzz/`.
#[doc(hidden)]
pub fn group_event(raw: &str, pubkey: PublicKey, hs: &[[u8; 32]]) -> Option<Event> {
    if raw.len() > MAX_GROUP_EVENT {
        return None;
    }
    let event = Event::from_json(raw).ok()?;
    let mut h = event
        .tags
        .iter()
        .filter(|t| t.as_slice().first().map(String::as_str) == Some("h"));
    let one = h.next()?.content()?.to_owned();
    let ours = hs.iter().any(|x| crate::vault::hex(x) == one);
    let shaped =
        event.kind == KIND_GROUP_EVENT && event.pubkey != pubkey && ours && h.next().is_none();
    (shaped && event.verify().is_ok()).then_some(event)
}

/// Send due Oneshot rows (repair of others' events, DM wraps) of every identity: each on its
/// own connection with a fresh isolation key, retired after, never authenticating (section 7).
/// The relay need not be one of the identity's (a peer's inbox relay).
async fn oneshot_task(ctx: Arc<Ctx>) {
    // Polled inside this task, not spawned: aborting it on lock drops every send at once,
    // so no connection or store handle outlives `Engine::shutdown` (guide 10.2).
    let mut sends = FuturesUnordered::new();
    let mut busy: HashSet<i64> = HashSet::new();
    loop {
        let due = lock(&ctx.store)
            .outbox_due_oneshot(now_ms(), ONESHOT_PARALLEL * 2)
            .unwrap_or_default();
        for (row, url) in due {
            if busy.len() >= ONESHOT_PARALLEL {
                break;
            }
            if busy.insert(row.id) {
                let ctx = &ctx;
                sends.push(async move {
                    let id = row.id;
                    send_oneshot(ctx, row, url).await;
                    id
                });
            }
        }
        tokio::select! {
            Some(id) = sends.next(), if !sends.is_empty() => {
                busy.remove(&id);
            }
            _ = sleep(ctx.cfg.poll) => {}
        }
    }
}

async fn send_oneshot(ctx: &Ctx, row: OutboxRow, url: OnionUrl) {
    let Ok(event) = Event::from_json(&row.event_raw) else {
        let _ = lock(&ctx.store).outbox_update(row.id, "failed", None, None, Some("bad event"));
        return;
    };
    let Ok(key) = Isolation::oneshot() else {
        return;
    };
    let send = async {
        let mut c = RelayConn::open(ctx.transport.as_ref(), &url, &key).await?;
        let r = c.publish(&row.event_raw, &event.id).await;
        c.close().await;
        r
    };
    // Bounded, so the key is always retired and a hung relay does not hold a slot.
    let sent = tokio::time::timeout(fetch::FETCH_WAIT, send)
        .await
        .unwrap_or(Err(ConnError::Timeout));
    ctx.transport.retire(&key).await;
    let now = now_ms();
    match sent {
        Ok(Ok(())) => {
            let mut s = lock(&ctx.store);
            let _ = s.outbox_update(row.id, "sent", None, None, None);
            let _ = s.relay_health(row.relay_id, true, now / 1000);
        }
        // Re-mining is for the Identity class only, so this never asks for it.
        Ok(Err(reason)) => {
            refused(ctx, &row, &event, &reason, now);
        }
        Err(e) => {
            let mut s = lock(&ctx.store);
            let _ = s.relay_health(row.relay_id, false, now / 1000);
            let error = e.to_string();
            let _ = match oneshot_retry(row.attempts, now) {
                Some(later) => s.outbox_update(row.id, "pending", Some(later), None, Some(&error)),
                None => s.outbox_update(row.id, "failed", None, None, Some(&error)),
            };
        }
    }
}

/// When to try a Oneshot row again after `attempts` failed connections, or `None` to give up.
fn oneshot_retry(attempts: u32, now: u64) -> Option<u64> {
    (attempts + 1 < ONESHOT_ATTEMPTS).then(|| now + backoff(attempts).as_millis() as u64)
}

/// The PoW a `pow:` refusal asks for: the relay names the minimum last ("pow: difficulty 8
/// is less than 16"). `None` for any other reason or when no number fits in a `u8`.
pub fn parse_pow_refusal(reason: &str) -> Option<u8> {
    reason.strip_prefix("pow:").and_then(|r| {
        r.split(|c: char| !c.is_ascii_digit())
            .filter_map(|n| n.parse::<u8>().ok())
            .next_back()
    })
}

/// Handle an `OK false` (guide 10.5 "Outbox"). Returns the PoW to re-mine at when a relay
/// asks for more work than the event has.
fn refused(ctx: &Ctx, row: &OutboxRow, event: &Event, reason: &str, now: u64) -> Option<u8> {
    let mut s = lock(&ctx.store);
    let asked = parse_pow_refusal(reason);
    if reason.starts_with("duplicate:") {
        let _ = s.outbox_update(row.id, "sent", None, None, None);
    } else if reason.starts_with("rate-limited:") {
        // A Oneshot target may be the peer's relay: it must not keep us dialling it forever.
        let later = if row.class == Class::Oneshot.as_str() {
            oneshot_retry(row.attempts, now).map(|t| t.max(now + 60_000))
        } else {
            Some(now + 60_000)
        };
        let _ = match later {
            Some(t) => s.outbox_update(row.id, "pending", Some(t), None, Some(reason)),
            None => s.outbox_update(row.id, "failed", None, None, Some(reason)),
        };
    } else if let Some(bits) = asked.filter(|&b| {
        // Only our own events, only real extra work, bounded in size and attempts.
        row.class == Class::Identity.as_str()
            && b <= MAX_REMINE_BITS
            && !ungov_proto::pow::meets(event, b)
            && row.attempts < MAX_REMINES
    }) {
        return Some(bits);
    } else {
        // Shown to the user by the UI (outbox state).
        let _ = s.outbox_update(row.id, "failed", None, None, Some(reason));
    }
    None
}

/// Mine the event again at `bits`, off the store lock, and send it in place of the original.
async fn remine_row(
    ctx: &Ctx,
    identity: i64,
    row: &OutboxRow,
    event: Event,
    bits: u8,
    reason: &str,
) {
    let Ok(secret) = lock(&ctx.store).identity_secret(identity) else {
        return;
    };
    let old = event.id;
    // shortcut: mining is not cancelled by lock(); it holds only this key and ends within seconds at 24 bits.
    let mined = tokio::task::spawn_blocking(move || remine(&Keys::new(secret), &event, bits)).await;
    let mut s = lock(&ctx.store);
    if s.identity_pubkey(identity).is_err() {
        return; // deleted while mining: nothing it signed is kept
    }
    match mined {
        Ok(Ok(new)) => {
            // Pair first, so the new copy's counts already treat the old one as replaced.
            let _ = s.remined(&old, &new);
            let _ = ingest::ingest(&mut s, &new.as_json(), None, now_ms() / 1000);
            let _ = s.outbox_update(row.id, "pending", Some(now_ms()), Some(&new), Some(reason));
        }
        _ => {
            let _ = s.outbox_update(row.id, "failed", None, None, Some(reason));
        }
    }
}

/// Read this identity's gift wraps on one of its inbox relays (guide 11.2 "Receiving"):
/// authenticate, reconcile, then follow new wraps. Identity class, as section 7 requires for
/// the only reads that authenticate; it sends nothing but the `AUTH`.
async fn inbox_task(ctx: Arc<Ctx>, identity: i64, pubkey: PublicKey, relay: RelayRow) {
    let key = ctx
        .iso
        .key(identity, Class::Identity, &relay.url.to_string());
    let mut failures = 0;
    loop {
        match RelayConn::open(ctx.transport.as_ref(), &relay.url, &key).await {
            Ok(mut conn) => {
                let _ =
                    inbox_session(&ctx, &mut conn, identity, pubkey, &relay, &mut failures).await;
            }
            Err(_) => ctx.inbox_state(identity, relay.id, Some("unreachable".into())),
        }
        sleep(inbox_backoff_with(failures, &mut os_rng)).await;
        failures += 1;
    }
}

async fn inbox_session(
    ctx: &Ctx,
    conn: &mut RelayConn,
    identity: i64,
    pubkey: PublicKey,
    relay: &RelayRow,
    failures: &mut u32,
) -> Result<(), ConnError> {
    let keys = lock(&ctx.store)
        .identity_secret(identity)
        .map(Keys::new)
        .map_err(|e| ConnError::Protocol(e.to_string()))?;
    let login = conn.authenticate(&keys, &relay.url).await;
    drop(keys);
    // Said where the user looks (Relays), not only in a retry count: without a login the
    // relay never hands over the inbox.
    match &login {
        Ok(()) => ctx.inbox_state(identity, relay.id, None),
        Err(ConnError::Refused(why)) => {
            ctx.inbox_state(identity, relay.id, Some(format!("login refused: {why}")))
        }
        Err(_) => ctx.inbox_state(identity, relay.id, Some("unreachable".into())),
    }
    login?;
    // The relay serves wraps only to a filter naming exactly the authenticated key (9.5).
    let filter = Filter::new().kind(Kind::GiftWrap).pubkey(pubkey);
    let ingest = |raw: &str| {
        let _ = ingest::ingest_inbox(
            &mut lock(&ctx.store),
            raw,
            identity,
            relay.id,
            ctx.cfg.wrap_pow_bits,
            now_ms() / 1000,
        );
    };
    loop {
        let hash = filter_hash(&filter);
        let started = now_ms() / 1000;
        let items = lock(&ctx.store)
            .dm_wrap_items(identity, relay.id)
            .map_err(|e| ConnError::Protocol(e.to_string()))?;
        match conn.reconcile(&filter, items).await? {
            // What we hold and the relay lacks is not repaired: wraps go out on Oneshot.
            Some((_, need)) => {
                for batch in need.chunks(FETCH_BATCH) {
                    let ids = filter.clone().ids(batch.iter().copied()).limit(batch.len());
                    conn.fetch(&[ids]).await?.iter().for_each(|raw| ingest(raw));
                }
            }
            None => {
                // No NIP-77: wraps are backdated up to two days, so ask from three days
                // before the last sync (guide 10.5 "Inbox").
                let last = lock(&ctx.store)
                    .sync_state(identity, relay.id, Class::Identity.as_str(), &hash)
                    .ok()
                    .flatten()
                    .unwrap_or(0);
                let since = nostr::types::Timestamp::from_secs(last.saturating_sub(3 * 86_400));
                // shortcut: one page (the relay's limit); page with `until` if inboxes outgrow it.
                let raws = conn.fetch(&[filter.clone().since(since)]).await?;
                raws.iter().for_each(|raw| ingest(raw));
            }
        }
        let _ = lock(&ctx.store).set_sync_state(
            identity,
            relay.id,
            Class::Identity.as_str(),
            &hash,
            started,
        );
        *failures = 0;
        // `limit: 0`: only new wraps, whatever their backdated `created_at`.
        let sub = conn.subscribe(&[filter.clone().limit(0)]).await?;
        let resync = sleep(ctx.cfg.resync);
        tokio::pin!(resync);
        loop {
            tokio::select! {
                raw = conn.next_event() => ingest(&raw?),
                _ = &mut resync => break,
            }
        }
        conn.unsubscribe(&sub).await?;
    }
}

/// Read public data from one relay: reconcile, fetch what is missing, repair what the relay
/// lacks, then follow live events. Never sends an `EVENT` (section 7).
async fn feed_task(ctx: Arc<Ctx>, identity: i64, pubkey: PublicKey, relay: RelayRow) {
    let key = ctx.iso.key(identity, Class::Feed, &relay.url.to_string());
    let mut wake = ctx.wake_rx(identity, relay.id);
    let mut failures = 0;
    loop {
        if let Ok(mut conn) = RelayConn::open(ctx.transport.as_ref(), &relay.url, &key).await {
            // A relay that accepts the connection and then refuses must not be retried every 2 s.
            let _ = feed_session(
                &ctx,
                &mut conn,
                identity,
                pubkey,
                &relay,
                &mut failures,
                &mut wake,
            )
            .await;
        }
        let _ = lock(&ctx.store).relay_health(relay.id, false, now_ms() / 1000);
        sleep(backoff(failures)).await;
        failures += 1;
    }
}

async fn feed_session(
    ctx: &Ctx,
    conn: &mut RelayConn,
    identity: i64,
    pubkey: PublicKey,
    relay: &RelayRow,
    failures: &mut u32,
    wake: &mut watch::Receiver<u64>,
) -> Result<(), ConnError> {
    loop {
        wake.borrow_and_update();
        let keep = ctx.cfg.retention_days.map(retention_cutoff);
        let filters = standing_filters(&lock(&ctx.store), identity, pubkey, relay.id, keep)
            .map_err(|e| ConnError::Protocol(e.to_string()))?;
        for filter in &filters {
            catch_up(ctx, conn, identity, relay, filter).await?;
        }
        *failures = 0;
        let _ = lock(&ctx.store).relay_health(relay.id, true, now_ms() / 1000);
        // Public timestamps are rounded down by up to 300 s (P-5, Paranoid), so a live `since`
        // of "now" would miss fresh events; the overlap only re-sends a few stored ones.
        let since =
            nostr::types::Timestamp::from_secs((now_ms() / 1000).saturating_sub(LIVE_OVERLAP));
        let live: Vec<Filter> = filters.iter().cloned().map(|f| f.since(since)).collect();
        let sub = conn.subscribe(&live).await?;
        let resync = sleep(ctx.cfg.resync);
        tokio::pin!(resync);
        loop {
            tokio::select! {
                raw = conn.next_event() => {
                    let raw = raw?;
                    let mut s = lock(&ctx.store);
                    if let Ok(ingest::Ingested::Stored(ch)) =
                        ingest::ingest(&mut s, &raw, Some(relay.id), now_ms() / 1000)
                        && ch.kind == KIND_COMMUNITY_DEF
                        && let Ok(Some(ev)) = s.event(&ch.id)
                        && let Some(d) = ev.tags.identifier()
                    {
                        let coord = format!("34550:{}:{d}", ev.pubkey.to_hex());
                        // Refresh only if this definition is for a tracked community AND
                        // actually changes our standing filters (e.g. moderator set changed).
                        if s.community_is_joined(identity, &coord).unwrap_or(false)
                            && standing_filters(&s, identity, pubkey, relay.id, keep)
                                .is_ok_and(|next| next != filters)
                        {
                            break;
                        }
                    }
                }
                _ = &mut resync => break,
                _ = wake.changed() => break,
            }
        }
        conn.unsubscribe(&sub).await?;
    }
}

/// What this identity reads (guide 10.5 "Catch-up", 11.4 "Communities"): its own events;
/// profiles, notes, votes and relay lists of the people it follows; replies and reactions to
/// its own notes/posts; and definitions, posts/replies, approvals, trusted-moderator reports
/// and votes for its tracked communities (always `<= 8` filters, under the relay's 10 limit).
/// Own events still queued for `relay` or not yet published anywhere are left out: no relay
/// must see them named before publication, or it would know this Feed connection is their
/// author's (P-6, INV-6). With retention, followed authors' and community events from before
/// `keep_since` are not asked for (except addressable community definitions).
fn standing_filters(
    store: &Store,
    identity: i64,
    pubkey: PublicKey,
    relay: i64,
    keep_since: Option<u64>,
) -> Result<Vec<Filter>, Error> {
    let mut filters = vec![Filter::new().author(pubkey)];
    let since_opt = keep_since.map(nostr::types::Timestamp::from_secs);
    let with_since = |f: Filter| match since_opt {
        Some(t) => f.since(t),
        None => f,
    };

    // The vault's own identities never appear in another identity's filters (INV-6).
    let mut follows = store.follows(identity)?;
    follows.retain(|k| store.identity_by_pubkey(k).ok().flatten().is_none());
    if !follows.is_empty() {
        let f = Filter::new().authors(follows).kinds([
            Kind::Metadata,
            Kind::TextNote,
            Kind::Custom(KIND_PICTURE),
            Kind::EventDeletion,
            Kind::Reaction,
            Kind::RelayList,
            Kind::Custom(KIND_BLOSSOM_SERVERS),
        ]);
        filters.push(with_since(f));
    }

    let mut hidden = store.pending_for(identity, relay)?;
    hidden.extend(store.unsent_own(identity)?);

    let mut own = store.events_matching(&Filter::new().author(pubkey).kinds([
        Kind::TextNote,
        Kind::Custom(KIND_PICTURE),
        KIND_COMMENT,
    ]))?;
    own.retain(|(_, id)| !hidden.contains(id));
    own.sort_unstable_by_key(|item| std::cmp::Reverse(item.0));
    let own: Vec<EventId> = own
        .into_iter()
        .take(OWN_NOTES)
        .map(|(_, id)| EventId::from_byte_array(id))
        .collect();
    if !own.is_empty() {
        filters.push(Filter::new().events(own).kinds([
            Kind::TextNote,
            KIND_COMMENT,
            Kind::Reaction,
        ]));
    }

    // Tracked communities (guide 11.4): at most 5 compact filters covering all of them.
    // Exclude any self-owned community whose latest kind-34550 definition has not reached this
    // relay (or any relay) yet, so neither its coordinate nor new moderators leak early (P-6).
    let mut joined = Vec::new();
    for c in store.communities_joined(identity, MAX_SYNC_COMMUNITIES)? {
        if c.owner == pubkey
            && let Some(def_id) = store.community_def_event_id(&c.coord())?
            && hidden.contains(&def_id)
        {
            continue;
        }
        joined.push(c);
    }
    if !joined.is_empty() {
        let coords: Vec<String> = joined.iter().map(|c| c.coord()).collect();
        let owners: BTreeSet<PublicKey> = joined
            .iter()
            .map(|c| c.owner)
            .filter(|o| *o != pubkey)
            .collect();
        if !owners.is_empty() {
            // Addressable definitions never expire with retention.
            filters.push(Filter::new().authors(owners).kind(KIND_COMMUNITY_DEF));
        }

        let tag_upper_a = SingleLetterTag::from_char('A').expect("a letter");
        let tag_lower_a = SingleLetterTag::from_char('a').expect("a letter");
        filters.push(with_since(
            Filter::new()
                .kind(KIND_COMMENT)
                .custom_tags(tag_upper_a, coords.iter().cloned()),
        ));
        filters.push(with_since(
            Filter::new()
                .kinds([KIND_COMMUNITY_APPROVAL, KIND_REPORT])
                .custom_tags(tag_lower_a, coords.iter().cloned()),
        ));

        // Bound moderator authors across all tracked communities (INV-5), giving each community
        // a fair share before filling any remaining budget up to MAX_SYNC_MODS.
        let mut mods = BTreeSet::new();
        let per_comm = (MAX_SYNC_MODS / coords.len().max(1)).max(10);
        let mut overflow = Vec::new();
        for coord in &coords {
            let mut count = 0;
            for pk in store.community_trusted_mods(identity, coord)? {
                if pk == pubkey {
                    continue;
                }
                if count < per_comm && mods.len() < MAX_SYNC_MODS {
                    if mods.insert(pk) {
                        count += 1;
                    }
                } else {
                    overflow.push(pk);
                }
            }
        }
        for pk in overflow {
            if mods.len() >= MAX_SYNC_MODS {
                break;
            }
            mods.insert(pk);
        }
        if !mods.is_empty() {
            filters.push(with_since(
                Filter::new()
                    .authors(mods)
                    .kinds([KIND_REPORT, Kind::EventDeletion]),
            ));
        }

        let mut targets =
            store.community_recent_posts(identity, &coords, COMMUNITY_VOTE_TARGETS)?;
        targets.retain(|id| !hidden.contains(&id.to_bytes()));
        if !targets.is_empty() {
            filters.push(with_since(
                Filter::new().events(targets).kind(Kind::Reaction),
            ));
        }
    }
    debug_assert!(filters.len() <= 10);
    Ok(filters)
}

async fn catch_up(
    ctx: &Ctx,
    conn: &mut RelayConn,
    identity: i64,
    relay: &RelayRow,
    filter: &Filter,
) -> Result<(), ConnError> {
    let hash = filter_hash(filter);
    let items = {
        let s = lock(&ctx.store);
        let mut items = s
            .events_matching_for(identity, filter)
            .map_err(|e| ConnError::Protocol(e.to_string()))?;
        // As in `standing_filters`: never offer an own event this relay has not been sent or
        // that has not been published anywhere yet (P-6, INV-6).
        let mut hidden = s
            .pending_for(identity, relay.id)
            .map_err(|e| ConnError::Protocol(e.to_string()))?;
        hidden.extend(
            s.unsent_own(identity)
                .map_err(|e| ConnError::Protocol(e.to_string()))?,
        );
        items.retain(|(_, id)| !hidden.contains(id));
        items
    };
    let started = now_ms() / 1000;
    match conn.reconcile(filter, items).await? {
        Some((have, need)) => {
            for batch in need.chunks(FETCH_BATCH) {
                let ids = Filter::new().ids(batch.iter().copied()).limit(batch.len());
                ingest_all(&ctx.store, relay, conn.fetch(&[ids]).await?);
            }
            repair(ctx, identity, relay, &have);
        }
        None => {
            // No NIP-77 here: REQ from the last sync, with an hour of overlap.
            let last = lock(&ctx.store)
                .sync_state(identity, relay.id, Class::Feed.as_str(), &hash)
                .ok()
                .flatten()
                .unwrap_or(0);
            let since = nostr::types::Timestamp::from_secs(last.saturating_sub(3_600));
            // shortcut: one page (the relay's limit); page backwards with `until` if feeds outgrow it.
            ingest_all(
                &ctx.store,
                relay,
                conn.fetch(&[filter.clone().since(since)]).await?,
            );
        }
    }
    let _ =
        lock(&ctx.store).set_sync_state(identity, relay.id, Class::Feed.as_str(), &hash, started);
    Ok(())
}

/// Ingest `raws` as received from `relay`; returns how many were new.
pub(crate) fn ingest_all(store: &SharedStore, relay: &RelayRow, raws: Vec<String>) -> usize {
    let mut s = lock(store);
    let mut stored = 0;
    let now = now_ms() / 1000;
    for raw in raws {
        if let Ok(ingest::Ingested::Stored(_)) = ingest::ingest(&mut s, &raw, Some(relay.id), now) {
            stored += 1;
        }
    }
    stored
}

/// Queue events we hold and this relay lacks, if their author publishes there (guide 10.5
/// "Repair"). Own events go out on the owner's Identity class; other people's on Oneshot.
fn repair(ctx: &Ctx, identity: i64, relay: &RelayRow, have: &[EventId]) {
    let mut s = lock(&ctx.store);
    let now = now_ms();
    for id in have {
        let Ok(Some(event)) = s.event(id) else {
            continue;
        };
        if s.is_remined(id).unwrap_or(true) {
            continue; // one of two versions after a `pow:` re-mine; offering either duplicates it
        }
        let target = match s.identity_by_pubkey(&event.pubkey) {
            // Another identity of this vault repairs its own events from its own Feed; doing it
            // from here would tie this reader to that identity by timing (INV-6).
            Ok(Some(owner)) if owner != identity => None,
            Ok(Some(owner)) => s
                .relays(owner)
                .ok()
                .and_then(|rs| rs.into_iter().find(|r| r.write && r.url == relay.url))
                .map(|r| (owner, Class::Identity, r.id)),
            Ok(None) => s
                .author_write_relays(&event.pubkey)
                .ok()
                .filter(|urls| {
                    urls.iter()
                        .any(|u| u.parse::<OnionUrl>().ok().as_ref() == Some(&relay.url))
                })
                .map(|_| (identity, Class::Oneshot, relay.id)),
            Err(_) => None,
        };
        let Some((owner, class, relay_id)) = target else {
            continue;
        };
        if !s
            .outbox_may_offer(relay_id, id, MAX_OFFERS)
            .unwrap_or(false)
        {
            continue;
        }
        let delay = uniform_ms(ctx.cfg.preset.public_delay(), &mut os_rng);
        let _ = s.outbox_add(owner, class.as_str(), relay_id, &event, now + delay);
    }
}

/// Retention cutoff in Unix seconds, rounded down to a day: the filter (and its sync state)
/// changes once a day, not on every resync.
pub fn retention_cutoff(days: u32) -> u64 {
    let today = now_ms() / 1000 / 86_400;
    today.saturating_sub(u64::from(days)) * 86_400
}

fn filter_hash(filter: &Filter) -> Vec<u8> {
    use sha2::Digest;
    sha2::Sha256::digest(filter.as_json().as_bytes()).to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pow_refusal_takes_the_last_number_that_fits() {
        assert_eq!(
            parse_pow_refusal("pow: difficulty 8 is less than 16"),
            Some(16)
        );
        assert_eq!(parse_pow_refusal("pow: need 20, 300 too big"), Some(20));
        assert_eq!(parse_pow_refusal("pow:"), None);
        assert_eq!(parse_pow_refusal("invalid: pow 16"), None);
    }

    #[test]
    fn groups_sessions_take_only_well_formed_events_of_their_groups() {
        use nostr::event::{EventBuilder, FinalizeEvent, Tag};
        let (me, other) = (Keys::generate(), Keys::generate());
        let (ours, theirs) = ([1u8; 32], [2u8; 32]);
        let ev = |keys: &Keys, kind: u16, hs: &[[u8; 32]], content: &str| {
            let tags = hs
                .iter()
                .map(|h| Tag::parse(["h", &crate::vault::hex(h)]).unwrap());
            EventBuilder::new(Kind::Custom(kind), content)
                .tags(tags)
                .finalize(keys)
                .unwrap()
                .as_json()
        };
        let take = |raw: &str| group_event(raw, me.public_key(), &[ours]).is_some();
        assert!(take(&ev(&other, 445, &[ours], "x")));
        assert!(!take(&ev(&other, 445, &[theirs], "x")), "another group");
        assert!(!take(&ev(&other, 445, &[ours, ours], "x")), "two h tags");
        assert!(!take(&ev(&other, 445, &[], "x")), "no h tag");
        assert!(!take(&ev(&other, 1, &[ours], "x")), "not kind 445");
        assert!(
            !take(&ev(&me, 445, &[ours], "x")),
            "signed by the identity key"
        );
        let forged =
            ev(&other, 445, &[ours], "x").replace("\"content\":\"x\"", "\"content\":\"y\"");
        assert!(!take(&forged), "ID and signature do not match the content");
        let big = "x".repeat(MAX_GROUP_EVENT);
        assert!(!take(&ev(&other, 445, &[ours], &big)), "oversized");
    }

    #[test]
    fn backoff_grows_to_five_minutes() {
        assert_eq!(backoff(0), Duration::from_secs(2));
        assert_eq!(backoff(3), Duration::from_secs(16));
        assert_eq!(backoff(20), Duration::from_secs(300));
    }

    #[test]
    fn inbox_backoff_caps_at_90s_with_jitter() {
        let mut low = || 0u64;
        let mut max_spread = || 500u64;
        assert_eq!(
            inbox_backoff_with(0, &mut low),
            Duration::from_millis(1_500)
        );
        assert_eq!(
            inbox_backoff_with(0, &mut max_spread),
            Duration::from_millis(2_000)
        );
        // Never exceeds 90 s cap regardless of failure count or RNG value.
        for f in [5u32, 6, 7, 10, 20] {
            for r in [0u64, 1, 7_777, 22_500, 999_999] {
                let d = inbox_backoff_with(f, &mut || r);
                assert!(d <= Duration::from_secs(90), "f={f} r={r} -> {d:?}");
                assert!(d >= Duration::from_millis(48_000), "f={f} r={r} -> {d:?}");
            }
        }
        // Distinct RNG values produce distinct jittered delays at the 90 s cap.
        let a = inbox_backoff_with(10, &mut || 0);
        let b = inbox_backoff_with(10, &mut || 11_250);
        let c = inbox_backoff_with(10, &mut || 22_500);
        assert_eq!(a, Duration::from_millis(67_500));
        assert_eq!(b, Duration::from_millis(78_750));
        assert_eq!(c, Duration::from_millis(90_000));
    }

    #[test]
    fn oneshot_rows_give_up_after_five_attempts() {
        assert_eq!(oneshot_retry(0, 1_000), Some(3_000));
        assert_eq!(oneshot_retry(3, 0), Some(16_000));
        assert_eq!(oneshot_retry(4, 0), None);
    }
}
