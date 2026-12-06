//! Synthetic users. Each holds one WebSocket to the relay, subscribed as our client is
//! (follows, NIP-42 inbox, groups, a thread), catches up with NIP-77 after a reconnect, and
//! posts on a Poisson schedule that follows the run's phases. PoW is mined on a bounded pool;
//! a `pow:` refusal is re-mined to the asked difficulty like the client does (at most 24 bits,
//! two attempts). In the hostile phase a few users turn hostile.
//!
//! Writes `load.csv` (one row a minute) and, at the end, `load-summary.json` (whole-run
//! latency histograms and counters).

use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use nostr::event::{
    Event, EventBuilder, EventId, FinalizeEvent, FinalizeUnsignedEvent, IntoEventBuilder, Kind,
    SignEvent, Tag, UnsignedEvent,
};
use nostr::key::{Keys, PublicKey};
use nostr::nips::nip13::{PowAdapter, SingleThreadPow};
use nostr::nips::nip42::ClientAuthentication;
use nostr::types::{RelayUrl, Timestamp};
use serde_json::{Value, json};
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::Message;
use ungov_core::sync::conn::{Incoming, NegClient};
use ungov_core::sync::engine::parse_pow_refusal;

use crate::client::{self, Route, Target};
use crate::stats::{Hist, Phase};

#[derive(clap::Args)]
pub struct Args {
    #[command(flatten)]
    pub target: Target,
    /// Users through tor (needs `--tor-socks`).
    #[arg(long, default_value_t = 1500)]
    pub users: usize,
    /// Users on the relay's Unix socket (needs `--relay-socket`). With the tor users they stay
    /// under the relay's `max_connections` (2000).
    #[arg(long, default_value_t = 450)]
    pub control: usize,
    /// Activity of control users against a full-rate user. They carry the volume that drives
    /// the relay's adaptive PoW: at 3, about 300 events a minute in the baseline and 750 at
    /// the peak, while one key stays under `events_per_hour_per_key` (120) at the peak.
    #[arg(long, default_value_t = 3.0)]
    pub control_activity: f64,
    /// Mean activity of tor users against a full-rate user: most only read, a few post
    /// (owner, 2026-12-06: realistic tor users within the byte budget).
    #[arg(long, default_value_t = 0.05)]
    pub tor_activity: f64,
    /// Isolated tor circuits the tor users share.
    #[arg(long, default_value_t = 50)]
    pub circuits: u32,
    /// Threads mining PoW.
    #[arg(long, default_value_t = 4)]
    pub mine_threads: usize,
    /// Bytes through tor per day: tor users' activity is scaled down to stay within it.
    #[arg(long, default_value_t = 3.0)]
    pub max_gb_per_day: f64,
    /// Run time.
    #[arg(long)]
    pub hours: f64,
    /// Length of the baseline/peak/hostile/quiet cycle.
    #[arg(long, default_value_t = 21_600)]
    pub cycle_secs: u64,
    /// Share of users that turn hostile in the hostile phase.
    #[arg(long, default_value_t = 0.02)]
    pub hostile: f64,
    /// Users started per second.
    #[arg(long, default_value_t = 10.0)]
    pub ramp: f64,
    /// PoW the users mine before the relay asks for more.
    #[arg(long, default_value_t = 16)]
    pub pow_bits: u8,
    /// Output directory.
    #[arg(long)]
    pub out: PathBuf,
}

/// Highest PoW a user re-mines to, and how often (the client's `MAX_REMINE_BITS` and attempts).
const MAX_REMINE_BITS: u8 = 24;
const REMINE_ATTEMPTS: u8 = 2;
/// NIP-17 gift-wrap PoW (the relay's kind 1059 minimum).
const WRAP_BITS: u8 = 20;
/// One published event in this many is tracked for delivery latency.
const TRACK_EVERY: u64 = 4;

/// Per-route counters: index 0 control, 1 tor.
#[derive(Default)]
struct PerRoute {
    up: AtomicU64,
    connects: AtomicU64,
    connect_fail: AtomicU64,
    disconnects: AtomicU64,
    cutoffs: AtomicU64,
    sent: AtomicU64,
    accepted: AtomicU64,
    duplicate: AtomicU64,
    refused_pow: AtomicU64,
    refused_rate: AtomicU64,
    refused_other: AtomicU64,
    remined: AtomicU64,
    remine_failed: AtomicU64,
    no_ok: AtomicU64,
    received: AtomicU64,
    bytes: AtomicU64,
    auth_ok: AtomicU64,
    auth_fail: AtomicU64,
    neg_ok: AtomicU64,
    neg_err: AtomicU64,
    neg_fetched: AtomicU64,
    closed: AtomicU64,
}

const COUNTERS: [&str; 22] = [
    "up",
    "connects",
    "connect_fail",
    "disconnects",
    "cutoffs",
    "sent",
    "accepted",
    "duplicate",
    "refused_pow",
    "refused_rate",
    "refused_other",
    "remined",
    "remine_failed",
    "no_ok",
    "received",
    "bytes",
    "auth_ok",
    "auth_fail",
    "neg_ok",
    "neg_err",
    "neg_fetched",
    "closed",
];

impl PerRoute {
    fn values(&self) -> [u64; 22] {
        let l = |a: &AtomicU64| a.load(Ordering::Relaxed);
        [
            l(&self.up),
            l(&self.connects),
            l(&self.connect_fail),
            l(&self.disconnects),
            l(&self.cutoffs),
            l(&self.sent),
            l(&self.accepted),
            l(&self.duplicate),
            l(&self.refused_pow),
            l(&self.refused_rate),
            l(&self.refused_other),
            l(&self.remined),
            l(&self.remine_failed),
            l(&self.no_ok),
            l(&self.received),
            l(&self.bytes),
            l(&self.auth_ok),
            l(&self.auth_fail),
            l(&self.neg_ok),
            l(&self.neg_err),
            l(&self.neg_fetched),
            l(&self.closed),
        ]
    }
}

/// Latency histograms, per minute and for the whole run (calm: every phase but hostile).
#[derive(Default, Clone)]
struct Hists {
    /// Publish to live delivery, `[publisher route][receiver route]`.
    live: [[Hist; 2]; 2],
    ok: [Hist; 2],
    eose: [Hist; 2],
}

impl Hists {
    fn merge(&mut self, o: &Hists) {
        for p in 0..2 {
            for r in 0..2 {
                self.live[p][r].merge(&o.live[p][r]);
            }
            self.ok[p].merge(&o.ok[p]);
            self.eose[p].merge(&o.eose[p]);
        }
    }
}

#[derive(Default)]
struct Metrics {
    route: [PerRoute; 2],
    mine_drops: AtomicU64,
    /// Shared with the mining threads.
    mine_micros: Arc<AtomicU64>,
    hostile_sent: AtomicU64,
    hostile_cutoffs: AtomicU64,
    minute: Mutex<Hists>,
    calm: Mutex<Hists>,
    hostile: Mutex<Hists>,
}

struct Group {
    h: String,
    /// Only control users: 1–2 MiB messages are sent here (never through tor).
    big: bool,
}

#[derive(Clone, Copy)]
enum Hostile {
    Junk,
    Forged,
    SlowReader,
    BroadSubs,
    MaxValues,
}

struct User {
    i: usize,
    keys: Keys,
    route: Route,
    follows: Vec<PublicKey>,
    groups: Vec<usize>,
    hostile: Option<Hostile>,
    /// Activity against a full-rate user.
    weight: f64,
}

/// A bounded pool of mining threads; a full queue drops the job (a client that cannot keep
/// up gives up on the post).
struct Miner {
    tx: std::sync::mpsc::SyncSender<Box<dyn FnOnce() + Send>>,
}

impl Miner {
    fn new(threads: usize) -> Self {
        let (tx, rx) = std::sync::mpsc::sync_channel::<Box<dyn FnOnce() + Send>>(64 * threads);
        let rx = Arc::new(Mutex::new(rx));
        for _ in 0..threads {
            let rx = rx.clone();
            std::thread::spawn(move || {
                loop {
                    let job = rx.lock().unwrap().recv();
                    match job {
                        Ok(job) => job(),
                        Err(_) => return,
                    }
                }
            });
        }
        Self { tx }
    }

    fn submit(&self, job: Box<dyn FnOnce() + Send>) -> bool {
        self.tx.try_send(job).is_ok()
    }
}

struct World {
    target: Target,
    start: Instant,
    end: Instant,
    cycle: Duration,
    pow_bits: u8,
    users: Vec<PublicKey>,
    groups: Vec<Group>,
    recent: Mutex<VecDeque<(EventId, PublicKey)>>,
    /// Sampled published events: when they were sent, and through which route.
    tracked: Mutex<HashMap<EventId, (Instant, usize)>>,
    m: Metrics,
    miner: Miner,
    tor_bytes_per_sec: f64,
}

impl World {
    fn phase(&self) -> Phase {
        Phase::at(self.start.elapsed(), self.cycle)
    }

    fn phase_end(&self) -> Instant {
        self.start + Phase::ends(self.start.elapsed(), self.cycle)
    }

    /// Activity multiplier for honest users: the phase, and for tor users the byte budget.
    fn activity(&self, tor: bool) -> f64 {
        let mut a = self.phase().activity();
        if tor {
            // The budget so far (plus 50 MB of slack for the start) against what was used.
            let allowed = self.tor_bytes_per_sec * self.start.elapsed().as_secs_f64() + 50e6;
            let used = self.m.route[1].bytes.load(Ordering::Relaxed) as f64;
            a *= (allowed / used.max(1.0)).clamp(0.05, 1.0);
        }
        a
    }

    fn hists(&self) -> &Mutex<Hists> {
        if self.phase() == Phase::Hostile {
            &self.m.hostile
        } else {
            &self.m.calm
        }
    }

    fn record(&self, f: impl Fn(&mut Hists)) {
        f(&mut self.m.minute.lock().unwrap());
        f(&mut self.hists().lock().unwrap());
    }
}

/// xorshift64*, seeded per user.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;
        Self((seed.wrapping_add(1) ^ t).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
    /// Exponential wait for `per_hour` events an hour.
    fn wait(&mut self, per_hour: f64) -> Duration {
        let rate = per_hour.max(1e-6) / 3600.0;
        Duration::from_secs_f64((-(1.0 - self.unit()).ln() / rate).min(6.0 * 3600.0))
    }
    fn text(&mut self, len: usize) -> String {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        (0..len).map(|_| A[self.below(64)] as char).collect()
    }
}

fn now() -> u64 {
    Timestamp::now().as_secs()
}

fn hex32(b: &[u8; 32]) -> String {
    b.iter().fold(String::with_capacity(64), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

pub async fn run(a: Args) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(&a.out)?;
    let socks = match &a.target.tor_socks {
        Some(p) if a.users > 0 => Some(client::socks(p).await.map_err(|e| e.to_string())?),
        _ if a.users > 0 => return Err("tor users need --tor-socks".into()),
        _ => None,
    };
    if a.control > 0 && a.target.relay_socket.is_none() {
        return Err("control users need --relay-socket".into());
    }
    let n = a.users + a.control;
    let mut rng = Rng::new(7);
    let keys: Vec<Keys> = (0..n).map(|_| Keys::generate()).collect();
    let pubkeys: Vec<PublicKey> = keys.iter().map(|k| k.public_key()).collect();
    // Groups stay on one route (their traffic would otherwise cross the tor byte budget):
    // 25 of tor users, 10 of control users and 5 of control users with 1–2 MiB messages.
    let mut groups = Vec::new();
    let mut members: Vec<Vec<usize>> = vec![Vec::new(); n];
    for g in 0..40 {
        let big = g >= 35;
        let pool: Vec<usize> = if g < 25 {
            (0..a.users).collect()
        } else {
            (a.users..n).collect()
        };
        if pool.is_empty() {
            continue;
        }
        let size = (20 + rng.below(81)).min(pool.len());
        let mut h = [0u8; 32];
        h[..8].copy_from_slice(&rng.next().to_be_bytes());
        h[8..16].copy_from_slice(&rng.next().to_be_bytes());
        groups.push(Group { h: hex32(&h), big });
        for _ in 0..size {
            let u = pool[rng.below(pool.len())];
            if !members[u].contains(&(groups.len() - 1)) && members[u].len() < 3 {
                members[u].push(groups.len() - 1);
            }
        }
    }
    let hostile_every = if a.hostile > 0.0 {
        (1.0 / a.hostile).round() as usize
    } else {
        usize::MAX
    };
    let start = Instant::now();
    let world = Arc::new(World {
        target: a.target.clone(),
        start,
        end: start + Duration::from_secs_f64(a.hours * 3600.0),
        cycle: Duration::from_secs(a.cycle_secs),
        pow_bits: a.pow_bits,
        users: pubkeys.clone(),
        groups,
        recent: Mutex::new(VecDeque::new()),
        tracked: Mutex::new(HashMap::new()),
        m: Metrics::default(),
        miner: Miner::new(a.mine_threads),
        tor_bytes_per_sec: a.max_gb_per_day * 1e9 / 86_400.0,
    });
    let writer = tokio::spawn(write_minutes(world.clone(), a.out.join("load.csv")));
    let mut tasks = Vec::with_capacity(n);
    for (i, k) in keys.into_iter().enumerate() {
        let route = if i < a.users {
            Route::Tor {
                socks: socks.clone().expect("checked above"),
                circuit: (i as u32) % a.circuits.max(1),
            }
        } else {
            Route::Direct(a.target.relay_socket.clone().expect("checked above"))
        };
        // Follows stay mostly on the user's own route; the few across it measure
        // tor-to-control and control-to-tor delivery.
        let tor = i < a.users;
        let pick = |rng: &mut Rng, own: bool| {
            // `own == tor`: the tor users' range; otherwise the control users'.
            let (lo, hi) = if own == tor {
                (0, a.users)
            } else {
                (a.users, n)
            };
            (hi > lo).then(|| pubkeys[lo + rng.below(hi - lo)])
        };
        let across = if tor { 2 } else { 5 };
        let follows = (0..100)
            .filter_map(|j| pick(&mut rng, j >= across))
            .filter(|p| *p != k.public_key())
            .collect();
        // Tor users: 70% mostly read, 25% post now and then, 5% are active; mean `tor_activity`.
        let weight = if tor {
            let w = match rng.below(100) {
                0..70 => 0.01,
                70..95 => 0.06,
                _ => 0.6,
            };
            w * a.tor_activity / 0.052
        } else {
            a.control_activity
        };
        // Through tor only the cheap attacks: a reader of everything costs the byte budget.
        let hostile = (i % hostile_every == hostile_every / 2).then(|| {
            match ((i / hostile_every) % 5, tor) {
                (0, _) => Hostile::Junk,
                (1, _) => Hostile::Forged,
                (2, false) => Hostile::SlowReader,
                (3, false) => Hostile::BroadSubs,
                _ => Hostile::MaxValues,
            }
        });
        let user = User {
            i,
            keys: k,
            route,
            follows,
            groups: std::mem::take(&mut members[i]),
            hostile,
            weight,
        };
        tasks.push(tokio::spawn(user_loop(world.clone(), user)));
        tokio::time::sleep(Duration::from_secs_f64(1.0 / a.ramp.max(0.1))).await;
    }
    for t in tasks {
        let _ = t.await;
    }
    writer.abort();
    write_summary(&world, &a.out.join("load-summary.json"))?;
    Ok(())
}

async fn write_minutes(w: Arc<World>, path: PathBuf) {
    use std::io::Write;
    let Ok(mut f) = std::fs::File::create(&path) else {
        return;
    };
    let mut head = String::from("t,phase");
    for r in ["control", "tor"] {
        for c in COUNTERS {
            let _ = write!(head, ",{r}_{c}");
        }
    }
    head.push_str(",mine_drops,mine_secs,hostile_sent,hostile_cutoffs");
    for p in ["c", "t"] {
        for r in ["c", "t"] {
            let _ = write!(
                head,
                ",live_{p}{r}_n,live_{p}{r}_p50,live_{p}{r}_p99,live_{p}{r}_max"
            );
        }
    }
    for r in ["c", "t"] {
        let _ = write!(head, ",ok_{r}_p50,ok_{r}_p99,eose_{r}_p50,eose_{r}_p99");
    }
    let _ = writeln!(f, "{head}");
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    tick.tick().await;
    loop {
        tick.tick().await;
        let h = std::mem::take(&mut *w.m.minute.lock().unwrap());
        let mut row = format!("{},{}", w.start.elapsed().as_secs(), w.phase().name());
        for r in &w.m.route {
            for v in r.values() {
                let _ = write!(row, ",{v}");
            }
        }
        let _ = write!(
            row,
            ",{},{:.1},{},{}",
            w.m.mine_drops.load(Ordering::Relaxed),
            w.m.mine_micros.load(Ordering::Relaxed) as f64 / 1e6,
            w.m.hostile_sent.load(Ordering::Relaxed),
            w.m.hostile_cutoffs.load(Ordering::Relaxed)
        );
        for by_receiver in &h.live {
            for l in by_receiver {
                let _ = write!(
                    row,
                    ",{},{},{},{}",
                    l.count(),
                    l.quantile(0.5),
                    l.quantile(0.99),
                    l.max()
                );
            }
        }
        for r in 0..2 {
            let _ = write!(
                row,
                ",{},{},{},{}",
                h.ok[r].quantile(0.5),
                h.ok[r].quantile(0.99),
                h.eose[r].quantile(0.5),
                h.eose[r].quantile(0.99)
            );
        }
        let _ = writeln!(f, "{row}");
        let _ = f.flush();
        // Forget tracked events nobody will receive any more.
        w.tracked
            .lock()
            .unwrap()
            .retain(|_, (at, _)| at.elapsed() < Duration::from_secs(600));
    }
}

fn write_summary(w: &World, path: &std::path::Path) -> std::io::Result<()> {
    let hists = |h: &Hists| {
        let mut o = serde_json::Map::new();
        for (p, pn) in ["c", "t"].iter().enumerate() {
            for (r, rn) in ["c", "t"].iter().enumerate() {
                o.insert(format!("live_{pn}{rn}"), h.live[p][r].to_json());
            }
            o.insert(format!("ok_{pn}"), h.ok[p].to_json());
            o.insert(format!("eose_{pn}"), h.eose[p].to_json());
        }
        Value::Object(o)
    };
    let counters = |r: &PerRoute| {
        let mut o = serde_json::Map::new();
        for (k, v) in COUNTERS.iter().zip(r.values()) {
            o.insert((*k).into(), v.into());
        }
        Value::Object(o)
    };
    let mut all = w.m.calm.lock().unwrap().clone();
    all.merge(&w.m.hostile.lock().unwrap());
    let v = json!({
        "seconds": w.start.elapsed().as_secs(),
        "calm": hists(&w.m.calm.lock().unwrap()),
        "hostile": hists(&w.m.hostile.lock().unwrap()),
        "all": hists(&all),
        "control": counters(&w.m.route[0]),
        "tor": counters(&w.m.route[1]),
        "mine_drops": w.m.mine_drops.load(Ordering::Relaxed),
        "hostile_sent": w.m.hostile_sent.load(Ordering::Relaxed),
        "hostile_cutoffs": w.m.hostile_cutoffs.load(Ordering::Relaxed),
    });
    std::fs::write(path, serde_json::to_vec_pretty(&v)?)
}

/// Why a session ended.
enum End {
    /// Scheduled reconnect, or the phase changed for a hostile user.
    Planned,
    /// The run is over.
    Stop,
    /// The relay closed or the stream failed.
    Lost,
}

async fn user_loop(w: Arc<World>, u: User) {
    let mut rng = Rng::new(u.i as u64);
    let r = usize::from(u.route.is_tor());
    let mut seen: VecDeque<(u64, [u8; 32])> = VecDeque::new();
    let mut first = true;
    let mut backoff = Duration::from_secs(5);
    while Instant::now() < w.end {
        let hostile = u.hostile.filter(|_| w.phase() == Phase::Hostile);
        let connected = tokio::time::timeout(
            Duration::from_secs(120),
            client::connect(&u.route, &w.target.onion),
        )
        .await;
        let ws = match connected {
            Ok(Ok(ws)) => ws,
            _ => {
                w.m.route[r].connect_fail.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(backoff + Duration::from_millis(rng.below(5000) as u64)).await;
                backoff = (backoff * 2).min(Duration::from_secs(120));
                continue;
            }
        };
        backoff = Duration::from_secs(5);
        w.m.route[r].connects.fetch_add(1, Ordering::Relaxed);
        w.m.route[r].up.fetch_add(1, Ordering::Relaxed);
        let end = match hostile {
            Some(h) => hostile_session(&w, ws, h, &mut rng, r).await,
            None => {
                let mut s = Session::new(&w, &u, ws, &mut rng);
                s.run(&mut seen, first).await
            }
        };
        first = false;
        w.m.route[r].up.fetch_sub(1, Ordering::Relaxed);
        w.m.route[r].disconnects.fetch_add(1, Ordering::Relaxed);
        match end {
            End::Stop => return,
            End::Planned => {}
            End::Lost => {
                tokio::time::sleep(Duration::from_millis(500 + rng.below(5000) as u64)).await
            }
        }
    }
}

/// An event waiting for the relay's `OK`.
struct Pending {
    sent: Instant,
    /// The unmined event, for a re-mine (`None`: never re-mined, as wraps are not).
    unmined: Option<UnsignedEvent>,
    attempts: u8,
}

struct Session<'a> {
    w: &'a World,
    u: &'a User,
    r: usize,
    tx: futures_util::stream::SplitSink<client::Ws, Message>,
    rx: futures_util::stream::SplitStream<client::Ws>,
    rng: &'a mut Rng,
    pending: HashMap<EventId, Pending>,
    reqs: HashMap<String, Instant>,
    /// Subscriptions past their `EOSE`: only their events are live deliveries.
    live: std::collections::HashSet<String>,
    auth: Option<EventId>,
    mined_tx: tokio::sync::mpsc::UnboundedSender<(Event, Option<UnsignedEvent>, u8)>,
    mined_rx: tokio::sync::mpsc::UnboundedReceiver<(Event, Option<UnsignedEvent>, u8)>,
}

impl<'a> Session<'a> {
    fn new(w: &'a World, u: &'a User, ws: client::Ws, rng: &'a mut Rng) -> Self {
        let (tx, rx) = ws.split();
        let (mined_tx, mined_rx) = tokio::sync::mpsc::unbounded_channel();
        Self {
            w,
            u,
            r: usize::from(u.route.is_tor()),
            tx,
            rx,
            rng,
            pending: HashMap::new(),
            reqs: HashMap::new(),
            live: std::collections::HashSet::new(),
            auth: None,
            mined_tx,
            mined_rx,
        }
    }

    async fn send(&mut self, v: Value) -> bool {
        let text = v.to_string();
        self.w.m.route[self.r]
            .bytes
            .fetch_add(text.len() as u64, Ordering::Relaxed);
        self.tx.send(Message::text(text)).await.is_ok()
    }

    async fn req(&mut self, id: &str, filters: Vec<Value>) -> bool {
        let mut v = vec![json!("REQ"), json!(id)];
        v.extend(filters);
        self.reqs.insert(id.into(), Instant::now());
        self.send(Value::Array(v)).await
    }

    async fn run(&mut self, seen: &mut VecDeque<(u64, [u8; 32])>, first: bool) -> End {
        let follows: Vec<String> = self.u.follows.iter().map(|p| p.to_hex()).collect();
        let subscribed = self
            .req(
                "f",
                vec![json!({"authors": follows, "kinds": [1, 6, 7], "since": now() - 60, "limit": 20})],
            )
            .await;
        if !subscribed {
            return End::Lost;
        }
        let groups: Vec<String> = self
            .u
            .groups
            .iter()
            .map(|g| self.w.groups[*g].h.clone())
            .collect();
        if !groups.is_empty()
            && !self
                .req(
                    "g",
                    vec![json!({"kinds": [445], "#h": groups, "since": now()})],
                )
                .await
        {
            return End::Lost;
        }
        let thread: Vec<String> = {
            let recent = self.w.recent.lock().unwrap();
            recent
                .iter()
                .rev()
                .take(5)
                .map(|(id, _)| id.to_hex())
                .collect()
        };
        if !thread.is_empty()
            && !self
                .req(
                    "t",
                    vec![json!({"kinds": [1, 7], "#e": thread, "since": now()})],
                )
                .await
        {
            return End::Lost;
        }
        if !first && !seen.is_empty() && !self.catch_up(seen).await {
            return End::Lost;
        }
        let deadline = Instant::now() + self.rng.wait(1.0).min(self.w.end - Instant::now());
        let mut next = Instant::now() + self.next_wait();
        loop {
            tokio::select! {
                m = self.rx.next() => {
                    let Some(Ok(m)) = m else { return End::Lost };
                    if let Message::Text(t) = m
                        && !self.incoming(t.as_str(), seen).await
                    {
                        return End::Lost;
                    }
                }
                Some((ev, unmined, attempts)) = self.mined_rx.recv() => {
                    if !self.publish(ev, unmined, attempts).await {
                        return End::Lost;
                    }
                }
                () = tokio::time::sleep_until(next) => {
                    self.act();
                    next = Instant::now() + self.next_wait();
                }
                () = tokio::time::sleep_until(deadline) => {
                    let _ = self.tx.send(Message::Close(None)).await;
                    self.expire();
                    return if Instant::now() >= self.w.end { End::Stop } else { End::Planned };
                }
            }
            // A user that turns hostile starts again in its hostile role.
            if self.u.hostile.is_some() && self.w.phase() == Phase::Hostile {
                let _ = self.tx.send(Message::Close(None)).await;
                self.expire();
                return End::Planned;
            }
        }
    }

    /// Count events still waiting for an `OK` when the session ends.
    fn expire(&mut self) {
        let n = self.pending.len() as u64;
        self.w.m.route[self.r].no_ok.fetch_add(n, Ordering::Relaxed);
        self.pending.clear();
    }

    fn rates(&self) -> [f64; 5] {
        let g = self.u.groups.len() as f64;
        // notes, replies, reactions, DMs, group messages per hour.
        [3.0, 2.0, 6.0, 0.5, 2.0 * g]
    }

    fn next_wait(&mut self) -> Duration {
        let total: f64 = self.rates().iter().sum::<f64>()
            * self.u.weight
            * self.w.activity(self.u.route.is_tor());
        self.rng.wait(total)
    }

    /// Start one action: build the event and hand it to the miner.
    fn act(&mut self) {
        let rates = self.rates();
        let mut pick = self.rng.unit() * rates.iter().sum::<f64>();
        let mut action = 0;
        for (i, r) in rates.iter().enumerate() {
            if pick < *r {
                action = i;
                break;
            }
            pick -= r;
        }
        let keys = self.u.keys.clone();
        let target = {
            let recent = self.w.recent.lock().unwrap();
            (!recent.is_empty()).then(|| recent[self.rng.below(recent.len())])
        };
        let tx = self.mined_tx.clone();
        let bits = self.w.pow_bits;
        let at = Timestamp::from_secs(now());
        match action {
            0..=2 => {
                let b = match (action, target) {
                    (1, Some((id, author))) => EventBuilder::new(Kind::TextNote, self.rng.text(80))
                        .tags([
                            Tag::parse(["e", &id.to_hex(), "", "reply"]).expect("tag"),
                            Tag::public_key(author),
                        ]),
                    (2, Some((id, author))) => EventBuilder::new(Kind::Reaction, "+")
                        .tags([Tag::event(id), Tag::public_key(author)]),
                    _ => EventBuilder::new(Kind::TextNote, format!("soak {}", self.rng.text(60))),
                };
                let unsigned = b.custom_created_at(at).finalize_unsigned(keys.public_key());
                self.mine(keys, unsigned, bits, 0, tx);
            }
            3 => {
                let peer = self.w.users[self.rng.below(self.w.users.len())];
                let text = self.rng.text(120);
                let mut seed = self.rng.next();
                let micros = self.w.m.mine_micros.clone();
                let job = Box::new(move || {
                    let t = std::time::Instant::now();
                    let Ok(rumor) = ungov_core::dm::rumor(&keys.public_key(), &peer, &text, now())
                    else {
                        return;
                    };
                    let mut rng = move || {
                        seed ^= seed << 13;
                        seed ^= seed >> 7;
                        seed ^= seed << 17;
                        seed
                    };
                    if let Ok(wrap) =
                        ungov_core::dm::wrap(&keys, &rumor, &peer, WRAP_BITS, now(), &mut rng)
                    {
                        let _ = tx.send((wrap, None, 0));
                    }
                    micros.fetch_add(t.elapsed().as_micros() as u64, Ordering::Relaxed);
                });
                if !self.w.miner.submit(job) {
                    self.w.m.mine_drops.fetch_add(1, Ordering::Relaxed);
                }
            }
            _ => {
                let Some(&g) = self.u.groups.get(self.rng.below(self.u.groups.len())) else {
                    return;
                };
                let group = &self.w.groups[g];
                let len = match self.rng.below(100) {
                    0 if group.big => 1_000_000 + self.rng.below(1_000_000),
                    0..=29 => 1000 + self.rng.below(3000),
                    _ => 200 + self.rng.below(400),
                };
                // Marmot signs 445s with a fresh key each time; no PoW (minimum 0).
                let content = self.rng.text(len);
                let ev = EventBuilder::new(Kind::Custom(445), content)
                    .tag(Tag::parse(["h", &group.h]).expect("tag"))
                    .custom_created_at(at)
                    .finalize(&Keys::generate());
                if let Ok(ev) = ev {
                    let _ = tx.send((ev, None, 0));
                }
            }
        }
    }

    fn mine(
        &self,
        keys: Keys,
        unsigned: UnsignedEvent,
        bits: u8,
        attempts: u8,
        tx: tokio::sync::mpsc::UnboundedSender<(Event, Option<UnsignedEvent>, u8)>,
    ) {
        let micros = self.w.m.mine_micros.clone();
        let job = Box::new(move || {
            let t = std::time::Instant::now();
            let mined = match std::num::NonZeroU8::new(bits) {
                Some(b) => match SingleThreadPow.compute(unsigned.clone(), b) {
                    Ok(e) => e,
                    Err(never) => match never {},
                },
                None => unsigned.clone(),
            };
            micros.fetch_add(t.elapsed().as_micros() as u64, Ordering::Relaxed);
            if let Ok(ev) = keys.sign_event(mined) {
                let _ = tx.send((ev, Some(unsigned), attempts));
            }
        });
        if !self.w.miner.submit(job) {
            self.w.m.mine_drops.fetch_add(1, Ordering::Relaxed);
        }
    }

    async fn publish(&mut self, ev: Event, unmined: Option<UnsignedEvent>, attempts: u8) -> bool {
        let id = ev.id;
        if u64::from(id.as_bytes()[31]).is_multiple_of(TRACK_EVERY) {
            self.w
                .tracked
                .lock()
                .unwrap()
                .insert(id, (Instant::now(), self.r));
        }
        if ev.kind == Kind::TextNote {
            let mut recent = self.w.recent.lock().unwrap();
            recent.push_back((id, ev.pubkey));
            if recent.len() > 500 {
                recent.pop_front();
            }
        }
        self.pending.insert(
            id,
            Pending {
                sent: Instant::now(),
                unmined,
                attempts,
            },
        );
        self.w.m.route[self.r].sent.fetch_add(1, Ordering::Relaxed);
        self.send(json!(["EVENT", ev])).await
    }

    /// Handle one relay message; `false` if the session must end.
    async fn incoming(&mut self, text: &str, seen: &mut VecDeque<(u64, [u8; 32])>) -> bool {
        let rm = &self.w.m.route[self.r];
        rm.bytes.fetch_add(text.len() as u64, Ordering::Relaxed);
        let Ok(m) = Incoming::parse(text) else {
            return true;
        };
        match m.kind.as_str() {
            "EVENT" => {
                rm.received.fetch_add(1, Ordering::Relaxed);
                let Some(ev) = m.rest.get(1).and_then(|e| Event::from_json(e.get()).ok()) else {
                    return true;
                };
                let live = m.str(0).is_some_and(|s| s != "x" && self.live.contains(&s));
                let tracked = live.then(|| self.w.tracked.lock().unwrap().get(&ev.id).copied());
                if let Some(Some((at, from))) = tracked {
                    let r = self.r;
                    self.w.record(|h| h.live[from][r].add(at.elapsed()));
                }
                if ev.kind == Kind::TextNote && self.u.follows.contains(&ev.pubkey) {
                    seen.push_back((ev.created_at.as_secs(), ev.id.to_bytes()));
                    if seen.len() > 2000 {
                        seen.pop_front();
                    }
                }
            }
            "EOSE" => {
                if let Some(s) = m.str(0) {
                    self.live.insert(s);
                }
                if let Some(at) = m.str(0).and_then(|s| self.reqs.remove(&s)) {
                    let r = self.r;
                    self.w.record(|h| h.eose[r].add(at.elapsed()));
                }
            }
            "OK" => {
                let Some(id) = m.str(0).and_then(|s| EventId::from_hex(&s).ok()) else {
                    return true;
                };
                if self.auth == Some(id) {
                    self.auth = None;
                    let accepted = m.ok_for(&id.to_hex()) == Some(Ok(()));
                    if accepted {
                        rm.auth_ok.fetch_add(1, Ordering::Relaxed);
                        let me = self.u.keys.public_key().to_hex();
                        return self
                            .req(
                                "i",
                                vec![json!({"kinds": [1059], "#p": [me], "since": now() - 3600})],
                            )
                            .await;
                    }
                    rm.auth_fail.fetch_add(1, Ordering::Relaxed);
                    return true;
                }
                let Some(p) = self.pending.remove(&id) else {
                    return true;
                };
                let r = self.r;
                self.w.record(|h| h.ok[r].add(p.sent.elapsed()));
                match m.ok_for(&id.to_hex()) {
                    Some(Ok(())) => {
                        rm.accepted.fetch_add(1, Ordering::Relaxed);
                    }
                    Some(Err(reason)) => self.refused(&reason, p),
                    None => {}
                }
            }
            "AUTH" => {
                if let (Some(challenge), Ok(relay)) = (
                    m.str(0),
                    RelayUrl::parse(&format!("ws://{}", self.w.target.onion)),
                ) {
                    let ev = ClientAuthentication::new(challenge, relay)
                        .into_event_builder()
                        .finalize(&self.u.keys);
                    if let Ok(ev) = ev {
                        self.auth = Some(ev.id);
                        return self.send(json!(["AUTH", ev])).await;
                    }
                }
            }
            "NOTICE" => {
                if m.str(0).is_some_and(|n| n.contains("too slow")) {
                    rm.cutoffs.fetch_add(1, Ordering::Relaxed);
                }
            }
            "CLOSED" => {
                rm.closed.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
        true
    }

    fn refused(&mut self, reason: &str, p: Pending) {
        let rm = &self.w.m.route[self.r];
        if reason.starts_with("duplicate:") {
            rm.duplicate.fetch_add(1, Ordering::Relaxed);
        } else if reason.starts_with("rate-limited:") {
            rm.refused_rate.fetch_add(1, Ordering::Relaxed);
        } else if let Some(bits) = parse_pow_refusal(reason) {
            rm.refused_pow.fetch_add(1, Ordering::Relaxed);
            match p.unmined {
                Some(unmined) if p.attempts < REMINE_ATTEMPTS && bits <= MAX_REMINE_BITS => {
                    rm.remined.fetch_add(1, Ordering::Relaxed);
                    let tx = self.mined_tx.clone();
                    self.mine(self.u.keys.clone(), unmined, bits, p.attempts + 1, tx);
                }
                Some(_) => {
                    rm.remine_failed.fetch_add(1, Ordering::Relaxed);
                }
                None => {}
            }
        } else {
            rm.refused_other.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// NIP-77 catch-up on the follows' notes, then fetch what is missing (at most 200).
    async fn catch_up(&mut self, seen: &mut VecDeque<(u64, [u8; 32])>) -> bool {
        let rm = &self.w.m.route[self.r];
        let items = seen.iter().copied().collect();
        let Ok((mut neg, first)) = NegClient::new(items) else {
            return true;
        };
        let follows: Vec<String> = self.u.follows.iter().map(|p| p.to_hex()).collect();
        let filter = json!({"authors": follows, "kinds": [1]});
        if !self
            .send(json!(["NEG-OPEN", "n", filter, hex(&first)]))
            .await
        {
            return false;
        }
        let deadline = Instant::now() + Duration::from_secs(90);
        loop {
            let m = match tokio::time::timeout_at(deadline, self.rx.next()).await {
                Ok(Some(Ok(Message::Text(t)))) => t,
                Ok(Some(Ok(_))) => continue,
                Ok(_) => return false,
                Err(_) => {
                    rm.neg_err.fetch_add(1, Ordering::Relaxed);
                    return true;
                }
            };
            let text = m.as_str().to_owned();
            let Ok(msg) = Incoming::parse(&text) else {
                continue;
            };
            if msg.str(0).as_deref() != Some("n") {
                if !self.incoming(&text, seen).await {
                    return false;
                }
                continue;
            }
            match msg.kind.as_str() {
                "NEG-MSG" => {
                    let step = msg.str(1).map(|h| neg.step(&h));
                    match step {
                        Some(Ok(Some(next))) => {
                            if !self.send(json!(["NEG-MSG", "n", hex(&next)])).await {
                                return false;
                            }
                        }
                        Some(Ok(None)) => break,
                        _ => {
                            rm.neg_err.fetch_add(1, Ordering::Relaxed);
                            return self.send(json!(["NEG-CLOSE", "n"])).await;
                        }
                    }
                }
                _ => {
                    rm.neg_err.fetch_add(1, Ordering::Relaxed);
                    return true;
                }
            }
        }
        let _ = self.send(json!(["NEG-CLOSE", "n"])).await;
        rm.neg_ok.fetch_add(1, Ordering::Relaxed);
        let (_, need) = neg.finish();
        if need.is_empty() {
            return true;
        }
        let ids: Vec<String> = need.iter().take(200).map(EventId::to_hex).collect();
        rm.neg_fetched
            .fetch_add(ids.len() as u64, Ordering::Relaxed);
        self.req("x", vec![json!({"ids": ids})]).await
    }
}

fn hex(b: &[u8]) -> String {
    b.iter()
        .fold(String::with_capacity(b.len() * 2), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
}

/// A hostile user's session, until the hostile phase ends or the relay drops it.
async fn hostile_session(w: &World, ws: client::Ws, h: Hostile, rng: &mut Rng, r: usize) -> End {
    let (mut tx, mut rx) = ws.split();
    let until = w.phase_end().min(w.end);
    let sent = &w.m.hostile_sent;
    let send = async |tx: &mut futures_util::stream::SplitSink<client::Ws, Message>, v: String| {
        sent.fetch_add(1, Ordering::Relaxed);
        tx.send(Message::text(v)).await.is_ok()
    };
    match h {
        Hostile::SlowReader => {
            // Subscribe to everything, then never read: the relay must cut this off alone.
            let _ = send(
                &mut tx,
                json!(["REQ", "all", {"kinds": [1, 6, 7, 445]}]).to_string(),
            )
            .await;
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                if Instant::now() >= until {
                    return if Instant::now() >= w.end {
                        End::Stop
                    } else {
                        End::Planned
                    };
                }
                // A ping keeps the stream honest about whether the relay is still there.
                if tx.send(Message::Ping(Vec::new().into())).await.is_err() {
                    w.m.hostile_cutoffs.fetch_add(1, Ordering::Relaxed);
                    return End::Lost;
                }
            }
        }
        Hostile::BroadSubs | Hostile::MaxValues => {
            for i in 0..20 {
                let filter = if matches!(h, Hostile::BroadSubs) {
                    json!({"kinds": [1]})
                } else {
                    let authors: Vec<String> = (0..499)
                        .map(|_| Keys::generate().public_key().to_hex())
                        .collect();
                    json!({"authors": authors, "kinds": [1]})
                };
                if !send(&mut tx, json!(["REQ", format!("h{i}"), filter]).to_string()).await {
                    return End::Lost;
                }
            }
        }
        Hostile::Junk | Hostile::Forged => {}
    }
    let mut tick = tokio::time::interval(Duration::from_millis(1000));
    loop {
        tokio::select! {
            m = rx.next() => {
                match m {
                    Some(Ok(Message::Text(t))) => {
                        w.m.route[r].bytes.fetch_add(t.len() as u64, Ordering::Relaxed);
                        if t.as_str().contains("too slow") {
                            w.m.hostile_cutoffs.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Some(Ok(_)) => {}
                    _ => return End::Lost,
                }
            }
            _ = tick.tick() => {
                if Instant::now() >= until {
                    let _ = tx.send(Message::Close(None)).await;
                    return if Instant::now() >= w.end { End::Stop } else { End::Planned };
                }
                let msg = match h {
                    Hostile::Junk => match rng.below(4) {
                        0 => "not json".to_owned(),
                        1 => json!(["EVENT"]).to_string(),
                        2 => json!(["REQ", "x", {"kinds": "a"}]).to_string(),
                        _ => rng.text(1000),
                    },
                    Hostile::Forged => {
                        let pk = Keys::generate().public_key().to_hex();
                        json!(["EVENT", {
                            "id": "0".repeat(64), "pubkey": pk, "created_at": now(), "kind": 1,
                            "tags": [], "content": rng.text(40), "sig": "0".repeat(128)
                        }])
                        .to_string()
                    }
                    _ => continue,
                };
                if !send(&mut tx, msg).await {
                    return End::Lost;
                }
            }
        }
    }
}
