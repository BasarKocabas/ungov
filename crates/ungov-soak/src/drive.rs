//! Four real `ungov-cored` daemons: `a` and `b` with embedded Arti, `c` and `d` hardened
//! (`--tor-socks`, sandboxed) through the soak's tor. They follow each other, share a group
//! with one channel, and every few minutes each posts a note, sends a DM to the next and
//! writes in the group and the channel; every item must reach its recipients in time. Once a
//! cycle one daemon is locked and unlocked and another restarted.
//!
//! Writes `deliveries.csv` (one row per item and recipient), `health.csv` (each daemon's
//! view of the relay, each minute), `events.log` (setup steps, restarts, unexpected exits)
//! and `pids` (for `sample`).

use std::io::Write as _;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::process::{Child, Command};
use tokio::time::Instant;
use ungov_proto::OnionV3Addr;

#[derive(clap::Args)]
pub struct Args {
    /// The `ungov-cored` binary.
    #[arg(long)]
    pub cored: PathBuf,
    /// Working directory (one subdirectory per daemon, and the output files).
    #[arg(long)]
    pub dir: PathBuf,
    #[arg(long)]
    pub onion: OnionV3Addr,
    /// Tor's SOCKS socket, for the hardened daemons.
    #[arg(long)]
    pub tor_socks: PathBuf,
    #[arg(long)]
    pub hours: f64,
    #[arg(long, default_value_t = 21_600)]
    pub cycle_secs: u64,
    /// Between rounds of posting.
    #[arg(long, default_value_t = 300)]
    pub interval_secs: u64,
    /// How long an item may take to arrive.
    #[arg(long, default_value_t = 120)]
    pub deliver_secs: u64,
}

const NAMES: [&str; 4] = ["a", "b", "c", "d"];
type Error = Box<dyn std::error::Error>;

struct Daemon {
    name: &'static str,
    hardened: bool,
    root: PathBuf,
    child: Option<Child>,
    id: i64,
    npub: String,
    nprofile: String,
    /// When it last came back (restart or unlock): misses before then are not counted.
    up_since: Instant,
    /// Stopped or locked on purpose.
    paused: bool,
}

impl Daemon {
    fn sock(&self) -> PathBuf {
        self.root.join("run/core.sock")
    }
}

struct Ctx {
    a: Args,
    pass: String,
    events: std::fs::File,
    start: Instant,
}

impl Ctx {
    fn log(&mut self, what: &str) {
        let _ = writeln!(self.events, "{} {what}", self.start.elapsed().as_secs());
        let _ = self.events.flush();
        eprintln!("drive: {what}");
    }
}

/// One IPC call with a timeout (the client is blocking).
async fn call(sock: &Path, method: &str, params: Value) -> Result<Value, String> {
    let (sock, method) = (sock.to_owned(), method.to_owned());
    tokio::task::spawn_blocking(move || {
        let mut c = ungov_ipc::Client::connect(&sock).map_err(|e| format!("connect: {e}"))?;
        c.set_read_timeout(Some(Duration::from_secs(180)))
            .map_err(|e| e.to_string())?;
        c.call::<_, Value>(&method, &params)
            .map_err(|e| format!("{method}: {e}"))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Ask until `done` holds, at most `secs`.
async fn until(
    sock: &Path,
    method: &str,
    params: Value,
    secs: u64,
    done: impl Fn(&Value) -> bool,
) -> Result<Value, String> {
    let deadline = Instant::now() + Duration::from_secs(secs);
    let mut last = String::new();
    while Instant::now() < deadline {
        match call(sock, method, params.clone()).await {
            Ok(v) if done(&v) => return Ok(v),
            Ok(_) => {}
            Err(e) => last = e,
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    Err(format!("{method}: not done after {secs} s ({last})"))
}

fn private_dir(p: &Path) -> std::io::Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(p)
}

async fn start(ctx: &Ctx, d: &mut Daemon) -> Result<(), Error> {
    // Only the root: the daemon creates (and, hardened, marks as its own) the rest.
    private_dir(&d.root)?;
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(d.root.join("cored.log"))?;
    let mut cmd = Command::new(&ctx.a.cored);
    cmd.arg("--data-dir")
        .arg(d.root.join("data"))
        .arg("--socket")
        .arg(d.sock())
        .arg("--config")
        .arg(d.root.join("config/config.toml"))
        .stdout(log.try_clone()?)
        .stderr(log)
        .kill_on_drop(true);
    if d.hardened {
        cmd.arg("--tor-socks").arg(&ctx.a.tor_socks);
    }
    d.child = Some(cmd.spawn()?);
    until(&d.sock(), "status.get", json!({}), 60, |_| true).await?;
    Ok(())
}

fn pids(ctx: &Ctx, ds: &[Daemon]) {
    let text: String = ds
        .iter()
        .filter_map(|d| Some(format!("{} {}\n", d.name, d.child.as_ref()?.id()?)))
        .collect();
    let _ = std::fs::write(ctx.a.dir.join("pids"), text);
}

async fn unlock(ctx: &Ctx, d: &Daemon) -> Result<(), String> {
    call(&d.sock(), "vault.unlock", json!({"passphrase": ctx.pass})).await?;
    Ok(())
}

/// Stop a daemon the way systemd would (SIGTERM), wait, start it again and unlock it.
async fn restart(ctx: &mut Ctx, ds: &mut [Daemon], i: usize) {
    let d = &mut ds[i];
    d.paused = true;
    if let Some(mut child) = d.child.take() {
        if let Some(pid) = child.id() {
            let _ = std::process::Command::new("kill")
                .arg("-TERM")
                .arg(pid.to_string())
                .status();
        }
        let waited = tokio::time::timeout(Duration::from_secs(60), child.wait()).await;
        if waited.is_err() {
            let _ = child.kill().await;
            ctx.log(&format!("restart {}: did not stop in 60 s, killed", d.name));
        }
    }
    let name = d.name;
    let r = start(ctx, &mut ds[i]).await;
    let r = match r {
        Ok(()) => unlock(ctx, &ds[i]).await.map_err(Into::into),
        Err(e) => Err(e),
    };
    match r {
        Ok(()) => ctx.log(&format!("restart {name}: up")),
        Err(e) => ctx.log(&format!("restart {name}: FAILED {e}")),
    }
    ds[i].paused = false;
    ds[i].up_since = Instant::now();
    pids(ctx, ds);
}

async fn lock_unlock(ctx: &mut Ctx, ds: &mut [Daemon], i: usize) {
    ds[i].paused = true;
    let name = ds[i].name;
    let r = call(&ds[i].sock(), "vault.lock", json!({})).await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    let r = match r {
        Ok(_) => unlock(ctx, &ds[i]).await,
        Err(e) => Err(e),
    };
    match r {
        Ok(()) => ctx.log(&format!("lock/unlock {name}: ok")),
        Err(e) => ctx.log(&format!("lock/unlock {name}: FAILED {e}")),
    }
    ds[i].paused = false;
    ds[i].up_since = Instant::now();
}

/// Kinds of items checked for delivery.
#[derive(Clone, Copy)]
enum Item {
    Note,
    Dm,
    Group,
    Channel,
}

impl Item {
    fn name(self) -> &'static str {
        match self {
            Self::Note => "note",
            Self::Dm => "dm",
            Self::Group => "group",
            Self::Channel => "channel",
        }
    }
}

struct Check {
    item: Item,
    marker: String,
    from: usize,
    to: usize,
    sent: Instant,
}

/// Whether `to` holds the item, by the text it shows.
async fn arrived(ds: &[Daemon], c: &Check, group: &str, channel: &str) -> bool {
    let d = &ds[c.to];
    let (method, params) = match c.item {
        Item::Note => ("feed.page", json!({"identity": d.id, "limit": 100})),
        Item::Dm => (
            "dm.list",
            json!({"identity": d.id, "peer": ds[c.from].npub}),
        ),
        Item::Group => (
            "group.messages",
            json!({"identity": d.id, "group": group, "limit": 50}),
        ),
        Item::Channel => (
            "group.messages",
            json!({"identity": d.id, "group": group, "channel": channel, "limit": 50}),
        ),
    };
    call(&d.sock(), method, params)
        .await
        .is_ok_and(|v| v.to_string().contains(&c.marker))
}

async fn setup(ctx: &mut Ctx, ds: &mut [Daemon]) -> Result<(String, String), Error> {
    let url = format!("ws://{}", ctx.a.onion);
    for d in ds.iter_mut() {
        start(ctx, d).await?;
        call(&d.sock(), "vault.create", json!({"passphrase": ctx.pass})).await?;
        let me = call(&d.sock(), "identity.create", json!({})).await?;
        d.id = me["id"].as_i64().ok_or("identity.create: no id")?;
        d.npub = me["npub"]
            .as_str()
            .ok_or("identity.create: no npub")?
            .into();
        let share = call(&d.sock(), "identity.share", json!({"identity": d.id})).await?;
        d.nprofile = share["nprofile"].as_str().ok_or("no nprofile")?.into();
        call(
            &d.sock(),
            "relay.add",
            json!({"identity": d.id, "url": url, "read": true, "write": true, "inbox": true}),
        )
        .await?;
    }
    pids(ctx, ds);
    ctx.log("four daemons up, identities and relay added");
    for i in 0..ds.len() {
        for j in 0..ds.len() {
            if i != j {
                let p = json!({"identity": ds[i].id, "contact": ds[j].npub});
                call(&ds[i].sock(), "follow.add", p).await?;
            }
        }
    }
    let t = Instant::now();
    let members: Vec<String> = ds[1..].iter().map(|d| d.nprofile.clone()).collect();
    let created = until(
        &ds[0].sock(),
        "group.create",
        json!({"identity": ds[0].id, "name": "soak", "history": "delete", "members": members}),
        1200,
        |v| v.get("group").is_some(),
    )
    .await?;
    let group = created["group"].as_str().ok_or("no group id")?.to_owned();
    ctx.log(&format!("group created after {} s", t.elapsed().as_secs()));
    for d in &ds[1..] {
        let inv = until(
            &d.sock(),
            "group.invites",
            json!({"identity": d.id}),
            1200,
            |v| v["invites"].as_array().is_some_and(|a| !a.is_empty()),
        )
        .await?;
        let invite = inv["invites"][0]["id"]
            .as_str()
            .ok_or("no invite id")?
            .to_owned();
        call(
            &d.sock(),
            "group.review",
            json!({"identity": d.id, "invite": invite}),
        )
        .await?;
        call(
            &d.sock(),
            "group.confirm",
            json!({"identity": d.id, "invite": invite}),
        )
        .await?;
    }
    ctx.log(&format!("all joined after {} s", t.elapsed().as_secs()));
    let ch = call(
        &ds[0].sock(),
        "channel.add",
        json!({"identity": ds[0].id, "group": group, "name": "soak"}),
    )
    .await?;
    let channel = ch["channel"].as_str().ok_or("no channel id")?.to_owned();
    for d in &ds[1..] {
        until(
            &d.sock(),
            "channel.list",
            json!({"identity": d.id, "group": group}),
            1200,
            |v| v.to_string().contains(&channel),
        )
        .await?;
    }
    ctx.log(&format!(
        "channel seen by all after {} s",
        t.elapsed().as_secs()
    ));
    Ok((group, channel))
}

pub async fn run(a: Args) -> Result<(), Error> {
    private_dir(&a.dir)?;
    let events = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(a.dir.join("events.log"))?;
    let pass = format!("soak passphrase {}", std::process::id());
    let start_at = Instant::now();
    let end = start_at + Duration::from_secs_f64(a.hours * 3600.0);
    let cycle = Duration::from_secs(a.cycle_secs);
    let mut ctx = Ctx {
        pass,
        events,
        start: start_at,
        a,
    };
    let mut ds: Vec<Daemon> = NAMES
        .iter()
        .enumerate()
        .map(|(i, n)| Daemon {
            name: n,
            hardened: i >= 2,
            root: ctx.a.dir.join(n),
            child: None,
            id: 0,
            npub: String::new(),
            nprofile: String::new(),
            up_since: Instant::now(),
            paused: false,
        })
        .collect();
    let (group, channel) = match setup(&mut ctx, &mut ds).await {
        Ok(x) => x,
        Err(e) => {
            ctx.log(&format!("setup FAILED: {e}"));
            return Err(e);
        }
    };
    let mut deliveries = std::fs::File::create(ctx.a.dir.join("deliveries.csv"))?;
    writeln!(deliveries, "t,item,from,to,seq,latency_ms")?;
    let mut health = std::fs::File::create(ctx.a.dir.join("health.csv"))?;
    writeln!(health, "t,daemon,queued,failed,synced_ago,error")?;
    let mut checks: Vec<Check> = Vec::new();
    let mut seq = 0u64;
    let mut next_round = Instant::now();
    let mut next_health = Instant::now();
    let mut done_events: (u64, u64) = (0, 0);
    let deliver = Duration::from_secs(ctx.a.deliver_secs);
    while Instant::now() < end {
        // Unexpected exits.
        for i in 0..ds.len() {
            let exited = ds[i]
                .child
                .as_mut()
                .and_then(|c| c.try_wait().ok().flatten());
            if let Some(status) = exited {
                ds[i].child = None;
                ctx.log(&format!("exit {}: {status} (unexpected)", ds[i].name));
                restart(&mut ctx, &mut ds, i).await;
            }
        }
        // Once a cycle: lock/unlock one daemon at a third, restart another at two thirds.
        let e = start_at.elapsed();
        let n = (e.as_secs_f64() / cycle.as_secs_f64()) as u64;
        let t = (e.as_secs_f64() % cycle.as_secs_f64()) / cycle.as_secs_f64();
        if t > 1.0 / 3.0 && done_events.0 <= n {
            done_events.0 = n + 1;
            lock_unlock(&mut ctx, &mut ds, (n % 4) as usize).await;
        }
        if t > 2.0 / 3.0 && done_events.1 <= n {
            done_events.1 = n + 1;
            restart(&mut ctx, &mut ds, ((n + 2) % 4) as usize).await;
        }
        if Instant::now() >= next_round {
            next_round += Duration::from_secs(ctx.a.interval_secs);
            seq += 1;
            for i in 0..ds.len() {
                let d = &ds[i];
                let next = (i + 1) % ds.len();
                let marker = |k: &str| format!("soak-{k}-{}-{seq}", d.name);
                let sends = [
                    (
                        Item::Note,
                        "note.publish",
                        json!({"identity": d.id, "content": marker("note")}),
                    ),
                    (
                        Item::Dm,
                        "dm.send",
                        json!({"identity": d.id, "peer": ds[next].npub, "text": marker("dm")}),
                    ),
                    (
                        Item::Group,
                        "group.send",
                        json!({"identity": d.id, "group": group, "text": marker("group")}),
                    ),
                    (
                        Item::Channel,
                        "group.send",
                        json!({"identity": d.id, "group": group, "channel": channel, "text": marker("channel")}),
                    ),
                ];
                for (item, method, params) in sends {
                    if let Err(e) = call(&d.sock(), method, params).await {
                        ctx.log(&format!("send {} {}: {e}", d.name, item.name()));
                        continue;
                    }
                    let to: Vec<usize> = match item {
                        Item::Dm => vec![next],
                        _ => (0..ds.len()).filter(|&j| j != i).collect(),
                    };
                    for to in to {
                        checks.push(Check {
                            item,
                            marker: marker(item.name()),
                            from: i,
                            to,
                            sent: Instant::now(),
                        });
                    }
                }
            }
        }
        // Delivery checks.
        let mut keep = Vec::new();
        for c in checks.drain(..) {
            let to = &ds[c.to];
            if to.paused {
                keep.push(c);
                continue;
            }
            let row = |lat: i128| {
                format!(
                    "{},{},{},{},{},{lat}",
                    start_at.elapsed().as_secs(),
                    c.item.name(),
                    ds[c.from].name,
                    to.name,
                    c.marker.rsplit('-').next().unwrap_or("")
                )
            };
            if arrived(&ds, &c, &group, &channel).await {
                writeln!(deliveries, "{}", row(c.sent.elapsed().as_millis() as i128))?;
            } else if c.sent.elapsed() > deliver && to.up_since.elapsed() > deliver {
                writeln!(deliveries, "{}", row(-1))?;
            } else {
                keep.push(c);
            }
        }
        checks = keep;
        deliveries.flush()?;
        if Instant::now() >= next_health {
            next_health += Duration::from_secs(60);
            for d in &ds {
                let Ok(v) = call(&d.sock(), "relay.list", json!({"identity": d.id})).await else {
                    continue;
                };
                for r in v
                    .as_array()
                    .into_iter()
                    .flatten()
                    .chain(v["relays"].as_array().into_iter().flatten())
                {
                    let now = nostr::types::Timestamp::now().as_secs();
                    let ago = r["last_synced_at"]
                        .as_u64()
                        .map_or(-1, |t| now.saturating_sub(t) as i64);
                    let err = r["last_error"]
                        .as_str()
                        .unwrap_or("")
                        .replace([',', '\n'], " ");
                    writeln!(
                        health,
                        "{},{},{},{},{ago},{err}",
                        start_at.elapsed().as_secs(),
                        d.name,
                        r["queued"],
                        r["failed"]
                    )?;
                }
            }
            health.flush()?;
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
    // Anything still pending at the end is given its full time before being counted.
    let last = Instant::now() + deliver;
    while !checks.is_empty() && Instant::now() < last {
        tokio::time::sleep(Duration::from_secs(10)).await;
        let mut keep = Vec::new();
        for c in checks.drain(..) {
            if arrived(&ds, &c, &group, &channel).await {
                writeln!(
                    deliveries,
                    "{},{},{},{},end,{}",
                    start_at.elapsed().as_secs(),
                    c.item.name(),
                    ds[c.from].name,
                    ds[c.to].name,
                    c.sent.elapsed().as_millis()
                )?;
            } else {
                keep.push(c);
            }
        }
        checks = keep;
    }
    for c in &checks {
        writeln!(
            deliveries,
            "{},{},{},{},end,-1",
            start_at.elapsed().as_secs(),
            c.item.name(),
            ds[c.from].name,
            ds[c.to].name
        )?;
    }
    ctx.log("done");
    for d in &mut ds {
        if let Some(mut c) = d.child.take() {
            if let Some(pid) = c.id() {
                let _ = std::process::Command::new("kill")
                    .arg("-TERM")
                    .arg(pid.to_string())
                    .status();
            }
            let _ = tokio::time::timeout(Duration::from_secs(60), c.wait()).await;
        }
    }
    Ok(())
}
