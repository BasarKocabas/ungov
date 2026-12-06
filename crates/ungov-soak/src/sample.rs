//! Each minute: the relay's `relayctl stats`, and from `/proc` the memory, file descriptors,
//! threads and CPU time of the relay, the soak's tor and every daemon (`pids` from `drive`),
//! plus tor's built circuits through its control socket. Writes `--out` (`samples.csv`).

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

#[derive(clap::Args)]
pub struct Args {
    /// The relay's admin socket.
    #[arg(long)]
    pub admin_socket: PathBuf,
    #[arg(long)]
    pub relay_pid: u32,
    #[arg(long)]
    pub tor_pid: Option<u32>,
    /// Tor's `ControlSocket`, with cookie authentication.
    #[arg(long, requires = "tor_cookie")]
    pub tor_control: Option<PathBuf>,
    #[arg(long)]
    pub tor_cookie: Option<PathBuf>,
    /// Directory of `drive` (its `pids` file).
    #[arg(long)]
    pub dir: PathBuf,
    /// The CSV file written.
    #[arg(long)]
    pub out: PathBuf,
    #[arg(long)]
    pub hours: f64,
    #[arg(long, default_value_t = 60)]
    pub interval_secs: u64,
}

/// `relayctl stats` keys, in column order.
pub const STATS: [&str; 12] = [
    "connections",
    "reqs",
    "events_received",
    "events_accepted",
    "events_rejected",
    "events_stored_total",
    "db_bytes",
    "negentropy_items",
    "live_subscriptions",
    "writer_queue",
    "pow_extra_bits",
    "pow_window_events",
];

/// Per-process columns.
const PROC: [&str; 6] = ["rss_kb", "hwm_kb", "lck_kb", "fds", "threads", "cpu_s"];

/// The process doing the work: a hardened daemon runs under `bwrap` (and its init), so
/// follow the first child while the process is `bwrap`.
fn worker(mut pid: u32) -> u32 {
    for _ in 0..4 {
        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
        if comm.trim() != "bwrap" {
            break;
        }
        let children =
            std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children")).unwrap_or_default();
        match children
            .split_whitespace()
            .next()
            .and_then(|c| c.parse().ok())
        {
            Some(c) => pid = c,
            None => break,
        }
    }
    pid
}

/// `/proc/<pid>` figures; `None` if the process is gone.
pub fn proc_stats(pid: u32) -> Option<[f64; 6]> {
    let pid = worker(pid);
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let field = |name: &str| {
        status
            .lines()
            .find(|l| l.starts_with(name))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse::<f64>().ok())
            .unwrap_or(0.0)
    };
    let fds = std::fs::read_dir(format!("/proc/{pid}/fd")).map_or(0, |d| d.count()) as f64;
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // Fields after the command name (which may hold spaces): utime and stime are 14 and 15.
    let rest = stat.rsplit_once(')')?.1;
    let f: Vec<&str> = rest.split_whitespace().collect();
    let ticks = |i: usize| f.get(i).and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0);
    let cpu = (ticks(11) + ticks(12)) / 100.0;
    Some([
        field("VmRSS:"),
        field("VmHWM:"),
        field("VmLck:"),
        fds,
        field("Threads:"),
        cpu,
    ])
}

async fn relay_stats(sock: &Path) -> Option<Value> {
    let s = UnixStream::connect(sock).await.ok()?;
    let (r, mut w) = s.into_split();
    w.write_all(b"{\"cmd\":\"stats\"}\n").await.ok()?;
    let mut line = String::new();
    BufReader::new(r).read_line(&mut line).await.ok()?;
    serde_json::from_str(&line).ok()
}

async fn tor_circuits(sock: &Path, cookie: &Path) -> Option<u64> {
    let cookie = std::fs::read(cookie).ok()?;
    let hex: String = cookie.iter().map(|b| format!("{b:02x}")).collect();
    let mut s = UnixStream::connect(sock).await.ok()?;
    s.write_all(format!("AUTHENTICATE {hex}\r\nGETINFO circuit-status\r\nQUIT\r\n").as_bytes())
        .await
        .ok()?;
    let mut out = String::new();
    tokio::time::timeout(Duration::from_secs(10), s.read_to_string(&mut out))
        .await
        .ok()?
        .ok()?;
    Some(out.lines().filter(|l| l.contains(" BUILT ")).count() as u64)
}

pub async fn run(a: Args) -> Result<(), Box<dyn std::error::Error>> {
    let mut f = std::fs::File::create(&a.out)?;
    let mut head = String::from("t");
    for k in STATS {
        head.push_str(&format!(",relay_{k}"));
    }
    for who in ["relay", "tor", "a", "b", "c", "d"] {
        for c in PROC {
            head.push_str(&format!(",{who}_{c}"));
        }
    }
    head.push_str(",tor_circuits");
    writeln!(f, "{head}")?;
    let start = tokio::time::Instant::now();
    let end = start + Duration::from_secs_f64(a.hours * 3600.0);
    let mut tick = tokio::time::interval(Duration::from_secs(a.interval_secs));
    while tokio::time::Instant::now() < end {
        tick.tick().await;
        let mut row = start.elapsed().as_secs().to_string();
        let stats = relay_stats(&a.admin_socket).await;
        for k in STATS {
            let v = stats
                .as_ref()
                .and_then(|s| s.get(k))
                .and_then(Value::as_f64);
            row.push_str(&v.map_or(",".into(), |v| format!(",{v}")));
        }
        let daemon_pids = std::fs::read_to_string(a.dir.join("pids")).unwrap_or_default();
        let pid_of = |name: &str| {
            daemon_pids
                .lines()
                .find_map(|l| l.strip_prefix(&format!("{name} ")))
                .and_then(|p| p.trim().parse::<u32>().ok())
        };
        let pids = [
            Some(a.relay_pid),
            a.tor_pid,
            pid_of("a"),
            pid_of("b"),
            pid_of("c"),
            pid_of("d"),
        ];
        for pid in pids {
            match pid.and_then(proc_stats) {
                Some(v) => v.iter().for_each(|x| row.push_str(&format!(",{x}"))),
                None => row.push_str(&",".repeat(PROC.len())),
            }
        }
        let circuits = match (&a.tor_control, &a.tor_cookie) {
            (Some(s), Some(c)) => tor_circuits(s, c).await,
            _ => None,
        };
        row.push_str(&circuits.map_or(",".into(), |c| format!(",{c}")));
        writeln!(f, "{row}")?;
        f.flush()?;
    }
    Ok(())
}
