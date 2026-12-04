//! Checks of the kernel's state, used by [`crate::verify`] and the hidden `--sandbox-self-test`.
//! No probe ever names an address beyond loopback, and none sends data.

use std::path::{Path, PathBuf};

use rustix::io::Errno;
use rustix::net::{AddressFamily, SocketFlags, SocketType};

/// One named check.
#[derive(Debug, Clone)]
pub struct Check {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

impl Check {
    fn new(name: impl Into<String>, passed: bool, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            passed,
            detail: detail.into(),
        }
    }
}

/// The self-test's result.
#[derive(Debug, Clone)]
pub struct Report {
    pub checks: Vec<Check>,
}

impl Report {
    pub fn passed(&self) -> bool {
        !self.checks.is_empty() && self.checks.iter().all(|c| c.passed)
    }

    /// One line per check, then a verdict.
    pub fn render(&self) -> String {
        let mut out = String::new();
        for c in &self.checks {
            let mark = if c.passed { "ok  " } else { "FAIL" };
            out.push_str(&format!("{mark} {}: {}\n", c.name, c.detail));
        }
        let verdict = if self.passed() { "passed" } else { "FAILED" };
        out.push_str(&format!("sandbox self-test: {verdict}\n"));
        out
    }
}

fn status_field(field: &str) -> Option<String> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status.lines().find_map(|l| {
        l.strip_prefix(field)?
            .strip_prefix(':')
            .map(|v| v.trim().to_owned())
    })
}

fn blocked(name: &str, r: rustix::io::Result<impl Sized>) -> Check {
    match r {
        Err(Errno::ACCESS) => Check::new(name, true, "refused (EACCES)"),
        Err(e) => Check::new(name, false, format!("failed, but not by the filter: {e}")),
        Ok(_) => Check::new(name, false, "ALLOWED"),
    }
}

fn socket(family: AddressFamily, ty: SocketType) -> rustix::io::Result<rustix::fd::OwnedFd> {
    rustix::net::socket(family, ty, None)
}

/// Interfaces in this network namespace, from `/proc/self/net/dev`.
fn interfaces() -> Option<Vec<String>> {
    let text = std::fs::read_to_string("/proc/self/net/dev").ok()?;
    Some(
        text.lines()
            .skip(2)
            .filter_map(|l| l.split(':').next())
            .map(|n| n.trim().to_owned())
            .collect(),
    )
}

/// The checks [`crate::verify`] requires; cheap enough for every start.
pub fn required() -> Vec<Check> {
    let seccomp = status_field("Seccomp");
    let nnp = status_field("NoNewPrivs");
    let ifaces = interfaces();
    let pid1 = std::fs::read_to_string("/proc/1/comm").map(|s| s.trim().to_owned());
    let inherited = crate::open_descriptors();
    vec![
        Check::new(
            "seccomp filter active",
            seccomp.as_deref() == Some("2"),
            format!("Seccomp: {}", seccomp.as_deref().unwrap_or("?")),
        ),
        Check::new(
            "no new privileges",
            nnp.as_deref() == Some("1"),
            format!("NoNewPrivs: {}", nnp.as_deref().unwrap_or("?")),
        ),
        blocked(
            "socket(AF_INET, SOCK_STREAM)",
            socket(AddressFamily::INET, SocketType::STREAM),
        ),
        blocked(
            "socket(AF_INET6, SOCK_STREAM)",
            socket(AddressFamily::INET6, SocketType::STREAM),
        ),
        Check::new(
            "private network namespace (only lo)",
            ifaces.as_deref() == Some(&["lo".to_owned()][..]),
            format!("interfaces: {:?}", ifaces.unwrap_or_default()),
        ),
        Check::new(
            "no inherited descriptors",
            inherited.is_empty(),
            format!("open above 2: {inherited:?}"),
        ),
        Check::new(
            "private PID namespace and /proc",
            pid1.as_deref().is_ok_and(|c| c == "bwrap"),
            format!("pid 1 is {:?}", pid1.unwrap_or_default()),
        ),
    ]
}

/// `io_uring_setup(1, …)`. One of the two `unsafe` uses in the workspace (DECISIONS.md 2026-12-05): rustix
/// marks the call unsafe because the ring's memory is mapped by the caller later; this probe
/// never maps it and drops the descriptor at once.
#[allow(unsafe_code)]
fn io_uring_probe() -> rustix::io::Result<rustix::fd::OwnedFd> {
    let mut params = rustix::io_uring::io_uring_params::default();
    // SAFETY: `params` is a valid, zeroed `io_uring_params` that outlives the call; the returned
    // descriptor is owned and closed on drop; no ring memory is ever mapped or accessed.
    unsafe { rustix::io_uring::io_uring_setup(1, &mut params) }
}

/// Every Unix socket file reachable in the filesystem, outside `/proc` and `/sys`. Uses `lstat`
/// on each entry: a bind mount point's directory entry still says "regular file".
fn reachable_sockets() -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![PathBuf::from("/")];
    while let Some(dir) = stack.pop() {
        if dir == Path::new("/proc") || dir == Path::new("/sys") {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            let ft = meta.file_type();
            if ft.is_dir() {
                stack.push(path);
            } else if std::os::unix::fs::FileTypeExt::is_socket(&ft) {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

/// The full self-test, run inside the sandbox. `allowed_sockets` are the socket files the
/// profile is meant to reach (for `ungov-app`: the Wayland socket and the daemon's socket).
pub fn self_test(allowed_sockets: &[PathBuf]) -> Report {
    let mut checks = required();
    for (name, fam, ty) in [
        (
            "socket(AF_INET, SOCK_DGRAM)",
            AddressFamily::INET,
            SocketType::DGRAM,
        ),
        (
            "socket(AF_INET6, SOCK_DGRAM)",
            AddressFamily::INET6,
            SocketType::DGRAM,
        ),
        (
            "socket(AF_NETLINK, SOCK_RAW)",
            AddressFamily::NETLINK,
            SocketType::RAW,
        ),
        (
            "socket(AF_PACKET, SOCK_RAW)",
            AddressFamily::PACKET,
            SocketType::RAW,
        ),
    ] {
        checks.push(blocked(name, socket(fam, ty)));
    }
    checks.push(blocked(
        "socketpair(AF_INET)",
        rustix::net::socketpair(
            AddressFamily::INET,
            SocketType::STREAM,
            SocketFlags::empty(),
            None,
        ),
    ));
    checks.push(blocked("io_uring_setup", io_uring_probe()));
    // A TCP connection attempt to loopback port 9 (discard); clippy.toml bans std's connect.
    let tcp = socket(AddressFamily::INET, SocketType::STREAM).and_then(|fd| {
        let addr = std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 9);
        rustix::net::connect(&fd, &addr)
    });
    checks.push(blocked("TCP connect to 127.0.0.1:9", tcp));
    let pair = rustix::net::socketpair(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    );
    checks.push(Check::new(
        "socketpair(AF_UNIX) still works",
        pair.is_ok(),
        match &pair {
            Ok(_) => "created".to_owned(),
            Err(e) => format!("failed: {e}"),
        },
    ));
    let hostname = rustix::system::uname()
        .nodename()
        .to_string_lossy()
        .into_owned();
    checks.push(Check::new(
        "private hostname",
        hostname == "ungov",
        format!("hostname {hostname:?}"),
    ));
    let stray: Vec<PathBuf> = reachable_sockets()
        .into_iter()
        .filter(|p| !allowed_sockets.contains(p))
        .collect();
    checks.push(Check::new(
        "no other Unix socket in reach",
        stray.is_empty(),
        if stray.is_empty() {
            "none".to_owned()
        } else {
            format!("{stray:?}")
        },
    ));
    Report { checks }
}

/// Run before entering, only by the self-test: shows the probe can tell the difference. Creates
/// one `AF_INET` socket and closes it; never connects.
pub fn control() -> Check {
    match socket(AddressFamily::INET, SocketType::STREAM) {
        Ok(_) => Check::new(
            "control: socket(AF_INET) before the sandbox",
            true,
            "created",
        ),
        Err(e) => Check::new(
            "control: socket(AF_INET) before the sandbox",
            false,
            e.to_string(),
        ),
    }
}
