//! The locked-memory limit (owner, 2026-12-05): the daemon raises its soft limit as far as the
//! hard limit allows, also across the sandbox's `exec`, and `status.get` reports a limit below
//! 64 MiB. Started through util-linux `prlimit` with a soft limit of 1 MiB and a hard one of
//! 4 MiB, the daemon must report 4 MiB.

use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use ungov_ipc::{Client, NoParams, Status};

const HARD: u64 = 4 << 20;

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(dir: &Path, extra: &[&std::ffi::OsStr]) -> Running {
    let mut c = Command::new("/usr/bin/prlimit");
    c.arg(format!("--memlock={}:{HARD}", 1 << 20))
        .arg("--")
        .arg(env!("CARGO_BIN_EXE_ungov-cored"))
        .arg("--data-dir")
        .arg(dir.join("data"))
        .arg("--socket")
        .arg(dir.join("run/core.sock"))
        .arg("--config")
        .arg(dir.join("cfg/config.toml"))
        .args(extra)
        .env_remove("UNGOV_SANDBOX_STAGE")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    Running(c.spawn().unwrap())
}

fn status(socket: &Path) -> Status {
    let start = Instant::now();
    loop {
        if let Ok(mut c) = Client::connect(socket) {
            return c.call("status.get", &NoParams {}).unwrap();
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "daemon socket never appeared"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn a_low_limit_is_raised_to_the_hard_limit_and_reported() {
    let tmp = tempfile::tempdir().unwrap();
    let _daemon = start(tmp.path(), &[]);
    let s = status(&tmp.path().join("run/core.sock"));
    assert_eq!(s.memlock_low, Some(HARD));
}

#[test]
fn the_raised_limit_survives_the_sandbox() {
    let tmp = tempfile::tempdir().unwrap();
    let tor = tmp.path().join("tor");
    std::fs::create_dir(&tor).unwrap();
    let socks = tor.join("socks.sock");
    let _tor = UnixListener::bind(&socks).unwrap();
    let _daemon = start(tmp.path(), &["--tor-socks".as_ref(), socks.as_os_str()]);
    let s = status(&tmp.path().join("run/core.sock"));
    assert_eq!(s.memlock_low, Some(HARD));
}
