//! Network sandbox for `ungov-app` and the hardened `ungov-cored` (guide 12.1, phase 9 task 1;
//! owner decisions of 2026-12-05 in `docs/DECISIONS.md`).
//!
//! Two layers, entered by [`enter`] at the top of `main`:
//!
//! 1. The process replaces itself with `/usr/bin/bwrap`, which runs it again in fresh user,
//!    network, PID, IPC and UTS namespaces, on a root built from `/usr`, `/etc` and `/sys` plus a
//!    few named paths ([`bwrap`]). Only `lo` exists, `/proc` shows only the sandbox, and the only
//!    Unix sockets in reach are the ones the profile names.
//! 2. The second run installs a seccomp filter ([`filter`]) before anything else:
//!    `socket`/`socketpair` with any family but `AF_UNIX`, and every `io_uring` call, fail with
//!    `EACCES`; a system call of another architecture kills the process. (Not before the `exec`:
//!    bwrap itself needs a netlink socket to bring up `lo`.)
//!
//! The second run is marked by an environment variable, but that marker is only a hint: [`enter`]
//! then checks the kernel's own state ([`verify`]) and refuses to continue unless every check
//! passes. Setting the marker by hand gets a refusal, not a way around the sandbox.

pub mod bwrap;
pub mod filter;
pub mod probe;

use std::ffi::OsString;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

pub use bwrap::{DaemonPaths, Profile, UiPaths};
pub use probe::{Check, Report, self_test};

/// Absolute path; never looked up in `PATH`.
pub const BWRAP: &str = "/usr/bin/bwrap";
const STAGE_VAR: &str = "UNGOV_SANDBOX_STAGE";
const STAGE_INNER: &str = "inner";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(
        "bubblewrap is required: install it with `sudo dnf install bubblewrap` ({BWRAP} not found)"
    )]
    NoBwrap,
    #[error("seccomp filter: {0}")]
    Filter(String),
    #[error("could not start bubblewrap: {0}")]
    Exec(std::io::Error),
    #[error("the network sandbox is not in place: {0}")]
    NotSandboxed(String),
    #[error("{0}")]
    Paths(String),
}

/// Whether this process is the second run, inside bubblewrap (a hint only; see [`verify`]).
pub fn is_inner() -> bool {
    std::env::var_os(STAGE_VAR).is_some_and(|v| v == STAGE_INNER)
}

/// Enter the sandbox. Call first thing in `main`, before any thread or file that must not
/// outlive the switch.
///
/// Outside: replaces the process with bubblewrap, which runs the same executable with the same
/// arguments; returns only on error. Inside: installs the seccomp filter on every thread and
/// returns `Ok` once [`verify`] has passed.
pub fn enter(profile: &Profile) -> Result<(), Error> {
    if is_inner() {
        filter::apply()?;
        return verify();
    }
    if !Path::new(BWRAP).is_file() {
        return Err(Error::NoBwrap);
    }
    let exe = std::env::current_exe().map_err(|e| Error::Paths(format!("own executable: {e}")))?;
    let mut args = profile.bwrap_args(&exe)?;
    args.extend(["--setenv", STAGE_VAR, STAGE_INNER, "--"].map(OsString::from));
    args.push(exe.into_os_string());
    args.extend(std::env::args_os().skip(1));
    // A descriptor leaked by whoever started us (a host socket, a directory outside the
    // sandbox) would carry the host's network or files past both layers; `verify` checks.
    close_on_exec_all();
    // `exec` only returns on failure.
    Err(Error::Exec(Command::new(BWRAP).args(args).exec()))
}

/// The checks the inner run must pass. Each reads the kernel's state, not a flag.
pub fn verify() -> Result<(), Error> {
    for check in probe::required() {
        if !check.passed {
            return Err(Error::NotSandboxed(check.name));
        }
    }
    Ok(())
}

/// Descriptors above 2 that are open now, from `/proc/self/fd`. The listing's own descriptor is
/// closed again before this returns, so it is left out by checking each one afterwards.
pub(crate) fn open_descriptors() -> Vec<i32> {
    let listed: Vec<i32> = std::fs::read_dir("/proc/self/fd")
        .map(|d| {
            d.flatten()
                .filter_map(|e| e.file_name().to_str()?.parse().ok())
                .collect()
        })
        .unwrap_or_default();
    listed
        .into_iter()
        .filter(|&fd| fd > 2 && std::fs::symlink_metadata(format!("/proc/self/fd/{fd}")).is_ok())
        .collect()
}

/// Mark every descriptor above 2 close-on-exec, just before the `exec` into bubblewrap. Only
/// a flag changes: nothing is closed while an owner may still hold it, and `exec` replaces the
/// whole process image, so no owner survives the close.
#[allow(unsafe_code)]
fn close_on_exec_all() {
    use rustix::io::{FdFlags, fcntl_getfd, fcntl_setfd};
    use std::os::fd::BorrowedFd;
    for fd in open_descriptors() {
        // SAFETY: `fd` was just listed as open in this process, and the borrow lives only for
        // these two `fcntl` calls; the outer run is single-threaded (start of `main`), so it is
        // not closed meanwhile. Setting `FD_CLOEXEC` leaves its owner, if any, intact.
        let fd = unsafe { BorrowedFd::borrow_raw(fd) };
        if let Ok(flags) = fcntl_getfd(fd) {
            let _ = fcntl_setfd(fd, flags | FdFlags::CLOEXEC);
        }
    }
}

/// Entries one directory tree may hold for [`only_own_socket`]: socket and config directories.
pub const SOCKET_DIR_ENTRIES: usize = 10_000;
/// The same for data and picture folders.
pub const DATA_DIR_ENTRIES: usize = 200_000;

/// The file that marks a directory ungov created (see [`own_dir`]).
pub const OWNED_MARKER: &str = ".ungov-owned";

/// A directory the hardened daemon may write: created here if missing (mode 0700, with
/// [`OWNED_MARKER`]), otherwise named `ungov` or carrying the marker; with no symbolic link on
/// its path. Never `~/.config` or `~/.local/share` themselves, where a compromised daemon could
/// plant an autostart entry. Returns the path, unchanged.
pub fn own_dir(path: &Path) -> Result<PathBuf, Error> {
    use std::os::unix::fs::DirBuilderExt;
    let err = |e: std::io::Error| Error::Paths(format!("{}: {e}", path.display()));
    if !path.is_absolute() {
        return Err(Error::Paths(format!("{} is not absolute", path.display())));
    }
    if std::fs::symlink_metadata(path).is_err() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .map_err(err)?;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path.join(OWNED_MARKER))
            .map_err(err)?;
    }
    let real = std::fs::canonicalize(path).map_err(err)?;
    if real != path {
        return Err(Error::Paths(format!(
            "{} goes through a symbolic link; name the directory itself",
            path.display()
        )));
    }
    if path.join(OWNED_MARKER).is_file() {
        return Ok(real);
    }
    // A directory named `ungov` from before the marker (the default data, config and socket
    // directories): only if it holds nothing but what ungov puts there. A checkout of the
    // source, also named `ungov`, never passes.
    let named = path.file_name().is_some_and(|n| n == "ungov");
    if named && only_ungov_entries(path).map_err(err)? {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path.join(OWNED_MARKER))
            .map_err(err)?;
        return Ok(real);
    }
    Err(Error::Paths(format!(
        "{} is not ungov's own directory: use a new one",
        path.display()
    )))
}

/// The names ungov creates at the top of its data, config and socket directories.
fn ungov_entry(name: &str) -> bool {
    matches!(
        name,
        "vault.json"
            | "mls"
            | "media"
            | "tor"
            | "core.lock"
            | "core.sock"
            | "config.toml"
            | "config.toml.new"
    ) || name
        .strip_prefix("main.db")
        .is_some_and(|r| ["", "-wal", "-shm", "-journal"].contains(&r))
}

fn only_ungov_entries(dir: &Path) -> std::io::Result<bool> {
    for entry in std::fs::read_dir(dir)? {
        let name = entry?.file_name();
        if !name.to_str().is_some_and(ungov_entry) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// `dir` and everything under it holds no Unix socket but `allowed` (a file name directly in
/// `dir`). Bubblewrap binds a whole directory, so a stray socket there would be reachable.
/// Refuses trees of more than `max_entries` entries.
pub fn only_own_socket(dir: &Path, allowed: Option<&str>) -> Result<(), Error> {
    only_own_socket_within(dir, allowed, SOCKET_DIR_ENTRIES)
}

/// [`only_own_socket`] with its own entry limit.
pub fn only_own_socket_within(
    dir: &Path,
    allowed: Option<&str>,
    max_entries: usize,
) -> Result<(), Error> {
    let mut stack: Vec<PathBuf> = vec![dir.to_path_buf()];
    let mut seen = 0usize;
    while let Some(d) = stack.pop() {
        let entries =
            std::fs::read_dir(&d).map_err(|e| Error::Paths(format!("{}: {e}", d.display())))?;
        for entry in entries {
            let entry = entry.map_err(|e| Error::Paths(format!("{}: {e}", d.display())))?;
            seen += 1;
            if seen > max_entries {
                return Err(Error::Paths(format!(
                    "{} holds more than {max_entries} entries; give it a directory of its own",
                    dir.display()
                )));
            }
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path)
                .map_err(|e| Error::Paths(format!("{}: {e}", path.display())))?;
            let ft = meta.file_type();
            if ft.is_dir() {
                stack.push(path);
            } else if std::os::unix::fs::FileTypeExt::is_socket(&ft) {
                let own = d == dir && allowed.is_some_and(|a| entry.file_name() == a);
                if !own {
                    return Err(Error::Paths(format!(
                        "{} holds another program's socket ({}); give ungov a directory of its own",
                        dir.display(),
                        path.display()
                    )));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn only_own_socket_allows_its_socket_and_refuses_any_other() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        std::fs::write(dir.join("core.lock"), b"").unwrap();
        let _own = UnixListener::bind(dir.join("core.sock")).unwrap();
        only_own_socket(dir, Some("core.sock")).unwrap();
        assert!(only_own_socket(dir, None).is_err());

        std::fs::create_dir(dir.join("sub")).unwrap();
        // The allowed name counts only directly in `dir`.
        let _nested = UnixListener::bind(dir.join("sub/core.sock")).unwrap();
        assert!(only_own_socket(dir, Some("core.sock")).is_err());
    }

    #[test]
    fn own_dir_creates_and_marks_and_refuses_shared_or_linked_directories() {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();

        // Created here: private and marked, then accepted again on the next start.
        let fresh = root.join("a/data");
        assert_eq!(own_dir(&fresh).unwrap(), fresh);
        assert!(fresh.join(OWNED_MARKER).is_file());
        let mode = std::fs::metadata(&fresh).unwrap().permissions();
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&mode) & 0o777,
            0o700
        );
        own_dir(&fresh).unwrap();

        // An existing directory of someone else's (like `~/.config`): refused, left alone.
        let shared = root.join("config");
        std::fs::create_dir(&shared).unwrap();
        assert!(own_dir(&shared).is_err());
        assert!(!shared.join(OWNED_MARKER).exists());

        // Named `ungov`: ours.
        // Named `ungov` from before the marker, holding only ungov's files: ours, and marked.
        let named = root.join("x/ungov");
        std::fs::create_dir_all(named.join("mls")).unwrap();
        std::fs::write(named.join("vault.json"), b"{}").unwrap();
        std::fs::write(named.join("main.db-wal"), b"").unwrap();
        own_dir(&named).unwrap();
        assert!(named.join(OWNED_MARKER).is_file());

        // Named `ungov` but holding anything else (a source checkout with `.githooks`): refused.
        let checkout = root.join("src/ungov");
        std::fs::create_dir_all(checkout.join(".githooks")).unwrap();
        std::fs::write(checkout.join("config.toml"), b"").unwrap();
        assert!(own_dir(&checkout).is_err());
        assert!(!checkout.join(OWNED_MARKER).exists());

        // Through a symbolic link, even to a marked directory: refused.
        let link = root.join("link");
        std::os::unix::fs::symlink(&fresh, &link).unwrap();
        assert!(own_dir(&link).is_err());
        assert!(own_dir(Path::new("relative")).is_err());
    }
}
