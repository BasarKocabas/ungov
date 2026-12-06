//! The bubblewrap command line for each profile.
//!
//! The root is a fresh tmpfs holding only `/usr`, `/etc`, `/sys` (read-only), the `/bin`, `/lib`,
//! `/lib64`, `/sbin` links or directories, a new `/proc` and a minimal `/dev`, an empty `/tmp`,
//! `/run` and home, and the paths a profile names. Nothing else of the host is visible: not the
//! session or system D-Bus, not systemd-resolved's socket, not other programs' sockets under home.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::Error;

/// What a sandboxed process may see beyond the common root.
#[derive(Debug, Clone)]
pub enum Profile {
    Ui(UiPaths),
    Daemon(DaemonPaths),
}

/// `ungov-app`: the Wayland socket, the daemon's socket directory, the GPU, and read-only
/// folders for the image composer.
#[derive(Debug, Clone)]
pub struct UiPaths {
    pub home: PathBuf,
    pub runtime_dir: PathBuf,
    /// The compositor's socket, resolved from `$WAYLAND_DISPLAY`.
    pub wayland: PathBuf,
    /// Directory of the daemon's socket (`$XDG_RUNTIME_DIR/ungov` by default).
    pub ipc_dir: PathBuf,
    /// `(source, destination)`: the XDG Pictures, Download, Desktop and Documents folders and
    /// the user's font and icon folders that exist, resolve under home and hold no socket
    /// (owner, 2026-12-05). Bound from where they really are to where the user types them.
    pub read_only: Vec<(PathBuf, PathBuf)>,
}

/// The hardened `ungov-cored`: its data, socket and config directories, and the directory of the
/// system tor's SOCKS socket.
#[derive(Debug, Clone)]
pub struct DaemonPaths {
    pub home: PathBuf,
    pub data_dir: PathBuf,
    pub ipc_dir: PathBuf,
    pub config_dir: PathBuf,
    pub tor_socks: PathBuf,
}

fn env_path(var: &str) -> Option<PathBuf> {
    std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

fn home() -> Result<PathBuf, Error> {
    env_path("HOME").ok_or_else(|| Error::Paths("HOME is not set to an absolute path".into()))
}

/// A directory that may be bound whole: absolute, and neither the root, home, the runtime
/// directory nor one of their ancestors.
fn bindable(dir: &Path, home: &Path, runtime: Option<&Path>) -> bool {
    dir.is_absolute()
        && dir.parent().is_some()
        && !home.starts_with(dir)
        && !runtime.is_some_and(|r| r.starts_with(dir))
}

/// The four XDG user folders the composer may read, from `user-dirs.dirs` or their defaults.
fn user_dirs(home: &Path) -> Vec<PathBuf> {
    let keys = [
        ("XDG_PICTURES_DIR", "Pictures"),
        ("XDG_DOWNLOAD_DIR", "Downloads"),
        ("XDG_DESKTOP_DIR", "Desktop"),
        ("XDG_DOCUMENTS_DIR", "Documents"),
    ];
    let config = env_path("XDG_CONFIG_HOME").unwrap_or_else(|| home.join(".config"));
    let text = std::fs::read_to_string(config.join("user-dirs.dirs")).unwrap_or_default();
    keys.iter()
        .map(|(key, default)| {
            parse_user_dir(&text, key, home).unwrap_or_else(|| home.join(default))
        })
        .collect()
}

/// One `KEY="$HOME/…"` or `KEY="/abs"` line of `user-dirs.dirs` (xdg-user-dirs' format).
/// Public only for the fuzz targets in `fuzz/`.
#[doc(hidden)]
pub fn parse_user_dir(text: &str, key: &str, home: &Path) -> Option<PathBuf> {
    let line = text
        .lines()
        .map(str::trim)
        .find(|l| l.strip_prefix(key).is_some_and(|r| r.starts_with('=')))?;
    let value = line[key.len() + 1..].trim().trim_matches('"');
    let path = match value.strip_prefix("$HOME") {
        Some(rest) => home.join(rest.trim_start_matches('/')),
        None => PathBuf::from(value),
    };
    path.is_absolute().then_some(path)
}

impl UiPaths {
    /// From the environment, for a daemon socket at `ipc_socket`.
    pub fn from_env(ipc_socket: &Path) -> Result<Self, Error> {
        let home = home()?;
        let runtime_dir = env_path("XDG_RUNTIME_DIR")
            .ok_or_else(|| Error::Paths("XDG_RUNTIME_DIR is not set".into()))?;
        let display = std::env::var_os("WAYLAND_DISPLAY")
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                Error::Paths("WAYLAND_DISPLAY is not set: ungov-app needs Wayland".into())
            })?;
        let wayland = runtime_dir.join(display); // an absolute value replaces the base
        // Bound by itself, so it must be the compositor's socket and nothing else.
        let is_socket = std::fs::symlink_metadata(&wayland)
            .is_ok_and(|m| std::os::unix::fs::FileTypeExt::is_socket(&m.file_type()));
        if !is_socket {
            return Err(Error::Paths(
                "WAYLAND_DISPLAY does not name the compositor's socket".into(),
            ));
        }
        let ipc_dir = ipc_socket
            .parent()
            .filter(|d| bindable(d, &home, Some(&runtime_dir)) && no_link(d))
            .ok_or_else(|| {
                Error::Paths(
                    "the daemon socket needs a directory of its own, named without symbolic links"
                        .into(),
                )
            })?
            .to_path_buf();
        // Inside, the folders are already bound; only the outer run chooses them.
        let read_only = if crate::is_inner() {
            Vec::new()
        } else {
            composer_folders(&home, &runtime_dir)
        };
        Ok(Self {
            home,
            runtime_dir,
            wayland,
            ipc_dir,
            read_only,
        })
    }
}

/// `dir` names itself: no symbolic link anywhere on its path.
fn no_link(dir: &Path) -> bool {
    std::fs::canonicalize(dir).is_ok_and(|real| real == dir)
}

/// The folders the image composer may read (owner, 2026-12-05), as `(source, destination)`.
/// A folder is left out, with a note on stderr, unless it resolves to a non-hidden place under
/// home (the font and icon folders: exactly where they are named) and holds no Unix socket
/// within [`crate::DATA_DIR_ENTRIES`] entries. A `~/Downloads` linked to `/tmp` would otherwise
/// bring the host's `/tmp` sockets (tmux, ssh-agent) into reach.
fn composer_folders(home: &Path, runtime: &Path) -> Vec<(PathBuf, PathBuf)> {
    let Ok(real_home) = std::fs::canonicalize(home) else {
        return Vec::new();
    };
    let data = env_path("XDG_DATA_HOME").unwrap_or_else(|| home.join(".local/share"));
    let user = user_dirs(home).into_iter().map(|d| (d, false));
    let assets = [
        data.join("fonts"),
        home.join(".fonts"),
        data.join("icons"),
        home.join(".icons"),
    ]
    .into_iter()
    .map(|d| (d, true));
    let mut out: Vec<(PathBuf, PathBuf)> = Vec::new();
    for (dest, hidden_ok) in user.chain(assets) {
        if !dest.is_dir() {
            continue;
        }
        let Ok(real) = std::fs::canonicalize(&dest) else {
            continue;
        };
        let under_home = real
            .strip_prefix(&real_home)
            .ok()
            .filter(|rel| !rel.as_os_str().is_empty());
        let fits = match under_home {
            None => false,
            Some(_) if hidden_ok => real == dest,
            Some(rel) => !rel
                .components()
                .any(|c| c.as_os_str().to_string_lossy().starts_with('.')),
        };
        if !fits || !bindable(&dest, home, Some(runtime)) {
            eprintln!(
                "ungov-app: not sharing {} with the sandbox: it is not a plain folder in your home",
                dest.display()
            );
            continue;
        }
        if let Err(e) = crate::only_own_socket_within(&real, None, crate::DATA_DIR_ENTRIES) {
            eprintln!(
                "ungov-app: not sharing {} with the sandbox: {e}",
                dest.display()
            );
            continue;
        }
        out.push((real, dest));
    }
    out.sort();
    out.dedup();
    out
}

/// The executable must not be writable from inside: its outer run is not sandboxed.
fn exe_outside(exe: &Path, writable: &[&Path]) -> Result<(), Error> {
    match writable.iter().find(|w| exe.starts_with(w)) {
        Some(w) => Err(Error::Paths(format!(
            "{} lies inside {}, which the sandbox may write; move one of them",
            exe.display(),
            w.display()
        ))),
        None => Ok(()),
    }
}

impl DaemonPaths {
    /// Checks every directory before anything is created or changed: the three writable ones
    /// must be ungov's own ([`crate::own_dir`]), and the tor socket's directory and these must
    /// all be safe to bind whole, with no symbolic link on their paths.
    pub fn new(
        data_dir: PathBuf,
        ipc_dir: PathBuf,
        config_dir: PathBuf,
        tor_socks: PathBuf,
    ) -> Result<Self, Error> {
        let home = home()?;
        let runtime = env_path("XDG_RUNTIME_DIR");
        let tor_dir = tor_socks.parent().unwrap_or(Path::new("/"));
        if !no_link(tor_dir) {
            return Err(Error::Paths(format!(
                "the tor SOCKS socket's directory {} goes through a symbolic link",
                tor_dir.display()
            )));
        }
        for (what, dir) in [
            ("data", data_dir.as_path()),
            ("socket", ipc_dir.as_path()),
            ("config", config_dir.as_path()),
            ("tor SOCKS socket", tor_dir),
        ] {
            if !bindable(dir, &home, runtime.as_deref()) {
                return Err(Error::Paths(format!(
                    "the {what} directory {} cannot be shared with the sandbox; give it a directory of its own",
                    dir.display()
                )));
            }
        }
        let data_dir = crate::own_dir(&data_dir)?;
        let ipc_dir = crate::own_dir(&ipc_dir)?;
        let config_dir = crate::own_dir(&config_dir)?;
        let exe =
            std::env::current_exe().map_err(|e| Error::Paths(format!("own executable: {e}")))?;
        exe_outside(&exe, &[&data_dir, &ipc_dir, &config_dir])?;
        Ok(Self {
            home,
            data_dir,
            ipc_dir,
            config_dir,
            tor_socks,
        })
    }
}

fn push(args: &mut Vec<OsString>, items: &[&str]) {
    args.extend(items.iter().map(OsString::from));
}

fn bind(args: &mut Vec<OsString>, flag: &str, path: &Path) {
    args.push(flag.into());
    args.push(path.into());
    args.push(path.into());
}

/// TIOCSTI is off for unprivileged processes (`legacy_tiocsti = 0`): then a new session is not
/// needed, and the process keeps the terminal's Ctrl-C for a clean shutdown.
fn needs_new_session() -> bool {
    std::fs::read_to_string("/proc/sys/dev/tty/legacy_tiocsti").map_or(true, |v| v.trim() != "0")
}

fn common(args: &mut Vec<OsString>, home: &Path, exe: &Path) {
    push(
        args,
        &[
            "--unshare-user",
            "--unshare-net",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--unshare-cgroup-try",
            "--hostname",
            "ungov",
            "--die-with-parent",
            "--cap-drop",
            "ALL",
        ],
    );
    if needs_new_session() {
        push(args, &["--new-session"]);
    }
    for dir in ["/usr", "/etc", "/sys"] {
        bind(args, "--ro-bind", Path::new(dir));
    }
    for link in ["/bin", "/lib", "/lib64", "/sbin"] {
        let p = Path::new(link);
        match std::fs::read_link(p) {
            Ok(target) => {
                args.push("--symlink".into());
                args.push(target.into());
                args.push(p.into());
            }
            Err(_) if p.is_dir() => bind(args, "--ro-bind", p),
            Err(_) => {}
        }
    }
    push(
        args,
        &[
            "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--dir", "/run",
        ],
    );
    args.push("--dir".into());
    args.push(home.into());
    // The executable itself, wherever it lives (under home while developing).
    bind(args, "--ro-bind", exe);
    push(args, &["--chdir", "/"]);
}

impl Profile {
    /// The bubblewrap arguments before `--setenv`/`--`. Creates nothing and checks the socket
    /// directories ([`crate::only_own_socket`]).
    pub fn bwrap_args(&self, exe: &Path) -> Result<Vec<OsString>, Error> {
        let mut args = Vec::new();
        match self {
            Profile::Ui(p) => {
                common(&mut args, &p.home, exe);
                crate::only_own_socket(&p.ipc_dir, Some("core.sock"))?;
                push(&mut args, &["--dev-bind-try", "/dev/dri", "/dev/dri"]);
                args.push("--dir".into());
                args.push(p.runtime_dir.as_os_str().into());
                bind(&mut args, "--ro-bind", &p.wayland);
                bind(&mut args, "--ro-bind", &p.ipc_dir);
                for (src, dest) in &p.read_only {
                    args.push("--ro-bind".into());
                    args.push(src.into());
                    args.push(dest.into());
                }
            }
            Profile::Daemon(p) => {
                common(&mut args, &p.home, exe);
                crate::only_own_socket(&p.ipc_dir, Some("core.sock"))?;
                crate::only_own_socket_within(&p.data_dir, None, crate::DATA_DIR_ENTRIES)?;
                crate::only_own_socket(&p.config_dir, None)?;
                let tor_dir = p.tor_socks.parent().unwrap_or(Path::new("/"));
                let name = p.tor_socks.file_name().and_then(|n| n.to_str());
                crate::only_own_socket(tor_dir, name)?;
                bind(&mut args, "--bind", &p.data_dir);
                bind(&mut args, "--bind", &p.ipc_dir);
                bind(&mut args, "--bind", &p.config_dir);
                bind(&mut args, "--ro-bind", tor_dir);
            }
        }
        Ok(args)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_dirs_lines_are_parsed_like_xdg_user_dirs() {
        let home = Path::new("/home/u");
        let text = "# comment\nXDG_PICTURES_DIR=\"$HOME/Bilder\"\nXDG_DESKTOP_DIR=\"$HOME/\"\n\
                    XDG_DOCUMENTS_DIR=\"/data/docs\"\nXDG_DOWNLOAD_DIR=\"relative\"\n";
        assert_eq!(
            parse_user_dir(text, "XDG_PICTURES_DIR", home),
            Some(PathBuf::from("/home/u/Bilder"))
        );
        assert_eq!(
            parse_user_dir(text, "XDG_DESKTOP_DIR", home),
            Some(PathBuf::from("/home/u"))
        );
        assert_eq!(
            parse_user_dir(text, "XDG_DOCUMENTS_DIR", home),
            Some(PathBuf::from("/data/docs"))
        );
        assert_eq!(parse_user_dir(text, "XDG_DOWNLOAD_DIR", home), None);
        assert_eq!(parse_user_dir(text, "XDG_MUSIC_DIR", home), None);
    }

    #[test]
    fn home_runtime_and_their_ancestors_are_never_bound_whole() {
        let home = Path::new("/home/u");
        let run = Some(Path::new("/run/user/1000"));
        for bad in [
            "/",
            "/home",
            "/home/u",
            "/run",
            "/run/user",
            "/run/user/1000",
        ] {
            assert!(!bindable(Path::new(bad), home, run), "{bad}");
        }
        for good in ["/home/u/Pictures", "/run/user/1000/ungov", "/run/tor-socks"] {
            assert!(bindable(Path::new(good), home, run), "{good}");
        }
        assert!(!bindable(Path::new("relative"), home, run));
    }

    #[test]
    fn the_executable_may_not_lie_in_a_writable_bind() {
        let data = Path::new("/home/u/.local/share/ungov");
        assert!(exe_outside(Path::new("/usr/bin/ungov-cored"), &[data]).is_ok());
        assert!(
            exe_outside(
                Path::new("/home/u/.local/share/ungov/bin/ungov-cored"),
                &[data]
            )
            .is_err()
        );
    }

    #[test]
    fn the_common_root_isolates_every_namespace_and_binds_no_host_root() {
        let mut args = Vec::new();
        common(
            &mut args,
            Path::new("/home/u"),
            Path::new("/home/u/bin/app"),
        );
        let s: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        for flag in [
            "--unshare-user",
            "--unshare-net",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--die-with-parent",
        ] {
            assert!(s.iter().any(|a| a == flag), "{flag}");
        }
        assert!(s.windows(2).any(|w| w == ["--cap-drop", "ALL"]));
        assert!(s.windows(3).any(|w| w == ["--proc", "/proc", "--dev"]));
        // Never the whole host root, /run, /home or /var.
        for w in s.windows(3) {
            if w[0] == "--bind" || w[0] == "--ro-bind" || w[0] == "--dev-bind" {
                assert!(
                    !["/", "/run", "/home", "/var", "/tmp"].contains(&w[1].as_str()),
                    "{w:?}"
                );
            }
        }
        assert!(
            s.windows(3)
                .any(|w| w == ["--ro-bind", "/home/u/bin/app", "/home/u/bin/app"])
        );
    }
}
