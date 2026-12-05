//! `ungov-cored`: the client daemon (guide 4.1, 10). Starts locked; see the library docs.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::Parser;
use tokio::net::UnixListener;
use tokio::signal::unix::{SignalKind, signal};
use ungov_core::sync::EngineConfig;
use ungov_cored::{Config, Daemon, Options};
use ungov_transport::{ArtiTransport, SocksTransport, Transport};

#[derive(Parser)]
#[command(version, about = "ungov client daemon")]
struct Args {
    /// Vault, databases and Tor state. Default: `$XDG_DATA_HOME/ungov`.
    #[arg(long)]
    data_dir: Option<PathBuf>,
    /// IPC socket. Default: `$XDG_RUNTIME_DIR/ungov/core.sock`.
    #[arg(long)]
    socket: Option<PathBuf>,
    /// Default: `$XDG_CONFIG_HOME/ungov/config.toml` (optional file; Settings writes it).
    #[arg(long)]
    config: Option<PathBuf>,
    /// Hardened mode: reach Tor only through the system tor's SOCKS socket (`SocksPort
    /// unix:<path>`), and run with no network inside bubblewrap and a seccomp filter. The
    /// socket needs a directory of its own. Bridges are then tor's business, not ungov's.
    #[arg(long, value_name = "PATH")]
    tor_socks: Option<PathBuf>,
    /// With `--tor-socks`: enter the sandbox, print what it blocks, and exit.
    #[arg(long, hide = true, requires = "tor_socks")]
    sandbox_self_test: bool,
}

/// `$var`, or `$HOME/<fallback>`, as an absolute path.
fn xdg(var: &str, fallback: &str) -> Result<PathBuf, String> {
    let dir = match std::env::var_os(var).filter(|v| !v.is_empty()) {
        Some(d) => PathBuf::from(d),
        None => PathBuf::from(std::env::var_os("HOME").ok_or("HOME is not set")?).join(fallback),
    };
    Ok(dir)
}

fn private_dir(path: &Path) -> std::io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

/// Hold an exclusive lock on `dir/core.lock` for the life of the process.
fn single_instance(dir: &Path) -> Result<File, String> {
    let f = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(dir.join("core.lock"))
        .map_err(|e| format!("lock file: {e}"))?;
    f.try_lock()
        .map_err(|_| "another ungov-cored is already running".to_string())?;
    Ok(f)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // First, before any key can be in memory (again inside the sandbox: `exec` resets it).
    ungov_cored::disable_core_dumps()?;
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_writer(std::io::stderr)
        .init();
    let args = Args::parse();
    // Before the sandbox, whose `exec` inherits it; a failure only means the old limit stays.
    if let Err(e) = ungov_cored::memlock::raise() {
        tracing::warn!("could not raise the locked-memory limit: {e}");
    }
    // Once: the sandbox's inner run would repeat it.
    if let Some(soft) = ungov_cored::memlock::low().filter(|_| !ungov_sandbox::is_inner()) {
        tracing::warn!(
            "locked-memory limit is {} KiB, below 64 MiB: with several groups, database memory \
             may reach swap. Join group ungov (deploy/limits.d) or set LimitMEMLOCK=64M",
            soft / 1024
        );
    }

    let data_dir = std::path::absolute(match args.data_dir {
        Some(d) => d,
        None => xdg("XDG_DATA_HOME", ".local/share")?.join("ungov"),
    })?;
    let socket = match args.socket {
        Some(s) => std::path::absolute(s)?,
        None => ungov_ipc::default_socket().ok_or("XDG_RUNTIME_DIR is not set; pass --socket")?,
    };
    let config_path = std::path::absolute(match args.config {
        Some(c) => c,
        None => xdg("XDG_CONFIG_HOME", ".config")?.join("ungov/config.toml"),
    })?;
    let sock_dir = socket
        .parent()
        .ok_or("socket path has no directory")?
        .to_path_buf();
    let config_dir = config_path
        .parent()
        .ok_or("config path has no directory")?
        .to_path_buf();
    let tor_socks = match args.tor_socks {
        Some(t) => {
            let t = std::path::absolute(t)?;
            // Checks (and creates) the directories it binds before anything else touches them.
            let paths = ungov_sandbox::DaemonPaths::new(
                data_dir.clone(),
                sock_dir.clone(),
                config_dir,
                t.clone(),
            )?;
            if args.sandbox_self_test && !ungov_sandbox::is_inner() {
                let c = ungov_sandbox::probe::control();
                println!(
                    "{} {}: {}",
                    if c.passed { "ok  " } else { "FAIL" },
                    c.name,
                    c.detail
                );
            }
            ungov_sandbox::enter(&ungov_sandbox::Profile::Daemon(paths))?;
            if args.sandbox_self_test {
                let report = ungov_sandbox::self_test(&[t, socket]);
                print!("{}", report.render());
                std::process::exit(if report.passed() { 0 } else { 1 });
            }
            Some(t)
        }
        None => None,
    };
    private_dir(&sock_dir)?;
    private_dir(&data_dir)?;

    let cfg: Config = if config_path.exists() {
        let text = fs::read_to_string(&config_path)?;
        // toml's own message quotes the line, which may be a bridge (R-10): its number only.
        toml::from_str(&text).map_err(|e| {
            let line = e.span().map_or(0, |r| text[..r.start].lines().count() + 1);
            format!("config.toml is invalid near line {line}")
        })?
    } else {
        Config::default()
    };
    cfg.policy()?;
    if tor_socks.is_some() && (!cfg.bridges.is_empty() || !cfg.transports.is_empty()) {
        return Err(
            "with --tor-socks, bridges and transports belong in tor's own configuration; \
                    remove them from config.toml"
                .into(),
        );
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run(data_dir, socket, config_path, cfg, tor_socks))
}

async fn run(
    data_dir: PathBuf,
    socket: PathBuf,
    config_path: PathBuf,
    cfg: Config,
    tor_socks: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    let sock_dir = socket.parent().ok_or("socket path has no directory")?;
    // Two locks: the data dir (one writer per vault and database) and the socket dir (so the
    // stale socket below is only ever removed by its owner).
    let _data_lock = single_instance(&data_dir)?;
    let _sock_lock = single_instance(sock_dir)?;
    // Safe to replace now: no other daemon holds the lock.
    if fs::symlink_metadata(&socket).is_ok_and(|m| m.file_type().is_socket()) {
        fs::remove_file(&socket)?;
    }
    let listener = UnixListener::bind(&socket)?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;

    let system_tor = tor_socks.is_some();
    let make_transport: ungov_cored::MakeTransport = match tor_socks {
        // The system tor: Arti's configuration (bridges) does not apply.
        Some(path) => {
            Box::new(move |_| Ok(SocksTransport::new(path.clone()) as Arc<dyn Transport>))
        }
        None => {
            private_dir(&data_dir.join("tor"))?;
            Box::new(|arti| {
                let t = ArtiTransport::new(arti)?;
                t.start_bootstrap();
                Ok(t as Arc<dyn Transport>)
            })
        }
    };
    let daemon = Daemon::new(Options {
        data_dir,
        own_uid: rustix::process::getuid().as_raw(),
        kdf: ungov_core::vault::tuned,
        make_transport,
        engine: EngineConfig::default(),
        config: cfg,
        config_path: Some(config_path),
        system_tor,
    })?;
    tracing::info!("ungov-cored listening (locked)");

    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    let served = tokio::select! {
        r = daemon.clone().serve(listener) => r,
        _ = term.recv() => Ok(()),
        _ = int.recv() => Ok(()),
        () = daemon.exited() => Ok(()),
    };
    daemon.shutdown().await;
    let _ = fs::remove_file(&socket);
    served?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn second_daemon_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let first = super::single_instance(dir.path()).unwrap();
        assert!(super::single_instance(dir.path()).is_err());
        drop(first);
        assert!(super::single_instance(dir.path()).is_ok());
    }
}
