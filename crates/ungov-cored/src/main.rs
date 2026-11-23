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
use ungov_transport::{ArtiTransport, Transport};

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

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // First, before any key can be in memory.
    ungov_cored::disable_core_dumps()?;
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_writer(std::io::stderr)
        .init();
    let args = Args::parse();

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

    let sock_dir = socket.parent().ok_or("socket path has no directory")?;
    private_dir(sock_dir)?;
    // Two locks: the data dir (one writer per vault and database) and the socket dir (so the
    // stale socket below is only ever removed by its owner).
    private_dir(&data_dir)?;
    let _data_lock = single_instance(&data_dir)?;
    let _sock_lock = single_instance(sock_dir)?;
    // Safe to replace now: no other daemon holds the lock.
    if fs::symlink_metadata(&socket).is_ok_and(|m| m.file_type().is_socket()) {
        fs::remove_file(&socket)?;
    }
    let listener = UnixListener::bind(&socket)?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;

    private_dir(&data_dir.join("tor"))?;
    let daemon = Daemon::new(Options {
        data_dir,
        own_uid: rustix::process::getuid().as_raw(),
        kdf: ungov_core::vault::tuned,
        make_transport: Box::new(|arti| {
            let t = ArtiTransport::new(arti)?;
            t.start_bootstrap();
            Ok(t as Arc<dyn Transport>)
        }),
        engine: EngineConfig::default(),
        config: cfg,
        config_path: Some(config_path),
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
