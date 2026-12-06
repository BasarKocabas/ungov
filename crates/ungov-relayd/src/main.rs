//! `ungov-relayd`: serves the relay on a Unix socket that the system `tor` daemon
//! publishes as an onion service (guide 8.4, 9.1), plus the admin socket for `relayctl`.

#[cfg(all(feature = "dev", not(debug_assertions)))]
compile_error!("INV-11: the `dev` feature must never be enabled in a release build");

use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use tokio::net::UnixListener;
use tokio::signal::unix::{SignalKind, signal};
use ungov_relay::config::Config;
use ungov_relay::relay::Relay;
use ungov_relay::{admin, conn};

const PURGE_EVERY: Duration = Duration::from_secs(600);

#[derive(Parser)]
#[command(version, about = "ungov relay daemon")]
struct Args {
    /// Path to relay.toml.
    #[arg(long, default_value = "/etc/ungov-relay/relay.toml")]
    config: PathBuf,
    /// Also listen on a loopback TCP address (development only).
    #[cfg(feature = "dev")]
    #[arg(long)]
    dev_listen: Option<std::net::SocketAddr>,
}

/// Bind a Unix socket, replacing a stale socket file, then set its mode.
fn bind(path: &Path, mode: u32) -> std::io::Result<UnixListener> {
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_socket()) {
        std::fs::remove_file(path)?;
    }
    let listener = UnixListener::bind(path)?;
    // With the usual umask 022 the socket is not writable by others before this,
    // and connecting needs write permission.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(listener)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_writer(std::io::stderr)
        .init();
    let args = Args::parse();
    let cfg: Config = toml::from_str(&std::fs::read_to_string(&args.config)?)?;
    #[cfg(feature = "dev")]
    if args.dev_listen.is_some_and(|a| !a.ip().is_loopback()) {
        return Err("--dev-listen must be a loopback address".into());
    }
    match (&cfg.info.onion, cfg.info.onion_addr()) {
        (Some(_), None) => return Err("info.onion is not a v3 onion address".into()),
        (None, _) => {
            tracing::warn!("info.onion is unset: NIP-42 is refused, no gift wraps are served")
        }
        _ => {}
    }
    let relay = Relay::open(cfg.clone())?;

    // Group access is for tor. tor keeps only its primary group, so the deployment puts the socket
    // in a setgid directory owned by group toranon (deploy/tmpfiles.d); the relay never joins it.
    let public = bind(&cfg.listen.unix_socket, 0o660)?;
    let admin_sock = bind(&cfg.listen.admin_socket, 0o600)?;
    tracing::info!("relay listening");

    tokio::spawn(accept_loop(public, relay.clone(), false));
    tokio::spawn(accept_loop(admin_sock, relay.clone(), true));
    #[cfg(feature = "dev")]
    if let Some(addr) = args.dev_listen {
        tokio::spawn(dev_listen(addr, relay.clone()));
    }

    // The adaptive PoW minimum (`pow.adaptive`).
    tokio::spawn(relay.clone().adapt_pow());

    let maintenance = relay.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(PURGE_EVERY);
        loop {
            tick.tick().await;
            match maintenance.purge().await {
                Ok(n) => tracing::info!(removed = n, "purge"),
                Err(e) => tracing::warn!(error = %e, "purge failed"),
            }
        }
    });

    let mut term = signal(SignalKind::terminate())?;
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    let _ = std::fs::remove_file(&cfg.listen.unix_socket);
    let _ = std::fs::remove_file(&cfg.listen.admin_socket);
    tracing::info!("relay stopped");
    Ok(())
}

async fn accept_loop(listener: UnixListener, relay: Arc<Relay>, is_admin: bool) {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let relay = relay.clone();
                tokio::spawn(async move {
                    let _ = if is_admin {
                        admin::serve(relay, stream).await
                    } else {
                        conn::serve(relay, stream).await
                    };
                });
            }
            Err(e) => {
                tracing::warn!(error = %e, "accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

#[cfg(feature = "dev")]
async fn dev_listen(addr: std::net::SocketAddr, relay: Arc<Relay>) {
    // INV-1 exception for development only; main() refuses anything but loopback.
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => return tracing::warn!(error = %e, "dev listener failed"),
    };
    while let Ok((stream, _)) = listener.accept().await {
        tokio::spawn(conn::serve(relay.clone(), stream));
    }
}
