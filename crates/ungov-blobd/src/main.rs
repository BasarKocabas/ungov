//! `ungov-blobd`: serves an onion Blossom blob server (BUD-01/02/06/11/12) on a Unix socket
//! published by the system `tor` daemon, plus the 0600 admin socket for `blobctl`.

#[cfg(all(feature = "dev", not(debug_assertions)))]
compile_error!("INV-11: the `dev` feature must never be enabled in a release build");

use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use tokio::net::UnixListener;
use tokio::signal::unix::{SignalKind, signal};
use ungov_blob::config::Config;
use ungov_blob::server::BlobServer;
use ungov_blob::{admin, http};

const PURGE_EVERY: Duration = Duration::from_secs(600);

#[derive(Parser)]
#[command(version, about = "ungov onion Blossom blob server daemon")]
struct Args {
    /// Path to blob.toml.
    #[arg(long, default_value = "/etc/ungov-blob/blob.toml")]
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
    cfg.validate()?;
    #[cfg(feature = "dev")]
    if args.dev_listen.is_some_and(|a| !a.ip().is_loopback()) {
        return Err("--dev-listen must be a loopback address".into());
    }
    // `server.onion` is required in both dev and release for BUD-11 `server` validation parity
    // and Blob Descriptor URL generation (R-8).
    if cfg.server.onion_addr().is_none() {
        return Err("server.onion must be set to a valid v3 .onion address".into());
    }
    let server = BlobServer::open(cfg.clone())?;

    let public = bind(&cfg.listen.unix_socket, 0o660)?;
    let admin_sock = bind(&cfg.listen.admin_socket, 0o600)?;
    tracing::info!("blob server listening");

    tokio::spawn(accept_loop(public, server.clone(), false));
    tokio::spawn(accept_loop(admin_sock, server.clone(), true));
    #[cfg(feature = "dev")]
    if let Some(addr) = args.dev_listen {
        tokio::spawn(dev_listen(addr, server.clone()));
    }

    let maintenance = server.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(PURGE_EVERY);
        loop {
            tick.tick().await;
            match maintenance.purge().await {
                Ok(n) => tracing::info!(removed = n, "blob purge"),
                Err(e) => tracing::warn!(error = %e, "blob purge failed"),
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
    tracing::info!("blob server stopped");
    Ok(())
}

async fn accept_loop(listener: UnixListener, server: Arc<BlobServer>, is_admin: bool) {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let server = server.clone();
                tokio::spawn(async move {
                    if is_admin {
                        let _ = admin::serve(server, stream).await;
                    } else {
                        http::serve(server, stream).await;
                    }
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
async fn dev_listen(addr: std::net::SocketAddr, server: Arc<BlobServer>) {
    // INV-1 exception for development only; main() refuses anything but loopback.
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => return tracing::warn!(error = %e, "dev listener failed"),
    };
    while let Ok((stream, _)) = listener.accept().await {
        tokio::spawn(http::serve(server.clone(), stream));
    }
}
