//! Opening a WebSocket to the relay: through tor's SOCKS socket to its onion address (one
//! isolated circuit per isolation key), or straight to its Unix socket (the control group).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use ungov_proto::OnionV3Addr;
use ungov_transport::{AnonStream, IsolationKey, PeerAddr, SocksTransport, Transport};

pub type Ws = WebSocketStream<Box<dyn AnonStream>>;
pub type Error = Box<dyn std::error::Error + Send + Sync>;

/// Largest message read: a 2 MiB event in its frame, with room.
const MAX_MESSAGE: usize = 8 << 20;

#[derive(clap::Args, Clone)]
pub struct Target {
    /// The relay's onion address (also the NIP-42 `relay` tag).
    #[arg(long)]
    pub onion: OnionV3Addr,
    /// Tor's `SocksPort unix:` socket.
    #[arg(long)]
    pub tor_socks: Option<PathBuf>,
    /// The relay's Unix socket (the control group, and `probe` without `--tor-socks`).
    #[arg(long)]
    pub relay_socket: Option<PathBuf>,
}

/// How a user reaches the relay.
#[derive(Clone)]
pub enum Route {
    Tor {
        socks: Arc<SocksTransport>,
        circuit: u32,
    },
    Direct(PathBuf),
}

impl Route {
    pub fn is_tor(&self) -> bool {
        matches!(self, Self::Tor { .. })
    }
}

pub async fn connect(route: &Route, onion: &OnionV3Addr) -> Result<Ws, Error> {
    let stream: Box<dyn AnonStream> = match route {
        Route::Tor { socks, circuit } => {
            let mut key = [0u8; 32];
            key[..4].copy_from_slice(&circuit.to_be_bytes());
            key[31] = 0x5a;
            socks
                .connect(
                    &PeerAddr::OnionV3(*onion),
                    80,
                    &IsolationKey::from_bytes(key),
                )
                .await?
        }
        Route::Direct(path) => Box::new(tokio::net::UnixStream::connect(path).await?),
    };
    let cfg = WebSocketConfig::default()
        .max_message_size(Some(MAX_MESSAGE))
        .max_frame_size(Some(MAX_MESSAGE));
    let (ws, _) =
        tokio_tungstenite::client_async_with_config(format!("ws://{onion}/"), stream, Some(cfg))
            .await?;
    Ok(ws)
}

/// Wait until tor's SOCKS socket answers (the transport's own readiness probe).
pub async fn socks(path: &std::path::Path) -> Result<Arc<SocksTransport>, Error> {
    let t = SocksTransport::new(path);
    let mut status = t.status();
    tokio::time::timeout(Duration::from_secs(120), async {
        while *status.borrow_and_update() != ungov_transport::TransportStatus::Ready {
            status.changed().await?;
        }
        Ok::<_, Error>(())
    })
    .await
    .map_err(|_| "tor's SOCKS socket did not become ready")??;
    Ok(t)
}

/// One `REQ` answered with `EOSE`: the relay is reachable by this route.
pub async fn probe(t: &Target) -> Result<(), Box<dyn std::error::Error>> {
    let route = match (&t.tor_socks, &t.relay_socket) {
        (Some(s), _) => Route::Tor {
            socks: socks(s).await.map_err(|e| e.to_string())?,
            circuit: u32::MAX,
        },
        (None, Some(p)) => Route::Direct(p.clone()),
        (None, None) => return Err("give --tor-socks or --relay-socket".into()),
    };
    let start = tokio::time::Instant::now();
    let mut ws = tokio::time::timeout(Duration::from_secs(120), connect(&route, &t.onion))
        .await
        .map_err(|_| "connect timed out")?
        .map_err(|e| e.to_string())?;
    ws.send(Message::text(
        json!(["REQ", "probe", {"kinds": [1], "limit": 1}]).to_string(),
    ))
    .await?;
    let eose = tokio::time::timeout(Duration::from_secs(60), async {
        while let Some(m) = ws.next().await {
            if let Message::Text(t) = m?
                && t.as_str().starts_with("[\"EOSE\"")
            {
                return Ok::<_, Box<dyn std::error::Error>>(());
            }
        }
        Err("closed before EOSE".into())
    })
    .await
    .map_err(|_| "no EOSE in time")?;
    eose?;
    println!("probe: EOSE after {} ms", start.elapsed().as_millis());
    let _ = ws.close(None).await;
    Ok(())
}
