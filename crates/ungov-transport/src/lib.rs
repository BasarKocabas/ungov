//! Transport trait and its Arti, SOCKS and (dev-only) loopback backends.
//!
//! Everything above this crate (WebSocket, HTTP for NIP-11, sync) takes a
//! `dyn Transport` and never touches sockets (INV-1).

#[cfg(all(feature = "dev", not(debug_assertions)))]
compile_error!("INV-11: the `dev` feature must never be enabled in a release build");

mod arti;
#[cfg(feature = "dev")]
mod loopback;
mod socks;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;
use ungov_proto::OnionV3Addr;

pub use arti::{ArtiConfig, ArtiTransport, PtBinary};
#[cfg(feature = "dev")]
pub use loopback::LoopbackTransport;
pub use socks::SocksTransport;

/// A validated address on an anonymity network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive] // I2P is added in a later phase
pub enum PeerAddr {
    OnionV3(OnionV3Addr),
}

/// Streams opened with different keys must never share a circuit.
/// Streams opened with the same key may.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct IsolationKey([u8; 32]);

impl IsolationKey {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

// Not derived: the key links an identity to its circuits, so keep it out of logs (R-10).
impl std::fmt::Debug for IsolationKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IsolationKey(..)")
    }
}

/// Bootstrap progress and health, for the UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportStatus {
    Bootstrapping { percent: u8 },
    Ready,
    Offline { reason: String },
}

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("the anonymity network is not ready")]
    NotReady,
    #[error("no service answers at this address")]
    Unreachable,
    #[error("invalid transport configuration: {0}")]
    Config(String),
    #[error("connection failed: {0}")]
    Io(#[from] std::io::Error),
}

pub trait AnonStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AnonStream for T {}

#[async_trait::async_trait]
pub trait Transport: Send + Sync + 'static {
    async fn connect(
        &self,
        addr: &PeerAddr,
        port: u16,
        isolation: &IsolationKey,
    ) -> Result<Box<dyn AnonStream>, TransportError>;

    fn status(&self) -> watch::Receiver<TransportStatus>;

    /// Stop using circuits tied to this key (after a Oneshot task, or when an identity is deleted).
    /// Backends that cannot close circuits on demand (Arti) rotate to new ones instead.
    async fn retire(&self, isolation: &IsolationKey);
}
