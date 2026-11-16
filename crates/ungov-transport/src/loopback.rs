//! Dev-only transport (INV-11): fake onion addresses mapped to local Unix sockets.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;

use tokio::net::UnixStream;
use tokio::sync::watch;

use crate::{AnonStream, IsolationKey, PeerAddr, Transport, TransportError, TransportStatus};

pub struct LoopbackTransport {
    routes: Mutex<HashMap<(PeerAddr, u16), PathBuf>>,
    status: watch::Sender<TransportStatus>,
}

impl Default for LoopbackTransport {
    fn default() -> Self {
        Self {
            routes: Mutex::default(),
            status: watch::Sender::new(TransportStatus::Ready),
        }
    }
}

impl LoopbackTransport {
    pub fn new() -> Self {
        Self::default()
    }

    /// Routes `addr:port` to the Unix socket at `socket`.
    pub fn route(&self, addr: PeerAddr, port: u16, socket: impl Into<PathBuf>) {
        self.routes
            .lock()
            .unwrap()
            .insert((addr, port), socket.into());
    }
}

#[async_trait::async_trait]
impl Transport for LoopbackTransport {
    async fn connect(
        &self,
        addr: &PeerAddr,
        port: u16,
        _isolation: &IsolationKey,
    ) -> Result<Box<dyn AnonStream>, TransportError> {
        let path = self.routes.lock().unwrap().get(&(*addr, port)).cloned();
        let path = path.ok_or(TransportError::Unreachable)?;
        Ok(Box::new(UnixStream::connect(path).await?))
    }

    fn status(&self) -> watch::Receiver<TransportStatus> {
        self.status.subscribe()
    }

    async fn retire(&self, _isolation: &IsolationKey) {}
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;
    use ungov_proto::OnionV3Addr;

    use super::*;

    #[tokio::test]
    async fn connects_to_routed_socket_and_refuses_unknown_addresses() {
        let dir = std::env::temp_dir().join(format!("ungov-loopback-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("relay.sock");
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
        });

        let addr = PeerAddr::OnionV3(OnionV3Addr::from_public_key([7; 32]));
        let other = PeerAddr::OnionV3(OnionV3Addr::from_public_key([8; 32]));
        let key = IsolationKey::from_bytes([0; 32]);
        let t = LoopbackTransport::new();
        t.route(addr, 80, &sock);
        assert_eq!(*t.status().borrow(), TransportStatus::Ready);

        let mut s = t.connect(&addr, 80, &key).await.unwrap();
        s.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");

        for (a, port) in [(other, 80), (addr, 81)] {
            let err = t.connect(&a, port, &key).await.err().unwrap();
            assert!(matches!(err, TransportError::Unreachable));
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
