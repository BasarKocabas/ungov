//! SOCKS5 to a system `tor` daemon over a Unix socket (guide 8.2): the fallback backend, and
//! later the relay's outbound path.
//!
//! Isolation: each `IsolationKey` gets random SOCKS credentials, and tor (`IsolateSOCKSAuth`, on
//! by default) never puts streams with different credentials on one circuit. The password is
//! random rather than derived from the key (the key never leaves the process) or from a counter
//! (a counter restarts each run and could reuse a circuit the previous run left open).
//!
//! Status: tor's bootstrap progress needs its control port, which we don't use. A local probe
//! (SOCKS greeting only, no network request) sets `Ready` once tor answers, retrying with backoff
//! while it doesn't. A failed handshake or a tor-side failure sets `Offline` until the next
//! successful connect.

use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::watch;

use crate::{AnonStream, IsolationKey, PeerAddr, Transport, TransportError, TransportStatus};

/// Any name works; it must only avoid tor's reserved `<torS0X>` prefix.
const USER: &[u8] = b"ungov";

pub struct SocksTransport {
    socket: PathBuf,
    creds: Mutex<HashMap<IsolationKey, String>>,
    status: watch::Sender<TransportStatus>,
}

impl SocksTransport {
    /// `socket` is tor's `SocksPort unix:<path>`. Recommended flags: `ExtendedErrors`.
    /// Must run inside a tokio runtime (starts the readiness probe).
    pub fn new(socket: impl Into<PathBuf>) -> Arc<Self> {
        let t = Arc::new(Self {
            socket: socket.into(),
            creds: Mutex::default(),
            status: watch::Sender::new(TransportStatus::Bootstrapping { percent: 0 }),
        });
        let (path, status) = (t.socket.clone(), t.status.clone());
        tokio::spawn(async move {
            let mut wait = Duration::from_secs(1);
            while !greets(&path).await {
                status.send_replace(offline());
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(Duration::from_secs(60));
            }
            // A connect may have set a fresher status meanwhile; only replace the initial one.
            status.send_if_modified(|s| {
                let initial = matches!(
                    s,
                    TransportStatus::Bootstrapping { .. } | TransportStatus::Offline { .. }
                );
                if initial {
                    *s = TransportStatus::Ready;
                }
                initial
            });
        });
        t
    }

    fn password(&self, key: &IsolationKey) -> Result<String, TransportError> {
        let mut creds = self.creds.lock().unwrap();
        if let Some(p) = creds.get(key) {
            return Ok(p.clone());
        }
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|_| io_err("no OS randomness"))?;
        let p: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        creds.insert(key.clone(), p.clone());
        Ok(p)
    }
}

fn offline() -> TransportStatus {
    TransportStatus::Offline {
        reason: "tor daemon unreachable".into(),
    }
}

/// True if a SOCKS5 server that accepts username/password auth answers at `path`.
async fn greets(path: &std::path::Path) -> bool {
    let Ok(mut s) = UnixStream::connect(path).await else {
        return false;
    };
    let mut two = [0u8; 2];
    s.write_all(&[5, 1, 2]).await.is_ok() && s.read_exact(&mut two).await.is_ok() && two == [5, 2]
}

/// SOCKS length byte; refuses instead of truncating (I2P names or long passwords later).
fn len_u8(b: &[u8]) -> Result<u8, TransportError> {
    u8::try_from(b.len()).map_err(|_| io_err("tor SOCKS: field longer than 255 bytes"))
}

fn io_err(msg: &'static str) -> TransportError {
    TransportError::Io(io::Error::other(msg))
}

/// SOCKS5 CONNECT with username/password auth (RFC 1928, RFC 1929). Reads exactly the reply,
/// never into the stream's data. Errors carry fixed text only: no host, no password (R-10).
async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    host: &str,
    port: u16,
    pass: &str,
) -> Result<(), TransportError> {
    let mut two = [0u8; 2];
    s.write_all(&[5, 1, 2]).await?;
    s.read_exact(&mut two).await?;
    if two != [5, 2] {
        return Err(io_err("tor SOCKS: username/password auth refused"));
    }

    let mut auth = vec![1, len_u8(USER)?];
    auth.extend_from_slice(USER);
    auth.push(len_u8(pass.as_bytes())?);
    auth.extend_from_slice(pass.as_bytes());
    s.write_all(&auth).await?;
    s.read_exact(&mut two).await?;
    if two != [1, 0] {
        return Err(io_err("tor SOCKS: authentication failed"));
    }

    // ATYP 3 (domain name): tor resolves the onion itself, nothing is looked up locally (INV-1).
    let mut req = vec![5, 1, 0, 3, len_u8(host.as_bytes())?];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await?;

    let mut head = [0u8; 4];
    s.read_exact(&mut head).await?;
    if head[0] != 5 {
        return Err(io_err("tor SOCKS: bad reply version"));
    }
    match head[1] {
        0 => {}
        // Host unreachable, refused; F0–F7 are tor's onion-service ExtendedErrors.
        4 | 5 | 0xf0..=0xf7 => return Err(TransportError::Unreachable),
        // TTL expired: tor's generic stream timeout, also when it has no working circuits.
        6 => return Err(TransportError::NotReady),
        rep => {
            return Err(TransportError::Io(io::Error::other(format!(
                "tor SOCKS reply 0x{rep:02x}"
            ))));
        }
    }
    let addr_len = match head[3] {
        1 => 4,
        4 => 16,
        3 => s.read_u8().await? as usize,
        _ => return Err(io_err("tor SOCKS: bad address type in reply")),
    };
    let mut bound = vec![0u8; addr_len + 2]; // bound address and port, unused
    s.read_exact(&mut bound).await?;
    Ok(())
}

#[async_trait::async_trait]
impl Transport for SocksTransport {
    async fn connect(
        &self,
        addr: &PeerAddr,
        port: u16,
        isolation: &IsolationKey,
    ) -> Result<Box<dyn AnonStream>, TransportError> {
        let PeerAddr::OnionV3(onion) = addr;
        let pass = self.password(isolation)?;
        let mut s = match UnixStream::connect(&self.socket).await {
            Ok(s) => s,
            Err(e) => {
                self.status.send_replace(offline());
                return Err(e.into());
            }
        };
        match handshake(&mut s, &onion.to_string(), port, &pass).await {
            Ok(()) => {
                self.status.send_replace(TransportStatus::Ready);
                Ok(Box::new(s))
            }
            // The service's own failure says nothing about tor's health.
            Err(TransportError::Unreachable) => Err(TransportError::Unreachable),
            Err(e) => {
                self.status.send_replace(TransportStatus::Offline {
                    reason: "tor daemon failed the request".into(),
                });
                Err(e)
            }
        }
    }

    fn status(&self) -> watch::Receiver<TransportStatus> {
        self.status.subscribe()
    }

    async fn retire(&self, isolation: &IsolationKey) {
        self.creds.lock().unwrap().remove(isolation);
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::duplex;

    use super::*;

    const HOST: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";

    /// Fake tor: checks the client's bytes, answers with `method`, `auth`, then `reply`, then
    /// sends "hi" as stream data. Returns the password the client sent.
    async fn fake_tor(
        mut s: tokio::io::DuplexStream,
        method: u8,
        auth: u8,
        reply: Vec<u8>,
    ) -> String {
        let mut b = [0u8; 3];
        s.read_exact(&mut b).await.unwrap();
        assert_eq!(b, [5, 1, 2]);
        s.write_all(&[5, method]).await.unwrap();
        if method != 2 {
            return String::new();
        }
        let mut b = [0u8; 2];
        s.read_exact(&mut b).await.unwrap();
        let mut user = vec![0u8; b[1] as usize];
        s.read_exact(&mut user).await.unwrap();
        assert_eq!(user, USER);
        let mut pass = vec![0u8; s.read_u8().await.unwrap() as usize];
        s.read_exact(&mut pass).await.unwrap();
        s.write_all(&[1, auth]).await.unwrap();
        if auth != 0 {
            return String::from_utf8(pass).unwrap();
        }
        let mut b = [0u8; 5];
        s.read_exact(&mut b).await.unwrap();
        assert_eq!(b, [5, 1, 0, 3, HOST.len() as u8]);
        let mut host = vec![0u8; HOST.len()];
        s.read_exact(&mut host).await.unwrap();
        assert_eq!(host, HOST.as_bytes());
        assert_eq!(s.read_u16().await.unwrap(), 80);
        s.write_all(&reply).await.unwrap();
        s.write_all(b"hi").await.unwrap();
        String::from_utf8(pass).unwrap()
    }

    async fn run(method: u8, auth: u8, reply: &[u8]) -> Result<(), TransportError> {
        let (mut c, srv) = duplex(1024);
        let tor = tokio::spawn(fake_tor(srv, method, auth, reply.to_vec()));
        let r = handshake(&mut c, HOST, 80, "0123456789abcdef0123456789abcdef").await;
        if r.is_ok() {
            let mut data = [0u8; 2];
            c.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"hi", "stream positioned after the reply");
        }
        assert_eq!(tor.await.unwrap(), "0123456789abcdef0123456789abcdef");
        r
    }

    #[tokio::test]
    async fn success_with_each_bound_address_form() {
        run(2, 0, &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        run(
            2,
            0,
            &[
                5, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
        )
        .await
        .unwrap();
        run(2, 0, &[5, 0, 0, 3, 3, b'a', b'b', b'c', 0, 0])
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn failure_replies() {
        assert!(matches!(
            run(2, 0, &[5, 6, 0, 1]).await,
            Err(TransportError::NotReady)
        ));
        for reply in [&[5, 0xf0, 0, 1][..], &[5, 4, 0, 1][..]] {
            assert!(matches!(
                run(2, 0, reply).await,
                Err(TransportError::Unreachable)
            ));
        }
        assert!(matches!(
            run(2, 0, &[5, 1, 0, 1]).await,
            Err(TransportError::Io(_))
        ));
        let (mut c, srv) = duplex(1024);
        tokio::spawn(fake_tor(srv, 0xff, 0, vec![]));
        assert!(matches!(
            handshake(&mut c, HOST, 80, "p").await,
            Err(TransportError::Io(_))
        ));
        let (mut c, srv) = duplex(1024);
        tokio::spawn(fake_tor(srv, 2, 1, vec![]));
        let err = handshake(&mut c, HOST, 80, "secret-pass")
            .await
            .err()
            .unwrap();
        assert!(!format!("{err}").contains("secret"), "{err}");
    }

    #[tokio::test]
    async fn credentials_follow_isolation_keys() {
        let t = SocksTransport::new("/nonexistent");
        let (a, b) = (
            IsolationKey::from_bytes([1; 32]),
            IsolationKey::from_bytes([2; 32]),
        );
        let pa = t.password(&a).unwrap();
        assert_eq!(pa.len(), 32);
        assert!(pa.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(pa, "01".repeat(16), "not derived from the key");
        assert_eq!(
            t.password(&a.clone()).unwrap(),
            pa,
            "equal keys, same credentials"
        );
        assert_ne!(t.password(&b).unwrap(), pa, "different keys never share");
        t.retire(&a).await;
        assert_ne!(t.password(&a).unwrap(), pa, "retire rotates");
    }

    #[tokio::test]
    async fn probe_reports_ready_when_tor_answers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("socks");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut b = [0u8; 3];
            s.read_exact(&mut b).await.unwrap();
            s.write_all(&[5, 2]).await.unwrap();
        });
        let t = SocksTransport::new(&path);
        let mut rx = t.status();
        let ready = rx.wait_for(|s| *s == TransportStatus::Ready);
        tokio::time::timeout(Duration::from_secs(5), ready)
            .await
            .unwrap()
            .unwrap();
        assert!(len_u8(&[0; 256]).is_err() && len_u8(&[0; 255]).unwrap() == 255);
    }

    #[tokio::test]
    async fn missing_socket_is_offline() {
        let t = SocksTransport::new("/nonexistent/ungov-socks");
        let addr = PeerAddr::OnionV3(HOST.parse().unwrap());
        let err = t
            .connect(&addr, 80, &IsolationKey::from_bytes([0; 32]))
            .await
            .err()
            .unwrap();
        assert!(matches!(err, TransportError::Io(_)));
        assert!(matches!(
            *t.status().borrow(),
            TransportStatus::Offline { .. }
        ));
    }
}
