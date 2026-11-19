//! Live test through a tor daemon (run by hand). A private tor needs no root:
//!
//!   mkdir -p target/tmp/tor && tor --SocksPort "unix:$PWD/target/tmp/tor/socks ExtendedErrors" \
//!     --DataDirectory target/tmp/tor/data --ControlPort 0 &
//!   UNGOV_TOR_SOCKS=$PWD/target/tmp/tor/socks \
//!     cargo nextest run -p ungov-transport --run-ignored only --no-capture

use std::time::Instant;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use ungov_transport::{IsolationKey, PeerAddr, SocksTransport, Transport, TransportStatus};

/// The Tor Project's website onion service.
const ONION: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";

#[tokio::test]
#[ignore = "needs a running tor daemon (UNGOV_TOR_SOCKS)"]
async fn fetch_over_tor_daemon() {
    let socket = std::env::var("UNGOV_TOR_SOCKS").expect("set UNGOV_TOR_SOCKS to tor's SocksPort");
    let tor = SocksTransport::new(socket);
    let addr = PeerAddr::OnionV3(ONION.parse().unwrap());

    for (i, key) in [[1u8; 32], [2; 32]].into_iter().enumerate() {
        let t = Instant::now();
        let mut s = tor
            .connect(&addr, 80, &IsolationKey::from_bytes(key))
            .await
            .expect("connect through tor");
        let connect = t.elapsed();
        s.write_all(format!("HEAD / HTTP/1.0\r\nHost: {ONION}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut head = [0u8; 8];
        let n = s.read(&mut head).await.unwrap();
        assert!(head[..n].starts_with(b"HTTP/"), "{:?}", &head[..n]);
        println!(
            "key {i}: onion connect via tor daemon {connect:.2?}, total {:.2?}",
            t.elapsed()
        );
    }
    assert_eq!(*tor.status().borrow(), TransportStatus::Ready);
}
