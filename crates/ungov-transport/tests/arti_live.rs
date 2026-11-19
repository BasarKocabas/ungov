//! Live Tor test (needs network; run by hand, phase 2 "Recorded" acceptance item):
//!
//!   cargo nextest run -p ungov-transport --run-ignored only --no-capture
//!
//! State persists under the target dir, so the first run measures a cold bootstrap and later
//! runs a warm one. Override the target with `UNGOV_TEST_ONION=<56 chars>.onion`.

use std::time::Instant;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use ungov_transport::{
    ArtiConfig, ArtiTransport, IsolationKey, PeerAddr, Transport, TransportStatus,
};

/// The Tor Project's website onion service.
const DEFAULT_ONION: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";

#[tokio::test(flavor = "multi_thread")]
#[ignore = "uses the live Tor network"]
async fn bootstrap_and_fetch_over_onion() {
    let onion = std::env::var("UNGOV_TEST_ONION").unwrap_or_else(|_| DEFAULT_ONION.into());
    let addr = PeerAddr::OnionV3(onion.parse().expect("valid v3 onion address"));
    let base = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("arti-live");
    let warm = base.join("state").exists();
    let cfg = ArtiConfig {
        state_dir: base.join("state"),
        cache_dir: base.join("cache"),
        ..ArtiConfig::default()
    };

    let t0 = Instant::now();
    let tor = ArtiTransport::new(&cfg).unwrap();
    let mut status = tor.status();
    tor.start_bootstrap();
    status
        .wait_for(|s| *s == TransportStatus::Ready)
        .await
        .unwrap();
    let bootstrap = t0.elapsed();

    let key = IsolationKey::from_bytes([42; 32]);
    let t1 = Instant::now();
    let mut s = tor.connect(&addr, 80, &key).await.expect("onion connect");
    let first_connect = t1.elapsed();

    let t2 = Instant::now();
    s.write_all(format!("HEAD / HTTP/1.0\r\nHost: {onion}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    s.flush().await.unwrap(); // Arti buffers writes until flushed
    let mut head = [0u8; 8];
    let n = s.read(&mut head).await.unwrap();
    let rtt = t2.elapsed();
    assert!(
        head[..n].starts_with(b"HTTP/"),
        "{n} bytes: {:?}",
        String::from_utf8_lossy(&head[..n])
    );

    let t3 = Instant::now();
    drop(tor.connect(&addr, 80, &key).await.expect("reuse"));
    let reconnect = t3.elapsed();

    println!(
        "bootstrap ({}): {bootstrap:.2?}; first onion connect: {first_connect:.2?}; \
         request round trip: {rtt:.2?}; second connect, same isolation: {reconnect:.2?}",
        if warm { "warm" } else { "cold" }
    );
}
