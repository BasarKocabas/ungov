//! Phase 1 acceptance: one connection flooding invalid events does not grow relay
//! memory beyond a fixed bound, and an honest connection is still served.

use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use nostr::event::{EventBuilder, FinalizeUnsignedEvent, Kind, SignEvent};
use nostr::key::Keys;
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message;
use ungov_relay::config::Config;
use ungov_relay::conn;
use ungov_relay::relay::Relay;

fn rss_bytes() -> u64 {
    let statm = std::fs::read_to_string("/proc/self/statm").unwrap();
    let pages: u64 = statm.split_whitespace().nth(1).unwrap().parse().unwrap();
    pages * 4096
}

async fn connect(
    relay: &std::sync::Arc<Relay>,
) -> tokio_tungstenite::WebSocketStream<tokio::io::DuplexStream> {
    let (client, server) = tokio::io::duplex(1 << 16);
    tokio::spawn(conn::serve(relay.clone(), server));
    let mut ws = tokio_tungstenite::client_async("ws://relay.invalid/", client)
        .await
        .unwrap()
        .0;
    assert_eq!(
        next_json(&mut ws).await[0],
        "AUTH",
        "the challenge comes first"
    );
    ws
}

/// A syntactically valid event with a random ID and signature: fails at PoW or ID check.
fn junk(i: u64) -> String {
    let mut id = [0u8; 32];
    id[0] = 0xff; // no leading zero bits: fails PoW and lands in the rejected cache
    id[24..].copy_from_slice(&i.to_be_bytes());
    format!(
        r#"["EVENT",{{"id":"{}","pubkey":"{}","created_at":1700000000,"kind":1,"tags":[],"content":"{}","sig":"{}"}}]"#,
        hex(&id),
        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        i,
        "00".repeat(64)
    )
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn flood_is_bounded_and_honest_client_is_served() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.storage.path = dir.path().join("relay.db");
    cfg.pow.default_min_bits = 8;
    let relay = Relay::open(cfg).unwrap();

    let flood = connect(&relay).await;
    let (mut tx, mut rx) = flood.split();
    // Drain replies so the flooder is never slowed by its own backpressure.
    tokio::spawn(async move { while rx.next().await.is_some() {} });
    let sender = tokio::spawn(async move {
        for i in 0u64.. {
            let msg = if i % 10 == 0 {
                "[\"EVENT\",{garbage".to_string()
            } else {
                junk(i)
            };
            if tx.send(Message::text(msg)).await.is_err() {
                return i;
            }
        }
        unreachable!()
    });

    tokio::time::sleep(Duration::from_secs(2)).await;
    let before = rss_bytes();

    // Honest client: publishes a mined event and reads it back while the flood runs.
    let keys = Keys::generate();
    let unsigned = EventBuilder::new(Kind::TextNote, "honest").finalize_unsigned(keys.public_key());
    let event = keys
        .sign_event(ungov_proto::pow::mine(unsigned, 8))
        .unwrap();
    let mut honest = connect(&relay).await;
    let started = Instant::now();
    honest
        .send(Message::text(format!(r#"["EVENT",{}]"#, event.as_json())))
        .await
        .unwrap();
    let reply = next_json(&mut honest).await;
    assert_eq!(reply, json!(["OK", event.id.to_hex(), true, ""]));
    honest
        .send(Message::text(
            json!(["REQ", "s", {"ids": [event.id.to_hex()]}]).to_string(),
        ))
        .await
        .unwrap();
    assert_eq!(next_json(&mut honest).await[2]["id"], event.id.to_hex());
    assert_eq!(next_json(&mut honest).await[0], "EOSE");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "honest client waited {:?}",
        started.elapsed()
    );

    tokio::time::sleep(Duration::from_secs(6)).await;
    let after = rss_bytes();
    sender.abort();
    let received = relay
        .stats
        .events_received
        .load(std::sync::atomic::Ordering::Relaxed);
    assert!(
        received > 10_000,
        "flood too slow to mean anything: {received} events"
    );
    let growth = after.saturating_sub(before);
    // The rejected-event cache is the only per-event state, capped at 100k entries.
    assert!(
        growth < 48 << 20,
        "RSS grew {} MiB during the flood ({received} events)",
        growth >> 20
    );
    eprintln!("flood: {received} events, RSS growth {} KiB", growth >> 10);
}

async fn next_json(ws: &mut tokio_tungstenite::WebSocketStream<tokio::io::DuplexStream>) -> Value {
    loop {
        let m = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if let Message::Text(t) = m {
            return serde_json::from_str(t.as_str()).unwrap();
        }
    }
}
