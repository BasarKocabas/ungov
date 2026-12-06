//! `relayctl` protocol: ban, delete, set, export and import, in-process.

use nostr::event::{EventBuilder, FinalizeEvent, Kind};
use nostr::key::Keys;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use ungov_relay::admin;
use ungov_relay::config::Config;
use ungov_relay::relay::{ConnLimits, EventReply, Relay};

struct Admin {
    r: tokio::io::Lines<BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>>,
    w: tokio::io::WriteHalf<tokio::io::DuplexStream>,
}

impl Admin {
    async fn call(&mut self, req: Value) -> Value {
        self.w
            .write_all(format!("{req}\n").as_bytes())
            .await
            .unwrap();
        serde_json::from_str(&self.r.next_line().await.unwrap().unwrap()).unwrap()
    }
}

#[tokio::test]
async fn ban_delete_set_export_import() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.storage.path = dir.path().join("relay.db");
    cfg.pow.default_min_bits = 0;
    let relay = Relay::open(cfg.clone()).unwrap();
    let (a, b) = tokio::io::duplex(1 << 16);
    tokio::spawn(admin::serve(relay.clone(), b));
    let (r, w) = tokio::io::split(a);
    let mut ctl = Admin {
        r: BufReader::new(r).lines(),
        w,
    };

    let keys = Keys::generate();
    let note = |c: &str| {
        EventBuilder::new(Kind::TextNote, c)
            .finalize(&keys)
            .unwrap()
    };
    let publish = |e: nostr::event::Event| {
        let relay = relay.clone();
        let cfg = cfg.clone();
        async move {
            relay
                .handle_event(&e.as_json(), e.clone(), &mut ConnLimits::new(&cfg))
                .await
        }
    };

    let kept = note("kept");
    assert!(publish(kept.clone()).await.accepted);

    let ban = json!({"cmd": "ban-key", "pubkey": keys.public_key().to_hex(), "note": "test"});
    assert_eq!(ctl.call(ban).await, json!({"ok": true}));
    let EventReply {
        accepted, message, ..
    } = publish(note("banned")).await;
    assert!(!accepted && message.starts_with("blocked:"), "{message}");
    ctl.call(json!({"cmd": "unban-key", "pubkey": keys.public_key().to_hex()}))
        .await;
    assert!(publish(note("after unban")).await.accepted);

    assert_eq!(
        ctl.call(json!({"cmd": "set", "key": "limits.max_limit", "value": 3}))
            .await,
        json!({"ok": true})
    );
    assert_eq!(relay.config().limits.max_limit, 3);
    // The adaptive PoW settings are changed the same way (a nested table).
    assert_eq!(
        ctl.call(json!({"cmd": "set", "key": "pow.adaptive.max_bits", "value": 20}))
            .await,
        json!({"ok": true})
    );
    assert_eq!(relay.config().pow.adaptive.max_bits, 20);
    assert!(
        ctl.call(json!({"cmd": "set", "key": "nope", "value": 1}))
            .await["error"]
            .is_string()
    );

    let stats = ctl.call(json!({"cmd": "stats"})).await;
    assert_eq!(stats["events_stored_total"], 2);
    for key in [
        "negentropy_items",
        "live_subscriptions",
        "writer_queue",
        "pow_extra_bits",
        "pow_window_events",
    ] {
        assert!(stats[key].is_u64(), "{key}: {stats}");
    }

    ctl.w.write_all(b"{\"cmd\":\"export\"}\n").await.unwrap();
    let mut dump = Vec::new();
    loop {
        let line = ctl.r.next_line().await.unwrap().unwrap();
        if line == r#"{"done":true}"# {
            break;
        }
        dump.push(line);
    }
    assert_eq!(dump.len(), 2);

    let del = ctl
        .call(json!({"cmd": "delete-event", "id": kept.id.to_hex()}))
        .await;
    assert_eq!(del, json!({"ok": true}));
    assert_eq!(
        ctl.call(json!({"cmd": "stats"})).await["events_stored_total"],
        1
    );

    for line in dump {
        let event: Value = serde_json::from_str(&line).unwrap();
        ctl.call(json!({"cmd": "import", "event": event})).await;
    }
    assert_eq!(
        ctl.call(json!({"cmd": "stats"})).await["events_stored_total"],
        2
    );
}

#[tokio::test]
async fn an_overlong_request_line_closes_the_admin_connection() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.storage.path = dir.path().join("relay.db");
    let relay = Relay::open(cfg).unwrap();
    let (a, b) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(admin::serve(relay, b));
    let (r, mut w) = tokio::io::split(a);
    let mut r = BufReader::new(r).lines();
    // A request just under the cap is read and answered.
    let pad = "x".repeat(admin::MAX_ADMIN_LINE - 40);
    let ok = format!("{}\n", json!({"cmd": "stats", "pad": pad}));
    assert!(ok.len() <= admin::MAX_ADMIN_LINE);
    w.write_all(ok.as_bytes()).await.unwrap();
    let reply: Value = serde_json::from_str(&r.next_line().await.unwrap().unwrap()).unwrap();
    assert!(reply.get("connections").is_some(), "{reply}");
    // One byte with no newline past the cap ends the connection with an error.
    let long = vec![b'a'; admin::MAX_ADMIN_LINE + 1];
    let writer = tokio::spawn(async move {
        let _ = w.write_all(&long).await;
        w
    });
    let reply: Value = serde_json::from_str(&r.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(reply["error"], "request line too long");
    assert!(r.next_line().await.unwrap().is_none());
    server.await.unwrap().unwrap();
    drop(writer);
}

#[tokio::test]
async fn a_line_that_is_not_utf8_closes_the_admin_connection() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.storage.path = dir.path().join("relay.db");
    let relay = Relay::open(cfg).unwrap();
    let (a, b) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(admin::serve(relay, b));
    let (r, mut w) = tokio::io::split(a);
    let mut r = BufReader::new(r).lines();
    w.write_all(b"{\"cmd\":\"stats\"}\xff\n{\"cmd\":\"stats\"}\n")
        .await
        .unwrap();
    let reply: Value = serde_json::from_str(&r.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(reply["error"], "not valid UTF-8");
    // The request after it is never answered.
    assert!(r.next_line().await.unwrap().is_none());
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn the_admin_line_cap_follows_a_raised_event_limit() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.storage.path = dir.path().join("relay.db");
    assert_eq!(admin::line_cap(&cfg), admin::MAX_ADMIN_LINE);
    cfg.limits.kind.entry(1059).or_default().max_event_bytes = Some(8 << 20);
    let cap = admin::line_cap(&cfg);
    assert!(cap >= (8 << 20) + 1024, "{cap}");
    let relay = Relay::open(cfg).unwrap();
    let (a, b) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(admin::serve(relay, b));
    let (r, mut w) = tokio::io::split(a);
    let mut r = BufReader::new(r).lines();
    // A line of exactly the cap (newline not counted) past the default cap is answered.
    let head = json!({"cmd": "stats", "pad": ""}).to_string();
    let pad = "x".repeat(cap - head.len());
    let line = format!("{}\n", json!({"cmd": "stats", "pad": pad}));
    assert_eq!(line.len(), cap + 1);
    let writer = tokio::spawn(async move {
        w.write_all(line.as_bytes()).await.unwrap();
        w
    });
    let reply: Value = serde_json::from_str(&r.next_line().await.unwrap().unwrap()).unwrap();
    assert!(reply.get("connections").is_some(), "{reply}");
    // Closing the write side ends the session.
    writer.await.unwrap().shutdown().await.unwrap();
    assert!(r.next_line().await.unwrap().is_none());
    server.await.unwrap().unwrap();
}
