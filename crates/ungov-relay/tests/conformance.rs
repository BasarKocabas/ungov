//! Phase 1 acceptance: relay conformance over an in-process WebSocket.

use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use nostr::event::{
    Event, EventBuilder, EventId, FinalizeEvent, FinalizeUnsignedEvent, Kind, SignEvent, Tag,
};
use nostr::key::Keys;
use nostr::nips::nip01::Coordinate;
use nostr::types::Timestamp;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use ungov_relay::config::Config;
use ungov_relay::conn;
use ungov_relay::relay::Relay;

/// The onion address the test relays believe is theirs.
fn onion() -> String {
    ungov_proto::OnionV3Addr::from_public_key([7; 32]).to_string()
}

const EPHEMERAL: u16 = 20_001;

/// Relaxed limits so tests only hit the limit they are about.
fn test_config(dir: &tempfile::TempDir) -> Config {
    let mut cfg = Config::default();
    cfg.storage.path = dir.path().join("relay.db");
    cfg.pow.default_min_bits = 0;
    cfg.pow.kind.clear();
    cfg.rate.events_burst = 1000;
    cfg.rate.events_per_minute_per_connection = 60_000;
    cfg.rate.reqs_per_minute_per_connection = 60_000;
    cfg.rate.events_per_hour_per_key = 100_000;
    cfg.policy.allowed_kinds.push(EPHEMERAL);
    cfg.info.onion = Some(onion());
    cfg
}

struct Harness {
    relay: Arc<Relay>,
    _dir: tempfile::TempDir,
}

impl Harness {
    fn new(tweak: impl FnOnce(&mut Config)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = test_config(&dir);
        tweak(&mut cfg);
        Self {
            relay: Relay::open(cfg).unwrap(),
            _dir: dir,
        }
    }

    fn raw(&self) -> DuplexStream {
        let (client, server) = tokio::io::duplex(1 << 20);
        tokio::spawn(conn::serve(self.relay.clone(), server));
        client
    }

    async fn client(&self) -> Client {
        let (ws, _) = tokio_tungstenite::client_async("ws://relay.invalid/", self.raw())
            .await
            .unwrap();
        let mut c = Client {
            ws,
            challenge: String::new(),
        };
        let first = c.recv().await;
        assert_eq!(first[0], "AUTH", "NIP-42 challenge first: {first}");
        c.challenge = first[1].as_str().unwrap().to_string();
        assert_eq!(c.challenge.len(), 64);
        c
    }
}

struct Client {
    ws: WebSocketStream<DuplexStream>,
    challenge: String,
}

impl Client {
    async fn send(&mut self, v: Value) {
        self.ws.send(Message::text(v.to_string())).await.unwrap();
    }

    async fn send_text(&mut self, t: String) {
        self.ws.send(Message::text(t)).await.unwrap();
    }

    async fn recv(&mut self) -> Value {
        self.try_recv(Duration::from_secs(5))
            .await
            .expect("no message from relay")
    }

    async fn try_recv(&mut self, wait: Duration) -> Option<Value> {
        loop {
            match tokio::time::timeout(wait, self.ws.next()).await.ok()?? {
                Ok(Message::Text(t)) => return Some(serde_json::from_str(t.as_str()).unwrap()),
                Ok(Message::Close(_)) | Err(_) => return None,
                Ok(_) => continue,
            }
        }
    }

    /// Publish and return `(accepted, message)` from the `OK`.
    async fn publish(&mut self, e: &Event) -> (bool, String) {
        self.send_text(format!(r#"["EVENT",{}]"#, e.as_json()))
            .await;
        let ok = self.recv().await;
        assert_eq!(ok[0], "OK", "{ok}");
        assert_eq!(ok[1], e.id.to_hex());
        (
            ok[2].as_bool().unwrap(),
            ok[3].as_str().unwrap().to_string(),
        )
    }

    /// Send `["AUTH", event]` and return `(accepted, message)` from the `OK`.
    async fn auth_with(&mut self, e: &Event) -> (bool, String) {
        self.send_text(format!(r#"["AUTH",{}]"#, e.as_json())).await;
        let ok = self.recv().await;
        assert_eq!(
            (ok[0].as_str(), ok[1].as_str()),
            (Some("OK"), Some(e.id.to_hex().as_str()))
        );
        (
            ok[2].as_bool().unwrap(),
            ok[3].as_str().unwrap().to_string(),
        )
    }

    async fn auth(&mut self, keys: &Keys) {
        let e = auth_event(
            keys,
            &self.challenge,
            &format!("ws://{}/", onion()),
            Timestamp::now(),
        );
        assert_eq!(self.auth_with(&e).await, (true, String::new()));
    }

    async fn publish_raw(&mut self, raw: Value) -> Value {
        self.send(json!(["EVENT", raw])).await;
        self.recv().await
    }

    /// Send a REQ and collect events until EOSE. Returns `Err(reason)` on CLOSED.
    async fn req(&mut self, sub: &str, filters: Vec<Value>) -> Result<Vec<Event>, String> {
        let mut msg = vec![json!("REQ"), json!(sub)];
        msg.extend(filters);
        self.send(Value::Array(msg)).await;
        let mut out = Vec::new();
        loop {
            let m = self.recv().await;
            match m[0].as_str().unwrap() {
                "EVENT" => out.push(serde_json::from_value(m[2].clone()).unwrap()),
                "EOSE" => return Ok(out),
                "CLOSED" => return Err(m[2].as_str().unwrap().to_string()),
                other => panic!("unexpected {other}: {m}"),
            }
        }
    }
}

fn note(keys: &Keys, kind: u16, content: &str, tags: Vec<Tag>) -> Event {
    note_at(keys, kind, content, tags, Timestamp::now())
}

fn note_at(keys: &Keys, kind: u16, content: &str, tags: Vec<Tag>, at: Timestamp) -> Event {
    EventBuilder::new(Kind::from_u16(kind), content)
        .tags(tags)
        .custom_created_at(at)
        .finalize(keys)
        .unwrap()
}

fn auth_event(keys: &Keys, challenge: &str, relay: &str, at: Timestamp) -> Event {
    note_at(
        keys,
        22242,
        "",
        vec![
            Tag::parse(["relay", relay]).unwrap(),
            Tag::parse(["challenge", challenge]).unwrap(),
        ],
        at,
    )
}

/// A gift wrap to `to`, signed by a fresh key (its content is not checked by the relay).
fn wrap_to(to: &Keys) -> Event {
    note(
        &Keys::generate(),
        1059,
        "x",
        vec![Tag::public_key(to.public_key())],
    )
}

fn ids(events: &[Event]) -> Vec<String> {
    events.iter().map(|e| e.id.to_hex()).collect()
}

fn prefix(msg: &str) -> &str {
    msg.split(':').next().unwrap()
}

#[tokio::test]
async fn valid_event_is_stored_and_returned() {
    let h = Harness::new(|_| {});
    let mut c = h.client().await;
    let k = Keys::generate();
    let e = note(&k, 1, "hello", vec![]);
    assert_eq!(c.publish(&e).await, (true, String::new()));
    let got = c
        .req("s", vec![json!({"authors": [k.public_key().to_hex()]})])
        .await
        .unwrap();
    assert_eq!(got, vec![e]);
}

#[tokio::test]
async fn bad_id_and_bad_signature_are_rejected() {
    let h = Harness::new(|_| {});
    let mut c = h.client().await;
    let k = Keys::generate();
    let e = note(&k, 1, "hello", vec![]);

    let mut tampered: Value = serde_json::from_str(&e.as_json()).unwrap();
    tampered["content"] = json!("changed");
    let ok = c.publish_raw(tampered).await;
    assert_eq!(
        (ok[2].as_bool(), prefix(ok[3].as_str().unwrap())),
        (Some(false), "invalid")
    );
    assert!(ok[3].as_str().unwrap().contains("id"), "{ok}");

    let other = note(&k, 1, "other", vec![]);
    let mut bad_sig: Value = serde_json::from_str(&e.as_json()).unwrap();
    bad_sig["sig"] = json!(other.sig.to_string());
    let ok = c.publish_raw(bad_sig).await;
    assert_eq!(ok[2], false);
    assert_eq!(ok[3], "invalid: bad signature");

    assert!(
        c.req("s", vec![json!({"kinds": [1]})])
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn extra_field_is_rejected() {
    let h = Harness::new(|_| {});
    let mut c = h.client().await;
    let e = note(&Keys::generate(), 1, "x", vec![]);
    let mut v: Value = serde_json::from_str(&e.as_json()).unwrap();
    v["extra"] = json!(1);
    let reply = c.publish_raw(v).await;
    assert_eq!(reply[0], "NOTICE");
    assert!(reply[1].as_str().unwrap().starts_with("invalid:"));
}

#[tokio::test]
async fn duplicate_is_acknowledged() {
    let h = Harness::new(|_| {});
    let mut c = h.client().await;
    let e = note(&Keys::generate(), 1, "x", vec![]);
    c.publish(&e).await;
    let (ok, msg) = c.publish(&e).await;
    assert!(ok);
    assert_eq!(prefix(&msg), "duplicate");
}

#[tokio::test]
async fn replaceable_and_addressable_replacement() {
    let h = Harness::new(|_| {});
    let mut c = h.client().await;
    let k = Keys::generate();
    let t = Timestamp::now().as_secs();
    let old = note_at(&k, 0, "old", vec![], Timestamp::from_secs(t - 10));
    let new = note_at(&k, 0, "new", vec![], Timestamp::from_secs(t));
    c.publish(&new).await;
    assert_eq!(prefix(&c.publish(&old).await.1), "duplicate");
    let got = c.req("a", vec![json!({"kinds": [0]})]).await.unwrap();
    assert_eq!(ids(&got), ids(&[new]));

    // Same timestamp: the lowest ID wins whatever the arrival order.
    let a = note_at(
        &k,
        30000,
        "a",
        vec![Tag::identifier("list")],
        Timestamp::from_secs(t),
    );
    let b = note_at(
        &k,
        30000,
        "b",
        vec![Tag::identifier("list")],
        Timestamp::from_secs(t),
    );
    let (lo, hi) = if a.id < b.id { (a, b) } else { (b, a) };
    c.publish(&hi).await;
    c.publish(&lo).await;
    c.publish(&hi).await;
    let got = c.req("b", vec![json!({"kinds": [30000]})]).await.unwrap();
    assert_eq!(ids(&got), ids(&[lo]));
}

#[tokio::test]
async fn ephemeral_is_relayed_not_stored() {
    let h = Harness::new(|_| {});
    let mut listener = h.client().await;
    listener
        .req("live", vec![json!({"kinds": [EPHEMERAL]})])
        .await
        .unwrap();
    let mut c = h.client().await;
    let e = note(&Keys::generate(), EPHEMERAL, "now", vec![]);
    assert!(c.publish(&e).await.0);
    let pushed = listener.recv().await;
    assert_eq!(pushed[2]["id"], e.id.to_hex());
    assert!(
        c.req("s", vec![json!({"kinds": [EPHEMERAL]})])
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn deletion_by_author_only_and_no_reinsert() {
    let h = Harness::new(|_| {});
    let mut c = h.client().await;
    let k = Keys::generate();
    let e = note(&k, 1, "oops", vec![]);
    c.publish(&e).await;
    let filter = json!({"ids": [e.id.to_hex()]});

    c.publish(&note(&Keys::generate(), 5, "", vec![Tag::event(e.id)]))
        .await;
    assert_eq!(
        c.req("a", vec![filter.clone()]).await.unwrap().len(),
        1,
        "another key cannot delete"
    );

    c.publish(&note(&k, 5, "", vec![Tag::event(e.id)])).await;
    assert!(c.req("b", vec![filter.clone()]).await.unwrap().is_empty());

    let (ok, msg) = c.publish(&e).await;
    assert!(!ok);
    assert_eq!(prefix(&msg), "blocked");
    assert!(c.req("c", vec![filter]).await.unwrap().is_empty());

    // Addressable by coordinate.
    let list = note(&k, 30000, "", vec![Tag::identifier("x")]);
    c.publish(&list).await;
    let coord = Coordinate::new(Kind::from_u16(30000), k.public_key()).identifier("x");
    c.publish(&note(&k, 5, "", vec![Tag::coordinate(coord, None)]))
        .await;
    assert!(
        c.req("d", vec![json!({"kinds": [30000]})])
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn expired_event_rejected_and_not_served() {
    let h = Harness::new(|_| {});
    let mut c = h.client().await;
    let k = Keys::generate();
    let now = Timestamp::now().as_secs();
    let past = note(
        &k,
        1,
        "",
        vec![Tag::expiration(Timestamp::from_secs(now - 1))],
    );
    let (ok, msg) = c.publish(&past).await;
    assert!(!ok);
    assert_eq!(msg, "invalid: event has expired");

    let soon = note(
        &k,
        1,
        "",
        vec![Tag::expiration(Timestamp::from_secs(now + 2))],
    );
    assert!(c.publish(&soon).await.0);
    assert_eq!(
        c.req("a", vec![json!({"kinds": [1]})]).await.unwrap().len(),
        1
    );
    tokio::time::sleep(Duration::from_millis(3100)).await;
    assert!(
        c.req("b", vec![json!({"kinds": [1]})])
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn disallowed_kinds_are_rejected() {
    let h = Harness::new(|_| {});
    let mut c = h.client().await;
    let k = Keys::generate();
    for kind in [4, 14, 15, 444, 9735, 24242] {
        let (ok, msg) = c.publish(&note(&k, kind, "", vec![])).await;
        assert!(!ok);
        assert_eq!(prefix(&msg), "blocked", "kind {kind}");
    }
}

#[tokio::test]
async fn media_kinds_20_and_10063_are_accepted() {
    let h = Harness::new(|_| {});
    let mut c = h.client().await;
    let k = Keys::generate();
    let pic = note(
        &k,
        20,
        "caption",
        vec![Tag::parse(["title", "hello"]).unwrap()],
    );
    assert!(c.publish(&pic).await.0);

    let list1 = note(
        &k,
        10063,
        "",
        vec![Tag::parse(["server", "http://a.onion"]).unwrap()],
    );
    assert!(c.publish(&list1).await.0);
    // Replaceable: newer 10063 replaces older.
    let list2 = EventBuilder::new(Kind::Custom(10063), "")
        .tags([Tag::parse(["server", "http://b.onion"]).unwrap()])
        .custom_created_at(Timestamp::from_secs(list1.created_at.as_secs() + 10))
        .finalize(&k)
        .unwrap();
    assert!(c.publish(&list2).await.0);

    let got = c
        .req(
            "m",
            vec![json!({"kinds": [20, 10063], "authors": [k.public_key().to_hex()]})],
        )
        .await
        .unwrap();
    let ids: Vec<_> = got.iter().map(|e| e.id).collect();
    assert!(ids.contains(&pic.id));
    assert!(ids.contains(&list2.id));
    assert!(!ids.contains(&list1.id));
}

#[tokio::test]
async fn live_subscription_after_eose_and_close_stops_it() {
    let h = Harness::new(|_| {});
    let mut sub = h.client().await;
    assert!(
        sub.req("feed", vec![json!({"kinds": [1]})])
            .await
            .unwrap()
            .is_empty()
    );
    let mut pubr = h.client().await;
    let k = Keys::generate();

    let e1 = note(&k, 1, "one", vec![]);
    pubr.publish(&e1).await;
    pubr.publish(&note(&k, 7, "not matching", vec![])).await;
    let m = sub.recv().await;
    assert_eq!(
        (m[0].as_str(), m[1].as_str()),
        (Some("EVENT"), Some("feed"))
    );
    assert_eq!(m[2]["id"], e1.id.to_hex());

    sub.send(json!(["CLOSE", "feed"])).await;
    // Round-trip something so the CLOSE is processed before the next publish.
    sub.req("ping", vec![json!({"ids": [e1.id.to_hex()]})])
        .await
        .unwrap();
    pubr.publish(&note(&k, 1, "two", vec![])).await;
    assert_eq!(sub.try_recv(Duration::from_millis(300)).await, None);
}

#[tokio::test]
async fn nip11_document() {
    let h = Harness::new(|c| c.info.name = "test relay".into());
    let mut s = h.raw();
    s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nAccept: application/nostr+json\r\n\r\n")
        .await
        .unwrap();
    let mut buf = String::new();
    s.read_to_string(&mut buf).await.unwrap();
    assert!(buf.starts_with("HTTP/1.1 200 OK"), "{buf}");
    let body: Value = serde_json::from_str(buf.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(body["name"], "test relay");
    assert_eq!(body["limitation"]["max_subscriptions"], 20);
}

// ---- Section 9.6 limits, each with its reason prefix ----

#[tokio::test]
async fn limit_message_and_event_size_content_and_tags() {
    let h = Harness::new(|c| {
        c.limits.max_message_bytes = 4000;
        c.limits.max_event_bytes = 2000;
        c.limits.max_event_tags = 5;
    });
    let mut c = h.client().await;
    let k = Keys::generate();

    c.send_text(format!(r#"["EVENT",{{"pad":"{}"}}]"#, "x".repeat(5000)))
        .await;
    let m = c.recv().await;
    assert_eq!(m, json!(["NOTICE", "invalid: message too large"]));

    let (ok, msg) = c.publish(&note(&k, 1984, &"x".repeat(2500), vec![])).await;
    assert_eq!((ok, msg.as_str()), (false, "invalid: event too large"));

    // Kind 7 content is capped at 1024 bytes by default.
    let (ok, msg) = c.publish(&note(&k, 7, &"x".repeat(1100), vec![])).await;
    assert_eq!((ok, msg.as_str()), (false, "invalid: content too large"));

    let tags = (0..6).map(|i| Tag::hashtag(i.to_string())).collect();
    let (ok, msg) = c.publish(&note(&k, 1, "", tags)).await;
    assert_eq!((ok, msg.as_str()), (false, "invalid: too many tags"));
}

#[tokio::test]
async fn limit_created_at_future() {
    let h = Harness::new(|_| {});
    let mut c = h.client().await;
    let k = Keys::generate();
    let now = Timestamp::now().as_secs();
    let far = note_at(&k, 1, "", vec![], Timestamp::from_secs(now + 1000));
    assert_eq!(prefix(&c.publish(&far).await.1), "invalid");
    // No lower bound.
    let old = note_at(&k, 1, "", vec![], Timestamp::from_secs(1_000_000));
    assert!(c.publish(&old).await.0);
}

#[tokio::test]
async fn limit_min_pow_including_committed_target() {
    let h = Harness::new(|c| {
        c.pow.default_min_bits = 8;
        c.pow.kind.insert(1059, 12);
    });
    let mut c = h.client().await;
    let k = Keys::generate();

    // Find an unmined event that misses 8 bits (almost all do).
    let weak = (0..)
        .map(|i| note(&k, 1, &i.to_string(), vec![]))
        .find(|e| ungov_proto::pow::difficulty(&e.id) < 8)
        .unwrap();
    let (ok, msg) = c.publish(&weak).await;
    assert_eq!((ok, prefix(&msg)), (false, "pow"));

    let mined = |kind: u16, bits: u8| {
        let unsigned =
            EventBuilder::new(Kind::from_u16(kind), "").finalize_unsigned(k.public_key());
        k.sign_event(ungov_proto::pow::mine(unsigned, bits))
            .unwrap()
    };
    assert!(c.publish(&mined(1, 8)).await.0);
    // Kind 1059 needs 12: an event committing to 8 fails even if its ID happens to have more.
    let (ok, msg) = c.publish(&mined(1059, 8)).await;
    assert_eq!((ok, prefix(&msg)), (false, "pow"));
    assert!(c.publish(&mined(1059, 12)).await.0);

    // Past 64 KiB of content the minimum drops a bit per fourfold size: 12 becomes 11.
    let big = |bits: u8| {
        let content = "x".repeat(ungov_proto::pow::RELIEF_ABOVE + 1);
        let unsigned =
            EventBuilder::new(Kind::from_u16(1059), content).finalize_unsigned(k.public_key());
        k.sign_event(ungov_proto::pow::mine(unsigned, bits))
            .unwrap()
    };
    let (ok, msg) = c.publish(&big(10)).await;
    assert_eq!((ok, prefix(&msg)), (false, "pow"));
    assert!(c.publish(&big(11)).await.0);
}

impl Harness {
    /// The NIP-11 document's `limitation.min_pow_difficulty`.
    async fn nip11_min_pow(&self) -> Value {
        let mut s = self.raw();
        s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nAccept: application/nostr+json\r\n\r\n")
            .await
            .unwrap();
        let mut buf = String::new();
        s.read_to_string(&mut buf).await.unwrap();
        let body: Value = serde_json::from_str(buf.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        body["limitation"]["min_pow_difficulty"].clone()
    }
}

/// A connection's subscriptions hold at most `max_live_values` values in all; replacing a
/// subscription counts its new filters, not its old ones.
#[tokio::test]
async fn live_values_per_connection_are_bounded() {
    let h = Harness::new(|c| c.limits.max_live_values = 100);
    let mut c = h.client().await;
    // One kind and n - 1 tag values: n values.
    let vals =
        |n: usize| json!({"kinds": [1], "#t": (1..n).map(|i| i.to_string()).collect::<Vec<_>>()});
    assert!(c.req("a", vec![vals(60)]).await.is_ok());
    let refused = c.req("b", vec![vals(41)]).await.unwrap_err();
    assert!(refused.starts_with("invalid:"), "{refused}");
    assert!(c.req("b", vec![vals(40)]).await.is_ok());
    // Replacing "a" with 60 values again fits; with 61 it does not.
    assert!(c.req("a", vec![vals(60)]).await.is_ok());
    assert!(c.req("a", vec![vals(61)]).await.is_err());
    // That closed "a": its 60 values are free again.
    assert!(c.req("c", vec![vals(60)]).await.is_ok());
}

/// Phase 9 task 3: the minimum rises a bit after a busy window and falls after a quiet one;
/// kinds 1059 and 445 never rise; an event refused only for the load passes, as the same
/// bytes, once the load is gone; switching adaptation off drops the extra at once.
#[tokio::test]
async fn adaptive_pow_rises_under_load_and_falls_back() {
    let h = Harness::new(|c| {
        c.pow.default_min_bits = 4;
        c.pow.kind.insert(445, 0);
        c.pow.kind.insert(1059, 4);
        c.pow.adaptive.raise_above = 2;
        c.pow.adaptive.lower_below = 1;
        c.pow.adaptive.cooldown_windows = 1;
        c.pow.adaptive.max_bits = 8;
    });
    let mut c = h.client().await;
    let k = Keys::generate();
    // Mined to `bits`, committed in the nonce tag: worth exactly `bits` to the relay.
    let mined = |kind: u16, bits: u8, content: &str| {
        let unsigned =
            EventBuilder::new(Kind::from_u16(kind), content).finalize_unsigned(k.public_key());
        k.sign_event(ungov_proto::pow::mine(unsigned, bits))
            .unwrap()
    };
    assert_eq!(h.nip11_min_pow().await, 4);

    // Claimed IDs full of zeros, without work or signature, are not load (review B1).
    for i in 0..5 {
        let mut forged = serde_json::to_value(note(&k, 1, &format!("forged {i}"), vec![])).unwrap();
        forged["id"] = json!("0".repeat(64));
        let ok = c.publish_raw(forged).await;
        assert_eq!(ok[2], false, "{ok}");
    }
    h.relay.pow_tick();
    assert_eq!(h.nip11_min_pow().await, 4);

    // A quiet window changes nothing; a busy one (3 events > 2) adds a bit.
    h.relay.pow_tick();
    for i in 0..3 {
        assert!(c.publish(&mined(1, 4, &i.to_string())).await.0);
    }
    h.relay.pow_tick();
    assert_eq!(h.nip11_min_pow().await, 5);

    let probe = mined(1, 4, "probe");
    let (ok, msg) = c.publish(&probe).await;
    // The ID may happen to have more zeros; the committed target of 4 is what counts.
    assert!(
        !ok && msg.starts_with("pow:") && msg.ends_with("is less than 5"),
        "{msg}"
    );
    assert!(c.publish(&mined(1, 5, "probe 5")).await.0);
    // Not raised: gift wraps and the unminable kind 445.
    assert!(c.publish(&mined(1059, 4, "wrap")).await.0);
    assert!(c.publish(&note(&k, 445, "group", vec![])).await.0);

    // That window counted one kind 1 (not below 1): the bit stays. A quiet window
    // (cooldown 1) takes it away, and the refused bytes now pass.
    h.relay.pow_tick();
    assert_eq!(h.nip11_min_pow().await, 5);
    h.relay.pow_tick();
    assert_eq!(h.nip11_min_pow().await, 4);
    assert_eq!(c.publish(&probe).await, (true, String::new()));

    // Raised again, then adaptation is switched off: the base applies at once.
    for i in 0..3 {
        assert!(c.publish(&mined(1, 4, &format!("again {i}"))).await.0);
    }
    h.relay.pow_tick();
    assert_eq!(h.nip11_min_pow().await, 5);
    let mut cfg = (*h.relay.config()).clone();
    cfg.pow.adaptive.enabled = false;
    h.relay.set_config(cfg);
    assert_eq!(h.nip11_min_pow().await, 4);
    assert!(c.publish(&mined(1, 4, "off")).await.0);
}

#[tokio::test]
async fn a_two_mib_group_event_is_accepted_and_served() {
    // Default limits (Marmot's 2 MiB for kinds 445 and 1059).
    let h = Harness::new(|_| {});
    let (mut a, mut b) = (h.client().await, h.client().await);
    let k = Keys::generate();
    let event = |len: usize| {
        let unsigned = EventBuilder::new(Kind::from_u16(445), "x".repeat(len))
            .tags([Tag::parse(["h", "ab"]).unwrap()])
            .finalize_unsigned(k.public_key());
        k.sign_event(unsigned).unwrap()
    };
    let fits = event(ungov_proto::MAX_BIG_EVENT - 400);
    assert!(fits.as_json().len() <= ungov_proto::MAX_BIG_EVENT);
    b.send(json!(["REQ", "live", {"kinds": [445]}])).await;
    assert_eq!(b.recv().await[0], "EOSE");
    assert!(a.publish(&fits).await.0);
    let got = b.recv().await;
    assert_eq!(
        (got[0].as_str(), got[2]["id"].as_str()),
        (Some("EVENT"), Some(fits.id.to_hex().as_str()))
    );
    assert_eq!(
        ids(&a.req("q", vec![json!({"kinds": [445]})]).await.unwrap()),
        [fits.id.to_hex()]
    );
    let (ok, msg) = a.publish(&event(ungov_proto::MAX_BIG_EVENT)).await;
    assert_eq!((ok, prefix(&msg)), (false, "invalid"));
}

#[tokio::test]
async fn a_slow_reader_of_big_events_is_cut_off_by_bytes() {
    let h = Harness::new(|_| {});
    let (mut a, mut a2, mut b) = (h.client().await, h.client().await, h.client().await);
    let k = Keys::generate();
    b.send(json!(["REQ", "live", {"kinds": [445]}])).await;
    assert_eq!(b.recv().await[0], "EOSE");
    // b reads nothing while six 1.5 MB events arrive (from two connections, each within its
    // byte limit): far below the 256-message bound, but past the byte budget, so its
    // subscription is closed instead of holding 9 MB.
    for i in 0..6 {
        let unsigned = big_group_event(&k, i, 1_500_000);
        let publisher = if i % 2 == 0 { &mut a } else { &mut a2 };
        assert!(publisher.publish(&k.sign_event(unsigned).unwrap()).await.0);
    }
    let mut events = 0;
    loop {
        let got = b
            .try_recv(Duration::from_secs(5))
            .await
            .expect("CLOSED arrives");
        match got[0].as_str() {
            Some("EVENT") => events += 1,
            Some("CLOSED") => {
                assert_eq!(got[2], "rate-limited: client too slow");
                break;
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    assert!(events < 6, "{events}");
}

#[tokio::test]
async fn limit_events_per_connection_and_per_key() {
    let h = Harness::new(|c| {
        c.rate.events_burst = 3;
        c.rate.events_per_minute_per_connection = 1;
    });
    let mut c = h.client().await;
    let k = Keys::generate();
    for i in 0..3 {
        assert!(c.publish(&note(&k, 1, &i.to_string(), vec![])).await.0);
    }
    let (ok, msg) = c.publish(&note(&k, 1, "4", vec![])).await;
    assert_eq!(
        (ok, msg.as_str()),
        (false, "rate-limited: too many events on this connection")
    );

    let h = Harness::new(|c| c.rate.events_per_hour_per_key = 2);
    let k = Keys::generate();
    for i in 0..2 {
        // A fresh connection each time: only the per-key limit applies.
        assert!(
            h.client()
                .await
                .publish(&note(&k, 1, &i.to_string(), vec![]))
                .await
                .0
        );
    }
    let (ok, msg) = h.client().await.publish(&note(&k, 1, "3", vec![])).await;
    assert_eq!(
        (ok, msg.as_str()),
        (false, "rate-limited: too many events from this key")
    );
}

#[tokio::test]
async fn limit_subscriptions_filters_req_rate_and_query_limits() {
    let h = Harness::new(|c| {
        c.limits.max_subscriptions = 2;
        c.limits.max_filters = 2;
        c.limits.default_limit = 2;
        c.limits.max_limit = 3;
    });
    let mut c = h.client().await;
    let k = Keys::generate();
    for i in 0..5 {
        c.publish(&note(&k, 1, &i.to_string(), vec![])).await;
    }
    let f = json!({"kinds": [1]});
    assert_eq!(
        c.req("a", vec![f.clone()]).await.unwrap().len(),
        2,
        "default_limit"
    );
    assert_eq!(
        c.req("b", vec![json!({"kinds": [1], "limit": 100})])
            .await
            .unwrap()
            .len(),
        3,
        "max_limit"
    );
    let err = c.req("c", vec![f.clone()]).await.unwrap_err();
    assert_eq!(prefix(&err), "rate-limited", "max_subscriptions");
    // Replacing an existing subscription is fine.
    c.req("a", vec![f.clone()]).await.unwrap();
    let err = c
        .req("a", vec![f.clone(), f.clone(), f.clone()])
        .await
        .unwrap_err();
    assert_eq!(prefix(&err), "invalid", "max_filters");
    let err = c.req(&"x".repeat(65), vec![f.clone()]).await.unwrap_err();
    assert_eq!(prefix(&err), "invalid", "subscription id length");

    let h = Harness::new(|c| c.rate.reqs_per_minute_per_connection = 2);
    let mut c = h.client().await;
    c.req("a", vec![f.clone()]).await.unwrap();
    c.req("a", vec![f.clone()]).await.unwrap();
    assert_eq!(
        prefix(&c.req("a", vec![f]).await.unwrap_err()),
        "rate-limited"
    );
}

#[tokio::test]
async fn unscoped_filters_rejected_when_enabled() {
    let h = Harness::new(|c| c.policy.reject_unscoped_filters = true);
    let mut c = h.client().await;
    assert_eq!(
        prefix(&c.req("a", vec![json!({"limit": 5})]).await.unwrap_err()),
        "restricted"
    );
    c.req("b", vec![json!({"kinds": [1]})]).await.unwrap();
}

#[tokio::test]
async fn limit_max_connections_and_idle_timeout() {
    let h = Harness::new(|c| {
        c.limits.max_connections = 1;
        c.limits.idle_timeout_secs = 1;
    });
    let mut first = h.client().await;
    let mut s = h.raw();
    s.write_all(b"GET / HTTP/1.1\r\nAccept: application/nostr+json\r\n\r\n")
        .await
        .unwrap();
    let mut buf = String::new();
    s.read_to_string(&mut buf).await.unwrap();
    assert!(buf.starts_with("HTTP/1.1 503"), "{buf}");

    // Idle for longer than the timeout: the relay hangs up.
    assert_eq!(first.try_recv(Duration::from_secs(3)).await, None);
    // The slot is free again.
    let mut again = h.client().await;
    again.req("a", vec![json!({"kinds": [1]})]).await.unwrap();
}

#[tokio::test]
async fn retention_purge() {
    let h = Harness::new(|c| {
        c.retention.kind.insert(1059, 1);
    });
    let mut c = h.client().await;
    let k = Keys::generate();
    let two_days_ago = Timestamp::from_secs(Timestamp::now().as_secs() - 2 * 86_400);
    c.publish(&note_at(&k, 1059, "", vec![], two_days_ago))
        .await;
    c.publish(&note_at(&k, 1, "", vec![], two_days_ago)).await;
    assert_eq!(h.relay.purge().await.unwrap(), 1);
    let left = c.req("a", vec![json!({"kinds": [1, 1059]})]).await.unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].kind, Kind::from_u16(1));
}

/// NIP-77: run a client-side negentropy session to completion. `Err(reason)` on NEG-ERR.
async fn reconcile(
    c: &mut Client,
    filter: Value,
    local: &[&Event],
) -> Result<(Vec<EventId>, Vec<EventId>), String> {
    use negentropy::{Id, Negentropy, NegentropyStorageVector};
    let mut storage = NegentropyStorageVector::new();
    for e in local {
        storage
            .insert(e.created_at.as_secs(), Id::from_byte_array(e.id.to_bytes()))
            .unwrap();
    }
    storage.seal().unwrap();
    let mut neg = Negentropy::owned(storage, 0).unwrap();
    let hex = |b: &[u8]| ungov_relay::message::hex(b);
    c.send(json!([
        "NEG-OPEN",
        "n",
        filter,
        hex(&neg.initiate().unwrap())
    ]))
    .await;
    let (mut have, mut need) = (Vec::new(), Vec::new());
    loop {
        let m = c.recv().await;
        match m[0].as_str().unwrap() {
            "NEG-MSG" => {
                let msg = ungov_relay::message::unhex(m[2].as_str().unwrap()).unwrap();
                match neg.reconcile_with_ids(&msg, &mut have, &mut need).unwrap() {
                    Some(next) => c.send(json!(["NEG-MSG", "n", hex(&next)])).await,
                    None => break,
                }
            }
            "NEG-ERR" => return Err(m[2].as_str().unwrap().to_string()),
            other => panic!("unexpected {other}: {m}"),
        }
    }
    c.send(json!(["NEG-CLOSE", "n"])).await;
    let ids = |v: Vec<Id>| -> Vec<EventId> {
        let mut v: Vec<_> = v
            .into_iter()
            .map(|i| EventId::from_byte_array(i.to_bytes()))
            .collect();
        v.sort();
        v
    };
    Ok((ids(have), ids(need)))
}

#[tokio::test]
async fn negentropy_finds_what_each_side_lacks() {
    let h = Harness::new(|_| {});
    let mut c = h.client().await;
    let k = Keys::generate();
    let shared = note(&k, 1, "both", vec![]);
    let relay_only = note(&k, 1, "relay", vec![]);
    let client_only = note(&k, 1, "client", vec![]);
    let other_kind = note(&k, 7, "+", vec![]);
    for e in [&shared, &relay_only, &other_kind] {
        assert!(c.publish(e).await.0);
    }
    let (have, need) = reconcile(&mut c, json!({"kinds": [1]}), &[&shared, &client_only])
        .await
        .unwrap();
    assert_eq!(have, vec![client_only.id]);
    assert_eq!(need, vec![relay_only.id]);

    // Same sub id again after close, and the connection still serves REQ.
    let (have, need) = reconcile(&mut c, json!({"kinds": [1]}), &[&shared, &relay_only])
        .await
        .unwrap();
    assert!(have.is_empty() && need.is_empty());
    assert_eq!(
        c.req("r", vec![json!({"kinds": [7]})]).await.unwrap().len(),
        1
    );
}

#[tokio::test]
async fn negentropy_limits_and_errors() {
    let h = Harness::new(|cfg| cfg.limits.max_negentropy_records = 2);
    let mut c = h.client().await;
    let k = Keys::generate();
    for i in 0..3 {
        assert!(c.publish(&note(&k, 1, &format!("n{i}"), vec![])).await.0);
    }
    let err = reconcile(&mut c, json!({"kinds": [1]}), &[])
        .await
        .unwrap_err();
    assert!(err.starts_with("blocked:"), "{err}");
    // Within the cap through the filter's own limit.
    assert!(
        reconcile(&mut c, json!({"kinds": [1], "limit": 2}), &[])
            .await
            .is_ok()
    );

    c.send(json!(["NEG-MSG", "nope", "61"])).await;
    let m = c.recv().await;
    assert_eq!(
        (m[0].as_str(), m[1].as_str()),
        (Some("NEG-ERR"), Some("nope"))
    );
    assert!(m[2].as_str().unwrap().starts_with("closed:"));
    c.send(json!(["NEG-OPEN", "x", {"kinds": [1]}, "zz"])).await;
    let m = c.recv().await;
    assert_eq!(m[0], "NEG-ERR");
    c.send(json!(["NEG-OPEN", "x", {"kinds": [1]}, "ff"])).await; // not protocol V1
    let m = c.recv().await;
    assert_eq!(m[0], "NEG-ERR", "{m}");
}

#[tokio::test]
async fn negentropy_sessions_and_memory_are_bounded() {
    let h = Harness::new(|cfg| {
        cfg.limits.max_negentropy_sessions = 1;
        cfg.limits.max_negentropy_items_total = 3;
    });
    let mut c = h.client().await;
    let k = Keys::generate();
    for i in 0..2 {
        assert!(c.publish(&note(&k, 1, &format!("n{i}"), vec![])).await.0);
    }
    let open = |sub: &str| json!(["NEG-OPEN", sub, {"kinds": [1]}, "6100"]);
    c.send(open("a")).await;
    assert_eq!(c.recv().await[0], "NEG-MSG");
    // A second session on this connection is refused.
    c.send(open("b")).await;
    let m = c.recv().await;
    assert_eq!(m[0], "NEG-ERR");
    assert!(m[2].as_str().unwrap().starts_with("rate-limited:"), "{m}");
    // Another connection would exceed the relay-wide budget (2 held + 2 > 3).
    let mut d = h.client().await;
    d.send(open("x")).await;
    let m = d.recv().await;
    assert!(m[2].as_str().unwrap().contains("busy"), "{m}");
    // Closing gives the budget back.
    c.send(json!(["NEG-CLOSE", "a"])).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    d.send(open("x")).await;
    assert_eq!(d.recv().await[0], "NEG-MSG");
}

#[tokio::test]
async fn auth_checks_challenge_relay_time_kind_and_signature() {
    let h = Harness::new(|_| {});
    let mut c = h.client().await;
    let k = Keys::generate();
    let url = format!("ws://{}/", onion());
    let now = Timestamp::now();
    let refused = |r: (bool, String)| !r.0 && prefix(&r.1) == "invalid";
    assert!(refused(
        c.auth_with(&auth_event(&k, "nope", &url, now)).await
    ));
    let other = format!(
        "ws://{}/",
        ungov_proto::OnionV3Addr::from_public_key([8; 32])
    );
    let ch = c.challenge.clone();
    assert!(refused(
        c.auth_with(&auth_event(&k, &ch, &other, now)).await
    ));
    let stale = Timestamp::from_secs(now.as_secs() - 700);
    assert!(refused(
        c.auth_with(&auth_event(&k, &ch, &url, stale)).await
    ));
    let tags = auth_event(&k, &ch, &url, now).tags.to_vec();
    assert!(refused(c.auth_with(&note(&k, 1, "", tags)).await));
    let mut forged: Value =
        serde_json::from_str(&auth_event(&k, &ch, &url, now).as_json()).unwrap();
    forged["pubkey"] = json!(Keys::generate().public_key().to_hex());
    c.send(json!(["AUTH", forged])).await;
    let ok = c.recv().await;
    assert_eq!(
        (ok[2].as_bool(), prefix(ok[3].as_str().unwrap())),
        (Some(false), "invalid")
    );
    c.auth(&k).await;
    // At most four keys per connection.
    for _ in 0..3 {
        c.auth(&Keys::generate()).await;
    }
    let ch = c.challenge.clone();
    let (ok, msg) = c
        .auth_with(&auth_event(&Keys::generate(), &ch, &url, now))
        .await;
    assert!(!ok && prefix(&msg) == "restricted", "{msg}");

    // A relay that does not know its own address authenticates nobody.
    let h = Harness::new(|cfg| cfg.info.onion = None);
    let mut c = h.client().await;
    let ch = c.challenge.clone();
    let (ok, msg) = c.auth_with(&auth_event(&k, &ch, &url, now)).await;
    assert!(!ok && prefix(&msg) == "restricted", "{msg}");
}

#[tokio::test]
async fn wraps_reach_only_their_recipient() {
    let h = Harness::new(|_| {});
    let (bob, carol) = (Keys::generate(), Keys::generate());
    let mut w = h.client().await;
    let wrap = wrap_to(&bob);
    let note1 = note(&carol, 1, "public", vec![Tag::public_key(bob.public_key())]);
    assert!(w.publish(&wrap).await.0, "writing a wrap needs no AUTH");
    assert!(w.publish(&note1).await.0);
    let only_wraps = |p: Vec<String>| json!({"kinds": [1059], "#p": p});
    let b = bob.public_key().to_hex();

    // Unauthenticated.
    let mut c = h.client().await;
    let r = c.req("a", vec![only_wraps(vec![b.clone()])]).await;
    assert_eq!(
        r.map_err(|m| prefix(&m).to_string()),
        Err("auth-required".into())
    );
    assert_eq!(
        reconcile(&mut c, only_wraps(vec![b.clone()]), &[])
            .await
            .map_err(|m| prefix(&m).to_string()),
        Err("auth-required".into())
    );
    // A mixed request, and one without kinds, simply leave the wrap out.
    assert_eq!(
        ids(&c.req("b", vec![json!({"kinds": [1, 1059]})]).await.unwrap()),
        ids(std::slice::from_ref(&note1))
    );
    assert_eq!(
        ids(&c.req("c", vec![json!({"#p": [b]})]).await.unwrap()),
        ids(std::slice::from_ref(&note1))
    );

    // Authenticated as someone else.
    c.auth(&carol).await;
    let r = c.req("d", vec![only_wraps(vec![b.clone()])]).await;
    assert_eq!(
        r.map_err(|m| prefix(&m).to_string()),
        Err("restricted".into())
    );
    assert_eq!(
        reconcile(&mut c, only_wraps(vec![b.clone()]), &[])
            .await
            .map_err(|m| prefix(&m).to_string()),
        Err("restricted".into())
    );

    // Authenticated as the recipient: only with `#p` exactly that key.
    let mut r = h.client().await;
    r.auth(&bob).await;
    assert_eq!(
        ids(&r.req("e", vec![only_wraps(vec![b.clone()])]).await.unwrap()),
        ids(std::slice::from_ref(&wrap))
    );
    let both = vec![b.clone(), carol.public_key().to_hex()];
    assert!(r.req("f", vec![only_wraps(both)]).await.is_err());
    let (_, need) = reconcile(&mut r, only_wraps(vec![b.clone()]), &[])
        .await
        .unwrap();
    assert_eq!(need, vec![wrap.id]);

    // Live: a new wrap goes to bob's subscription, not to carol's broad one.
    c.req("live", vec![json!({"kinds": [1, 1059]})])
        .await
        .unwrap();
    r.req("live", vec![only_wraps(vec![b])]).await.unwrap();
    let second = wrap_to(&bob);
    assert!(w.publish(&second).await.0);
    let got = r.recv().await;
    assert_eq!(got[2]["id"], second.id.to_hex());
    assert_eq!(c.try_recv(Duration::from_millis(300)).await, None);
}

/// An unsigned kind 445 of about `len` bytes of content, distinct per `i`.
fn big_group_event(k: &Keys, i: usize, len: usize) -> nostr::event::UnsignedEvent {
    EventBuilder::new(Kind::from_u16(445), format!("{i}{}", "x".repeat(len)))
        .tags([Tag::parse(["h", "ab"]).unwrap()])
        .finalize_unsigned(k.public_key())
}

#[tokio::test]
async fn large_kinds_are_limited_by_bytes_per_connection_and_relay() {
    let h = Harness::new(|c| {
        c.rate.large_bytes_per_minute_per_connection = 2_500_000;
        c.rate.large_bytes_per_hour = 5_000_000;
    });
    let (mut a, mut b, mut c) = (h.client().await, h.client().await, h.client().await);
    let k = Keys::generate();
    let ev = |i| k.sign_event(big_group_event(&k, i, 1_000_000)).unwrap();
    // Two 1 MB events fit a's 2.5 MB a minute; the third does not (the minute refills 42 KB a
    // second). Small kinds are not counted.
    assert!(a.publish(&ev(0)).await.0);
    assert!(a.publish(&ev(1)).await.0);
    let (ok, msg) = a.publish(&ev(2)).await;
    assert_eq!(
        (ok, msg.as_str()),
        (false, "rate-limited: too many bytes on this connection")
    );
    assert!(a.publish(&note(&k, 1, "small", vec![])).await.0);
    // b and c have their own minutes, but the relay's 5 MB an hour runs out after two more.
    assert!(b.publish(&ev(3)).await.0);
    assert!(b.publish(&ev(4)).await.0);
    let (ok, msg) = c.publish(&ev(5)).await;
    assert_eq!(
        (ok, msg.as_str()),
        (
            false,
            "rate-limited: relay is taking no more large events now"
        )
    );
}

#[tokio::test]
async fn a_query_stops_at_its_byte_budget_newest_first() {
    let h = Harness::new(|c| c.rate.large_bytes_per_minute_per_connection = 1 << 30);
    let mut a = h.client().await;
    let k = Keys::generate();
    // 20 events of 1.9 MB (38 MB) over 20 seconds: one REQ returns the newest that fit 32 MiB.
    let start = Timestamp::now().as_secs() - 100;
    let mut ids = Vec::new();
    for i in 0..20 {
        let mut unsigned = big_group_event(&k, i, 1_900_000);
        unsigned.created_at = Timestamp::from_secs(start + i as u64);
        let e = k.sign_event(unsigned).unwrap();
        ids.push(e.id.to_hex());
        assert!(a.publish(&e).await.0, "{i}");
    }
    let got = ids_of(&a.req("q", vec![json!({"kinds": [445]})]).await.unwrap());
    let fit = ungov_relay::relay::QUERY_BYTES / 1_900_200;
    assert_eq!(got.len(), fit);
    ids.reverse();
    assert_eq!(got, ids[..fit]);
}

#[tokio::test]
async fn only_events_may_be_larger_than_the_old_message_limit() {
    let h = Harness::new(|_| {});
    let mut c = h.client().await;
    let authors: Vec<String> = (0..5_000).map(|i| format!("{i:064x}")).collect();
    c.send(json!(["REQ", "s", {"authors": authors}])).await;
    assert_eq!(
        c.recv().await,
        json!(["NOTICE", "invalid: message too large"])
    );
}

fn ids_of(events: &[Event]) -> Vec<String> {
    events.iter().map(|e| e.id.to_hex()).collect()
}

#[tokio::test]
async fn a_client_that_never_reads_is_closed_and_frees_its_slot() {
    let h = Harness::new(|c| c.limits.send_wait_secs = 1);
    let k = Keys::generate();
    {
        let mut a = h.client().await;
        for i in 0..6 {
            let e = k.sign_event(big_group_event(&k, i, 1_500_000)).unwrap();
            let publisher_ok = a.publish(&e).await.0;
            assert!(publisher_ok, "{i}");
            if i == 4 {
                // A fresh connection for the last one: a's byte minute is spent.
                a = h.client().await;
            }
        }
    }
    let mut c = h.client().await;
    // 9 MB of stored answer to a client that reads nothing more.
    c.send(json!(["REQ", "all", {"kinds": [445]}])).await;
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        let open = h
            .relay
            .stats
            .connections
            .load(std::sync::atomic::Ordering::Relaxed);
        if open == 0 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{open} connections still open"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    drop(c);
}

#[tokio::test]
async fn replaying_a_deleted_event_does_not_drain_the_relay_budget() {
    let h = Harness::new(|c| c.rate.large_bytes_per_hour = 2_500_000);
    let mut a = h.client().await;
    let k = Keys::generate();
    let e = k.sign_event(big_group_event(&k, 0, 1_000_000)).unwrap();
    assert!(a.publish(&e).await.0);
    let delete = note(&k, 5, "", vec![Tag::event(e.id)]);
    assert!(a.publish(&delete).await.0);
    for _ in 0..3 {
        let (ok, msg) = a.publish(&e).await;
        assert!(!ok, "{msg}");
    }
    // 1 MB stored, the replays given back or refused before charging: another 1 MB fits.
    let f = k.sign_event(big_group_event(&k, 1, 1_000_000)).unwrap();
    let (ok, msg) = a.publish(&f).await;
    assert!(ok, "{msg}");
}
