//! Instrumented test relays (guide 14.4): real `ungov-relay` instances behind fake onion
//! addresses, with a message-level proxy that records what each client connection sent.

#![allow(dead_code)] // each test file uses part of it

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use nostr::event::EventId;
use nostr::filter::Filter;
use nostr::key::PublicKey;
use serde_json::json;
use tokio::net::{UnixListener, UnixStream};
use tokio_tungstenite::tungstenite::Message;
use ungov_proto::{OnionUrl, OnionV3Addr};
use ungov_relay::config::Config;
use ungov_relay::message::{self, ClientMessage};
use ungov_relay::relay::Relay;
use ungov_transport::{LoopbackTransport, PeerAddr};

/// What one client connection sent.
#[derive(Debug, Clone, Default)]
pub struct ConnLog {
    /// `(author, kind, id)` of every `EVENT`.
    pub events: Vec<(PublicKey, u16, EventId)>,
    /// Filters of every `REQ` and `NEG-OPEN`.
    pub filters: Vec<Filter>,
    /// The key of an `AUTH` it sent (NIP-42).
    pub auth: Option<PublicKey>,
    pub open: bool,
}

pub struct TestRelay {
    pub url: OnionUrl,
    pub log: Arc<Mutex<Vec<ConnLog>>>,
    withhold: Arc<AtomicBool>,
}

impl TestRelay {
    /// Accept `EVENT`s with `OK true` but drop them (a relay that silently withholds).
    pub fn withhold(&self, on: bool) {
        self.withhold.store(on, Ordering::SeqCst);
    }

    pub fn conns(&self) -> Vec<ConnLog> {
        self.log.lock().unwrap().clone()
    }

    /// Connections that sent the event with this ID.
    pub fn offers(&self, id: &EventId) -> Vec<ConnLog> {
        self.conns()
            .into_iter()
            .filter(|c| c.events.iter().any(|e| &e.2 == id))
            .collect()
    }
}

pub struct Net {
    pub transport: Arc<LoopbackTransport>,
    pub relays: Vec<TestRelay>,
    _dir: tempfile::TempDir,
}

fn config(path: &Path) -> Config {
    let mut cfg = Config::default();
    cfg.storage.path = path.to_owned();
    cfg.pow.default_min_bits = 0;
    cfg.pow.kind.clear();
    cfg.rate.events_burst = 1000;
    cfg.rate.events_per_minute_per_connection = 60_000;
    cfg.rate.reqs_per_minute_per_connection = 60_000;
    cfg.rate.events_per_hour_per_key = 100_000;
    cfg
}

impl Net {
    pub async fn new(n: u8) -> Self {
        Self::with(n, |_| {}).await
    }

    pub async fn with(n: u8, tweak: impl Fn(&mut Config)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let transport = Arc::new(LoopbackTransport::new());
        let mut relays = Vec::new();
        for i in 1..=n {
            let mut cfg = config(&dir.path().join(format!("relay{i}.db")));
            let addr = OnionV3Addr::from_public_key([i; 32]);
            cfg.info.onion = Some(addr.to_string());
            tweak(&mut cfg);
            let relay = Relay::open(cfg).unwrap();
            let url: OnionUrl = format!("ws://{addr}").parse().unwrap();
            let sock = dir.path().join(format!("relay{i}.sock"));
            let listener = UnixListener::bind(&sock).unwrap();
            transport.route(PeerAddr::OnionV3(addr), url.port(), &sock);
            let log = Arc::new(Mutex::new(Vec::new()));
            let withhold = Arc::new(AtomicBool::new(false));
            let (l, w) = (log.clone(), withhold.clone());
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    tokio::spawn(proxy(stream, relay.clone(), l.clone(), w.clone()));
                }
            });
            relays.push(TestRelay { url, log, withhold });
        }
        Self {
            transport,
            relays,
            _dir: dir,
        }
    }

    pub fn open_connections(&self) -> usize {
        self.relays
            .iter()
            .map(|r| r.conns().iter().filter(|c| c.open).count())
            .sum()
    }

    pub fn total_connections(&self) -> usize {
        self.relays.iter().map(|r| r.conns().len()).sum()
    }

    /// INV-6: no connection carries events by, or filters naming, two of these identities.
    pub fn assert_inv6(&self, identities: &[PublicKey]) {
        for (i, r) in self.relays.iter().enumerate() {
            for (n, c) in r.conns().iter().enumerate() {
                let mut seen: BTreeSet<_> = c.auth.into_iter().collect();
                for (author, _, _) in &c.events {
                    seen.insert(*author);
                }
                for f in &c.filters {
                    seen.extend(f.authors.iter().flatten().copied());
                    for values in f.generic_tags.values() {
                        for v in values {
                            if let Ok(pk) = PublicKey::from_hex(v) {
                                seen.insert(pk);
                            } else {
                                let mut parts = v.splitn(3, ':');
                                if parts.next().is_some_and(|k| k.parse::<u16>().is_ok())
                                    && let Some(hex) = parts.next()
                                    && let Ok(pk) = PublicKey::from_hex(hex)
                                {
                                    seen.insert(pk);
                                }
                            }
                        }
                    }
                }
                let named: Vec<_> = identities.iter().filter(|k| seen.contains(k)).collect();
                assert!(
                    named.len() <= 1,
                    "relay {i} connection {n} links identities: {c:?}"
                );
            }
        }
    }

    /// Section 7: a connection that reads (REQ or NEG-OPEN) never publishes, and the only
    /// connections that authenticate are inbox reads: no events, every filter asks for the
    /// authenticated key's own gift wraps and nothing else (INV-7).
    pub fn assert_feed_class(&self) {
        let wrap = nostr::event::Kind::GiftWrap;
        let p = nostr::filter::SingleLetterTag::from_char('p').unwrap();
        for (i, r) in self.relays.iter().enumerate() {
            for (n, c) in r.conns().iter().enumerate() {
                if let Some(key) = c.auth {
                    assert!(
                        c.events.is_empty(),
                        "relay {i} connection {n} authenticated and published: {c:?}"
                    );
                    for f in &c.filters {
                        assert_eq!(
                            f.kinds.as_ref().map(|k| k.iter().collect::<Vec<_>>()),
                            Some(vec![&wrap])
                        );
                        assert_eq!(
                            f.generic_tags
                                .get(&p)
                                .map(|v| v.iter().cloned().collect::<Vec<_>>()),
                            Some(vec![key.to_hex()]),
                            "relay {i} connection {n} reads beyond its own inbox"
                        );
                    }
                }
                assert!(
                    c.filters.is_empty() || c.events.is_empty(),
                    "relay {i} connection {n} both read and published: {c:?}"
                );
            }
        }
    }
}

/// Client WebSocket ↔ the relay's own connection handler, recording client frames.
async fn proxy(
    stream: UnixStream,
    relay: Arc<Relay>,
    log: Arc<Mutex<Vec<ConnLog>>>,
    withhold: Arc<AtomicBool>,
) {
    let Ok(mut client) = tokio_tungstenite::accept_async(stream).await else {
        return;
    };
    let (a, b) = tokio::io::duplex(1 << 20);
    tokio::spawn(ungov_relay::conn::serve(relay, b));
    let Ok((mut upstream, _)) = tokio_tungstenite::client_async("ws://relay.invalid/", a).await
    else {
        return;
    };
    let idx = {
        let mut l = log.lock().unwrap();
        l.push(ConnLog {
            open: true,
            ..Default::default()
        });
        l.len() - 1
    };
    loop {
        tokio::select! {
            m = client.next() => {
                let Some(Ok(m)) = m else { break };
                if let Message::Text(t) = &m
                    && let Some(id) = record(&log, idx, t.as_str(), &withhold)
                {
                    let ok = json!(["OK", id.to_hex(), true, ""]).to_string();
                    if client.send(Message::text(ok)).await.is_err() { break }
                    continue;
                }
                if upstream.send(m).await.is_err() { break }
            }
            m = upstream.next() => {
                let Some(Ok(m)) = m else { break };
                if client.send(m).await.is_err() { break }
            }
        }
    }
    log.lock().unwrap()[idx].open = false;
}

/// Record one client frame. Returns the event ID if it must be withheld.
fn record(
    log: &Mutex<Vec<ConnLog>>,
    idx: usize,
    text: &str,
    withhold: &AtomicBool,
) -> Option<EventId> {
    let mut l = log.lock().unwrap();
    let entry = &mut l[idx];
    match message::parse(text, 1 << 20) {
        Ok(ClientMessage::Auth(event)) => {
            entry.auth = Some(event.pubkey);
            None
        }
        Ok(ClientMessage::Event { event, .. }) => {
            entry
                .events
                .push((event.pubkey, event.kind.as_u16(), event.id));
            withhold.load(Ordering::SeqCst).then_some(event.id)
        }
        Ok(ClientMessage::Req { filters, .. }) => {
            entry.filters.extend(filters);
            None
        }
        Ok(ClientMessage::NegOpen { filter, .. }) => {
            entry.filters.push(*filter);
            None
        }
        _ => None,
    }
}

/// Poll `cond` every 50 ms for up to 30 s.
pub async fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    for _ in 0..600 {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}
