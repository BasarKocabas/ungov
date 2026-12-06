//! One client connection: HTTP/1.1 request head, then either the NIP-11 document
//! or a WebSocket session (guide 9.1, 9.2, 9.4, 9.7).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use negentropy::{Id, Negentropy, NegentropyStorageVector};
use nostr::event::{Event, Kind};
use nostr::filter::{Filter, MatchEventOptions, SingleLetterTag};
use nostr::key::PublicKey;
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, mpsc};
use tokio::time::{Instant, sleep_until, timeout, timeout_at};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
use ungov_proto::OnionUrl;

use crate::config::Config;
use crate::live::{self, ConnId, Filters};
use crate::message::{self, ClientMessage, ParseError};
use crate::relay::{ConnLimits, READ_BATCH_BYTES, Relay};

const MAX_HEAD: usize = 8192;
const HEAD_TIMEOUT: Duration = Duration::from_secs(10);
/// Bounded outbound queue per connection (guide 9.7).
const OUT_QUEUE: usize = 256;
/// Bytes of live events one connection may have waiting (guide 9.7): with 2 MiB events, 256
/// queued messages could hold 512 MiB for one slow reader. At least two of the largest
/// messages, so any accepted event can be delivered.
const OUT_QUEUE_BYTES: usize = 4 * 1024 * 1024;
/// How far an `AUTH` event's `created_at` may be from the relay clock (NIP-42: ~10 minutes).
const AUTH_WINDOW_SECS: u64 = 600;
/// Keys one connection may authenticate as; our client uses one.
const MAX_AUTH_KEYS: usize = 4;

/// Decrements the connection count when the connection ends.
struct ConnGuard(Arc<Relay>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.stats.connections.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Serve one connection until it closes. Any byte stream works, so tests drive it in-process.
pub async fn serve<S>(relay: Arc<Relay>, mut stream: S) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let cfg = relay.config();
    let n = relay.stats.connections.fetch_add(1, Ordering::Relaxed);
    let _guard = ConnGuard(relay.clone());
    if n >= cfg.limits.max_connections {
        return respond(&mut stream, "503 Service Unavailable", "text/plain", "busy").await;
    }

    let (head, rest) = match timeout(HEAD_TIMEOUT, read_head(&mut stream)).await {
        Ok(Ok(Some(x))) => x,
        Ok(Ok(None)) => {
            return respond(&mut stream, "400 Bad Request", "text/plain", "bad request").await;
        }
        Ok(Err(e)) => return Err(e),
        Err(_) => return Ok(()),
    };
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut headers);
    if !matches!(req.parse(&head), Ok(httparse::Status::Complete(_))) || req.method != Some("GET") {
        return respond(&mut stream, "400 Bad Request", "text/plain", "bad request").await;
    }
    let header = |name: &str| {
        req.headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .and_then(|h| std::str::from_utf8(h.value).ok())
    };
    let wants_ws = header("upgrade").is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    if wants_ws {
        let (Some(key), Some("13")) =
            (header("sec-websocket-key"), header("sec-websocket-version"))
        else {
            return respond(&mut stream, "400 Bad Request", "text/plain", "bad upgrade").await;
        };
        let accept = derive_accept_key(key.as_bytes());
        let response = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        stream.write_all(response.as_bytes()).await?;
        stream.flush().await?;
        // The library's own limit is a backstop just above ours, so a slightly oversize
        // message gets a NOTICE; one far over it ends the connection (each connection may
        // buffer this much, so not twice the limit: with 2 MiB events that was 8 GiB at
        // `max_connections`).
        let max = cfg.limits.max_message_bytes.saturating_add(64 * 1024);
        let ws_cfg = WebSocketConfig::default()
            .max_message_size(Some(max))
            .max_frame_size(Some(max));
        let ws =
            WebSocketStream::from_partially_read(stream, rest, Role::Server, Some(ws_cfg)).await;
        session(relay, ws).await;
        return Ok(());
    }
    if header("accept").is_some_and(|v| v.contains("application/nostr+json")) {
        let extra = relay.pow_load.extra.load(Ordering::Relaxed);
        let doc = nip11(&cfg, extra).to_string();
        return respond(&mut stream, "200 OK", "application/nostr+json", &doc).await;
    }
    respond(
        &mut stream,
        "404 Not Found",
        "text/plain",
        "use a nostr client",
    )
    .await
}

/// Read up to the end of the HTTP head. Returns the head and any bytes read past it.
async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Option<(Vec<u8>, Vec<u8>)>> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf.split_off(end + 4);
            return Ok(Some((buf, rest)));
        }
        if buf.len() > MAX_HEAD {
            return Ok(None);
        }
    }
}

async fn respond<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: &str,
    content_type: &str,
    body: &str,
) -> io::Result<()> {
    // NIP-11 asks for these CORS headers; they cost nothing elsewhere.
    let msg = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\
         Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Headers: *\r\n\
         Access-Control-Allow-Methods: GET\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(msg.as_bytes()).await?;
    stream.shutdown().await
}

/// The NIP-11 document. No URLs: clients must not be led to fetch anything (INV-4).
/// The NIP-11 document; `min_pow_difficulty` is the default minimum with `extra` bits of load.
pub fn nip11(cfg: &Config, extra: u8) -> serde_json::Value {
    json!({
        "name": cfg.info.name,
        "description": cfg.info.description,
        "supported_nips": [1, 9, 11, 13, 40, 42, 77],
        "version": env!("CARGO_PKG_VERSION"),
        "limitation": {
            "max_message_length": cfg.limits.max_message_bytes,
            "max_subscriptions": cfg.limits.max_subscriptions,
            "max_limit": cfg.limits.max_limit,
            "max_subid_length": cfg.limits.max_subid_length,
            "max_event_tags": cfg.limits.max_event_tags,
            "min_pow_difficulty": cfg.default_min_pow_under_load(extra),
            "auth_required": false,
            "payment_required": false,
            "restricted_writes": true,
            "created_at_upper_limit": cfg.limits.created_at_future_secs,
            "default_limit": cfg.limits.default_limit,
        },
    })
}

fn text(v: serde_json::Value) -> Message {
    Message::text(v.to_string())
}

fn closed(sub: &str, reason: &str) -> Message {
    text(json!(["CLOSED", sub, reason]))
}

struct NegSession {
    neg: Negentropy<'static, NegentropyStorageVector>,
    _held: NegBudget,
}

/// Items counted in `Stats::negentropy_items` until dropped.
struct NegBudget {
    relay: Arc<Relay>,
    items: usize,
}

impl NegBudget {
    fn take(relay: &Arc<Relay>, items: usize, total: usize) -> Option<Self> {
        let counter = &relay.stats.negentropy_items;
        let before = counter.fetch_add(items, Ordering::AcqRel);
        if before + items > total {
            counter.fetch_sub(items, Ordering::AcqRel);
            return None;
        }
        Some(Self {
            relay: relay.clone(),
            items,
        })
    }
}

impl Drop for NegBudget {
    fn drop(&mut self) {
        self.relay
            .stats
            .negentropy_items
            .fetch_sub(self.items, Ordering::AcqRel);
    }
}

fn neg_err(sub: &str, reason: &str) -> Message {
    text(json!(["NEG-ERR", sub, reason]))
}

fn notice(msg: &str) -> Message {
    text(json!(["NOTICE", msg]))
}

fn event_msg(sub: &str, event: &Event) -> Message {
    Message::text(format!(r#"["EVENT",{},{}]"#, json!(sub), event.as_json()))
}

struct Session {
    relay: Arc<Relay>,
    /// This connection's number in the relay's live index.
    conn: ConnId,
    out: mpsc::Sender<Message>,
    /// Bytes in `out` not yet written; the writer takes off what it sends.
    queued: Arc<AtomicUsize>,
    /// Most bytes live delivery may leave in `out`; stored events wait for room.
    queue_budget: usize,
    /// Woken by the writer after each message it sends, and when it stops.
    drained: Arc<Notify>,
    /// Set when the writer has stopped (the client went away or stopped reading for good).
    closed: Arc<AtomicBool>,
    /// `limits.send_wait_secs`.
    send_wait: Duration,
    subs: HashMap<String, Filters>,
    /// Open NIP-77 sessions (at most `max_negentropy_sessions`).
    negs: HashMap<String, NegSession>,
    limits: ConnLimits,
    /// Times the outbound queue overflowed; the second one closes the connection.
    overflows: u8,
    /// The NIP-42 challenge sent when the connection opened.
    challenge: String,
    /// Keys this connection authenticated as (NIP-42 allows several).
    authed: HashSet<PublicKey>,
}

impl Drop for Session {
    /// However the session ends, its subscriptions leave the live index.
    fn drop(&mut self) {
        self.relay.live.close(self.conn);
    }
}

async fn session<S>(relay: Arc<Relay>, ws: WebSocketStream<S>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sink, mut source) = ws.split();
    let (out, mut out_rx) = mpsc::channel::<Message>(OUT_QUEUE);
    let queued = Arc::new(AtomicUsize::new(0));
    let written = queued.clone();
    let drained = Arc::new(Notify::new());
    let wake = drained.clone();
    let closed = Arc::new(AtomicBool::new(false));
    let gone = closed.clone();
    let writer = tokio::spawn(async move {
        let mut ok = true;
        while let Some(m) = out_rx.recv().await {
            let n = m.len();
            if sink.send(m).await.is_err() {
                ok = false;
                break;
            }
            written.fetch_sub(n, Ordering::Relaxed);
            wake.notify_one();
        }
        // A send waiting for room learns at once that none will come.
        gone.store(true, Ordering::Relaxed);
        wake.notify_one();
        if ok {
            let _ = sink.close().await;
        }
    });

    let cfg = relay.config();
    let idle = Duration::from_secs(cfg.limits.idle_timeout_secs);
    let mut deadline = Instant::now() + idle;
    // Live events waiting in the inbox have the same byte budget as those in `out`.
    let queue_budget = OUT_QUEUE_BYTES.max(2 * cfg.limits.max_message_bytes);
    let mut inbox = relay.live.open(queue_budget);
    let mut s = Session {
        relay: relay.clone(),
        conn: inbox.conn,
        out,
        queued,
        queue_budget,
        drained,
        closed,
        // At least a second: 0 would drop the closing frames and fail every send over budget.
        send_wait: Duration::from_secs(cfg.limits.send_wait_secs.max(1)),
        subs: HashMap::new(),
        negs: HashMap::new(),
        limits: ConnLimits::new(&cfg),
        overflows: 0,
        challenge: challenge(),
        authed: HashSet::new(),
    };
    let grace = s.send_wait;
    if !s.send(text(json!(["AUTH", s.challenge]))).await {
        drop(s);
        finish(writer, grace).await;
        return;
    }

    loop {
        tokio::select! {
            msg = source.next() => {
                let Some(Ok(msg)) = msg else { break };
                deadline = Instant::now() + idle;
                let keep = match msg {
                    Message::Text(t) => s.handle(t.as_str()).await,
                    Message::Binary(_) => s.send(notice("invalid: binary frames are not supported")).await,
                    Message::Close(_) => false,
                    _ => true,
                };
                if !keep {
                    break;
                }
            }
            live = inbox.recv() => {
                let Some(live) = live else { break };
                // The client could not keep up with live events (its inbox overflowed and lost
                // one): it is the slow consumer.
                if inbox.lagged.load(Ordering::Relaxed) {
                    let _ = s.queue(notice("rate-limited: too slow, closing"), false);
                    break;
                }
                if !s.deliver(&live.event, &live.subs) {
                    break;
                }
            }
            _ = sleep_until(deadline) => break,
        }
    }
    drop(s);
    finish(writer, grace).await;
}

/// Let the writer flush what is queued, but not forever: a client that stopped reading would
/// otherwise keep its connection slot and buffers for good.
async fn finish(mut writer: tokio::task::JoinHandle<()>, grace: Duration) {
    if timeout(grace, &mut writer).await.is_err() {
        writer.abort();
    }
}

impl Session {
    /// Handle one text frame. Returns false when the connection must close.
    async fn handle(&mut self, text: &str) -> bool {
        let cfg = self.relay.config();
        match message::parse(text, cfg.limits.max_message_bytes) {
            Err(ParseError::Notice(m)) => self.send(notice(&m)).await,
            Err(ParseError::Closed { sub, reason }) => self.send(closed(&sub, &reason)).await,
            Err(ParseError::NegErr { sub, reason }) => self.send(neg_err(&sub, &reason)).await,
            Ok(ClientMessage::Event { raw, event }) => {
                let r = self.relay.handle_event(raw, *event, &mut self.limits).await;
                self.send(text_ok(&r.id.to_hex(), r.accepted, &r.message))
                    .await
            }
            Ok(ClientMessage::Req { sub, filters }) => self.req(&cfg, sub, filters).await,
            Ok(ClientMessage::Close(sub)) => {
                self.drop_sub(&sub);
                true
            }
            Ok(ClientMessage::NegOpen { sub, filter, msg }) => {
                self.neg_open(&cfg, sub, *filter, &msg).await
            }
            Ok(ClientMessage::NegMsg { sub, msg }) => {
                let reply = if !self.limits.reqs.take(
                    f64::from(cfg.rate.reqs_per_minute_per_connection) / 60.0,
                    cfg.rate.reqs_per_minute_per_connection,
                ) {
                    Err("rate-limited: too many requests".to_string())
                } else {
                    match self.negs.get_mut(&sub) {
                        None => Err("closed: no such negentropy session".to_string()),
                        Some(s) => s.neg.reconcile(&msg).map_err(|e| format!("invalid: {e}")),
                    }
                };
                self.neg_reply(&sub, reply).await
            }
            Ok(ClientMessage::NegClose(sub)) => {
                self.negs.remove(&sub);
                true
            }
            Ok(ClientMessage::Auth(event)) => {
                let (id, r) = (event.id.to_hex(), self.auth(&cfg, &event));
                self.send(text_ok(&id, r.is_ok(), r.err().as_deref().unwrap_or("")))
                    .await
            }
            Ok(ClientMessage::Count(sub)) => {
                self.send(closed(&sub, "invalid: COUNT is not supported"))
                    .await
            }
        }
    }

    /// Why a new `REQ` or `NEG-OPEN` under `sub` must be refused, if it must.
    fn refuse(&mut self, cfg: &Config, sub: &str, filters: &[Filter]) -> Option<String> {
        let unscoped = |f: &Filter| {
            f.ids.is_none() && f.authors.is_none() && f.kinds.is_none() && f.generic_tags.is_empty()
        };
        if sub.is_empty() || sub.chars().count() > cfg.limits.max_subid_length {
            Some("invalid: bad subscription id length".to_string())
        } else if filters.is_empty() {
            Some("invalid: no filters".into())
        } else if filters.len() > cfg.limits.max_filters {
            Some(format!(
                "invalid: at most {} filters",
                cfg.limits.max_filters
            ))
        } else if !self.subs.contains_key(sub) && self.subs.len() >= cfg.limits.max_subscriptions {
            Some(format!(
                "rate-limited: at most {} subscriptions",
                cfg.limits.max_subscriptions
            ))
        } else if !self.limits.reqs.take(
            f64::from(cfg.rate.reqs_per_minute_per_connection) / 60.0,
            cfg.rate.reqs_per_minute_per_connection,
        ) {
            Some("rate-limited: too many requests".into())
        } else if filters.iter().any(|f| f.search.is_some()) {
            Some("invalid: search is not supported".into())
        } else if cfg.policy.reject_unscoped_filters && filters.iter().any(unscoped) {
            Some("restricted: filter needs ids, authors, kinds or a tag".into())
        } else {
            None
        }
    }

    /// NIP-42 (guide 9.5): accept `event` as proof that this connection holds its key.
    fn auth(&mut self, cfg: &Config, event: &Event) -> Result<(), String> {
        if !self.limits.reqs.take(
            f64::from(cfg.rate.reqs_per_minute_per_connection) / 60.0,
            cfg.rate.reqs_per_minute_per_connection,
        ) {
            return Err("rate-limited: too many requests".into());
        }
        if self.authed.len() >= MAX_AUTH_KEYS {
            return Err("restricted: too many authenticated keys".into());
        }
        let Some(onion) = cfg.info.onion_addr() else {
            return Err("restricted: relay address not configured".into());
        };
        let tag = |name: &str| {
            event
                .tags
                .iter()
                .find(|t| t.kind() == name)
                .and_then(|t| t.content())
        };
        let now = nostr::types::Timestamp::now().as_secs();
        if event.kind != Kind::Authentication {
            Err("invalid: not an AUTH event".into())
        } else if event.created_at.as_secs().abs_diff(now) > AUTH_WINDOW_SECS {
            Err("invalid: created_at is too far from now".into())
        } else if tag("challenge") != Some(self.challenge.as_str()) {
            Err("invalid: wrong challenge".into())
        } else if tag("relay")
            .and_then(|u| u.parse::<OnionUrl>().ok())
            .is_none_or(|u| *u.addr() != onion)
        {
            Err("invalid: wrong relay".into())
        } else if event.verify().is_err() {
            Err("invalid: bad id or signature".into())
        } else {
            self.authed.insert(event.pubkey);
            Ok(())
        }
    }

    /// Guide 9.5: a filter sees kind 1059 only when its `#p` is exactly one key this
    /// connection authenticated as. Other filters lose kind 1059; a request left with nothing
    /// but refused wrap filters is refused (`auth-required:` / `restricted:`).
    fn scope(&self, cfg: &Config, filters: Vec<Filter>) -> Result<Vec<Filter>, String> {
        let wrap = Kind::GiftWrap;
        let mut out = Vec::with_capacity(filters.len());
        let mut refused = false;
        for mut f in filters {
            let kinds = f.kinds.clone().filter(|k| !k.is_empty());
            if kinds.as_ref().is_some_and(|k| !k.contains(&wrap)) || self.may_see_wraps(&f) {
                out.push(f);
                continue;
            }
            let others: BTreeSet<Kind> = match kinds {
                Some(k) => k.into_iter().filter(|k| *k != wrap).collect(),
                // The relay stores only allowed kinds, so this is "every kind but 1059".
                None => cfg
                    .policy
                    .allowed_kinds
                    .iter()
                    .map(|&k| Kind::from(k))
                    .filter(|k| *k != wrap)
                    .collect(),
            };
            if others.is_empty() {
                refused = true;
            } else {
                f.kinds = Some(others);
                out.push(f);
            }
        }
        match (out.is_empty() && refused, self.authed.is_empty()) {
            (false, _) => Ok(out),
            (true, true) => {
                Err("auth-required: gift wraps are served only to their recipient".into())
            }
            (true, false) => {
                Err("restricted: gift wraps are served only to their recipient".into())
            }
        }
    }

    fn may_see_wraps(&self, f: &Filter) -> bool {
        let p = f
            .generic_tags
            .get(&SingleLetterTag::from_char('p').expect("p is a letter"));
        match p.map(|v| v.iter().collect::<Vec<_>>()).as_deref() {
            Some([key]) => PublicKey::from_hex(key).is_ok_and(|k| self.authed.contains(&k)),
            _ => false,
        }
    }

    async fn req(&mut self, cfg: &Config, sub: String, filters: Vec<Filter>) -> bool {
        self.relay.stats.reqs.fetch_add(1, Ordering::Relaxed);
        if let Some(reason) = self.refuse(cfg, &sub, &filters) {
            return self.send(closed(&sub, &reason)).await;
        }
        let filters = match self.scope(cfg, filters) {
            Ok(f) => f,
            Err(reason) => return self.send(closed(&sub, &reason)).await,
        };
        // Counted as stored (scoped), the same way as the subscriptions already open.
        let values: usize = self
            .subs
            .iter()
            .filter(|(id, _)| **id != sub)
            .flat_map(|(_, fs)| fs.iter())
            .chain(&filters)
            .map(live::values)
            .sum();
        if values > cfg.limits.max_live_values {
            let reason = format!(
                "invalid: at most {} values in a connection's subscriptions",
                cfg.limits.max_live_values
            );
            // A replaced subscription is closed too, as CLOSED says.
            self.drop_sub(&sub);
            return self.send(closed(&sub, &reason)).await;
        }
        // Register first so nothing accepted during the query is missed (it may arrive twice).
        self.add_sub(&sub, filters.clone());
        let refs = match self.relay.query_refs(filters).await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %e, "query failed");
                self.drop_sub(&sub);
                return self.send(closed(&sub, "error: query failed")).await;
            }
        };
        // Read and send in batches of about READ_BATCH_BYTES: what this connection holds is
        // one batch and its queue, however slowly it reads.
        let mut rest = refs.as_slice();
        while !rest.is_empty() {
            let mut size = 0;
            let n = rest
                .iter()
                .take_while(|(_, len)| {
                    let first = size == 0;
                    size += len;
                    first || size <= READ_BATCH_BYTES
                })
                .count();
            let (batch, more) = rest.split_at(n);
            rest = more;
            let events = match self
                .relay
                .events(batch.iter().map(|(id, _)| *id).collect())
                .await
            {
                Ok(e) => e,
                Err(e) => {
                    tracing::warn!(error = %e, "query failed");
                    self.drop_sub(&sub);
                    return self.send(closed(&sub, "error: query failed")).await;
                }
            };
            for e in &events {
                if !self.send(event_msg(&sub, e)).await {
                    return false;
                }
            }
        }
        self.send(text(json!(["EOSE", sub]))).await
    }

    /// NIP-77 over the same query path as `REQ`, capped at `max_negentropy_records`.
    async fn neg_open(&mut self, cfg: &Config, sub: String, filter: Filter, msg: &[u8]) -> bool {
        self.relay.stats.reqs.fetch_add(1, Ordering::Relaxed);
        self.negs.remove(&sub); // a NEG-OPEN on an open sub replaces it (NIP-77)
        if self.negs.len() >= cfg.limits.max_negentropy_sessions {
            let reason = format!(
                "rate-limited: at most {} negentropy sessions",
                cfg.limits.max_negentropy_sessions
            );
            return self.send(neg_err(&sub, &reason)).await;
        }
        if let Some(reason) = self.refuse(cfg, &sub, std::slice::from_ref(&filter)) {
            return self.send(neg_err(&sub, &reason)).await;
        }
        let filter = match self.scope(cfg, vec![filter]) {
            Ok(mut f) => f.remove(0),
            Err(reason) => return self.send(neg_err(&sub, &reason)).await,
        };
        let items = match self.relay.query_ids(filter).await {
            Ok(Some(items)) => items,
            Ok(None) => {
                let reason = format!(
                    "blocked: more than {} matching events",
                    cfg.limits.max_negentropy_records
                );
                return self.send(neg_err(&sub, &reason)).await;
            }
            Err(e) => {
                tracing::warn!(error = %e, "negentropy query failed");
                return self.send(neg_err(&sub, "error: query failed")).await;
            }
        };
        // Reserve the items in the relay-wide budget; the session gives them back on drop.
        let held = NegBudget::take(
            &self.relay,
            items.len(),
            cfg.limits.max_negentropy_items_total,
        );
        let Some(held) = held else {
            return self
                .send(neg_err(&sub, "rate-limited: relay is busy, try later"))
                .await;
        };
        let mut storage = NegentropyStorageVector::with_capacity(items.len());
        for (at, id) in items {
            storage
                .insert(at, Id::from_byte_array(id))
                .expect("storage not sealed yet");
        }
        storage.seal().expect("sealed once");
        // Hex doubles the size; keep the frame inside `max_message_bytes` with room for the envelope.
        let frame = (cfg.limits.max_message_bytes / 2)
            .saturating_sub(1024)
            .max(4096) as u64;
        let mut neg = Negentropy::owned(storage, frame).expect("frame limit is at least 4096");
        let reply = neg.reconcile(msg).map_err(|e| format!("invalid: {e}"));
        if reply.is_ok() {
            self.negs
                .insert(sub.clone(), NegSession { neg, _held: held });
        }
        self.neg_reply(&sub, reply).await
    }

    async fn neg_reply(&mut self, sub: &str, reply: Result<Vec<u8>, String>) -> bool {
        match reply {
            Ok(bytes) => {
                self.send(text(json!(["NEG-MSG", sub, message::hex(&bytes)])))
                    .await
            }
            Err(reason) => {
                // After NEG-ERR the session is closed (NIP-77).
                self.negs.remove(sub);
                self.send(neg_err(sub, &reason)).await
            }
        }
    }

    /// Open (or replace) a subscription, here and in the relay's live index.
    fn add_sub(&mut self, sub: &str, filters: Vec<Filter>) {
        let filters: Filters = filters.into();
        self.relay.live.register(self.conn, sub, filters.clone());
        self.subs.insert(sub.to_owned(), filters);
    }

    fn drop_sub(&mut self, sub: &str) {
        self.relay.live.unregister(self.conn, sub);
        self.subs.remove(sub);
    }

    /// Push a newly accepted event to the subscriptions the live index matched, without
    /// waiting. Each is checked again against its filters now: it may have been closed or
    /// replaced (same id, other filters) since the index matched it.
    fn deliver(&mut self, event: &Event, matched: &[Arc<str>]) -> bool {
        for sub in matched {
            let sub: &str = sub;
            let still = self.subs.get(sub).is_some_and(|fs| {
                fs.iter()
                    .any(|f| f.match_event(event, MatchEventOptions::new()))
            });
            if !still {
                continue;
            }
            if !self.queue(event_msg(sub, event), true) {
                // Queue full: drop this subscription; a second overflow drops the connection.
                self.drop_sub(sub);
                self.overflows += 1;
                if self.overflows >= 2
                    || !self.queue(closed(sub, "rate-limited: client too slow"), false)
                {
                    return false;
                }
            }
        }
        true
    }

    /// Queue a message, first waiting while the bytes queued are over the budget, so stored
    /// events from a `REQ` to a reader that does not read stay bounded too. The wait ends
    /// after `send_wait` without the reader taking a message (each message it takes restarts
    /// it), or when the writer stops. False if the connection should close.
    async fn send(&self, msg: Message) -> bool {
        let n = msg.len();
        let mut deadline = Instant::now() + self.send_wait;
        loop {
            if self.closed.load(Ordering::Relaxed) {
                return false;
            }
            let q = self.queued.load(Ordering::Relaxed);
            if q == 0 || q + n <= self.queue_budget {
                break;
            }
            match timeout_at(deadline, self.drained.notified()).await {
                Ok(()) => deadline = Instant::now() + self.send_wait,
                Err(_) => return false,
            }
        }
        self.queued.fetch_add(n, Ordering::Relaxed);
        // The channel may also be full by count (256 small replies): bounded by the same wait.
        let ok = matches!(timeout_at(deadline, self.out.send(msg)).await, Ok(Ok(())));
        if !ok {
            self.queued.fetch_sub(n, Ordering::Relaxed);
        }
        ok
    }

    /// Queue a message without waiting; false if the queue is full by count, or by bytes when
    /// `budgeted` (live events; a short notice may still go after them).
    fn queue(&self, msg: Message, budgeted: bool) -> bool {
        let n = msg.len();
        if budgeted && self.queued.load(Ordering::Relaxed) + n > self.queue_budget {
            return false;
        }
        self.queued.fetch_add(n, Ordering::Relaxed);
        let ok = self.out.try_send(msg).is_ok();
        if !ok {
            self.queued.fetch_sub(n, Ordering::Relaxed);
        }
        ok
    }
}

/// 32 random bytes, hex: unguessable, so an `AUTH` event cannot be prepared in advance.
fn challenge() -> String {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("system randomness");
    message::hex(&b)
}

fn text_ok(id: &str, accepted: bool, message: &str) -> Message {
    text(json!(["OK", id, accepted, message]))
}
