//! One client connection: HTTP/1.1 request head, then either the NIP-11 document
//! or a WebSocket session (guide 9.1, 9.2, 9.4, 9.7).

use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use nostr::event::Event;
use nostr::filter::{Filter, MatchEventOptions};
use serde_json::json;
use serde_json::value::RawValue;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{broadcast, mpsc};
use tokio::time::{Instant, sleep_until, timeout};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};

use crate::config::Config;
use crate::relay::{ConnLimits, EventReply, Relay};

const MAX_HEAD: usize = 8192;
const HEAD_TIMEOUT: Duration = Duration::from_secs(10);
/// Bounded outbound queue per connection (guide 9.7).
const OUT_QUEUE: usize = 256;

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
        // The library's own limit is a backstop above ours, so oversize messages get a NOTICE.
        let max = cfg.limits.max_message_bytes.saturating_mul(2);
        let ws_cfg = WebSocketConfig::default()
            .max_message_size(Some(max))
            .max_frame_size(Some(max));
        let ws =
            WebSocketStream::from_partially_read(stream, rest, Role::Server, Some(ws_cfg)).await;
        session(relay, ws).await;
        return Ok(());
    }
    if header("accept").is_some_and(|v| v.contains("application/nostr+json")) {
        let doc = nip11(&cfg).to_string();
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
pub fn nip11(cfg: &Config) -> serde_json::Value {
    json!({
        "name": cfg.info.name,
        "description": cfg.info.description,
        "supported_nips": [1, 9, 11, 13, 40],
        "version": env!("CARGO_PKG_VERSION"),
        "limitation": {
            "max_message_length": cfg.limits.max_message_bytes,
            "max_subscriptions": cfg.limits.max_subscriptions,
            "max_limit": cfg.limits.max_limit,
            "max_subid_length": cfg.limits.max_subid_length,
            "max_event_tags": cfg.limits.max_event_tags,
            "min_pow_difficulty": cfg.pow.default_min_bits,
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

fn notice(msg: &str) -> Message {
    text(json!(["NOTICE", msg]))
}

fn event_msg(sub: &str, event: &Event) -> Message {
    Message::text(format!(r#"["EVENT",{},{}]"#, json!(sub), event.as_json()))
}

struct Session {
    relay: Arc<Relay>,
    out: mpsc::Sender<Message>,
    subs: HashMap<String, Vec<Filter>>,
    limits: ConnLimits,
    /// Times the outbound queue overflowed; the second one closes the connection.
    overflows: u8,
}

async fn session<S>(relay: Arc<Relay>, ws: WebSocketStream<S>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sink, mut source) = ws.split();
    let (out, mut out_rx) = mpsc::channel::<Message>(OUT_QUEUE);
    let writer = tokio::spawn(async move {
        while let Some(m) = out_rx.recv().await {
            if sink.send(m).await.is_err() {
                return;
            }
        }
        let _ = sink.close().await;
    });

    let cfg = relay.config();
    let idle = Duration::from_secs(cfg.limits.idle_timeout_secs);
    let mut deadline = Instant::now() + idle;
    let mut live = relay.subscribe();
    let mut s = Session {
        relay: relay.clone(),
        out,
        subs: HashMap::new(),
        limits: ConnLimits::new(&cfg),
        overflows: 0,
    };

    loop {
        tokio::select! {
            msg = source.next() => {
                let Some(Ok(msg)) = msg else { break };
                deadline = Instant::now() + idle;
                let keep = match msg {
                    Message::Text(t) => s.handle(t.as_str()).await,
                    Message::Binary(_) => s.out.send(notice("invalid: binary frames are not supported")).await.is_ok(),
                    Message::Close(_) => false,
                    _ => true,
                };
                if !keep {
                    break;
                }
            }
            ev = live.recv() => match ev {
                Ok(ev) => if !s.deliver(&ev) { break },
                // The client could not keep up with live events: it is the slow consumer.
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    let _ = s.out.try_send(notice("rate-limited: too slow, closing"));
                    break;
                }
                Err(broadcast::error::RecvError::Closed) => break,
            },
            _ = sleep_until(deadline) => break,
        }
    }
    drop(s);
    let _ = writer.await;
}

impl Session {
    /// Handle one text frame. Returns false when the connection must close.
    async fn handle(&mut self, text: &str) -> bool {
        let cfg = self.relay.config();
        // 9.3 step 1.
        if text.len() > cfg.limits.max_message_bytes {
            return self.send(notice("invalid: message too large")).await;
        }
        let Ok(parts) = serde_json::from_str::<Vec<&RawValue>>(text) else {
            return self
                .send(notice("invalid: message is not a JSON array"))
                .await;
        };
        let Some(Ok(kind)) = parts.first().map(|p| serde_json::from_str::<&str>(p.get())) else {
            return self.send(notice("invalid: missing message type")).await;
        };
        match (kind, parts.len()) {
            ("EVENT", 2) => {
                let reply = self.relay.handle_event(parts[1], &mut self.limits).await;
                let msg = match reply {
                    EventReply::Ok {
                        id,
                        accepted,
                        message,
                    } => text_ok(&id.to_hex(), accepted, &message),
                    EventReply::Notice(m) => notice(&m),
                };
                self.send(msg).await
            }
            ("REQ", n) if n >= 2 => self.req(&cfg, &parts[1..]).await,
            ("CLOSE", 2) => {
                if let Ok(sub) = serde_json::from_str::<&str>(parts[1].get()) {
                    self.subs.remove(sub);
                }
                true
            }
            ("COUNT", n) if n >= 2 => {
                let sub = serde_json::from_str::<&str>(parts[1].get()).unwrap_or("");
                self.send(closed(sub, "invalid: COUNT is not supported"))
                    .await
            }
            _ => {
                self.send(notice(&format!("invalid: unsupported message {kind}")))
                    .await
            }
        }
    }

    async fn req(&mut self, cfg: &Config, parts: &[&RawValue]) -> bool {
        self.relay.stats.reqs.fetch_add(1, Ordering::Relaxed);
        let Ok(sub) = serde_json::from_str::<String>(parts[0].get()) else {
            return self
                .send(notice("invalid: subscription id must be a string"))
                .await;
        };
        let raw_filters = &parts[1..];
        let reason = if sub.is_empty() || sub.chars().count() > cfg.limits.max_subid_length {
            Some("invalid: bad subscription id length".to_string())
        } else if raw_filters.is_empty() {
            Some("invalid: no filters".into())
        } else if raw_filters.len() > cfg.limits.max_filters {
            Some(format!(
                "invalid: at most {} filters",
                cfg.limits.max_filters
            ))
        } else if !self.subs.contains_key(&sub) && self.subs.len() >= cfg.limits.max_subscriptions {
            Some(format!(
                "rate-limited: at most {} subscriptions",
                cfg.limits.max_subscriptions
            ))
        } else if !self.limits.reqs.take(
            f64::from(cfg.rate.reqs_per_minute_per_connection) / 60.0,
            cfg.rate.reqs_per_minute_per_connection,
        ) {
            Some("rate-limited: too many requests".into())
        } else {
            None
        };
        if let Some(reason) = reason {
            return self.send(closed(&sub, &reason)).await;
        }
        let mut filters = Vec::with_capacity(raw_filters.len());
        for raw in raw_filters {
            let f: Filter = match serde_json::from_str(raw.get()) {
                Ok(f) => f,
                Err(e) => {
                    return self
                        .send(closed(&sub, &format!("invalid: filter: {e}")))
                        .await;
                }
            };
            if f.search.is_some() {
                return self
                    .send(closed(&sub, "invalid: search is not supported"))
                    .await;
            }
            let scoped = f.ids.is_some()
                || f.authors.is_some()
                || f.kinds.is_some()
                || !f.generic_tags.is_empty();
            if cfg.policy.reject_unscoped_filters && !scoped {
                return self
                    .send(closed(
                        &sub,
                        "restricted: filter needs ids, authors, kinds or a tag",
                    ))
                    .await;
            }
            filters.push(f);
        }
        // Register first so nothing accepted during the query is missed (it may arrive twice).
        self.subs.insert(sub.clone(), filters.clone());
        let events = match self.relay.query(filters).await {
            Ok(e) => e,
            Err(e) => {
                tracing::warn!(error = %e, "query failed");
                self.subs.remove(&sub);
                return self.send(closed(&sub, "error: query failed")).await;
            }
        };
        for e in &events {
            if !self.send(event_msg(&sub, e)).await {
                return false;
            }
        }
        self.send(text(json!(["EOSE", sub]))).await
    }

    /// Push a newly accepted event to matching subscriptions without waiting.
    fn deliver(&mut self, event: &Event) -> bool {
        let matching: Vec<String> = self
            .subs
            .iter()
            .filter(|(_, fs)| {
                fs.iter()
                    .any(|f| f.match_event(event, MatchEventOptions::new()))
            })
            .map(|(id, _)| id.clone())
            .collect();
        for sub in matching {
            if self.out.try_send(event_msg(&sub, event)).is_err() {
                // Queue full: drop this subscription; a second overflow drops the connection.
                self.subs.remove(&sub);
                self.overflows += 1;
                if self.overflows >= 2
                    || self
                        .out
                        .try_send(closed(&sub, "rate-limited: client too slow"))
                        .is_err()
                {
                    return false;
                }
            }
        }
        true
    }

    async fn send(&self, msg: Message) -> bool {
        self.out.send(msg).await.is_ok()
    }
}

fn text_ok(id: &str, accepted: bool, message: &str) -> Message {
    text(json!(["OK", id, accepted, message]))
}
