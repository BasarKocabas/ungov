//! One NIP-01 / NIP-77 client connection to a relay over a `dyn Transport` stream.
//!
//! Each connection is driven by one task at a time, so requests are sequential and need no
//! multiplexing. `AUTH` challenges are answered only through [`RelayConn::authenticate`],
//! which only the Identity class inbox task calls (guide section 7 rule 2).

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use negentropy::{Id, Negentropy, NegentropyStorageVector};
use nostr::event::{EventId, FinalizeEvent, IntoEventBuilder};
use nostr::filter::Filter;
use nostr::key::Keys;
use nostr::nips::nip42::ClientAuthentication;
use nostr::types::RelayUrl;
use serde_json::value::RawValue;
use serde_json::{Value, json};
use tokio::time::{Instant, timeout};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use ungov_proto::OnionUrl;
use ungov_transport::{AnonStream, IsolationKey, PeerAddr, Transport, TransportError};

use crate::vault::{hex, unhex};

/// How long one request (publish, connect) may take in total.
pub const WAIT: Duration = Duration::from_secs(30);
/// Most events one `fetch` collects; a relay that streams more is cut off.
pub const MAX_FETCH: usize = 5_000;
/// Most bytes of events one `fetch` collects.
pub const MAX_FETCH_BYTES: usize = 32 * 1024 * 1024;
/// Largest relay message accepted: the largest event (a 2 MiB group event or welcome) in its
/// `["EVENT",<subscription>,…]` frame, far below the library default of 64 MiB, so a hostile
/// relay cannot balloon memory.
pub const MAX_MESSAGE: usize = ungov_proto::MAX_BIG_EVENT + 4096;
/// Negentropy frame limit, so our `NEG-MSG`s stay inside a relay's message limit.
const NEG_FRAME: u64 = 60_000;

#[derive(Debug, thiserror::Error)]
pub enum ConnError {
    #[error("transport: {0}")]
    Transport(#[from] TransportError),
    #[error("websocket: {0}")]
    Ws(#[from] tokio_tungstenite::tungstenite::Error),
    #[error("relay did not answer in time")]
    Timeout,
    #[error("connection closed")]
    Closed,
    #[error("relay refused: {0}")]
    Refused(String),
    #[error("protocol: {0}")]
    Protocol(String),
}

/// `(created_at, id)` items on the client side of a reconciliation.
pub type Items = Vec<(u64, [u8; 32])>;

/// Most IDs one reconciliation may yield (our relays cap a session at 100,000 records).
pub const MAX_NEG_IDS: usize = 200_000;

/// The outcome of [`RelayConn::negentropy`].
pub enum Neg {
    /// `(have, need)`: IDs only we hold, IDs only the relay holds.
    Done(Vec<EventId>, Vec<EventId>),
    /// The relay does not speak NIP-77 (it answered `NEG-OPEN` with a `NOTICE`).
    Unsupported,
    /// The relay refused this request (`NEG-ERR`), with its reason.
    Refused(String),
}

pub struct RelayConn {
    ws: WebSocketStream<Box<dyn AnonStream>>,
    next_sub: u64,
    /// The relay's latest NIP-42 challenge.
    challenge: Option<String>,
}

/// One relay message: its type and the remaining array elements, unparsed.
struct Incoming {
    kind: String,
    rest: Vec<Box<RawValue>>,
}

impl Incoming {
    fn str(&self, i: usize) -> Option<String> {
        serde_json::from_str(self.rest.get(i)?.get()).ok()
    }
}

impl RelayConn {
    pub async fn open(
        transport: &dyn Transport,
        url: &OnionUrl,
        isolation: &IsolationKey,
    ) -> Result<Self, ConnError> {
        let stream = timeout(
            WAIT,
            transport.connect(&PeerAddr::OnionV3(*url.addr()), url.port(), isolation),
        )
        .await
        .map_err(|_| ConnError::Timeout)??;
        // The onion host only goes into the `Host:` header; nothing is resolved (INV-1).
        let (ws, _) = timeout(
            WAIT,
            tokio_tungstenite::client_async_with_config(
                url.to_string(),
                stream,
                Some(
                    WebSocketConfig::default()
                        .max_message_size(Some(MAX_MESSAGE))
                        .max_frame_size(Some(MAX_MESSAGE)),
                ),
            ),
        )
        .await
        .map_err(|_| ConnError::Timeout)??;
        Ok(Self {
            ws,
            next_sub: 0,
            challenge: None,
        })
    }

    fn sub_id(&mut self) -> String {
        self.next_sub += 1;
        format!("s{}", self.next_sub)
    }

    async fn send(&mut self, v: Value) -> Result<(), ConnError> {
        Ok(self.ws.send(Message::text(v.to_string())).await?)
    }

    /// Next relay message before `deadline`.
    async fn recv_by(&mut self, deadline: Instant) -> Result<Incoming, ConnError> {
        let left = deadline.saturating_duration_since(Instant::now());
        self.recv(Some(left)).await
    }

    /// Next relay message, waiting at most `wait` (`None`: forever).
    async fn recv(&mut self, wait: Option<Duration>) -> Result<Incoming, ConnError> {
        loop {
            let next = match wait {
                Some(w) => timeout(w, self.ws.next())
                    .await
                    .map_err(|_| ConnError::Timeout)?,
                None => self.ws.next().await,
            };
            let text = match next.ok_or(ConnError::Closed)?? {
                Message::Text(t) => t,
                Message::Close(_) => return Err(ConnError::Closed),
                _ => continue,
            };
            let mut parts: Vec<Box<RawValue>> = serde_json::from_str(text.as_str())
                .map_err(|_| ConnError::Protocol("message is not a JSON array".into()))?;
            if parts.is_empty() {
                return Err(ConnError::Protocol("empty message".into()));
            }
            let kind: String = serde_json::from_str(parts.remove(0).get())
                .map_err(|_| ConnError::Protocol("message type is not a string".into()))?;
            let m = Incoming { kind, rest: parts };
            if m.kind == "AUTH" {
                // Remembered, never answered here (section 7 rule 2); callers skip it.
                self.challenge = m.str(0).or(self.challenge.take());
            }
            return Ok(m);
        }
    }

    /// NIP-42: prove to the relay at `url` that this connection holds `keys`. Only for the
    /// Identity class (section 7). Waits for the relay's challenge if it has not come yet.
    pub async fn authenticate(&mut self, keys: &Keys, url: &OnionUrl) -> Result<(), ConnError> {
        let deadline = Instant::now() + WAIT;
        while self.challenge.is_none() {
            self.recv_by(deadline).await?;
        }
        let relay = RelayUrl::parse(&url.to_string())
            .map_err(|e| ConnError::Protocol(format!("relay url: {e}")))?;
        let challenge = self.challenge.clone().unwrap_or_default();
        let event = ClientAuthentication::new(challenge, relay)
            .into_event_builder()
            .finalize(keys)
            .map_err(|e| ConnError::Protocol(format!("auth event: {e}")))?;
        self.send(json!(["AUTH", event])).await?;
        self.ok(&event.id, deadline)
            .await?
            .map_err(ConnError::Refused)
    }

    /// Wait for the `OK` for `id`. `Ok(Err(reason))` is a refusal.
    async fn ok(
        &mut self,
        id: &EventId,
        deadline: Instant,
    ) -> Result<Result<(), String>, ConnError> {
        let id = id.to_hex();
        loop {
            let m = self.recv_by(deadline).await?;
            if m.kind == "OK" && m.str(0).as_deref() == Some(id.as_str()) {
                let accepted: bool = m
                    .rest
                    .get(1)
                    .and_then(|v| serde_json::from_str(v.get()).ok())
                    .unwrap_or(false);
                return Ok(if accepted {
                    Ok(())
                } else {
                    Err(m.str(2).unwrap_or_default())
                });
            }
        }
    }

    /// Send one event and wait for its `OK`. `Ok(Err(reason))` is a refusal.
    pub async fn publish(
        &mut self,
        raw: &str,
        id: &EventId,
    ) -> Result<Result<(), String>, ConnError> {
        let raw = RawValue::from_string(raw.to_owned())
            .map_err(|_| ConnError::Protocol("event is not JSON".into()))?;
        let deadline = Instant::now() + WAIT;
        self.send(json!(["EVENT", raw])).await?;
        self.ok(id, deadline).await
    }

    /// Stored events matching `filters`, as raw JSON, until `EOSE` (at most [`MAX_FETCH`]
    /// events and [`MAX_FETCH_BYTES`]: with 2 MiB events allowed, a hostile relay could
    /// otherwise make one fetch hold gigabytes).
    pub async fn fetch(&mut self, filters: &[Filter]) -> Result<Vec<String>, ConnError> {
        let sub = self.sub_id();
        let mut req = vec![json!("REQ"), json!(sub)];
        req.extend(filters.iter().map(|f| json!(f)));
        self.send(Value::Array(req)).await?;
        let deadline = Instant::now() + 2 * WAIT;
        let mut out: Vec<String> = Vec::new();
        let mut bytes = 0usize;
        while out.len() < MAX_FETCH && bytes < MAX_FETCH_BYTES {
            let m = self.recv_by(deadline).await?;
            if m.str(0).as_deref() != Some(sub.as_str()) {
                continue;
            }
            match m.kind.as_str() {
                "EVENT" => {
                    if let Some(e) = m.rest.get(1) {
                        bytes += e.get().len();
                        out.push(e.get().to_owned());
                    }
                }
                "EOSE" => break,
                "CLOSED" => return Err(ConnError::Refused(m.str(1).unwrap_or_default())),
                _ => {}
            }
        }
        self.send(json!(["CLOSE", sub])).await?;
        Ok(out)
    }

    /// Like [`Self::fetch`], but each stored event goes to `take` as it arrives, so what came
    /// before a timeout is kept, and the deadline is renewed by every event: a slow relay
    /// carrying large events (kind 445, up to [`MAX_MESSAGE`]) is not cut off while it
    /// progresses. Yields the number of events, at most `limit`.
    pub async fn fetch_each(
        &mut self,
        filters: &[Filter],
        limit: usize,
        mut take: impl FnMut(&str),
    ) -> Result<usize, ConnError> {
        let sub = self.sub_id();
        let mut req = vec![json!("REQ"), json!(sub)];
        req.extend(filters.iter().map(|f| json!(f)));
        self.send(Value::Array(req)).await?;
        let mut deadline = Instant::now() + 2 * WAIT;
        let mut n = 0;
        while n < limit {
            let m = self.recv_by(deadline).await?;
            if m.str(0).as_deref() != Some(sub.as_str()) {
                continue;
            }
            match m.kind.as_str() {
                "EVENT" => {
                    if let Some(e) = m.rest.get(1) {
                        take(e.get());
                        n += 1;
                        deadline = Instant::now() + 2 * WAIT;
                    }
                }
                "EOSE" => break,
                "CLOSED" => return Err(ConnError::Refused(m.str(1).unwrap_or_default())),
                _ => {}
            }
        }
        self.send(json!(["CLOSE", sub])).await?;
        Ok(n)
    }

    /// NIP-77: `(have, need)` = IDs only we hold, IDs only the relay holds. `None` if the relay
    /// refuses negentropy (`NEG-ERR`, or it does not speak NIP-77 and sends `NOTICE`).
    pub async fn reconcile(
        &mut self,
        filter: &Filter,
        items: Items,
    ) -> Result<Option<(Vec<EventId>, Vec<EventId>)>, ConnError> {
        Ok(match self.negentropy(filter, items).await? {
            Neg::Done(have, need) => Some((have, need)),
            Neg::Unsupported | Neg::Refused(_) => None,
        })
    }

    /// [`Self::reconcile`], telling a relay without NIP-77 from one refusing this request
    /// (`NEG-ERR`: too many records, busy): a caller that must not fall back to time cursors
    /// (Groups) handles them apart. At most [`MAX_NEG_IDS`] IDs come back.
    pub async fn negentropy(&mut self, filter: &Filter, items: Items) -> Result<Neg, ConnError> {
        let mut storage = NegentropyStorageVector::with_capacity(items.len());
        for (at, id) in items {
            storage
                .insert(at, Id::from_byte_array(id))
                .map_err(|e| ConnError::Protocol(e.to_string()))?;
        }
        storage
            .seal()
            .map_err(|e| ConnError::Protocol(e.to_string()))?;
        let mut neg = Negentropy::owned(storage, NEG_FRAME)
            .map_err(|e| ConnError::Protocol(e.to_string()))?;
        let first = neg
            .initiate()
            .map_err(|e| ConnError::Protocol(e.to_string()))?;
        let sub = self.sub_id();
        self.send(json!(["NEG-OPEN", sub, filter, hex(&first)]))
            .await?;
        let deadline = Instant::now() + 4 * WAIT;
        let (mut have, mut need) = (Vec::new(), Vec::new());
        let mut rounds = 0;
        loop {
            let m = self.recv_by(deadline).await?;
            match m.kind.as_str() {
                // A relay without NIP-77 answers the unknown NEG-OPEN with a NOTICE.
                "NOTICE" if rounds == 0 => return Ok(Neg::Unsupported),
                "NOTICE" => return Err(ConnError::Protocol(m.str(0).unwrap_or_default())),
                _ if m.str(0).as_deref() != Some(sub.as_str()) => continue,
                "NEG-ERR" => return Ok(Neg::Refused(m.str(1).unwrap_or_default())),
                "NEG-MSG" => {
                    rounds += 1;
                    let msg = m
                        .str(1)
                        .and_then(|h| unhex(&h))
                        .ok_or_else(|| ConnError::Protocol("NEG-MSG is not hex".into()))?;
                    let next = neg
                        .reconcile_with_ids(&msg, &mut have, &mut need)
                        .map_err(|e| ConnError::Protocol(e.to_string()))?;
                    // A hostile relay must not make us hold millions of IDs.
                    if have.len() + need.len() > MAX_NEG_IDS {
                        return Err(ConnError::Protocol("too many IDs in reconciliation".into()));
                    }
                    match next {
                        Some(next) => self.send(json!(["NEG-MSG", sub, hex(&next)])).await?,
                        None => break,
                    }
                }
                _ => {}
            }
        }
        self.send(json!(["NEG-CLOSE", sub])).await?;
        let ids = |v: Vec<Id>| {
            v.into_iter()
                .map(|i| EventId::from_byte_array(i.to_bytes()))
                .collect()
        };
        Ok(Neg::Done(ids(have), ids(need)))
    }

    /// Open a live subscription; events arrive through [`Self::next_event`].
    pub async fn subscribe(&mut self, filters: &[Filter]) -> Result<String, ConnError> {
        let sub = self.sub_id();
        let mut req = vec![json!("REQ"), json!(sub)];
        req.extend(filters.iter().map(|f| json!(f)));
        self.send(Value::Array(req)).await?;
        Ok(sub)
    }

    pub async fn unsubscribe(&mut self, sub: &str) -> Result<(), ConnError> {
        self.send(json!(["CLOSE", sub])).await
    }

    /// The next event on any live subscription, as raw JSON. Waits as long as it takes.
    pub async fn next_event(&mut self) -> Result<String, ConnError> {
        loop {
            let m = self.recv(None).await?;
            match m.kind.as_str() {
                "EVENT" => {
                    if let Some(e) = m.rest.get(1) {
                        return Ok(e.get().to_owned());
                    }
                }
                "CLOSED" => return Err(ConnError::Refused(m.str(1).unwrap_or_default())),
                _ => {}
            }
        }
    }

    pub async fn close(mut self) {
        let _ = timeout(Duration::from_secs(2), self.ws.close(None)).await;
    }
}
