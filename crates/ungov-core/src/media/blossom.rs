//! Onion-only Blossom HTTP/1.1 client over `ungov-transport` (`docs/MEDIA_DESIGN.md` §3.3, §5.2).
//!
//! Uses `hyper::client::conn::http1` over a zero-`unsafe` `TokioIo<Box<dyn AnonStream>>` wrapper:
//! zero `reqwest`, zero connection pooling, zero DNS, zero TLS. Every single HTTP request opens
//! a fresh `Oneshot` `IsolationKey`, sends `Connection: close`, refuses HTTP 3xx redirects, and
//! retires the isolation key on completion (INV-1, INV-5, INV-6, INV-7).

use std::fmt;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Bytes;
use hyper::client::conn::http1;
use hyper::http::header::{
    AUTHORIZATION, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, HeaderName, HeaderValue,
};
use hyper::http::{Method, Request, StatusCode};
use nostr::event::{EventBuilder, FinalizeUnsignedEvent, Kind, SignEvent, Tag};
use nostr::key::Keys;
use nostr::types::Timestamp;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use ungov_proto::media::{KIND_BLOSSOM_AUTH, MAX_BLOSSOM_SERVERS, is_sha256_hex};
use ungov_proto::{OnionBlobUrl, OnionHttpBase, pow};
use ungov_transport::{AnonStream, PeerAddr, Transport, TransportError};
use zeroize::Zeroizing;

use crate::sync::isolation::Isolation;

/// Connect + HTTP/1.1 handshake + response-header timeout (`docs/MEDIA_DESIGN.md` §5.2).
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(45);
/// Total request + streaming body transfer timeout (`docs/MEDIA_DESIGN.md` §5.2).
pub const TOTAL_TIMEOUT: Duration = Duration::from_secs(120);
/// Default proactive NIP-13 PoW mined on BUD-11 upload tokens.
pub const DEFAULT_UPLOAD_POW_BITS: u8 = 16;
/// Hard client ceiling on server-demanded `X-Required-PoW` bits.
pub const MAX_CLIENT_POW_BITS: u8 = 24;
/// Maximum JSON Blob Descriptor response body size accepted from `PUT /upload`.
const MAX_DESCRIPTOR_BYTES: usize = 64 * 1024;
/// BUD-11 `expiration`, seconds ahead of the client clock: drawn uniformly per token from this
/// range, so a token does not carry the device's exact clock, and long enough to outlast a
/// 24-bit mine. Servers (ours: `ungov_blob::auth`) accept up to 600 s ahead.
const AUTH_LIFETIME_SECS: std::ops::RangeInclusive<u64> = 240..=420;
/// BUD-11 `created_at`, seconds behind the client clock (clock skew, and the same unlinkability
/// reason), drawn uniformly per token. Servers accept up to 600 s behind.
const AUTH_BACKDATE_SECS: std::ops::RangeInclusive<u64> = 5..=60;

/// Uniform draw from `range` (span far below `u64::MAX`, so the modulo bias is negligible).
fn random_in(range: &std::ops::RangeInclusive<u64>) -> Result<u64, BlossomError> {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).map_err(|_| BlossomError::Random)?;
    let span = range.end() - range.start() + 1;
    Ok(range.start() + u64::from_le_bytes(b) % span)
}

static X_SHA_256: HeaderName = HeaderName::from_static("x-sha-256");
static X_REQUIRED_POW: HeaderName = HeaderName::from_static("x-required-pow");

/// How BUD-11 upload/delete authorization is signed for a configured Blossom server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BlossomAuthMode {
    /// Fresh random one-time keypair per `(blob, server)` (default, INV-6, INV-7).
    #[default]
    Ephemeral,
    /// Explicit per-server opt-in for pubkey-allowlisted Blossom servers.
    Identity,
}

impl BlossomAuthMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ephemeral => "ephemeral",
            Self::Identity => "identity",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ephemeral" => Some(Self::Ephemeral),
            "identity" => Some(Self::Identity),
            _ => None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum BlossomError {
    #[error("transport error: {0}")]
    Transport(#[from] TransportError),
    #[error("request timed out")]
    Timeout,
    #[error("HTTP protocol error: {0}")]
    Http(String),
    #[error("redirect refused (HTTP {0})")]
    RedirectRefused(u16),
    #[error("server returned HTTP {0}")]
    HttpStatus(u16),
    #[error("server demanded {0} bits of PoW, exceeding client ceiling ({MAX_CLIENT_POW_BITS})")]
    PowTooHigh(u8),
    #[error("response exceeded maximum allowed size ({max} bytes)")]
    TooLarge { max: usize },
    #[error("downloaded blob SHA-256 did not match expected hash")]
    HashMismatch,
    #[error("invalid blob descriptor: {0}")]
    BadDescriptor(&'static str),
    #[error("invalid parameter: {0}")]
    Invalid(&'static str),
    #[error("failed to sign authorization token")]
    AuthSign,
    #[error("no system randomness")]
    Random,
    #[error("all Blossom server uploads failed")]
    AllUploadsFailed,
}

/// Verified BUD-02 Blob Descriptor returned by `PUT /upload`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobDescriptor {
    pub url: OnionBlobUrl,
    pub sha256: String,
    pub size: u64,
    pub mime: String,
    pub uploaded: u64,
}

/// Metadata returned by `HEAD /<sha256>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadInfo {
    pub content_length: Option<u64>,
    pub content_type: Option<String>,
}

/// Outcome of one server upload inside [`upload_to_servers`].
pub struct ServerUploadSuccess {
    pub server: OnionHttpBase,
    pub auth_mode: BlossomAuthMode,
    pub descriptor: BlobDescriptor,
    /// Raw 32-byte ephemeral secret key for later `DELETE /<sha256>` (only for `Ephemeral`).
    pub delete_key: Option<Zeroizing<[u8; 32]>>,
}

impl fmt::Debug for ServerUploadSuccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerUploadSuccess")
            .field("server", &self.server)
            .field("auth_mode", &self.auth_mode)
            .field("descriptor", &self.descriptor)
            .field("has_delete_key", &self.delete_key.is_some())
            .finish()
    }
}

/// Multi-server upload summary.
#[derive(Debug)]
pub struct MultiUploadOutcome {
    pub succeeded: Vec<ServerUploadSuccess>,
    pub failed: Vec<(OnionHttpBase, String)>,
}

/// Thin zero-`unsafe` adapter bridging `tokio::io::{AsyncRead, AsyncWrite}` to `hyper::rt`.
struct TokioIo<S> {
    inner: S,
}

impl<S: AsyncRead + Unpin> hyper::rt::Read for TokioIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
        let mut tmp = [0u8; 8192];
        let cap = buf.remaining().min(tmp.len());
        let mut rb = ReadBuf::new(&mut tmp[..cap]);
        match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
            Poll::Ready(Ok(())) => {
                buf.put_slice(rb.filled());
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<S: AsyncWrite + Unpin> hyper::rt::Write for TokioIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn parse_content_length(headers: &hyper::HeaderMap) -> Option<u64> {
    headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
}

fn parse_required_pow(headers: &hyper::HeaderMap) -> Option<u8> {
    parse_required_pow_value(headers.get(&X_REQUIRED_POW)?.to_str().ok()?)
}

/// Parse an `X-Required-PoW` header value: ASCII digits only, fitting in `u8`.
pub fn parse_required_pow_value(raw: &str) -> Option<u8> {
    let raw = raw.trim();
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u8>().ok()
}

fn tag(parts: &[&str]) -> Tag {
    Tag::parse(parts.iter().copied()).expect("valid BUD-11 tag")
}

/// Build and sign a BUD-11 (`kind:24242`) `Authorization: Nostr <base64url>` header value.
/// PoW mining (`pow_bits > 0`) runs off-lock on `spawn_blocking`.
pub async fn build_auth_header(
    verb: &'static str,
    server: &OnionHttpBase,
    sha256_hex: &str,
    signer: &Keys,
    pow_bits: u8,
) -> Result<String, BlossomError> {
    if !is_sha256_hex(sha256_hex) {
        return Err(BlossomError::Invalid("sha256 must be 64 lowercase hex"));
    }
    let content = match verb {
        "upload" => "Upload blob",
        "delete" => "Delete blob",
        "get" => "Get blob",
        _ => return Err(BlossomError::Invalid("unsupported BUD-11 verb")),
    };
    let now = now_secs();
    let created = now.saturating_sub(random_in(&AUTH_BACKDATE_SECS)?);
    let expiration = now
        .saturating_add(random_in(&AUTH_LIFETIME_SECS)?)
        .to_string();
    let server_host = server.addr().to_string();
    let hash = sha256_hex.to_owned();
    let keys = signer.clone();
    let bits = pow_bits.min(MAX_CLIENT_POW_BITS);

    let event = tokio::task::spawn_blocking(move || {
        let unsigned = EventBuilder::new(Kind::Custom(KIND_BLOSSOM_AUTH), content)
            .tags([
                tag(&["t", verb]),
                tag(&["expiration", &expiration]),
                tag(&["server", &server_host]),
                tag(&["x", &hash]),
            ])
            .custom_created_at(Timestamp::from_secs(created))
            .finalize_unsigned(keys.public_key());
        let mined = if bits > 0 {
            pow::mine(unsigned, bits)
        } else {
            unsigned
        };
        keys.sign_event(mined)
    })
    .await
    .map_err(|_| BlossomError::AuthSign)?
    .map_err(|_| BlossomError::AuthSign)?;

    let encoded = URL_SAFE_NO_PAD.encode(event.as_json().as_bytes());
    Ok(format!("Nostr {encoded}"))
}

struct OneshotGuard {
    transport: Arc<dyn Transport>,
    iso: ungov_transport::IsolationKey,
    driver: Option<tokio::task::JoinHandle<()>>,
    finished: bool,
}

impl OneshotGuard {
    fn new(transport: Arc<dyn Transport>) -> Result<Self, BlossomError> {
        let iso = Isolation::oneshot().map_err(|_| BlossomError::Random)?;
        Ok(Self {
            transport,
            iso,
            driver: None,
            finished: false,
        })
    }

    async fn finish(mut self) {
        self.finished = true;
        if let Some(mut driver) = self.driver.take() {
            driver.abort();
            let _ = (&mut driver).await;
        }
        self.transport.retire(&self.iso).await;
    }
}

impl Drop for OneshotGuard {
    fn drop(&mut self) {
        if !self.finished {
            if let Some(driver) = self.driver.take() {
                driver.abort();
            }
            let t = self.transport.clone();
            let iso = self.iso.clone();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    t.retire(&iso).await;
                });
            }
        }
    }
}

/// Open a fresh `Oneshot` HTTP/1.1 connection (`connect + handshake` under `HEADER_TIMEOUT`).
/// `OneshotGuard` owns the `IsolationKey` and driver handle before `connect` starts so every
/// error, timeout, or task cancellation aborts the connection and retires the circuit (INV-6/7).
async fn open_oneshot<B>(
    transport: &Arc<dyn Transport>,
    base: &OnionHttpBase,
) -> Result<(http1::SendRequest<B>, OneshotGuard), BlossomError>
where
    B: hyper::body::Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let mut guard = OneshotGuard::new(transport.clone())?;
    let addr = PeerAddr::OnionV3(*base.addr());
    let port = base.port();

    let res = tokio::time::timeout(HEADER_TIMEOUT, async {
        let stream: Box<dyn AnonStream> = transport.connect(&addr, port, &guard.iso).await?;
        let (sender, conn) = http1::handshake(TokioIo { inner: stream })
            .await
            .map_err(|e| BlossomError::Http(e.to_string()))?;
        Ok::<_, BlossomError>((sender, conn))
    })
    .await;

    match res {
        Ok(Ok((sender, conn))) => {
            guard.driver = Some(tokio::spawn(async move {
                let _ = conn.await;
            }));
            Ok((sender, guard))
        }
        Ok(Err(e)) => {
            guard.finish().await;
            Err(e)
        }
        Err(_) => {
            guard.finish().await;
            Err(BlossomError::Timeout)
        }
    }
}

/// Download a blob from a validated [`OnionBlobUrl`] over a fresh `Oneshot` circuit, streaming
/// under `max_bytes` and verifying SHA-256 before returning bytes (INV-1, INV-5, INV-6).
pub async fn get_blob(
    transport: &Arc<dyn Transport>,
    url: &OnionBlobUrl,
    expected_sha256: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, BlossomError> {
    if !is_sha256_hex(expected_sha256) {
        return Err(BlossomError::Invalid("expected sha256 must be 64 hex"));
    }
    if max_bytes == 0 {
        return Err(BlossomError::TooLarge { max: 0 });
    }
    let base = url.base();
    let req = Request::builder()
        .method(Method::GET)
        .uri(url.path())
        .header(HOST, base.host_header())
        .header(CONNECTION, "close")
        .body(Empty::<Bytes>::new())
        .map_err(|e| BlossomError::Http(e.to_string()))?;

    let deadline = tokio::time::Instant::now() + TOTAL_TIMEOUT;
    let (mut sender, guard) = open_oneshot(transport, &base).await?;
    let result = tokio::time::timeout_at(deadline, async move {
        let resp = tokio::time::timeout(HEADER_TIMEOUT, sender.send_request(req))
            .await
            .map_err(|_| BlossomError::Timeout)?
            .map_err(|e| BlossomError::Http(e.to_string()))?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(BlossomError::RedirectRefused(status.as_u16()));
        }
        if status != StatusCode::OK {
            return Err(BlossomError::HttpStatus(status.as_u16()));
        }
        if let Some(cl) = parse_content_length(resp.headers())
            && cl > max_bytes as u64
        {
            return Err(BlossomError::TooLarge { max: max_bytes });
        }

        let mut body = resp.into_body();
        let mut out = Vec::new();
        let mut hasher = Sha256::new();
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|e| BlossomError::Http(e.to_string()))?;
            if let Ok(data) = frame.into_data() {
                if out.len().saturating_add(data.len()) > max_bytes {
                    return Err(BlossomError::TooLarge { max: max_bytes });
                }
                hasher.update(&data);
                out.extend_from_slice(&data);
            }
        }
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        if hex != expected_sha256 {
            return Err(BlossomError::HashMismatch);
        }
        Ok(out)
    })
    .await;

    guard.finish().await;
    match result {
        Ok(r) => r,
        Err(_) => Err(BlossomError::Timeout),
    }
}

/// Issue a minimal `HEAD` request for a validated [`OnionBlobUrl`] over a fresh `Oneshot` circuit.
pub async fn head_blob(
    transport: &Arc<dyn Transport>,
    url: &OnionBlobUrl,
) -> Result<HeadInfo, BlossomError> {
    let base = url.base();
    let req = Request::builder()
        .method(Method::HEAD)
        .uri(url.path())
        .header(HOST, base.host_header())
        .header(CONNECTION, "close")
        .body(Empty::<Bytes>::new())
        .map_err(|e| BlossomError::Http(e.to_string()))?;

    let (mut sender, guard) = open_oneshot(transport, &base).await?;
    let res = match tokio::time::timeout(HEADER_TIMEOUT, sender.send_request(req)).await {
        Err(_) => Err(BlossomError::Timeout),
        Ok(Err(e)) => Err(BlossomError::Http(e.to_string())),
        Ok(Ok(resp)) => {
            let status = resp.status();
            if status.is_redirection() {
                Err(BlossomError::RedirectRefused(status.as_u16()))
            } else if status != StatusCode::OK {
                Err(BlossomError::HttpStatus(status.as_u16()))
            } else {
                let content_length = parse_content_length(resp.headers());
                let content_type = resp
                    .headers()
                    .get(CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                Ok(HeadInfo {
                    content_length,
                    content_type,
                })
            }
        }
    };
    guard.finish().await;
    res
}

#[derive(Deserialize)]
struct RawDescriptor {
    url: String,
    sha256: String,
    size: u64,
    #[serde(rename = "type")]
    mime: String,
    uploaded: u64,
}

/// Parse and strictly validate a BUD-02 Blob Descriptor (the `PUT /upload` response body) for
/// a blob `sha256_hex` uploaded to `server` (INV-1, INV-5, INV-6, INV-7).
pub fn parse_upload_descriptor(
    buf: &[u8],
    server: &OnionHttpBase,
    sha256_hex: &str,
) -> Result<BlobDescriptor, BlossomError> {
    if buf.len() > MAX_DESCRIPTOR_BYTES {
        return Err(BlossomError::BadDescriptor("descriptor too large"));
    }
    let raw: RawDescriptor =
        serde_json::from_slice(buf).map_err(|_| BlossomError::BadDescriptor("malformed JSON"))?;
    if raw.sha256 != sha256_hex {
        return Err(BlossomError::BadDescriptor("descriptor sha256 mismatch"));
    }
    let url: OnionBlobUrl = raw
        .url
        .parse()
        .map_err(|_| BlossomError::BadDescriptor("descriptor url is not an onion blob URL"))?;
    // Strict descriptor validation (INV-1, INV-5, INV-6, INV-7): prevent a malicious server
    // from injecting a mismatched port, hashless URL, or server-chosen tracking path prefix.
    if url.base() != *server {
        return Err(BlossomError::BadDescriptor(
            "descriptor url host or port does not match upload server",
        ));
    }
    if url.path().trim_start_matches('/').contains('/') {
        return Err(BlossomError::BadDescriptor(
            "descriptor url must be a root /<sha256>[.<ext>] path",
        ));
    }
    if url.extracted_sha256() != Some(sha256_hex) {
        return Err(BlossomError::BadDescriptor(
            "descriptor url path must contain matching sha256",
        ));
    }
    Ok(BlobDescriptor {
        url,
        sha256: raw.sha256,
        size: raw.size,
        mime: raw.mime,
        uploaded: raw.uploaded,
    })
}

async fn upload_once(
    transport: &Arc<dyn Transport>,
    server: &OnionHttpBase,
    bytes: &[u8],
    sha256_hex: &str,
    mime: &str,
    signer: &Keys,
    pow_bits: u8,
) -> Result<Result<BlobDescriptor, u8>, BlossomError> {
    let auth = build_auth_header("upload", server, sha256_hex, signer, pow_bits).await?;
    let auth_val = HeaderValue::from_str(&auth).map_err(|_| BlossomError::AuthSign)?;
    let body = Full::new(Bytes::copy_from_slice(bytes));
    let req = Request::builder()
        .method(Method::PUT)
        .uri("/upload")
        .header(HOST, server.host_header())
        .header(CONTENT_TYPE, mime)
        .header(CONTENT_LENGTH, bytes.len())
        .header(&X_SHA_256, sha256_hex)
        .header(AUTHORIZATION, auth_val)
        .header(CONNECTION, "close")
        .body(body)
        .map_err(|e| BlossomError::Http(e.to_string()))?;

    let deadline = tokio::time::Instant::now() + TOTAL_TIMEOUT;
    let (mut sender, guard) = open_oneshot(transport, server).await?;
    let result = tokio::time::timeout_at(deadline, async move {
        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| BlossomError::Http(e.to_string()))?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(BlossomError::RedirectRefused(status.as_u16()));
        }
        if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN)
            && let Some(required) = parse_required_pow(resp.headers())
        {
            return Ok(Err(required));
        }
        if !matches!(status, StatusCode::OK | StatusCode::CREATED) {
            return Err(BlossomError::HttpStatus(status.as_u16()));
        }
        if let Some(cl) = parse_content_length(resp.headers())
            && cl > MAX_DESCRIPTOR_BYTES as u64
        {
            return Err(BlossomError::BadDescriptor("descriptor too large"));
        }
        let mut body = resp.into_body();
        let mut buf = Vec::new();
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|e| BlossomError::Http(e.to_string()))?;
            if let Ok(data) = frame.into_data() {
                if buf.len().saturating_add(data.len()) > MAX_DESCRIPTOR_BYTES {
                    return Err(BlossomError::BadDescriptor("descriptor too large"));
                }
                buf.extend_from_slice(&data);
            }
        }
        parse_upload_descriptor(&buf, server, sha256_hex).map(Ok)
    })
    .await;

    guard.finish().await;
    match result {
        Ok(r) => r,
        Err(_) => Err(BlossomError::Timeout),
    }
}

/// Upload `bytes` to a single onion Blossom server (`PUT /upload`) over a fresh `Oneshot` circuit.
/// Proactively mines `default_pow_bits` (capped at 24) and allows at most 1 retry if the server
/// demands higher PoW via `X-Required-PoW` up to `MAX_CLIENT_POW_BITS` (24).
pub async fn upload_blob(
    transport: &Arc<dyn Transport>,
    server: &OnionHttpBase,
    bytes: &[u8],
    sha256_hex: &str,
    mime: &str,
    signer: &Keys,
    default_pow_bits: u8,
) -> Result<BlobDescriptor, BlossomError> {
    if !is_sha256_hex(sha256_hex) {
        return Err(BlossomError::Invalid("sha256 must be 64 lowercase hex"));
    }
    let initial_bits = default_pow_bits.min(MAX_CLIENT_POW_BITS);
    match upload_once(
        transport,
        server,
        bytes,
        sha256_hex,
        mime,
        signer,
        initial_bits,
    )
    .await?
    {
        Ok(desc) => Ok(desc),
        Err(required) => {
            if required > MAX_CLIENT_POW_BITS {
                return Err(BlossomError::PowTooHigh(required));
            }
            if required <= initial_bits {
                return Err(BlossomError::HttpStatus(403));
            }
            match upload_once(transport, server, bytes, sha256_hex, mime, signer, required).await? {
                Ok(desc) => Ok(desc),
                Err(_) => Err(BlossomError::HttpStatus(403)),
            }
        }
    }
}

/// Upload `bytes` to up to [`MAX_BLOSSOM_SERVERS`] onion Blossom servers.
/// Under `BlossomAuthMode::Ephemeral` (default), generates a distinct fresh one-time keypair per
/// `(blob, server)` (INV-6, INV-7). Succeeds if at least 1 server accepts the blob.
pub async fn upload_to_servers(
    transport: &Arc<dyn Transport>,
    servers: &[(OnionHttpBase, BlossomAuthMode)],
    bytes: &[u8],
    sha256_hex: &str,
    mime: &str,
    identity_keys: Option<&Keys>,
    default_pow_bits: u8,
) -> Result<MultiUploadOutcome, BlossomError> {
    if servers.is_empty() {
        return Err(BlossomError::Invalid("no Blossom servers configured"));
    }
    let mut succeeded = Vec::new();
    let mut failed = Vec::new();
    for (server, auth_mode) in servers.iter().take(MAX_BLOSSOM_SERVERS) {
        let (signer, delete_key) = match auth_mode {
            BlossomAuthMode::Ephemeral => {
                let k = Keys::generate();
                let raw = Zeroizing::new(k.secret_key().to_secret_bytes());
                (k, Some(raw))
            }
            BlossomAuthMode::Identity => {
                let Some(id_keys) = identity_keys else {
                    failed.push((server.clone(), "missing identity key".to_owned()));
                    continue;
                };
                (id_keys.clone(), None)
            }
        };
        match upload_blob(
            transport,
            server,
            bytes,
            sha256_hex,
            mime,
            &signer,
            default_pow_bits,
        )
        .await
        {
            Ok(descriptor) => succeeded.push(ServerUploadSuccess {
                server: server.clone(),
                auth_mode: *auth_mode,
                descriptor,
                delete_key,
            }),
            Err(e) => failed.push((server.clone(), e.to_string())),
        }
    }
    if succeeded.is_empty() {
        return Err(BlossomError::AllUploadsFailed);
    }
    Ok(MultiUploadOutcome { succeeded, failed })
}

/// Delete a blob on a single onion Blossom server (`DELETE /<sha256>`) over a fresh `Oneshot`
/// circuit using a signed BUD-11 `t="delete"` token. Returns `Ok(true)` on `200`/`204` and
/// `Ok(false)` on `404` (already deleted).
pub async fn delete_blob(
    transport: &Arc<dyn Transport>,
    server: &OnionHttpBase,
    sha256_hex: &str,
    signer: &Keys,
) -> Result<bool, BlossomError> {
    if !is_sha256_hex(sha256_hex) {
        return Err(BlossomError::Invalid("sha256 must be 64 lowercase hex"));
    }
    let auth = build_auth_header("delete", server, sha256_hex, signer, 0).await?;
    let auth_val = HeaderValue::from_str(&auth).map_err(|_| BlossomError::AuthSign)?;
    let req = Request::builder()
        .method(Method::DELETE)
        .uri(format!("/{sha256_hex}"))
        .header(HOST, server.host_header())
        .header(AUTHORIZATION, auth_val)
        .header(CONNECTION, "close")
        .body(Empty::<Bytes>::new())
        .map_err(|e| BlossomError::Http(e.to_string()))?;

    let (mut sender, guard) = open_oneshot(transport, server).await?;
    let res = match tokio::time::timeout(HEADER_TIMEOUT, sender.send_request(req)).await {
        Err(_) => Err(BlossomError::Timeout),
        Ok(Err(e)) => Err(BlossomError::Http(e.to_string())),
        Ok(Ok(resp)) => {
            let status = resp.status();
            if status.is_redirection() {
                Err(BlossomError::RedirectRefused(status.as_u16()))
            } else if matches!(status, StatusCode::OK | StatusCode::NO_CONTENT) {
                Ok(true)
            } else if status == StatusCode::NOT_FOUND {
                Ok(false)
            } else {
                Err(BlossomError::HttpStatus(status.as_u16()))
            }
        }
    };
    guard.finish().await;
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use ungov_proto::OnionV3Addr;

    const H: &str = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";

    fn server(port: u16) -> OnionHttpBase {
        OnionHttpBase::from_parts(OnionV3Addr::from_public_key([42; 32]), port).unwrap()
    }

    fn descriptor(url: &str, sha: &str) -> Vec<u8> {
        format!(r#"{{"url":"{url}","sha256":"{sha}","size":5,"type":"image/png","uploaded":1}}"#)
            .into_bytes()
    }

    #[test]
    fn upload_descriptor_is_strictly_validated() {
        let srv = server(80);
        let host = srv.host_header();
        let ok =
            parse_upload_descriptor(&descriptor(&format!("http://{host}/{H}.png"), H), &srv, H)
                .unwrap();
        assert_eq!(ok.sha256, H);
        assert_eq!(ok.url.extracted_sha256(), Some(H));

        let other = H.replacen('2', "3", 1);
        let bad = [
            descriptor(&format!("http://{host}/{H}.png"), &other),
            descriptor(&format!("http://{host}:8080/{H}.png"), H),
            descriptor(&format!("http://{host}/track/{H}.png"), H),
            descriptor(&format!("http://{host}/{other}.png"), H),
            descriptor(&format!("https://{host}/{H}.png"), H),
            descriptor(&format!("http://example.com/{H}.png"), H),
            b"not json".to_vec(),
            vec![b' '; MAX_DESCRIPTOR_BYTES + 1],
        ];
        for b in bad {
            assert!(matches!(
                parse_upload_descriptor(&b, &srv, H),
                Err(BlossomError::BadDescriptor(_))
            ));
        }
    }

    #[test]
    fn auth_times_are_drawn_from_their_ranges() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..200 {
            let b = random_in(&AUTH_BACKDATE_SECS).unwrap();
            let l = random_in(&AUTH_LIFETIME_SECS).unwrap();
            assert!(AUTH_BACKDATE_SECS.contains(&b) && AUTH_LIFETIME_SECS.contains(&l));
            seen.insert(b);
        }
        assert!(seen.len() > 10, "backdate is not random");
        // Inside the server's windows (`ungov_blob::auth`): 600 s behind, 600 s ahead.
        assert!(*AUTH_BACKDATE_SECS.end() < 600 && *AUTH_LIFETIME_SECS.end() < 600);
    }

    #[test]
    fn required_pow_header_is_digits_only() {
        assert_eq!(parse_required_pow_value(" 20 "), Some(20));
        assert_eq!(parse_required_pow_value("255"), Some(255));
        for v in ["", "256", "+5", "-1", "1e2", "0x10", "２０"] {
            assert_eq!(parse_required_pow_value(v), None, "{v:?}");
        }
    }
}
