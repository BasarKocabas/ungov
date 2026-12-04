//! HTTP/1.1 Blossom endpoint handler (`docs/MEDIA_DESIGN.md` §4.2, BUD-01/02/06/11/12).
//!
//! Uses `hyper`'s low-level HTTP/1.1 stream server over an already-accepted Unix/transport stream
//! (zero socket or DNS calls). Enforces fail-fast pre-body validation on `PUT /upload`.

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use futures_util::stream;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full, StreamBody};
use hyper::body::{Bytes, Frame, Incoming};
use hyper::http::header::{
    ACCEPT_RANGES, ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS,
    ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_EXPOSE_HEADERS, ALLOW, AUTHORIZATION,
    CACHE_CONTROL, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, HeaderName, HeaderValue, RANGE,
};
use hyper::http::{Method, Request, Response, StatusCode};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::fs::OpenOptions;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use ungov_proto::media::{ext_for_mime, is_sha256_hex};

use crate::auth::{AuthError, AuthPolicy, Verb, verify_header};
use crate::server::{BlobServer, ByteWindow};
use crate::store::{DeleteOutcome, InsertOutcome, StoreError, TempFileGuard, now_secs};

const MAX_HEADER_BUF: usize = 16 * 1024;
const STREAM_CHUNK: usize = 64 * 1024;

static X_REASON: HeaderName = HeaderName::from_static("x-reason");
static X_REQUIRED_POW: HeaderName = HeaderName::from_static("x-required-pow");
static X_SHA_256: HeaderName = HeaderName::from_static("x-sha-256");
static X_CONTENT_LENGTH: HeaderName = HeaderName::from_static("x-content-length");
static X_CONTENT_TYPE: HeaderName = HeaderName::from_static("x-content-type");
static X_CONTENT_TYPE_OPTIONS: HeaderName = HeaderName::from_static("x-content-type-options");
static SUNSET: HeaderName = HeaderName::from_static("sunset");

type RespBody = BoxBody<Bytes, std::io::Error>;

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

/// Thin zero-`unsafe` `hyper::rt::Timer` backed by `tokio::time::Sleep`.
#[derive(Clone, Copy, Debug)]
struct TokioTimer;

struct TokioSleep(Pin<Box<tokio::time::Sleep>>);

impl std::future::Future for TokioSleep {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        self.0.as_mut().poll(cx)
    }
}

impl hyper::rt::Sleep for TokioSleep {}

impl hyper::rt::Timer for TokioTimer {
    fn sleep(&self, duration: Duration) -> Pin<Box<dyn hyper::rt::Sleep>> {
        Box::pin(TokioSleep(Box::pin(tokio::time::sleep(duration))))
    }

    fn sleep_until(&self, deadline: Instant) -> Pin<Box<dyn hyper::rt::Sleep>> {
        Box::pin(TokioSleep(Box::pin(tokio::time::sleep_until(
            tokio::time::Instant::from_std(deadline),
        ))))
    }

    fn reset(&self, sleep: &mut Pin<Box<dyn hyper::rt::Sleep>>, new_deadline: Instant) {
        *sleep = self.sleep_until(new_deadline);
    }
}

struct ConnGuard {
    server: Arc<BlobServer>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.server
            .stats
            .connections
            .fetch_sub(1, Ordering::Relaxed);
    }
}

struct ConnLimits {
    upload_bytes: Mutex<ByteWindow>,
    download_bytes: Mutex<ByteWindow>,
}

/// Serve HTTP/1.1 Blossom requests over `stream` until the peer disconnects or times out.
pub async fn serve<S>(server: Arc<BlobServer>, stream: S)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Some(permit) = server.try_acquire_conn() else {
        tracing::warn!("blob connection limit reached");
        return;
    };
    server.stats.connections.fetch_add(1, Ordering::Relaxed);
    let _guard = ConnGuard {
        server: server.clone(),
        _permit: permit,
    };

    let cfg = server.config();
    let conn_limits = Arc::new(ConnLimits {
        upload_bytes: Mutex::new(ByteWindow::default()),
        download_bytes: Mutex::new(ByteWindow::default()),
    });

    let srv = server.clone();
    let svc = service_fn(move |req: Request<Incoming>| {
        let srv = srv.clone();
        let lim = conn_limits.clone();
        async move { Ok::<_, Infallible>(handle(srv, lim, req).await) }
    });

    // Disable keep-alive (Oneshot clients send `Connection: close`) and cap total connection
    // lifetime so a slow GET reader or stalled client cannot pin a connection slot indefinitely.
    let conn_timeout = Duration::from_secs(
        cfg.limits
            .header_timeout_secs
            .max(1)
            .saturating_add(cfg.limits.transfer_timeout_secs.max(1)),
    );
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer)
        .max_buf_size(MAX_HEADER_BUF)
        .header_read_timeout(Duration::from_secs(cfg.limits.header_timeout_secs.max(1)))
        .keep_alive(false)
        // A client may shut down its write side after the request (RFC 9112 §9.6); still answer
        // it. EOF inside a request is still an error, and `conn_timeout` bounds the connection.
        .half_close(true);
    let _ = tokio::time::timeout(
        conn_timeout,
        builder.serve_connection(TokioIo { inner: stream }, svc),
    )
    .await;
}

#[derive(Debug, PartialEq, Eq)]
enum Route {
    Upload,
    Blob(String),
    Unknown,
}

fn route(path: &str) -> Route {
    if path == "/upload" {
        return Route::Upload;
    }
    let Some(rest) = path.strip_prefix('/') else {
        return Route::Unknown;
    };
    if rest.is_empty() || rest.contains('/') {
        return Route::Unknown;
    }
    let stem = match rest.split_once('.') {
        None => rest,
        Some((stem, ext))
            if !ext.is_empty()
                && ext.len() <= 10
                && ext
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) =>
        {
            stem
        }
        Some(_) => return Route::Unknown,
    };
    if is_sha256_hex(stem) {
        Route::Blob(stem.to_owned())
    } else {
        Route::Unknown
    }
}

async fn handle(
    server: Arc<BlobServer>,
    conn_limits: Arc<ConnLimits>,
    req: Request<Incoming>,
) -> Response<RespBody> {
    let path = req.uri().path().to_owned();
    let r = route(&path);
    // None of the enabled BUD-01/02/06/12 endpoints accept query strings (`/list` is disabled).
    if r != Route::Unknown && req.uri().query().is_some() {
        return empty_error(StatusCode::BAD_REQUEST, "query strings are not accepted");
    }
    match (req.method().clone(), r) {
        (Method::OPTIONS, Route::Upload) => options_response("HEAD, PUT, OPTIONS"),
        (Method::OPTIONS, Route::Blob(_)) => options_response("GET, HEAD, DELETE, OPTIONS"),
        (Method::HEAD, Route::Upload) => handle_head_upload(&server, &conn_limits, &req).await,
        (Method::PUT, Route::Upload) => handle_put_upload(&server, &conn_limits, req).await,
        (Method::GET, Route::Blob(sha)) => {
            handle_get_or_head(&server, &conn_limits, &req, sha, false).await
        }
        (Method::HEAD, Route::Blob(sha)) => {
            handle_get_or_head(&server, &conn_limits, &req, sha, true).await
        }
        (Method::DELETE, Route::Blob(sha)) => handle_delete(&server, &req, sha).await,
        (_, Route::Upload) => method_not_allowed("HEAD, PUT, OPTIONS"),
        (_, Route::Blob(_)) => method_not_allowed("GET, HEAD, DELETE, OPTIONS"),
        (_, Route::Unknown) => empty_error(StatusCode::NOT_FOUND, "not found"),
    }
}

fn base_builder(status: StatusCode) -> hyper::http::response::Builder {
    Response::builder()
        .status(status)
        .header(ACCESS_CONTROL_ALLOW_ORIGIN, "*")
        .header(&X_CONTENT_TYPE_OPTIONS, "nosniff")
}

fn empty_body() -> RespBody {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed()
}

fn full_body(bytes: impl Into<Bytes>) -> RespBody {
    Full::new(bytes.into())
        .map_err(|never| match never {})
        .boxed()
}

fn options_response(allow: &'static str) -> Response<RespBody> {
    base_builder(StatusCode::NO_CONTENT)
        .header(ALLOW, allow)
        .header(ACCESS_CONTROL_ALLOW_METHODS, allow)
        .header(ACCESS_CONTROL_ALLOW_HEADERS, "Authorization, *")
        .header(ACCESS_CONTROL_EXPOSE_HEADERS, "Allow")
        .body(empty_body())
        .expect("valid response")
}

fn method_not_allowed(allow: &'static str) -> Response<RespBody> {
    base_builder(StatusCode::METHOD_NOT_ALLOWED)
        .header(ALLOW, allow)
        .header(&X_REASON, "method not allowed")
        .body(empty_body())
        .expect("valid response")
}

fn empty_error(status: StatusCode, reason: &str) -> Response<RespBody> {
    let mut b = base_builder(status);
    if let Ok(v) = HeaderValue::from_str(reason) {
        b = b.header(&X_REASON, v);
    }
    b.body(empty_body()).expect("valid response")
}

fn auth_error_response(err: AuthError) -> Response<RespBody> {
    let status = match &err {
        AuthError::Missing
        | AuthError::TooLarge
        | AuthError::Malformed(_)
        | AuthError::InvalidSignature
        | AuthError::WrongKind
        | AuthError::TimeWindow(_)
        | AuthError::WrongVerb
        | AuthError::ServerMismatch
        | AuthError::HashRequirement(_) => StatusCode::UNAUTHORIZED,
        AuthError::InsufficientPow { .. } => StatusCode::FORBIDDEN,
    };
    let mut b = base_builder(status);
    if let Ok(v) = HeaderValue::from_str(&err.reason()) {
        b = b.header(&X_REASON, v);
    }
    if let AuthError::InsufficientPow { required } = err
        && let Ok(v) = HeaderValue::from_str(&required.to_string())
    {
        b = b.header(&X_REQUIRED_POW, v);
    }
    b.body(empty_body()).expect("valid response")
}

/// Extract a single valid ASCII header value; returns `Err(())` if the header is duplicated
/// or contains non-ASCII bytes (mapped to `400 Bad Request`, INV-5).
fn single_ascii_header<'a>(
    req: &'a Request<Incoming>,
    name: &HeaderName,
) -> Result<Option<&'a str>, ()> {
    let mut vals = req.headers().get_all(name).iter();
    let Some(first) = vals.next() else {
        return Ok(None);
    };
    if vals.next().is_some() {
        return Err(());
    }
    first.to_str().map(Some).map_err(|_| ())
}

async fn handle_head_upload(
    server: &Arc<BlobServer>,
    conn_limits: &ConnLimits,
    req: &Request<Incoming>,
) -> Response<RespBody> {
    let cfg = server.config();
    let Some(onion) = cfg.server.onion_addr() else {
        return empty_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "server onion not configured",
        );
    };

    let x_sha = match single_ascii_header(req, &X_SHA_256) {
        Ok(Some(h)) if is_sha256_hex(h) => h,
        _ => return empty_error(StatusCode::BAD_REQUEST, "valid X-SHA-256 header required"),
    };
    let content_len: u64 = match single_ascii_header(req, &X_CONTENT_LENGTH) {
        Ok(None) => {
            return empty_error(
                StatusCode::LENGTH_REQUIRED,
                "X-Content-Length header is required",
            );
        }
        Ok(Some(s)) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
            match s.parse::<u64>() {
                Ok(n) if n > 0 => n,
                _ => {
                    return empty_error(StatusCode::BAD_REQUEST, "invalid X-Content-Length");
                }
            }
        }
        _ => return empty_error(StatusCode::BAD_REQUEST, "invalid X-Content-Length"),
    };
    let mime = match single_ascii_header(req, &X_CONTENT_TYPE) {
        Ok(Some(m)) => m,
        Ok(None) => "application/octet-stream",
        Err(()) => return empty_error(StatusCode::BAD_REQUEST, "invalid X-Content-Type"),
    };

    if cfg.limits.require_upload_auth {
        let auth_hdr = match single_ascii_header(req, &AUTHORIZATION) {
            Ok(v) => v,
            Err(()) => return empty_error(StatusCode::BAD_REQUEST, "invalid Authorization header"),
        };
        let now = now_secs();
        let pol = AuthPolicy {
            server_onion: &onion,
            verb: Verb::Upload,
            expected_hash: Some(x_sha),
            upload_min_pow: cfg.pow.upload_min_bits,
            max_header_bytes: cfg.limits.max_auth_header_bytes,
            max_tags: cfg.limits.max_auth_tags,
            now,
        };
        let verified = match verify_header(auth_hdr, &pol) {
            Ok(v) => v,
            Err(e) => return auth_error_response(e),
        };
        if server.upload_token_is_spent(&verified.event_id, now) {
            return empty_error(StatusCode::UNAUTHORIZED, "authorization token already used");
        }
        if !cfg.uploader_allowed(&verified.pubkey) {
            return empty_error(StatusCode::FORBIDDEN, "pubkey not allowed to upload");
        }
        match server.store().is_key_banned(verified.pubkey).await {
            Ok(true) => return empty_error(StatusCode::FORBIDDEN, "key banned"),
            Ok(false) => {}
            Err(_) => return empty_error(StatusCode::INTERNAL_SERVER_ERROR, "storage error"),
        }
        if !server.key_upload_allowed(&verified.pubkey, cfg.rate.uploads_per_key_per_hour) {
            return empty_error(StatusCode::TOO_MANY_REQUESTS, "hourly upload limit reached");
        }
    }

    match server.store().is_hash_banned(x_sha.to_owned()).await {
        Ok(true) => return empty_error(StatusCode::FORBIDDEN, "blob hash banned"),
        Ok(false) => {}
        Err(_) => return empty_error(StatusCode::INTERNAL_SERVER_ERROR, "storage error"),
    }
    if content_len > cfg.limits.max_blob_bytes as u64 {
        return empty_error(StatusCode::PAYLOAD_TOO_LARGE, "blob exceeds max_blob_bytes");
    }
    if !cfg.mime_allowed(mime) {
        return empty_error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "media type not allowed");
    }
    {
        let mut win = conn_limits.upload_bytes.lock().expect("conn upload lock");
        if !win.would_fit(
            Instant::now(),
            BlobServer::conn_window(),
            cfg.rate.upload_bytes_per_conn_per_min,
            content_len,
        ) {
            return empty_error(
                StatusCode::TOO_MANY_REQUESTS,
                "connection upload rate limit",
            );
        }
    }
    if !server.server_upload_bytes_fits(content_len, cfg.rate.upload_bytes_per_server_per_hour) {
        return empty_error(StatusCode::TOO_MANY_REQUESTS, "server upload rate limit");
    }
    if !server.quota().fits(content_len, cfg.limits.max_total_bytes) {
        return empty_error(
            StatusCode::INSUFFICIENT_STORAGE,
            "server storage quota full",
        );
    }

    base_builder(StatusCode::OK)
        .body(empty_body())
        .expect("valid response")
}

async fn handle_put_upload(
    server: &Arc<BlobServer>,
    conn_limits: &ConnLimits,
    req: Request<Incoming>,
) -> Response<RespBody> {
    let reject = |resp: Response<RespBody>| {
        server
            .stats
            .uploads_rejected
            .fetch_add(1, Ordering::Relaxed);
        resp
    };

    let cfg = server.config();
    let Some(onion) = cfg.server.onion_addr() else {
        return reject(empty_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "server onion not configured",
        ));
    };

    // Step 1 (read-only fail-fast before mutating rate limiters or touching disk):
    // BUD-11 auth, replay check, PoW, bans, key rate check.
    let now = now_secs();
    let verified_auth = if cfg.limits.require_upload_auth {
        let auth_hdr = match single_ascii_header(&req, &AUTHORIZATION) {
            Ok(v) => v,
            Err(()) => {
                return reject(empty_error(
                    StatusCode::BAD_REQUEST,
                    "invalid Authorization header",
                ));
            }
        };
        let pol = AuthPolicy {
            server_onion: &onion,
            verb: Verb::Upload,
            expected_hash: None,
            upload_min_pow: cfg.pow.upload_min_bits,
            max_header_bytes: cfg.limits.max_auth_header_bytes,
            max_tags: cfg.limits.max_auth_tags,
            now,
        };
        let verified = match verify_header(auth_hdr, &pol) {
            Ok(v) => v,
            Err(e) => return reject(auth_error_response(e)),
        };
        if server.upload_token_is_spent(&verified.event_id, now) {
            return reject(empty_error(
                StatusCode::UNAUTHORIZED,
                "authorization token already used",
            ));
        }
        if !cfg.uploader_allowed(&verified.pubkey) {
            return reject(empty_error(
                StatusCode::FORBIDDEN,
                "pubkey not allowed to upload",
            ));
        }
        match server.store().is_key_banned(verified.pubkey).await {
            Ok(true) => return reject(empty_error(StatusCode::FORBIDDEN, "key banned")),
            Ok(false) => {}
            Err(_) => {
                return reject(empty_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "storage error",
                ));
            }
        }
        if !server.key_upload_allowed(&verified.pubkey, cfg.rate.uploads_per_key_per_hour) {
            return reject(empty_error(
                StatusCode::TOO_MANY_REQUESTS,
                "hourly upload limit reached",
            ));
        }
        Some(verified)
    } else {
        None
    };

    let owner_pk = verified_auth.as_ref().map(|v| v.pubkey);
    let expected_hash = verified_auth.as_ref().and_then(|v| v.hash.clone());

    // Step 2: check X-SHA-256 consistency and banned_hashes.
    let header_sha = match single_ascii_header(&req, &X_SHA_256) {
        Ok(Some(h)) if is_sha256_hex(h) => Some(h.to_owned()),
        Ok(Some(_)) | Err(()) => {
            return reject(empty_error(StatusCode::BAD_REQUEST, "invalid X-SHA-256"));
        }
        Ok(None) => None,
    };
    let target_hash = match (&expected_hash, &header_sha) {
        (Some(a), Some(b)) if a != b => {
            return reject(empty_error(
                StatusCode::CONFLICT,
                "X-SHA-256 does not match authorization `x` tag",
            ));
        }
        (Some(a), _) => Some(a.clone()),
        (None, Some(b)) => Some(b.clone()),
        (None, None) => None,
    };
    if let Some(h) = &target_hash {
        match server.store().is_hash_banned(h.clone()).await {
            Ok(true) => return reject(empty_error(StatusCode::FORBIDDEN, "blob hash banned")),
            Ok(false) => {}
            Err(_) => {
                return reject(empty_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "storage error",
                ));
            }
        }
    }

    // Step 3: require exact Content-Length (no chunked uploads), check max_blob_bytes,
    // Content-Type allowlist, read-only byte-rate checks, and reserve RAII disk quota.
    let content_len: u64 = match single_ascii_header(&req, &CONTENT_LENGTH) {
        Ok(None) => {
            return reject(empty_error(
                StatusCode::LENGTH_REQUIRED,
                "Content-Length header is required",
            ));
        }
        Ok(Some(s)) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
            match s.parse::<u64>() {
                Ok(n) if n > 0 => n,
                _ => {
                    return reject(empty_error(
                        StatusCode::BAD_REQUEST,
                        "invalid Content-Length",
                    ));
                }
            }
        }
        _ => {
            return reject(empty_error(
                StatusCode::BAD_REQUEST,
                "invalid Content-Length",
            ));
        }
    };
    if content_len > cfg.limits.max_blob_bytes as u64 {
        return reject(empty_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "blob exceeds max_blob_bytes",
        ));
    }
    let raw_mime = match single_ascii_header(&req, &CONTENT_TYPE) {
        Ok(Some(ct)) => ct
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase(),
        Ok(None) => "application/octet-stream".to_owned(),
        Err(()) => {
            return reject(empty_error(StatusCode::BAD_REQUEST, "invalid Content-Type"));
        }
    };
    if !cfg.mime_allowed(&raw_mime) {
        return reject(empty_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "media type not allowed",
        ));
    }

    // Read-only byte budget checks before committing token/quota (actual bytes are debited
    // incrementally as chunks arrive so 0-byte aborts cannot burn server-wide byte budgets).
    {
        let mut win = conn_limits.upload_bytes.lock().expect("conn upload lock");
        if !win.would_fit(
            Instant::now(),
            BlobServer::conn_window(),
            cfg.rate.upload_bytes_per_conn_per_min,
            content_len,
        ) {
            return reject(empty_error(
                StatusCode::TOO_MANY_REQUESTS,
                "connection upload rate limit",
            ));
        }
    }
    if !server.server_upload_bytes_fits(content_len, cfg.rate.upload_bytes_per_server_per_hour) {
        return reject(empty_error(
            StatusCode::TOO_MANY_REQUESTS,
            "server upload rate limit",
        ));
    }

    let _quota_guard = match server
        .quota()
        .try_reserve(content_len, cfg.limits.max_total_bytes)
    {
        Some(g) => g,
        None => {
            return reject(empty_error(
                StatusCode::INSUFFICIENT_STORAGE,
                "server storage quota full",
            ));
        }
    };

    // Only now consume the one-time upload token and per-key hourly upload slot.
    if let Some(v) = &verified_auth {
        if !server.consume_upload_token(v.event_id, v.expiration, now) {
            return reject(empty_error(
                StatusCode::UNAUTHORIZED,
                "authorization token already used",
            ));
        }
        if !server.take_key_upload(v.pubkey, cfg.rate.uploads_per_key_per_hour) {
            return reject(empty_error(
                StatusCode::TOO_MANY_REQUESTS,
                "hourly upload limit reached",
            ));
        }
    }

    // Step 4: stream request body into a 0600 temp file under Content-Length & transfer timeout.
    let tmp_path = match server.store().new_temp_path() {
        Ok(p) => p,
        Err(_) => {
            return reject(empty_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "temp file allocation failed",
            ));
        }
    };
    let tmp_guard = TempFileGuard::new(tmp_path.clone());
    let mut file = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp_path)
        .await
    {
        Ok(f) => f,
        Err(_) => {
            return reject(empty_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not open temp file",
            ));
        }
    };

    let deadline =
        tokio::time::Instant::now() + Duration::from_secs(cfg.limits.transfer_timeout_secs.max(1));
    let mut body = req.into_body();
    let mut hasher = Sha256::new();
    let mut received: u64 = 0;

    loop {
        let next = match tokio::time::timeout_at(deadline, body.frame()).await {
            Ok(frame) => frame,
            Err(_) => return reject(empty_error(StatusCode::REQUEST_TIMEOUT, "upload timed out")),
        };
        match next {
            None => break,
            Some(Err(_)) => {
                return reject(empty_error(
                    StatusCode::BAD_REQUEST,
                    "incomplete upload body",
                ));
            }
            Some(Ok(frame)) => {
                if let Ok(chunk) = frame.into_data() {
                    let chunk_len = chunk.len() as u64;
                    let next_len = received.saturating_add(chunk_len);
                    if next_len > content_len {
                        return reject(empty_error(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "body exceeded Content-Length",
                        ));
                    }
                    // Debit actual received bytes (not header claims) against conn + server budgets.
                    {
                        let mut win = conn_limits.upload_bytes.lock().expect("conn upload lock");
                        if !win.try_consume(
                            Instant::now(),
                            BlobServer::conn_window(),
                            cfg.rate.upload_bytes_per_conn_per_min,
                            chunk_len,
                        ) {
                            return reject(empty_error(
                                StatusCode::TOO_MANY_REQUESTS,
                                "connection upload rate limit",
                            ));
                        }
                    }
                    if !server.take_server_upload_bytes(
                        chunk_len,
                        cfg.rate.upload_bytes_per_server_per_hour,
                    ) {
                        return reject(empty_error(
                            StatusCode::TOO_MANY_REQUESTS,
                            "server upload rate limit",
                        ));
                    }
                    hasher.update(&chunk);
                    if file.write_all(&chunk).await.is_err() {
                        return reject(empty_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "disk write failed",
                        ));
                    }
                    received = next_len;
                }
            }
        }
    }

    if received != content_len {
        return reject(empty_error(
            StatusCode::BAD_REQUEST,
            "body length did not match Content-Length",
        ));
    }
    if file.sync_all().await.is_err() {
        return reject(empty_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "disk sync failed",
        ));
    }
    drop(file);

    let digest = hasher.finalize();
    let mut sha_hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut sha_hex, "{b:02x}");
    }

    if let Some(expected) = &target_hash
        && *expected != sha_hex
    {
        return reject(empty_error(
            StatusCode::CONFLICT,
            "body SHA-256 does not match expected hash",
        ));
    }
    // Check hash ban when upload auth was disabled and no X-SHA-256 was sent.
    if target_hash.is_none() {
        match server.store().is_hash_banned(sha_hex.clone()).await {
            Ok(true) => return reject(empty_error(StatusCode::FORBIDDEN, "blob hash banned")),
            Ok(false) => {}
            Err(_) => {
                return reject(empty_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "storage error",
                ));
            }
        }
    }

    // Step 5: hand `tmp_guard` into `commit_upload` so cancellation or rename error cleans up.
    let (outcome, meta) = match server
        .store()
        .commit_upload(tmp_guard, sha_hex, received, raw_mime, owner_pk)
        .await
    {
        Ok(res) => res,
        Err(StoreError::Banned) => {
            return reject(empty_error(StatusCode::FORBIDDEN, "blob hash banned"));
        }
        Err(_) => {
            return reject(empty_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "storage error",
            ));
        }
    };

    server.stats.uploads_ok.fetch_add(1, Ordering::Relaxed);
    let status = match outcome {
        InsertOutcome::Created => StatusCode::CREATED,
        InsertOutcome::Existed => StatusCode::OK,
    };
    let ext = ext_for_mime(&meta.mime);
    let url = format!("http://{}/{}.{ext}", onion, meta.sha256);
    let descriptor = json!({
        "url": url,
        "sha256": meta.sha256,
        "size": meta.size,
        "type": meta.mime,
        "uploaded": meta.uploaded_at,
    });
    let payload = descriptor.to_string();
    base_builder(status)
        .header(CONTENT_TYPE, "application/json")
        .header(CONTENT_LENGTH, payload.len())
        .body(full_body(payload))
        .expect("valid response")
}

async fn handle_get_or_head(
    server: &Arc<BlobServer>,
    conn_limits: &Arc<ConnLimits>,
    req: &Request<Incoming>,
    sha256: String,
    head_only: bool,
) -> Response<RespBody> {
    let cfg = server.config();
    if cfg.limits.require_get_auth {
        let Some(onion) = cfg.server.onion_addr() else {
            return empty_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "server onion not configured",
            );
        };
        let pol = AuthPolicy {
            server_onion: &onion,
            verb: Verb::Get,
            expected_hash: Some(&sha256),
            upload_min_pow: 0,
            max_header_bytes: cfg.limits.max_auth_header_bytes,
            max_tags: cfg.limits.max_auth_tags,
            now: now_secs(),
        };
        let auth_hdr = match single_ascii_header(req, &AUTHORIZATION) {
            Ok(v) => v,
            Err(()) => return empty_error(StatusCode::BAD_REQUEST, "invalid Authorization header"),
        };
        if let Err(e) = verify_header(auth_hdr, &pol) {
            return auth_error_response(e);
        }
    }

    let meta = match server.store().get_blob(sha256.clone()).await {
        Ok(Some(m)) => m,
        Ok(None) => return empty_error(StatusCode::NOT_FOUND, "blob not found"),
        Err(_) => return empty_error(StatusCode::INTERNAL_SERVER_ERROR, "storage error"),
    };

    let range = match single_ascii_header(req, &RANGE) {
        Ok(None) => None,
        Err(()) => return empty_error(StatusCode::BAD_REQUEST, "invalid Range header"),
        Ok(Some(raw)) => match parse_single_range(raw, meta.size) {
            Ok(r) => Some(r),
            Err(()) => {
                return base_builder(StatusCode::RANGE_NOT_SATISFIABLE)
                    .header(CONTENT_RANGE, format!("bytes */{}", meta.size))
                    .header(&X_REASON, "invalid or multi-part range")
                    .body(empty_body())
                    .expect("valid response");
            }
        },
    };

    let (status, start, len) = match range {
        None => (StatusCode::OK, 0, meta.size),
        Some((s, e)) => (StatusCode::PARTIAL_CONTENT, s, e - s + 1),
    };

    if !head_only {
        let mut win = conn_limits
            .download_bytes
            .lock()
            .expect("conn download lock");
        if !win.try_consume(
            Instant::now(),
            BlobServer::conn_window(),
            cfg.rate.download_bytes_per_conn_per_min,
            len,
        ) {
            return empty_error(
                StatusCode::TOO_MANY_REQUESTS,
                "connection download rate limit",
            );
        }
    }

    let mut b = base_builder(status)
        .header(CONTENT_TYPE, &meta.mime)
        .header(CONTENT_LENGTH, len)
        .header(ACCEPT_RANGES, "bytes")
        .header(CACHE_CONTROL, "public, max-age=31536000, immutable");
    if let Some((s, e)) = range {
        b = b.header(CONTENT_RANGE, format!("bytes {s}-{e}/{}", meta.size));
    }
    if cfg.retention.days > 0 {
        let sunset = meta
            .uploaded_at
            .saturating_add(cfg.retention.days.saturating_mul(86_400));
        b = b.header(&SUNSET, format_http_date(sunset));
    }

    if head_only {
        return b.body(empty_body()).expect("valid response");
    }

    let path = match server.store().blob_path(&sha256) {
        Ok(p) => p,
        Err(_) => return empty_error(StatusCode::NOT_FOUND, "blob not found"),
    };
    let mut file = match tokio::fs::File::open(&path).await {
        Ok(f) => f,
        Err(_) => return empty_error(StatusCode::NOT_FOUND, "blob file missing"),
    };
    if start > 0 && file.seek(std::io::SeekFrom::Start(start)).await.is_err() {
        return empty_error(StatusCode::INTERNAL_SERVER_ERROR, "seek failed");
    }

    server.stats.downloads_ok.fetch_add(1, Ordering::Relaxed);
    let body_stream = stream::unfold((file, len), |(mut file, remaining)| async move {
        if remaining == 0 {
            return None;
        }
        let want = (remaining as usize).min(STREAM_CHUNK);
        let mut buf = vec![0u8; want];
        match file.read(&mut buf).await {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((
                    Ok(Frame::data(Bytes::from(buf))),
                    (file, remaining - n as u64),
                ))
            }
            Err(e) => Some((Err(e), (file, 0))),
        }
    });
    let body: RespBody = BodyExt::boxed(StreamBody::new(body_stream));
    b.body(body).expect("valid response")
}

async fn handle_delete(
    server: &Arc<BlobServer>,
    req: &Request<Incoming>,
    sha256: String,
) -> Response<RespBody> {
    let cfg = server.config();
    let Some(onion) = cfg.server.onion_addr() else {
        return empty_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "server onion not configured",
        );
    };
    let pol = AuthPolicy {
        server_onion: &onion,
        verb: Verb::Delete,
        expected_hash: Some(&sha256),
        upload_min_pow: 0,
        max_header_bytes: cfg.limits.max_auth_header_bytes,
        max_tags: cfg.limits.max_auth_tags,
        now: now_secs(),
    };
    let auth_hdr = match single_ascii_header(req, &AUTHORIZATION) {
        Ok(v) => v,
        Err(()) => return empty_error(StatusCode::BAD_REQUEST, "invalid Authorization header"),
    };
    let verified = match verify_header(auth_hdr, &pol) {
        Ok(v) => v,
        Err(e) => return auth_error_response(e),
    };
    match server
        .store()
        .delete_owner_or_blob(sha256, verified.pubkey)
        .await
    {
        Ok(DeleteOutcome::DeletedBlob | DeleteOutcome::RemovedOwner) => {
            server.stats.deletes_ok.fetch_add(1, Ordering::Relaxed);
            base_builder(StatusCode::OK)
                .body(empty_body())
                .expect("valid response")
        }
        Ok(DeleteOutcome::NotOwner) => empty_error(StatusCode::FORBIDDEN, "not blob owner"),
        Ok(DeleteOutcome::NotFound) => empty_error(StatusCode::NOT_FOUND, "blob not found"),
        Err(_) => empty_error(StatusCode::INTERNAL_SERVER_ERROR, "storage error"),
    }
}

/// Parse a single RFC 9110 `Range: bytes=...` header. Multi-range requests are rejected.
fn parse_single_range(raw: &str, total: u64) -> Result<(u64, u64), ()> {
    if total == 0 {
        return Err(());
    }
    let spec = raw.trim().strip_prefix("bytes=").ok_or(())?.trim();
    if spec.contains(',') {
        return Err(());
    }
    let (a, b) = spec.split_once('-').ok_or(())?;
    if a.is_empty() {
        // Suffix range: bytes=-N
        if b.is_empty() || !b.bytes().all(|c| c.is_ascii_digit()) {
            return Err(());
        }
        let suffix: u64 = b.parse().map_err(|_| ())?;
        if suffix == 0 {
            return Err(());
        }
        let start = total.saturating_sub(suffix);
        Ok((start, total - 1))
    } else {
        if !a.bytes().all(|c| c.is_ascii_digit()) {
            return Err(());
        }
        let start: u64 = a.parse().map_err(|_| ())?;
        if start >= total {
            return Err(());
        }
        let end = if b.is_empty() {
            total - 1
        } else {
            if !b.bytes().all(|c| c.is_ascii_digit()) {
                return Err(());
            }
            let e: u64 = b.parse().map_err(|_| ())?;
            if e < start {
                return Err(());
            }
            e.min(total - 1)
        };
        Ok((start, end))
    }
}

/// Format UNIX timestamp as IMF-fixdate (RFC 9110 §5.6.7) for RFC 8594 `Sunset`.
fn format_http_date(secs: u64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let dow = DAYS[(days.rem_euclid(7)) as usize];

    // Howard Hinnant's civil_from_days algorithm (Gregorian calendar).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let mon = MONTHS[(m - 1) as usize];
    format!("{dow}, {d:02} {mon} {year:04} {hour:02}:{min:02}:{sec:02} GMT")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_date_formats_known_epochs() {
        assert_eq!(format_http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(
            format_http_date(1_700_000_000),
            "Tue, 14 Nov 2023 22:13:20 GMT"
        );
    }

    #[test]
    fn range_parsing_handles_single_and_rejects_multi() {
        assert_eq!(parse_single_range("bytes=0-9", 100), Ok((0, 9)));
        assert_eq!(parse_single_range("bytes=50-", 100), Ok((50, 99)));
        assert_eq!(parse_single_range("bytes=-10", 100), Ok((90, 99)));
        assert_eq!(parse_single_range("bytes=0-999", 100), Ok((0, 99)));
        assert!(parse_single_range("bytes=0-5, 10-15", 100).is_err());
        assert!(parse_single_range("bytes=100-105", 100).is_err());
        assert!(parse_single_range("bytes=10-5", 100).is_err());
    }
}
