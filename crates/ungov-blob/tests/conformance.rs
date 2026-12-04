//! Blossom HTTP/1.1 & admin protocol conformance tests for `ungov-blob`.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::client::conn::http1 as client_http1;
use hyper::http::{Method, Request, StatusCode};
use nostr::key::Keys;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use ungov_blob::auth::{Verb, build_auth_header};
use ungov_blob::config::Config;
use ungov_blob::server::BlobServer;
use ungov_blob::store::now_secs;
use ungov_blob::{admin, http};
use ungov_proto::OnionV3Addr;

struct TestIo<S> {
    inner: S,
}

impl<S: AsyncRead + Unpin> hyper::rt::Read for TestIo<S> {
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

impl<S: AsyncWrite + Unpin> hyper::rt::Write for TestIo<S> {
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

struct Harness {
    dir: tempfile::TempDir,
    onion: OnionV3Addr,
    server: Arc<BlobServer>,
}

impl Harness {
    fn new(edit: impl FnOnce(&mut Config)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let onion = OnionV3Addr::from_public_key([42; 32]);
        let mut cfg = Config::default();
        cfg.storage.dir = dir.path().to_path_buf();
        cfg.server.onion = Some(onion.to_string());
        cfg.pow.upload_min_bits = 4; // fast in tests
        edit(&mut cfg);
        let server = BlobServer::open(cfg).unwrap();
        Self { dir, onion, server }
    }

    async fn send(&self, req: Request<Full<Bytes>>) -> (StatusCode, hyper::http::HeaderMap, Bytes) {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let srv = self.server.clone();
        tokio::spawn(async move {
            http::serve(srv, server_io).await;
        });
        let (mut sender, conn) = client_http1::handshake(TestIo { inner: client_io })
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = sender.send_request(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (status, headers, body)
    }

    async fn admin_call(&self, req: Value) -> Value {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let srv = self.server.clone();
        tokio::spawn(async move {
            let _ = admin::serve(srv, server_io).await;
        });
        let (r, mut w) = tokio::io::split(client_io);
        w.write_all(format!("{req}\n").as_bytes()).await.unwrap();
        w.shutdown().await.unwrap();
        let mut line = String::new();
        BufReader::new(r).read_line(&mut line).await.unwrap();
        serde_json::from_str(&line).unwrap()
    }

    fn tmp_count(&self) -> usize {
        std::fs::read_dir(self.dir.path().join("tmp"))
            .unwrap()
            .count()
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let mut s = String::with_capacity(64);
    for b in Sha256::digest(data) {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn put_req(
    onion: &OnionV3Addr,
    auth: Option<String>,
    mime: &str,
    body: &[u8],
    x_sha: Option<&str>,
) -> Request<Full<Bytes>> {
    let mut b = Request::builder()
        .method(Method::PUT)
        .uri("/upload")
        .header("host", onion.to_string())
        .header("content-type", mime)
        .header("content-length", body.len().to_string());
    if let Some(a) = auth {
        b = b.header("authorization", a);
    }
    if let Some(h) = x_sha {
        b = b.header("x-sha-256", h);
    }
    b.body(Full::new(Bytes::copy_from_slice(body))).unwrap()
}

#[tokio::test]
async fn options_cors_and_method_not_allowed_conform_to_bud01() {
    let h = Harness::new(|_| {});
    let hash = sha256_hex(b"abc");

    // OPTIONS /upload
    let (st, hdrs, _) = h
        .send(
            Request::builder()
                .method(Method::OPTIONS)
                .uri("/upload")
                .header("host", h.onion.to_string())
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert_eq!(hdrs["allow"], "HEAD, PUT, OPTIONS");
    assert_eq!(hdrs["access-control-allow-methods"], "HEAD, PUT, OPTIONS");
    assert_eq!(hdrs["access-control-expose-headers"], "Allow");
    assert_eq!(hdrs["access-control-allow-origin"], "*");

    // OPTIONS /<sha256> must NOT advertise PUT (BUD-13 disabled).
    let (st, hdrs, _) = h
        .send(
            Request::builder()
                .method(Method::OPTIONS)
                .uri(format!("/{hash}"))
                .header("host", h.onion.to_string())
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert_eq!(hdrs["allow"], "GET, HEAD, DELETE, OPTIONS");
    assert!(!hdrs["allow"].to_str().unwrap().contains("PUT"));

    // Unsupported method on recognized endpoint -> 405 + Allow.
    let (st, hdrs, _) = h
        .send(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/{hash}"))
                .header("host", h.onion.to_string())
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(hdrs["allow"], "GET, HEAD, DELETE, OPTIONS");
    assert_eq!(hdrs["access-control-allow-origin"], "*");

    // Disabled endpoints (/list/<pk>, /mirror, /media) -> 404 + CORS.
    let pk = Keys::generate().public_key().to_hex();
    for path in [format!("/list/{pk}"), "/mirror".into(), "/media".into()] {
        let (st, hdrs, _) = h
            .send(
                Request::builder()
                    .method(Method::GET)
                    .uri(&path)
                    .header("host", h.onion.to_string())
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(hdrs["access-control-allow-origin"], "*");
    }
}

#[tokio::test]
async fn upload_head_get_range_duplicate_and_multi_owner_delete() {
    let h = Harness::new(|_| {});
    let alice = Keys::generate();
    let bob = Keys::generate();
    let charlie = Keys::generate();
    let data = b"hello blossom over onion circuit 0123456789";
    let hash = sha256_hex(data);
    let now = now_secs();

    // BUD-06 HEAD /upload preflight.
    let auth_a = build_auth_header(&alice, Verb::Upload, &h.onion, Some(&hash), 4, now);
    let (st, _, _) = h
        .send(
            Request::builder()
                .method(Method::HEAD)
                .uri("/upload")
                .header("host", h.onion.to_string())
                .header("authorization", &auth_a)
                .header("x-sha-256", &hash)
                .header("x-content-length", data.len().to_string())
                .header("x-content-type", "image/jpeg")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // PUT /upload by Alice -> 201 Created + Blob Descriptor.
    let (st, _, body) = h
        .send(put_req(
            &h.onion,
            Some(auth_a),
            "image/jpeg",
            data,
            Some(&hash),
        ))
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let desc: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(desc["sha256"], hash);
    assert_eq!(desc["size"], data.len());
    assert_eq!(desc["type"], "image/jpeg");
    assert_eq!(desc["url"], format!("http://{}/{hash}.jpg", h.onion));

    // HEAD & GET /<sha256> and /<sha256>.jpg.
    let (st, hdrs, body) = h
        .send(
            Request::builder()
                .method(Method::HEAD)
                .uri(format!("/{hash}.jpg"))
                .header("host", h.onion.to_string())
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.is_empty());
    assert_eq!(hdrs["content-type"], "image/jpeg");
    assert_eq!(hdrs["content-length"], data.len().to_string());
    assert_eq!(hdrs["accept-ranges"], "bytes");
    assert!(hdrs.contains_key("sunset"));

    let (st, _, body) = h
        .send(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/{hash}"))
                .header("host", h.onion.to_string())
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body.as_ref(), data);

    // Single byte Range -> 206; multi-range -> 416.
    let (st, hdrs, body) = h
        .send(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/{hash}"))
                .header("host", h.onion.to_string())
                .header("range", "bytes=6-12")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::PARTIAL_CONTENT);
    assert_eq!(hdrs["content-range"], format!("bytes 6-12/{}", data.len()));
    assert_eq!(body.as_ref(), &data[6..=12]);

    let (st, hdrs, _) = h
        .send(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/{hash}"))
                .header("host", h.onion.to_string())
                .header("range", "bytes=0-2, 4-6")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(hdrs["content-range"], format!("bytes */{}", data.len()));

    // Duplicate upload by Bob -> 200 OK (adds second owner).
    let auth_b = build_auth_header(&bob, Verb::Upload, &h.onion, Some(&hash), 4, now);
    let (st, _, _) = h
        .send(put_req(&h.onion, Some(auth_b), "image/jpeg", data, None))
        .await;
    assert_eq!(st, StatusCode::OK);

    // Charlie (non-owner) cannot delete.
    let del_c = build_auth_header(&charlie, Verb::Delete, &h.onion, Some(&hash), 0, now);
    let (st, _, _) = h
        .send(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/{hash}"))
                .header("host", h.onion.to_string())
                .header("authorization", del_c)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Alice deletes -> 200 OK, but Bob still owns it so GET stays 200.
    let del_a = build_auth_header(&alice, Verb::Delete, &h.onion, Some(&hash), 0, now);
    let (st, _, _) = h
        .send(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/{hash}"))
                .header("host", h.onion.to_string())
                .header("authorization", del_a)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = h
        .send(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/{hash}"))
                .header("host", h.onion.to_string())
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // Bob deletes -> blob removed completely, GET is now 404.
    let del_b = build_auth_header(&bob, Verb::Delete, &h.onion, Some(&hash), 0, now);
    let (st, _, _) = h
        .send(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/{hash}"))
                .header("host", h.onion.to_string())
                .header("authorization", del_b)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = h
        .send(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/{hash}"))
                .header("host", h.onion.to_string())
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert_eq!(h.tmp_count(), 0);
}

#[tokio::test]
async fn fail_fast_pre_body_checks_and_quota_leave_no_tmp_files() {
    let h = Harness::new(|cfg| {
        cfg.pow.upload_min_bits = 8;
        cfg.limits.max_blob_bytes = 64;
        cfg.limits.max_total_bytes = 100;
    });
    let keys = Keys::generate();
    let data = b"0123456789abcdef0123456789abcdef"; // 32 bytes
    let hash = sha256_hex(data);
    let now = now_secs();

    // Missing auth -> 401.
    let (st, _, _) = h
        .send(put_req(&h.onion, None, "image/png", data, None))
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Insufficient PoW -> 403 + structured X-Required-PoW header.
    let low_pow = build_auth_header(&keys, Verb::Upload, &h.onion, Some(&hash), 0, now);
    let (st, hdrs, _) = h
        .send(put_req(&h.onion, Some(low_pow), "image/png", data, None))
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(hdrs["x-required-pow"], "8");

    // Valid PoW but disallowed MIME -> 415.
    let good = build_auth_header(&keys, Verb::Upload, &h.onion, Some(&hash), 8, now);
    let (st, _, _) = h
        .send(put_req(
            &h.onion,
            Some(good.clone()),
            "image/svg+xml",
            data,
            None,
        ))
        .await;
    assert_eq!(st, StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // Oversized Content-Length -> 413.
    let big = vec![0xAB; 80];
    let big_hash = sha256_hex(&big);
    let big_auth = build_auth_header(&keys, Verb::Upload, &h.onion, Some(&big_hash), 8, now);
    let (st, _, _) = h
        .send(put_req(&h.onion, Some(big_auth), "image/png", &big, None))
        .await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);

    // X-SHA-256 mismatch with auth `x` -> 409.
    let wrong_hash = sha256_hex(b"other");
    let (st, _, _) = h
        .send(put_req(
            &h.onion,
            Some(good.clone()),
            "image/png",
            data,
            Some(&wrong_hash),
        ))
        .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Missing Content-Length (Transfer-Encoding: chunked on the wire) -> 411.
    // (`hyper`'s client auto-fills Content-Length for `Full<Bytes>`, so send raw HTTP/1.1.)
    let (mut client_io, server_io) = tokio::io::duplex(64 * 1024);
    let srv = h.server.clone();
    tokio::spawn(async move {
        http::serve(srv, server_io).await;
    });
    let raw_req = format!(
        "PUT /upload HTTP/1.1\r\nHost: {}\r\nAuthorization: {good}\r\nContent-Type: image/png\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
        h.onion
    );
    client_io.write_all(raw_req.as_bytes()).await.unwrap();
    let mut status_line = String::new();
    BufReader::new(client_io)
        .read_line(&mut status_line)
        .await
        .unwrap();
    assert!(
        status_line.starts_with("HTTP/1.1 411 "),
        "got: {status_line}"
    );

    // Concurrent in-flight RAII quota reservation blocks upload with 507.
    let hold = h.server.quota().try_reserve(80, 100).unwrap();
    let (st, _, _) = h
        .send(put_req(
            &h.onion,
            Some(good.clone()),
            "image/png",
            data,
            None,
        ))
        .await;
    assert_eq!(st, StatusCode::INSUFFICIENT_STORAGE);
    drop(hold);

    // Body SHA-256 mismatch -> 409, token spent, temp file cleaned up, inflight == 0.
    let wrong_body = b"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"; // 32 bytes, wrong hash
    let (st, _, _) = h
        .send(put_req(
            &h.onion,
            Some(good.clone()),
            "image/png",
            wrong_body,
            None,
        ))
        .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(h.tmp_count(), 0);
    assert_eq!(h.server.quota().inflight_bytes(), 0);

    // Replaying the already-used PUT token is rejected with 401.
    let (st, _, _) = h
        .send(put_req(
            &h.onion,
            Some(good),
            "application/octet-stream",
            data,
            None,
        ))
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // A fresh token succeeds with 201.
    let fresh = build_auth_header(&keys, Verb::Upload, &h.onion, Some(&hash), 8, now + 1);
    let (st, _, _) = h
        .send(put_req(
            &h.onion,
            Some(fresh),
            "application/octet-stream",
            data,
            None,
        ))
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(h.tmp_count(), 0);
    assert_eq!(h.server.quota().stored_bytes(), data.len() as u64);
}

#[tokio::test]
async fn zero_byte_abort_does_not_drain_global_budget_and_stalled_get_releases_slot() {
    let h = Harness::new(|cfg| {
        cfg.pow.upload_min_bits = 4;
        cfg.rate.upload_bytes_per_server_per_hour = 64;
        cfg.limits.header_timeout_secs = 1;
        cfg.limits.transfer_timeout_secs = 1;
    });
    let attacker = Keys::generate();
    let honest = Keys::generate();
    let data = vec![0x5Au8; 64];
    let hash = sha256_hex(&data);
    let now = now_secs();

    // Attacker sends headers claiming Content-Length: 64 then closes immediately (0 body bytes).
    let att_auth = build_auth_header(&attacker, Verb::Upload, &h.onion, Some(&hash), 4, now);
    {
        let (mut client_io, server_io) = tokio::io::duplex(16 * 1024);
        let srv = h.server.clone();
        let task = tokio::spawn(async move {
            http::serve(srv, server_io).await;
        });
        let req = format!(
            "PUT /upload HTTP/1.1\r\nHost: {}\r\nAuthorization: {att_auth}\r\nContent-Type: application/octet-stream\r\nContent-Length: 64\r\nConnection: close\r\n\r\n",
            h.onion
        );
        client_io.write_all(req.as_bytes()).await.unwrap();
        client_io.shutdown().await.unwrap();
        let _ = task.await;
    }
    assert_eq!(h.tmp_count(), 0);

    // Honest upload of 64 bytes STILL succeeds (global byte budget was not drained by 0-byte abort).
    let hon_auth = build_auth_header(&honest, Verb::Upload, &h.onion, Some(&hash), 4, now);
    let (st, _, _) = h
        .send(put_req(
            &h.onion,
            Some(hon_auth),
            "application/octet-stream",
            &data,
            None,
        ))
        .await;
    assert_eq!(st, StatusCode::CREATED);

    // Query string & duplicate headers rejected with 400.
    let (st, _, _) = h
        .send(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/{hash}?foo=1"))
                .header("host", h.onion.to_string())
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Stalled GET reader: upload a blob bigger than the 4 KiB duplex pipe, never read response,
    // verify the server's connection timeout releases the connection slot.
    let h2 = Harness::new(|cfg| {
        cfg.pow.upload_min_bits = 0;
        cfg.limits.header_timeout_secs = 1;
        cfg.limits.transfer_timeout_secs = 1;
    });
    let big = vec![0x33u8; 256 * 1024];
    let big_hash = sha256_hex(&big);
    let big_auth = build_auth_header(&honest, Verb::Upload, &h2.onion, Some(&big_hash), 0, now);
    assert_eq!(
        h2.send(put_req(
            &h2.onion,
            Some(big_auth),
            "application/octet-stream",
            &big,
            None
        ))
        .await
        .0,
        StatusCode::CREATED
    );
    let (mut client_io, server_io) = tokio::io::duplex(4096);
    let srv = h2.server.clone();
    let task = tokio::spawn(async move {
        http::serve(srv, server_io).await;
    });
    let req = format!(
        "GET /{big_hash} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        h2.onion
    );
    client_io.write_all(req.as_bytes()).await.unwrap();
    // Hold `client_io` open without reading: server must time out within header+transfer (2 s).
    tokio::time::timeout(std::time::Duration::from_secs(5), task)
        .await
        .expect("stalled GET must time out")
        .unwrap();
    drop(client_io);
    assert_eq!(
        h2.server
            .stats
            .connections
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
}

#[tokio::test]
async fn admin_bans_delete_set_and_rate_limits() {
    let h = Harness::new(|cfg| {
        cfg.rate.uploads_per_key_per_hour = 2;
    });
    let keys = Keys::generate();
    let now = now_secs();

    let d1 = b"first blob payload";
    let h1 = sha256_hex(d1);
    let a1 = build_auth_header(&keys, Verb::Upload, &h.onion, Some(&h1), 4, now);
    assert_eq!(
        h.send(put_req(&h.onion, Some(a1), "image/png", d1, None))
            .await
            .0,
        StatusCode::CREATED
    );

    let d2 = b"second blob payload";
    let h2 = sha256_hex(d2);
    let a2 = build_auth_header(&keys, Verb::Upload, &h.onion, Some(&h2), 4, now);
    assert_eq!(
        h.send(put_req(&h.onion, Some(a2), "image/webp", d2, None))
            .await
            .0,
        StatusCode::CREATED
    );

    // 3rd upload in same hour from same key -> 429 Too Many Requests.
    let d3 = b"third blob payload";
    let h3 = sha256_hex(d3);
    let a3 = build_auth_header(&keys, Verb::Upload, &h.onion, Some(&h3), 4, now);
    assert_eq!(
        h.send(put_req(&h.onion, Some(a3), "image/png", d3, None))
            .await
            .0,
        StatusCode::TOO_MANY_REQUESTS
    );

    // Admin stats check.
    let stats = h.admin_call(json!({"cmd": "stats"})).await;
    assert_eq!(stats["blobs_total"], 2);
    assert_eq!(stats["stored_bytes"], (d1.len() + d2.len()) as u64);

    // Admin ban-hash deletes h1 immediately and blocks GET + re-upload.
    let r = h
        .admin_call(json!({"cmd": "ban-hash", "sha256": h1, "reason": "abuse"}))
        .await;
    assert_eq!(r["ok"], true);
    assert_eq!(r["deleted_existing"], true);
    let (st, _, _) = h
        .send(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/{h1}"))
                .header("host", h.onion.to_string())
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let other = Keys::generate();
    let reup = build_auth_header(&other, Verb::Upload, &h.onion, Some(&h1), 4, now);
    assert_eq!(
        h.send(put_req(&h.onion, Some(reup), "image/png", d1, None))
            .await
            .0,
        StatusCode::FORBIDDEN
    );

    // Admin ban-key deletes sole-owned h2 and blocks future uploads from `keys`.
    let r = h
        .admin_call(
            json!({"cmd": "ban-key", "pubkey": keys.public_key().to_hex(), "reason": "spam"}),
        )
        .await;
    assert_eq!(r["ok"], true);
    assert_eq!(r["deleted_blobs"], 1);
    let (st, _, _) = h
        .send(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/{h2}"))
                .header("host", h.onion.to_string())
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Admin `set` updates PoW live and refuses immutable `storage.dir`.
    let r = h
        .admin_call(json!({"cmd": "set", "key": "pow.upload_min_bits", "value": 10}))
        .await;
    assert_eq!(r["ok"], true);
    let low = build_auth_header(&other, Verb::Upload, &h.onion, Some(&h3), 4, now);
    let (st, hdrs, _) = h
        .send(put_req(&h.onion, Some(low), "image/png", d3, None))
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(hdrs["x-required-pow"], "10");

    let err = h
        .admin_call(json!({"cmd": "set", "key": "storage.dir", "value": "/tmp/bad"}))
        .await;
    assert!(err.get("error").is_some());
}

#[tokio::test]
async fn half_closing_client_still_gets_its_response_and_truncated_request_is_dropped() {
    use tokio::io::AsyncReadExt;

    let h = Harness::new(|_| {});
    let raw = async |req: &[u8]| {
        let (mut client, server_io) = tokio::io::duplex(64 * 1024);
        let srv = h.server.clone();
        let task = tokio::spawn(async move { http::serve(srv, server_io).await });
        client.write_all(req).await.unwrap();
        client.shutdown().await.unwrap();
        let mut out = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.read_to_end(&mut out),
        )
        .await
        .expect("server closed the connection")
        .unwrap();
        task.await.unwrap();
        String::from_utf8_lossy(&out).into_owned()
    };

    let host = format!("Host: {}\r\n", h.onion);
    let options = raw(format!("OPTIONS /upload HTTP/1.1\r\n{host}\r\n").as_bytes()).await;
    assert!(options.starts_with("HTTP/1.1 204"), "{options}");

    // EOF in the middle of the head ends the connection with nothing or a 4xx.
    let truncated = raw(format!("PUT /upload HTTP/1.1\r\n{host}Content-Le").as_bytes()).await;
    assert!(
        truncated.is_empty() || truncated.starts_with("HTTP/1.1 4"),
        "{truncated}"
    );

    // An authorised upload whose body is cut short by EOF stores nothing and leaves no temp
    // file; the same upload sent whole and then half-closed succeeds (so the token, PoW and
    // headers are valid and the short one really reached the body).
    let body = b"hello";
    let sha = sha256_hex(body);
    let put = |len: usize| {
        let auth = build_auth_header(
            &Keys::generate(),
            Verb::Upload,
            &h.onion,
            Some(&sha),
            4,
            now_secs(),
        );
        let mut req = format!(
            "PUT /upload HTTP/1.1\r\n{host}Authorization: {auth}\r\nContent-Length: 5\r\n\
             Content-Type: image/png\r\nX-SHA-256: {sha}\r\n\r\n"
        )
        .into_bytes();
        req.extend_from_slice(&body[..len]);
        req
    };
    let short_body = raw(&put(2)).await;
    assert!(!short_body.starts_with("HTTP/1.1 2"), "{short_body}");
    assert_eq!(
        std::fs::read_dir(h.dir.path().join("tmp")).unwrap().count(),
        0
    );
    let get = format!("GET /{sha} HTTP/1.1\r\n{host}\r\n");
    let missing = raw(get.as_bytes()).await;
    assert!(missing.starts_with("HTTP/1.1 404"), "{missing}");

    let whole = raw(&put(5)).await;
    assert!(
        whole.starts_with("HTTP/1.1 200") || whole.starts_with("HTTP/1.1 201"),
        "{whole}"
    );
    let found = raw(get.as_bytes()).await;
    assert!(
        found.starts_with("HTTP/1.1 200") && found.ends_with("hello"),
        "{found}"
    );
}
