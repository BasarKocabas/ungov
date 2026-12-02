//! Multi-vault loopback tests for Phase 8 Task 3 (`docs/MEDIA_DESIGN.md` §5, §8, §13):
//! - Image metadata stripping + upload + NIP-68 (`kind:20`), NIP-92 (`kind:1`/`1111`),
//!   NIP-B7 (`kind:10063`), and onion-only `kind:0` avatars/banners
//! - Zero HTTP traffic on ingest/sync and auto-fetch gating (INV-4)
//! - Fresh retired `Oneshot` circuits + distinct ephemeral BUD-11 keys per `(blob, server)` (INV-6/7)
//! - Fallback servers + bounded `Oneshot` `kind:10063` lookup on explicit fetch
//! - Tamper, redirect, forged-size, PoW retry & >24-bit ceiling refusal (INV-1, INV-5)
//! - Delete, cross-identity isolation, encrypted-at-rest disk scan, and `delete_identity` erasure (INV-8)

mod harness;

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use image::codecs::jpeg::JpegEncoder;
use image::{ExtendedColorType, ImageBuffer, Rgb};
use nostr::event::{Event, EventBuilder, FinalizeEvent, Kind, Tag};
use nostr::key::{Keys, PublicKey};
use nostr::nips::nip19::ToBech32;
use secrecy::SecretString;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::UnixListener;
use tokio::sync::watch;
use ungov_blob::config::Config as BlobConfig;
use ungov_blob::server::BlobServer;
use ungov_core::media::{
    BlossomAuthMode, BlossomError, CacheScope, FetchDenyReason, FetchMode, MediaError,
    PublicFetchTarget, UploadPurpose, UploadRef,
};
use ungov_core::sync::EngineConfig;
use ungov_core::{Core, Error, Policy, vault};
use ungov_proto::media::{KIND_PICTURE, MAX_BLOB_BYTES};
use ungov_proto::policy::Preset;
use ungov_proto::{OnionHttpBase, OnionV3Addr};
use ungov_transport::{
    AnonStream, IsolationKey, LoopbackTransport, PeerAddr, Transport, TransportError,
    TransportStatus,
};

const FAST: Preset = Preset::Fast;

/// Transport wrapper recording every `(PeerAddr, port, IsolationKey)` connected and retired.
struct RecordingTransport {
    inner: Arc<LoopbackTransport>,
    connects: Mutex<Vec<(PeerAddr, u16, [u8; 32])>>,
    retired: Mutex<HashSet<[u8; 32]>>,
}

impl RecordingTransport {
    fn new(inner: Arc<LoopbackTransport>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            connects: Mutex::default(),
            retired: Mutex::default(),
        })
    }

    fn connects_to(&self, addr: OnionV3Addr) -> Vec<[u8; 32]> {
        self.connects
            .lock()
            .unwrap()
            .iter()
            .filter(|(a, _, _)| *a == PeerAddr::OnionV3(addr))
            .map(|(_, _, k)| *k)
            .collect()
    }

    fn is_retired(&self, key: &[u8; 32]) -> bool {
        self.retired.lock().unwrap().contains(key)
    }
}

#[async_trait::async_trait]
impl Transport for RecordingTransport {
    async fn connect(
        &self,
        addr: &PeerAddr,
        port: u16,
        isolation: &IsolationKey,
    ) -> Result<Box<dyn AnonStream>, TransportError> {
        self.connects
            .lock()
            .unwrap()
            .push((*addr, port, *isolation.as_bytes()));
        self.inner.connect(addr, port, isolation).await
    }

    fn status(&self) -> watch::Receiver<TransportStatus> {
        self.inner.status()
    }

    async fn retire(&self, isolation: &IsolationKey) {
        self.retired.lock().unwrap().insert(*isolation.as_bytes());
        self.inner.retire(isolation).await;
    }
}

/// Stream wrapper replaying peeked HTTP header bytes before delegating to the inner stream.
struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let rem = &self.prefix[self.pos..];
            let n = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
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

#[derive(Debug, Clone)]
struct RecordedHttpReq {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    auth_pubkey: Option<PublicKey>,
}

struct TestBlobServer {
    addr: OnionV3Addr,
    base: OnionHttpBase,
    server: Arc<BlobServer>,
    reqs: Arc<Mutex<Vec<RecordedHttpReq>>>,
    _dir: tempfile::TempDir,
}

impl TestBlobServer {
    async fn start(
        transport: &LoopbackTransport,
        seed: u8,
        tweak: impl FnOnce(&mut BlobConfig),
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let addr = OnionV3Addr::from_public_key([seed; 32]);
        let mut cfg = BlobConfig::default();
        cfg.storage.dir = dir.path().join("blob");
        cfg.server.onion = Some(addr.to_string());
        cfg.pow.upload_min_bits = 0;
        tweak(&mut cfg);
        let server = BlobServer::open(cfg).unwrap();
        let sock = dir.path().join("blob.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        transport.route(PeerAddr::OnionV3(addr), 80, &sock);

        let reqs = Arc::new(Mutex::new(Vec::new()));
        let srv = server.clone();
        let log = reqs.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let srv = srv.clone();
                let log = log.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    loop {
                        match stream.read(&mut tmp).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                buf.extend_from_slice(&tmp[..n]);
                                if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 16384 {
                                    break;
                                }
                            }
                        }
                    }
                    if let Some(rec) = parse_request_head(&buf) {
                        log.lock().unwrap().push(rec);
                    }
                    ungov_blob::http::serve(
                        srv,
                        PrefixedStream {
                            prefix: buf,
                            pos: 0,
                            inner: stream,
                        },
                    )
                    .await;
                });
            }
        });

        let base = OnionHttpBase::from_parts(addr, 80).unwrap();
        Self {
            addr,
            base,
            server,
            reqs,
            _dir: dir,
        }
    }

    fn requests(&self) -> Vec<RecordedHttpReq> {
        self.reqs.lock().unwrap().clone()
    }
}

fn parse_request_head(buf: &[u8]) -> Option<RecordedHttpReq> {
    let end = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&buf[..end]).ok()?;
    let mut lines = head.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_owned();
    let path = parts.next()?.to_owned();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let auth_pubkey = headers.get("authorization").and_then(|val| {
        let token = val.strip_prefix("Nostr ")?.trim();
        let raw = URL_SAFE_NO_PAD.decode(token.as_bytes()).ok()?;
        let ev: Event = serde_json::from_slice(&raw).ok()?;
        Some(ev.pubkey)
    });
    Some(RecordedHttpReq {
        method,
        path,
        headers,
        auth_pubkey,
    })
}

/// Spawn a raw mock HTTP server returning a fixed response bytes payload on every connection.
async fn spawn_mock_http(
    transport: &LoopbackTransport,
    dir: &Path,
    seed: u8,
    response: Vec<u8>,
) -> (OnionV3Addr, OnionHttpBase, Arc<Mutex<usize>>) {
    let addr = OnionV3Addr::from_public_key([seed; 32]);
    let sock = dir.join(format!("mock-{seed}.sock"));
    let listener = UnixListener::bind(&sock).unwrap();
    transport.route(PeerAddr::OnionV3(addr), 80, &sock);
    let hits = Arc::new(Mutex::new(0usize));
    let h = hits.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let resp = response.clone();
            let h = h.clone();
            tokio::spawn(async move {
                *h.lock().unwrap() += 1;
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let _ = stream.write_all(&resp).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    let base = OnionHttpBase::from_parts(addr, 80).unwrap();
    (addr, base, hits)
}

fn core_with(dir: &Path, transport: Arc<dyn Transport>) -> Core {
    let mut core = Core::new(dir).unwrap();
    core.create(&SecretString::from("pw"), vault::FLOOR)
        .unwrap();
    core.set_policy(Policy {
        preset: FAST,
        pow_bits: 0,
        wrap_pow_bits: 0,
    });
    core.set_blossom_pow_bits(0);
    core.start_sync(
        transport,
        EngineConfig {
            preset: FAST,
            ..Default::default()
        },
    )
    .unwrap();
    core
}

/// Build a JPEG with EXIF orientation=6 (Rotate90), GPS metadata, XMP, ICC, IPTC, and COM.
fn dirty_jpeg(width: u32, height: u32) -> Vec<u8> {
    let img = ImageBuffer::from_fn(width, height, |x, y| {
        Rgb([((x * 7) % 255) as u8, ((y * 11) % 255) as u8, 88])
    });
    let mut base = Vec::new();
    JpegEncoder::new_with_quality(&mut base, 95)
        .encode(img.as_raw(), width, height, ExtendedColorType::Rgb8)
        .unwrap();
    let mut exif = Vec::new();
    exif.extend_from_slice(b"Exif\0\0II");
    exif.extend_from_slice(&42u16.to_le_bytes());
    exif.extend_from_slice(&8u32.to_le_bytes());
    exif.extend_from_slice(&2u16.to_le_bytes());
    exif.extend_from_slice(&0x0112u16.to_le_bytes());
    exif.extend_from_slice(&3u16.to_le_bytes());
    exif.extend_from_slice(&1u32.to_le_bytes());
    exif.extend_from_slice(&6u16.to_le_bytes()); // Orientation 6 = Rotate90
    exif.extend_from_slice(&0u16.to_le_bytes());
    let secret = b"EXIF_GPS_SECRET_41N_29E\0";
    exif.extend_from_slice(&0x010Eu16.to_le_bytes());
    exif.extend_from_slice(&2u16.to_le_bytes());
    exif.extend_from_slice(&(secret.len() as u32).to_le_bytes());
    exif.extend_from_slice(&38u32.to_le_bytes());
    exif.extend_from_slice(&0u32.to_le_bytes());
    exif.extend_from_slice(secret);

    let seg = |m: u8, data: &[u8]| {
        let mut s = vec![0xFF, m];
        s.extend_from_slice(&((data.len() + 2) as u16).to_be_bytes());
        s.extend_from_slice(data);
        s
    };
    let mut out = base[..2].to_vec();
    out.extend_from_slice(&seg(0xE1, &exif));
    out.extend_from_slice(&seg(0xE1, b"http://ns.adobe.com/xap/1.0/\0XMP_SECRET"));
    out.extend_from_slice(&seg(0xE2, b"ICC_PROFILE\0ICC_SECRET"));
    out.extend_from_slice(&seg(0xED, b"Photoshop 3.0\0IPTC_SECRET"));
    out.extend_from_slice(&seg(0xFE, b"COM_SECRET"));
    out.extend_from_slice(&base[2..]);
    out
}

async fn wait_for(mut cond: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < deadline {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("condition not reached within timeout");
}

#[tokio::test]
async fn upload_strip_publish_sync_and_explicit_fetch_end_to_end() {
    let net = harness::Net::new(1).await;
    let relay_url = net.relays[0].url.clone();
    let rec_a = RecordingTransport::new(net.transport.clone());
    let rec_b = RecordingTransport::new(net.transport.clone());

    let blob1 = TestBlobServer::start(&net.transport, 51, |_| {}).await;
    let blob2 = TestBlobServer::start(&net.transport, 52, |_| {}).await;

    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let mut alice = core_with(dir_a.path(), rec_a.clone());
    let mut bob = core_with(dir_b.path(), rec_b.clone());

    let a_id = alice.identity_create(Some("alice")).unwrap();
    let b_id = bob.identity_create(Some("bob")).unwrap();
    alice
        .relay_add(a_id.id, &relay_url, true, true, false)
        .unwrap();
    bob.relay_add(b_id.id, &relay_url, true, true, false)
        .unwrap();
    bob.follow_add(b_id.id, &a_id.pubkey.to_hex()).unwrap();

    // Alice configures 2 Blossom servers (publishes kind:10063).
    alice
        .media_server_add(a_id.id, &blob1.base, BlossomAuthMode::Ephemeral)
        .unwrap();
    alice
        .media_server_add(a_id.id, &blob2.base, BlossomAuthMode::Ephemeral)
        .unwrap();

    // Alice uploads a dirty 40x20 EXIF-rotated JPEG -> upright 20x40 clean JPEG on both servers.
    let uploaded = alice
        .media_upload_public(a_id.id, dirty_jpeg(40, 20), UploadPurpose::Post)
        .await
        .unwrap();
    assert_eq!((uploaded.width, uploaded.height), (20, 40));
    assert_eq!(uploaded.mime, "image/jpeg");
    assert_eq!(uploaded.fallbacks.len(), 1);
    assert!(uploaded.failed_servers.is_empty());

    // INV-6 & INV-7: distinct ephemeral pubkey per (blob, server), never Alice's identity pubkey,
    // and distinct retired Oneshot IsolationKeys.
    let reqs1 = blob1.requests();
    let reqs2 = blob2.requests();
    assert_eq!(reqs1.len(), 1);
    assert_eq!(reqs2.len(), 1);
    let pk1 = reqs1[0].auth_pubkey.expect("BUD-11 auth on server 1");
    let pk2 = reqs2[0].auth_pubkey.expect("BUD-11 auth on server 2");
    assert_ne!(pk1, a_id.pubkey, "upload must not use identity pubkey");
    assert_ne!(pk2, a_id.pubkey, "upload must not use identity pubkey");
    assert_ne!(pk1, pk2, "separate ephemeral keypair per (blob, server)");

    let c1 = rec_a.connects_to(blob1.addr);
    let c2 = rec_a.connects_to(blob2.addr);
    assert_eq!(c1.len(), 1);
    assert_eq!(c2.len(), 1);
    assert_ne!(c1[0], c2[0], "distinct Oneshot isolation keys");
    assert!(rec_a.is_retired(&c1[0]));
    assert!(rec_a.is_retired(&c2[0]));

    // Verify stored blob on disk on blob1 has zero leaked EXIF/XMP/ICC/IPTC/COM bytes.
    let stored_path = blob1.server.store().blob_path(&uploaded.sha256).unwrap();
    let stored_bytes = std::fs::read(stored_path).unwrap();
    for secret in [
        b"EXIF_GPS_SECRET".as_slice(),
        b"XMP_SECRET",
        b"ICC_SECRET",
        b"IPTC_SECRET",
        b"COM_SECRET",
    ] {
        assert!(!stored_bytes.windows(secret.len()).any(|w| w == secret));
    }

    // Alice publishes kind:20 picture post, kind:1 note with imeta, kind:1111 community post,
    // and kind:0 profile with onion avatar.
    let uref = UploadRef {
        sha256: uploaded.sha256.clone(),
        alt: Some("upright photo".to_owned()),
    };
    let pic_id = alice
        .picture_publish(
            a_id.id,
            "Sunset",
            "Nice view",
            std::slice::from_ref(&uref),
            None,
        )
        .unwrap();
    let note_id = alice
        .post_with_media(a_id.id, "Check this out", None, std::slice::from_ref(&uref))
        .unwrap();
    let (comm_id, _) = alice
        .community_create(
            a_id.id,
            "photos",
            "Photos",
            "desc",
            &[],
            std::slice::from_ref(&relay_url),
        )
        .unwrap();
    bob.community_join(b_id.id, &comm_id).unwrap();
    let comm_post_id = alice
        .community_post_with_media(
            a_id.id,
            &comm_id,
            "In community",
            None,
            std::slice::from_ref(&uref),
        )
        .unwrap();
    alice
        .profile_set_with_media(a_id.id, Some("Alice"), Some("hi"), Some(&uref), None)
        .unwrap();

    // Wait for Bob to receive all four events + kind:10063 via standing Feed sync.
    wait_for(|| {
        let home = bob.home(b_id.id, None, 20).unwrap();
        let has_pic = home
            .notes
            .iter()
            .any(|n| n.id == pic_id && n.kind == KIND_PICTURE);
        let has_note = home.notes.iter().any(|n| n.id == note_id);
        let prof = bob.profile(&a_id.pubkey).unwrap();
        let comm_posts = bob.community_posts(b_id.id, &comm_id, None, 20).unwrap();
        let has_comm = comm_posts.posts.iter().any(|p| p.id == comm_post_id);
        has_pic && has_note && has_comm && prof.author.picture.is_some()
    })
    .await;

    // INV-4: Receiving/ingesting picture post, note attachment, community post, and avatar MUST
    // trigger ZERO HTTP connections to any Blossom server!
    assert_eq!(rec_b.connects_to(blob1.addr).len(), 0);
    assert_eq!(rec_b.connects_to(blob2.addr).len(), 0);

    // Inspect Bob's views.
    let home = bob.home(b_id.id, None, 20).unwrap();
    let pic_view = home.notes.iter().find(|n| n.id == pic_id).unwrap();
    assert_eq!(pic_view.title.as_deref(), Some("Sunset"));
    assert_eq!(pic_view.media.len(), 1);
    assert_eq!(pic_view.media[0].alt.as_deref(), Some("upright photo"));
    assert_eq!(pic_view.media[0].dim, Some((20, 40)));

    let comm_page = bob.community_posts(b_id.id, &comm_id, None, 20).unwrap();
    let cp = comm_page
        .posts
        .iter()
        .find(|p| p.id == comm_post_id)
        .unwrap();
    assert_eq!(cp.media.len(), 1);
    assert_eq!(cp.media[0].sha256, uploaded.sha256);

    // Bob explicitly fetches the kind:20 image -> fresh retired Oneshot circuit, zero auth/UA headers.
    let meta = bob
        .media_fetch_public(
            b_id.id,
            &PublicFetchTarget::EventAttachment {
                event_id: pic_id,
                ord: 0,
            },
            FetchMode::Explicit,
        )
        .await
        .unwrap();
    assert_eq!((meta.width, meta.height), (20, 40));
    assert_eq!(meta.mime, "image/jpeg");

    let b_conns = rec_b.connects_to(blob1.addr);
    assert_eq!(b_conns.len(), 1);
    assert!(rec_b.is_retired(&b_conns[0]));

    let get_req = blob1
        .requests()
        .into_iter()
        .find(|r| r.method == "GET")
        .expect("GET request logged");
    assert!(get_req.path.contains(&uploaded.sha256));
    assert!(!get_req.headers.contains_key("authorization"));
    assert!(!get_req.headers.contains_key("user-agent"));
    assert!(!get_req.headers.contains_key("accept-language"));

    // Explicit fetch on Alice's ProfilePicture hits the same public cache (same sha256) with 0 new conns.
    let pic_meta = bob
        .media_fetch_public(
            b_id.id,
            &PublicFetchTarget::ProfilePicture {
                pubkey: a_id.pubkey,
            },
            FetchMode::Explicit,
        )
        .await
        .unwrap();
    assert_eq!(pic_meta.plaintext_sha256, uploaded.sha256);
    assert_eq!(rec_b.connects_to(blob1.addr).len(), 1);

    // Bob replies to Alice's kind:20 picture post -> social::thread includes both kind:20 root & reply.
    let reply_id = bob.post(b_id.id, "Great shot!", Some(&pic_id)).unwrap();
    let thread = bob.thread_local(b_id.id, &pic_id).unwrap();
    assert_eq!(thread.root, pic_id);
    assert_eq!(thread.notes.len(), 2);
    assert_eq!(thread.notes[0].kind, KIND_PICTURE);
    assert_eq!(thread.notes[1].id, reply_id);

    // Second fetch hits Bob's encrypted cache with ZERO new HTTP connections!
    let cached_meta = bob
        .media_fetch_public(
            b_id.id,
            &PublicFetchTarget::EventAttachment {
                event_id: pic_id,
                ord: 0,
            },
            FetchMode::Explicit,
        )
        .await
        .unwrap();
    assert_eq!(cached_meta, meta);
    assert_eq!(rec_b.connects_to(blob1.addr).len(), 1);
    let cached_blob = bob
        .media_cache_get(
            b_id.id,
            &CacheScope::Public {
                sha256: uploaded.sha256.clone(),
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(cached_blob.bytes, stored_bytes);

    alice.lock().await;
    bob.lock().await;
}

#[tokio::test]
async fn auto_fetch_gating_and_forged_size_abort() {
    let net = harness::Net::new(1).await;
    let relay_url = net.relays[0].url.clone();
    let rec_b = RecordingTransport::new(net.transport.clone());

    let blob = TestBlobServer::start(&net.transport, 53, |_| {}).await;
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let mut alice = core_with(dir_a.path(), net.transport.clone());
    let mut bob = core_with(dir_b.path(), rec_b.clone());

    let a_id = alice.identity_create(Some("alice")).unwrap();
    let b_id = bob.identity_create(Some("bob")).unwrap();
    alice
        .relay_add(a_id.id, &relay_url, true, true, false)
        .unwrap();
    bob.relay_add(b_id.id, &relay_url, true, true, false)
        .unwrap();
    alice
        .media_server_add(a_id.id, &blob.base, BlossomAuthMode::Ephemeral)
        .unwrap();

    let up = alice
        .media_upload_public(a_id.id, dirty_jpeg(32, 32), UploadPurpose::Post)
        .await
        .unwrap();
    let uref = UploadRef {
        sha256: up.sha256.clone(),
        alt: None,
    };
    let normal_pic = alice
        .picture_publish(a_id.id, "Normal", "hi", std::slice::from_ref(&uref), None)
        .unwrap();
    let cw_pic = alice
        .picture_publish(
            a_id.id,
            "Sensitive",
            "cw",
            std::slice::from_ref(&uref),
            Some("spoilers"),
        )
        .unwrap();

    // Wait for BOTH events to be committed by the relay (`sent >= 1`), then Bob fetches via relay_view.
    wait_for(|| {
        let st = alice.store().unwrap();
        let d1 = st
            .event_delivery(a_id.id, &normal_pic, "identity")
            .unwrap()
            .is_some_and(|d| d.sent >= 1);
        let d2 = st
            .event_delivery(a_id.id, &cw_pic, "identity")
            .unwrap()
            .is_some_and(|d| d.sent >= 1);
        d1 && d2
    })
    .await;
    bob.relay_view(b_id.id, &relay_url, None, 20).await.unwrap();

    // 1. Default max_bytes = 0 -> AutoFetchDisabled (0 connections).
    let err = bob
        .media_fetch_public(
            b_id.id,
            &PublicFetchTarget::EventAttachment {
                event_id: normal_pic,
                ord: 0,
            },
            FetchMode::Auto { max_bytes: 0 },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        Error::Media(MediaError::Denied(FetchDenyReason::AutoFetchDisabled))
    ));

    // 2. Stranger (Alice not followed by Bob) -> StrangerRequiresClick (0 connections).
    let err = bob
        .media_fetch_public(
            b_id.id,
            &PublicFetchTarget::EventAttachment {
                event_id: normal_pic,
                ord: 0,
            },
            FetchMode::Auto {
                max_bytes: MAX_BLOB_BYTES as u64,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        Error::Media(MediaError::Denied(FetchDenyReason::StrangerRequiresClick))
    ));
    assert_eq!(rec_b.connects_to(blob.addr).len(), 0);

    // Bob follows Alice now.
    bob.follow_add(b_id.id, &a_id.pubkey.to_hex()).unwrap();

    // 3. Content-warning post -> ContentWarningRequiresClick even when followed!
    let err = bob
        .media_fetch_public(
            b_id.id,
            &PublicFetchTarget::EventAttachment {
                event_id: cw_pic,
                ord: 0,
            },
            FetchMode::Auto {
                max_bytes: MAX_BLOB_BYTES as u64,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        Error::Media(MediaError::Denied(
            FetchDenyReason::ContentWarningRequiresClick
        ))
    ));

    // 4. Declared size exceeds cap -> ExceedsAutoFetchCap (0 connections).
    let err = bob
        .media_fetch_public(
            b_id.id,
            &PublicFetchTarget::EventAttachment {
                event_id: normal_pic,
                ord: 0,
            },
            FetchMode::Auto { max_bytes: 10 },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        Error::Media(MediaError::Denied(FetchDenyReason::ExceedsAutoFetchCap))
    ));
    assert_eq!(rec_b.connects_to(blob.addr).len(), 0);

    // 5. Sizeless public post from followed author -> SizeUnknownRequiresClick (0 connections).
    let fake_keys = Keys::generate();
    bob.follow_add(b_id.id, &fake_keys.public_key().to_hex())
        .unwrap();
    let sizeless_ev = EventBuilder::new(Kind::TextNote, "no size")
        .tags([Tag::parse([
            "imeta",
            &format!("url {}", up.url),
            "m image/jpeg",
            &format!("x {}", up.sha256),
        ])
        .unwrap()])
        .finalize(&fake_keys)
        .unwrap();
    {
        let mut st = bob.store().unwrap();
        ungov_core::ingest::ingest(&mut st, &sizeless_ev.as_json(), None, 1_900_000_000).unwrap();
    }
    let err = bob
        .media_fetch_public(
            b_id.id,
            &PublicFetchTarget::EventAttachment {
                event_id: sizeless_ev.id,
                ord: 0,
            },
            FetchMode::Auto {
                max_bytes: MAX_BLOB_BYTES as u64,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        Error::Media(MediaError::Denied(
            FetchDenyReason::SizeUnknownRequiresClick
        ))
    ));
    assert_eq!(rec_b.connects_to(blob.addr).len(), 0);

    // 6. Forged small `size` (declares 100 bytes, mock server streams 4096 bytes) under
    // Auto { max_bytes: 512 } -> aborts on wire with TooLarge, nothing cached!
    let mock_dir = tempfile::tempdir().unwrap();
    let big_body = vec![0xABu8; 4096];
    let mut raw_resp =
        b"HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nConnection: close\r\n\r\n".to_vec();
    raw_resp.extend_from_slice(&big_body);
    let (mock_addr, mock_base, _) =
        spawn_mock_http(&net.transport, mock_dir.path(), 54, raw_resp).await;
    let forged_hash = "d".repeat(64);
    let forged_url = mock_base.blob_url(&forged_hash, Some("jpg")).unwrap();
    let forged_ev = EventBuilder::new(Kind::TextNote, "forged size")
        .tags([Tag::parse([
            "imeta",
            &format!("url {forged_url}"),
            "m image/jpeg",
            &format!("x {forged_hash}"),
            "size 100",
        ])
        .unwrap()])
        .finalize(&fake_keys)
        .unwrap();
    {
        let mut st = bob.store().unwrap();
        ungov_core::ingest::ingest(&mut st, &forged_ev.as_json(), None, 1_900_000_000).unwrap();
    }
    let err = bob
        .media_fetch_public(
            b_id.id,
            &PublicFetchTarget::EventAttachment {
                event_id: forged_ev.id,
                ord: 0,
            },
            FetchMode::Auto { max_bytes: 512 },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        Error::Media(MediaError::Blossom(BlossomError::TooLarge { max: 512 }))
    ));
    assert!(
        bob.media_cache_meta(
            b_id.id,
            &CacheScope::Public {
                sha256: forged_hash
            }
        )
        .unwrap()
        .is_none()
    );
    assert_eq!(rec_b.connects_to(mock_addr).len(), 1);

    // 7. Honest followed post within Auto cap succeeds!
    let ok_meta = bob
        .media_fetch_public(
            b_id.id,
            &PublicFetchTarget::EventAttachment {
                event_id: normal_pic,
                ord: 0,
            },
            FetchMode::Auto {
                max_bytes: MAX_BLOB_BYTES as u64,
            },
        )
        .await
        .unwrap();
    assert_eq!(ok_meta.mime, "image/jpeg");

    alice.lock().await;
    bob.lock().await;
}

#[tokio::test]
async fn fallback_servers_and_explicit_kind_10063_lookup() {
    let net = harness::Net::new(1).await;
    let relay_url = net.relays[0].url.clone();

    // Server 61 is unreachable (never started); server 62 holds the blob.
    let dead_base = OnionHttpBase::from_parts(OnionV3Addr::from_public_key([61; 32]), 80).unwrap();
    let live_blob = TestBlobServer::start(&net.transport, 62, |_| {}).await;

    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let mut alice = core_with(dir_a.path(), net.transport.clone());
    let mut bob = core_with(dir_b.path(), net.transport.clone());

    // Author with known keys: publish their kind:10063 (pointing to live_blob) to the relay
    // using an imported identity on Alice's vault, then craft a post pointing ONLY at dead_base.
    let author_keys = Keys::generate();
    let ncrypt = nostr::nips::nip49::EncryptedSecretKey::new(
        author_keys.secret_key(),
        "test",
        12,
        nostr::nips::nip49::KeySecurity::Medium,
    )
    .unwrap()
    .to_bech32()
    .unwrap();
    let a_id = alice
        .import_identity(&ncrypt, &SecretString::from("test"), Some("alice"))
        .unwrap();
    let b_id = bob.identity_create(Some("bob")).unwrap();
    alice
        .relay_add(a_id.id, &relay_url, true, true, false)
        .unwrap();
    bob.relay_add(b_id.id, &relay_url, true, true, false)
        .unwrap();

    // Alice publishes kind:10063 listing live_blob, uploads image there.
    let list_id = alice
        .media_server_add(a_id.id, &live_blob.base, BlossomAuthMode::Ephemeral)
        .unwrap();
    let up = alice
        .media_upload_public(a_id.id, dirty_jpeg(24, 24), UploadPurpose::Post)
        .await
        .unwrap();
    // Wait until Alice's kind:10063 is committed on the relay (`sent >= 1`).
    wait_for(|| {
        alice
            .store()
            .unwrap()
            .event_delivery(a_id.id, &list_id, "identity")
            .unwrap()
            .is_some_and(|d| d.sent >= 1)
    })
    .await;

    // Craft a post signed by Alice's key pointing ONLY at the dead server (no fallback tag).
    // Bob does NOT follow Alice and does NOT have Alice's kind:10063 locally yet!
    let dead_url = dead_base.blob_url(&up.sha256, Some("jpg")).unwrap();
    let post = EventBuilder::new(Kind::TextNote, "dead primary")
        .tags([Tag::parse([
            "imeta",
            &format!("url {dead_url}"),
            "m image/jpeg",
            &format!("x {}", up.sha256),
            &format!("size {}", up.size),
        ])
        .unwrap()])
        .finalize(&author_keys)
        .unwrap();
    {
        let mut st = bob.store().unwrap();
        ungov_core::ingest::ingest(&mut st, &post.as_json(), None, 1_900_000_000).unwrap();
        assert!(!st.has_author_blossom_list(&a_id.pubkey).unwrap());
    }

    // Explicit fetch fails on dead primary -> performs bounded Oneshot kind:10063 lookup ->
    // discovers live_blob -> downloads and verifies the blob!
    let meta = bob
        .media_fetch_public(
            b_id.id,
            &PublicFetchTarget::EventAttachment {
                event_id: post.id,
                ord: 0,
            },
            FetchMode::Explicit,
        )
        .await
        .unwrap();
    assert_eq!(meta.plaintext_sha256, up.sha256);
    assert!(
        bob.store()
            .unwrap()
            .has_author_blossom_list(&a_id.pubkey)
            .unwrap()
    );

    alice.lock().await;
    bob.lock().await;
}

#[tokio::test]
async fn tamper_redirect_and_pow_retry_and_ceiling() {
    let net = harness::Net::new(1).await;
    let mock_dir = tempfile::tempdir().unwrap();
    let rec = RecordingTransport::new(net.transport.clone());

    // 1. Tampered body server (returns valid-looking bytes whose SHA-256 doesn't match)
    let tamper_body = b"NOT_THE_EXPECTED_IMAGE_BYTES";
    let tamper_resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        tamper_body.len()
    )
    .into_bytes();
    let mut tamper_full = tamper_resp;
    tamper_full.extend_from_slice(tamper_body);
    let (_, tamper_base, _) =
        spawn_mock_http(&net.transport, mock_dir.path(), 71, tamper_full).await;

    // 2. 302 Redirect server
    let redir_resp =
        b"HTTP/1.1 302 Found\r\nLocation: http://example.com/evil.jpg\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .to_vec();
    let (_, redir_base, _) = spawn_mock_http(&net.transport, mock_dir.path(), 72, redir_resp).await;

    // 3. Real Blossom server demanding 10 bits PoW (client default set to 0 -> triggers 1 retry!)
    let pow_srv = TestBlobServer::start(&net.transport, 73, |cfg| {
        cfg.pow.upload_min_bits = 10;
    })
    .await;

    // 4. Mock server demanding 25 bits (> 24 client ceiling) -> refused with 0 retries!
    let high_pow_resp =
        b"HTTP/1.1 403 Forbidden\r\nX-Required-PoW: 25\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .to_vec();
    let (_, high_pow_base, high_pow_hits) =
        spawn_mock_http(&net.transport, mock_dir.path(), 74, high_pow_resp).await;

    let dir = tempfile::tempdir().unwrap();
    let mut core = core_with(dir.path(), rec.clone());
    let id = core.identity_create(Some("tester")).unwrap();

    // Tampered download rejected with HashMismatch.
    let expected_hash = "e".repeat(64);
    let tamper_url = tamper_base.blob_url(&expected_hash, Some("jpg")).unwrap();
    let t_dyn: Arc<dyn Transport> = rec.clone();
    let err =
        ungov_core::media::blossom::get_blob(&t_dyn, &tamper_url, &expected_hash, MAX_BLOB_BYTES)
            .await
            .unwrap_err();
    assert!(matches!(err, BlossomError::HashMismatch));

    // 302 redirect refused with RedirectRefused(302).
    let redir_url = redir_base.blob_url(&expected_hash, Some("jpg")).unwrap();
    let err =
        ungov_core::media::blossom::get_blob(&t_dyn, &redir_url, &expected_hash, MAX_BLOB_BYTES)
            .await
            .unwrap_err();
    assert!(matches!(err, BlossomError::RedirectRefused(302)));

    // PoW retry: client default=0, server demands 10 -> 2 requests on 2 distinct retired circuits, succeeds!
    core.media_server_add(id.id, &pow_srv.base, BlossomAuthMode::Ephemeral)
        .unwrap();
    let up = core
        .media_upload_public(id.id, dirty_jpeg(20, 20), UploadPurpose::Post)
        .await
        .unwrap();
    assert_eq!(pow_srv.requests().len(), 2, "initial attempt + 1 PoW retry");
    let pow_conns = rec.connects_to(pow_srv.addr);
    assert_eq!(pow_conns.len(), 2);
    assert_ne!(
        pow_conns[0], pow_conns[1],
        "retry uses a fresh Oneshot circuit"
    );
    assert!(rec.is_retired(&pow_conns[0]) && rec.is_retired(&pow_conns[1]));

    // >24 bits PoW demand refused without retry!
    let err = ungov_core::media::blossom::upload_blob(
        &t_dyn,
        &high_pow_base,
        b"abc",
        &up.sha256,
        "image/jpeg",
        &Keys::generate(),
        0,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, BlossomError::PowTooHigh(25)));
    assert_eq!(*high_pow_hits.lock().unwrap(), 1, "must not retry >24 bits");

    // Malicious Blossom server returning tracking path prefix or hashless URL in Blob Descriptor
    // is rejected (INV-5, INV-6, INV-7).
    let track_addr = OnionV3Addr::from_public_key([75; 32]);
    let track_json = serde_json::json!({
        "url": format!("http://{track_addr}/track-99/{}.jpg", up.sha256),
        "sha256": up.sha256,
        "size": 3,
        "type": "image/jpeg",
        "uploaded": 1_700_000_000u64,
    })
    .to_string();
    let track_resp = format!(
        "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{track_json}",
        track_json.len()
    )
    .into_bytes();
    let (_, track_base, _) = spawn_mock_http(&net.transport, mock_dir.path(), 75, track_resp).await;
    let err = ungov_core::media::blossom::upload_blob(
        &t_dyn,
        &track_base,
        b"abc",
        &up.sha256,
        "image/jpeg",
        &Keys::generate(),
        0,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, BlossomError::BadDescriptor(_)));

    let hashless_addr = OnionV3Addr::from_public_key([76; 32]);
    let hashless_json = serde_json::json!({
        "url": format!("http://{hashless_addr}/track-99"),
        "sha256": up.sha256,
        "size": 3,
        "type": "image/jpeg",
        "uploaded": 1_700_000_000u64,
    })
    .to_string();
    let hashless_resp = format!(
        "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{hashless_json}",
        hashless_json.len()
    )
    .into_bytes();
    let (_, hashless_base, _) =
        spawn_mock_http(&net.transport, mock_dir.path(), 76, hashless_resp).await;
    let err = ungov_core::media::blossom::upload_blob(
        &t_dyn,
        &hashless_base,
        b"abc",
        &up.sha256,
        "image/jpeg",
        &Keys::generate(),
        0,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, BlossomError::BadDescriptor(_)));

    core.lock().await;
}

#[tokio::test]
async fn delete_cross_identity_isolation_and_encrypted_erasure() {
    let net = harness::Net::new(1).await;
    let blob1 = TestBlobServer::start(&net.transport, 81, |_| {}).await;
    let blob2 = TestBlobServer::start(&net.transport, 82, |_| {}).await;

    let dir = tempfile::tempdir().unwrap();
    let mut core = core_with(dir.path(), net.transport.clone());
    let id1 = core.identity_create(Some("one")).unwrap();
    let id2 = core.identity_create(Some("two")).unwrap();

    core.media_server_add(id1.id, &blob1.base, BlossomAuthMode::Ephemeral)
        .unwrap();
    core.media_server_add(id1.id, &blob2.base, BlossomAuthMode::Ephemeral)
        .unwrap();

    let uploaded = core
        .media_upload_public(id1.id, dirty_jpeg(30, 30), UploadPurpose::Post)
        .await
        .unwrap();
    let scope = CacheScope::Public {
        sha256: uploaded.sha256.clone(),
    };
    let clean_bytes = core.media_cache_get(id1.id, &scope).unwrap().unwrap().bytes;

    // INV-6: Sibling identity id2 MUST NOT hit id1's cache or publish id1's UploadRef!
    assert!(core.media_cache_meta(id2.id, &scope).unwrap().is_none());
    let err = core
        .picture_publish(
            id2.id,
            "Stolen ref",
            "nope",
            &[UploadRef {
                sha256: uploaded.sha256.clone(),
                alt: None,
            }],
            None,
        )
        .unwrap_err();
    assert!(matches!(err, Error::Invalid(_)));

    // INV-6 / P-6: Sibling identity id2 MUST NOT read id1's local kind:10063 servers or trigger a
    // relay lookup for id1's kind:10063 when fetching an attachment authored by id1!
    let pic_id = core
        .picture_publish(
            id1.id,
            "Mine",
            "caption",
            &[UploadRef {
                sha256: uploaded.sha256.clone(),
                alt: None,
            }],
            None,
        )
        .unwrap();
    let plan = core
        .prepare_public_fetch(
            id2.id,
            &PublicFetchTarget::EventAttachment {
                event_id: pic_id,
                ord: 0,
            },
            FetchMode::Explicit,
        )
        .unwrap();
    match plan {
        ungov_core::media::FetchPlan::Download(job) => {
            assert!(
                !job.allow_10063_lookup,
                "never query relays for sibling 10063"
            );
            // Only primary URL + explicit fallback from the event's own imeta (no extra 10063 URLs).
            assert_eq!(job.candidates.len(), 2);
        }
        other => panic!("expected Download plan, got {other:?}"),
    }
    assert!(
        core.fetch_author_blossom_servers(id2.id, &id1.pubkey)
            .unwrap()
            .is_none(),
        "fetch_author_blossom_servers must refuse sibling vault identities"
    );

    // INV-8: Scan every file under `<data_dir>` for plaintext JPEG bytes -> zero matches!
    let needle = &clean_bytes[..32.min(clean_bytes.len())];
    fn assert_no_plaintext(dir: &Path, needle: &[u8]) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                assert_no_plaintext(&path, needle);
            } else {
                let data = std::fs::read(&path).unwrap();
                assert!(
                    !data.windows(needle.len()).any(|w| w == needle),
                    "plaintext media bytes leaked in {}",
                    path.display()
                );
            }
        }
    }
    assert_no_plaintext(dir.path(), needle);

    // Delete removes local cache AND deletes blobs from BOTH servers using per-server ephemeral keys!
    let (deleted_n, failed) = core.media_delete(id1.id, &uploaded.sha256).await.unwrap();
    assert_eq!(deleted_n, 2);
    assert!(failed.is_empty());
    assert!(core.media_cache_meta(id1.id, &scope).unwrap().is_none());
    let t_dyn: Arc<dyn Transport> = net.transport.clone();
    assert!(matches!(
        ungov_core::media::blossom::get_blob(
            &t_dyn,
            &uploaded.url,
            &uploaded.sha256,
            MAX_BLOB_BYTES
        )
        .await,
        Err(BlossomError::HttpStatus(404))
    ));
    assert!(matches!(
        ungov_core::media::blossom::get_blob(
            &t_dyn,
            &uploaded.fallbacks[0],
            &uploaded.sha256,
            MAX_BLOB_BYTES
        )
        .await,
        Err(BlossomError::HttpStatus(404))
    ));

    // Re-populate id1's media cache, then delete_identity -> `<data_dir>/media/1.db` + wal/shm gone!
    let _ = core
        .media_upload_public(id1.id, dirty_jpeg(16, 16), UploadPurpose::Avatar)
        .await
        .unwrap();
    assert!(
        dir.path()
            .join("media")
            .join(format!("{}.db", id1.id))
            .exists()
    );
    core.delete_identity(id1.id, &SecretString::from("pw"))
        .unwrap();
    for suffix in ["", "-wal", "-shm", "-journal"] {
        assert!(
            !dir.path()
                .join("media")
                .join(format!("{}.db{suffix}", id1.id))
                .exists(),
            "deleted identity's media db{suffix} must be removed"
        );
    }

    core.lock().await;
}
