//! Multi-vault loopback integration tests for Phase 8 Task 4 (`docs/MEDIA_DESIGN.md` §6–§8):
//! - Marmot encrypted group media (`0x800b`, `encrypted-media-v2`): E2E, ciphertext opacity,
//!   ephemeral BUD-11 auth, zero HTTP on sync, EXIF stripping, encrypted-at-rest, cross-scope
//! - Epoch-drift retry (`expected_epoch: Some(pin)`), join-after-epoch & post-removal confidentiality
//! - Tamper resistance, attachment-local `imeta` validation, invalidation cleanup, `delete` vs `keep`
//! - Marmot encrypted group avatars (`0x8002`) & admin-only `group_media_servers_set`
//! - NIP-17 `kind:15` DM encrypted images: E2E, auto-fetch gating, tamper rejection, bare kind-15 reject

mod harness;

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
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
use secrecy::SecretString;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::UnixListener;
use tokio::sync::watch;
use ungov_blob::config::Config as BlobConfig;
use ungov_blob::server::BlobServer;
use ungov_core::groups::HistoryRule;
use ungov_core::media::crypto::{
    MediaCryptoError, decrypt_marmot_v2, derive_marmot_v2_file_key, hex_decode_fixed, hex_encode,
};
use ungov_core::media::{
    BlossomAuthMode, BlossomError, CacheScope, DmMediaTarget, FetchDenyReason, FetchMode,
    GroupFetchMode, GroupMediaSendOutcome, GroupMediaTarget, MediaError, StagedAttachment,
    run_group_media_upload, sanitize_group_attachments,
};
use ungov_core::sync::EngineConfig;
use ungov_core::sync::conn::RelayConn;
use ungov_core::{Core, Error, Identity, Policy, vault};
use ungov_proto::media::KIND_DM_FILE;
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
    #[allow(dead_code)]
    path: String,
    headers: HashMap<String, String>,
    auth_pubkey: Option<PublicKey>,
}

struct TestBlobServer {
    addr: OnionV3Addr,
    base: OnionHttpBase,
    blob_dir: PathBuf,
    reqs: Arc<Mutex<Vec<RecordedHttpReq>>>,
    _dir: tempfile::TempDir,
}

impl TestBlobServer {
    async fn start(transport: &LoopbackTransport, seed: u8) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let addr = OnionV3Addr::from_public_key([seed; 32]);
        let blob_dir = dir.path().join("blob");
        let mut cfg = BlobConfig::default();
        cfg.storage.dir = blob_dir.clone();
        cfg.server.onion = Some(addr.to_string());
        cfg.pow.upload_min_bits = 0;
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
            blob_dir,
            reqs,
            _dir: dir,
        }
    }

    fn requests(&self) -> Vec<RecordedHttpReq> {
        self.reqs.lock().unwrap().clone()
    }

    fn stored_blob_bytes(&self, sha256: &str) -> Vec<u8> {
        let p = self
            .blob_dir
            .join("blobs")
            .join(&sha256[..2])
            .join(&sha256[2..4])
            .join(sha256);
        std::fs::read(&p).unwrap_or_else(|e| panic!("missing blob file {}: {e}", p.display()))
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

async fn spawn_mock_http(
    transport: &LoopbackTransport,
    dir: &Path,
    seed: u8,
    response: Vec<u8>,
) -> (OnionV3Addr, OnionHttpBase) {
    let addr = OnionV3Addr::from_public_key([seed; 32]);
    let sock = dir.join(format!("mock-{seed}.sock"));
    let listener = UnixListener::bind(&sock).unwrap();
    transport.route(PeerAddr::OnionV3(addr), 80, &sock);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let resp = response.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let _ = stream.write_all(&resp).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (addr, OnionHttpBase::from_parts(addr, 80).unwrap())
}

fn cfg() -> EngineConfig {
    EngineConfig {
        preset: FAST,
        resync: Duration::from_secs(1),
        poll: Duration::from_millis(100),
        ..EngineConfig::default()
    }
}

async fn member(
    net: &harness::Net,
    transport: Arc<dyn Transport>,
    dir: &Path,
    label: &str,
) -> (Core, Identity) {
    let mut core = Core::new(dir).unwrap();
    core.create(&SecretString::from("pw"), vault::FLOOR)
        .unwrap();
    core.set_policy(Policy {
        preset: FAST,
        pow_bits: 0,
        wrap_pow_bits: 8,
    });
    core.set_blossom_pow_bits(0);
    core.start_sync(transport, cfg()).unwrap();
    let id = core.identity_create(Some(label)).unwrap();
    core.relay_add(id.id, &net.relays[0].url, true, true, true)
        .unwrap();
    core.key_package_refresh(id.id).await.unwrap();
    harness::wait_until("key package and inbox list on relay", || {
        let s = core.store().unwrap();
        let relay = s.relays(id.id).unwrap()[0].id;
        s.outbox_pending(id.id, "identity", relay)
            .unwrap()
            .is_empty()
    })
    .await;
    (core, id)
}

fn mine_welcomes(core: &Core) {
    while let Some(pending) = core.welcome_next().unwrap() {
        core.welcome_finish(pending.mine().unwrap()).unwrap();
    }
}

async fn accept_one(inviter: &Core, core: &mut Core, id: &Identity) -> Vec<u8> {
    harness::wait_until("invitation arrives", || {
        mine_welcomes(inviter);
        !core.group_invites(id.id).unwrap().is_empty()
    })
    .await;
    let invite = core.group_invites(id.id).unwrap().remove(0);
    core.group_accept(id.id, &invite.wrap_id).await.unwrap()
}

async fn settle(cores: &mut [&mut Core], what: &str, cond: impl Fn(&mut [&mut Core]) -> bool) {
    for _ in 0..800 {
        let mut no_pending = true;
        for c in cores.iter_mut() {
            c.group_publish_check().await.unwrap();
            let pass = c.group_process().await.unwrap();
            assert!(pass.failed.is_none(), "{:?}", pass.failed);
            if !c.store().unwrap().mls_pending_all().unwrap().is_empty() {
                no_pending = false;
            }
        }
        if no_pending && cond(cores) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

async fn settle_idle(cores: &mut [&mut Core], what: &str, cond: impl Fn(&mut [&mut Core]) -> bool) {
    for _ in 0..800 {
        let mut all_idle = true;
        for c in cores.iter_mut() {
            c.group_publish_check().await.unwrap();
            let pass = c.group_process().await.unwrap();
            assert!(pass.failed.is_none(), "{:?}", pass.failed);
            if pass.due.is_some() || !c.store().unwrap().mls_pending_all().unwrap().is_empty() {
                all_idle = false;
            }
        }
        if all_idle && cond(cores) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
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

fn dir_contains_bytes(dir: &Path, needle: &[u8]) -> bool {
    fn walk(p: &Path, needle: &[u8]) -> bool {
        let Ok(entries) = std::fs::read_dir(p) else {
            return false;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if walk(&path, needle) {
                    return true;
                }
            } else if let Ok(data) = std::fs::read(&path)
                && data.windows(needle.len()).any(|w| w == needle)
            {
                return true;
            }
        }
        false
    }
    walk(dir, needle)
}

#[tokio::test(flavor = "multi_thread")]
async fn group_encrypted_media_end_to_end_and_opacity() {
    let net = harness::Net::with(1, |cfg| {
        cfg.pow.kind.insert(1059, 8);
    })
    .await;
    let rec_a = RecordingTransport::new(net.transport.clone());
    let rec_b = RecordingTransport::new(net.transport.clone());
    let blob1 = TestBlobServer::start(&net.transport, 61).await;

    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let (mut alice, a_id) = member(&net, rec_a.clone(), dir_a.path(), "alice").await;
    let (mut bob, b_id) = member(&net, rec_b.clone(), dir_b.path(), "bob").await;

    // Alice configures an onion Blossom server before creating the group -> auto-installs 0x800b.
    alice
        .media_server_add(a_id.id, &blob1.base, BlossomAuthMode::Identity)
        .unwrap();

    let gid = alice
        .group_create(
            a_id.id,
            "media-team",
            HistoryRule::Keep,
            &[bob.share(b_id.id).unwrap()],
        )
        .await
        .unwrap();
    assert_eq!(accept_one(&alice, &mut bob, &b_id).await, gid);

    // Wait for Bob's post-join self-update to settle so both are on the same epoch.
    settle_idle(&mut [&mut alice, &mut bob], "initial epoch settle", |cs| {
        let s0 = cs[0].group_list(a_id.id).unwrap();
        let s1 = cs[1].group_list(b_id.id).unwrap();
        !s0.is_empty() && !s1.is_empty() && s0[0].epoch == s1[0].epoch && s0[0].epoch >= 1
    })
    .await;

    let a_sum = alice.group_summary(a_id.id, &gid).unwrap();
    let b_sum = bob.group_summary(b_id.id, &gid).unwrap();
    assert_eq!(a_sum.media_servers, vec![blob1.base.clone()]);
    assert_eq!(b_sum.media_servers, vec![blob1.base.clone()]);

    // Alice sends a dirty 32x24 JPEG (EXIF orientation=6 -> upright 24x32) with OS path filename.
    let raw = dirty_jpeg(32, 24);
    let msg_id = alice
        .group_send_media(
            a_id.id,
            &gid,
            None,
            "look at this",
            vec![StagedAttachment {
                raw: raw.clone(),
                filename: "/home/alice/private/vacation.HEIC".into(),
            }],
        )
        .await
        .unwrap();

    // Sender's own copy has media metadata and cached plaintext immediately.
    let (a_msgs, _) = alice.group_messages(a_id.id, &gid, None, None, 20).unwrap();
    assert_eq!(a_msgs.len(), 1);
    assert_eq!(a_msgs[0].message_id, msg_id);
    assert_eq!(a_msgs[0].media.len(), 1);
    let att = &a_msgs[0].media[0];
    assert_eq!(att.filename, "vacation.jpg");
    assert_eq!(att.mime, "image/jpeg");
    assert_eq!(att.dim, Some((24, 32)));
    assert_ne!(att.ciphertext_sha256, att.plaintext_sha256);

    let a_cached = alice
        .media_cache_get(
            a_id.id,
            &CacheScope::Group {
                group_id_hex: hex_encode(&gid),
                ciphertext_sha256: att.ciphertext_sha256.clone(),
            },
        )
        .unwrap()
        .expect("sender caches sanitized plaintext");
    assert_eq!((a_cached.meta.width, a_cached.meta.height), (24, 32));
    assert!(!a_cached.bytes.windows(15).any(|w| w == b"EXIF_GPS_SECRET"));

    // Inspect raw ciphertext stored on `ungov-blob`: opaque bytes, ephemeral upload key (even
    // though Alice's public Blossom auth mode is Identity!), application/octet-stream, retired Oneshot.
    let ct_on_disk = blob1.stored_blob_bytes(&att.ciphertext_sha256);
    assert_eq!(ct_on_disk.len(), a_cached.bytes.len() + 16);
    assert!(!ct_on_disk.starts_with(&[0xFF, 0xD8, 0xFF]));
    assert!(!ct_on_disk.windows(15).any(|w| w == b"EXIF_GPS_SECRET"));
    let reqs = blob1.requests();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].method, "PUT");
    assert_eq!(
        reqs[0].headers.get("content-type").map(String::as_str),
        Some("application/octet-stream")
    );
    assert_ne!(
        reqs[0].auth_pubkey,
        Some(a_id.pubkey),
        "group media upload must use ephemeral BUD-11 key, never identity key"
    );
    let a_conns = rec_a.connects_to(blob1.addr);
    assert_eq!(a_conns.len(), 1);
    assert!(rec_a.is_retired(&a_conns[0]));

    // Bob syncs and receives the message: ZERO HTTP connections to Blossom before click (INV-4).
    settle(
        &mut [&mut alice, &mut bob],
        "bob receives media msg",
        |cs| {
            cs[1]
                .group_messages(b_id.id, &gid, None, None, 20)
                .unwrap()
                .0
                .len()
                == 1
        },
    )
    .await;
    assert!(
        rec_b.connects_to(blob1.addr).is_empty(),
        "INV-4: zero Blossom HTTP traffic on group ingest"
    );

    let (b_msgs, _) = bob.group_messages(b_id.id, &gid, None, None, 20).unwrap();
    assert_eq!(b_msgs.len(), 1);
    assert_eq!(b_msgs[0].content, "look at this");
    assert_eq!(b_msgs[0].media.len(), 1);
    let b_att = &b_msgs[0].media[0];
    assert_eq!(b_att.ciphertext_sha256, att.ciphertext_sha256);
    assert_eq!(b_att.filename, "vacation.jpg");
    assert_eq!(b_att.dim, Some((24, 32)));

    let target = GroupMediaTarget {
        group_id: gid.clone(),
        message_id: b_msgs[0].message_id.clone(),
        ord: 0,
    };

    // Default auto-fetch (without allow_stream_cap) is refused without touching the network.
    let err = bob
        .media_fetch_group(
            b_id.id,
            &target,
            GroupFetchMode::Auto {
                max_bytes: 2 * 1024 * 1024,
                allow_stream_cap: false,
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
    assert!(rec_b.connects_to(blob1.addr).is_empty());

    // Explicit fetch downloads, verifies ciphertext hash, decrypts, verifies plaintext hash + image.
    let meta = bob
        .media_fetch_group(b_id.id, &target, GroupFetchMode::Explicit)
        .await
        .unwrap();
    assert_eq!(meta.mime, "image/jpeg");
    assert_eq!((meta.width, meta.height), (24, 32));
    assert_eq!(meta.plaintext_sha256, att.plaintext_sha256);

    let b_conns = rec_b.connects_to(blob1.addr);
    assert_eq!(b_conns.len(), 1);
    assert!(rec_b.is_retired(&b_conns[0]));
    let get_req = blob1.requests().into_iter().last().unwrap();
    assert_eq!(get_req.method, "GET");
    assert!(!get_req.headers.contains_key("authorization"));

    let b_cached = bob
        .media_cache_get(
            b_id.id,
            &CacheScope::Group {
                group_id_hex: hex_encode(&gid),
                ciphertext_sha256: att.ciphertext_sha256.clone(),
            },
        )
        .unwrap()
        .expect("bob cached decrypted image");
    assert_eq!(b_cached.bytes, a_cached.bytes);

    // Cross-scope isolation: Public cache stays empty for both ciphertext and plaintext hashes.
    assert!(
        bob.media_cache_get(
            b_id.id,
            &CacheScope::Public {
                sha256: att.ciphertext_sha256.clone(),
            },
        )
        .unwrap()
        .is_none()
    );
    assert!(
        bob.media_cache_get(
            b_id.id,
            &CacheScope::Public {
                sha256: att.plaintext_sha256.clone(),
            },
        )
        .unwrap()
        .is_none()
    );

    // Encrypted at rest (INV-8): zero plaintext JPEG bytes in either data dir.
    let sample = &a_cached.bytes[..a_cached.bytes.len().min(64)];
    assert!(!dir_contains_bytes(dir_a.path(), sample));
    assert!(!dir_contains_bytes(dir_b.path(), sample));
    assert!(!dir_contains_bytes(dir_a.path(), b"EXIF_GPS_SECRET"));
    assert!(!dir_contains_bytes(dir_b.path(), b"EXIF_GPS_SECRET"));
}

#[tokio::test(flavor = "multi_thread")]
async fn group_media_epoch_drift_retry_and_confidentiality_boundaries() {
    let net = harness::Net::with(1, |cfg| {
        cfg.pow.kind.insert(1059, 8);
    })
    .await;
    let blob1 = TestBlobServer::start(&net.transport, 62).await;

    let dirs = [(); 3].map(|_| tempfile::tempdir().unwrap());
    let (mut alice, a_id) = member(&net, net.transport.clone(), dirs[0].path(), "alice").await;
    let (mut bob, b_id) = member(&net, net.transport.clone(), dirs[1].path(), "bob").await;
    let (mut carol, c_id) = member(&net, net.transport.clone(), dirs[2].path(), "carol").await;

    alice
        .media_server_add(a_id.id, &blob1.base, BlossomAuthMode::Ephemeral)
        .unwrap();

    let gid = alice
        .group_create(
            a_id.id,
            "epochs",
            HistoryRule::Keep,
            &[bob.share(b_id.id).unwrap()],
        )
        .await
        .unwrap();
    assert_eq!(accept_one(&alice, &mut bob, &b_id).await, gid);
    settle_idle(&mut [&mut alice, &mut bob], "initial settle", |cs| {
        let s0 = cs[0].group_list(a_id.id).unwrap();
        let s1 = cs[1].group_list(b_id.id).unwrap();
        !s0.is_empty() && !s1.is_empty() && s0[0].epoch == s1[0].epoch && s0[0].epoch >= 1
    })
    .await;

    // 1. Epoch-drift retry: prepare & encrypt+upload at epoch E, advance to E+1 before finish.
    let ctx_old = alice.prepare_group_media_send(a_id.id, &gid).unwrap();
    let old_epoch = ctx_old.epoch_pin.epoch.0;
    let sanitized = sanitize_group_attachments(vec![StagedAttachment {
        raw: dirty_jpeg(24, 24),
        filename: "drift.jpg".into(),
    }])
    .await
    .unwrap();
    let dyn_transport: Arc<dyn Transport> = net.transport.clone();
    let uploaded_old = run_group_media_upload(&dyn_transport, &ctx_old, &sanitized)
        .await
        .unwrap();

    // Advance the group epoch to E+1 by updating 0x800b (same server list triggers a commit).
    alice
        .group_media_servers_set(a_id.id, &gid, std::slice::from_ref(&blob1.base))
        .await
        .unwrap();
    settle_idle(&mut [&mut alice, &mut bob], "advance epoch", |cs| {
        cs[0].group_summary(a_id.id, &gid).unwrap().epoch > old_epoch
            && cs[1].group_summary(b_id.id, &gid).unwrap().epoch > old_epoch
    })
    .await;

    // Attempting to finish with stale EpochPin returns EpochChanged and publishes NOTHING.
    let outcome = alice
        .finish_group_media_send(
            a_id.id,
            &gid,
            None,
            "stale",
            ctx_old.epoch_pin,
            &uploaded_old,
        )
        .await
        .unwrap();
    assert_eq!(outcome, GroupMediaSendOutcome::EpochChanged);
    assert!(
        alice
            .group_messages(a_id.id, &gid, None, None, 20)
            .unwrap()
            .0
            .is_empty()
    );

    // Retry re-encrypts at the new epoch with a fresh nonce and succeeds.
    let ctx_new = alice.prepare_group_media_send(a_id.id, &gid).unwrap();
    assert!(ctx_new.epoch_pin.epoch.0 > old_epoch);
    let uploaded_new = run_group_media_upload(&dyn_transport, &ctx_new, &sanitized)
        .await
        .unwrap();
    assert_ne!(
        uploaded_old[0].imeta.nonce_hex,
        uploaded_new[0].imeta.nonce_hex
    );
    assert_ne!(
        uploaded_old[0].imeta.ciphertext_sha256,
        uploaded_new[0].imeta.ciphertext_sha256
    );
    let outcome = alice
        .finish_group_media_send(
            a_id.id,
            &gid,
            None,
            "after-retry",
            ctx_new.epoch_pin,
            &uploaded_new,
        )
        .await
        .unwrap();
    assert!(matches!(outcome, GroupMediaSendOutcome::Sent(_)));

    settle(
        &mut [&mut alice, &mut bob],
        "bob receives retried msg",
        |cs| {
            cs[1]
                .group_messages(b_id.id, &gid, None, None, 20)
                .unwrap()
                .0
                .len()
                == 1
        },
    )
    .await;
    let b_msg = bob
        .group_messages(b_id.id, &gid, None, None, 20)
        .unwrap()
        .0
        .remove(0);
    let meta = bob
        .media_fetch_group(
            b_id.id,
            &GroupMediaTarget {
                group_id: gid.clone(),
                message_id: b_msg.message_id.clone(),
                ord: 0,
            },
            GroupFetchMode::Explicit,
        )
        .await
        .unwrap();
    assert_eq!(meta.plaintext_sha256, uploaded_new[0].plaintext_sha256);

    // 2. Join-after-epoch confidentiality: Carol joins at a later epoch and CANNOT decrypt
    // epoch E+1's ciphertext using Carol's epoch exporter secret.
    alice
        .group_invite(a_id.id, &gid, &[carol.share(c_id.id).unwrap()])
        .await
        .unwrap();
    settle(&mut [&mut alice, &mut bob], "invite commit settles", |cs| {
        cs[0].store().unwrap().mls_pending_all().unwrap().is_empty()
    })
    .await;
    assert_eq!(accept_one(&alice, &mut carol, &c_id).await, gid);
    settle(
        &mut [&mut alice, &mut bob, &mut carol],
        "carol joins and settles",
        |cs| {
            let e0 = cs[0].group_summary(a_id.id, &gid).unwrap().epoch;
            let e1 = cs[1].group_summary(b_id.id, &gid).unwrap().epoch;
            let e2 = cs[2].group_summary(c_id.id, &gid).unwrap().epoch;
            e0 == e1 && e1 == e2 && e0 > ctx_new.epoch_pin.epoch.0
        },
    )
    .await;

    let carol_ctx = carol.prepare_group_media_send(c_id.id, &gid).unwrap();
    let ct_e1 = blob1.stored_blob_bytes(&uploaded_new[0].imeta.ciphertext_sha256);
    let pt_hash = hex_decode_fixed::<32>(&uploaded_new[0].plaintext_sha256).unwrap();
    let nonce_e1 = hex_decode_fixed::<12>(&uploaded_new[0].imeta.nonce_hex).unwrap();
    let wrong_carol_key = derive_marmot_v2_file_key(
        &carol_ctx.media_secret[..],
        &pt_hash,
        &uploaded_new[0].imeta.mime,
        &uploaded_new[0].imeta.filename,
    )
    .unwrap();
    assert_eq!(
        decrypt_marmot_v2(
            &wrong_carol_key,
            &nonce_e1,
            &ct_e1,
            &pt_hash,
            &uploaded_new[0].imeta.mime,
            &uploaded_new[0].imeta.filename,
        )
        .unwrap_err(),
        MediaCryptoError::Decrypt
    );

    // 3. Post-removal confidentiality: Alice removes Bob and sends a new image; Bob's last
    // exporter secret cannot decrypt the post-removal ciphertext.
    let bob_last_ctx = bob.prepare_group_media_send(b_id.id, &gid).unwrap();
    alice
        .group_remove(a_id.id, &gid, &[b_id.pubkey])
        .await
        .unwrap();
    settle(
        &mut [&mut alice, &mut bob, &mut carol],
        "bob removed",
        |cs| {
            !cs[1].group_joined(b_id.id, &gid).unwrap()
                && cs[0].group_summary(a_id.id, &gid).unwrap().members.len() == 2
                && cs[2].group_summary(c_id.id, &gid).unwrap().members.len() == 2
        },
    )
    .await;

    let post_msg_id = alice
        .group_send_media(
            a_id.id,
            &gid,
            None,
            "secret after bob left",
            vec![StagedAttachment {
                raw: dirty_jpeg(20, 20),
                filename: "after.jpg".into(),
            }],
        )
        .await
        .unwrap();
    let post_row = alice
        .store()
        .unwrap()
        .group_message_media_row(a_id.id, &gid, &post_msg_id, 0)
        .unwrap()
        .unwrap();
    let ct_post = blob1.stored_blob_bytes(&post_row.ciphertext_sha256);
    let pt_post = hex_decode_fixed::<32>(&post_row.plaintext_sha256).unwrap();
    let wrong_bob_key = derive_marmot_v2_file_key(
        &bob_last_ctx.media_secret[..],
        &pt_post,
        &post_row.mime,
        &post_row.filename,
    )
    .unwrap();
    assert_eq!(
        decrypt_marmot_v2(
            &wrong_bob_key,
            &post_row.nonce,
            &ct_post,
            &pt_post,
            &post_row.mime,
            &post_row.filename,
        )
        .unwrap_err(),
        MediaCryptoError::Decrypt
    );

    // Carol (still a member) receives and decrypts the post-removal image cleanly.
    settle(
        &mut [&mut alice, &mut carol],
        "carol receives post msg",
        |cs| {
            cs[1]
                .group_messages(c_id.id, &gid, None, None, 20)
                .unwrap()
                .0
                .iter()
                .any(|m| m.content == "secret after bob left")
        },
    )
    .await;
    let c_msg = carol
        .group_messages(c_id.id, &gid, None, None, 20)
        .unwrap()
        .0
        .into_iter()
        .find(|m| m.content == "secret after bob left")
        .unwrap();
    let c_meta = carol
        .media_fetch_group(
            c_id.id,
            &GroupMediaTarget {
                group_id: gid.clone(),
                message_id: c_msg.message_id,
                ord: 0,
            },
            GroupFetchMode::Explicit,
        )
        .await
        .unwrap();
    assert_eq!(c_meta.plaintext_sha256, post_row.plaintext_sha256);
}

#[tokio::test(flavor = "multi_thread")]
async fn group_media_tamper_invalidation_and_history_rules() {
    let net = harness::Net::with(1, |cfg| {
        cfg.pow.kind.insert(1059, 8);
    })
    .await;
    let blob1 = TestBlobServer::start(&net.transport, 63).await;
    #[cfg(feature = "dev")]
    let (_mock_dir, _mock_addr, mock_base, tampered_hash) = {
        let mock_dir = tempfile::tempdir().unwrap();
        let garbage = b"not valid chacha20poly1305 ciphertext at all!!!!".to_vec();
        let tampered_hash = hex_encode(&ungov_core::media::crypto::sha256_bytes(&garbage));
        let mut http_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n",
            garbage.len()
        )
        .into_bytes();
        http_resp.extend_from_slice(&garbage);
        let (addr, base) = spawn_mock_http(&net.transport, mock_dir.path(), 64, http_resp).await;
        (mock_dir, addr, base, tampered_hash)
    };

    let dirs = [(); 2].map(|_| tempfile::tempdir().unwrap());
    let (mut alice, a_id) = member(&net, net.transport.clone(), dirs[0].path(), "alice").await;
    let (mut bob, b_id) = member(&net, net.transport.clone(), dirs[1].path(), "bob").await;

    alice
        .media_server_add(a_id.id, &blob1.base, BlossomAuthMode::Ephemeral)
        .unwrap();

    // --- Part A: Delete-rule group ---
    let del_gid = alice
        .group_create(
            a_id.id,
            "ephemeral-team",
            HistoryRule::Delete,
            &[bob.share(b_id.id).unwrap()],
        )
        .await
        .unwrap();
    assert_eq!(accept_one(&alice, &mut bob, &b_id).await, del_gid);
    settle_idle(&mut [&mut alice, &mut bob], "delete group settle", |cs| {
        let s0 = cs[0].group_list(a_id.id).unwrap();
        let s1 = cs[1].group_list(b_id.id).unwrap();
        !s0.is_empty() && !s1.is_empty() && s0[0].epoch == s1[0].epoch && s0[0].epoch >= 1
    })
    .await;

    // Admin sets avatar + sends an image; Bob caches BOTH.
    alice
        .group_avatar_set(a_id.id, &del_gid, dirty_jpeg(32, 32))
        .await
        .unwrap();
    settle_idle(&mut [&mut alice, &mut bob], "delete group avatar", |cs| {
        cs[1]
            .group_summary(b_id.id, &del_gid)
            .unwrap()
            .avatar
            .is_some()
    })
    .await;
    bob.media_fetch_group_avatar(b_id.id, &del_gid, GroupFetchMode::Explicit)
        .await
        .unwrap();

    alice
        .group_send_media(
            a_id.id,
            &del_gid,
            None,
            "burn on leave",
            vec![StagedAttachment {
                raw: dirty_jpeg(24, 24),
                filename: "secret.jpg".into(),
            }],
        )
        .await
        .unwrap();
    settle(&mut [&mut alice, &mut bob], "bob gets delete msg", |cs| {
        cs[1]
            .group_messages(b_id.id, &del_gid, None, None, 20)
            .unwrap()
            .0
            .len()
            == 1
    })
    .await;
    let del_msg = bob
        .group_messages(b_id.id, &del_gid, None, None, 20)
        .unwrap()
        .0
        .remove(0);
    bob.media_fetch_group(
        b_id.id,
        &GroupMediaTarget {
            group_id: del_gid.clone(),
            message_id: del_msg.message_id.clone(),
            ord: 0,
        },
        GroupFetchMode::Explicit,
    )
    .await
    .unwrap();
    assert_eq!(bob.media_cache_stats(b_id.id).unwrap().count, 2);

    // Remove Bob from the delete-rule group -> BOTH group_message_media AND MediaCache wiped!
    alice
        .group_remove(a_id.id, &del_gid, &[b_id.pubkey])
        .await
        .unwrap();
    settle(
        &mut [&mut alice, &mut bob],
        "bob removed from delete group",
        |cs| !cs[1].group_joined(b_id.id, &del_gid).unwrap(),
    )
    .await;
    assert_eq!(bob.media_cache_stats(b_id.id).unwrap().count, 0);
    assert!(
        bob.store()
            .unwrap()
            .group_message_media_for_msg(b_id.id, &del_gid, &del_msg.message_id)
            .unwrap()
            .is_empty()
    );

    // --- Part B: Keep-rule group + tamper + attachment-local bad imeta + past delete ---
    let keep_gid = alice
        .group_create(
            a_id.id,
            "keep-team",
            HistoryRule::Keep,
            &[bob.share(b_id.id).unwrap()],
        )
        .await
        .unwrap();
    assert_eq!(accept_one(&alice, &mut bob, &b_id).await, keep_gid);
    settle_idle(&mut [&mut alice, &mut bob], "keep group settle", |cs| {
        cs[0]
            .group_summary(a_id.id, &keep_gid)
            .is_ok_and(|s| s.epoch >= 1)
            && cs[1]
                .group_summary(b_id.id, &keep_gid)
                .is_ok_and(|s| s.epoch >= 1)
    })
    .await;

    // Attachment-local malformed `imeta` + tampered ciphertext test (`dev` feature helper).
    #[cfg(feature = "dev")]
    {
        use ungov_proto::media::{MARMOT_LOCATOR_BLOSSOM_V1, MarmotImetaV2};
        let bad_imeta = vec![
            "imeta".into(),
            "v encrypted-media-v2".into(),
            format!(
                "locator blossom-v1 {}",
                mock_base.blob_url(&tampered_hash, None).unwrap()
            ),
            format!("ciphertext_sha256 {tampered_hash}"),
            format!("plaintext_sha256 {tampered_hash}"),
            "nonce 00112233445566778899aabb".into(),
            "m image/jpeg".into(),
            "filename bad.jpg".into(),
            "blurhash L6PZfSi_.AyE_3t7t7R**0o#DgR4".into(), // forbidden in v2!
        ];
        let valid_tampered = MarmotImetaV2 {
            locators: vec![(
                MARMOT_LOCATOR_BLOSSOM_V1.into(),
                mock_base
                    .blob_url(&tampered_hash, None)
                    .unwrap()
                    .to_string(),
            )],
            ciphertext_sha256: tampered_hash.clone(),
            plaintext_sha256: tampered_hash.clone(),
            nonce_hex: "00112233445566778899aabb".into(),
            mime: "image/jpeg".into(),
            filename: "tampered.jpg".into(),
            dim: Some((16, 16)),
            thumbhash: None,
        };
        alice
            .group_app_event(
                a_id.id,
                &keep_gid,
                9,
                vec![
                    vec!["ms".into(), "001".into()],
                    bad_imeta,
                    valid_tampered.to_tag().as_slice().to_vec(),
                ],
                "caption survives bad imeta",
                1_700_000_000,
            )
            .await
            .unwrap();
        settle(
            &mut [&mut alice, &mut bob],
            "bob gets mixed imeta msg",
            |cs| {
                cs[1]
                    .group_messages(b_id.id, &keep_gid, None, None, 20)
                    .unwrap()
                    .0
                    .iter()
                    .any(|m| m.content == "caption survives bad imeta")
            },
        )
        .await;
        let mixed = bob
            .group_messages(b_id.id, &keep_gid, None, None, 20)
            .unwrap()
            .0
            .into_iter()
            .find(|m| m.content == "caption survives bad imeta")
            .unwrap();
        // Malformed blurhash tag was skipped attachment-locally; valid sibling kept.
        assert_eq!(mixed.media.len(), 1);
        assert_eq!(mixed.media[0].filename, "tampered.jpg");

        // Fetching tampered ciphertext fails AEAD decrypt without caching anything.
        let err = bob
            .media_fetch_group(
                b_id.id,
                &GroupMediaTarget {
                    group_id: keep_gid.clone(),
                    message_id: mixed.message_id,
                    ord: 0,
                },
                GroupFetchMode::Explicit,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                Error::Media(MediaError::Crypto(MediaCryptoError::Decrypt))
            ),
            "expected AEAD decrypt failure, got {err:?}"
        );
        assert_eq!(bob.media_cache_stats(b_id.id).unwrap().count, 0);
    }

    // Send a real image in the keep-rule group, Bob fetches & caches it.
    // Ensure any post-join self-update commit has finished settling before epoch-pinned send.
    settle_idle(
        &mut [&mut alice, &mut bob],
        "keep group ready for media send",
        |cs| cs[0].prepare_group_media_send(a_id.id, &keep_gid).is_ok(),
    )
    .await;
    alice
        .group_send_media(
            a_id.id,
            &keep_gid,
            None,
            "keep me",
            vec![StagedAttachment {
                raw: dirty_jpeg(24, 24),
                filename: "keep.jpg".into(),
            }],
        )
        .await
        .unwrap();
    settle(&mut [&mut alice, &mut bob], "bob gets keep msg", |cs| {
        cs[1]
            .group_messages(b_id.id, &keep_gid, None, None, 20)
            .unwrap()
            .0
            .iter()
            .any(|m| m.content == "keep me")
    })
    .await;
    let keep_msg = bob
        .group_messages(b_id.id, &keep_gid, None, None, 20)
        .unwrap()
        .0
        .into_iter()
        .find(|m| m.content == "keep me")
        .unwrap();
    let keep_hash = keep_msg.media[0].ciphertext_sha256.clone();
    bob.media_fetch_group(
        b_id.id,
        &GroupMediaTarget {
            group_id: keep_gid.clone(),
            message_id: keep_msg.message_id.clone(),
            ord: 0,
        },
        GroupFetchMode::Explicit,
    )
    .await
    .unwrap();
    assert_eq!(bob.media_cache_stats(b_id.id).unwrap().count, 1);

    // Remove Bob from keep-rule group: kept history + cached image REMAIN readable until past_delete.
    alice
        .group_remove(a_id.id, &keep_gid, &[b_id.pubkey])
        .await
        .unwrap();
    settle(
        &mut [&mut alice, &mut bob],
        "bob removed from keep group",
        |cs| !cs[1].group_joined(b_id.id, &keep_gid).unwrap(),
    )
    .await;
    assert_eq!(bob.media_cache_stats(b_id.id).unwrap().count, 1);
    assert!(
        bob.media_cache_get(
            b_id.id,
            &CacheScope::Group {
                group_id_hex: hex_encode(&keep_gid),
                ciphertext_sha256: keep_hash.clone(),
            },
        )
        .unwrap()
        .is_some()
    );

    // Deleting the past group wipes both group_message_media and MediaCache completely.
    bob.group_past_delete(b_id.id, &keep_gid).unwrap();
    assert_eq!(bob.media_cache_stats(b_id.id).unwrap().count, 0);
    assert!(
        bob.store()
            .unwrap()
            .group_message_media_for_msg(b_id.id, &keep_gid, &keep_msg.message_id)
            .unwrap()
            .is_empty()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn group_blossom_avatar_0x8002_and_media_servers_update() {
    let net = harness::Net::with(1, |cfg| {
        cfg.pow.kind.insert(1059, 8);
    })
    .await;
    let rec_b = RecordingTransport::new(net.transport.clone());
    let blob1 = TestBlobServer::start(&net.transport, 65).await;

    let dirs = [(); 2].map(|_| tempfile::tempdir().unwrap());
    let (mut alice, a_id) = member(&net, net.transport.clone(), dirs[0].path(), "alice").await;
    let (mut bob, b_id) = member(&net, rec_b.clone(), dirs[1].path(), "bob").await;

    // Alice has NO Blossom servers configured when creating the group -> 0x800b is absent.
    let gid = alice
        .group_create(
            a_id.id,
            "no-media-yet",
            HistoryRule::Keep,
            &[bob.share(b_id.id).unwrap()],
        )
        .await
        .unwrap();
    assert_eq!(accept_one(&alice, &mut bob, &b_id).await, gid);
    settle_idle(&mut [&mut alice, &mut bob], "initial settle", |cs| {
        let s0 = cs[0].group_list(a_id.id).unwrap();
        let s1 = cs[1].group_list(b_id.id).unwrap();
        !s0.is_empty() && !s1.is_empty() && s0[0].epoch == s1[0].epoch && s0[0].epoch >= 1
    })
    .await;

    assert!(
        alice
            .group_summary(a_id.id, &gid)
            .unwrap()
            .media_servers
            .is_empty()
    );
    // Sending media or setting avatar fails cleanly until 0x800b is installed.
    assert!(
        alice
            .group_send_media(
                a_id.id,
                &gid,
                None,
                "nope",
                vec![StagedAttachment {
                    raw: dirty_jpeg(16, 16),
                    filename: "x.jpg".into(),
                }],
            )
            .await
            .is_err()
    );
    assert!(
        alice
            .group_avatar_set(a_id.id, &gid, dirty_jpeg(32, 32))
            .await
            .is_err()
    );

    // Non-admin Bob cannot set media servers or group avatar.
    assert!(
        bob.group_media_servers_set(b_id.id, &gid, std::slice::from_ref(&blob1.base))
            .await
            .is_err()
    );
    assert!(
        bob.group_avatar_set(b_id.id, &gid, dirty_jpeg(32, 32))
            .await
            .is_err()
    );

    // Admin Alice installs 0x800b media server and settles.
    alice
        .group_media_servers_set(a_id.id, &gid, std::slice::from_ref(&blob1.base))
        .await
        .unwrap();
    settle(&mut [&mut alice, &mut bob], "0x800b propagates", |cs| {
        cs[1].group_summary(b_id.id, &gid).unwrap().media_servers == vec![blob1.base.clone()]
    })
    .await;

    // Admin Alice sets encrypted group avatar (0x8002).
    alice
        .group_avatar_set(a_id.id, &gid, dirty_jpeg(40, 20))
        .await
        .unwrap();
    settle(&mut [&mut alice, &mut bob], "0x8002 propagates", |cs| {
        cs[1].group_summary(b_id.id, &gid).unwrap().avatar.is_some()
    })
    .await;

    // Upload used fresh image_upload_key (!= Alice) and opaque ciphertext.
    let put_req = blob1
        .requests()
        .into_iter()
        .find(|r| r.method == "PUT")
        .unwrap();
    assert_ne!(put_req.auth_pubkey, Some(a_id.pubkey));
    assert_eq!(
        put_req.headers.get("content-type").map(String::as_str),
        Some("application/octet-stream")
    );
    let b_avatar_info = bob.group_summary(b_id.id, &gid).unwrap().avatar.unwrap();
    let ct_avatar = blob1.stored_blob_bytes(&b_avatar_info.image_hash);
    assert!(!ct_avatar.starts_with(&[0xFF, 0xD8, 0xFF]));

    // Bob had ZERO HTTP traffic before fetching the avatar.
    assert!(rec_b.connects_to(blob1.addr).is_empty());

    // Default auto-fetch on 0x8002 avatar (no declared size) is refused with zero HTTP traffic.
    let err = bob
        .media_fetch_group_avatar(
            b_id.id,
            &gid,
            GroupFetchMode::Auto {
                max_bytes: 2 * 1024 * 1024,
                allow_stream_cap: false,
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
    assert!(rec_b.connects_to(blob1.addr).is_empty());

    // Prepare + run an off-lock fetch BEFORE admin clears the avatar to verify TOCTOU guard too.
    let plan = bob
        .prepare_group_avatar_fetch(b_id.id, &gid, GroupFetchMode::Explicit)
        .unwrap();
    let ungov_core::media::GroupAvatarFetchPlan::Download(job) = plan else {
        panic!("expected Download plan");
    };
    let dyn_t: Arc<dyn Transport> = rec_b.clone();
    let done = ungov_core::media::run_group_avatar_fetch(&dyn_t, job)
        .await
        .unwrap();
    let meta = bob.finish_group_avatar_fetch(done).unwrap();
    assert_eq!(meta.mime, "image/jpeg");
    assert_eq!((meta.width, meta.height), (20, 40));
    let cached = bob
        .media_cache_get(
            b_id.id,
            &CacheScope::GroupAvatar {
                group_id_hex: hex_encode(&gid),
                image_hash: b_avatar_info.image_hash.clone(),
            },
        )
        .unwrap()
        .expect("bob cached decrypted avatar");
    assert!(!cached.bytes.windows(15).any(|w| w == b"EXIF_GPS_SECRET"));

    // Prepare a second off-lock avatar fetch result while valid, then clear avatar before finishing.
    let stale_done = ungov_core::media::GroupAvatarFetchDone {
        identity: b_id.id,
        group_id: gid.clone(),
        image_hash_hex: b_avatar_info.image_hash.clone(),
        plaintext_sha256: cached.meta.plaintext_sha256.clone(),
        bytes: cached.bytes.clone(),
        verified: ungov_core::media::VerifiedImage {
            mime: cached.meta.mime.clone(),
            width: cached.meta.width,
            height: cached.meta.height,
        },
    };

    // Admin clears avatar -> 0x8002 cleared on Bob and local cache wiped on Alice.
    alice.group_avatar_clear(a_id.id, &gid).await.unwrap();
    assert_eq!(alice.media_cache_stats(a_id.id).unwrap().count, 0);
    settle(&mut [&mut alice, &mut bob], "0x8002 cleared", |cs| {
        cs[1].group_summary(b_id.id, &gid).unwrap().avatar.is_none()
    })
    .await;

    // TOCTOU guard: finishing a stale in-flight avatar fetch after clear is refused!
    assert!(matches!(
        bob.finish_group_avatar_fetch(stale_done),
        Err(Error::NoSuchEvent)
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn dm_kind15_encrypted_image_end_to_end_and_gating() {
    let net = harness::Net::with(1, |cfg| {
        cfg.pow.kind.insert(1059, 8);
    })
    .await;
    let rec_a = RecordingTransport::new(net.transport.clone());
    let rec_b = RecordingTransport::new(net.transport.clone());
    let blob1 = TestBlobServer::start(&net.transport, 66).await;

    let dirs = [(); 2].map(|_| tempfile::tempdir().unwrap());
    let (mut alice, a_id) = member(&net, rec_a.clone(), dirs[0].path(), "alice").await;
    let (mut bob, b_id) = member(&net, rec_b.clone(), dirs[1].path(), "bob").await;

    // Configure Identity auth mode publicly — DM uploads MUST still use ephemeral keys (INV-6)!
    alice
        .media_server_add(a_id.id, &blob1.base, BlossomAuthMode::Identity)
        .unwrap();

    // Bare kind:15 is still refused directly by ungov-relay (INV-10 / NEVER_BARE_KINDS).
    let bare_k15 = EventBuilder::new(Kind::Custom(KIND_DM_FILE), "http://example.onion/abc")
        .tag(Tag::public_key(b_id.pubkey))
        .finalize(&Keys::generate())
        .unwrap();
    let mut conn = RelayConn::open(
        net.transport.as_ref(),
        &net.relays[0].url,
        &IsolationKey::from_bytes([0x55; 32]),
    )
    .await
    .unwrap();
    let res = conn
        .publish(&bare_k15.as_json(), &bare_k15.id)
        .await
        .unwrap();
    conn.close().await;
    assert!(
        matches!(res, Err(ref reason) if reason.starts_with("blocked:")),
        "bare kind:15 must be blocked by relay, got {res:?}"
    );

    // Alice sends a dirty 32x24 EXIF JPEG via NIP-17 kind:15 DM.
    let rumor_id = alice
        .dm_send_media(a_id.id, &bob.share(b_id.id).unwrap(), dirty_jpeg(32, 24))
        .await
        .unwrap();

    // Verify opaque ciphertext on Blossom + ephemeral upload auth + retired Oneshot.
    let (a_dms, _) = alice.dm_list(a_id.id, &b_id.pubkey).unwrap();
    assert_eq!(a_dms.len(), 1);
    assert_eq!(a_dms[0].rumor_id, rumor_id);
    assert!(a_dms[0].content.is_empty());
    let a_media = a_dms[0].media.as_ref().expect("sender sees DM media");
    assert_eq!(a_media.mime, "image/jpeg");
    assert_eq!(a_media.dim, Some((24, 32)));
    assert_ne!(a_media.ciphertext_sha256, a_media.plaintext_sha256);

    let ct_on_disk = blob1.stored_blob_bytes(&a_media.ciphertext_sha256);
    assert!(!ct_on_disk.starts_with(&[0xFF, 0xD8, 0xFF]));
    assert!(!ct_on_disk.windows(15).any(|w| w == b"EXIF_GPS_SECRET"));
    let put_req = blob1.requests().into_iter().next().unwrap();
    assert_eq!(put_req.method, "PUT");
    assert_eq!(
        put_req.headers.get("content-type").map(String::as_str),
        Some("application/octet-stream")
    );
    assert_ne!(
        put_req.auth_pubkey,
        Some(a_id.pubkey),
        "DM media upload must use ephemeral BUD-11 key, never identity key"
    );
    let a_conns = rec_a.connects_to(blob1.addr);
    assert_eq!(a_conns.len(), 1);
    assert!(rec_a.is_retired(&a_conns[0]));

    // Bob receives via inbox sync: ZERO HTTP connections to Blossom before fetch (INV-4).
    harness::wait_until("bob receives kind:15 DM", || {
        !bob.dm_list(b_id.id, &a_id.pubkey).unwrap().0.is_empty()
    })
    .await;
    assert!(
        rec_b.connects_to(blob1.addr).is_empty(),
        "INV-4: zero Blossom HTTP traffic on DM ingest"
    );

    let (b_dms, _) = bob.dm_list(b_id.id, &a_id.pubkey).unwrap();
    assert_eq!(b_dms.len(), 1);
    assert_eq!(b_dms[0].rumor_id, rumor_id);
    let b_media = b_dms[0].media.as_ref().expect("receiver sees DM media");
    assert_eq!(b_media.ciphertext_sha256, a_media.ciphertext_sha256);
    assert_eq!(b_media.plaintext_sha256, a_media.plaintext_sha256);

    let target = DmMediaTarget { rumor_id };

    // Auto-fetch from unfollowed sender is refused (INV-4).
    let err = bob
        .media_fetch_dm(
            b_id.id,
            &target,
            FetchMode::Auto {
                max_bytes: 2 * 1024 * 1024,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        Error::Media(MediaError::Denied(FetchDenyReason::StrangerRequiresClick))
    ));
    assert!(rec_b.connects_to(blob1.addr).is_empty());

    // After following Alice, auto-fetch above cap is refused without network traffic.
    bob.follow_add(b_id.id, &a_id.pubkey.to_hex()).unwrap();
    let err = bob
        .media_fetch_dm(b_id.id, &target, FetchMode::Auto { max_bytes: 64 })
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        Error::Media(MediaError::Denied(FetchDenyReason::ExceedsAutoFetchCap))
    ));
    assert!(rec_b.connects_to(blob1.addr).is_empty());

    // Explicit fetch downloads over fresh retired Oneshot, zero Authorization header, verifies
    // x + AES-256-GCM + ox + image, and caches under CacheScope::Dm.
    let meta = bob
        .media_fetch_dm(b_id.id, &target, FetchMode::Explicit)
        .await
        .unwrap();
    assert_eq!(meta.mime, "image/jpeg");
    assert_eq!((meta.width, meta.height), (24, 32));
    assert_eq!(meta.plaintext_sha256, a_media.plaintext_sha256);

    let b_conns = rec_b.connects_to(blob1.addr);
    assert_eq!(b_conns.len(), 1);
    assert!(rec_b.is_retired(&b_conns[0]));
    let get_req = blob1.requests().into_iter().last().unwrap();
    assert_eq!(get_req.method, "GET");
    assert!(!get_req.headers.contains_key("authorization"));

    let b_cached = bob
        .media_cache_get(
            b_id.id,
            &CacheScope::Dm {
                dm_id_hex: rumor_id.to_hex(),
                ciphertext_sha256: a_media.ciphertext_sha256.clone(),
            },
        )
        .unwrap()
        .expect("bob cached decrypted DM image");
    assert!(!b_cached.bytes.windows(15).any(|w| w == b"EXIF_GPS_SECRET"));

    // Cross-scope isolation: Public cache stays empty.
    assert!(
        bob.media_cache_get(
            b_id.id,
            &CacheScope::Public {
                sha256: a_media.plaintext_sha256.clone(),
            },
        )
        .unwrap()
        .is_none()
    );

    // Tamper check: hostile mock server serving mismatched hash for a forged DM kind:15.
    let mock_dir = tempfile::tempdir().unwrap();
    let bad_body = b"corrupted dm blob bytes".to_vec();
    let mut resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n",
        bad_body.len()
    )
    .into_bytes();
    resp.extend_from_slice(&bad_body);
    let (_m_addr, m_base) = spawn_mock_http(&net.transport, mock_dir.path(), 67, resp).await;

    let wrong_hash = "1111111111111111111111111111111111111111111111111111111111111111";
    let bad_att = ungov_proto::media::DmFileAttachment {
        url: m_base.blob_url(wrong_hash, None).unwrap(),
        mime: "image/jpeg".into(),
        ciphertext_sha256: wrong_hash.into(),
        plaintext_sha256: wrong_hash.into(),
        key_hex: "2222222222222222222222222222222222222222222222222222222222222222".into(),
        nonce_hex: "00112233445566778899aabb".into(),
        size: Some(bad_body.len() as u64),
        dim: Some((16, 16)),
        fallbacks: Vec::new(),
    };
    let mined = alice
        .prepare_dm_media_wrap(a_id.id, &b_id.pubkey, &bad_att)
        .unwrap()
        .mine()
        .unwrap();
    let bad_rumor_id = alice.dm_finish(mined).unwrap();
    harness::wait_until("bob receives tampered DM", || {
        bob.dm_list(b_id.id, &a_id.pubkey)
            .unwrap()
            .0
            .iter()
            .any(|m| m.rumor_id == bad_rumor_id)
    })
    .await;
    let err = bob
        .media_fetch_dm(
            b_id.id,
            &DmMediaTarget {
                rumor_id: bad_rumor_id,
            },
            FetchMode::Explicit,
        )
        .await
        .unwrap_err();
    // Tamper check 1: mismatched hash on primary (HashMismatch) + fallback blob1 (404) -> refused, nothing cached.
    assert!(
        matches!(
            err,
            Error::Media(MediaError::Blossom(
                BlossomError::HashMismatch | BlossomError::HttpStatus(404)
            ))
        ),
        "expected Blossom failure, got {err:?}"
    );
    assert!(
        bob.media_cache_get(
            b_id.id,
            &CacheScope::Dm {
                dm_id_hex: bad_rumor_id.to_hex(),
                ciphertext_sha256: wrong_hash.into(),
            },
        )
        .unwrap()
        .is_none()
    );

    // Tamper check 2: hash matches `x`, but AEAD tag fails -> immediate MediaCryptoError::Decrypt.
    let bad_body_hash = hex_encode(&ungov_core::media::crypto::sha256_bytes(&bad_body));
    let bad_aead_att = ungov_proto::media::DmFileAttachment {
        url: m_base.blob_url(&bad_body_hash, None).unwrap(),
        mime: "image/jpeg".into(),
        ciphertext_sha256: bad_body_hash.clone(),
        plaintext_sha256: bad_body_hash.clone(),
        key_hex: "2222222222222222222222222222222222222222222222222222222222222222".into(),
        nonce_hex: "00112233445566778899aabb".into(),
        size: Some(bad_body.len() as u64),
        dim: Some((16, 16)),
        fallbacks: Vec::new(),
    };
    let mined = alice
        .prepare_dm_media_wrap(a_id.id, &b_id.pubkey, &bad_aead_att)
        .unwrap()
        .mine()
        .unwrap();
    let bad_aead_id = alice.dm_finish(mined).unwrap();
    harness::wait_until("bob receives bad-AEAD DM", || {
        bob.dm_list(b_id.id, &a_id.pubkey)
            .unwrap()
            .0
            .iter()
            .any(|m| m.rumor_id == bad_aead_id)
    })
    .await;
    let err = bob
        .media_fetch_dm(
            b_id.id,
            &DmMediaTarget {
                rumor_id: bad_aead_id,
            },
            FetchMode::Explicit,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            Error::Media(MediaError::Crypto(MediaCryptoError::Decrypt))
        ),
        "expected AES-GCM Decrypt failure, got {err:?}"
    );
    assert!(
        bob.media_cache_get(
            b_id.id,
            &CacheScope::Dm {
                dm_id_hex: bad_aead_id.to_hex(),
                ciphertext_sha256: bad_body_hash,
            },
        )
        .unwrap()
        .is_none()
    );
}
