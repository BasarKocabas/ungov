//! Phase 8 Task 5 over IPC: multi-daemon loopback tests driving public media (`kind:10063`,
//! `kind:20`, `kind:1`/`1111` `imeta`, `kind:0` avatars/banners), Marmot encrypted group media
//! (`0x800b`, `0x8002`), NIP-17 `kind:15` DM images, bounded staged upload sessions, single-call
//! `media.image`, chunked `media.read_chunk`, non-blocking `vault.lock`, and media settings
//! strictly through `ungov-ipc`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use image::codecs::jpeg::JpegEncoder;
use image::{ExtendedColorType, ImageBuffer, Rgb};
use serde_json::{Value, json};
use ungov_blob::config::Config as BlobConfig;
use ungov_blob::server::BlobServer;
use ungov_core::sync::EngineConfig;
use ungov_cored::{Config, Daemon, Options};
use ungov_ipc::{
    MAX_DISPLAY_DIM, MAX_READ_CHUNK_BYTES, MAX_UPLOAD_CHUNK_BYTES, MediaChunk, MediaImage,
    MediaUploadAck, MediaUploadStarted, MediaUploaded, code,
};
use ungov_proto::{OnionHttpBase, OnionUrl, OnionV3Addr};
use ungov_transport::{LoopbackTransport, PeerAddr, Transport};

struct Peer {
    _dir: tempfile::TempDir,
    sock: PathBuf,
    _daemon: Arc<Daemon>,
    id: i64,
    npub: String,
}

fn daemon(transport: &Arc<LoopbackTransport>) -> (tempfile::TempDir, PathBuf, Arc<Daemon>) {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("core.sock");
    let shared = transport.clone();
    let daemon = Daemon::new(Options {
        data_dir: dir.path().join("data"),
        own_uid: rustix::process::getuid().as_raw(),
        kdf: || Ok(ungov_core::vault::FLOOR),
        make_transport: Box::new(move |_| Ok(shared.clone() as Arc<dyn Transport>)),
        engine: EngineConfig {
            resync: Duration::from_secs(1),
            poll: Duration::from_millis(100),
            ..EngineConfig::default()
        },
        config: Config {
            preset: ungov_ipc::Preset::Fast,
            pow_bits: Some(16),
            ..Config::default()
        },
        config_path: Some(dir.path().join("config/config.toml")),
        system_tor: false,
    })
    .unwrap();
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    tokio::spawn(daemon.clone().serve(listener));
    (dir, sock, daemon)
}

fn start_relay(dir: &Path, transport: &LoopbackTransport, n: u8) -> OnionUrl {
    let mut cfg = ungov_relay::config::Config::default();
    cfg.storage.path = dir.join(format!("relay{n}.db"));
    cfg.pow.default_min_bits = 0;
    cfg.pow.kind.clear();
    cfg.rate.events_burst = 2000;
    cfg.rate.events_per_minute_per_connection = 60_000;
    cfg.rate.reqs_per_minute_per_connection = 60_000;
    cfg.rate.events_per_hour_per_key = 100_000;
    let addr = OnionV3Addr::from_public_key([n; 32]);
    cfg.info.onion = Some(addr.to_string());
    let relay = ungov_relay::relay::Relay::open(cfg).unwrap();
    let url: OnionUrl = format!("ws://{addr}").parse().unwrap();
    let sock = dir.join(format!("relay{n}.sock"));
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    transport.route(PeerAddr::OnionV3(addr), url.port(), &sock);
    let served = relay.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(ungov_relay::conn::serve(served.clone(), stream));
        }
    });
    url
}

struct TestBlob {
    base: OnionHttpBase,
    blob_dir: PathBuf,
    hits: Arc<AtomicUsize>,
    _dir: tempfile::TempDir,
}

impl TestBlob {
    fn start(transport: &LoopbackTransport, seed: u8) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let addr = OnionV3Addr::from_public_key([seed; 32]);
        let mut cfg = BlobConfig::default();
        let blob_dir = dir.path().join("blob");
        cfg.storage.dir = blob_dir.clone();
        cfg.server.onion = Some(addr.to_string());
        cfg.pow.upload_min_bits = 0;
        let server = BlobServer::open(cfg).unwrap();
        let sock = dir.path().join("blob.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        transport.route(PeerAddr::OnionV3(addr), 80, &sock);
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = hits.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                hits_bg.fetch_add(1, Ordering::SeqCst);
                let srv = server.clone();
                tokio::spawn(async move {
                    ungov_blob::http::serve(srv, stream).await;
                });
            }
        });
        let base: OnionHttpBase = format!("http://{addr}").parse().unwrap();
        Self {
            base,
            blob_dir,
            hits,
            _dir: dir,
        }
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    fn stored_bytes(&self, sha256: &str) -> Option<Vec<u8>> {
        let p = self
            .blob_dir
            .join("blobs")
            .join(&sha256[0..2])
            .join(&sha256[2..4])
            .join(sha256);
        std::fs::read(p).ok()
    }
}

/// Craft a valid JPEG containing an APP1 EXIF segment with a recognizable secret marker.
fn jpeg_with_exif(width: u32, height: u32, marker: &[u8]) -> Vec<u8> {
    let img: ImageBuffer<Rgb<u8>, Vec<u8>> = ImageBuffer::from_fn(width, height, |x, y| {
        Rgb([
            ((x * 7 + y * 3) % 256) as u8,
            ((x * 5 + y * 11) % 256) as u8,
            ((x * 13 + y * 2) % 256) as u8,
        ])
    });
    let mut base = Vec::new();
    let mut enc = JpegEncoder::new_with_quality(&mut base, 85);
    enc.encode(img.as_raw(), width, height, ExtendedColorType::Rgb8)
        .unwrap();
    assert_eq!(&base[0..2], &[0xFF, 0xD8]);
    let mut payload = b"Exif\0\0".to_vec();
    payload.extend_from_slice(marker);
    let seg_len = (payload.len() + 2) as u16;
    let mut out = Vec::with_capacity(base.len() + payload.len() + 4);
    out.extend_from_slice(&[0xFF, 0xD8, 0xFF, 0xE1]);
    out.extend_from_slice(&seg_len.to_be_bytes());
    out.extend_from_slice(&payload);
    out.extend_from_slice(&base[2..]);
    out
}

async fn call(sock: &Path, method: &str, params: Value) -> Result<Value, (i64, String)> {
    let (sock, method) = (sock.to_owned(), method.to_owned());
    tokio::task::spawn_blocking(move || {
        let mut c = ungov_ipc::Client::connect(&sock).unwrap();
        c.call::<_, Value>(&method, &params).map_err(|e| match e {
            ungov_ipc::ClientError::Rpc(e) => (e.code, e.message),
            e => panic!("{method}: {e}"),
        })
    })
    .await
    .unwrap()
}

async fn ok(sock: &Path, method: &str, params: Value) -> Value {
    match call(sock, method, params).await {
        Ok(v) => v,
        Err(e) => panic!("{method}: {e:?}"),
    }
}

async fn setup_peer(
    transport: &Arc<LoopbackTransport>,
    relay: &OnionUrl,
    blob: &OnionHttpBase,
    label: &str,
) -> Peer {
    let (dir, sock, d) = daemon(transport);
    ok(&sock, "vault.create", json!({ "passphrase": "pw" })).await;
    let id_val = ok(&sock, "identity.create", json!({ "label": label })).await;
    let id = id_val["id"].as_i64().unwrap();
    let npub = id_val["npub"].as_str().unwrap().to_owned();
    ok(
        &sock,
        "relay.add",
        json!({
            "identity": id,
            "url": relay.to_string(),
            "read": true,
            "write": true,
            "inbox": true,
        }),
    )
    .await;
    ok(
        &sock,
        "media.server_add",
        json!({
            "identity": id,
            "url": blob.to_string(),
            "auth_mode": "ephemeral",
        }),
    )
    .await;
    Peer {
        _dir: dir,
        sock,
        _daemon: d,
        id,
        npub,
    }
}

/// Stage raw bytes in multiple chunks on one IPC connection and commit a public upload.
async fn stage_and_commit(
    sock: &Path,
    identity: i64,
    filename: &str,
    raw: Vec<u8>,
    chunk_size: usize,
    purpose: &str,
) -> MediaUploaded {
    let sock = sock.to_owned();
    let filename = filename.to_owned();
    let purpose = purpose.to_owned();
    tokio::task::spawn_blocking(move || {
        let mut c = ungov_ipc::Client::connect(&sock).unwrap();
        let started: MediaUploadStarted = c
            .call(
                "media.upload_begin",
                &json!({ "identity": identity, "filename": filename }),
            )
            .unwrap();
        for (seq, part) in raw.chunks(chunk_size).enumerate() {
            let ack: MediaUploadAck = c
                .call(
                    "media.upload_chunk",
                    &json!({
                        "upload_id": started.upload_id,
                        "seq": seq as u32,
                        "data_b64": B64.encode(part),
                    }),
                )
                .unwrap();
            assert!(ack.received > 0);
        }
        c.call(
            "media.upload_commit",
            &json!({
                "identity": identity,
                "upload_id": started.upload_id,
                "purpose": purpose,
            }),
        )
        .unwrap()
    })
    .await
    .unwrap()
}

/// Export full cached blob via `media.read_chunk` loop.
async fn read_all_chunks(sock: &Path, identity: i64, scope: Value) -> (Vec<u8>, String) {
    let sock = sock.to_owned();
    tokio::task::spawn_blocking(move || {
        let mut c = ungov_ipc::Client::connect(&sock).unwrap();
        let mut out = Vec::new();
        let mut offset = 0u64;
        loop {
            let ch: MediaChunk = c
                .call(
                    "media.read_chunk",
                    &json!({
                        "identity": identity,
                        "scope": scope,
                        "offset": offset,
                        "len": MAX_READ_CHUNK_BYTES as u32,
                    }),
                )
                .unwrap();
            let bytes = B64.decode(ch.data_b64.as_bytes()).unwrap();
            out.extend_from_slice(&bytes);
            offset += bytes.len() as u64;
            if ch.eof {
                assert_eq!(offset, ch.total_size);
                return (out, ch.plaintext_sha256);
            }
        }
    })
    .await
    .unwrap()
}

async fn wait_for_some<T, F, Fut>(what: &str, mut f: F) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if let Some(v) = f().await {
            return v;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out waiting for: {what}");
}

async fn wait_for<F, Fut>(what: &str, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    wait_for_some(what, || {
        let fut = f();
        async move { fut.await.then_some(()) }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn public_media_ipc_roundtrip_gating_render_export_and_delete() {
    let relay_dir = tempfile::tempdir().unwrap();
    let transport = Arc::new(LoopbackTransport::new());
    let relay = start_relay(relay_dir.path(), &transport, 70);
    let blob = TestBlob::start(&transport, 71);

    let alice = setup_peer(&transport, &relay, &blob.base, "alice").await;
    let bob = setup_peer(&transport, &relay, &blob.base, "bob").await;

    // Non-onion Blossom URL refused (INV-1).
    let bad = call(
        &alice.sock,
        "media.server_add",
        json!({ "identity": alice.id, "url": "https://blossom.example.com" }),
    )
    .await
    .unwrap_err();
    assert_eq!(bad.0, code::INVALID);

    // Server list reflects configured onion server.
    let srvs = ok(
        &alice.sock,
        "media.server_list",
        json!({ "identity": alice.id }),
    )
    .await;
    assert_eq!(srvs.as_array().unwrap().len(), 1);
    assert_eq!(srvs[0]["url"], blob.base.to_string());

    // Bob follows Alice.
    let alice_nprofile = ok(
        &alice.sock,
        "identity.share",
        json!({ "identity": alice.id }),
    )
    .await["nprofile"]
        .as_str()
        .unwrap()
        .to_owned();
    ok(
        &bob.sock,
        "follow.add",
        json!({ "identity": bob.id, "contact": alice_nprofile }),
    )
    .await;

    // Craft EXIF-laden JPEG and upload in multiple small chunks.
    let secret_marker = b"UNGOV-IPC-EXIF-SECRET-CAMERA";
    let raw_jpg = jpeg_with_exif(160, 120, secret_marker);
    let uploaded =
        stage_and_commit(&alice.sock, alice.id, "photo.jpg", raw_jpg, 1024, "post").await;
    assert_eq!(uploaded.mime, "image/jpeg");
    assert_eq!((uploaded.width, uploaded.height), (160, 120));
    // Verify server blob has zero EXIF secret bytes.
    let on_disk = blob.stored_bytes(&uploaded.sha256).expect("blob on server");
    assert!(
        !on_disk
            .windows(secret_marker.len())
            .any(|w| w == secret_marker)
    );
    assert!(!on_disk.windows(6).any(|w| w == b"Exif\0\0"));

    // Cross-identity UploadRef refused (INV-6).
    let second_id = ok(&alice.sock, "identity.create", json!({ "label": "alt" })).await["id"]
        .as_i64()
        .unwrap();
    let cross = call(
        &alice.sock,
        "picture.publish",
        json!({
            "identity": second_id,
            "title": "Stolen ref",
            "images": [{ "sha256": uploaded.sha256 }],
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(cross.0, code::INVALID);

    // Upload a second distinct image for CW picture + avatar.
    let avatar_jpg = jpeg_with_exif(100, 100, b"AVATAR-EXIF-SECRET");
    let uploaded_av =
        stage_and_commit(&alice.sock, alice.id, "me.jpg", avatar_jpg, 2048, "avatar").await;

    // Publish NIP-68 picture post (normal), CW picture post, NIP-92 note, and profile with avatar.
    let pic_id = ok(
        &alice.sock,
        "picture.publish",
        json!({
            "identity": alice.id,
            "title": "Sunset",
            "content": "Evening sky",
            "images": [{ "sha256": uploaded.sha256, "alt": "Orange clouds" }],
        }),
    )
    .await["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let cw_pic_id = ok(
        &alice.sock,
        "picture.publish",
        json!({
            "identity": alice.id,
            "title": "Spoiler pic",
            "content": "Careful",
            "images": [{ "sha256": uploaded_av.sha256 }],
            "content_warning": "spoilers",
        }),
    )
    .await["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let note_id = ok(
        &alice.sock,
        "note.publish",
        json!({
            "identity": alice.id,
            "content": "Check this out",
            "attachments": [{ "sha256": uploaded.sha256, "alt": "inline" }],
        }),
    )
    .await["id"]
        .as_str()
        .unwrap()
        .to_owned();

    ok(
        &alice.sock,
        "profile.set",
        json!({
            "identity": alice.id,
            "name": "Alice",
            "about": "Photographer",
            "picture": { "sha256": uploaded_av.sha256 },
        }),
    )
    .await;

    // Record Blossom hits after Alice's uploads; Bob syncing must trigger ZERO HTTP hits (INV-4).
    let hits_before_bob_sync = blob.hits();
    wait_for(
        "bob receives alice's picture posts, note, and avatar",
        || async {
            let page = ok(&bob.sock, "feed.page", json!({ "identity": bob.id })).await;
            let notes = page["notes"].as_array().unwrap();
            let has_pic = notes.iter().any(|n| n["id"] == pic_id && n["kind"] == 20);
            let has_cw = notes
                .iter()
                .any(|n| n["id"] == cw_pic_id && n["content_warning"] == "spoilers");
            let has_note = notes
                .iter()
                .any(|n| n["id"] == note_id && n["media"].as_array().unwrap().len() == 1);
            let prof = ok(&bob.sock, "profile.get", json!({ "pubkey": alice.npub })).await;
            let has_av = prof["author"]["picture"]["sha256"] == uploaded_av.sha256;
            has_pic && has_cw && has_note && has_av
        },
    )
    .await;
    assert_eq!(
        blob.hits(),
        hits_before_bob_sync,
        "zero HTTP requests during background ingest/sync (INV-4)"
    );

    // Auto-fetch at default 0 is refused (zero network).
    let err_auto = call(
        &bob.sock,
        "media.fetch",
        json!({
            "identity": bob.id,
            "target": { "kind": "event_attachment", "event_id": pic_id, "ord": 0 },
            "mode": "auto",
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err_auto.0, code::INVALID);
    assert_eq!(blob.hits(), hits_before_bob_sync);

    // Enable auto-fetch up to 1 MiB on Bob.
    let mut st = ok(&bob.sock, "settings.get", json!({})).await;
    st["media_auto_fetch_max_bytes"] = json!(1_048_576);
    ok(&bob.sock, "settings.set", st).await;

    // Content-warning picture STILL refuses auto-fetch (INV-4).
    let err_cw = call(
        &bob.sock,
        "media.fetch",
        json!({
            "identity": bob.id,
            "target": { "kind": "event_attachment", "event_id": cw_pic_id, "ord": 0 },
            "mode": "auto",
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err_cw.0, code::INVALID);
    assert!(err_cw.1.contains("content-warning"), "got: {}", err_cw.1);
    assert_eq!(blob.hits(), hits_before_bob_sync);

    // Normal followed picture succeeds via auto-fetch.
    let fetched = ok(
        &bob.sock,
        "media.fetch",
        json!({
            "identity": bob.id,
            "target": { "kind": "event_attachment", "event_id": pic_id, "ord": 0 },
            "mode": "auto",
        }),
    )
    .await;
    assert_eq!(fetched["cached"], false);
    assert_eq!(fetched["plaintext_sha256"], uploaded.sha256);

    // Second fetch returns cached: true with zero extra HTTP hits.
    let hits_after_fetch = blob.hits();
    let cached_again = ok(
        &bob.sock,
        "media.fetch",
        json!({
            "identity": bob.id,
            "target": { "kind": "event_attachment", "event_id": pic_id, "ord": 0 },
            "mode": "explicit",
        }),
    )
    .await;
    assert_eq!(cached_again["cached"], true);
    assert_eq!(blob.hits(), hits_after_fetch);

    // Single-call display render (`media.image`) returns <= 600 KiB raw.
    let rendered: MediaImage = serde_json::from_value(
        ok(
            &bob.sock,
            "media.image",
            json!({
                "identity": bob.id,
                "scope": { "kind": "public", "sha256": uploaded.sha256 },
                "max_dim": 128,
            }),
        )
        .await,
    )
    .unwrap();
    let disp_bytes = B64.decode(rendered.data_b64.as_bytes()).unwrap();
    assert!(disp_bytes.len() <= 600 * 1024);
    assert!(rendered.width <= 128 && rendered.height <= 128);

    // Out-of-range max_dim refused.
    let bad_dim = call(
        &bob.sock,
        "media.image",
        json!({
            "identity": bob.id,
            "scope": { "kind": "public", "sha256": uploaded.sha256 },
            "max_dim": MAX_DISPLAY_DIM + 1,
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(bad_dim.0, code::INVALID);

    // Chunked export (`media.read_chunk`) returns exact sanitized bytes matching server blob.
    let (exported, pt_sha) = read_all_chunks(
        &bob.sock,
        bob.id,
        json!({ "kind": "public", "sha256": uploaded.sha256 }),
    )
    .await;
    assert_eq!(pt_sha, uploaded.sha256);
    assert_eq!(exported, on_disk);

    // Explicit fetch works for profile picture too.
    let av_fetched = ok(
        &bob.sock,
        "media.fetch",
        json!({
            "identity": bob.id,
            "target": { "kind": "profile_picture", "pubkey": alice.npub },
            "mode": "explicit",
        }),
    )
    .await;
    assert_eq!(av_fetched["plaintext_sha256"], uploaded_av.sha256);

    // Cache stats & clear.
    let stats = ok(
        &bob.sock,
        "media.cache_stats",
        json!({ "identity": bob.id }),
    )
    .await;
    assert_eq!(stats["entries"].as_u64().unwrap(), 2);
    assert!(stats["bytes"].as_u64().unwrap() > 0);
    let cleared = ok(
        &bob.sock,
        "media.cache_clear",
        json!({ "identity": bob.id }),
    )
    .await;
    assert_eq!(cleared["removed"].as_u64().unwrap(), 2);

    // Alice deletes `uploaded.sha256` from local cache + Blossom server.
    let del = ok(
        &alice.sock,
        "media.delete",
        json!({ "identity": alice.id, "sha256": uploaded.sha256 }),
    )
    .await;
    assert_eq!(del["removed_servers"].as_u64().unwrap(), 1);
    assert!(blob.stored_bytes(&uploaded.sha256).is_none());

    // Bob can no longer fetch the deleted blob.
    let gone = call(
        &bob.sock,
        "media.fetch",
        json!({
            "identity": bob.id,
            "target": { "kind": "event_attachment", "event_id": pic_id, "ord": 0 },
            "mode": "explicit",
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(gone.0, code::INVALID);
}

#[tokio::test(flavor = "multi_thread")]
async fn encrypted_group_media_avatars_and_dm_kind15_over_ipc() {
    let relay_dir = tempfile::tempdir().unwrap();
    let transport = Arc::new(LoopbackTransport::new());
    let relay = start_relay(relay_dir.path(), &transport, 72);
    let blob = TestBlob::start(&transport, 73);

    let alice = setup_peer(&transport, &relay, &blob.base, "alice").await;
    let bob = setup_peer(&transport, &relay, &blob.base, "bob").await;

    let bob_nprofile =
        ok(&bob.sock, "identity.share", json!({ "identity": bob.id })).await["nprofile"]
            .as_str()
            .unwrap()
            .to_owned();

    // Wait for Bob's key package & inbox list to reach the relay before group creation.
    wait_for("bob key package published", || async {
        call(
            &alice.sock,
            "group.create",
            json!({
                "identity": alice.id,
                "name": "MediaGroup",
                "history": "delete",
                "members": [bob_nprofile],
            }),
        )
        .await
        .is_ok()
    })
    .await;

    let alice_groups = ok(&alice.sock, "group.list", json!({ "identity": alice.id })).await;
    let group_id = alice_groups["groups"][0]["id"].as_str().unwrap().to_owned();
    // Auto-installed 0x800b media server list matches Alice's Blossom server.
    assert_eq!(
        alice_groups["groups"][0]["media_servers"][0],
        blob.base.to_string()
    );

    // Bob receives and accepts the invitation.
    let invite_id = wait_for_some("bob receives group invite", || async {
        let inv = ok(&bob.sock, "group.invites", json!({ "identity": bob.id })).await;
        inv["invites"]
            .as_array()
            .and_then(|a| a.first())
            .and_then(|first| first["id"].as_str().map(ToOwned::to_owned))
    })
    .await;
    ok(
        &bob.sock,
        "group.accept",
        json!({ "identity": bob.id, "invite": invite_id }),
    )
    .await;

    // Alice sets encrypted 0x8002 group avatar via staged upload on one connection.
    let av_bytes = jpeg_with_exif(96, 96, b"GROUP-AVATAR-EXIF");
    {
        let sock = alice.sock.clone();
        let gid = group_id.clone();
        let aid = alice.id;
        tokio::task::spawn_blocking(move || {
            let mut c = ungov_ipc::Client::connect(&sock).unwrap();
            let started: MediaUploadStarted = c
                .call(
                    "media.upload_begin",
                    &json!({ "identity": aid, "filename": "group.jpg" }),
                )
                .unwrap();
            let _: MediaUploadAck = c
                .call(
                    "media.upload_chunk",
                    &json!({
                        "upload_id": started.upload_id,
                        "seq": 0,
                        "data_b64": B64.encode(&av_bytes),
                    }),
                )
                .unwrap();
            let _: Value = c
                .call(
                    "group.avatar_set",
                    &json!({
                        "identity": aid,
                        "group": gid,
                        "upload_id": started.upload_id,
                    }),
                )
                .unwrap();
        })
        .await
        .unwrap();
    }

    // Wait for both Alice's avatar commit and Bob's post-join self-update to settle on the same
    // epoch before Alice sends an epoch-pinned media message.
    wait_for("alice and bob converged with group avatar", || async {
        let ga = ok(&alice.sock, "group.list", json!({ "identity": alice.id })).await;
        let gb = ok(&bob.sock, "group.list", json!({ "identity": bob.id })).await;
        let a_av = ga["groups"][0]["avatar"]["image_hash"].is_string();
        let b_av = gb["groups"][0]["avatar"]["image_hash"].is_string();
        let a_ep = ga["groups"][0]["epoch"].as_u64().unwrap_or(0);
        let b_ep = gb["groups"][0]["epoch"].as_u64().unwrap_or(0);
        a_av && b_av && a_ep == b_ep && a_ep >= 2
    })
    .await;

    // Alice sends an encrypted group message with staged image attachment.
    let group_img = jpeg_with_exif(140, 100, b"GROUP-MSG-EXIF-SECRET");
    {
        let sock = alice.sock.clone();
        let gid = group_id.clone();
        let aid = alice.id;
        tokio::task::spawn_blocking(move || {
            let mut c = ungov_ipc::Client::connect(&sock).unwrap();
            let started: MediaUploadStarted = c
                .call(
                    "media.upload_begin",
                    &json!({ "identity": aid, "filename": "secret_plan.jpg" }),
                )
                .unwrap();
            let _: MediaUploadAck = c
                .call(
                    "media.upload_chunk",
                    &json!({
                        "upload_id": started.upload_id,
                        "seq": 0,
                        "data_b64": B64.encode(&group_img),
                    }),
                )
                .unwrap();
            let _: Value = c
                .call(
                    "group.send",
                    &json!({
                        "identity": aid,
                        "group": gid,
                        "text": "look at this",
                        "attachments": [started.upload_id],
                    }),
                )
                .unwrap();
        })
        .await
        .unwrap();
    }

    // Bob sees the encrypted group avatar and message metadata (never keys/nonces!).
    let (msg_id, ct_sha, pt_sha) =
        wait_for_some("bob sees group avatar and group image message", || async {
            let gs = ok(&bob.sock, "group.list", json!({ "identity": bob.id })).await;
            let has_av = gs["groups"][0]["avatar"]["image_hash"].is_string();
            let msgs = ok(
                &bob.sock,
                "group.messages",
                json!({ "identity": bob.id, "group": group_id }),
            )
            .await;
            if has_av
                && let Some(m) = msgs["messages"].as_array().and_then(|a| {
                    a.iter()
                        .find(|m| !m["media"].as_array().unwrap().is_empty())
                })
            {
                return Some((
                    m["id"].as_str().unwrap().to_owned(),
                    m["media"][0]["ciphertext_sha256"]
                        .as_str()
                        .unwrap()
                        .to_owned(),
                    m["media"][0]["plaintext_sha256"]
                        .as_str()
                        .unwrap()
                        .to_owned(),
                ));
            }
            None
        })
        .await;

    // Server blob is opaque ciphertext (no JPEG SOI or EXIF).
    let ct_blob = blob.stored_bytes(&ct_sha).expect("ciphertext on server");
    assert_ne!(&ct_blob[0..2], &[0xFF, 0xD8]);

    // Bob explicitly fetches group image and group avatar, renders, and exports full plaintext.
    let gf = ok(
        &bob.sock,
        "media.fetch",
        json!({
            "identity": bob.id,
            "target": {
                "kind": "group_attachment",
                "group": group_id,
                "message_id": msg_id,
                "ord": 0,
            },
            "mode": "explicit",
        }),
    )
    .await;
    assert_eq!(gf["plaintext_sha256"], pt_sha);
    let (g_exported, g_sha) = read_all_chunks(
        &bob.sock,
        bob.id,
        json!({ "kind": "group", "group": group_id, "sha256": ct_sha }),
    )
    .await;
    assert_eq!(g_sha, pt_sha);
    assert_eq!(&g_exported[0..2], &[0xFF, 0xD8]);

    let av_f = ok(
        &bob.sock,
        "media.fetch",
        json!({
            "identity": bob.id,
            "target": { "kind": "group_avatar", "group": group_id },
            "mode": "explicit",
        }),
    )
    .await;
    assert_eq!(av_f["mime"], "image/jpeg");

    // Admin clears group avatar.
    ok(
        &alice.sock,
        "group.avatar_set",
        json!({ "identity": alice.id, "group": group_id, "upload_id": null }),
    )
    .await;

    // NIP-17 kind:15 DM image: text+attachment refused, image-only succeeds and Bob decrypts!
    let dm_img = jpeg_with_exif(110, 90, b"DM-EXIF-SECRET");
    {
        let sock = alice.sock.clone();
        let peer = bob_nprofile.clone();
        let aid = alice.id;
        tokio::task::spawn_blocking(move || {
            let mut c = ungov_ipc::Client::connect(&sock).unwrap();
            let started: MediaUploadStarted = c
                .call(
                    "media.upload_begin",
                    &json!({ "identity": aid, "filename": "dm.jpg" }),
                )
                .unwrap();
            let _: MediaUploadAck = c
                .call(
                    "media.upload_chunk",
                    &json!({
                        "upload_id": started.upload_id,
                        "seq": 0,
                        "data_b64": B64.encode(&dm_img),
                    }),
                )
                .unwrap();
            // Reject text + attachment together.
            let bad = c
                .call::<_, Value>(
                    "dm.send",
                    &json!({
                        "identity": aid,
                        "peer": peer,
                        "text": "not allowed",
                        "attachment": started.upload_id,
                    }),
                )
                .unwrap_err();
            assert!(matches!(bad, ungov_ipc::ClientError::Rpc(e) if e.code == code::INVALID));
            // Image-only kind:15 succeeds using the still-intact staged session!
            let _: Value = c
                .call(
                    "dm.send",
                    &json!({
                        "identity": aid,
                        "peer": peer,
                        "text": "",
                        "attachment": started.upload_id,
                    }),
                )
                .unwrap();
        })
        .await
        .unwrap();
    }

    let (dm_id, dm_ct, dm_pt) = wait_for_some("bob receives kind:15 DM image", || async {
        let conv = ok(
            &bob.sock,
            "dm.list",
            json!({ "identity": bob.id, "peer": alice.npub }),
        )
        .await;
        conv["messages"]
            .as_array()
            .and_then(|a| a.iter().find(|m| m["media"].is_object()))
            .map(|m| {
                (
                    m["id"].as_str().unwrap().to_owned(),
                    m["media"]["ciphertext_sha256"].as_str().unwrap().to_owned(),
                    m["media"]["plaintext_sha256"].as_str().unwrap().to_owned(),
                )
            })
    })
    .await;

    let dm_f = ok(
        &bob.sock,
        "media.fetch",
        json!({
            "identity": bob.id,
            "target": { "kind": "dm_attachment", "rumor_id": dm_id },
            "mode": "explicit",
        }),
    )
    .await;
    assert_eq!(dm_f["plaintext_sha256"], dm_pt);
    let (dm_exported, dm_sha) = read_all_chunks(
        &bob.sock,
        bob.id,
        json!({ "kind": "dm", "dm_id": dm_id, "sha256": dm_ct }),
    )
    .await;
    assert_eq!(dm_sha, dm_pt);
    assert_eq!(&dm_exported[0..2], &[0xFF, 0xD8]);
}

#[tokio::test(flavor = "multi_thread")]
async fn staged_upload_bounds_ownership_and_cleanup() {
    let transport = Arc::new(LoopbackTransport::new());
    let (_dir, sock, _d) = daemon(&transport);
    ok(&sock, "vault.create", json!({ "passphrase": "pw" })).await;
    let id1 = ok(&sock, "identity.create", json!({ "label": "one" })).await["id"]
        .as_i64()
        .unwrap();
    let id2 = ok(&sock, "identity.create", json!({ "label": "two" })).await["id"]
        .as_i64()
        .unwrap();

    let sock_c = sock.clone();
    tokio::task::spawn_blocking(move || {
        let mut c1 = ungov_ipc::Client::connect(&sock_c).unwrap();
        let mut c2 = ungov_ipc::Client::connect(&sock_c).unwrap();

        // Max 4 concurrent sessions per connection; 5th fails.
        let mut ids = Vec::new();
        for _ in 0..4 {
            let s: MediaUploadStarted = c1
                .call("media.upload_begin", &json!({ "identity": id1 }))
                .unwrap();
            ids.push(s.upload_id);
        }
        let fifth = c1
            .call::<_, Value>("media.upload_begin", &json!({ "identity": id1 }))
            .unwrap_err();
        assert!(matches!(fifth, ungov_ipc::ClientError::Rpc(e) if e.code == code::INVALID));

        // Out-of-order seq refused.
        let bad_seq = c1
            .call::<_, Value>(
                "media.upload_chunk",
                &json!({
                    "upload_id": ids[0],
                    "seq": 1,
                    "data_b64": B64.encode(b"hi"),
                }),
            )
            .unwrap_err();
        assert!(matches!(bad_seq, ungov_ipc::ClientError::Rpc(e) if e.code == code::INVALID));

        // Chunk > 512 KiB refused.
        let big_chunk = vec![0xAAu8; MAX_UPLOAD_CHUNK_BYTES + 1];
        let bad_big = c1
            .call::<_, Value>(
                "media.upload_chunk",
                &json!({
                    "upload_id": ids[0],
                    "seq": 0,
                    "data_b64": B64.encode(&big_chunk),
                }),
            )
            .unwrap_err();
        assert!(matches!(bad_big, ungov_ipc::ClientError::Rpc(e) if e.code == code::INVALID));

        // Cross-connection chunk/abort refused.
        let cross_conn = c2
            .call::<_, Value>(
                "media.upload_chunk",
                &json!({
                    "upload_id": ids[0],
                    "seq": 0,
                    "data_b64": B64.encode(b"steal"),
                }),
            )
            .unwrap_err();
        assert!(matches!(cross_conn, ungov_ipc::ClientError::Rpc(e) if e.code == code::INVALID));

        // Append valid chunk to ids[0], then try cross-identity commit (INV-6).
        let _: MediaUploadAck = c1
            .call(
                "media.upload_chunk",
                &json!({
                    "upload_id": ids[0],
                    "seq": 0,
                    "data_b64": B64.encode(b"payload"),
                }),
            )
            .unwrap();
        let _: Value = c1
            .call(
                "media.server_add",
                &json!({
                    "identity": id2,
                    "url": format!("http://{}", OnionV3Addr::from_public_key([99u8; 32])),
                }),
            )
            .unwrap();
        let cross_id = c1
            .call::<_, Value>(
                "media.upload_commit",
                &json!({
                    "identity": id2,
                    "upload_id": ids[0],
                }),
            )
            .unwrap_err();
        assert!(matches!(cross_id, ungov_ipc::ClientError::Rpc(e) if e.code == code::INVALID));

        // Abort frees a slot.
        let _: Value = c1
            .call("media.upload_abort", &json!({ "upload_id": ids[3] }))
            .unwrap();
        let s5: MediaUploadStarted = c1
            .call("media.upload_begin", &json!({ "identity": id1 }))
            .unwrap();
        assert!(!s5.upload_id.is_empty());

        // Disconnect c1 drops all its sessions; c2 can allocate up to 4 cleanly.
        drop(c1);
        std::thread::sleep(Duration::from_millis(50));
        let s_after: MediaUploadStarted = c2
            .call("media.upload_begin", &json!({ "identity": id1 }))
            .unwrap();
        // Locking the vault wipes all staged sessions.
        let _: Value = c2.call("vault.lock", &json!({})).unwrap();
        let _: Value = c2
            .call("vault.unlock", &json!({ "passphrase": "pw" }))
            .unwrap();
        let gone = c2
            .call::<_, Value>(
                "media.upload_chunk",
                &json!({
                    "upload_id": s_after.upload_id,
                    "seq": 0,
                    "data_b64": B64.encode(b"after-lock"),
                }),
            )
            .unwrap_err();
        assert!(matches!(gone, ungov_ipc::ClientError::Rpc(e) if e.code == code::INVALID));
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn vault_lock_aborts_stalled_media_fetch_immediately() {
    let relay_dir = tempfile::tempdir().unwrap();
    let transport = Arc::new(LoopbackTransport::new());
    let relay = start_relay(relay_dir.path(), &transport, 74);
    let blob = TestBlob::start(&transport, 75);

    // Stall server: accepts TCP/Unix stream and never sends a single byte.
    let stall_addr = OnionV3Addr::from_public_key([76u8; 32]);
    let stall_sock = relay_dir.path().join("stall.sock");
    let stall_listener = tokio::net::UnixListener::bind(&stall_sock).unwrap();
    transport.route(PeerAddr::OnionV3(stall_addr), 80, &stall_sock);
    let (connected_tx, mut connected_rx) = tokio::sync::mpsc::channel::<()>(4);
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = stall_listener.accept().await {
            let _ = connected_tx.try_send(());
            held.push(stream);
        }
    });

    let alice = setup_peer(&transport, &relay, &blob.base, "alice").await;
    let bob = setup_peer(&transport, &relay, &blob.base, "bob").await;

    // Upload a real image on Alice, publish a picture post, then switch Alice's server & delete
    // the blob? Even simpler: Alice publishes a picture post whose primary URL points to the real
    // blob server, Alice deletes it from the real server, and Bob's only fallback is the stall
    // server — or even simpler: Bob follows Alice, Alice uploads to BOTH stall_addr? No, upload
    // would stall! Instead: Bob fetches Alice's picture post after we route `blob`'s onion address
    // to `stall_sock`!
    let alice_nprofile = ok(
        &alice.sock,
        "identity.share",
        json!({ "identity": alice.id }),
    )
    .await["nprofile"]
        .as_str()
        .unwrap()
        .to_owned();
    ok(
        &bob.sock,
        "follow.add",
        json!({ "identity": bob.id, "contact": alice_nprofile }),
    )
    .await;
    let raw = jpeg_with_exif(64, 64, b"LOCK-TEST");
    let uploaded = stage_and_commit(&alice.sock, alice.id, "a.jpg", raw, 4096, "post").await;
    let pic_id = ok(
        &alice.sock,
        "picture.publish",
        json!({
            "identity": alice.id,
            "title": "Stall test",
            "images": [{ "sha256": uploaded.sha256 }],
        }),
    )
    .await["id"]
        .as_str()
        .unwrap()
        .to_owned();

    wait_for("bob receives stall-test picture", || async {
        let page = ok(&bob.sock, "feed.page", json!({ "identity": bob.id })).await;
        page["notes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["id"] == pic_id)
    })
    .await;

    // Re-route the blob server's onion address to the hanging stall socket!
    let blob_addr = OnionV3Addr::from_public_key([75u8; 32]);
    transport.route(PeerAddr::OnionV3(blob_addr), 80, &stall_sock);

    let bob_sock = bob.sock.clone();
    let bob_id = bob.id;
    let fetch_task = tokio::spawn(async move {
        call(
            &bob_sock,
            "media.fetch",
            json!({
                "identity": bob_id,
                "target": { "kind": "event_attachment", "event_id": pic_id, "ord": 0 },
                "mode": "explicit",
            }),
        )
        .await
    });

    // Wait until Bob's fetch has actually connected to the stalled socket.
    tokio::time::timeout(Duration::from_secs(5), connected_rx.recv())
        .await
        .expect("fetch connected to stalled server");

    let t0 = Instant::now();
    ok(&bob.sock, "vault.lock", json!({})).await;
    let lock_elapsed = t0.elapsed();
    assert!(
        lock_elapsed < Duration::from_secs(2),
        "vault.lock blocked for {lock_elapsed:?}"
    );

    let fetch_res = tokio::time::timeout(Duration::from_secs(2), fetch_task)
        .await
        .expect("stalled media.fetch aborted promptly on vault.lock")
        .unwrap();
    assert_eq!(fetch_res.unwrap_err().0, code::LOCKED);
}

#[tokio::test(flavor = "multi_thread")]
async fn settings_media_fields_roundtrip_and_validate() {
    let transport = Arc::new(LoopbackTransport::new());
    let (_dir, sock, _d) = daemon(&transport);
    ok(&sock, "vault.create", json!({ "passphrase": "pw" })).await;

    let s0 = ok(&sock, "settings.get", json!({})).await;
    assert_eq!(s0["media_auto_fetch_max_bytes"], 0);
    assert_eq!(s0["media_auto_fetch_group_stream"], false);
    assert_eq!(s0["media_cache_max_mb"], 256);

    // Reject out-of-range auto-fetch cap and cache size.
    let mut bad_auto = s0.clone();
    bad_auto["media_auto_fetch_max_bytes"] = json!(8 * 1024 * 1024 + 1);
    assert_eq!(
        call(&sock, "settings.set", bad_auto).await.unwrap_err().0,
        code::INVALID
    );
    let mut bad_cache = s0.clone();
    bad_cache["media_cache_max_mb"] = json!(8);
    assert_eq!(
        call(&sock, "settings.set", bad_cache).await.unwrap_err().0,
        code::INVALID
    );

    // Valid update persists cleanly.
    let mut next = s0;
    next["media_auto_fetch_max_bytes"] = json!(2_097_152);
    next["media_auto_fetch_group_stream"] = json!(true);
    next["media_cache_max_mb"] = json!(128);
    ok(&sock, "settings.set", next.clone()).await;
    let after = ok(&sock, "settings.get", json!({})).await;
    assert_eq!(after, next);
}
