//! Phase 3 acceptance, IPC side: other users refused, oversized lines rejected, no secret in
//! any response, and a locked daemon has no transport and no open database.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use nostr::nips::nip19::FromBech32;
use nostr::nips::nip49::EncryptedSecretKey;
use serde_json::{Value, json};
use ungov_core::sync::EngineConfig;
use ungov_cored::{Daemon, Options};
use ungov_ipc::{Client, MAX_LINE, NoParams, Status, code};
use ungov_transport::{LoopbackTransport, Transport};

struct Env {
    dir: tempfile::TempDir,
    sock: PathBuf,
    made: Arc<AtomicUsize>,
    daemon: Arc<Daemon>,
    /// The transport every unlock gets; no routes unless a test adds one.
    transport: Arc<LoopbackTransport>,
}

fn start(uid: u32) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("core.sock");
    let made = Arc::new(AtomicUsize::new(0));
    let counter = made.clone();
    let transport = Arc::new(LoopbackTransport::new());
    let shared = transport.clone();
    let daemon = Daemon::new(Options {
        data_dir: dir.path().join("data"),
        own_uid: uid,
        kdf: || Ok(ungov_core::vault::FLOOR),
        make_transport: Box::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            Ok(shared.clone() as Arc<dyn Transport>)
        }),
        engine: EngineConfig::default(),
        policy: ungov_core::Policy {
            preset: ungov_proto::policy::Preset::Fast,
            pow_bits: 16,
            ..ungov_core::Policy::default()
        },
    })
    .unwrap();
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    tokio::spawn(daemon.clone().serve(listener));
    Env {
        dir,
        sock,
        made,
        daemon,
        transport,
    }
}

fn me() -> u32 {
    rustix::process::getuid().as_raw()
}

/// Send raw bytes, return the raw reply line (empty on EOF).
async fn raw(sock: &Path, bytes: Vec<u8>) -> String {
    let sock = sock.to_owned();
    tokio::task::spawn_blocking(move || {
        let mut s = UnixStream::connect(sock).unwrap();
        let _ = s.write_all(&bytes);
        let mut line = String::new();
        let _ = BufReader::new(s).read_line(&mut line);
        line
    })
    .await
    .unwrap()
}

/// One call; returns the raw line and the parsed result or error.
async fn call(sock: &Path, method: &str, params: Value) -> (String, Result<Value, i64>) {
    let req = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    let line = raw(sock, format!("{req}\n").into_bytes()).await;
    let v: Value = serde_json::from_str(&line).unwrap();
    let out = match v.get("error") {
        Some(e) => Err(e["code"].as_i64().unwrap()),
        None => Ok(v["result"].clone()),
    };
    (line, out)
}

async fn ok(sock: &Path, method: &str, params: Value) -> Value {
    call(sock, method, params).await.1.unwrap()
}

async fn code_of(sock: &Path, method: &str, params: Value) -> i64 {
    call(sock, method, params).await.1.unwrap_err()
}

/// Does this process hold an open file descriptor on `path`?
fn is_open(path: &Path) -> bool {
    std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|e| std::fs::read_link(e.unwrap().path()).ok())
        .any(|t| t == path)
}

#[tokio::test(flavor = "multi_thread")]
async fn other_user_is_refused_without_a_byte() {
    let env = start(me() + 1);
    let req = br#"{"jsonrpc":"2.0","id":1,"method":"status.get"}"#.to_vec();
    assert_eq!(raw(&env.sock, [req, b"\n".to_vec()].concat()).await, "");
}

#[tokio::test(flavor = "multi_thread")]
async fn oversized_line_is_rejected_and_closed() {
    let env = start(me());
    // Exactly at the limit still works.
    let req = r#"{"jsonrpc":"2.0","id":1,"method":"status.get"}"#;
    let padded = format!("{req}{}\n", " ".repeat(MAX_LINE - req.len()));
    let line = raw(&env.sock, padded.into_bytes()).await;
    assert!(line.contains("\"result\""), "{line}");

    let sock = env.sock.clone();
    let (reply, rest) = tokio::task::spawn_blocking(move || {
        let mut s = UnixStream::connect(sock).unwrap();
        let _ = s.write_all(&vec![b'a'; MAX_LINE + 1]);
        let mut r = BufReader::new(s);
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        let mut rest = Vec::new();
        r.read_to_end(&mut rest).unwrap();
        (line, rest)
    })
    .await
    .unwrap();
    let v: Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(v["error"]["code"], code::INVALID_REQUEST);
    assert!(rest.is_empty(), "connection closed after the error");
}

#[tokio::test(flavor = "multi_thread")]
async fn locked_daemon_has_no_transport_and_no_database() {
    let env = start(me());
    let db = env.dir.path().join("data/main.db");
    let status = |v: Value| serde_json::from_value::<Status>(v).unwrap();

    let s = status(ok(&env.sock, "status.get", json!({})).await);
    assert_eq!(
        serde_json::to_value(&s).unwrap(),
        json!({"vault": "none", "network": {"state": "off"}})
    );
    assert_eq!(
        code_of(&env.sock, "identity.list", json!({})).await,
        code::LOCKED
    );
    assert_eq!(env.made.load(Ordering::SeqCst), 0);

    ok(&env.sock, "vault.create", json!({"passphrase": "pw"})).await;
    assert_eq!(env.made.load(Ordering::SeqCst), 1);
    assert!(is_open(&db));
    let s = status(ok(&env.sock, "status.get", json!({})).await);
    assert_eq!(s.vault, ungov_ipc::VaultState::Unlocked);
    assert_ne!(s.network, ungov_ipc::Network::Off);

    ok(&env.sock, "vault.lock", json!({})).await;
    let s = status(ok(&env.sock, "status.get", json!({})).await);
    assert_eq!(s.vault, ungov_ipc::VaultState::Locked);
    assert_eq!(s.network, ungov_ipc::Network::Off);
    assert_eq!(
        code_of(&env.sock, "identity.list", json!({})).await,
        code::LOCKED
    );
    assert!(!is_open(&db), "main.db still open while locked");

    assert_eq!(
        code_of(&env.sock, "vault.unlock", json!({"passphrase": "nope"})).await,
        code::WRONG_PASSPHRASE
    );
    assert_eq!(
        env.made.load(Ordering::SeqCst),
        1,
        "no transport for a wrong passphrase"
    );
    assert!(!is_open(&db));
    env.daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn session_never_returns_a_secret_key() {
    let env = start(me());
    let sock = &env.sock;
    let mut lines = Vec::new();
    let mut go = async |m: &str, p: Value| {
        let (line, r) = call(sock, m, p).await;
        lines.push(line);
        r
    };

    go("vault.create", json!({"passphrase": "pw"}))
        .await
        .unwrap();
    assert_eq!(
        go("vault.create", json!({"passphrase": "pw"})).await,
        Err(code::VAULT_EXISTS)
    );
    let id = go("identity.create", json!({"label": "alice"}))
        .await
        .unwrap();
    let n = id["id"].as_i64().unwrap();
    assert!(id["npub"].as_str().unwrap().starts_with("npub1"));
    assert_eq!(go("identity.list", json!({})).await.unwrap(), json!([id]));
    assert_eq!(
        go("identity.create", json!({"label": "x".repeat(65)})).await,
        Err(code::INVALID)
    );

    let url = format!(
        "ws://{}",
        ungov_proto::OnionV3Addr::from_public_key([7; 32])
    );
    let bad = go(
        "relay.add",
        json!({"identity": n, "url": "wss://example.com", "read": true, "write": true}),
    )
    .await;
    assert_eq!(bad, Err(code::INVALID));
    go(
        "relay.add",
        json!({"identity": n, "url": url, "read": true, "write": false, "inbox": true}),
    )
    .await
    .unwrap();
    let mut list = go("relay.list", json!({"identity": n})).await.unwrap();
    // The engine may already have failed to reach the made-up relay: timing, not checked.
    assert!(list[0]["fail_streak"].as_u64().is_some());
    list[0].as_object_mut().unwrap().remove("fail_streak");
    assert_eq!(
        list,
        json!([{"url": url, "read": true, "write": false, "inbox": true,
                 "last_synced_at": null, "queued": 0, "failed": 0, "last_error": null}])
    );
    assert_eq!(
        go("relay.list", json!({"identity": 999})).await,
        Err(code::INVALID)
    );

    // dm.*: never to our own other identity; a contact without an inbox list cannot be
    // messaged; an empty conversation lists nothing.
    let other = go("identity.create", json!({})).await.unwrap();
    let to = |peer: &Value| json!({"identity": n, "peer": peer, "text": "hi"});
    assert_eq!(go("dm.send", to(&other["npub"])).await, Err(code::INVALID));
    let stranger = json!(nostr::key::Keys::generate().public_key().to_hex());
    assert_eq!(go("dm.send", to(&stranger)).await, Err(code::INVALID));
    let empty = go("dm.list", json!({"identity": n, "peer": stranger}))
        .await
        .unwrap();
    assert_eq!(
        (&empty["messages"], &empty["more"]),
        (&json!([]), &json!(false))
    );
    assert_eq!(
        go("dm.conversations", json!({"identity": n})).await,
        Ok(json!({"conversations": [], "more": false}))
    );
    assert_eq!(
        go("dm.conversations", json!({"identity": 999})).await,
        Err(code::INVALID)
    );

    assert_eq!(
        go("identity.export", json!({"id": n, "passphrase": "nope"})).await,
        Err(code::WRONG_PASSPHRASE)
    );
    let exported = go("identity.export", json!({"id": n, "passphrase": "pw"}))
        .await
        .unwrap();
    let ncryptsec = exported["ncryptsec"].as_str().unwrap().to_owned();
    go(
        "vault.change_passphrase",
        json!({"old": "pw", "new": "pw2"}),
    )
    .await
    .unwrap();
    // identity.import: another client's export, with its own passphrase.
    let foreign = nostr::key::Keys::generate();
    let foreign_enc = nostr::nips::nip49::EncryptedSecretKey::new(
        foreign.secret_key(),
        "theirs",
        4,
        nostr::nips::nip49::KeySecurity::Medium,
    )
    .unwrap();
    let foreign_sec = nostr::nips::nip19::ToBech32::to_bech32(&foreign_enc).unwrap();
    let import = |key: &str, pass: &str, label: Value| json!({"ncryptsec": key, "passphrase": pass, "label": label});
    assert_eq!(
        go("identity.import", import(&foreign_sec, "pw2", json!(null))).await,
        Err(code::WRONG_PASSPHRASE)
    );
    assert_eq!(
        go(
            "identity.import",
            import(&foreign_sec, "theirs", json!("x".repeat(65)))
        )
        .await,
        Err(code::INVALID)
    );
    let imported = go(
        "identity.import",
        import(&foreign_sec, "theirs", json!("theirs")),
    )
    .await
    .unwrap();
    let npub = nostr::nips::nip19::ToBech32::to_bech32(&foreign.public_key()).unwrap();
    assert_eq!(
        (&imported["npub"], &imported["label"]),
        (&json!(npub), &json!("theirs"))
    );
    // Already in this vault: the foreign key again, and our own export.
    assert_eq!(
        go(
            "identity.import",
            import(&foreign_sec, "theirs", json!(null))
        )
        .await,
        Err(code::INVALID)
    );
    assert_eq!(
        go("identity.import", import(&ncryptsec, "pw", json!(null))).await,
        Err(code::INVALID)
    );
    assert_eq!(
        go(
            "identity.import",
            import("ncryptsec1nope", "pw", json!(null))
        )
        .await,
        Err(code::INVALID)
    );

    // identity.delete: the vault passphrase again; the imported identity goes.
    let gone = imported["id"].as_i64().unwrap();
    assert_eq!(
        go("identity.delete", json!({"id": gone, "passphrase": "nope"})).await,
        Err(code::WRONG_PASSPHRASE)
    );
    assert_eq!(
        go("identity.delete", json!({"id": 999, "passphrase": "pw2"})).await,
        Err(code::INVALID)
    );
    go("identity.delete", json!({"id": gone, "passphrase": "pw2"}))
        .await
        .unwrap();
    let left = go("identity.list", json!({})).await.unwrap();
    assert!(
        left.as_array()
            .unwrap()
            .iter()
            .all(|i| i["id"] != json!(gone))
    );

    go("vault.lock", json!({})).await.unwrap();
    assert_eq!(
        go(
            "identity.import",
            import(&foreign_sec, "theirs", json!(null))
        )
        .await,
        Err(code::LOCKED)
    );
    assert_eq!(
        go("vault.unlock", json!({"passphrase": "pw"})).await,
        Err(code::WRONG_PASSPHRASE)
    );
    go("vault.unlock", json!({"passphrase": "pw2"}))
        .await
        .unwrap();

    assert_eq!(go("no.such", json!({})).await, Err(code::METHOD_NOT_FOUND));
    assert_eq!(
        go("identity.export", json!({"id": "x"})).await,
        Err(code::INVALID_PARAMS)
    );
    // Malformed input never echoes back the passphrase it carried.
    let echoed = call(
        sock,
        "vault.unlock",
        json!({"passphrase": 5, "extra": "hunter2"}),
    )
    .await;
    assert_eq!(echoed.1, Err(code::INVALID_PARAMS));
    assert!(!echoed.0.contains("hunter2"));
    assert!(
        raw(sock, b"{not json\n".to_vec())
            .await
            .contains(&code::PARSE.to_string())
    );

    // The real client works too.
    let s = env.sock.clone();
    let status: Status = tokio::task::spawn_blocking(move || {
        Client::connect(&s)
            .unwrap()
            .call("status.get", &NoParams {})
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(status.vault, ungov_ipc::VaultState::Unlocked);

    let secret = EncryptedSecretKey::from_bech32(&ncryptsec)
        .unwrap()
        .decrypt("pw")
        .unwrap();
    let hex = secret.to_secret_hex();
    for line in &lines {
        assert!(!line.contains("nsec1"), "{line}");
        assert!(!line.contains(&hex), "{line}");
        assert!(!line.contains("\"pw"), "{line}");
    }
    env.daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn social_methods_over_ipc() {
    let env = start(me());
    let sock = &env.sock;
    let mut lines = Vec::new();
    let mut go = async |m: &str, p: Value| {
        let (line, r) = call(sock, m, p).await;
        lines.push(line);
        r
    };
    go("vault.create", json!({"passphrase": "pw"}))
        .await
        .unwrap();
    let i1 = go("identity.create", json!({})).await.unwrap()["id"]
        .as_i64()
        .unwrap();
    let i2 = go("identity.create", json!({})).await.unwrap()["id"]
        .as_i64()
        .unwrap();
    let url = format!(
        "ws://{}",
        ungov_proto::OnionV3Addr::from_public_key([7; 32])
    );
    go(
        "relay.add",
        json!({"identity": i1, "url": url, "read": true, "write": true}),
    )
    .await
    .unwrap();

    let note = go("note.publish", json!({"identity": i1, "content": "hello"}))
        .await
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let liked = go(
        "reaction.set",
        json!({"identity": i1, "target": note, "like": true}),
    )
    .await;
    assert!(liked.unwrap()["id"].is_string());
    let again = go(
        "reaction.set",
        json!({"identity": i1, "target": note, "like": true}),
    )
    .await;
    assert!(again.unwrap()["id"].is_null(), "liking again is a no-op");
    // Unlike, then like again within the same rounding window: the rebuilt like would be the
    // very event just deleted; it must still go through (owner's report, 2026-11-23).
    for like in [false, true, false, true] {
        let r = go(
            "reaction.set",
            json!({"identity": i1, "target": note, "like": like}),
        )
        .await;
        assert!(r.unwrap()["id"].is_string(), "like = {like}");
    }
    let reply = go(
        "note.publish",
        json!({"identity": i1, "content": "re", "reply_to": note}),
    )
    .await
    .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let page = go("feed.page", json!({"identity": i1})).await.unwrap();
    let first = &page["notes"][1];
    assert_eq!(first["id"], note.as_str());
    assert_eq!(first["liked_by_me"], true);
    assert_eq!(first["likes_followed"], 1);
    assert_eq!(first["likes_total_unverified"], 1);
    assert_eq!(first["replies_followed"], 1);
    assert_eq!(page["notes"][0]["reply_to"], note.as_str());
    // Our own note carries its delivery over our one write relay (whatever its state by now).
    let d = &first["delivery"];
    let total: u64 = ["queued", "sent", "failed"]
        .iter()
        .map(|k| d[*k].as_u64().unwrap())
        .sum();
    assert_eq!(total, 1, "{d}");
    // feed.author: the same note, with its delivery, among i1's own notes.
    let ids = go("identity.list", json!({})).await.unwrap();
    let me = ids
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["id"] == json!(i1))
        .unwrap()["npub"]
        .clone();
    let mine = go("feed.author", json!({"identity": i1, "pubkey": me}))
        .await
        .unwrap();
    let found = mine["notes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["id"] == note.as_str())
        .unwrap();
    // Its state may have moved on since; that it is there is the point.
    assert!(found["delivery"].is_object(), "{found}");
    assert_eq!(
        go("feed.author", json!({"identity": i1, "pubkey": "nope"})).await,
        Err(code::INVALID)
    );

    let thread = go("thread.get", json!({"identity": i1, "id": reply}))
        .await
        .unwrap();
    assert_eq!(thread["root"], note.as_str());
    assert_eq!(thread["notes"].as_array().unwrap().len(), 2);
    assert!(
        thread["notes"][0]["delivery"].is_object(),
        "thread notes too"
    );
    go("event.delete", json!({"identity": i1, "id": reply}))
        .await
        .unwrap();
    let thread = go("thread.get", json!({"identity": i1, "id": note}))
        .await
        .unwrap();
    assert_eq!(thread["notes"].as_array().unwrap().len(), 1);

    // Another identity of this vault: no cross-identity action.
    let share2 = go("identity.share", json!({"identity": i2})).await.unwrap()["nprofile"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        go("follow.add", json!({"identity": i1, "contact": share2})).await,
        Err(code::INVALID)
    );
    let reply2 = json!({"identity": i2, "content": "x", "reply_to": note});
    assert_eq!(go("note.publish", reply2).await, Err(code::INVALID));
    assert_eq!(
        go("event.delete", json!({"identity": i2, "id": note})).await,
        Err(code::INVALID)
    );

    let share1 = go("identity.share", json!({"identity": i1})).await.unwrap()["nprofile"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(share1.starts_with("nprofile1"));

    let stranger = nostr::key::Keys::generate().public_key();
    let npub = nostr::nips::nip19::ToBech32::to_bech32(&stranger).unwrap();
    let f = go("follow.add", json!({"identity": i1, "contact": npub}))
        .await
        .unwrap();
    assert_eq!(f, json!({"npub": npub, "hints": []}));
    let list = go("follow.list", json!({"identity": i1})).await.unwrap();
    assert_eq!(list[0]["npub"], npub.as_str());
    assert_eq!(list[0]["fingerprint"].as_str().unwrap().len(), 9);
    go("follow.remove", json!({"identity": i1, "contact": npub}))
        .await
        .unwrap();
    assert_eq!(
        go("follow.list", json!({"identity": i1})).await.unwrap(),
        json!([])
    );
    go("mute.add", json!({"identity": i1, "contact": npub}))
        .await
        .unwrap();
    assert_eq!(
        go("mute.list", json!({"identity": i1})).await.unwrap()[0]["npub"],
        npub.as_str()
    );
    go("mute.remove", json!({"identity": i1, "contact": npub}))
        .await
        .unwrap();

    go(
        "profile.set",
        json!({"identity": i1, "name": "Al", "about": "hi"}),
    )
    .await
    .unwrap();
    let me1 = go("identity.list", json!({})).await.unwrap()[0]["npub"].clone();
    let prof = go("profile.get", json!({"pubkey": me1})).await.unwrap();
    assert_eq!(
        (prof["author"]["name"].clone(), prof["about"].clone()),
        (json!("Al"), json!("hi"))
    );

    // Bad input.
    let bad_id = json!({"identity": i1, "id": "nope"});
    assert_eq!(go("thread.get", bad_id).await, Err(code::INVALID));
    let bad_key = json!({"identity": i1, "contact": "nope"});
    assert_eq!(go("follow.add", bad_key).await, Err(code::INVALID));
    let empty = json!({"identity": i1, "content": "  "});
    assert_eq!(go("note.publish", empty).await, Err(code::INVALID));
    let other = format!(
        "ws://{}",
        ungov_proto::OnionV3Addr::from_public_key([8; 32])
    );
    let not_mine = json!({"identity": i1, "url": other});
    assert_eq!(go("feed.relay", not_mine).await, Err(code::INVALID));
    assert_eq!(
        go("feed.page", json!({"identity": i1, "url": url})).await,
        Err(code::INVALID_PARAMS)
    );

    assert_eq!(
        go("relay.remove", json!({"identity": i1, "url": url})).await,
        Ok(json!(true))
    );
    assert_eq!(
        go("relay.remove", json!({"identity": i1, "url": url})).await,
        Ok(json!(false))
    );

    for line in &lines {
        assert!(!line.contains("nsec1"), "{line}");
    }
    env.daemon.shutdown().await;
}

/// `vault.lock` must not wait for a relay read in progress: a relay that accepts the connection
/// and never answers holds `thread.get` until its timeout, yet lock returns at once and the read
/// is stopped.
#[tokio::test(flavor = "multi_thread")]
async fn lock_does_not_wait_for_a_hanging_relay() {
    let env = start(me());
    let hang = env.dir.path().join("hang.sock");
    let listener = tokio::net::UnixListener::bind(&hang).unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let seen = accepted.clone();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            seen.fetch_add(1, Ordering::SeqCst);
            held.push(stream); // never answer, never close
        }
    });
    let addr = ungov_proto::OnionV3Addr::from_public_key([5; 32]);
    let url: ungov_proto::OnionUrl = format!("ws://{addr}").parse().unwrap();
    env.transport
        .route(ungov_transport::PeerAddr::OnionV3(addr), url.port(), &hang);

    ok(&env.sock, "vault.create", json!({"passphrase": "pw"})).await;
    let id = ok(&env.sock, "identity.create", json!({})).await["id"].clone();
    let relay = json!({"identity": id, "url": url.to_string(), "read": true, "write": false});
    ok(&env.sock, "relay.add", relay).await;

    // An unknown event: thread.get goes to the hanging relay for it.
    let sock = env.sock.clone();
    let missing = "09".repeat(32);
    let read = tokio::spawn(async move {
        call(&sock, "thread.get", json!({"identity": id, "id": missing}))
            .await
            .1
    });
    ungov_core_wait(|| accepted.load(Ordering::SeqCst) > 0).await;

    let started = std::time::Instant::now();
    ok(&env.sock, "vault.lock", json!({})).await;
    let took = started.elapsed();
    assert!(
        took < std::time::Duration::from_secs(2),
        "lock waited {took:?}"
    );

    // The read was stopped by the lock and fails cleanly instead of running on.
    let r = tokio::time::timeout(std::time::Duration::from_secs(5), read)
        .await
        .expect("read stopped with the lock")
        .unwrap();
    assert_eq!(r, Err(code::LOCKED));
}

async fn ungov_core_wait(mut cond: impl FnMut() -> bool) {
    for _ in 0..200 {
        if cond() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("the read never reached the relay");
}
