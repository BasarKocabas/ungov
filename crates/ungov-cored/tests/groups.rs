//! Phase 6 over IPC: three daemons and one relay on loopback drive groups and channels through
//! the `group.*` and `channel.*` methods only, and a hanging relay never holds up `vault.lock`
//! during `group.create`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::{Value, json};
use ungov_core::sync::EngineConfig;
use ungov_cored::{Config, Daemon, Options};
use ungov_ipc::code;
use ungov_proto::{OnionUrl, OnionV3Addr};
use ungov_transport::{LoopbackTransport, PeerAddr, Transport};

struct Member {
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
        engine: EngineConfig::default(),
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

/// A real relay behind a fake onion address, accepting everything a test sends.
fn relay(dir: &Path, transport: &LoopbackTransport, n: u8) -> OnionUrl {
    let mut cfg = ungov_relay::config::Config::default();
    cfg.storage.path = dir.join(format!("relay{n}.db"));
    cfg.pow.default_min_bits = 0;
    cfg.pow.kind.clear();
    cfg.rate.events_burst = 1000;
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
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(ungov_relay::conn::serve(relay.clone(), stream));
        }
    });
    url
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

async fn code_of(sock: &Path, method: &str, params: Value) -> i64 {
    call(sock, method, params).await.unwrap_err().0
}

/// Ask until `done` holds (the daemons settle in the background).
async fn until(
    what: &str,
    sock: &Path,
    method: &str,
    params: Value,
    done: impl Fn(&Result<Value, (i64, String)>) -> bool,
) -> Value {
    for _ in 0..600 {
        let r = call(sock, method, params.clone()).await;
        if done(&r) {
            return r.unwrap_or(Value::Null);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out waiting for {what}");
}

async fn member(transport: &Arc<LoopbackTransport>, url: &OnionUrl) -> Member {
    let (dir, sock, daemon) = daemon(transport);
    ok(&sock, "vault.create", json!({"passphrase": "pw"})).await;
    let me = ok(&sock, "identity.create", json!({})).await;
    let id = me["id"].as_i64().unwrap();
    let relay =
        json!({"identity": id, "url": url.to_string(), "read": true, "write": true, "inbox": true});
    ok(&sock, "relay.add", relay).await;
    Member {
        _dir: dir,
        sock,
        _daemon: daemon,
        id,
        npub: me["npub"].as_str().unwrap().to_owned(),
    }
}

/// `inviter` asks until the members' key packages are on the relay and the call goes through.
async fn until_invited(inviter: &Member, method: &str, params: Value) -> Value {
    until(
        "the members' key packages",
        &inviter.sock,
        method,
        params,
        |r| r.is_ok(),
    )
    .await
}

async fn accept(m: &Member) -> String {
    let invites = until(
        "an invitation",
        &m.sock,
        "group.invites",
        json!({"identity": m.id}),
        |r| {
            r.as_ref()
                .is_ok_and(|v| !v["invites"].as_array().unwrap().is_empty())
        },
    )
    .await;
    let invite = invites["invites"][0]["id"].as_str().unwrap().to_owned();
    assert_eq!(invites["invites"][0]["reviewed"], false);
    let p = json!({"identity": m.id, "invite": invite});
    // Confirming first is refused: the rule must have been shown.
    assert_eq!(
        code_of(&m.sock, "group.confirm", p.clone()).await,
        code::INVALID
    );
    let review = ok(&m.sock, "group.review", p.clone()).await;
    assert!(["delete", "keep"].contains(&review["history"].as_str().unwrap()));
    assert_eq!(review["rule_set"], true);
    let listed = ok(&m.sock, "group.invites", json!({"identity": m.id})).await;
    assert_eq!(listed["invites"][0]["reviewed"], true);
    let joined = ok(&m.sock, "group.confirm", p).await;
    assert_eq!(joined["group"], review["group"]);
    joined["group"].as_str().unwrap().to_owned()
}

fn texts(v: &Value) -> Vec<String> {
    v["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["text"].as_str().unwrap().to_owned())
        .collect()
}

async fn until_text(m: &Member, group: &str, channel: Option<&str>, text: &str) -> Value {
    let mut p = json!({"identity": m.id, "group": group});
    if let Some(c) = channel {
        p["channel"] = json!(c);
    }
    until(text, &m.sock, "group.messages", p, |r| {
        r.as_ref().is_ok_and(|v| texts(v).iter().any(|t| t == text))
    })
    .await
}

fn channel_names(v: &Value) -> Vec<String> {
    v["channels"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn groups_and_channels_over_ipc() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_test_writer()
        .try_init();
    let relays = tempfile::tempdir().unwrap();
    let transport = Arc::new(LoopbackTransport::new());
    let url = relay(relays.path(), &transport, 1);
    let a = member(&transport, &url).await;
    let b = member(&transport, &url).await;
    let c = member(&transport, &url).await;

    // Refused before anything reaches a relay.
    let bad_name = json!({"identity": a.id, "name": "", "history": "keep", "members": [b.npub]});
    assert_eq!(
        code_of(&a.sock, "group.create", bad_name).await,
        code::INVALID
    );
    let many: Vec<_> = (0..21).map(|_| b.npub.clone()).collect();
    let too_many = json!({"identity": a.id, "name": "g", "history": "keep", "members": many});
    assert_eq!(
        code_of(&a.sock, "group.create", too_many).await,
        code::INVALID
    );
    // The history rule has no default (owner, 2026-11-30).
    let no_rule = json!({"identity": a.id, "name": "g", "members": [b.npub]});
    assert_ne!(code_of(&a.sock, "group.create", no_rule).await, 0);

    // Create with Bob; Bob joins and they talk.
    let created = until_invited(
        &a,
        "group.create",
        json!({"identity": a.id, "name": "team", "history": "delete", "members": [b.npub]}),
    )
    .await;
    let group = created["group"].as_str().unwrap().to_owned();
    assert_eq!(accept(&b).await, group);
    let listed = ok(&b.sock, "group.list", json!({"identity": b.id})).await;
    assert_eq!(listed["groups"][0]["id"], group.as_str());
    assert_eq!(listed["groups"][0]["name"], "team");
    assert_eq!(listed["groups"][0]["admin"], false);
    assert_eq!(listed["groups"][0]["history"], "delete");
    assert_eq!(listed["groups"][0]["rule_changed"], false);
    assert_eq!(listed["groups"][0]["broken"], false);
    let send = |m: &Member, channel: Option<&str>, text: &str| {
        let mut p = json!({"identity": m.id, "group": group, "text": text});
        if let Some(c) = channel {
            p["channel"] = json!(c);
        }
        (m.sock.clone(), p)
    };
    let (s, p) = send(&a, None, "hi bob");
    ok(&s, "group.send", p).await;
    let got = until_text(&b, &group, None, "hi bob").await;
    assert_eq!(got["messages"][0]["sender"]["npub"], a.npub.as_str());
    assert_eq!(got["messages"][0]["from_me"], false);
    let (s, p) = send(&b, None, "hi alice");
    ok(&s, "group.send", p).await;
    let got = until_text(&a, &group, None, "hi alice").await;
    // Our own message carries its delivery over the group's relays; others' none.
    let mine = &got["messages"][0];
    assert_eq!(
        (mine["text"].as_str(), mine["from_me"].as_bool()),
        (Some("hi bob"), Some(true))
    );
    assert!(mine["delivery"].is_object(), "{mine}");
    assert!(got["messages"][1]["delivery"].is_null());
    // Pages of one: the cursor leads to the older message, then no further.
    let newest = ok(
        &a.sock,
        "group.messages",
        json!({"identity": a.id, "group": group, "limit": 1}),
    )
    .await;
    assert_eq!(texts(&newest), ["hi alice"]);
    assert_eq!(newest["more"], true);
    let older = ok(
        &a.sock,
        "group.messages",
        json!({"identity": a.id, "group": group, "limit": 1, "before": newest["cursor"]}),
    )
    .await;
    assert_eq!(texts(&older), ["hi bob"]);
    assert_eq!(
        (older["more"].as_bool(), older["cursor"].is_null()),
        (Some(false), true)
    );
    let bad = json!({"identity": a.id, "group": group, "before": "x"});
    assert_eq!(code_of(&a.sock, "group.messages", bad).await, code::INVALID);

    // Carol is invited by the admin; Bob may not.
    let by_bob = json!({"identity": b.id, "group": group, "members": [c.npub]});
    assert_eq!(
        code_of(&b.sock, "group.invite", by_bob).await,
        code::INVALID
    );
    until_invited(
        &a,
        "group.invite",
        json!({"identity": a.id, "group": group, "members": [c.npub]}),
    )
    .await;
    assert_eq!(accept(&c).await, group);
    let members = until(
        "three members",
        &a.sock,
        "group.members",
        json!({"identity": a.id, "group": group}),
        |r| {
            r.as_ref()
                .is_ok_and(|v| v["members"].as_array().unwrap().len() == 3)
        },
    )
    .await;
    let admins: Vec<_> = members["members"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["admin"] == true)
        .map(|m| m["author"]["npub"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(admins, std::slice::from_ref(&a.npub));

    // Channels: added, used, renamed and removed by the admin; refused for Bob.
    let design = ok(
        &a.sock,
        "channel.add",
        json!({"identity": a.id, "group": group, "name": "design"}),
    )
    .await;
    let design = design["channel"].as_str().unwrap().to_owned();
    let list = json!({"identity": b.id, "group": group});
    let seen = until(
        "bob sees design",
        &b.sock,
        "channel.list",
        list.clone(),
        |r| r.as_ref().is_ok_and(|v| channel_names(v) == ["design"]),
    )
    .await;
    // A public channel is open to every workspace member (manual Tor run, 2026-11-29).
    assert_eq!(seen["channels"][0]["private"], false);
    assert_eq!(seen["channels"][0]["joined"], true);
    let by_bob = json!({"identity": b.id, "group": group, "name": "mine"});
    assert_eq!(code_of(&b.sock, "channel.add", by_bob).await, code::INVALID);
    let (s, p) = send(&a, Some(&design), "in design");
    ok(&s, "group.send", p).await;
    until_text(&b, &group, Some(&design), "in design").await;
    let default = ok(
        &b.sock,
        "group.messages",
        json!({"identity": b.id, "group": group}),
    )
    .await;
    assert!(!texts(&default).contains(&"in design".to_string()));
    let unknown = json!({"identity": a.id, "group": group, "channel": "0".repeat(32), "text": "x"});
    assert_eq!(code_of(&a.sock, "group.send", unknown).await, code::INVALID);
    let rename = json!({"identity": a.id, "group": group, "channel": design, "name": "studio"});
    ok(&a.sock, "channel.rename", rename).await;
    until(
        "bob sees studio",
        &b.sock,
        "channel.list",
        list.clone(),
        |r| r.as_ref().is_ok_and(|v| channel_names(v) == ["studio"]),
    )
    .await;
    let remove = json!({"identity": a.id, "group": group, "channel": design});
    ok(&a.sock, "channel.remove", remove).await;
    until(
        "bob sees no channel",
        &b.sock,
        "channel.list",
        list.clone(),
        |r| r.as_ref().is_ok_and(|v| channel_names(v).is_empty()),
    )
    .await;

    // A private channel with Bob: Carol sees its name and a lock, never its messages.
    let private = ok(
        &a.sock,
        "channel.create_private",
        json!({"identity": a.id, "group": group, "name": "board", "members": [b.npub]}),
    )
    .await;
    let board = private["group"].as_str().unwrap().to_owned();
    let seen = until(
        "carol sees board",
        &c.sock,
        "channel.list",
        json!({"identity": c.id, "group": group}),
        |r| r.as_ref().is_ok_and(|v| channel_names(v) == ["board"]),
    )
    .await;
    assert_eq!(seen["channels"][0]["private"], true);
    assert_eq!(seen["channels"][0]["joined"], false);
    assert_eq!(accept(&b).await, board);
    let seen = ok(&b.sock, "channel.list", list.clone()).await;
    assert_eq!(seen["channels"][0]["joined"], true);
    // Listed as a channel of its workspace, not as a group of its own.
    let listed = ok(&b.sock, "group.list", json!({"identity": b.id})).await;
    let of: Vec<_> = listed["groups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| (g["id"].as_str().unwrap(), g["channel_of"].as_str()))
        .collect();
    assert!(
        of.contains(&(board.as_str(), Some(group.as_str()))),
        "{of:?}"
    );
    assert!(of.contains(&(group.as_str(), None)), "{of:?}");
    ok(
        &a.sock,
        "group.send",
        json!({"identity": a.id, "group": board, "text": "board only"}),
    )
    .await;
    until_text(&b, &board, None, "board only").await;
    let carol_board = json!({"identity": c.id, "group": board});
    assert_eq!(
        code_of(&c.sock, "group.messages", carol_board).await,
        code::INVALID
    );

    // Carol is removed, Bob leaves: Alice is alone.
    let by_bob = json!({"identity": b.id, "group": group, "members": [c.npub]});
    assert_eq!(
        code_of(&b.sock, "group.remove", by_bob).await,
        code::INVALID
    );
    ok(
        &a.sock,
        "group.remove",
        json!({"identity": a.id, "group": group, "members": [c.npub]}),
    )
    .await;
    until(
        "carol's copy ends",
        &c.sock,
        "group.list",
        json!({"identity": c.id}),
        |r| {
            r.as_ref()
                .is_ok_and(|v| v["groups"].as_array().unwrap().is_empty())
        },
    )
    .await;
    // The group's rule is delete: nothing of it stays on Carol's device.
    let past = ok(&c.sock, "group.past", json!({"identity": c.id})).await;
    assert!(past["groups"].as_array().unwrap().is_empty());
    let read = json!({"identity": c.id, "group": group});
    assert_eq!(
        code_of(&c.sock, "group.messages", read).await,
        code::INVALID
    );
    ok(
        &b.sock,
        "group.leave",
        json!({"identity": b.id, "group": group}),
    )
    .await;
    until(
        "alice alone",
        &a.sock,
        "group.members",
        json!({"identity": a.id, "group": group}),
        |r| {
            r.as_ref()
                .is_ok_and(|v| v["members"].as_array().unwrap().len() == 1)
        },
    )
    .await;

    // Malformed or foreign references.
    for bad in ["", "AB", "abc", &"ab".repeat(65), "zz"] {
        let p = json!({"identity": a.id, "group": bad});
        assert_eq!(
            code_of(&a.sock, "group.messages", p).await,
            code::INVALID,
            "{bad:?}"
        );
    }
    let stranger = json!({"identity": a.id, "group": "ab".repeat(32)});
    assert_eq!(
        code_of(&a.sock, "channel.list", stranger).await,
        code::INVALID
    );
    let nobody = json!({"identity": 999, "group": group});
    assert_eq!(
        code_of(&a.sock, "group.members", nobody).await,
        code::INVALID
    );
    let extra = json!({"identity": a.id, "group": group, "x": 1});
    assert_eq!(
        code_of(&a.sock, "group.members", extra).await,
        code::INVALID_PARAMS
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn lock_does_not_wait_for_group_create() {
    let transport = Arc::new(LoopbackTransport::new());
    let (dir, sock, _daemon) = daemon(&transport);
    let hang = dir.path().join("hang.sock");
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
    let addr = OnionV3Addr::from_public_key([5; 32]);
    let url: OnionUrl = format!("ws://{addr}").parse().unwrap();
    transport.route(PeerAddr::OnionV3(addr), url.port(), &hang);

    ok(&sock, "vault.create", json!({"passphrase": "pw"})).await;
    let id = ok(&sock, "identity.create", json!({})).await["id"].clone();
    let relay = json!({"identity": id, "url": url.to_string(), "read": true, "write": false});
    ok(&sock, "relay.add", relay).await;

    // The member's key packages are asked for on the hanging relay.
    use nostr::nips::nip19::ToBech32;
    let someone = nostr::key::Keys::generate()
        .public_key()
        .to_bech32()
        .unwrap();
    let s = sock.clone();
    let create = tokio::spawn(async move {
        call(
            &s,
            "group.create",
            json!({"identity": id, "name": "g", "history": "keep", "members": [someone]}),
        )
        .await
    });
    for _ in 0..200 {
        if accepted.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        accepted.load(Ordering::SeqCst) > 0,
        "the lookup reached the relay"
    );

    let started = std::time::Instant::now();
    ok(&sock, "vault.lock", json!({})).await;
    let took = started.elapsed();
    assert!(took < Duration::from_secs(2), "lock waited {took:?}");
    let r = tokio::time::timeout(Duration::from_secs(5), create)
        .await
        .expect("create stopped with the lock")
        .unwrap();
    assert_eq!(r.map_err(|e| e.0), Err(code::LOCKED));
}
