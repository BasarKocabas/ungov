//! Phase 7 over IPC: three daemons and a real relay on loopback drive public communities
//! strictly through the `community.*` JSON-RPC methods, checking acceptance criteria
//! (5-deep threads, voting & ranking, all three moderation views, local moderator overrides),
//! INV-1/INV-6 refusals, list bounds, and non-blocking `vault.lock` during `community.fetch`.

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

fn relay_with_handle(
    dir: &Path,
    transport: &LoopbackTransport,
    n: u8,
) -> (OnionUrl, Arc<ungov_relay::relay::Relay>) {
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
    (url, relay)
}

fn relay(dir: &Path, transport: &LoopbackTransport, n: u8) -> OnionUrl {
    relay_with_handle(dir, transport, n).0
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

async fn until(
    what: &str,
    sock: &Path,
    method: &str,
    params: Value,
    done: impl Fn(&Result<Value, (i64, String)>) -> bool,
) -> Value {
    for _ in 0..400 {
        let r = call(sock, method, params.clone()).await;
        if done(&r) {
            return r.unwrap_or(Value::Null);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

async fn peer(transport: &Arc<LoopbackTransport>, url: &OnionUrl) -> Peer {
    let (dir, sock, daemon) = daemon(transport);
    ok(&sock, "vault.create", json!({"passphrase": "pw"})).await;
    let me = ok(&sock, "identity.create", json!({})).await;
    let id = me["id"].as_i64().unwrap();
    ok(
        &sock,
        "relay.add",
        json!({"identity": id, "url": url.to_string(), "read": true, "write": true}),
    )
    .await;
    Peer {
        _dir: dir,
        sock,
        _daemon: daemon,
        id,
        npub: me["npub"].as_str().unwrap().into(),
    }
}

fn post_ids(page: &Value) -> Vec<String> {
    page["posts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["id"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn communities_end_to_end_over_ipc() {
    let dir = tempfile::tempdir().unwrap();
    let transport = Arc::new(LoopbackTransport::new());
    let url = relay(dir.path(), &transport, 11);

    let a = peer(&transport, &url).await;
    let b = peer(&transport, &url).await;
    let c = peer(&transport, &url).await;

    // A creates a public community with its onion relay as preferred relay.
    let created = ok(
        &a.sock,
        "community.create",
        json!({
            "identity": a.id,
            "d": "rust-ipc",
            "name": "Rust IPC",
            "description": "Public systems discussion",
            "relays": [url.to_string()]
        }),
    )
    .await;
    let coord = created["id"].as_str().unwrap().to_owned();
    let naddr = created["naddr"].as_str().unwrap().to_owned();
    assert!(coord.starts_with("34550:"));
    assert!(naddr.starts_with("naddr1"));

    // A's community.list and community.get show it joined, with fingerprints on owner & mods.
    let a_list = ok(&a.sock, "community.list", json!({"identity": a.id})).await;
    assert_eq!(a_list["communities"].as_array().unwrap().len(), 1);
    assert_eq!(a_list["communities"][0]["joined"], true);
    assert_eq!(a_list["communities"][0]["moderator_count"], 1);
    let a_detail = ok(
        &a.sock,
        "community.get",
        json!({"identity": a.id, "community": coord}),
    )
    .await;
    assert_eq!(a_detail["info"]["owner"]["npub"], a.npub);
    assert!(
        !a_detail["info"]["owner"]["fingerprint"]
            .as_str()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        a_detail["definition_moderators"].as_array().unwrap().len(),
        1
    );
    assert_eq!(a_detail["trusted_moderators"].as_array().unwrap().len(), 1);

    // Wait until A's definition reaches the relay, then B discovers it via Oneshot.
    let mut discovered = false;
    for _ in 0..100 {
        let answered = ok(&b.sock, "community.discover", json!({"identity": b.id})).await;
        if answered == json!(true) {
            let bl = ok(&b.sock, "community.list", json!({"identity": b.id})).await;
            if bl["communities"]
                .as_array()
                .unwrap()
                .iter()
                .any(|x| x["id"] == coord)
            {
                discovered = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(discovered, "B discovered A's community");

    // B joins via naddr and fetches; C also joins so C receives posts to moderate later.
    ok(
        &b.sock,
        "community.join",
        json!({"identity": b.id, "community": naddr}),
    )
    .await;
    ok(
        &c.sock,
        "community.join",
        json!({"identity": c.id, "community": coord}),
    )
    .await;
    let fetched = ok(
        &b.sock,
        "community.fetch",
        json!({"identity": b.id, "community": naddr}),
    )
    .await;
    assert_eq!(fetched, json!(true));

    // B posts two top-level posts; verify delivery tracking reaches `sent: 1`.
    let p1 = ok(
        &b.sock,
        "community.post",
        json!({"identity": b.id, "community": coord, "content": "First post"}),
    )
    .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let p2 = ok(
        &b.sock,
        "community.post",
        json!({"identity": b.id, "community": coord, "content": "Second post"}),
    )
    .await["id"]
        .as_str()
        .unwrap()
        .to_owned();

    until(
        "B's post delivery reaches sent=1",
        &b.sock,
        "community.posts",
        json!({"identity": b.id, "community": coord}),
        |r| {
            r.as_ref().is_ok_and(|v| {
                v["posts"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|p| p["id"] == p1)
                    .is_some_and(|p| p["delivery"]["sent"] == 1)
            })
        },
    )
    .await;

    // Wait for A and C to receive both posts on Feed.
    for (name, sock, id) in [("A", &a.sock, a.id), ("C", &c.sock, c.id)] {
        until(
            &format!("{name} sees both posts"),
            sock,
            "community.posts",
            json!({"identity": id, "community": coord}),
            |r| {
                r.as_ref().is_ok_and(|v| {
                    let ids = post_ids(v);
                    ids.contains(&p1) && ids.contains(&p2)
                })
            },
        )
        .await;
    }

    // Build a 5-deep reply chain under p1 (depth 0..=5), alternating A and B.
    let mut parent = p1.clone();
    for depth in 1..=5 {
        let (sock, id) = if depth % 2 == 1 {
            (&a.sock, a.id)
        } else {
            (&b.sock, b.id)
        };
        // Ensure the responder has the parent locally before replying.
        until(
            &format!("parent at depth {}", depth - 1),
            sock,
            "community.thread",
            json!({"identity": id, "community": coord, "post_id": p1}),
            |r| {
                r.as_ref().is_ok_and(|v| {
                    v["posts"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|p| p["id"] == parent)
                })
            },
        )
        .await;
        parent = ok(
            sock,
            "community.post",
            json!({
                "identity": id,
                "community": coord,
                "content": format!("reply depth {depth}"),
                "reply_to": parent
            }),
        )
        .await["id"]
            .as_str()
            .unwrap()
            .to_owned();
    }

    let thread = until(
        "B sees all 6 posts (depth 0..=5)",
        &b.sock,
        "community.thread",
        json!({"identity": b.id, "community": coord, "post_id": p1}),
        |r| {
            r.as_ref()
                .is_ok_and(|v| v["posts"].as_array().unwrap().len() == 6)
        },
    )
    .await;
    let depths: Vec<u64> = thread["posts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["depth"].as_u64().unwrap())
        .collect();
    assert_eq!(depths, vec![0, 1, 2, 3, 4, 5]);

    // Voting & ranking: B follows A. A upvotes p2; C upvotes p1.
    // B also exercises rapid vote flipping (up -> down -> up -> none) within one rounding window.
    ok(
        &b.sock,
        "follow.add",
        json!({"identity": b.id, "contact": a.npub}),
    )
    .await;
    ok(
        &a.sock,
        "community.vote",
        json!({"identity": a.id, "target": p2, "vote": "up"}),
    )
    .await;
    ok(
        &c.sock,
        "community.vote",
        json!({"identity": c.id, "target": p1, "vote": "up"}),
    )
    .await;
    ok(
        &b.sock,
        "community.vote",
        json!({"identity": b.id, "target": p1, "vote": "up"}),
    )
    .await;
    ok(
        &b.sock,
        "community.vote",
        json!({"identity": b.id, "target": p1, "vote": "down"}),
    )
    .await;
    ok(
        &b.sock,
        "community.vote",
        json!({"identity": b.id, "target": p1, "vote": "up"}),
    )
    .await;
    ok(
        &b.sock,
        "community.vote",
        json!({"identity": b.id, "target": p1, "vote": "none"}),
    )
    .await;

    // Wait for B to receive both A's and C's votes via Feed/fetch and check ranking (followed first).
    let ranked = until(
        "B receives A and C votes and ranks p2 above p1",
        &b.sock,
        "community.posts",
        json!({"identity": b.id, "community": coord}),
        |r| {
            r.as_ref().is_ok_and(|v| {
                let posts = v["posts"].as_array().unwrap();
                posts.len() == 2
                    && posts[0]["id"] == p2
                    && posts[0]["score_followed"] == 1
                    && posts[1]["id"] == p1
                    && posts[1]["score_followed"] == 0
                    && posts[1]["score_total_unverified"] == 1
                    && posts[1]["my_vote"] == "none"
            })
        },
    )
    .await;
    assert_eq!(ranked["posts"][0]["id"], p2);

    // Moderation: A (definition moderator) approves p1 and reports p2 as spam.
    ok(
        &a.sock,
        "community.approve",
        json!({"identity": a.id, "community": coord, "post_id": p1}),
    )
    .await;
    ok(
        &a.sock,
        "community.report",
        json!({
            "identity": a.id,
            "community": coord,
            "post_id": p2,
            "reason": "spam",
            "note": "off topic"
        }),
    )
    .await;

    // B's default view (`all_except_hidden`) hides p2 and marks p1 approved.
    until(
        "B sees A's approval and report in default view",
        &b.sock,
        "community.posts",
        json!({"identity": b.id, "community": coord}),
        |r| {
            r.as_ref().is_ok_and(|v| {
                let posts = v["posts"].as_array().unwrap();
                posts.len() == 1 && posts[0]["id"] == p1 && posts[0]["approved"] == true
            })
        },
    )
    .await;

    // `approved_only`: only p1.
    ok(
        &b.sock,
        "community.view_set",
        json!({"identity": b.id, "community": coord, "view": "approved_only"}),
    )
    .await;
    let approved_only = ok(
        &b.sock,
        "community.posts",
        json!({"identity": b.id, "community": coord}),
    )
    .await;
    assert_eq!(post_ids(&approved_only), vec![p1.clone()]);

    // `everything`: both p1 and p2 are still stored locally (never deleted by moderation).
    ok(
        &b.sock,
        "community.view_set",
        json!({"identity": b.id, "community": coord, "view": "everything"}),
    )
    .await;
    let everything = ok(
        &b.sock,
        "community.posts",
        json!({"identity": b.id, "community": coord}),
    )
    .await;
    let all_ids = post_ids(&everything);
    assert!(all_ids.contains(&p1) && all_ids.contains(&p2));
    let p2_row = everything["posts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == p2)
        .unwrap();
    assert_eq!(p2_row["reported"], true);

    // Local trusted-moderator overrides: B removes A, adds C; C approves p2 and reports p1.
    ok(
        &c.sock,
        "community.approve",
        json!({"identity": c.id, "community": coord, "post_id": p2}),
    )
    .await;
    ok(
        &c.sock,
        "community.report",
        json!({"identity": c.id, "community": coord, "post_id": p1, "reason": "other"}),
    )
    .await;
    ok(
        &b.sock,
        "community.moderator_set",
        json!({"identity": b.id, "community": coord, "moderator": a.npub, "trust": false}),
    )
    .await;
    ok(
        &b.sock,
        "community.moderator_set",
        json!({"identity": b.id, "community": coord, "moderator": c.npub, "trust": true}),
    )
    .await;
    ok(
        &b.sock,
        "community.view_set",
        json!({"identity": b.id, "community": coord, "view": "approved_only"}),
    )
    .await;

    // Wait for C's moderation signals to reach B; now p2 is the sole approved post.
    until(
        "B sees C's approval after switching trusted moderators",
        &b.sock,
        "community.posts",
        json!({"identity": b.id, "community": coord}),
        |r| r.as_ref().is_ok_and(|v| post_ids(v) == vec![p2.clone()]),
    )
    .await;
    ok(
        &b.sock,
        "community.view_set",
        json!({"identity": b.id, "community": coord, "view": "all_except_hidden"}),
    )
    .await;
    until(
        "B sees C's report hiding p1",
        &b.sock,
        "community.posts",
        json!({"identity": b.id, "community": coord}),
        |r| r.as_ref().is_ok_and(|v| post_ids(v) == vec![p2.clone()]),
    )
    .await;

    // Resetting overrides restores definition moderator A.
    ok(
        &b.sock,
        "community.moderator_set",
        json!({"identity": b.id, "community": coord, "moderator": a.npub, "trust": null}),
    )
    .await;
    ok(
        &b.sock,
        "community.moderator_set",
        json!({"identity": b.id, "community": coord, "moderator": c.npub, "trust": null}),
    )
    .await;
    let restored = ok(
        &b.sock,
        "community.posts",
        json!({"identity": b.id, "community": coord}),
    )
    .await;
    assert_eq!(post_ids(&restored), vec![p1.clone()]);

    // Leaving stops tracking locally without deleting stored posts.
    let left = ok(
        &b.sock,
        "community.leave",
        json!({"identity": b.id, "community": coord}),
    )
    .await;
    assert_eq!(left, json!(true));
    let after_leave = ok(
        &b.sock,
        "community.get",
        json!({"identity": b.id, "community": coord}),
    )
    .await;
    assert_eq!(after_leave["info"]["joined"], false);
    assert_eq!(
        post_ids(
            &ok(
                &b.sock,
                "community.posts",
                json!({"identity": b.id, "community": coord})
            )
            .await
        ),
        vec![p1]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn community_security_guards_and_bounds() {
    let dir = tempfile::tempdir().unwrap();
    let transport = Arc::new(LoopbackTransport::new());
    let url = relay(dir.path(), &transport, 12);
    let (_d, sock, _daemon) = daemon(&transport);

    ok(&sock, "vault.create", json!({"passphrase": "pw"})).await;
    let id1 = ok(&sock, "identity.create", json!({})).await;
    let id2 = ok(&sock, "identity.create", json!({})).await;
    let a = id1["id"].as_i64().unwrap();
    let b = id2["id"].as_i64().unwrap();
    let b_npub = id2["npub"].as_str().unwrap().to_owned();
    ok(
        &sock,
        "relay.add",
        json!({"identity": a, "url": url.to_string(), "read": true, "write": true}),
    )
    .await;

    // INV-1: clearnet preferred relay refused.
    assert_eq!(
        code_of(
            &sock,
            "community.create",
            json!({
                "identity": a,
                "d": "clearnet",
                "name": "Bad",
                "relays": ["wss://relay.example.com"]
            })
        )
        .await,
        code::INVALID
    );

    // INV-6: sibling identity cannot be added as a moderator in community.create.
    assert_eq!(
        code_of(
            &sock,
            "community.create",
            json!({
                "identity": a,
                "d": "linked",
                "name": "Linked",
                "moderators": [b_npub]
            })
        )
        .await,
        code::INVALID
    );

    let created = ok(
        &sock,
        "community.create",
        json!({"identity": a, "d": "owned-by-a", "name": "Owned By A"}),
    )
    .await;
    let coord = created["id"].as_str().unwrap().to_owned();
    let a_post = ok(
        &sock,
        "community.post",
        json!({"identity": a, "community": coord, "content": "a post"}),
    )
    .await["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // INV-6: sibling identity B cannot join, get, read posts/threads, post to, or moderate A's
    // community.
    for (method, params) in [
        ("community.join", json!({"identity": b, "community": coord})),
        ("community.get", json!({"identity": b, "community": coord})),
        (
            "community.posts",
            json!({"identity": b, "community": coord}),
        ),
        (
            "community.thread",
            json!({"identity": b, "community": coord, "post_id": a_post}),
        ),
        (
            "community.post",
            json!({"identity": b, "community": coord, "content": "nope"}),
        ),
        (
            "community.view_set",
            json!({"identity": b, "community": coord, "view": "everything"}),
        ),
        (
            "community.moderator_set",
            json!({"identity": b, "community": coord, "moderator": b_npub, "trust": true}),
        ),
    ] {
        assert_eq!(
            code_of(&sock, method, params).await,
            code::INVALID,
            "INV-6 must refuse {method}"
        );
    }

    // INV-6: third-party community listing sibling identity B as a moderator hides B from A's
    // `definition_moderators` and `trusted_moderators`.
    let third = peer(&transport, &url).await;
    let third_comm = ok(
        &third.sock,
        "community.create",
        json!({
            "identity": third.id,
            "d": "third-mod",
            "name": "Third Mod",
            "moderators": [b_npub]
        }),
    )
    .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    ok(
        &sock,
        "community.join",
        json!({"identity": a, "community": third_comm}),
    )
    .await;
    let detail = until(
        "A receives third-party definition listing sibling B as moderator",
        &sock,
        "community.get",
        json!({"identity": a, "community": third_comm}),
        |r| {
            r.as_ref()
                .is_ok_and(|v| v["info"]["updated_at"].as_u64().unwrap_or(0) > 0)
        },
    )
    .await;
    let def_mods: Vec<&str> = detail["definition_moderators"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["npub"].as_str().unwrap())
        .collect();
    let trusted_mods: Vec<&str> = detail["trusted_moderators"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["npub"].as_str().unwrap())
        .collect();
    assert!(!def_mods.contains(&b_npub.as_str()));
    assert!(!trusted_mods.contains(&b_npub.as_str()));
    assert!(def_mods.contains(&third.npub.as_str()));
    assert!(trusted_mods.contains(&third.npub.as_str()));

    // Unknown identity IDs fail with INVALID (NoSuchIdentity) on leave and discover.
    assert_eq!(
        code_of(
            &sock,
            "community.leave",
            json!({"identity": 999, "community": coord})
        )
        .await,
        code::INVALID
    );
    assert_eq!(
        code_of(&sock, "community.discover", json!({"identity": 999})).await,
        code::INVALID
    );

    // Unknown params field refused.
    assert_eq!(
        code_of(
            &sock,
            "community.get",
            json!({"identity": a, "community": coord, "extra": 1})
        )
        .await,
        code::INVALID_PARAMS
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn community_list_respects_serialized_json_budget() {
    use nostr::event::{EventBuilder, FinalizeEvent, Kind, Tag};

    let dir = tempfile::tempdir().unwrap();
    let transport = Arc::new(LoopbackTransport::new());
    let (url, direct_relay) = relay_with_handle(dir.path(), &transport, 13);
    let (_d, sock, _daemon) = daemon(&transport);

    ok(&sock, "vault.create", json!({"passphrase": "pw"})).await;
    let a = ok(&sock, "identity.create", json!({})).await["id"]
        .as_i64()
        .unwrap();
    ok(
        &sock,
        "relay.add",
        json!({"identity": a, "url": url.to_string(), "read": true, "write": true}),
    )
    .await;

    // Publish 100 crafted kind-34550 definitions full of ASCII control chars (which expand 6x as
    // `\u0001` in JSON) and overlong onion URL paths directly to the relay, then discover them.
    let author = nostr::key::Keys::generate();
    let ctrl_desc: String = "\x01".repeat(1024);
    let long_onion = format!("{url}/{}", "p".repeat(4000));
    for i in 0..100 {
        let ev = EventBuilder::new(Kind::Custom(34550), "")
            .tags([
                Tag::parse(["d", &format!("spam-{i:03}")]).unwrap(),
                Tag::parse(["name", &format!("S{i:03}")]).unwrap(),
                Tag::parse(["description", &ctrl_desc]).unwrap(),
                Tag::parse(["relay", &long_onion]).unwrap(),
                Tag::parse(["relay", &url.to_string()]).unwrap(),
            ])
            .finalize(&author)
            .unwrap();
        direct_relay.import(ev).await.unwrap();
    }

    // Create one joined community so we can verify joined communities stay prioritized first.
    let joined = ok(
        &sock,
        "community.create",
        json!({"identity": a, "d": "mine", "name": "Mine"}),
    )
    .await["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Discover pulls 50 definitions at a time (each ~6.5 KiB JSON after `\u0001` escaping -> ~325
    // KiB total; plus add more via fetch/discover). Wait for definitions and verify `community.list`
    // succeeds well below MAX_LINE, drops the overlong onion URL, and keeps joined first.
    assert_eq!(
        ok(&sock, "community.discover", json!({"identity": a})).await,
        json!(true)
    );
    let list = ok(&sock, "community.list", json!({"identity": a})).await;
    let items = list["communities"].as_array().unwrap();
    assert!(items.len() >= 10, "discovered communities present");
    assert_eq!(items[0]["id"], joined, "joined community comes first");
    for item in items.iter().skip(1) {
        for r in item["relays"].as_array().unwrap() {
            assert!(
                r.as_str().unwrap().len() <= 256,
                "overlong relay URL dropped"
            );
        }
    }
    assert!(
        serde_json::to_string(&list).unwrap().len() < ungov_ipc::MAX_LINE,
        "community.list stays strictly below MAX_LINE"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn lock_does_not_wait_for_community_fetch() {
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
    let addr = OnionV3Addr::from_public_key([15; 32]);
    let url: OnionUrl = format!("ws://{addr}").parse().unwrap();
    transport.route(PeerAddr::OnionV3(addr), url.port(), &hang);

    ok(&sock, "vault.create", json!({"passphrase": "pw"})).await;
    let id = ok(&sock, "identity.create", json!({})).await["id"].clone();
    ok(
        &sock,
        "relay.add",
        json!({"identity": id, "url": url.to_string(), "read": true, "write": false}),
    )
    .await;

    let owner = nostr::key::Keys::generate().public_key().to_hex();
    let coord = format!("34550:{owner}:hanging");
    let s = sock.clone();
    let fetch = tokio::spawn(async move {
        call(
            &s,
            "community.fetch",
            json!({"identity": id, "community": coord}),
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
        "the Oneshot community fetch reached the hanging relay"
    );

    let started = std::time::Instant::now();
    ok(&sock, "vault.lock", json!({})).await;
    let took = started.elapsed();
    assert!(took < Duration::from_secs(2), "lock waited {took:?}");
    let r = tokio::time::timeout(Duration::from_secs(5), fetch)
        .await
        .expect("community.fetch stopped with the lock")
        .unwrap();
    assert_eq!(r.map_err(|e| e.0), Err(code::LOCKED));
}
