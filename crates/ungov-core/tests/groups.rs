//! Phase 6 task 2: create a group, invite into it, accept invitations, over instrumented
//! relays (guide 11.3 "Create and invite").

mod harness;

use std::time::Duration;

use nostr::event::FinalizeEvent;

use harness::{Net, wait_until};
use secrecy::SecretString;
use ungov_core::sync::EngineConfig;
use ungov_core::{Core, Identity, Policy, vault};
use ungov_proto::policy::Preset;

fn cfg() -> EngineConfig {
    EngineConfig {
        preset: Preset::Fast,
        resync: Duration::from_secs(1),
        poll: Duration::from_millis(100),
        ..EngineConfig::default()
    }
}

/// A vault with one identity whose relay is also its inbox, its key package published there.
async fn member(net: &Net, dir: &std::path::Path, label: &str) -> (Core, Identity) {
    let mut core = Core::new(dir).unwrap();
    core.create(&SecretString::from("pw"), vault::FLOOR)
        .unwrap();
    core.set_policy(Policy {
        preset: Preset::Fast,
        wrap_pow_bits: 8,
        ..Policy::default()
    });
    core.start_sync(net.transport.clone(), cfg()).unwrap();
    let id = core.identity_create(Some(label)).unwrap();
    core.relay_add(id.id, &net.relays[0].url, true, true, true)
        .unwrap();
    core.key_package_refresh(id.id).await.unwrap();
    wait_until("its key package and inbox list on the relay", || {
        let s = core.store().unwrap();
        let relay = s.relays(id.id).unwrap()[0].id;
        s.outbox_pending(id.id, "identity", relay)
            .unwrap()
            .is_empty()
    })
    .await;
    (core, id)
}

async fn accept_one(core: &mut Core, id: &Identity) -> Vec<u8> {
    wait_until("the invitation arrives", || {
        !core.group_invites(id.id).unwrap().is_empty()
    })
    .await;
    let invite = core.group_invites(id.id).unwrap().remove(0);
    core.group_accept(id.id, &invite.wrap_id).await.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn create_invite_and_join_through_the_relay() {
    let net = Net::with(1, |cfg| {
        cfg.pow.kind.insert(1059, 8);
    })
    .await;
    let dirs = [(); 3].map(|_| tempfile::tempdir().unwrap());
    let (mut a, alice) = member(&net, dirs[0].path(), "alice").await;
    let (mut b, bob) = member(&net, dirs[1].path(), "bob").await;
    let (mut c, carol) = member(&net, dirs[2].path(), "carol").await;

    let group = a
        .group_create(alice.id, "g", &[b.share(bob.id).unwrap()])
        .await
        .unwrap();
    assert_eq!(accept_one(&mut b, &bob).await, group);

    a.group_invite(alice.id, &group, &[c.share(carol.id).unwrap()])
        .await
        .unwrap();
    // Publish before apply: Carol's welcome waits until the relay accepted the commit.
    let welcomes = |a: &Core| {
        a.store()
            .unwrap()
            .outbox_due_oneshot(i64::MAX as u64, 50)
            .unwrap()
            .len()
    };
    let queued = welcomes(&a);
    let mut settled = 0;
    for _ in 0..600 {
        settled = a.group_publish_check().await.unwrap();
        if settled > 0 {
            break;
        }
        assert_eq!(
            welcomes(&a),
            queued,
            "no welcome before the commit is accepted"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(settled, 1);
    assert_eq!(accept_one(&mut c, &carol).await, group);
    // Bob's Groups session follows the group: Alice's commit reaches his queue for MDK.
    wait_until("bob receives the commit", || {
        !b.store()
            .unwrap()
            .mls_inbox_take(bob.id, 10)
            .unwrap()
            .is_empty()
    })
    .await;
    // Carol's post-join self-update may arrive meanwhile: check the events queued before.
    let queued: Vec<_> = b.store().unwrap().mls_inbox_take(bob.id, 10).unwrap();
    let pass = b.group_process().await.unwrap();
    assert!(pass.failed.is_none(), "{:?}", pass.failed);
    let left = b.store().unwrap().mls_inbox_take(bob.id, 100).unwrap();
    assert!(
        queued.iter().all(|q| left.iter().all(|l| l.0 != q.0)),
        "handed to MDK"
    );

    // The commit travelled on a Groups connection: never authenticated, only kind 445 from
    // keys that are none of ours.
    let ours = [alice.pubkey, bob.pubkey, carol.pubkey];
    let commits: Vec<_> = net.relays[0]
        .conns()
        .into_iter()
        .filter(|conn| conn.events.iter().any(|e| e.1 == 445))
        .collect();
    assert!(!commits.is_empty());
    for conn in commits {
        assert!(conn.auth.is_none(), "{conn:?}");
        assert!(
            conn.events
                .iter()
                .all(|e| e.1 == 445 && !ours.contains(&e.0)),
            "{conn:?}"
        );
    }
}

/// Owner, 2026-11-28 (INV-6): two identities of one vault never follow the same group, so
/// the second accept is refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_identity_of_the_vault_cannot_join_the_same_group() {
    let net = Net::with(1, |cfg| {
        cfg.pow.kind.insert(1059, 8);
    })
    .await;
    let dirs = [(); 2].map(|_| tempfile::tempdir().unwrap());
    let (mut a, alice) = member(&net, dirs[0].path(), "alice").await;
    let (mut b, bob) = member(&net, dirs[1].path(), "bob").await;
    let other = b.identity_create(Some("bob2")).unwrap();
    b.relay_add(other.id, &net.relays[0].url, true, true, true)
        .unwrap();
    b.key_package_refresh(other.id).await.unwrap();
    wait_until("bob2's key package on the relay", || {
        let s = b.store().unwrap();
        let relay = s.relays(other.id).unwrap()[0].id;
        s.outbox_pending(other.id, "identity", relay)
            .unwrap()
            .is_empty()
    })
    .await;

    let members = [b.share(bob.id).unwrap(), b.share(other.id).unwrap()];
    let group = a.group_create(alice.id, "g", &members).await.unwrap();
    assert_eq!(accept_one(&mut b, &bob).await, group);
    wait_until("bob2's invitation arrives", || {
        !b.group_invites(other.id).unwrap().is_empty()
    })
    .await;
    let invite = b.group_invites(other.id).unwrap().remove(0);
    let refused = b.group_accept(other.id, &invite.wrap_id).await;
    assert!(
        matches!(refused, Err(ungov_core::Error::LinksIdentities)),
        "{refused:?}"
    );
    assert!(b.store().unwrap().mls_groups(other.id).unwrap().is_empty());
    assert_eq!(b.store().unwrap().mls_groups(bob.id).unwrap().len(), 1);
}

/// What the daemon does after store changes: settle staged commits, hand received events to
/// MDK. Runs on every member until `cond` holds.
async fn settle(cores: &mut [&mut Core], what: &str, cond: impl Fn(&[&mut Core]) -> bool) {
    for _ in 0..1200 {
        for c in cores.iter_mut() {
            c.group_publish_check().await.unwrap();
            let pass = c.group_process().await.unwrap();
            assert!(pass.failed.is_none(), "{:?}", pass.failed);
        }
        if cond(cores) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

fn texts(core: &Core, id: &Identity, group: &[u8]) -> Vec<String> {
    core.group_messages(id.id, group, None, 100)
        .unwrap()
        .into_iter()
        .map(|m| m.content)
        .collect()
}

fn has(core: &Core, id: &Identity, group: &[u8], text: &str) -> bool {
    texts(core, id, group).iter().any(|t| t == text)
}

/// Phase 6 acceptance: a group of three exchanges messages, a fourth member is added, one is
/// removed, and the removed member reads nothing sent after.
#[tokio::test(flavor = "multi_thread")]
async fn three_members_talk_a_fourth_joins_one_is_removed() {
    let net = Net::with(1, |cfg| {
        cfg.pow.kind.insert(1059, 8);
    })
    .await;
    let dirs = [(); 4].map(|_| tempfile::tempdir().unwrap());
    let (mut a, alice) = member(&net, dirs[0].path(), "alice").await;
    let (mut b, bob) = member(&net, dirs[1].path(), "bob").await;
    let (mut c, carol) = member(&net, dirs[2].path(), "carol").await;
    let (mut d, dave) = member(&net, dirs[3].path(), "dave").await;

    let invited = [b.share(bob.id).unwrap(), c.share(carol.id).unwrap()];
    let group = a.group_create(alice.id, "g", &invited).await.unwrap();
    assert_eq!(accept_one(&mut b, &bob).await, group);
    assert_eq!(accept_one(&mut c, &carol).await, group);

    a.group_send(alice.id, &group, None, "hello from alice")
        .await
        .unwrap();
    settle(&mut [&mut a, &mut b, &mut c], "alice's message", |cs| {
        has(cs[1], &bob, &group, "hello from alice")
            && has(cs[2], &carol, &group, "hello from alice")
    })
    .await;
    b.group_send(bob.id, &group, None, "hi, bob here")
        .await
        .unwrap();
    settle(&mut [&mut a, &mut b, &mut c], "bob's message", |cs| {
        has(cs[0], &alice, &group, "hi, bob here") && has(cs[2], &carol, &group, "hi, bob here")
    })
    .await;

    a.group_invite(alice.id, &group, &[d.share(dave.id).unwrap()])
        .await
        .unwrap();
    settle(&mut [&mut a, &mut b, &mut c], "dave's welcome sent", |cs| {
        cs[0].store().unwrap().mls_pending_all().unwrap().is_empty()
    })
    .await;
    assert_eq!(accept_one(&mut d, &dave).await, group);
    a.group_send(alice.id, &group, None, "welcome dave")
        .await
        .unwrap();
    settle(&mut [&mut a, &mut b, &mut c, &mut d], "dave reads", |cs| {
        has(cs[3], &dave, &group, "welcome dave") && has(cs[2], &carol, &group, "welcome dave")
    })
    .await;
    assert!(
        !has(&d, &dave, &group, "hello from alice"),
        "no history before joining"
    );

    a.group_remove(alice.id, &group, &[carol.pubkey])
        .await
        .unwrap();
    settle(
        &mut [&mut a, &mut b, &mut c, &mut d],
        "carol removed",
        |cs| {
            cs[2]
                .store()
                .unwrap()
                .mls_groups(carol.id)
                .unwrap()
                .is_empty()
                && cs[0].store().unwrap().mls_pending_all().unwrap().is_empty()
        },
    )
    .await;
    a.group_send(alice.id, &group, None, "after carol")
        .await
        .unwrap();
    settle(
        &mut [&mut a, &mut b, &mut c, &mut d],
        "the rest read",
        |cs| has(cs[1], &bob, &group, "after carol") && has(cs[3], &dave, &group, "after carol"),
    )
    .await;
    assert!(
        !has(&c, &carol, &group, "after carol"),
        "{:?}",
        texts(&c, &carol, &group)
    );
}

/// Guide 7 / phase 6 harness item: kind 445 travels only on unauthenticated connections
/// carrying nothing else, never signed by one of our keys; gift wraps (welcomes) each on a
/// connection of their own (Oneshot).
fn assert_classes(net: &Net, ours: &[nostr::key::PublicKey]) {
    for conn in net.relays[0].conns() {
        if conn.events.iter().any(|e| e.1 == 445) {
            assert!(conn.auth.is_none(), "{conn:?}");
            assert!(
                conn.events
                    .iter()
                    .all(|e| e.1 == 445 && !ours.contains(&e.0)),
                "{conn:?}"
            );
        }
        if conn.events.iter().any(|e| e.1 == 1059) {
            assert!(conn.auth.is_none() && conn.events.len() == 1, "{conn:?}");
        }
    }
}

/// Phase 6 acceptance: two members commit at the same time and every member ends on the same
/// state; a member offline meanwhile catches up when it is back.
#[tokio::test(flavor = "multi_thread")]
async fn competing_commits_converge_and_an_offline_member_catches_up() {
    let net = Net::with(1, |cfg| {
        cfg.pow.kind.insert(1059, 8);
    })
    .await;
    let dirs = [(); 3].map(|_| tempfile::tempdir().unwrap());
    let (mut a, alice) = member(&net, dirs[0].path(), "alice").await;
    let (mut b, bob) = member(&net, dirs[1].path(), "bob").await;
    let (mut c, carol) = member(&net, dirs[2].path(), "carol").await;
    let invited = [b.share(bob.id).unwrap(), c.share(carol.id).unwrap()];
    let group = a.group_create(alice.id, "g", &invited).await.unwrap();
    assert_eq!(accept_one(&mut b, &bob).await, group);
    assert_eq!(accept_one(&mut c, &carol).await, group);
    a.group_send(alice.id, &group, None, "ready").await.unwrap();
    settle(&mut [&mut a, &mut b, &mut c], "everyone ready", |cs| {
        has(cs[1], &bob, &group, "ready")
            && has(cs[2], &carol, &group, "ready")
            && cs
                .iter()
                .all(|c| c.store().unwrap().mls_pending_all().unwrap().is_empty())
    })
    .await;

    c.stop_sync().await;
    // Both stage a commit on the same epoch before either sees the other's.
    a.group_rotate(alice.id, &group).await.unwrap();
    b.group_rotate(bob.id, &group).await.unwrap();
    settle(&mut [&mut a, &mut b], "both commits settled", |cs| {
        cs.iter()
            .all(|c| c.store().unwrap().mls_pending_all().unwrap().is_empty())
    })
    .await;
    a.group_send(alice.id, &group, None, "after the race")
        .await
        .unwrap();
    b.group_send(bob.id, &group, None, "bob after the race")
        .await
        .unwrap();
    settle(&mut [&mut a, &mut b], "alice and bob agree", |cs| {
        has(cs[1], &bob, &group, "after the race")
            && has(cs[0], &alice, &group, "bob after the race")
    })
    .await;

    // Anyone who sees the `h` can post kind 445s with it: a flood of junk in one second,
    // newer than everything, must not hide the real events from Carol's catch-up.
    let h = c.store().unwrap().mls_groups(carol.id).unwrap()[0].nostr_group_id;
    let key = ungov_transport::IsolationKey::from_bytes([43; 32]);
    let mut conn =
        ungov_core::sync::conn::RelayConn::open(net.transport.as_ref(), &net.relays[0].url, &key)
            .await
            .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let at = nostr::types::Timestamp::from_secs(now + 600);
    let h: String = h.iter().map(|b| format!("{b:02x}")).collect();
    for i in 0..250 {
        let junk = nostr::event::EventBuilder::new(nostr::event::Kind::Custom(445), i.to_string())
            .tag(nostr::event::Tag::parse(["h", &h]).unwrap())
            .custom_created_at(at)
            .finalize(&nostr::key::Keys::generate())
            .unwrap();
        assert_eq!(
            conn.publish(&junk.as_json(), &junk.id).await.unwrap(),
            Ok(())
        );
    }
    conn.close().await;

    c.start_sync(net.transport.clone(), cfg()).unwrap();
    settle(&mut [&mut a, &mut b, &mut c], "carol catches up", |cs| {
        has(cs[2], &carol, &group, "after the race")
            && has(cs[2], &carol, &group, "bob after the race")
    })
    .await;
    let epoch = a.group_epoch(alice.id, &group).unwrap();
    assert_eq!(b.group_epoch(bob.id, &group).unwrap(), epoch);
    assert_eq!(c.group_epoch(carol.id, &group).unwrap(), epoch);
    c.group_send(carol.id, &group, None, "carol is back")
        .await
        .unwrap();
    settle(&mut [&mut a, &mut b, &mut c], "carol is read", |cs| {
        has(cs[0], &alice, &group, "carol is back") && has(cs[1], &bob, &group, "carol is back")
    })
    .await;
    assert_classes(&net, &[alice.pubkey, bob.pubkey, carol.pubkey]);
}
