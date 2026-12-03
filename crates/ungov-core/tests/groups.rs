//! Phase 6 task 2: create a group, invite into it, accept invitations, over instrumented
//! relays (guide 11.3 "Create and invite").

mod harness;

use std::time::Duration;

use nostr::event::FinalizeEvent;

use harness::{Net, wait_until};
use secrecy::SecretString;
use ungov_core::groups::HistoryRule;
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

/// Mine and queue the welcomes `core` released, as the daemon's welcome miner does.
fn mine_welcomes(core: &Core) {
    while let Some(pending) = core.welcome_next().unwrap() {
        core.welcome_finish(pending.mine().unwrap()).unwrap();
    }
}

async fn accept_one(inviter: &Core, core: &mut Core, id: &Identity) -> Vec<u8> {
    wait_until("the invitation arrives", || {
        mine_welcomes(inviter);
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
        .group_create(
            alice.id,
            "g",
            HistoryRule::Keep,
            &[b.share(bob.id).unwrap()],
        )
        .await
        .unwrap();
    assert_eq!(accept_one(&a, &mut b, &bob).await, group);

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
    assert_eq!(accept_one(&a, &mut c, &carol).await, group);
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
    let group = a
        .group_create(alice.id, "g", HistoryRule::Keep, &members)
        .await
        .unwrap();
    assert_eq!(accept_one(&a, &mut b, &bob).await, group);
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
    settle_for(cores, what, 1200, cond).await;
}

/// [`settle`] with `rounds` of about 50 ms.
async fn settle_for(
    cores: &mut [&mut Core],
    what: &str,
    rounds: usize,
    cond: impl Fn(&[&mut Core]) -> bool,
) {
    for _ in 0..rounds {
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
    core.group_messages(id.id, group, None, None, 100)
        .unwrap()
        .0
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
    let group = a
        .group_create(alice.id, "g", HistoryRule::Keep, &invited)
        .await
        .unwrap();
    assert_eq!(accept_one(&a, &mut b, &bob).await, group);
    assert_eq!(accept_one(&a, &mut c, &carol).await, group);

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
    assert_eq!(accept_one(&a, &mut d, &dave).await, group);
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
    // Carol's copy is gone; nothing she stored reads "after carol".
    let kept = c
        .store()
        .unwrap()
        .group_messages(carol.id, &group, "", None, 100)
        .unwrap();
    assert!(kept.iter().all(|m| m.content != "after carol"));

    // Dave leaves: his SelfRemove proposal is committed by another member (MDK's
    // auto-commit), his copy ends, and the others go on without him.
    d.group_leave(dave.id, &group).await.unwrap();
    settle_mut(&mut [&mut a, &mut b, &mut d], "dave left", |cs| {
        cs[2]
            .store()
            .unwrap()
            .mls_groups(dave.id)
            .unwrap()
            .is_empty()
            && cs[0]
                .group_summary(alice.id, &group)
                .is_ok_and(|g| g.members.len() == 2)
            && cs[1]
                .group_summary(bob.id, &group)
                .is_ok_and(|g| g.members.len() == 2)
    })
    .await;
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
    let group = a
        .group_create(alice.id, "g", HistoryRule::Keep, &invited)
        .await
        .unwrap();
    assert_eq!(accept_one(&a, &mut b, &bob).await, group);
    assert_eq!(accept_one(&a, &mut c, &carol).await, group);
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

/// [`settle`] with a condition that may read through `&mut Core` (the channel directory
/// needs MDK's admin set).
async fn settle_mut(
    cores: &mut [&mut Core],
    what: &str,
    mut cond: impl FnMut(&mut [&mut Core]) -> bool,
) {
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

fn names(core: &mut Core, id: &Identity, group: &[u8]) -> Vec<String> {
    core.group_channels(id.id, group)
        .unwrap()
        .channels
        .into_iter()
        .map(|c| c.name)
        .collect()
}

fn in_channel(core: &Core, id: &Identity, group: &[u8], channel: Option<&str>) -> Vec<String> {
    core.group_messages(id.id, group, channel, None, 100)
        .unwrap()
        .0
        .into_iter()
        .map(|m| m.content)
        .collect()
}

/// Phase 6 acceptance: channel directory updates propagate; messages are filtered by channel.
/// Only a current admin's directory counts; a private channel is its own group, listed in the
/// workspace by name only.
#[tokio::test(flavor = "multi_thread")]
async fn channels_propagate_and_filter_messages() {
    use ungov_core::channels::Directory;
    let net = Net::with(1, |cfg| {
        cfg.pow.kind.insert(1059, 8);
    })
    .await;
    let dirs = [(); 3].map(|_| tempfile::tempdir().unwrap());
    let (mut a, alice) = member(&net, dirs[0].path(), "alice").await;
    let (mut b, bob) = member(&net, dirs[1].path(), "bob").await;
    let (mut c, carol) = member(&net, dirs[2].path(), "carol").await;
    let invited = [b.share(bob.id).unwrap(), c.share(carol.id).unwrap()];
    let group = a
        .group_create(alice.id, "w", HistoryRule::Keep, &invited)
        .await
        .unwrap();
    assert_eq!(accept_one(&a, &mut b, &bob).await, group);
    assert_eq!(accept_one(&a, &mut c, &carol).await, group);

    // Alice, the group's admin, adds two channels.
    let design = a.channel_add(alice.id, &group, "design").await.unwrap();
    let ops = a.channel_add(alice.id, &group, "ops").await.unwrap();
    assert_eq!(names(&mut a, &alice, &group), ["design", "ops"]);
    let both = ["design".to_string(), "ops".to_string()];
    settle_mut(&mut [&mut a, &mut b, &mut c], "the directory", |cs| {
        names(cs[1], &bob, &group) == both && names(cs[2], &carol, &group) == both
    })
    .await;

    a.group_send(alice.id, &group, None, "general hi")
        .await
        .unwrap();
    a.group_send(alice.id, &group, Some(&design), "design hi")
        .await
        .unwrap();
    a.group_send(alice.id, &group, Some(&ops), "ops hi")
        .await
        .unwrap();
    b.group_send(bob.id, &group, Some(&design), "bob in design")
        .await
        .unwrap();
    let unknown = "0".repeat(32);
    assert!(
        b.group_send(bob.id, &group, Some(&unknown), "x")
            .await
            .is_err(),
        "not a channel"
    );
    settle(
        &mut [&mut a, &mut b, &mut c],
        "the channel messages",
        // Every member's every channel, as asserted below (the wait checked only some, so a
        // member slower than the others could fail the assertions).
        |cs| {
            [(0, &alice), (1, &bob), (2, &carol)]
                .iter()
                .all(|&(i, id)| {
                    in_channel(cs[i], id, &group, Some(&design)).len() == 2
                        && in_channel(cs[i], id, &group, Some(&ops)).len() == 1
                        && in_channel(cs[i], id, &group, None).len() == 1
                })
        },
    )
    .await;
    for (core, id) in [(&a, &alice), (&b, &bob), (&c, &carol)] {
        assert_eq!(in_channel(core, id, &group, None), ["general hi"]);
        let mut d = in_channel(core, id, &group, Some(&design));
        d.sort();
        assert_eq!(d, ["bob in design", "design hi"]);
        assert_eq!(in_channel(core, id, &group, Some(&ops)), ["ops hi"]);
    }

    // Renaming and removing reach everyone.
    a.channel_rename(alice.id, &group, &design, "design-2")
        .await
        .unwrap();
    a.channel_remove(alice.id, &group, &ops).await.unwrap();
    let renamed = ["design-2".to_string()];
    settle_mut(&mut [&mut a, &mut b, &mut c], "the new directory", |cs| {
        names(cs[1], &bob, &group) == renamed && names(cs[2], &carol, &group) == renamed
    })
    .await;
    assert!(
        b.group_send(bob.id, &group, Some(&ops), "x").await.is_err(),
        "removed"
    );

    // Bob is no admin: his own client refuses, and a directory he sends anyway (dated later)
    // never wins on the others.
    let forged = Directory {
        channels: vec![ungov_core::channels::Channel {
            id: "1".repeat(32),
            name: "bob's".into(),
            private_group: None,
        }],
    };
    assert!(b.group_channels_set(bob.id, &group, &forged).await.is_err());
    assert!(b.channel_add(bob.id, &group, "mine").await.is_err());
    // `dev` (ci.sh runs the tests with it): play a member who skips those checks.
    #[cfg(feature = "dev")]
    {
        let later = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 600; // MDK dates the kind 445 with it: relays refuse more than 15 min ahead.
        b.group_app_event(
            bob.id,
            &group,
            30078,
            vec![vec!["d".into(), ungov_core::channels::DIRECTORY_D.into()]],
            &forged.encode().unwrap(),
            later,
        )
        .await
        .unwrap();
        let bob_key = [bob.pubkey.to_bytes()];
        settle(
            &mut [&mut a, &mut b, &mut c],
            "bob's directory arrives",
            |cs| {
                [(&cs[0], &alice), (&cs[2], &carol)]
                    .iter()
                    .all(|(core, id)| {
                        core.store()
                            .unwrap()
                            .group_app_data(
                                id.id,
                                &group,
                                ungov_core::channels::DIRECTORY_D,
                                &bob_key,
                                u64::MAX,
                            )
                            .unwrap()
                            .is_some()
                    })
            },
        )
        .await;
        assert_eq!(names(&mut a, &alice, &group), renamed);
        assert_eq!(names(&mut c, &carol, &group), renamed);
    }

    // A private channel with Bob: its own group, listed in the workspace by name and MLS
    // group id; Carol sees it locked.
    assert!(
        a.channel_create_private(alice.id, &group, "board", &["npub1notamember".into()])
            .await
            .is_err()
    );
    let (board, private) = a
        .channel_create_private(alice.id, &group, "board", &[b.share(bob.id).unwrap()])
        .await
        .unwrap();
    assert_eq!(accept_one(&a, &mut b, &bob).await, private);
    settle_mut(
        &mut [&mut a, &mut b, &mut c],
        "the private channel's entry",
        |cs| {
            let dir = cs[2].group_channels(carol.id, &group).unwrap();
            dir.get(&board)
                .is_some_and(|e| e.private_group.as_deref() == Some(private.as_slice()))
                && cs[1]
                    .group_channels(bob.id, &group)
                    .unwrap()
                    .get(&board)
                    .is_some()
        },
    )
    .await;
    assert!(!c.group_joined(carol.id, &private).unwrap(), "locked");
    assert!(b.group_joined(bob.id, &private).unwrap());
    assert!(
        a.group_send(alice.id, &group, Some(&board), "x")
            .await
            .is_err(),
        "a private channel's messages go to its own group"
    );
    a.group_send(alice.id, &private, None, "board only")
        .await
        .unwrap();
    settle(&mut [&mut a, &mut b, &mut c], "the private message", |cs| {
        in_channel(cs[1], &bob, &private, None) == ["board only"]
    })
    .await;
    for (core, id) in [(&b, &bob), (&c, &carol)] {
        for ch in [
            None,
            Some(design.as_str()),
            Some(ops.as_str()),
            Some(&board),
        ] {
            assert!(
                !in_channel(core, id, &group, ch)
                    .iter()
                    .any(|t| t == "board only"),
                "{ch:?}"
            );
        }
    }
    assert!(c.store().unwrap().mls_groups(carol.id).unwrap().len() == 1);

    // Bob leaves the workspace; his private channel stays.
    b.group_leave(bob.id, &group).await.unwrap();
    settle_mut(&mut [&mut a, &mut b, &mut c], "bob left", |cs| {
        cs[0]
            .group_summary(alice.id, &group)
            .is_ok_and(|g| g.members.len() == 2)
    })
    .await;
}

/// Manual Tor run, 2026-11-29: after a daemon restart every send failed with MDK's
/// `unknown group`, though the group was still listed.
#[tokio::test(flavor = "multi_thread")]
async fn sending_works_after_a_restart() {
    let net = Net::with(1, |cfg| {
        cfg.pow.kind.insert(1059, 8);
    })
    .await;
    let dirs = [(); 2].map(|_| tempfile::tempdir().unwrap());
    let (mut a, alice) = member(&net, dirs[0].path(), "alice").await;
    let (mut b, bob) = member(&net, dirs[1].path(), "bob").await;
    let group = a
        .group_create(
            alice.id,
            "g",
            HistoryRule::Keep,
            &[b.share(bob.id).unwrap()],
        )
        .await
        .unwrap();
    assert_eq!(accept_one(&a, &mut b, &bob).await, group);
    a.group_send(alice.id, &group, None, "before")
        .await
        .unwrap();

    a.lock().await;
    drop(a);
    let mut a = Core::new(dirs[0].path()).unwrap();
    a.unlock(&SecretString::from("pw")).unwrap();
    a.start_sync(net.transport.clone(), cfg()).unwrap();
    a.group_send(alice.id, &group, None, "after").await.unwrap();
    settle(&mut [&mut a, &mut b], "bob reads both", |c| {
        has(c[1], &bob, &group, "before") && has(c[1], &bob, &group, "after")
    })
    .await;
    // Bob restarts too, and answers.
    b.lock().await;
    drop(b);
    let mut b = Core::new(dirs[1].path()).unwrap();
    b.unlock(&SecretString::from("pw")).unwrap();
    b.start_sync(net.transport.clone(), cfg()).unwrap();
    b.group_send(bob.id, &group, None, "back").await.unwrap();
    settle(&mut [&mut a, &mut b], "alice reads bob", |c| {
        has(c[0], &alice, &group, "back")
    })
    .await;
}

/// Messages sent within one second keep their order for everyone, the sender included:
/// they were dated by the second and ordered by id, so two came out swapped (manual Tor run,
/// 2026-11-30). The order rides in the encrypted `ms` tag, not in a later date.
#[tokio::test]
async fn quick_messages_keep_their_order() {
    let net = Net::with(1, |cfg| {
        cfg.pow.kind.insert(1059, 8);
    })
    .await;
    let dirs = [(); 2].map(|_| tempfile::tempdir().unwrap());
    let (mut a, alice) = member(&net, dirs[0].path(), "alice").await;
    let (mut b, bob) = member(&net, dirs[1].path(), "bob").await;
    let group = a
        .group_create(
            alice.id,
            "g",
            HistoryRule::Keep,
            &[b.share(bob.id).unwrap()],
        )
        .await
        .unwrap();
    assert_eq!(accept_one(&a, &mut b, &bob).await, group);
    let sent: Vec<String> = (1..=6).map(|n| format!("quick {n}")).collect();
    for text in &sent {
        a.group_send(alice.id, &group, None, text).await.unwrap();
    }
    assert_eq!(texts(&a, &alice, &group), sent);
    settle(&mut [&mut a, &mut b], "bob reads all six", |c| {
        texts(c[1], &bob, &group).len() == 6
    })
    .await;
    assert_eq!(texts(&b, &bob, &group), sent);
    // Never dated ahead of the clock: MDK copies the date onto the kind 445 relays see, and a
    // run of future dates would link the sender's messages. The order is in the `ms` tag.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    for m in b.group_messages(bob.id, &group, None, None, 100).unwrap().0 {
        assert!(m.created_at <= now, "dated ahead: {}", m.created_at);
        assert!(m.tags.iter().any(|t| t[0] == "ms"), "{:?}", m.tags);
    }
}

/// The history rule (owner, 2026-11-30): a member removed from a "delete" group keeps nothing
/// of it; one removed from a "keep" group can still read what it had, until it deletes that.
#[tokio::test(flavor = "multi_thread")]
async fn the_history_rule_decides_what_a_removed_member_keeps() {
    let net = Net::with(1, |cfg| {
        cfg.pow.kind.insert(1059, 8);
    })
    .await;
    let dirs = [(); 3].map(|_| tempfile::tempdir().unwrap());
    let (mut a, alice) = member(&net, dirs[0].path(), "alice").await;
    let (mut b, bob) = member(&net, dirs[1].path(), "bob").await;
    let (mut c, carol) = member(&net, dirs[2].path(), "carol").await;
    let invited = [b.share(bob.id).unwrap(), c.share(carol.id).unwrap()];

    let gone = a
        .group_create(alice.id, "secret", HistoryRule::Delete, &invited)
        .await
        .unwrap();
    assert_eq!(accept_one(&a, &mut b, &bob).await, gone);
    assert_eq!(accept_one(&a, &mut c, &carol).await, gone);
    let kept = a
        .group_create(alice.id, "record", HistoryRule::Keep, &invited)
        .await
        .unwrap();
    assert_eq!(accept_one(&a, &mut b, &bob).await, kept);
    assert_eq!(accept_one(&a, &mut c, &carol).await, kept);
    for g in [&gone, &kept] {
        let rules: Vec<_> = [(&mut a, &alice), (&mut b, &bob)]
            .into_iter()
            .map(|(core, id)| core.group_summary(id.id, g).unwrap().history)
            .collect();
        let want = if g == &gone {
            HistoryRule::Delete
        } else {
            HistoryRule::Keep
        };
        assert_eq!(
            rules,
            [want, want],
            "every member applies the founding rule"
        );
    }

    for g in [&gone, &kept] {
        a.group_send(alice.id, g, None, "before").await.unwrap();
    }
    settle(&mut [&mut a, &mut b, &mut c], "both groups read", |cs| {
        [&gone, &kept]
            .iter()
            .all(|g| has(cs[1], &bob, g, "before") && has(cs[2], &carol, g, "before"))
    })
    .await;
    // Our own copy is tied to the kind 445 that carries it: its delivery is known.
    let mine = a
        .group_messages(alice.id, &kept, None, None, 10)
        .unwrap()
        .0
        .remove(0);
    let id = nostr::event::EventId::from_slice(&mine.message_id).unwrap();
    let delivery = a.store().unwrap().event_delivery(alice.id, &id, "groups");
    assert!(delivery.unwrap().is_some(), "the message is in the outbox");

    // Bob is removed from the delete group, Carol from the keep group.
    a.group_remove(alice.id, &gone, &[bob.pubkey])
        .await
        .unwrap();
    a.group_remove(alice.id, &kept, &[carol.pubkey])
        .await
        .unwrap();
    settle(&mut [&mut a, &mut b, &mut c], "both removals land", |cs| {
        !cs[1].group_joined(bob.id, &gone).unwrap() && !cs[2].group_joined(carol.id, &kept).unwrap()
    })
    .await;

    // Delete: nothing of the group is left on Bob's device, not even a past-group entry.
    assert!(b.group_past_list(bob.id).unwrap().is_empty());
    assert!(b.group_messages(bob.id, &gone, None, None, 10).is_err());
    assert!(
        b.store()
            .unwrap()
            .group_messages(bob.id, &gone, "", None, 10)
            .unwrap()
            .is_empty()
    );
    // Bob is still in the keep group and still reads it.
    assert!(has(&b, &bob, &kept, "before"));

    // Keep: Carol reads what she had, read-only, and can delete it.
    let past = c.group_past_list(carol.id).unwrap();
    assert_eq!(past.len(), 1);
    assert_eq!(
        (past[0].group_id.as_slice(), past[0].name.as_str()),
        (kept.as_slice(), "record")
    );
    assert!(!past[0].voluntary);
    assert_eq!(past[0].messages, 1);
    assert!(has(&c, &carol, &kept, "before"));
    assert!(c.group_send(carol.id, &kept, None, "x").await.is_err());
    c.group_past_delete(carol.id, &kept).unwrap();
    assert!(c.group_past_list(carol.id).unwrap().is_empty());
    assert!(c.group_messages(carol.id, &kept, None, None, 10).is_err());
    // Carol is still in the delete group.
    assert!(has(&c, &carol, &gone, "before"));
}

/// Reviewing an invitation joins it locally only: the rule and name show, nothing is
/// followed or sent until it is confirmed; declining a reviewed one forgets it.
#[tokio::test(flavor = "multi_thread")]
async fn a_reviewed_invitation_waits_for_confirm_or_decline() {
    let net = Net::with(1, |cfg| {
        cfg.pow.kind.insert(1059, 8);
    })
    .await;
    let dirs = [(); 2].map(|_| tempfile::tempdir().unwrap());
    let (mut a, alice) = member(&net, dirs[0].path(), "alice").await;
    let (mut b, bob) = member(&net, dirs[1].path(), "bob").await;
    let share = [b.share(bob.id).unwrap()];
    let first = a
        .group_create(alice.id, "first", HistoryRule::Delete, &share)
        .await
        .unwrap();
    let second = a
        .group_create(alice.id, "second", HistoryRule::Keep, &share)
        .await
        .unwrap();
    wait_until("both invitations arrive", || {
        mine_welcomes(&a);
        b.group_invites(bob.id).unwrap().len() == 2
    })
    .await;
    let invites = b.group_invites(bob.id).unwrap();
    let mut by_group = std::collections::HashMap::new();
    for i in &invites {
        let (review, consumed) = b.group_review(bob.id, &i.wrap_id).await;
        let review = review.unwrap();
        assert!(consumed, "the welcome used a key package");
        by_group.insert(review.group_id.clone(), (i.wrap_id, review));
    }
    let (wrap_first, r) = &by_group[&first];
    assert_eq!((r.name.as_str(), r.history), ("first", HistoryRule::Delete));
    assert_eq!(r.members.len(), 2);
    assert_eq!(r.admins, vec![alice.pubkey]);
    assert_eq!(by_group[&second].1.history, HistoryRule::Keep);

    // Reviewed: still invitations, not groups; nothing followed, nothing queued.
    {
        let store = b.store().unwrap();
        assert!(store.mls_groups(bob.id).unwrap().is_empty());
        let relay = store.relays(bob.id).unwrap()[0].id;
        assert!(
            store
                .outbox_pending(bob.id, "groups", relay)
                .unwrap()
                .is_empty()
        );
    }
    assert!(b.group_list(bob.id).unwrap().is_empty());
    assert!(
        b.group_invites(bob.id)
            .unwrap()
            .iter()
            .all(|i| i.group.is_some())
    );
    assert!(b.group_send(bob.id, &first, None, "x").await.is_err());
    // Reviewing again shows the same group and uses nothing more.
    let (again, consumed) = b.group_review(bob.id, wrap_first).await;
    assert_eq!(again.unwrap().group_id, first);
    assert!(!consumed);

    // Confirm the first: followed, and Bob can talk in it.
    assert_eq!(b.group_confirm(bob.id, wrap_first).await.unwrap(), first);
    let listed = b.group_list(bob.id).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].history, HistoryRule::Delete);
    b.group_send(bob.id, &first, None, "joined").await.unwrap();
    settle(&mut [&mut a, &mut b], "alice reads bob", |cs| {
        has(cs[0], &alice, &first, "joined")
    })
    .await;

    // Decline the second after reviewing it: gone, and it cannot be confirmed.
    let wrap_second = by_group[&second].0;
    b.group_decline(bob.id, &wrap_second).unwrap();
    assert!(b.group_invites(bob.id).unwrap().is_empty());
    assert!(b.group_confirm(bob.id, &wrap_second).await.is_err());
    assert!(!b.group_joined(bob.id, &second).unwrap());
}

/// Invariant review (task 6): a member removed from a keep group and invited back is in the
/// group again, not in Past groups, and "delete history" cannot wipe the live group.
#[tokio::test(flavor = "multi_thread")]
async fn a_past_group_joined_again_is_live_not_past() {
    let net = Net::with(1, |cfg| {
        cfg.pow.kind.insert(1059, 8);
    })
    .await;
    let dirs = [(); 2].map(|_| tempfile::tempdir().unwrap());
    let (mut a, alice) = member(&net, dirs[0].path(), "alice").await;
    let (mut b, bob) = member(&net, dirs[1].path(), "bob").await;
    let share = [b.share(bob.id).unwrap()];
    let group = a
        .group_create(alice.id, "record", HistoryRule::Keep, &share)
        .await
        .unwrap();
    assert_eq!(accept_one(&a, &mut b, &bob).await, group);
    a.group_send(alice.id, &group, None, "first").await.unwrap();
    settle(&mut [&mut a, &mut b], "bob reads", |cs| {
        has(cs[1], &bob, &group, "first")
    })
    .await;
    a.group_remove(alice.id, &group, &[bob.pubkey])
        .await
        .unwrap();
    settle(&mut [&mut a, &mut b], "bob removed", |cs| {
        !cs[1].group_joined(bob.id, &group).unwrap()
            && cs[0].store().unwrap().mls_pending_all().unwrap().is_empty()
    })
    .await;
    assert_eq!(b.group_past_list(bob.id).unwrap().len(), 1);

    // Bob's key package was replaced at his first accept; wait for the new one, then invite.
    let share = b.share(bob.id).unwrap();
    for _ in 0..200 {
        if a.group_invite(alice.id, &group, std::slice::from_ref(&share))
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    settle(&mut [&mut a, &mut b], "bob's welcome sent", |cs| {
        cs[0].store().unwrap().mls_pending_all().unwrap().is_empty()
    })
    .await;
    assert_eq!(accept_one(&a, &mut b, &bob).await, group);
    assert!(b.group_joined(bob.id, &group).unwrap());
    assert!(
        b.group_past_list(bob.id).unwrap().is_empty(),
        "live again, not past"
    );
    assert!(
        b.group_past_delete(bob.id, &group).is_err(),
        "a live group's history is not deleted as a past one"
    );
    // The kept message is still there, now as the live group's history.
    assert!(has(&b, &bob, &group, "first"));
    a.group_send(alice.id, &group, None, "second")
        .await
        .unwrap();
    settle(&mut [&mut a, &mut b], "bob reads again", |cs| {
        has(cs[1], &bob, &group, "second")
    })
    .await;
}

/// Invariant review (task 6): MDK announces a disband, not a termination; the rule applies
/// all the same. ungov offers no disband: the admin's side is a `dev` hook.
#[cfg(feature = "dev")]
#[tokio::test(flavor = "multi_thread")]
async fn a_disbanded_group_follows_its_history_rule() {
    let net = Net::with(1, |cfg| {
        cfg.pow.kind.insert(1059, 8);
    })
    .await;
    let dirs = [(); 2].map(|_| tempfile::tempdir().unwrap());
    let (mut a, alice) = member(&net, dirs[0].path(), "alice").await;
    let (mut b, bob) = member(&net, dirs[1].path(), "bob").await;
    let share = [b.share(bob.id).unwrap()];
    let group = a
        .group_create(alice.id, "secret", HistoryRule::Delete, &share)
        .await
        .unwrap();
    assert_eq!(accept_one(&a, &mut b, &bob).await, group);
    a.group_send(alice.id, &group, None, "hush").await.unwrap();
    settle(&mut [&mut a, &mut b], "bob reads", |cs| {
        has(cs[1], &bob, &group, "hush")
    })
    .await;
    a.group_disband(alice.id, &group).await.unwrap();
    settle(&mut [&mut a, &mut b], "the disband lands", |cs| {
        !cs[1].group_joined(bob.id, &group).unwrap()
    })
    .await;
    assert!(b.group_past_list(bob.id).unwrap().is_empty());
    assert!(
        b.store()
            .unwrap()
            .group_messages(bob.id, &group, "", None, 10)
            .unwrap()
            .is_empty(),
        "the delete rule wiped bob's copy"
    );
}

/// Second review of task 7 (S-D): junk dated the same second as a real commit, with lower IDs
/// so a relay lists it first, must not hide the commit from an offline member's catch-up.
#[tokio::test(flavor = "multi_thread")]
async fn junk_in_a_commits_second_does_not_hide_it_from_catch_up() {
    junk_around_a_commit(None, 0, None, false).await;
}

/// The same with a relay that reconciles at most 200 records at once and 300 older junk
/// events: the whole range is refused, and must be split into windows rather than paged by
/// time (fourth review of task 7, S1).
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_reconciliation_is_split_not_paged_by_time() {
    junk_around_a_commit(Some(200), 300, None, false).await;
}

/// The same on a relay taking 12 requests a minute per connection: the split reconciliations
/// and fetches outrun it: the catch-up stops and resumes where it stopped, not from scratch
/// (fifth and sixth reviews of task 7).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "slow (about 3 minutes at 12 requests a minute); run with --ignored"]
async fn a_busy_relay_is_waited_for_during_catch_up() {
    junk_around_a_commit(Some(200), 300, Some(12), false).await;
}

/// On that busy relay, a pass cut short waits for its resume time instead of starting again
/// at once (eighth review of task 7, B-1: it churned requests as fast as the relay answered).
#[tokio::test(flavor = "multi_thread")]
async fn a_cut_pass_waits_instead_of_churning() {
    junk_around_a_commit(Some(200), 300, Some(12), true).await;
}

async fn junk_around_a_commit(max_neg: Option<usize>, older: u64, reqs: Option<u32>, churn: bool) {
    let net = Net::with(1, move |cfg| {
        cfg.pow.kind.insert(1059, 8);
        if let Some(n) = max_neg {
            cfg.limits.max_negentropy_records = n;
        }
        cfg.rate.events_burst = 10_000;
        cfg.rate.events_per_minute_per_connection = 100_000;
        cfg.rate.events_per_hour_per_key = 100_000;
        if let Some(r) = reqs {
            cfg.rate.reqs_per_minute_per_connection = r;
        }
    })
    .await;
    let dirs = [(); 2].map(|_| tempfile::tempdir().unwrap());
    let (mut a, alice) = member(&net, dirs[0].path(), "alice").await;
    let (mut b, bob) = member(&net, dirs[1].path(), "bob").await;
    let invited = [b.share(bob.id).unwrap()];
    let group = a
        .group_create(alice.id, "g", HistoryRule::Keep, &invited)
        .await
        .unwrap();
    assert_eq!(accept_one(&a, &mut b, &bob).await, group);
    a.group_send(alice.id, &group, None, "ready").await.unwrap();
    settle(&mut [&mut a, &mut b], "bob ready", |cs| {
        has(cs[1], &bob, &group, "ready")
            && cs
                .iter()
                .all(|c| c.store().unwrap().mls_pending_all().unwrap().is_empty())
    })
    .await;

    b.stop_sync().await;
    let h = a.store().unwrap().mls_groups(alice.id).unwrap()[0].nostr_group_id;
    let h: String = h.iter().map(|x| format!("{x:02x}")).collect();
    let key = ungov_transport::IsolationKey::from_bytes([44; 32]);
    let mut conn =
        ungov_core::sync::conn::RelayConn::open(net.transport.as_ref(), &net.relays[0].url, &key)
            .await
            .unwrap();
    let all = nostr::filter::Filter::new()
        .kind(nostr::event::Kind::Custom(445))
        .custom_tag(
            nostr::filter::SingleLetterTag::from_char('h').unwrap(),
            h.clone(),
        );
    let before: std::collections::HashSet<String> = conn
        .fetch(std::slice::from_ref(&all))
        .await
        .unwrap()
        .into_iter()
        .collect();
    a.group_rotate(alice.id, &group).await.unwrap();
    let mut commit = None;
    for _ in 0..600 {
        a.group_publish_check().await.unwrap();
        a.group_process().await.unwrap();
        // The relay may be rate-limiting this connection too (the busy-relay case only).
        let raws = match conn.fetch(std::slice::from_ref(&all)).await {
            Err(ungov_core::sync::conn::ConnError::Refused(why))
                if reqs.is_some() && why.starts_with("rate-limited") =>
            {
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
            other => other.unwrap(),
        };
        commit = raws
            .into_iter()
            .find(|raw| !before.contains(raw))
            .map(|raw| nostr::event::Event::from_json(raw).unwrap());
        if commit.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let commit = commit.expect("the commit reached the relay");
    // 150 junk events in the commit's second, each with an ID below the commit's.
    for k in 0..older {
        let junk = nostr::event::EventBuilder::new(nostr::event::Kind::Custom(445), k.to_string())
            .tag(nostr::event::Tag::parse(["h", &h]).unwrap())
            .custom_created_at(nostr::types::Timestamp::from_secs(
                commit.created_at.as_secs() - 1_000 - k,
            ))
            .finalize(&nostr::key::Keys::generate())
            .unwrap();
        assert_eq!(
            conn.publish(&junk.as_json(), &junk.id).await.unwrap(),
            Ok(())
        );
    }
    let mut posted = 0;
    let mut i = 0u64;
    while posted < 150 {
        i += 1;
        let junk = nostr::event::EventBuilder::new(nostr::event::Kind::Custom(445), i.to_string())
            .tag(nostr::event::Tag::parse(["h", &h]).unwrap())
            .custom_created_at(commit.created_at)
            .finalize(&nostr::key::Keys::generate())
            .unwrap();
        if junk.id.as_bytes() < commit.id.as_bytes() {
            assert_eq!(
                conn.publish(&junk.as_json(), &junk.id).await.unwrap(),
                Ok(())
            );
            posted += 1;
        }
    }
    conn.close().await;
    a.group_send(alice.id, &group, None, "after the commit")
        .await
        .unwrap();

    b.start_sync(net.transport.clone(), cfg()).unwrap();
    if churn {
        // Requests sent (REQ and NEG-OPEN filters, refused ones included) over 30 s once the
        // catch-up has spent the budget: a few dozen when passes wait, thousands if not.
        // Group connections only (filters for kind 445): the test config resyncs the other
        // classes every second.
        let sent = |net: &Net| {
            net.relays[0]
                .conns()
                .iter()
                .flat_map(|c| c.filters.iter())
                .filter(|f| {
                    f.kinds
                        .as_ref()
                        .is_some_and(|k| k.contains(&nostr::event::Kind::Custom(445)))
                })
                .count()
        };
        tokio::time::sleep(Duration::from_secs(15)).await;
        let before = sent(&net);
        tokio::time::sleep(Duration::from_secs(30)).await;
        let during = sent(&net) - before;
        assert!(during < 60, "{during} requests in 30 s");
        return;
    }
    // A relay taking few requests a minute makes the catch-up take minutes.
    let rounds = if reqs.is_some() { 12_000 } else { 1200 };
    settle_for(&mut [&mut a, &mut b], "bob catches up", rounds, |cs| {
        has(cs[1], &bob, &group, "after the commit")
    })
    .await;
    assert_eq!(
        b.group_epoch(bob.id, &group).unwrap(),
        a.group_epoch(alice.id, &group).unwrap()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn groups_resubscribe_in_place_without_reconnecting() {
    let net = Net::with(1, |cfg| {
        cfg.pow.kind.insert(1059, 8);
    })
    .await;
    let da = tempfile::tempdir().unwrap();
    let db = tempfile::tempdir().unwrap();
    let (mut a, alice) = member(&net, da.path(), "alice").await;
    let (mut b, bob) = member(&net, db.path(), "bob").await;

    let g1 = a
        .group_create(
            alice.id,
            "first",
            HistoryRule::Keep,
            &[b.share(bob.id).unwrap()],
        )
        .await
        .unwrap();
    assert_eq!(accept_one(&a, &mut b, &bob).await, g1);
    a.group_send(alice.id, &g1, None, "hello g1").await.unwrap();
    settle(&mut [&mut a, &mut b], "bob gets g1", |cs| {
        has(cs[1], &bob, &g1, "hello g1")
    })
    .await;

    let group_conns = |net: &Net| {
        net.relays[0]
            .conns()
            .iter()
            .filter(|c| {
                c.filters.iter().any(|f| {
                    f.kinds
                        .as_ref()
                        .is_some_and(|k| k.contains(&nostr::event::Kind::Custom(445)))
                })
            })
            .count()
    };
    let conns_before = group_conns(&net);
    assert_eq!(
        conns_before, 2,
        "one Groups connection each for alice and bob"
    );

    // Wait for Bob's replacement key package to reach the relay before creating group 2.
    wait_until("bob replacement key package published", || {
        let s = b.store().unwrap();
        let relay = s.relays(bob.id).unwrap()[0].id;
        s.outbox_pending(bob.id, "identity", relay)
            .unwrap()
            .is_empty()
    })
    .await;

    // Join a second group on the same relay: both members must update `#h` in place over
    // their existing Groups WebSocket without opening a new connection (Phase 8 §10).
    let g2 = a
        .group_create(
            alice.id,
            "second",
            HistoryRule::Keep,
            &[b.share(bob.id).unwrap()],
        )
        .await
        .unwrap();
    assert_eq!(accept_one(&a, &mut b, &bob).await, g2);
    a.group_send(alice.id, &g2, None, "hello g2").await.unwrap();
    settle(&mut [&mut a, &mut b], "bob gets g2", |cs| {
        has(cs[1], &bob, &g2, "hello g2")
    })
    .await;

    assert_eq!(
        group_conns(&net),
        conns_before,
        "Groups sessions re-subscribed in place without reconnecting"
    );
}
