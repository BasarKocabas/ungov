//! Phase 6 task 2: create a group, invite into it, accept invitations, over instrumented
//! relays (guide 11.3 "Create and invite").

mod harness;

use std::time::Duration;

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
        !b.store().unwrap().mls_inbox_take(10).unwrap().is_empty()
    })
    .await;
    b.group_process().await.unwrap();
    assert!(
        b.store().unwrap().mls_inbox_take(10).unwrap().is_empty(),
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
