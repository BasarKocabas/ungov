//! Phase 7 acceptance for communities (guide 11.4): multi-vault loopback sync over real
//! `ungov-relay` instances covering community creation, posting, depth-5 nested replies, `+`/`-`
//! vote ranking, all three client-side moderation views, trusted-moderator overrides without
//! deleting stored events, NIP-09 retractions, INV-6 / Feed-class / P-7 enforcement, and offline
//! restart persistence.

mod harness;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use harness::{Net, wait_until};
use nostr::event::{EventId, Kind};
use secrecy::SecretString;
use ungov_core::community::{CommunityId, ModerationView, ReportReason, Vote};
use ungov_core::ingest::LOCAL_MIN_POW;
use ungov_core::sync::EngineConfig;
use ungov_core::{Core, Identity, Policy, vault};
use ungov_proto::policy::Preset;
use ungov_transport::Transport;

fn cfg() -> EngineConfig {
    EngineConfig {
        preset: Preset::Fast,
        resync: Duration::from_secs(600),
        poll: Duration::from_millis(100),
        ..EngineConfig::default()
    }
}

async fn vault_at(dir: &std::path::Path, net: &Net) -> Core {
    let mut core = Core::new(dir).unwrap();
    core.create(&SecretString::from("pw"), vault::FLOOR)
        .unwrap();
    core.set_policy(Policy {
        preset: Preset::Fast,
        pow_bits: LOCAL_MIN_POW,
        ..Policy::default()
    });
    core.start_sync(net.transport.clone() as Arc<dyn Transport>, cfg())
        .unwrap();
    core
}

async fn identity_on_all(core: &mut Core, net: &Net, label: &str) -> Identity {
    let id = core.identity_create(Some(label)).unwrap();
    for r in &net.relays {
        core.relay_add(id.id, &r.url, true, true, false).unwrap();
    }
    id
}

fn event_count(core: &Core) -> i64 {
    let store = core.store().unwrap();
    // Read via the public `events_matching` API (all stored events).
    store
        .events_matching(&nostr::filter::Filter::new())
        .unwrap()
        .len() as i64
}

fn visible_ids(core: &Core, id: &Identity, comm: &CommunityId) -> Vec<EventId> {
    core.community_posts(id.id, comm, None, 50)
        .unwrap()
        .posts
        .into_iter()
        .map(|p| p.id)
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn two_vaults_create_post_reply_depth_five_vote_and_moderate() {
    let net = Net::new(3).await;
    // Relay 2 withholds events to confirm multi-relay delivery still works cleanly.
    net.relays[2].withhold(true);

    let (da, db, dc) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let mut alice = vault_at(da.path(), &net).await;
    let mut bob = vault_at(db.path(), &net).await;
    let mut carol = vault_at(dc.path(), &net).await;

    let a1 = identity_on_all(&mut alice, &net, "a1").await;
    let a2 = identity_on_all(&mut alice, &net, "a2").await;
    let b1 = identity_on_all(&mut bob, &net, "b1").await;
    let b2 = identity_on_all(&mut bob, &net, "b2").await;
    let c1 = identity_on_all(&mut carol, &net, "c1").await;

    // Alice creates a public community with Carol as an extra moderator and shares naddr.
    let (comm, _) = alice
        .community_create(
            a1.id,
            "freedom",
            "Freedom Forum",
            "Public discussion",
            &[c1.pubkey],
            std::slice::from_ref(&net.relays[0].url),
        )
        .unwrap();
    let naddr = comm
        .to_naddr(std::slice::from_ref(&net.relays[0].url))
        .unwrap();

    // Bob and Carol parse the shared naddr and join the community.
    let (parsed, _) = CommunityId::parse_ref(&naddr).unwrap();
    assert_eq!(parsed, comm);
    bob.community_join(b1.id, &comm).unwrap();
    carol.community_join(c1.id, &comm).unwrap();
    // Bob follows Alice (not Carol) so vote ranking puts Alice's followed votes first.
    bob.follow_add(b1.id, &alice.share(a1.id).unwrap()).unwrap();

    // Wait for Bob and Carol to sync the 34550 definition.
    wait_until("Bob receives community definition", || {
        bob.community_list(b1.id)
            .unwrap()
            .into_iter()
            .any(|c| c.id == comm && c.name == "Freedom Forum")
    })
    .await;
    wait_until("Carol receives community definition", || {
        carol
            .community_list(c1.id)
            .unwrap()
            .into_iter()
            .any(|c| c.id == comm && c.name == "Freedom Forum")
    })
    .await;

    // Three top-level posts across Alice and Bob.
    let p1 = alice
        .community_post(a1.id, &comm, "post one", None)
        .unwrap();
    let p2 = alice
        .community_post(a1.id, &comm, "post two", None)
        .unwrap();
    let p3 = bob
        .community_post(b1.id, &comm, "post three", None)
        .unwrap();

    wait_until("Bob sees all three top-level posts", || {
        let ids: BTreeSet<_> = visible_ids(&bob, &b1, &comm).into_iter().collect();
        [p1, p2, p3].iter().all(|id| ids.contains(id))
    })
    .await;
    wait_until("Alice sees Bob's post", || {
        visible_ids(&alice, &a1, &comm).contains(&p3)
    })
    .await;

    // Reply back and forth on p1 to depth 5 (d0=p1 -> d1 -> d2 -> d3 -> d4 -> d5).
    let d1 = bob
        .community_post(b1.id, &comm, "depth 1", Some(&p1))
        .unwrap();
    wait_until("Alice sees depth 1", || {
        alice
            .community_thread(a1.id, &comm, &p1)
            .unwrap()
            .posts
            .iter()
            .any(|p| p.id == d1)
    })
    .await;
    let d2 = alice
        .community_post(a1.id, &comm, "depth 2", Some(&d1))
        .unwrap();
    wait_until("Bob sees depth 2", || {
        bob.community_thread(b1.id, &comm, &p1)
            .unwrap()
            .posts
            .iter()
            .any(|p| p.id == d2)
    })
    .await;
    let d3 = bob
        .community_post(b1.id, &comm, "depth 3", Some(&d2))
        .unwrap();
    wait_until("Alice sees depth 3", || {
        alice
            .community_thread(a1.id, &comm, &p1)
            .unwrap()
            .posts
            .iter()
            .any(|p| p.id == d3)
    })
    .await;
    let d4 = alice
        .community_post(a1.id, &comm, "depth 4", Some(&d3))
        .unwrap();
    wait_until("Bob sees depth 4", || {
        bob.community_thread(b1.id, &comm, &p1)
            .unwrap()
            .posts
            .iter()
            .any(|p| p.id == d4)
    })
    .await;
    let d5 = bob
        .community_post(b1.id, &comm, "depth 5", Some(&d4))
        .unwrap();
    wait_until("Alice sees depth 5", || {
        alice
            .community_thread(a1.id, &comm, &p1)
            .unwrap()
            .posts
            .iter()
            .any(|p| p.id == d5)
    })
    .await;

    let chain = [p1, d1, d2, d3, d4, d5];
    for (vault, id) in [(&alice, &a1), (&bob, &b1)] {
        let t = vault.community_thread(id.id, &comm, &d5).unwrap();
        assert_eq!(t.root, p1);
        assert_eq!(t.posts.len(), 6);
        for (depth, post) in t.posts.iter().enumerate() {
            assert_eq!(post.id, chain[depth]);
            assert_eq!(post.depth, depth as u32);
            assert_eq!(post.parent_id, depth.checked_sub(1).map(|i| chain[i]));
        }
    }

    // Votes: Alice (followed by Bob) upvotes p2; Carol (unfollowed, PoW 16) upvotes p3 and
    // downvotes p1.
    wait_until("Carol sees all three top-level posts", || {
        let ids: BTreeSet<_> = visible_ids(&carol, &c1, &comm).into_iter().collect();
        [p1, p2, p3].iter().all(|id| ids.contains(id))
    })
    .await;
    alice.community_vote(a1.id, &p2, Vote::Up).unwrap();
    carol.community_vote(c1.id, &p3, Vote::Up).unwrap();
    carol.community_vote(c1.id, &p1, Vote::Down).unwrap();

    // Followed vote arrives live via Bob's Feed; Carol's votes arrive via community_fetch or
    // Feed own-targets (p3 is Bob's own post). Wait for followed vote first, then fetch votes.
    wait_until(
        "Bob sees Alice's followed upvote and Carol's upvote on Bob's post",
        || {
            let posts = bob.community_posts(b1.id, &comm, None, 20).unwrap().posts;
            let has_p2 = posts.iter().any(|p| p.id == p2 && p.score_followed == 1);
            let has_p3 = posts.iter().any(|p| p.id == p3 && p.score_total == 1);
            has_p2 && has_p3
        },
    )
    .await;
    // Wait until Carol's downvote on p1 has been published to relay 0, then pull via Oneshot.
    wait_until("Carol's downvote reaches a relay", || {
        let store = carol.store().unwrap();
        let has_down = store
            .events_matching(
                &nostr::filter::Filter::new()
                    .author(c1.pubkey)
                    .kind(Kind::Reaction),
            )
            .unwrap()
            .len()
            >= 2;
        has_down
            && net.relays[0]
                .conns()
                .iter()
                .flat_map(|c| c.events.iter())
                .filter(|(pk, k, _)| *pk == c1.pubkey && *k == 7)
                .count()
                >= 2
    })
    .await;
    bob.community_fetch(b1.id, &comm, Vec::new()).await.unwrap();

    // Expected rank for Bob: p2 (sf=+1, st=+1), p3 (sf=0, st=+1), p1 (sf=0, st=-1).
    let ranked = bob.community_posts(b1.id, &comm, None, 20).unwrap();
    assert_eq!(
        ranked.posts.iter().map(|p| p.id).collect::<Vec<_>>(),
        vec![p2, p3, p1]
    );
    assert_eq!(ranked.posts[0].score_followed, 1);
    assert_eq!(ranked.posts[1].score_total, 1);
    assert_eq!(ranked.posts[2].score_total, -1);

    // Moderation: Carol approves p2 (4550) and reports p3 (1984).
    let ap_id = carol.community_approve(c1.id, &comm, &p2).unwrap();
    let rep_id = carol
        .community_report(c1.id, &comm, &p3, ReportReason::Spam, "off-topic")
        .unwrap();

    wait_until(
        "Bob sees Carol's approval of p2 and report hiding p3",
        || {
            let posts = bob.community_posts(b1.id, &comm, None, 50).unwrap().posts;
            let ids: BTreeSet<_> = posts.iter().map(|p| p.id).collect();
            let p2_approved = posts.iter().any(|p| p.id == p2 && p.approved);
            ids == BTreeSet::from([p1, p2]) && p2_approved
        },
    )
    .await;

    // Check all three moderation views (guide 11.4).
    bob.community_view_set(b1.id, &comm, ModerationView::ApprovedOnly)
        .unwrap();
    assert_eq!(visible_ids(&bob, &b1, &comm), vec![p2]);

    bob.community_view_set(b1.id, &comm, ModerationView::Everything)
        .unwrap();
    assert_eq!(
        visible_ids(&bob, &b1, &comm)
            .into_iter()
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([p1, p2, p3])
    );

    // Changing trusted moderators updates the view and never deletes any stored event.
    let count_before = event_count(&bob);
    bob.community_view_set(b1.id, &comm, ModerationView::AllExceptHidden)
        .unwrap();
    bob.community_moderator_set(b1.id, &comm, &c1.pubkey, Some(false))
        .unwrap();
    assert_eq!(
        visible_ids(&bob, &b1, &comm)
            .into_iter()
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([p1, p2, p3])
    );
    bob.community_view_set(b1.id, &comm, ModerationView::ApprovedOnly)
        .unwrap();
    assert!(visible_ids(&bob, &b1, &comm).is_empty());
    assert_eq!(event_count(&bob), count_before);

    // Restore Carol as trusted moderator; Carol retracts approval and report via NIP-09 kind 5.
    bob.community_moderator_set(b1.id, &comm, &c1.pubkey, None)
        .unwrap();
    assert_eq!(visible_ids(&bob, &b1, &comm), vec![p2]);

    carol.delete_event(c1.id, &ap_id).unwrap();
    carol.delete_event(c1.id, &rep_id).unwrap();
    wait_until("Bob receives Carol's approval retraction", || {
        visible_ids(&bob, &b1, &comm).is_empty()
    })
    .await;
    bob.community_view_set(b1.id, &comm, ModerationView::AllExceptHidden)
        .unwrap();
    wait_until("Bob receives Carol's report retraction", || {
        visible_ids(&bob, &b1, &comm)
            .into_iter()
            .collect::<BTreeSet<_>>()
            == BTreeSet::from([p1, p2, p3])
    })
    .await;

    // Security invariants across all connections and vaults.
    net.assert_inv6(&[a1.pubkey, a2.pubkey]);
    net.assert_inv6(&[b1.pubkey, b2.pubkey]);
    net.assert_feed_class();

    // Persistence: lock and reopen Bob without any transport; local community views match.
    let expected_list = bob.community_list(b1.id).unwrap();
    let expected_posts = bob.community_posts(b1.id, &comm, None, 20).unwrap();
    let expected_thread = bob.community_thread(b1.id, &comm, &p1).unwrap();
    alice.lock().await;
    bob.lock().await;
    carol.lock().await;

    let mut reopened = Core::new(db.path()).unwrap();
    reopened.unlock(&SecretString::from("pw")).unwrap();
    assert_eq!(reopened.community_list(b1.id).unwrap(), expected_list);
    assert_eq!(
        reopened.community_posts(b1.id, &comm, None, 20).unwrap(),
        expected_posts
    );
    assert_eq!(
        reopened.community_thread(b1.id, &comm, &p1).unwrap(),
        expected_thread
    );
    reopened.lock().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn oneshot_community_fetch_and_discover_respect_p7() {
    let net = Net::new(2).await;
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut alice = vault_at(da.path(), &net).await;
    let mut bob = vault_at(db.path(), &net).await;

    // Alice uses relay 0 only; Bob uses relay 1 only (never attached to relay 0).
    let a1 = alice.identity_create(Some("a1")).unwrap();
    alice
        .relay_add(a1.id, &net.relays[0].url, true, true, false)
        .unwrap();
    let b1 = bob.identity_create(Some("b1")).unwrap();
    bob.relay_add(b1.id, &net.relays[1].url, true, true, false)
        .unwrap();

    let (comm, _) = alice
        .community_create(
            a1.id,
            "onion-only",
            "Onion Only",
            "Hinted on relay 0",
            &[],
            std::slice::from_ref(&net.relays[0].url),
        )
        .unwrap();
    let post = alice
        .community_post(a1.id, &comm, "hello from relay 0", None)
        .unwrap();
    alice.community_vote(a1.id, &post, Vote::Up).unwrap();

    // Wait until Alice's definition, post, and vote are all stored on relay 0.
    wait_until("relay 0 has Alice's community, post, and vote", || {
        let kinds: BTreeSet<u16> = net.relays[0]
            .conns()
            .iter()
            .flat_map(|c| c.events.iter())
            .filter(|(pk, _, _)| *pk == a1.pubkey)
            .map(|(_, k, _)| *k)
            .collect();
        [34550, 1111, 7].iter().all(|k| kinds.contains(k))
    })
    .await;

    // Share via naddr with relay 0 as hint; Bob fetches on Oneshot without attaching relay 0.
    let naddr = comm
        .to_naddr(std::slice::from_ref(&net.relays[0].url))
        .unwrap();
    let (parsed, hints) = CommunityId::parse_ref(&naddr).unwrap();
    assert_eq!(hints, vec![net.relays[0].url.clone()]);
    bob.community_fetch(b1.id, &parsed, hints).await.unwrap();

    let posts = bob.community_posts(b1.id, &parsed, None, 20).unwrap();
    assert_eq!(posts.posts.len(), 1);
    assert_eq!(posts.posts[0].id, post);
    assert_eq!(posts.posts[0].score_total, 1);

    // P-7: Bob's Oneshot connections to relay 0 are closed; no long-lived connection stays open.
    alice.lock().await;
    wait_until(
        "no long-lived connection from Bob to hinted relay 0",
        || net.relays[0].conns().iter().all(|c| !c.open),
    )
    .await;

    // Now Bob attaches relay 0 as read-only and discovers a second community via Oneshot.
    let mut alice2 = Core::new(da.path()).unwrap();
    alice2.unlock(&SecretString::from("pw")).unwrap();
    alice2.set_policy(Policy {
        preset: Preset::Fast,
        pow_bits: LOCAL_MIN_POW,
        ..Policy::default()
    });
    alice2
        .start_sync(net.transport.clone() as Arc<dyn Transport>, cfg())
        .unwrap();
    let (comm2, _) = alice2
        .community_create(a1.id, "discoverable", "Discoverable", "", &[], &[])
        .unwrap();
    wait_until("relay 0 has second community definition", || {
        net.relays[0]
            .conns()
            .iter()
            .flat_map(|c| c.events.iter())
            .filter(|(pk, k, _)| *pk == a1.pubkey && *k == 34550)
            .count()
            >= 2
    })
    .await;

    bob.relay_add(b1.id, &net.relays[0].url, true, false, false)
        .unwrap();
    if let Some(rx) = bob
        .community_discover_start(b1.id, Some(&net.relays[0].url))
        .unwrap()
    {
        let _ = rx.await;
    }
    assert!(
        bob.community_list(b1.id)
            .unwrap()
            .iter()
            .any(|c| c.id == comm2 && c.name == "Discoverable")
    );

    net.assert_feed_class();
    alice2.lock().await;
    bob.lock().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn feed_and_oneshot_never_name_unsent_community_or_post_and_isolate_shared_community() {
    let net = Net::new(2).await;
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());

    // Vault A uses Balanced preset (2..=20 s public publish jitter) so created definitions and
    // posts sit pending in the outbox while Feed and Oneshot filters are checked.
    let mut alice = Core::new(da.path()).unwrap();
    alice
        .create(&SecretString::from("pw"), vault::FLOOR)
        .unwrap();
    alice.set_policy(Policy {
        preset: Preset::Balanced,
        pow_bits: LOCAL_MIN_POW,
        ..Policy::default()
    });
    alice
        .start_sync(
            net.transport.clone() as Arc<dyn Transport>,
            EngineConfig {
                preset: Preset::Balanced,
                resync: Duration::from_secs(600),
                poll: Duration::from_millis(100),
                ..EngineConfig::default()
            },
        )
        .unwrap();

    // Relay 0 is write-only, relay 1 is read-only: tests both pending_for AND unsent_own!
    let a1 = alice.identity_create(Some("a1")).unwrap();
    alice
        .relay_add(a1.id, &net.relays[0].url, false, true, false)
        .unwrap();
    alice
        .relay_add(a1.id, &net.relays[1].url, true, false, false)
        .unwrap();

    // Wait for a1's read-only Feed connection on relay 1 to open.
    wait_until("a1 Feed connected on relay 1", || {
        net.relays[1]
            .conns()
            .iter()
            .any(|c| c.open && !c.filters.is_empty())
    })
    .await;

    let extra_mod = nostr::key::Keys::generate();
    let (comm, def_id) = alice
        .community_create(
            a1.id,
            "jitter-comm",
            "Jitter",
            "",
            &[extra_mod.public_key()],
            &[],
        )
        .unwrap();
    let post_id = alice
        .community_post(a1.id, &comm, "still pending", None)
        .unwrap();

    // Even if an explicit Oneshot fetch or vote fetch runs while `def_id`/`post_id` are unsent,
    // both must return None (P-6: never ask relays about unpublished own communities/posts).
    assert!(
        alice
            .community_fetch_start(a1.id, &comm, Vec::new())
            .unwrap()
            .is_none()
    );
    assert!(
        alice
            .community_fetch_votes_start(a1.id, &comm, Vec::new())
            .unwrap()
            .is_none()
    );
    // Give the woken Feed session on read-only relay 1 time to run a full pass while events
    // are still sitting under Balanced (2..=20 s) jitter.
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(
        net.relays[0].offers(&def_id).is_empty(),
        "definition should still be waiting out Balanced jitter"
    );
    let coord = comm.coord();
    let post_hex = post_id.to_hex();
    for conn in net.relays[1].conns() {
        for f in &conn.filters {
            for vals in f.generic_tags.values() {
                assert!(
                    !vals.contains(&coord),
                    "Feed leaked unsent community coordinate: {f:?}"
                );
                assert!(
                    !vals.contains(&post_hex),
                    "Feed leaked unsent post ID: {f:?}"
                );
            }
            if let Some(authors) = &f.authors {
                assert!(
                    !authors.contains(&extra_mod.public_key()),
                    "Feed leaked unsent community moderator: {f:?}"
                );
            }
        }
    }

    // Shared third-party community with two identities (b1, b2) of Vault B: b1's unsent post
    // must never appear in b2's views or cross-link b1 and b2 on any relay connection.
    let mut bob = Core::new(db.path()).unwrap();
    bob.create(&SecretString::from("pw"), vault::FLOOR).unwrap();
    bob.set_policy(Policy {
        preset: Preset::Balanced,
        pow_bits: LOCAL_MIN_POW,
        ..Policy::default()
    });
    bob.start_sync(
        net.transport.clone() as Arc<dyn Transport>,
        EngineConfig {
            preset: Preset::Balanced,
            resync: Duration::from_secs(600),
            poll: Duration::from_millis(100),
            ..EngineConfig::default()
        },
    )
    .unwrap();
    let b1 = bob.identity_create(Some("b1")).unwrap();
    let b2 = bob.identity_create(Some("b2")).unwrap();
    bob.relay_add(b1.id, &net.relays[0].url, true, true, false)
        .unwrap();
    bob.relay_add(b2.id, &net.relays[0].url, true, true, false)
        .unwrap();
    let third_owner = nostr::key::Keys::generate();
    let third = CommunityId::new(third_owner.public_key(), "third").unwrap();
    bob.community_join(b1.id, &third).unwrap();
    bob.community_join(b2.id, &third).unwrap();
    let b1_post = bob
        .community_post(b1.id, &third, "b1 unsent post", None)
        .unwrap();
    // Force b2's Feed session to reconcile while b1's post is still unsent locally.
    bob.community_view_set(b2.id, &third, ModerationView::Everything)
        .unwrap();
    bob.community_moderator_set(b2.id, &third, &third_owner.public_key(), Some(true))
        .unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(
        bob.community_posts(b2.id, &third, None, 20)
            .unwrap()
            .posts
            .iter()
            .all(|p| p.id != b1_post)
    );
    // Oneshot fetch with a local self-override as moderator must never send `b1.pubkey` in
    // `authors` to a third-party preferred relay.
    bob.community_moderator_set(b1.id, &third, &b1.pubkey, Some(true))
        .unwrap();
    bob.community_fetch(b1.id, &third, vec![net.relays[1].url.clone()])
        .await
        .unwrap();
    for conn in net.relays[1].conns() {
        for f in &conn.filters {
            assert!(
                !f.authors.as_ref().is_some_and(|a| a.contains(&b1.pubkey)),
                "Oneshot moderator filter leaked own pubkey to third-party relay: {f:?}"
            );
        }
    }
    net.assert_inv6(&[b1.pubkey, b2.pubkey]);
    net.assert_feed_class();

    alice.lock().await;
    bob.lock().await;
}
