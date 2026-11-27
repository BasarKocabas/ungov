//! Phase 3 acceptance for feature 11.1: two vaults on loopback follow each other, post, reply
//! and like, and each sees the other's activity with correct counts; a restarted core without
//! a transport serves the same feed from local data.

mod harness;

use std::sync::Arc;
use std::time::Duration;

use harness::{Net, wait_until};
use nostr::event::EventId;
use secrecy::SecretString;
use ungov_core::social::NoteView;
use ungov_core::sync::EngineConfig;
use ungov_core::{Core, Identity, Policy, ProfileFetch, vault};
use ungov_proto::policy::Preset;
use ungov_transport::Transport;

fn cfg() -> EngineConfig {
    EngineConfig {
        preset: Preset::Fast,
        // Long, so everything below must arrive live or through a wake, not a periodic resync.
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

fn find(core: &Core, identity: &Identity, id: &EventId) -> Option<NoteView> {
    let page = core.home(identity.id, None, 100).unwrap();
    page.notes.into_iter().find(|n| &n.id == id)
}

fn counts(n: &NoteView) -> (u32, u32, u32, u32) {
    (
        n.likes_followed,
        n.likes_total,
        n.replies_followed,
        n.replies_total,
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn two_vaults_follow_post_reply_and_like() {
    let net = Net::new(3).await;
    net.relays[2].withhold(true);
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut alice = vault_at(da.path(), &net).await;
    let mut bob = vault_at(db.path(), &net).await;
    let a1 = identity_on_all(&mut alice, &net, "a1").await;
    let a2 = identity_on_all(&mut alice, &net, "a2").await;
    let b1 = identity_on_all(&mut bob, &net, "b1").await;
    let b2 = identity_on_all(&mut bob, &net, "b2").await;

    // Follow each other through shared nprofiles; hints come back as candidates.
    let (pk, hints) = bob.follow_add(b1.id, &alice.share(a1.id).unwrap()).unwrap();
    assert_eq!(pk, a1.pubkey);
    assert_eq!(hints.len(), 3);
    // Each Bob identity follows one Alice identity, so INV-6 can be checked for both vaults
    // (one identity following both of Alice's would name them together on Bob's connection,
    // which Alice cannot prevent).
    bob.follow_add(b2.id, &alice.share(a2.id).unwrap()).unwrap();
    alice.follow_add(a1.id, &bob.share(b1.id).unwrap()).unwrap();
    // INV-6: a vault never follows its own identities.
    assert!(
        alice
            .follow_add(a2.id, &alice.share(a1.id).unwrap())
            .is_err()
    );
    alice
        .profile_set(a1.id, Some("Alice"), Some("first"))
        .unwrap();

    let note = alice.post(a1.id, "hello from alice", None).unwrap();
    wait_until("Bob sees Alice's note", || find(&bob, &b1, &note).is_some()).await;
    wait_until("Bob has Alice's profile", || {
        bob.profile(&a1.pubkey).unwrap().author.name.as_deref() == Some("Alice")
    })
    .await;

    let reply = bob.post(b1.id, "hi alice", Some(&note)).unwrap();
    bob.react(b1.id, &note, true).unwrap().unwrap();
    assert!(bob.react(b1.id, &note, true).unwrap().is_none(), "one like");
    wait_until("Alice sees Bob's reply and like", || {
        find(&alice, &a1, &note).map(|n| counts(&n)) == Some((1, 1, 1, 1))
    })
    .await;
    let thread = alice.thread(a1.id, &reply).await.unwrap();
    assert_eq!(thread.root, note);
    let ids: Vec<EventId> = thread.notes.iter().map(|n| n.id).collect();
    assert_eq!(ids, [note, reply]);
    assert_eq!(thread.notes[1].reply_to, Some(note));
    assert_eq!(thread.notes[1].author.pubkey, b1.pubkey);

    bob.react(b1.id, &note, false).unwrap().unwrap();
    wait_until("Alice sees the unlike", || {
        find(&alice, &a1, &note).map(|n| counts(&n)) == Some((0, 0, 1, 1))
    })
    .await;
    // Bob's own view counts too.
    assert_eq!(
        find(&bob, &b1, &note).map(|n| counts(&n)),
        Some((0, 0, 1, 1))
    );

    // Second identity of the same vault.
    let other = alice.post(a2.id, "hello from a2", None).unwrap();
    wait_until("Bob sees a2's note", || find(&bob, &b2, &other).is_some()).await;
    assert!(find(&bob, &b1, &other).is_none(), "b1 does not follow a2");
    assert!(
        alice.post(a2.id, "x", Some(&note)).is_err(),
        "no cross-identity reply"
    );

    // Alice's vault never put her two identities on one connection. (Checked before Bob's
    // broad read below, which may name several of Alice's keys in one profile request.)
    net.assert_inv6(&[a1.pubkey, a2.pubkey]);

    // Relay view: broad read on a fresh Oneshot connection.
    bob.post(b2.id, "b2 was here", None).unwrap();
    let mine = bob.post(b1.id, "b1 was here", None).unwrap();
    wait_until("Bob's notes reach relay 0", || {
        net.relays[0].offers(&mine).len() == 1
    })
    .await;
    let page = bob
        .relay_view(b1.id, &net.relays[0].url, None, 50)
        .await
        .unwrap();
    assert!(page.notes.iter().any(|n| n.id == note));
    for r in &net.relays {
        for c in r.conns() {
            let broad = c
                .filters
                .iter()
                .any(|f| f.authors.is_none() && f.ids.is_none() && f.generic_tags.is_empty());
            if broad {
                assert_eq!(
                    c.filters.len(),
                    1,
                    "broad read on a connection of its own: {c:?}"
                );
            }
        }
    }

    net.assert_inv6(&[b1.pubkey, b2.pubkey]);
    net.assert_feed_class();

    // Changing one identity's relays leaves every other identity's connections alone.
    let others = [a2.pubkey, b1.pubkey, b2.pubkey];
    let names = |c: &harness::ConnLog, keys: &[nostr::key::PublicKey]| {
        c.filters.iter().any(|f| {
            f.authors
                .as_ref()
                .is_some_and(|a| a.iter().any(|k| keys.contains(k)))
        })
    };
    // a1's own Feed connections name a1 (and b1, whom a1 follows); those may go.
    let names_other = |c: &harness::ConnLog| names(c, &others) && !names(c, &[a1.pubkey]);
    let open_before: Vec<(usize, usize)> = net
        .relays
        .iter()
        .enumerate()
        .flat_map(|(i, r)| {
            r.conns()
                .into_iter()
                .enumerate()
                .filter(|(_, c)| c.open && names_other(c))
                .map(move |(n, _)| (i, n))
        })
        .collect();
    assert!(!open_before.is_empty());
    assert!(alice.relay_remove(a1.id, &net.relays[1].url).unwrap());
    tokio::time::sleep(Duration::from_secs(1)).await;
    for (i, n) in open_before {
        assert!(
            net.relays[i].conns()[n].open,
            "relay {i} connection {n} was restarted"
        );
    }

    // Transport down: a re-opened core serves the same feed from local data.
    let before = alice.home(a1.id, None, 100).unwrap();
    alice.lock().await;
    bob.lock().await;
    let mut again = Core::new(da.path()).unwrap();
    again.unlock(&SecretString::from("pw")).unwrap();
    assert_eq!(again.home(a1.id, None, 100).unwrap(), before);
    let offline = again.thread(a1.id, &note).await.unwrap();
    assert_eq!(offline.notes.len(), 2);
    assert_eq!(counts(&offline.notes[0]), (0, 0, 1, 1));
}

/// A note still waiting in the outbox for a relay is never named on that relay's Feed
/// connection: only its author could know it, so that would tie the Feed to the identity.
#[tokio::test(flavor = "multi_thread")]
async fn feed_never_names_an_own_note_before_the_relay_has_it() {
    let net = Net::new(2).await;
    let dir = tempfile::tempdir().unwrap();
    let mut alice = vault_at(dir.path(), &net).await;
    let a = identity_on_all(&mut alice, &net, "a").await;
    // Paranoid: every relay waits 30-300 s for the note.
    alice.set_policy(Policy {
        preset: Preset::Paranoid,
        ..Policy::default()
    });
    let note = alice.post(a.id, "not out yet", None).unwrap();

    // A follow change makes both Feed sessions rebuild their filters right away.
    let stranger = nostr::key::Keys::generate().public_key();
    alice
        .follow_add(
            a.id,
            &nostr::nips::nip19::ToBech32::to_bech32(&stranger).unwrap(),
        )
        .unwrap();
    wait_until("both Feed sessions re-subscribed", || {
        net.relays.iter().all(|r| {
            r.conns().iter().any(|c| {
                c.filters
                    .iter()
                    .any(|f| f.authors.as_ref().is_some_and(|x| x.contains(&stranger)))
            })
        })
    })
    .await;
    let hex = note.to_hex();
    for (i, r) in net.relays.iter().enumerate() {
        for c in r.conns() {
            for f in &c.filters {
                let by_id = f.ids.as_ref().is_some_and(|ids| ids.contains(&note));
                let by_tag = f.generic_tags.values().any(|v| v.contains(&hex));
                assert!(
                    !by_id && !by_tag,
                    "relay {i} saw the queued note named: {f:?}"
                );
            }
        }
        assert!(r.offers(&note).is_empty(), "still queued");
    }
    alice.lock().await;
}

/// Guide 10.5: an opened profile fetches what it is missing, from someone not followed.
#[tokio::test(flavor = "multi_thread")]
async fn an_opened_profile_fetches_name_and_notes() {
    let net = Net::new(1).await;
    let dirs = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut alice = vault_at(dirs.0.path(), &net).await;
    let mut bob = vault_at(dirs.1.path(), &net).await;
    let a = identity_on_all(&mut alice, &net, "a").await;
    let b = identity_on_all(&mut bob, &net, "b").await;
    bob.profile_set(b.id, Some("Bob"), None).unwrap();
    let note = bob.post(b.id, "hello, stranger", None).unwrap();
    let contact = bob.share(b.id).unwrap();

    wait_until("Bob's profile and note are on the relay", || {
        let s = bob.store().unwrap();
        s.relays(b.id)
            .unwrap()
            .iter()
            .all(|r| s.outbox_pending(b.id, "identity", r.id).unwrap().is_empty())
    })
    .await;
    let ProfileFetch::Started(rx) = alice.fetch_profile(a.id, &contact).unwrap() else {
        panic!("a stranger's profile is fetched")
    };
    assert_eq!(rx.await.unwrap(), 1, "the relay answered");
    assert_eq!(
        alice.profile(&b.pubkey).unwrap().author.name.as_deref(),
        Some("Bob"),
        "Bob's name arrived without a follow"
    );
    let page = alice.author_page(a.id, &contact, None, 50).unwrap();
    assert!(page.notes.iter().any(|n| n.id == note));
    // A request naming Bob never rode a connection that carries Alice (or Bob's own).
    net.assert_inv6(&[a.pubkey, b.pubkey]);
    net.assert_feed_class();
    // Opened again soon after: no new circuits.
    assert!(matches!(
        alice.fetch_profile(a.id, &contact).unwrap(),
        ProfileFetch::NotNeeded
    ));
    // Unless nobody answered last time.
    alice.profile_fetch_unanswered(a.id, &contact).unwrap();
    let ProfileFetch::Started(again) = alice.fetch_profile(a.id, &contact).unwrap() else {
        panic!("tried again")
    };
    let _ = again.await;

    // Nothing to fetch for a followed key or the vault's own.
    alice.follow_add(a.id, &contact).unwrap();
    assert!(matches!(
        alice.fetch_profile(a.id, &contact).unwrap(),
        ProfileFetch::NotNeeded
    ));
    let own = alice.share(a.id).unwrap();
    assert!(matches!(
        alice.fetch_profile(a.id, &own).unwrap(),
        ProfileFetch::NotNeeded
    ));
}
