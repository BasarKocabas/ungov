//! Phase 3 acceptance for the sync engine, against instrumented relays (guide 14.4).

mod harness;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use harness::{Net, wait_until};
use nostr::event::{Event, Kind, Tag};
use secrecy::SecretString;
use ungov_core::sync::outbox::os_rng;
use ungov_core::sync::{Draft, EngineConfig, publish};
use ungov_core::{Core, Identity, vault};
use ungov_proto::policy::Preset;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn cfg() -> EngineConfig {
    EngineConfig {
        preset: Preset::Fast,
        resync: Duration::from_secs(1),
        poll: Duration::from_millis(100),
        ..EngineConfig::default()
    }
}

fn pass() -> SecretString {
    SecretString::from("pw")
}

fn vault_at(dir: &std::path::Path) -> Core {
    let mut core = Core::new(dir).unwrap();
    core.create(&pass(), vault::FLOOR).unwrap();
    core
}

fn identity_on_all(core: &Core, net: &Net, label: &str) -> Identity {
    let mut s = core.store().unwrap();
    let id = s.identity_create(Some(label), now_ms() / 1000).unwrap();
    for r in &net.relays {
        s.relay_add(id.id, &r.url, true, true, false).unwrap();
    }
    id
}

fn post(core: &Core, id: &Identity, kind: Kind, content: &str, tags: Vec<Tag>) -> Event {
    let draft = Draft {
        kind,
        content: content.into(),
        tags,
    };
    publish(
        &mut core.store().unwrap(),
        id.id,
        draft,
        Preset::Fast,
        0,
        now_ms(),
        &mut os_rng,
    )
    .unwrap()
}

fn sent_everywhere(core: &Core, id: &Identity) -> bool {
    let s = core.store().unwrap();
    s.relays(id.id).unwrap().iter().all(|r| {
        s.outbox_pending(id.id, "identity", r.id)
            .unwrap()
            .is_empty()
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn withheld_note_still_arrives_and_is_repaired() {
    let net = Net::new(3).await;
    let dirs = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    net.relays[2].withhold(true);

    let mut a = vault_at(dirs.0.path());
    let alice = identity_on_all(&a, &net, "alice");
    let r_tags = net
        .relays
        .iter()
        .map(|r| Tag::parse(["r", &r.url.to_string()]).unwrap())
        .collect();
    post(&a, &alice, Kind::RelayList, "", r_tags);
    let note = post(&a, &alice, Kind::TextNote, "hello from alice", vec![]);
    a.start_sync(net.transport.clone(), cfg()).unwrap();
    wait_until("alice's outbox to drain", || sent_everywhere(&a, &alice)).await;
    assert!(
        !net.relays[2].offers(&note.id).is_empty(),
        "relay 3 got the note and dropped it"
    );

    let mut b = vault_at(dirs.1.path());
    let bob = identity_on_all(&b, &net, "bob");
    b.store()
        .unwrap()
        .follow_add(bob.id, &alice.pubkey)
        .unwrap();
    b.start_sync(net.transport.clone(), cfg()).unwrap();
    wait_until("bob to receive the note", || {
        b.store().unwrap().event(&note.id).unwrap().is_some()
    })
    .await;

    // Bob repairs relay 3 with alice's note on a Oneshot connection: nothing else on it.
    wait_until("bob's oneshot repair", || {
        net.relays[2]
            .offers(&note.id)
            .iter()
            .any(|c| c.events.len() == 1 && c.filters.is_empty() && !c.open)
    })
    .await;
    // Alice repairs her own note on her Identity connection (a second offer on it).
    wait_until("alice's own repair", || {
        net.relays[2]
            .offers(&note.id)
            .iter()
            .any(|c| c.events.iter().filter(|e| e.2 == note.id).count() >= 2)
    })
    .await;

    net.assert_feed_class();
    net.assert_inv6(&[alice.pubkey]);
    net.assert_inv6(&[bob.pubkey]);

    a.lock().await;
    b.lock().await;
    wait_until("every connection to close", || net.open_connections() == 0).await;
    let total = net.total_connections();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        net.total_connections(),
        total,
        "a locked core opened a connection"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn identities_in_one_vault_never_share_a_connection() {
    let net = Net::new(3).await;
    let dir = tempfile::tempdir().unwrap();
    let mut core = vault_at(dir.path());
    let x = identity_on_all(&core, &net, "x");
    let y = identity_on_all(&core, &net, "y");
    let nx = post(&core, &x, Kind::TextNote, "from x", vec![]);
    let ny = post(&core, &y, Kind::TextNote, "from y", vec![]);
    // A reply by y to x would name both in one event; INV-6 forbids that, so none is made here.
    core.start_sync(net.transport.clone(), cfg()).unwrap();
    wait_until("both outboxes to drain", || {
        sent_everywhere(&core, &x) && sent_everywhere(&core, &y)
    })
    .await;
    wait_until("feeds of both identities on every relay", || {
        net.relays.iter().all(|r| {
            let read = |k| {
                r.conns().iter().any(|c| {
                    c.filters
                        .iter()
                        .any(|f| f.authors.iter().flatten().any(|a| *a == k))
                })
            };
            read(x.pubkey) && read(y.pubkey)
        })
    })
    .await;
    net.assert_inv6(&[x.pubkey, y.pubkey]);
    net.assert_feed_class();
    // Each identity's notes reached every relay on its own connections.
    for r in &net.relays {
        assert!(!r.offers(&nx.id).is_empty() && !r.offers(&ny.id).is_empty());
    }

    core.lock().await;
    wait_until("every connection to close", || net.open_connections() == 0).await;

    // Restarted with no transport at all: the feed is served from local data.
    let total = net.total_connections();
    let mut again = Core::new(dir.path()).unwrap();
    again.unlock(&pass()).unwrap();
    {
        let s = again.store().unwrap();
        assert_eq!(s.event(&nx.id).unwrap().unwrap().content, "from x");
        assert_eq!(s.event(&ny.id).unwrap().unwrap().content, "from y");
    }
    again.lock().await;
    assert_eq!(net.total_connections(), total);
}

#[tokio::test(flavor = "multi_thread")]
async fn pow_refusal_is_remined_once() {
    let net = Net::with(1, |cfg| cfg.pow.default_min_bits = 8).await;
    let dir = tempfile::tempdir().unwrap();
    let mut core = vault_at(dir.path());
    let alice = identity_on_all(&core, &net, "alice");
    let note = post(&core, &alice, Kind::TextNote, "cheap", vec![]); // mined at 0 bits
    core.start_sync(net.transport.clone(), cfg()).unwrap();
    wait_until("the re-mined note to be accepted", || {
        sent_everywhere(&core, &alice)
    })
    .await;

    let offered: Vec<_> = net.relays[0]
        .conns()
        .into_iter()
        .flat_map(|c| c.events)
        .collect();
    assert_eq!(offered[0].2, note.id, "the original went first");
    let remined = offered
        .iter()
        .map(|e| e.2)
        .find(|id| *id != note.id)
        .expect("a re-mined copy");
    let stored = core.store().unwrap().event(&remined).unwrap().unwrap();
    assert!(ungov_proto::pow::meets(&stored, 8));
    assert_eq!(
        (stored.content.as_str(), stored.created_at),
        ("cheap", note.created_at)
    );
    // Resyncs must not offer either version again.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let again: Vec<_> = net.relays[0]
        .conns()
        .into_iter()
        .flat_map(|c| c.events)
        .collect();
    assert_eq!(again.len(), offered.len(), "no re-offer loop: {again:?}");
    core.lock().await;
}

/// The Oneshot sender serves relays the identity is not attached to (a peer's inbox), one
/// fresh connection per event, and backs off from a relay it cannot reach.
#[tokio::test(flavor = "multi_thread")]
async fn oneshot_rows_reach_unattached_relays_and_back_off() {
    let net = Net::new(1).await;
    let dir = tempfile::tempdir().unwrap();
    let mut core = vault_at(dir.path());
    let alice = core
        .store()
        .unwrap()
        .identity_create(Some("alice"), now_ms() / 1000)
        .unwrap();
    let note = post(&core, &alice, Kind::TextNote, "to elsewhere", vec![]);
    let down: ungov_proto::OnionUrl = format!(
        "ws://{}",
        ungov_proto::OnionV3Addr::from_public_key([9; 32])
    )
    .parse()
    .unwrap();
    let (up, gone) = {
        let mut s = core.store().unwrap();
        let (up, gone) = (
            s.relay_row(&net.relays[0].url).unwrap(),
            s.relay_row(&down).unwrap(),
        );
        assert!(s.relays(alice.id).unwrap().is_empty(), "never attached");
        s.outbox_add(alice.id, "oneshot", up.id, &note, 0).unwrap();
        s.outbox_add(alice.id, "oneshot", gone.id, &note, 0)
            .unwrap();
        (up, gone)
    };
    let started = now_ms();
    core.start_sync(net.transport.clone(), cfg()).unwrap();
    let pending = |relay: i64| {
        core.store()
            .unwrap()
            .outbox_pending(alice.id, "oneshot", relay)
            .unwrap()
    };
    wait_until("the reachable relay to take the note", || {
        pending(up.id).is_empty()
    })
    .await;
    wait_until("one failed attempt on the unreachable relay", || {
        pending(gone.id).first().is_some_and(|r| r.attempts == 1)
    })
    .await;
    assert!(pending(gone.id)[0].not_before >= started + 2_000, "backoff");
    let conns: Vec<_> = net.relays[0]
        .conns()
        .into_iter()
        .filter(|c| !c.events.is_empty())
        .collect();
    assert_eq!(conns.len(), 1);
    assert_eq!(
        conns[0].events.iter().map(|e| e.2).collect::<Vec<_>>(),
        [note.id]
    );
    core.lock().await;
}

/// Guide 11.2 sending and receiving, and the phase 4 harness item for INV-7: each gift wrap
/// travels alone on a fresh connection that never authenticated, read nothing and carried no
/// identity-signed event. A reaches B's inbox through B's `nprofile` hint alone; B reads it on
/// an authenticated inbox connection, and a second vault holding A's key gets the self-copy.
fn received(
    core: &Core,
    me: i64,
    peer: &nostr::key::PublicKey,
) -> Vec<ungov_core::store::DmMessage> {
    core.dm_list(me, peer).unwrap().0
}

#[tokio::test(flavor = "multi_thread")]
async fn dm_wraps_travel_alone_on_oneshot_connections() {
    let net = Net::with(2, |cfg| {
        cfg.pow.kind.insert(1059, 8);
    })
    .await;
    let (dir_a, dir_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let policy = ungov_core::Policy {
        preset: Preset::Fast,
        wrap_pow_bits: 8,
        ..ungov_core::Policy::default()
    };
    let (mut a, mut b) = (vault_at(dir_a.path()), vault_at(dir_b.path()));
    a.set_policy(policy);
    b.set_policy(policy);
    a.start_sync(net.transport.clone(), cfg()).unwrap();
    b.start_sync(net.transport.clone(), cfg()).unwrap();
    let alice = a.identity_create(Some("alice")).unwrap();
    let bob = b.identity_create(Some("bob")).unwrap();
    // Each on its own relay, which is also its inbox.
    a.relay_add(alice.id, &net.relays[0].url, true, true, true)
        .unwrap();
    b.relay_add(bob.id, &net.relays[1].url, true, true, true)
        .unwrap();
    wait_until("bob's inbox list on his relay", || {
        sent_everywhere(&b, &bob)
    })
    .await;

    let id = a
        .dm_send(alice.id, &b.share(bob.id).unwrap(), "hello bob")
        .await
        .unwrap();
    let (mine, _) = a.dm_list(alice.id, &bob.pubkey).unwrap();
    assert_eq!(
        (
            mine[0].rumor_id,
            mine[0].content.as_str(),
            mine[0].state.as_str()
        ),
        (id, "hello bob", "sent")
    );

    let wraps = |i: usize| {
        net.relays[i]
            .conns()
            .into_iter()
            .filter(|c| c.events.iter().any(|e| e.1 == 1059))
            .collect::<Vec<_>>()
    };
    wait_until("both wraps delivered", || {
        wraps(0).len() == 1 && wraps(1).len() == 1
    })
    .await;
    for relay in &net.relays {
        let conns = relay.conns();
        for c in conns
            .iter()
            .filter(|c| c.events.iter().any(|e| e.1 == 1059))
        {
            assert_eq!(c.events.len(), 1, "a wrap travels alone: {c:?}");
            assert!(
                c.filters.is_empty() && c.auth.is_none(),
                "write-only, unauthenticated"
            );
            let signer = c.events[0].0;
            assert!(
                signer != alice.pubkey && signer != bob.pubkey,
                "one-time key"
            );
        }
        // No connection that carried an identity's events ever carried a wrap.
        for c in &conns {
            let identity = c
                .events
                .iter()
                .any(|e| e.0 == alice.pubkey || e.0 == bob.pubkey);
            assert!(!(identity && c.events.iter().any(|e| e.1 == 1059)));
        }
    }

    // B reads the message on its authenticated inbox connection.
    wait_until("bob receives it", || {
        received(&b, bob.id, &alice.pubkey).len() == 1
    })
    .await;
    let got = &received(&b, bob.id, &alice.pubkey)[0];
    assert_eq!(
        (got.rumor_id, got.content.as_str(), got.state.as_str()),
        (id, "hello bob", "received")
    );

    // A second vault holding alice's key (NIP-49 export and import) finds the self-copy on
    // alice's inbox relay.
    let dir_a2 = tempfile::tempdir().unwrap();
    let mut a2 = vault_at(dir_a2.path());
    a2.set_policy(policy);
    let ncryptsec = a.export_identity(alice.id, &pass()).unwrap();
    let alice2 = a2
        .import_identity(&ncryptsec, &pass(), Some("alice"))
        .unwrap();
    assert_eq!(alice2.pubkey, alice.pubkey);
    a2.store()
        .unwrap()
        .relay_add(alice2.id, &net.relays[0].url, false, false, true)
        .unwrap();
    a2.start_sync(net.transport.clone(), cfg()).unwrap();
    wait_until("the second vault has the self-copy", || {
        received(&a2, alice2.id, &bob.pubkey).len() == 1
    })
    .await;
    let copy = &received(&a2, alice2.id, &bob.pubkey)[0];
    assert_eq!((copy.rumor_id, copy.state.as_str()), (id, "sent"));

    // A wrap backdated by 47 hours, published while bob is connected, still arrives (live).
    let dave = nostr::key::Keys::generate();
    let now = now_ms() / 1000;
    let r = ungov_core::dm::rumor(&dave.public_key(), &bob.pubkey, "late", now).unwrap();
    let late = ungov_core::dm::wrap(&dave, &r, &bob.pubkey, 8, now, &mut || 47 * 3600).unwrap();
    assert_eq!(late.created_at.as_secs(), now - 47 * 3600);
    let key = ungov_transport::IsolationKey::from_bytes([42; 32]);
    let mut conn =
        ungov_core::sync::conn::RelayConn::open(net.transport.as_ref(), &net.relays[1].url, &key)
            .await
            .unwrap();
    assert_eq!(
        conn.publish(&late.as_json(), &late.id).await.unwrap(),
        Ok(())
    );
    conn.close().await;
    wait_until("bob gets the backdated wrap", || {
        received(&b, bob.id, &dave.public_key()).len() == 1
    })
    .await;

    // Section 7: only inbox reads authenticated, each as its own identity (INV-6).
    net.assert_feed_class();
    net.assert_inv6(&[alice.pubkey, bob.pubkey]);
    assert!(
        net.relays[1]
            .conns()
            .iter()
            .any(|c| c.auth == Some(bob.pubkey))
    );
    a.lock().await;
    b.lock().await;
    a2.lock().await;
}

/// The inbox sync finds a wrap backdated by 47 hours that arrived while its recipient was
/// offline (guide 10.5 "Inbox", phase 4 acceptance).
#[tokio::test(flavor = "multi_thread")]
async fn inbox_sync_finds_a_wrap_backdated_by_47_hours() {
    let net = Net::with(1, |cfg| {
        cfg.pow.kind.insert(1059, 8);
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let mut b = vault_at(dir.path());
    b.set_policy(ungov_core::Policy {
        wrap_pow_bits: 8,
        ..ungov_core::Policy::default()
    });
    let bob = b
        .store()
        .unwrap()
        .identity_create(Some("bob"), now_ms() / 1000)
        .unwrap();
    b.store()
        .unwrap()
        .relay_add(bob.id, &net.relays[0].url, false, false, true)
        .unwrap();

    let dave = nostr::key::Keys::generate();
    let now = now_ms() / 1000;
    let r =
        ungov_core::dm::rumor(&dave.public_key(), &bob.pubkey, "while you were away", now).unwrap();
    let late = ungov_core::dm::wrap(&dave, &r, &bob.pubkey, 8, now, &mut || 47 * 3600).unwrap();
    let key = ungov_transport::IsolationKey::from_bytes([42; 32]);
    let mut conn =
        ungov_core::sync::conn::RelayConn::open(net.transport.as_ref(), &net.relays[0].url, &key)
            .await
            .unwrap();
    assert_eq!(
        conn.publish(&late.as_json(), &late.id).await.unwrap(),
        Ok(())
    );
    conn.close().await;

    b.start_sync(net.transport.clone(), cfg()).unwrap();
    wait_until("bob's inbox sync finds it", || {
        b.dm_list(bob.id, &dave.public_key()).unwrap().0.len() == 1
    })
    .await;
    let inbox: Vec<_> = net.relays[0]
        .conns()
        .into_iter()
        .filter(|c| c.auth.is_some())
        .collect();
    assert!(!inbox.is_empty() && inbox.iter().all(|c| c.auth == Some(bob.pubkey)));
    let relay = b.store().unwrap().relays(bob.id).unwrap()[0].id;
    assert_eq!(
        b.inbox_error(bob.id, relay),
        None,
        "logged in: nothing to report"
    );
    net.assert_feed_class();
    b.lock().await;
}

/// A relay that refuses the inbox login (here: no onion address configured, as a phase 2
/// relay.toml) is reported, not only retried (found in the phase 5 manual script).
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_inbox_login_is_reported() {
    let net = Net::with(1, |cfg| cfg.info.onion = None).await;
    let dir = tempfile::tempdir().unwrap();
    let mut b = vault_at(dir.path());
    let bob = b
        .store()
        .unwrap()
        .identity_create(Some("bob"), now_ms() / 1000)
        .unwrap();
    b.store()
        .unwrap()
        .relay_add(bob.id, &net.relays[0].url, false, false, true)
        .unwrap();
    let relay = b.store().unwrap().relays(bob.id).unwrap()[0].id;
    b.start_sync(net.transport.clone(), cfg()).unwrap();
    wait_until("the refusal is recorded", || {
        b.inbox_error(bob.id, relay)
            .is_some_and(|e| e.starts_with("login refused: restricted:"))
    })
    .await;
    b.lock().await;
}
