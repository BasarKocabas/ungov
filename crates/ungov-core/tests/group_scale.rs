//! Phase 6 acceptance: "A simulated 500-member group works; commit and welcome sizes and
//! timings are recorded." Every member is a real MDK engine on its own encrypted database with
//! MDK's `NostrMlsPeeler`; key packages are kind 30443 events picked by `groups::select`; welcomes are
//! gift-wrapped by `dm::gift_wrap` as the daemon's miner does; group events go through the
//! same Nostr parsing as `Core::group_process`. Relays are left out: what they add is size
//! limits, checked against the measured sizes. Members are invited 20 at a time, the daemon's
//! limit.
//!
//! Slow: run it optimised (a release build refuses the `dev` feature the tests enable, INV-11,
//! so optimise the test profile instead): `CARGO_PROFILE_TEST_OPT_LEVEL=3
//! CARGO_PROFILE_DEV_OPT_LEVEL=3 cargo test -p ungov-core --test group_scale -- --ignored
//! --nocapture` (`UNGOV_SIM_MEMBERS` sets the size, default 500).

use std::time::{Duration, Instant};

use cgka_traits::engine::{
    CgkaEngine, CreateGroupRequest, OutboundWelcome, SendIntent, SendResult,
};
use cgka_traits::ingest::IngestOutcome;
use cgka_traits::transport::TransportMessage;
use cgka_traits::types::GroupId;
use nostr::event::{Event, EventBuilder, FinalizeEvent};
use nostr::key::Keys;
use nostr::types::Timestamp;
use secrecy::SecretBox;
use transport_nostr_peeler::NostrTransportEvent;
use ungov_core::groups::{self, HistoryRule, Mls};
use ungov_proto::OnionUrl;

/// Members added per commit, as `group.create` / `group.invite` allow.
const BATCH: usize = 20;
/// Proof of work on the measured welcome (the relays' kind 1059 minimum, relaxed for its size
/// by `dm::gift_wrap`); the others get none, as it only adds mining time.
const WRAP_POW: u8 = ungov_core::dm::WRAP_POW;
/// What our relays accept for kinds 445 and 1059 (guide 9.6) and what the client reads.
const RELAY_MAX_EVENT: usize = ungov_proto::MAX_BIG_EVENT;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A group event as a relay would hand it over, parsed as `Core::group_process` does.
fn received(raw: &[u8]) -> TransportMessage {
    let ev = Event::from_json(raw).unwrap();
    ev.verify().unwrap();
    NostrTransportEvent::from_nostr_event(&ev)
        .unwrap()
        .to_transport_message()
        .unwrap()
}

/// Seal and gift-wrap an outbound welcome as `groups::seal_welcome` + `WelcomePending::mine` do.
fn mined(keys: &Keys, welcome: &OutboundWelcome, pow: u8) -> Result<Event, ungov_core::Error> {
    let (p, to) = groups::seal_welcome(keys, welcome)?;
    let seal = Event::from_json(&p.content).unwrap();
    let mut rng = || 0u64;
    ungov_core::dm::gift_wrap(&seal, &to, pow, now(), &mut rng)
}

#[derive(Default)]
struct Stats(Vec<Duration>);

impl Stats {
    fn add(&mut self, d: Duration) {
        self.0.push(d);
    }
    fn show(&mut self) -> String {
        if self.0.is_empty() {
            return "-".into();
        }
        self.0.sort();
        let at = |q: f64| self.0[((self.0.len() - 1) as f64 * q) as usize];
        format!(
            "median {:?}, p95 {:?}, max {:?} (n={})",
            at(0.5),
            at(0.95),
            self.0[self.0.len() - 1],
            self.0.len()
        )
    }
}

struct Sim {
    mls: Mls,
    keys: Vec<Keys>,
    gid: GroupId,
    /// Member indexes in the group (0 is the creator).
    joined: Vec<usize>,
    /// Time until every member reached the commit's epoch: mostly members applying it one
    /// after another (MDK applies a commit in its convergence pass, not in `ingest`).
    settling: Duration,
    /// Each member's convergence passes for the last commit (where MDK applies it).
    applying: Stats,
}

impl Sim {
    fn engine(&mut self, i: usize) -> &mut groups::MlsEngine {
        self.mls.engine(i as i64 + 1, &self.keys[i]).unwrap()
    }

    fn epoch(&mut self, i: usize) -> u64 {
        let gid = self.gid.clone();
        self.engine(i).epoch(&gid).unwrap().0
    }

    /// Hand a group event to every joined member but `from`, then run convergence until each
    /// reaches `epoch` (as `group_process` would on its wakeups). Per-member ingest times.
    async fn deliver(&mut self, from: usize, raw: &[u8], epoch: Option<u64>) -> Stats {
        let mut stats = Stats::default();
        let gid = self.gid.clone();
        for i in self.joined.clone() {
            if i == from {
                continue;
            }
            let msg = received(raw);
            let t = Instant::now();
            let outcome = self.engine(i).ingest(msg).await.unwrap();
            stats.add(t.elapsed());
            assert!(
                !matches!(outcome, IngestOutcome::TransportDeferred { .. }),
                "member {i}: {outcome:?}"
            );
        }
        let Some(epoch) = epoch else { return stats };
        let started = Instant::now();
        let deadline = started + Duration::from_secs(120);
        loop {
            let mut behind = Vec::new();
            for i in self.joined.clone() {
                if self.epoch(i) < epoch {
                    behind.push(i);
                }
            }
            if behind.is_empty() {
                self.settling += started.elapsed();
                return stats;
            }
            assert!(Instant::now() < deadline, "members {behind:?} stuck");
            let mut wait = 1000u64;
            for i in behind {
                let e = self.engine(i);
                let delays = [
                    e.prepare_convergence_cutoff_delay_ms(&gid).ok().flatten(),
                    e.deferred_peel_cutoff_delay_ms(&gid).ok().flatten(),
                ];
                if delays.contains(&Some(0)) || e.has_queued_outbound_intents(&gid).unwrap() {
                    let t = Instant::now();
                    let out = e.advance_convergence(&gid).await.unwrap();
                    self.applying.add(t.elapsed());
                    assert!(out.is_empty(), "member {i} published during convergence");
                } else if let Some(ms) = delays.into_iter().flatten().min() {
                    wait = wait.min(ms);
                }
            }
            tokio::time::sleep(Duration::from_millis(wait.max(10))).await;
        }
    }

    /// Join each welcome as its member would, after gift-wrapping it. Returns the largest
    /// wrapped welcome and the join times.
    async fn join(&mut self, welcomes: &[OutboundWelcome], added: &[usize]) -> (usize, Stats) {
        let mut stats = Stats::default();
        let mut largest = 0;
        let gid = self.gid.clone();
        for w in welcomes {
            let wrap = mined(&self.keys[0], w, 0).expect("welcome gift wrap");
            largest = largest.max(wrap.as_json().len());
            let to = wrap.tags.public_keys().next().unwrap();
            let i = added
                .iter()
                .copied()
                .find(|&i| self.keys[i].public_key() == to)
                .unwrap();
            let msg = received(wrap.as_json().as_bytes());
            let t = Instant::now();
            let unsealed = groups::unseal_welcome(&self.keys[i], &msg).await.unwrap();
            let joined = self.engine(i).join_welcome(msg, unsealed).await.unwrap();
            stats.add(t.elapsed());
            assert_eq!(joined, gid);
            self.joined.push(i);
        }
        (largest, stats)
    }
}

/// The kind 30443 event of a fresh key package, picked back as `group.invite` picks it.
async fn key_package(
    sim: &mut Sim,
    i: usize,
    req: &cgka_engine::key_package::KeyPackageRequirements,
) -> cgka_traits::engine::KeyPackage {
    let kp = sim.engine(i).fresh_key_package().await.unwrap();
    let d = groups::key_package_draft(&kp, &groups::slot_of(None).unwrap()).unwrap();
    let ev = EventBuilder::new(d.kind, d.content)
        .tags(d.tags)
        .custom_created_at(Timestamp::from_secs(now()))
        .finalize(&sim.keys[i])
        .unwrap();
    let mut chosen = groups::select(&[ev], &sim.keys[i].public_key(), req, now());
    assert_eq!(chosen.len(), 1, "member {i}'s key package is usable");
    chosen.remove(0)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "slow simulation; run optimised with --ignored (see the module doc)"]
async fn a_500_member_group() {
    let n: usize = std::env::var("UNGOV_SIM_MEMBERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(500);
    let dir = tempfile::tempdir().unwrap();
    let mut sim = Sim {
        mls: Mls::new(dir.path().join("mls"), SecretBox::new(Box::new([4; 32]))),
        keys: (0..n).map(|_| Keys::generate()).collect(),
        gid: GroupId::new(Vec::new()),
        joined: vec![0],
        settling: Duration::ZERO,
        applying: Stats::default(),
    };
    let run = Instant::now();
    let relay: OnionUrl = format!(
        "ws://{}",
        ungov_proto::OnionV3Addr::from_public_key([5; 32])
    )
    .parse()
    .unwrap();
    let (component, _) = groups::routing_component(Vec::new(), &[relay]).unwrap();
    let mut req = CreateGroupRequest {
        name: "simulated".into(),
        description: String::new(),
        members: Vec::new(),
        required_features: Vec::new(),
        app_components: vec![component],
        initial_admins: Vec::new(),
    };
    println!(
        "members,commit_bytes,commit_ms,largest_welcome_bytes,member_ingest,member_apply,join"
    );

    // Create with the first batch.
    let t = Instant::now();
    let requirements = sim.engine(0).create_key_package_requirements(&req).unwrap();
    let first: Vec<usize> = (1..n.min(BATCH + 1)).collect();
    for &i in &first {
        req.members
            .push(key_package(&mut sim, i, &requirements).await);
    }
    let kp_ms = t.elapsed() / first.len() as u32;
    let t = Instant::now();
    let (gid, created) = sim
        .engine(0)
        .create_group_with_optional_app_components_and_audit_context(
            req,
            vec![groups::history_component(HistoryRule::Delete)],
            None,
            None,
        )
        .await
        .unwrap();
    let create_ms = t.elapsed();
    sim.gid = gid.clone();
    let SendResult::FoundingGroupCreated { welcomes } = created else {
        panic!("not a founding group");
    };
    let (largest, mut joins) = sim.join(&welcomes, &first).await;
    println!(
        "{},-,{:?},{largest},-,{}",
        sim.joined.len(),
        create_ms,
        joins.show()
    );
    println!("key package (make, publish, select): {kp_ms:?} each");

    // Invite the rest, 20 at a time; every member processes every commit.
    let mut next = first.last().map_or(1, |l| l + 1);
    while next < n {
        let batch: Vec<usize> = (next..n.min(next + BATCH)).collect();
        next += batch.len();
        let requirements = sim.engine(0).invite_key_package_requirements(&gid).unwrap();
        let mut kps = Vec::new();
        for &i in &batch {
            kps.push(key_package(&mut sim, i, &requirements).await);
        }
        let t = Instant::now();
        let sent = sim
            .engine(0)
            .send(SendIntent::Invite {
                group_id: gid.clone(),
                key_packages: kps,
                initial_admins: Vec::new(),
            })
            .await
            .unwrap();
        let commit_ms = t.elapsed();
        let SendResult::GroupEvolution {
            msg,
            welcomes,
            pending,
        } = sent
        else {
            panic!("not a group evolution");
        };
        // Publish before apply: the relay accepted it.
        sim.engine(0).confirm_published(pending).await.unwrap();
        let epoch = sim.epoch(0);
        let mut ingest = sim.deliver(0, &msg.payload, Some(epoch)).await;
        let mut apply = std::mem::take(&mut sim.applying);
        let (largest, mut joins) = sim.join(&welcomes, &batch).await;
        println!(
            "{},{},{:?},{largest},{},{},{}",
            sim.joined.len(),
            msg.payload.len(),
            commit_ms,
            ingest.show(),
            apply.show(),
            joins.show()
        );
    }
    assert_eq!(sim.joined.len(), n);
    for i in 0..n {
        assert_eq!(
            sim.epoch(i),
            sim.epoch(0),
            "member {i} is on the group's epoch"
        );
    }

    // At full size: one chat message, a self-update by a member, a removal by the admin.
    let payload = cgka_traits::app_event::MarmotAppEvent::new(
        sim.keys[0].public_key().to_hex(),
        now(),
        u64::from(groups::KIND_CHAT),
        Vec::new(),
        "hello, everyone".to_string(),
    )
    .encode()
    .unwrap();
    let t = Instant::now();
    let sent = sim
        .engine(0)
        .send(SendIntent::AppMessage {
            group_id: gid.clone(),
            payload,
            expected_epoch: None,
            only_to_members: None,
        })
        .await
        .unwrap();
    let send_ms = t.elapsed();
    let SendResult::ApplicationMessage { msg, .. } = sent else {
        panic!("not an application message");
    };
    for i in 1..n {
        sim.engine(i).drain_events();
    }
    let mut ingest = sim.deliver(0, &msg.payload, None).await;
    let mut read = 0;
    for i in 1..n {
        read += sim
            .engine(i)
            .drain_events()
            .iter()
            .filter(|e| matches!(e, cgka_traits::engine::GroupEvent::MessageReceived { .. }))
            .count();
    }
    assert_eq!(read, n - 1, "every member reads the message");
    println!(
        "message at {n}: {} bytes, send {send_ms:?}, ingest {}",
        msg.payload.len(),
        ingest.show()
    );

    let updater = n / 2;
    let t = Instant::now();
    let sent = sim
        .engine(updater)
        .send(SendIntent::SelfUpdate {
            group_id: gid.clone(),
        })
        .await
        .unwrap();
    let update_ms = t.elapsed();
    let SendResult::GroupEvolution { msg, pending, .. } = sent else {
        panic!("not a group evolution");
    };
    sim.engine(updater)
        .confirm_published(pending)
        .await
        .unwrap();
    let epoch = sim.epoch(updater);
    let mut ingest = sim.deliver(updater, &msg.payload, Some(epoch)).await;
    println!(
        "self-update at {n}: {} bytes, commit {update_ms:?}, ingest {}, apply {}",
        msg.payload.len(),
        ingest.show(),
        std::mem::take(&mut sim.applying).show()
    );

    let removed = n - 1;
    let gone = sim.engine(removed).self_id();
    let t = Instant::now();
    let sent = sim
        .engine(0)
        .send(SendIntent::RemoveMembers {
            group_id: gid.clone(),
            members: vec![gone],
        })
        .await
        .unwrap();
    let remove_ms = t.elapsed();
    let SendResult::GroupEvolution { msg, pending, .. } = sent else {
        panic!("not a group evolution");
    };
    sim.engine(0).confirm_published(pending).await.unwrap();
    let epoch = sim.epoch(0);
    sim.joined.retain(|&i| i != removed);
    let mut ingest = sim.deliver(0, &msg.payload, Some(epoch)).await;
    println!(
        "remove at {n}: {} bytes, commit {remove_ms:?}, ingest {}, apply {}",
        msg.payload.len(),
        ingest.show(),
        std::mem::take(&mut sim.applying).show()
    );

    // One wrapped welcome at full size with the relays' PoW: its size against their limit.
    let requirements = sim.engine(0).invite_key_package_requirements(&gid).unwrap();
    let kp = key_package(&mut sim, removed, &requirements).await;
    let sent = sim
        .engine(0)
        .send(SendIntent::Invite {
            group_id: gid.clone(),
            key_packages: vec![kp],
            initial_admins: Vec::new(),
        })
        .await
        .unwrap();
    let SendResult::GroupEvolution { welcomes, .. } = sent else {
        panic!("not a group evolution");
    };
    groups::welcomes_fit(&welcomes, RELAY_MAX_EVENT).expect("the invite's check passes");
    let t = Instant::now();
    let wrap = mined(&sim.keys[0], &welcomes[0], WRAP_POW).expect("welcome gift wrap");
    let size = wrap.as_json().len();
    let bits = ungov_proto::pow::required_bits(WRAP_POW, wrap.content.len());
    assert!(ungov_proto::pow::meets_for_size(&wrap, WRAP_POW));
    println!(
        "welcome at {n}: {size} bytes (relay limit {RELAY_MAX_EVENT}), PoW {bits} in {:?}",
        t.elapsed()
    );
    assert!(
        size <= RELAY_MAX_EVENT,
        "a welcome at {n} members is over the relay limit"
    );
    let mut db = 0;
    for f in std::fs::read_dir(dir.path().join("mls")).unwrap() {
        db += f.unwrap().metadata().unwrap().len();
    }
    println!("MLS databases: {} KiB per member", db / 1024 / n as u64);
    println!(
        "run {:?}, of which members settling commits (one after another) {:?}",
        run.elapsed(),
        sim.settling
    );
}
