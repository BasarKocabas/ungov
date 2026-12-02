//! Publishing: sign, store locally, queue per write relay with a random delay (guide 10.5,
//! P-5, P-6). Clock and randomness are passed in so the bounds can be tested.

use std::ops::RangeInclusive;
use std::time::Duration;

use nostr::event::{Event, EventBuilder, FinalizeUnsignedEvent, Kind, SignEvent, Tag};
use nostr::key::Keys;
use nostr::types::Timestamp;
use ungov_proto::policy::Preset;
use ungov_proto::pow;

use crate::Error;
use crate::ingest::{self, Ingested};
use crate::store::Store;
use crate::sync::isolation::Class;

/// What the user wants to publish; the core adds timestamp, PoW and signature.
#[derive(Debug, Clone)]
pub struct Draft {
    pub kind: Kind,
    pub content: String,
    pub tags: Vec<Tag>,
}

/// Sign `draft` as `identity`, store it, and queue it for each of the identity's write relays
/// on the Identity class. `now_ms` is Unix milliseconds; `rng` yields uniform `u64`s.
/// Mines while holding `store`; callers that must not block use [`prepare`], [`Pending::mine`]
/// and [`finish`] instead.
pub fn publish(
    store: &mut Store,
    identity: i64,
    draft: Draft,
    preset: Preset,
    pow_bits: u8,
    now_ms: u64,
    rng: &mut dyn FnMut() -> u64,
) -> Result<Event, Error> {
    let mined = prepare(store, identity, draft, preset, pow_bits, now_ms)?.mine()?;
    finish(store, mined, preset, now_ms, rng)
}

/// An event ready to mine: everything that needs the store is done.
#[derive(Clone)]
pub struct Pending {
    identity: i64,
    keys: Keys,
    draft: Draft,
    created_at: u64,
    pow_bits: u8,
}

/// A signed event, not yet stored or queued.
pub struct Mined {
    identity: i64,
    event: Event,
}

impl Pending {
    /// The same event one second later. Mining is deterministic and `created_at` is rounded,
    /// so redoing something undone within one window (like, unlike, like) would rebuild the
    /// very event that was deleted, which the store refuses ([`Error::WasDeleted`]). A few
    /// seconds past the window say no more than "again shortly after".
    pub fn one_second_later(mut self) -> Self {
        self.created_at += 1;
        self
    }

    /// Mine and sign. Blocking and slow at high `pow_bits`; needs no lock.
    pub fn mine(self) -> Result<Mined, Error> {
        let event = sign(&self.keys, self.draft, self.created_at, self.pow_bits)?;
        Ok(Mined {
            identity: self.identity,
            event,
        })
    }
}

/// Look up the key and fix `created_at` (rounded, P-5).
pub fn prepare(
    store: &Store,
    identity: i64,
    draft: Draft,
    preset: Preset,
    pow_bits: u8,
    now_ms: u64,
) -> Result<Pending, Error> {
    let keys = Keys::new(store.identity_secret(identity)?);
    let mut created_at = preset.round_created_at(now_ms / 1000);
    // A replaceable or addressable event must be newer than the stored version of the same
    // `(pubkey, kind, d_tag)`, or NIP-01 keeps the old one. Within one rounding window that
    // means one second past it; distinct `d` tags (e.g. separate communities) stay rounded (P-5).
    if draft.kind.is_replaceable() || draft.kind.is_addressable() {
        let d_tag = if draft.kind.is_addressable() {
            draft
                .tags
                .iter()
                .find(|t| t.kind() == "d")
                .and_then(|t| t.content())
                .unwrap_or("")
        } else {
            ""
        };
        if let Some(prev) = store.latest_replaceable(&keys.public_key(), draft.kind, d_tag)?
            && prev >= created_at
        {
            created_at = prev + 1;
        }
    }
    Ok(Pending {
        identity,
        keys,
        draft,
        created_at,
        pow_bits,
    })
}

/// Store the event locally and queue one outbox row per write relay with a random delay (P-6).
pub fn finish(
    store: &mut Store,
    mined: Mined,
    preset: Preset,
    now_ms: u64,
    rng: &mut dyn FnMut() -> u64,
) -> Result<Event, Error> {
    let Mined { identity, event } = mined;
    // Deleted while this was being mined: its events must not come back (identity.delete).
    if store.identity_pubkey(identity)? != event.pubkey {
        return Err(Error::NoSuchIdentity);
    }
    match ingest::ingest(store, &event.as_json(), None, now_ms / 1000)? {
        Ingested::Stored(_) | Ingested::Duplicate => {}
        Ingested::Deleted => return Err(Error::WasDeleted),
        other => return Err(Error::NotStored(format!("{other:?}"))),
    }
    for relay in store.relays(identity)?.into_iter().filter(|r| r.write) {
        let delay = uniform_ms(preset.public_delay(), rng);
        store.outbox_add(
            identity,
            Class::Identity.as_str(),
            relay.id,
            &event,
            now_ms + delay,
        )?;
    }
    Ok(event)
}

/// Build, mine and sign. Never emits a `client` tag (P-3), whatever the draft holds.
pub(crate) fn sign(
    keys: &Keys,
    draft: Draft,
    created_at: u64,
    pow_bits: u8,
) -> Result<Event, Error> {
    let tags = draft.tags.into_iter().filter(|t| t.kind() != "client");
    let unsigned = EventBuilder::new(draft.kind, draft.content)
        .tags(tags)
        .custom_created_at(Timestamp::from_secs(created_at))
        .finalize_unsigned(keys.public_key());
    keys.sign_event(pow::mine(unsigned, pow_bits))
        .map_err(|_| Error::Sign)
}

/// The same event mined to `pow_bits`, for a relay that asked for more work (`pow:`).
pub(crate) fn remine(keys: &Keys, event: &Event, pow_bits: u8) -> Result<Event, Error> {
    let draft = Draft {
        kind: event.kind,
        content: event.content.clone(),
        tags: event
            .tags
            .iter()
            .filter(|t| t.kind() != "nonce")
            .cloned()
            .collect(),
    };
    sign(keys, draft, event.created_at.as_secs(), pow_bits)
}

/// A delay drawn uniformly from `range`, in milliseconds.
pub(crate) fn uniform_ms(range: RangeInclusive<Duration>, rng: &mut dyn FnMut() -> u64) -> u64 {
    let lo = range.start().as_millis() as u64;
    let hi = range.end().as_millis() as u64;
    // Modulo bias is below 2^-40 for these spans.
    lo + rng() % (hi - lo + 1)
}

/// Production randomness for [`publish`].
pub fn os_rng() -> u64 {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).expect("system randomness");
    u64::from_le_bytes(b)
}

#[cfg(test)]
mod tests {
    use secrecy::SecretBox;

    use super::*;

    const NOW_MS: u64 = 1_700_000_123_456;

    fn store() -> (tempfile::TempDir, Store, i64) {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(
            &dir.path().join("main.db"),
            &SecretBox::new(Box::new([3; 32])),
        )
        .unwrap();
        let id = s.identity_create(None, 1).unwrap().id;
        for (n, write) in [(1u8, true), (2, true), (3, false)] {
            let url = format!(
                "ws://{}/",
                ungov_proto::OnionV3Addr::from_public_key([n; 32])
            );
            s.relay_add(id, &url.parse().unwrap(), true, write, false)
                .unwrap();
        }
        (dir, s, id)
    }

    fn draft() -> Draft {
        Draft {
            kind: Kind::TextNote,
            content: "hello".into(),
            tags: vec![
                Tag::parse(["client", "leaky app"]).unwrap(),
                Tag::hashtag("ok"),
            ],
        }
    }

    #[test]
    fn delays_stay_within_the_preset() {
        for preset in [Preset::Fast, Preset::Balanced, Preset::Paranoid] {
            let range = preset.public_delay();
            for fixed in [0, 1, u64::MAX / 2, u64::MAX - 1, u64::MAX] {
                let (_d, mut s, id) = store();
                let e = publish(&mut s, id, draft(), preset, 0, NOW_MS, &mut || fixed).unwrap();
                let rows: Vec<_> = s
                    .relays(id)
                    .unwrap()
                    .iter()
                    .flat_map(|r| s.outbox_pending(id, "identity", r.id).unwrap())
                    .collect();
                assert_eq!(rows.len(), 2, "only write relays get a row");
                for r in rows {
                    let delay = Duration::from_millis(r.not_before - NOW_MS);
                    assert!(range.contains(&delay), "{preset:?} {delay:?}");
                    assert_eq!(r.event_raw, e.as_json());
                }
            }
        }
        // The draw covers both ends of the range.
        let r = Preset::Balanced.public_delay();
        assert_eq!(uniform_ms(r.clone(), &mut || 0), 2_000);
        assert_eq!(uniform_ms(r, &mut || 18_000), 20_000);
    }

    #[test]
    fn published_events_are_rounded_tagless_and_mined() {
        let (_d, mut s, id) = store();
        for preset in [Preset::Fast, Preset::Paranoid] {
            let e = publish(&mut s, id, draft(), preset, 8, NOW_MS, &mut os_rng).unwrap();
            let g = preset.created_at_granularity();
            assert_eq!(e.created_at.as_secs() % g, 0);
            assert!(NOW_MS / 1000 - e.created_at.as_secs() < g);
            assert!(e.tags.iter().all(|t| t.kind() != "client"));
            assert!(e.tags.iter().any(|t| t.kind() == "t"));
            assert!(pow::meets(&e, 8));
            assert!(e.verify().is_ok());
            assert!(s.event(&e.id).unwrap().is_some(), "stored locally");

            let keys = Keys::new(s.identity_secret(id).unwrap());
            let harder = remine(&keys, &e, 10).unwrap();
            assert!(pow::meets(&harder, 10));
            assert_eq!(
                (harder.created_at, &harder.content),
                (e.created_at, &e.content)
            );
            assert_eq!(
                harder.tags.iter().filter(|t| t.kind() == "nonce").count(),
                1
            );
        }
    }

    #[test]
    fn replaceable_edits_in_one_window_still_replace() {
        let (_d, mut s, id) = store();
        let profile = |name: &str| Draft {
            kind: Kind::Metadata,
            content: format!(r#"{{"name":"{name}"}}"#),
            tags: vec![],
        };
        let first = publish(
            &mut s,
            id,
            profile("a"),
            Preset::Fast,
            0,
            NOW_MS,
            &mut os_rng,
        )
        .unwrap();
        let second = publish(
            &mut s,
            id,
            profile("b"),
            Preset::Fast,
            0,
            NOW_MS + 1,
            &mut os_rng,
        )
        .unwrap();
        assert_eq!(second.created_at.as_secs(), first.created_at.as_secs() + 1);
        assert!(
            s.event(&first.id).unwrap().is_none(),
            "old version replaced"
        );
        assert!(s.event(&second.id).unwrap().is_some());
        // A later window is plain rounded time again.
        let later = NOW_MS + 120_000;
        let third = publish(
            &mut s,
            id,
            profile("c"),
            Preset::Fast,
            0,
            later,
            &mut os_rng,
        )
        .unwrap();
        assert_eq!(third.created_at.as_secs() % 60, 0);
    }

    #[test]
    fn deleted_replaced_or_unrouted_events_are_never_sent() {
        let (_d, mut s, id) = store();
        let pending = |s: &Store| -> Vec<String> {
            s.relays(id)
                .unwrap()
                .iter()
                .flat_map(|r| s.outbox_pending(id, "identity", r.id).unwrap())
                .map(|r| r.event_raw)
                .collect()
        };
        let note = publish(&mut s, id, draft(), Preset::Fast, 0, NOW_MS, &mut os_rng).unwrap();
        assert_eq!(pending(&s).len(), 2);
        // Deleting it before it went out cancels its rows; only the deletion is queued.
        let del = Draft {
            kind: Kind::EventDeletion,
            content: String::new(),
            tags: vec![Tag::event(note.id)],
        };
        let del = publish(&mut s, id, del, Preset::Fast, 0, NOW_MS, &mut os_rng).unwrap();
        assert!(
            pending(&s).iter().all(|raw| raw == &del.as_json()),
            "note rows cancelled"
        );

        // A replaced profile is not sent either.
        let profile = |name: &str| Draft {
            kind: Kind::Metadata,
            content: format!(r#"{{"name":"{name}"}}"#),
            tags: vec![],
        };
        let old = publish(
            &mut s,
            id,
            profile("a"),
            Preset::Fast,
            0,
            NOW_MS,
            &mut os_rng,
        )
        .unwrap();
        let new = publish(
            &mut s,
            id,
            profile("b"),
            Preset::Fast,
            0,
            NOW_MS,
            &mut os_rng,
        )
        .unwrap();
        let raws = pending(&s);
        assert!(!raws.contains(&old.as_json()) && raws.contains(&new.as_json()));

        // Removing a relay cancels the identity's own events queued for it, not a DM wrap
        // queued there on Oneshot (the relay may also be a peer's inbox).
        let first = s.relays(id).unwrap()[0].clone();
        s.outbox_add(id, "oneshot", first.id, &note, 0).unwrap();
        assert!(s.relay_remove(id, &first.url).unwrap());
        assert!(
            s.outbox_pending(id, "identity", first.id)
                .unwrap()
                .is_empty()
        );
        assert_eq!(s.outbox_pending(id, "oneshot", first.id).unwrap().len(), 1);
    }
}
