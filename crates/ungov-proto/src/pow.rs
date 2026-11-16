//! NIP-13 proof of work (guide P-10, section 9.3 step 9). The hashing is the `nostr` crate's.

use std::num::NonZeroU8;

use nostr::event::{Event, EventId, UnsignedEvent};
use nostr::nips::nip13::{Nip13Tag, PowAdapter, SingleThreadPow, get_leading_zero_bits};

/// Leading zero bits of the event ID.
pub fn difficulty(id: &EventId) -> u8 {
    get_leading_zero_bits(id.as_bytes())
}

/// The target difficulty the event commits to in its `nonce` tag, if any.
pub fn committed_target(event: &Event) -> Option<u8> {
    event
        .tags
        .iter()
        .find_map(|tag| match Nip13Tag::parse(tag.as_slice()) {
            Ok(Nip13Tag::Nonce { difficulty, .. }) => Some(difficulty),
            Err(_) => None,
        })
}

/// True if the ID has at least `min_bits` of work and, when the event commits to a
/// target, that target is at least `min_bits` too (so a lucky low-target ID does not pass).
pub fn meets(event: &Event, min_bits: u8) -> bool {
    difficulty(&event.id) >= min_bits && committed_target(event).is_none_or(|t| t >= min_bits)
}

/// Adds a `nonce` tag and grinds it until the ID has `bits` leading zero bits.
/// `created_at` is left as it is (P-5). Blocks: about 2^bits hashes on one thread, so
/// call it from a blocking task.
pub fn mine(unsigned: UnsignedEvent, bits: u8) -> UnsignedEvent {
    let Some(bits) = NonZeroU8::new(bits) else {
        return unsigned;
    };
    match SingleThreadPow.compute(unsigned, bits) {
        Ok(mined) => mined,
        Err(never) => match never {},
    }
}

#[cfg(test)]
mod tests {
    use nostr::event::{EventBuilder, FinalizeEvent, FinalizeUnsignedEvent, Kind};
    use nostr::key::Keys;
    use nostr::types::Timestamp;

    use super::*;

    fn note(keys: &Keys) -> UnsignedEvent {
        EventBuilder::new(Kind::TextNote, "hello")
            .custom_created_at(Timestamp::from_secs(1_800_000_000))
            .finalize_unsigned(keys.public_key())
    }

    #[test]
    fn mined_event_meets_target_and_keeps_timestamp() {
        let keys = Keys::generate();
        let event = keys_sign(&keys, mine(note(&keys), 12));
        assert!(event.verify().is_ok());
        assert!(difficulty(&event.id) >= 12);
        assert_eq!(committed_target(&event), Some(12));
        assert!(meets(&event, 12));
        assert!(meets(&event, 1));
        assert_eq!(event.created_at.as_secs(), 1_800_000_000);
    }

    #[test]
    fn committed_target_below_minimum_fails_even_with_enough_bits() {
        let keys = Keys::generate();
        let event = keys_sign(&keys, mine(note(&keys), 8));
        // Whatever the ID happened to reach, it committed to 8.
        assert!(!meets(&event, 9));
    }

    #[test]
    fn zero_bits_adds_nothing_and_unmined_event_has_no_commitment() {
        let keys = Keys::generate();
        let event = EventBuilder::new(Kind::TextNote, "hi")
            .finalize(&keys)
            .unwrap();
        assert_eq!(committed_target(&event), None);
        assert!(meets(&event, 0));
        assert!(mine(note(&keys), 0).tags.is_empty());
        // 40 bits by luck is a one-in-a-trillion event
        assert!(!meets(&event, 40));
    }

    fn keys_sign(keys: &Keys, unsigned: UnsignedEvent) -> Event {
        use nostr::event::SignEvent;
        keys.sign_event(unsigned).unwrap()
    }
}
