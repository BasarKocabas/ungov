//! NIP-13 proof of work (guide P-10, section 9.3 step 9). The hashing is the `nostr` crate's.

use std::num::NonZeroU8;

use nostr::event::{Event, EventId, UnsignedEvent};
use nostr::nips::nip13::{
    MultiThreadPow, Nip13Tag, PowAdapter, SingleThreadPow, get_leading_zero_bits,
};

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

/// Content size up to which a kind's PoW minimum applies in full.
pub const RELIEF_ABOVE: usize = 64 * 1024;

/// The PoW an event with `content_len` bytes of content needs, when its kind needs `base`:
/// `base` up to [`RELIEF_ABOVE`], then one bit less for every fourfold growth (owner,
/// 2026-11-30). Each try hashes the whole event, so with a fixed minimum the work grows with
/// the size for an honest sender (a 500-member welcome, 525 KB, took 209 s at 20 bits); this
/// way it grows with the square root. It prices events, not bytes: a sender who need not keep
/// the content decryptable grinds its last bytes on a saved SHA-256 midstate at any size, so
/// byte limits, not PoW, bound large junk. Relays and clients both use it; the content
/// length is fixed before mining.
pub fn required_bits(base: u8, content_len: usize) -> u8 {
    let (mut bits, mut limit) = (base, RELIEF_ABOVE);
    while content_len > limit && bits > 0 {
        bits -= 1;
        limit = limit.saturating_mul(4);
    }
    bits
}

/// [`meets`] with the kind minimum `base` relaxed for the event's size ([`required_bits`]).
pub fn meets_for_size(event: &Event, base: u8) -> bool {
    meets(event, required_bits(base, event.content.len()))
}

/// Expected hashing (bytes) above which mining uses every core: about half a second on one.
/// Below it one thread is quicker, as the multi-threaded miner polls every 100 ms.
const MULTI_THREAD_ABOVE: u128 = 1 << 30;

/// Adds a `nonce` tag and grinds it until the ID has `bits` leading zero bits.
/// `created_at` is left as it is (P-5). Blocks: about 2^bits hashes of the whole event, on
/// every core when that is long, so call it from a blocking task.
pub fn mine(unsigned: UnsignedEvent, bits: u8) -> UnsignedEvent {
    let Some(bits) = NonZeroU8::new(bits) else {
        return unsigned;
    };
    let work = (1u128 << bits.get()) * unsigned.as_json().len() as u128;
    let mined = if work > MULTI_THREAD_ABOVE {
        MultiThreadPow.compute(unsigned, bits)
    } else {
        SingleThreadPow.compute(unsigned, bits)
    };
    match mined {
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

    #[test]
    fn required_bits_drop_one_per_fourfold_size() {
        let k = 1024;
        for (len, bits) in [
            (0, 20),
            (64 * k, 20),
            (64 * k + 1, 19),
            (256 * k, 19),
            (256 * k + 1, 18),
            (1024 * k, 18),
            (1024 * k + 1, 17),
            (crate::MAX_BIG_EVENT, 17),
        ] {
            assert_eq!(required_bits(20, len), bits, "{len}");
        }
        assert_eq!(required_bits(0, 10 * 1024 * k), 0);
        assert_eq!(required_bits(1, usize::MAX), 0, "never below zero");
    }

    #[test]
    fn a_big_event_needs_less_and_is_mined_on_every_core() {
        let keys = Keys::generate();
        let big = EventBuilder::new(Kind::TextNote, "x".repeat(RELIEF_ABOVE + 1))
            .custom_created_at(Timestamp::from_secs(1_800_000_000))
            .finalize_unsigned(keys.public_key());
        // 2^14 tries of a 64 KiB event: past the multi-thread threshold.
        let event = keys_sign(&keys, mine(big, 14));
        assert!(meets(&event, 14));
        assert!(meets_for_size(&event, 15), "15 relaxed to 14 for its size");
        assert!(!meets_for_size(&event, 16));
    }

    fn keys_sign(keys: &Keys, unsigned: UnsignedEvent) -> Event {
        use nostr::event::SignEvent;
        keys.sign_event(unsigned).unwrap()
    }
}
