//! Onion URL types, event helpers, validation, PoW, policy. No I/O.
//!
//! Event IDs and signatures are checked with `nostr::Event::verify_id` and
//! `verify_signature` directly (INV-5, INV-10); this crate adds only what the
//! `nostr` crate does not have.

pub mod media;
pub mod onion;
pub mod policy;
pub mod pow;

pub use onion::{OnionBlobUrl, OnionHttpBase, OnionUrl, OnionUrlError, OnionV3Addr};

/// Largest group event (kind 445) or gift wrap (kind 1059) relays accept and clients read:
/// what Marmot `transports/nostr.md` says group and inbox relays SHOULD take, enough for a
/// welcome to a group of about 2,000 members (owner, 2026-11-30).
pub const MAX_BIG_EVENT: usize = 2 * 1024 * 1024;
