//! Onion URL types, event helpers, validation, PoW, policy. No I/O.
//!
//! Event IDs and signatures are checked with `nostr::Event::verify_id` and
//! `verify_signature` directly (INV-5, INV-10); this crate adds only what the
//! `nostr` crate does not have.

pub mod onion;
pub mod policy;
pub mod pow;

pub use onion::{OnionUrl, OnionUrlError, OnionV3Addr};
