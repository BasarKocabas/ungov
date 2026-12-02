//! Kind allowlist (guide P-9, section 6.2) and privacy presets (section 6.4, P-5, P-6).

use std::ops::RangeInclusive;
use std::time::Duration;

/// Kinds that clients store and forward and relays accept by default.
/// Every number was checked against the vendored specs (docs/DECISIONS.md).
pub const ALLOWED_KINDS: &[u16] = &[
    0,     // profile metadata
    1,     // text note or reply
    5,     // deletion request
    7,     // reaction
    20,    // picture post (NIP-68)
    445,   // MLS group event
    1059,  // gift wrap
    1111,  // comment
    1984,  // report
    4550,  // community post approval
    10000, // mute list
    10002, // relay list
    10050, // DM inbox relay list
    10063, // Blossom media server list (NIP-B7 / BUD-03)
    30000, // follow-set backup
    30443, // MLS key package
    34550, // community definition
];

/// Kinds that only ever travel encrypted inside another event. A relay rejects
/// them even if its operator's allowlist names them (section 9.3 step 3).
pub const NEVER_BARE_KINDS: &[u16] = &[
    13,  // seal
    14,  // chat message
    15,  // file message
    444, // MLS welcome
];

pub fn kind_allowed(kind: u16) -> bool {
    ALLOWED_KINDS.contains(&kind)
}

/// User-facing privacy preset. Delays are drawn uniformly per event per target relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Preset {
    Fast,
    #[default]
    Balanced,
    Paranoid,
}

impl Preset {
    /// Outbox delay for events signed by an identity.
    pub fn public_delay(self) -> RangeInclusive<Duration> {
        let (lo, hi) = match self {
            Self::Fast => (0, 2_000),
            Self::Balanced => (2_000, 20_000),
            Self::Paranoid => (30_000, 300_000),
        };
        Duration::from_millis(lo)..=Duration::from_millis(hi)
    }

    /// Outbox delay for gift wraps and group events.
    pub fn private_delay(self) -> RangeInclusive<Duration> {
        let (lo, hi) = match self {
            Self::Fast => (0, 500),
            Self::Balanced => (0, 3_000),
            Self::Paranoid => (5_000, 60_000),
        };
        Duration::from_millis(lo)..=Duration::from_millis(hi)
    }

    /// `created_at` on identity-signed events is rounded down to a multiple of this (seconds).
    pub fn created_at_granularity(self) -> u64 {
        match self {
            Self::Fast | Self::Balanced => 60,
            Self::Paranoid => 300,
        }
    }

    /// `created_at` for an identity-signed event made at `now` (UNIX seconds).
    pub fn round_created_at(self, now: u64) -> u64 {
        now - now % self.created_at_granularity()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_and_never_bare_do_not_overlap() {
        assert!(NEVER_BARE_KINDS.iter().all(|k| !kind_allowed(*k)));
        assert!(kind_allowed(1) && kind_allowed(20) && kind_allowed(1059) && kind_allowed(10063));
        // old leaky DMs, public follow lists, zaps, relay auth, Blossom auth (never stored)
        assert!([4, 3, 9735, 22242, 24242].iter().all(|k| !kind_allowed(*k)));
    }

    #[test]
    fn rounding_follows_the_preset_table() {
        // 1_800_000_000 is a multiple of both 60 and 300.
        let t = 1_800_000_000;
        assert_eq!(Preset::default(), Preset::Balanced);
        assert_eq!(Preset::Balanced.round_created_at(t + 59), t);
        assert_eq!(Preset::Fast.round_created_at(t + 60), t + 60);
        assert_eq!(Preset::Paranoid.round_created_at(t + 299), t);
        assert_eq!(Preset::Paranoid.round_created_at(t + 300), t + 300);
    }

    #[test]
    fn delays_follow_the_preset_table() {
        let secs = |r: RangeInclusive<Duration>| (r.start().as_secs_f32(), r.end().as_secs_f32());
        assert_eq!(secs(Preset::Fast.public_delay()), (0.0, 2.0));
        assert_eq!(secs(Preset::Balanced.public_delay()), (2.0, 20.0));
        assert_eq!(secs(Preset::Paranoid.public_delay()), (30.0, 300.0));
        assert_eq!(secs(Preset::Fast.private_delay()), (0.0, 0.5));
        assert_eq!(secs(Preset::Balanced.private_delay()), (0.0, 3.0));
        assert_eq!(secs(Preset::Paranoid.private_delay()), (5.0, 60.0));
    }
}
