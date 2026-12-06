//! Relay settings (guide 9.6, Appendix A). Every field has the guide's default.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use ungov_proto::policy::ALLOWED_KINDS;
use ungov_proto::{MAX_BIG_EVENT, OnionV3Addr};

/// Kind 1059 (NIP-59 gift wrap).
const GIFT_WRAP: u16 = 1059;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub listen: Listen,
    pub storage: Storage,
    pub info: Info,
    pub limits: Limits,
    pub pow: Pow,
    pub rate: Rate,
    pub retention: Retention,
    pub policy: Policy,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Listen {
    pub unix_socket: PathBuf,
    pub admin_socket: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Storage {
    pub path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Info {
    pub name: String,
    pub description: String,
    /// This relay's own onion address (`<56 chars>.onion`), which a NIP-42 `relay` tag must
    /// name. Unset: every `AUTH` is refused, so nobody can read gift wraps here (guide 9.5).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub onion: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub max_message_bytes: usize,
    pub max_event_bytes: usize,
    pub max_event_tags: usize,
    pub max_subscriptions: usize,
    /// Values (IDs, authors, kinds, tag values) in one connection's open subscriptions, all
    /// filters together: bounds the memory and live-index entries a connection can make.
    pub max_live_values: usize,
    pub max_filters: usize,
    pub max_subid_length: usize,
    pub default_limit: usize,
    pub max_limit: usize,
    pub created_at_future_secs: u64,
    pub max_connections: usize,
    pub idle_timeout_secs: u64,
    /// How long a send waits for a client that does not read before closing it (and how long
    /// a closing connection may take to flush).
    pub send_wait_secs: u64,
    /// NIP-77: most events one negentropy session may cover.
    pub max_negentropy_records: usize,
    /// NIP-77: open sessions per connection (separate from `max_subscriptions`).
    pub max_negentropy_sessions: usize,
    /// NIP-77: items held by all sessions of the relay together (about 40 bytes each).
    pub max_negentropy_items_total: usize,
    /// Per-kind overrides. Keys are kind numbers.
    pub kind: BTreeMap<u16, KindLimits>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct KindLimits {
    pub max_event_bytes: Option<usize>,
    pub max_content_bytes: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Pow {
    pub default_min_bits: u8,
    pub kind: BTreeMap<u16, u8>,
    pub adaptive: AdaptivePow,
}

/// Raising the minimum PoW under load (guide 9.6; phase 9 task 3). Load is counted as the
/// events of adapting kinds that pass the signature check (so past PoW and the rate limits)
/// in one window: junk below the minimum or with a forged ID does not keep the minimum up. Kinds with a minimum of 0 (445) and kind 1059 never adapt (owner, 2026-12-06).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AdaptivePow {
    pub enabled: bool,
    pub window_secs: u64,
    /// More events than this in one window raise the minimum by one bit.
    pub raise_above: u64,
    /// Fewer than this for `cooldown_windows` windows in a row lower it by one bit.
    pub lower_below: u64,
    pub cooldown_windows: u32,
    /// The raised minimum never passes this (owner, 2026-12-06: the client re-mines up to 24).
    pub max_bits: u8,
}

impl Default for AdaptivePow {
    fn default() -> Self {
        Self {
            enabled: true,
            window_secs: 60,
            raise_above: 600,
            lower_below: 150,
            cooldown_windows: 3,
            max_bits: 24,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Rate {
    pub events_per_minute_per_connection: u32,
    pub events_burst: u32,
    pub reqs_per_minute_per_connection: u32,
    pub events_per_hour_per_key: u32,
    /// Bytes of large-kind events (kinds whose own `max_event_bytes` is above the default:
    /// group events, gift wraps, key packages) one connection may send per minute. PoW
    /// prices events, not bytes, so this bounds large junk (owner, 2026-11-30).
    pub large_bytes_per_minute_per_connection: u64,
    /// Bytes of large-kind events the whole relay stores per hour: a ceiling on disk growth
    /// whoever sends them. Under attack, real ones are refused too until it refills.
    pub large_bytes_per_hour: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Retention {
    /// 0 keeps events forever.
    pub default_days: u64,
    pub kind: BTreeMap<u16, u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub allowed_kinds: Vec<u16>,
    /// Refuse filters with no `ids`, `authors`, `kinds` or tag constraint.
    pub reject_unscoped_filters: bool,
}

impl Default for Listen {
    fn default() -> Self {
        Self {
            unix_socket: "/run/ungov-relay/relay.sock".into(),
            admin_socket: "/run/ungov-relay-admin/admin.sock".into(),
        }
    }
}

impl Default for Storage {
    fn default() -> Self {
        Self {
            path: "/var/lib/ungov-relay/relay.db".into(),
        }
    }
}

impl Default for Info {
    fn default() -> Self {
        Self {
            name: "ungov relay".into(),
            description: String::new(),
            onion: None,
        }
    }
}

impl Default for Limits {
    fn default() -> Self {
        let sized = |n| KindLimits {
            max_event_bytes: Some(n),
            max_content_bytes: None,
        };
        let content = |n| KindLimits {
            max_event_bytes: None,
            max_content_bytes: Some(n),
        };
        Self {
            // The largest event plus its `["EVENT",…]` frame.
            max_message_bytes: MAX_BIG_EVENT + 1024,
            max_event_bytes: 65_536,
            max_event_tags: 2000,
            max_subscriptions: 20,
            max_live_values: 10_000,
            max_filters: 10,
            // NIP-01: subscription IDs are at most 64 characters.
            max_subid_length: 64,
            default_limit: 100,
            max_limit: 500,
            created_at_future_secs: 900,
            max_connections: 2000,
            idle_timeout_secs: 600,
            send_wait_secs: 60,
            max_negentropy_records: 100_000,
            max_negentropy_sessions: 2,
            max_negentropy_items_total: 2_000_000,
            kind: BTreeMap::from([
                (0, content(8192)),
                (1, content(16_384)),
                (7, content(1024)),
                // Group events and gift wraps (welcomes grow with the group): Marmot's 2 MiB.
                (445, sized(MAX_BIG_EVENT)),
                (1059, sized(MAX_BIG_EVENT)),
                (1111, content(16_384)),
                (30443, sized(262_144)),
            ]),
        }
    }
}

impl Default for Pow {
    fn default() -> Self {
        Self {
            default_min_bits: 16,
            // Kind 445 cannot carry a nonce tag (Marmot `transports/nostr.md`), so it cannot
            // be mined; rate limits bound it instead (owner, 2026-11-28).
            kind: BTreeMap::from([(445, 0), (1059, 20)]),
            adaptive: AdaptivePow::default(),
        }
    }
}

impl Default for Rate {
    fn default() -> Self {
        Self {
            events_per_minute_per_connection: 30,
            events_burst: 10,
            reqs_per_minute_per_connection: 60,
            events_per_hour_per_key: 120,
            // Four full-size welcomes a minute; a 500-member group's invite of 20 is 10 MB.
            large_bytes_per_minute_per_connection: 8 * 1024 * 1024,
            large_bytes_per_hour: 1024 * 1024 * 1024,
        }
    }
}

impl Default for Retention {
    fn default() -> Self {
        Self {
            default_days: 0,
            kind: BTreeMap::from([(445, 90), (1059, 90)]),
        }
    }
}

impl Default for Policy {
    fn default() -> Self {
        // Off unless the operator enables it (guide 9.4).
        Self {
            allowed_kinds: ALLOWED_KINDS.to_vec(),
            reject_unscoped_filters: false,
        }
    }
}

impl Info {
    /// The configured onion address, if it is set and valid.
    pub fn onion_addr(&self) -> Option<OnionV3Addr> {
        self.onion.as_deref()?.parse().ok()
    }
}

impl Config {
    pub fn max_event_bytes(&self, kind: u16) -> usize {
        self.limits
            .kind
            .get(&kind)
            .and_then(|k| k.max_event_bytes)
            .unwrap_or(self.limits.max_event_bytes)
    }

    pub fn max_content_bytes(&self, kind: u16) -> Option<usize> {
        self.limits
            .kind
            .get(&kind)
            .and_then(|k| k.max_content_bytes)
    }

    /// A kind allowed past the default event size: its bytes count against the large-kind
    /// byte limits (`rate.large_bytes_*`).
    pub fn is_large(&self, kind: u16) -> bool {
        self.max_event_bytes(kind) > self.limits.max_event_bytes
    }

    pub fn min_pow(&self, kind: u16) -> u8 {
        self.pow
            .kind
            .get(&kind)
            .copied()
            .unwrap_or(self.pow.default_min_bits)
    }

    /// Whether `kind`'s minimum rises under load: adaptation is on, the kind has a minimum,
    /// and it is not a gift wrap (wraps are not re-mined by clients, owner 2026-12-06).
    pub fn pow_adapts(&self, kind: u16) -> bool {
        self.pow.adaptive.enabled && kind != GIFT_WRAP && self.min_pow(kind) > 0
    }

    /// `kind`'s minimum with `extra` bits of load added, at most `pow.adaptive.max_bits` (and
    /// never below the configured minimum).
    pub fn min_pow_under_load(&self, kind: u16, extra: u8) -> u8 {
        let base = self.min_pow(kind);
        if !self.pow_adapts(kind) {
            return base;
        }
        base.max(base.saturating_add(extra).min(self.pow.adaptive.max_bits))
    }

    /// The default minimum with `extra` bits of load, as NIP-11 advertises it.
    pub fn default_min_pow_under_load(&self, extra: u8) -> u8 {
        let base = self.pow.default_min_bits;
        if !self.pow.adaptive.enabled || base == 0 {
            return base;
        }
        base.max(base.saturating_add(extra).min(self.pow.adaptive.max_bits))
    }

    /// The most extra bits that still raise some adapting kind: past it, more load changes
    /// nothing, and a higher count would only delay the way back down.
    pub fn pow_headroom(&self) -> u8 {
        let lowest = std::iter::once(self.pow.default_min_bits)
            .chain(
                self.pow
                    .kind
                    .iter()
                    .filter(|(k, _)| **k != GIFT_WRAP)
                    .map(|(_, b)| *b),
            )
            .filter(|b| *b > 0)
            .min();
        lowest.map_or(0, |b| self.pow.adaptive.max_bits.saturating_sub(b))
    }

    /// `(kind, max_age_secs)` for [`crate::store::purge`].
    pub fn retention_secs(&self) -> (u64, Vec<(u16, u64)>) {
        const DAY: u64 = 86_400;
        let kinds = self
            .retention
            .kind
            .iter()
            .map(|(&k, &d)| (k, d * DAY))
            .collect();
        (self.retention.default_days * DAY, kinds)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guide_example_parses_and_matches_defaults() {
        let cfg: Config = toml::from_str(include_str!("../relay.example.toml")).unwrap();
        assert_eq!(cfg.max_event_bytes(1059), MAX_BIG_EVENT);
        assert_eq!(cfg.max_event_bytes(445), MAX_BIG_EVENT);
        assert_eq!(cfg.max_event_bytes(30443), 262_144);
        assert_eq!(cfg.max_event_bytes(1), 65_536);
        assert_eq!(cfg.min_pow(1059), 20);
        assert_eq!(cfg.min_pow(445), 0);
        assert_eq!(cfg.min_pow(1), 16);
        assert_eq!(cfg.pow.adaptive, AdaptivePow::default());
        assert_eq!(cfg.retention.kind[&445], 90);
        assert!(cfg.policy.reject_unscoped_filters);
        // Apart from the fields the example sets differently, it is the default.
        let mut want = Config::default();
        want.info.name = "example relay".into();
        want.policy.reject_unscoped_filters = true;
        assert_eq!(cfg.listen, want.listen);
        assert_eq!(cfg.storage, want.storage);
        assert_eq!(cfg.limits.max_message_bytes, want.limits.max_message_bytes);
        assert_eq!(cfg.pow, want.pow);
        assert_eq!(cfg.rate, want.rate);
        assert_eq!(cfg.retention, want.retention);
        assert_eq!(cfg.policy, want.policy);
    }

    #[test]
    fn unknown_keys_are_rejected() {
        assert!(toml::from_str::<Config>("[limits]\nmax_mesage_bytes = 1").is_err());
    }
}
