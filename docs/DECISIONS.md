# Decisions

## Pinned versions

Pinned in the root `Cargo.toml` (exact `=` versions) and `rust-toolchain.toml`.
"Checked" means the item's phase-0 VERIFY is done. Everything else is the newest
crates.io release on the pin date and must be re-verified (R-4) in the phase that first uses it.

| Crate / tool | Version | Date pinned | Notes |
|---|---|---|---|
| Rust toolchain | 1.100.0 | 2026-11-17 | Newest stable. Edition 2024, resolver 3. |
| `nostr` | 0.45.7 | 2026-11-17 | Checked. Newest stable. Features: `std`, `nip44`, `nip49`, `nip59`; whether key generation also needs `rand` / `os-rng` is decided at first use in phase 1. |
| MDK | not pinned | — | Owner decision 2026-11-17: pin the newest MDK at phase 6. One newest `nostr` for the whole workspace; no older copy and no isolation module for MDK. If they cannot be combined, ask the owner. Guide section 5 updated. |
| `negentropy` | 0.5.3 | 2026-11-17 | VERIFY against NIP-77 in phase 3. |
| `arti-client` | 0.48.0 | 2026-11-17 | Crate version; the guide's "2.6+" is the Arti release number. Mapping and features: VERIFY in phase 2. |
| `tokio` | 1.54.1 | 2026-11-17 | |
| `tokio-tungstenite` | 0.30.0 | 2026-11-17 | `default-features = false`. `connect_async` is disallowed (clippy.toml). |
| `hyper` | 1.12.0 | 2026-11-17 | `default-features = false`; low-level connection API only. |
| `rusqlite` | 0.43.0 | 2026-11-17 | SQLCipher feature name: VERIFY in phase 1. |
| `argon2` / `hkdf` / `sha2` | 0.6.0 / 0.13.0 / 0.11.1 | 2026-11-17 | |
| `chacha20poly1305` | 0.11.0 | 2026-11-17 | Vault key wrapping only. |
| `zeroize` / `secrecy` | 1.9.1 / 0.10.3 | 2026-11-17 | |
| `serde` / `serde_json` / `toml` | 1.0.229 / 1.0.154 / 1.2.1 | 2026-11-17 | |
| `thiserror` / `tracing` | 2.0.21 / 0.1.44 | 2026-11-17 | |
| `clap` | 4.6.7 | 2026-11-17 | |
| `async-trait` | 0.1.92 | 2026-11-17 | For the `Transport` trait (section 8.1). |
| `gpui` | 0.2.2 | 2026-11-17 | VERIFY in phase 5. |
| `proptest` / `criterion` | 1.12.0 / 0.8.2 | 2026-11-17 | |

## Vendored specs

| Spec | Source commit | Date |
|---|---|---|
| NIP-01, 09, 10, 11, 13, 17, 19, 25, 40, 42, 44, 49, 51, 59, 65, 77 (`docs/specs/nips/<n>.md`) | `nostr-protocol/nips` @ `bec0fc89e75645e77a06d145598246efca844457` | 2026-11-17 (commit dated 2026-11-16) |

The NIPs are public domain (upstream README, "License"). Marmot MIPs, NIP-22/56/72/78 and the
media specs are vendored at the start of the phase that needs them.

## VERIFY results

| Item | Result | Evidence (link or doc section) | Date |
|---|---|---|---|
| `nostr` feature names | In 0.45.7: `std` (default), `alloc`, `all-nips`, `nip04`, `nip06`, `nip44`, `nip46`, `nip47`, `nip49`, `nip59` (implies `nip44`), `nip60`, `nip98`, `rand`, `os-rng`, `pow-multi-thread`. We enable `std`, `nip44`, `nip49`, `nip59`. PoW (NIP-13) needs no feature. | `cargo info nostr` | 2026-11-17 |
| `nostr` performs no I/O with the chosen features | No normal dependency of 0.45.7 is an HTTP, socket or async-runtime crate; `reqwest` and `tokio` are dev-dependencies only. Checked from the manifest, not by reading the source; `deny.toml` and the boundary check enforce it from phase 1 on. | crates.io dependency list for `nostr` 0.45.7 | 2026-11-17 |
| Which `nostr` version MDK requires | Moved to phase 6 (owner decision). Finding on 2026-11-17: published `mdk-core` 0.8.0 requires `nostr ^0.44`; MDK git `5e6d652` is 0.18.0-dev, unpublished, renamed crates, on the fork `erskingardner/rust-nostr` @ `e93cc06`. | crates.io; MDK repository `Cargo.toml` | 2026-11-17 |

## Conflicts between guide and specs

| Topic | Guide says | Spec says | Resolution |
|---|---|---|---|

## Dependencies added

| Crate | Why | Opens network? |
|---|---|---|
| `sha3` 0.12.0 | SHA3-256 for the v3 onion address checksum (`ungov-proto`); R-3 forbids writing it ourselves. | No |

Each crate gets its row when first used.

## Measurements

| Phase | Metric | Value | Machine |
|---|---|---|---|

## Questions for the owner

| Date | Question | Answer |
|---|---|---|
| 2026-11-17 | MDK's published release is outdated and pins an old `nostr`; current MDK is git-only. What to do? | Always use the newest version of every dependency. `nostr` moved to 0.45.7; MDK is chosen fresh at phase 6. No older library copies and no isolation of MDK behind a module; an incompatibility is escalated to the owner. Guide sections 5 and Appendix C edited accordingly. |
| 2026-11-17 | Project licence? Crates are `publish = false` with no licence, and `deny.toml` skips the licence check for them. | |
| 2026-11-17 | `Cargo.toml` allows the `unused_workspace_dependencies` cargo lint so that pins can be recorded before first use. Acceptable, or should pins live only in this file until used? | |
