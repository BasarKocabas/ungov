# Decisions

## Pinned versions

Pinned in the root `Cargo.toml` (exact `=` versions) and `rust-toolchain.toml`.
"Checked" means the item's phase-0 VERIFY is done. Everything else is the newest
crates.io release on the pin date and must be re-verified (R-4) in the phase that first uses it.

| Crate / tool | Version | Date pinned | Notes |
|---|---|---|---|
| Rust toolchain | 1.100.0 | 2026-11-17 | Newest stable. Edition 2024, resolver 3. |
| `nostr` | 0.44.8 | 2026-11-17 | Checked. **Not** the newest (0.45.7): `mdk-core` 0.8.0 requires `^0.44` and the workspace must share one `nostr` version. Features: `std`, `nip44`, `nip49`, `nip59`. |
| `mdk-core` | 0.8.0 | 2026-11-17 | Newest on crates.io (published 2026-05-04). See "Questions for the owner". Full VERIFY in phase 6. |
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
| `nostr` feature names | In 0.44.8: `std` (default), `alloc`, `all-nips`, `nip03`, `nip04`, `nip06`, `nip44`, `nip46`, `nip47`, `nip49`, `nip57`, `nip59` (implies `nip44`), `nip60`, `nip96`, `nip98`, `pow-multi-thread`. We enable `std`, `nip44`, `nip49`, `nip59`. PoW (NIP-13) needs no feature. | `cargo info nostr@0.44` | 2026-11-17 |
| `nostr` performs no I/O with the chosen features | No normal dependency of 0.44.8 is an HTTP, socket or async-runtime crate; `reqwest` and `tokio` are dev-dependencies only. With our features the optional crates pulled in are `base64`, `chacha20`, `chacha20poly1305`, `scrypt`, `unicode-normalization`, `zeroize`, `url`. Checked from the manifest, not by reading the source; `deny.toml` and the boundary check enforce it from phase 1 on. | crates.io dependency list for `nostr` 0.44.8 | 2026-11-17 |
| Which `nostr` version MDK requires | `mdk-core` 0.8.0 (newest published) requires `nostr ^0.44` with `nip44`, `std`. Workspace pinned to 0.44.8. | crates.io dependency list for `mdk-core` 0.8.0 | 2026-11-17 |

## Conflicts between guide and specs

| Topic | Guide says | Spec says | Resolution |
|---|---|---|---|

## Dependencies added

| Crate | Why | Opens network? |
|---|---|---|

None are compiled in yet: phase 0 crates are empty. Each crate gets its row when first used.

## Measurements

| Phase | Metric | Value | Machine |
|---|---|---|---|

## Questions for the owner

| Date | Question | Answer |
|---|---|---|
| 2026-11-17 | **MDK has moved away from what the guide assumes.** The MDK repository (`marmot-protocol/mdk` @ `5e6d652`, 2026-11-16) no longer contains `mdk-core`: it is a 0.18.0-dev workspace of differently named crates (`cgka-engine`, `storage-sqlite`, `transport-nostr`, …) marked `publish = false`, built against a git fork of rust-nostr (`erskingardner/rust-nostr` @ `e93cc06`), not a crates.io release. The only crates.io MDK is `mdk-core` 0.8.0 from 2026-05-04, on `nostr` 0.44. Options for phase 6: (a) stay on published `mdk-core` 0.8.0 (stale by six months, keeps us on `nostr` 0.44); (b) depend on MDK by git revision and move the whole workspace to its `nostr` fork; (c) wait for a new published release. Phases 1–5 are unaffected except that they use `nostr` 0.44.8 instead of 0.45.7. | |
| 2026-11-17 | Project licence? Crates are `publish = false` with no licence, and `deny.toml` skips the licence check for them. | |
| 2026-11-17 | `Cargo.toml` allows the `unused_workspace_dependencies` cargo lint so that pins can be recorded before first use. Acceptable, or should pins live only in this file until used? | |
