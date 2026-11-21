# Decisions

## Pinned versions

Pinned in the root `Cargo.toml` (exact `=` versions) and `rust-toolchain.toml`.
"Checked" means the item's phase-0 VERIFY is done. Everything else is the newest
crates.io release on the pin date and must be re-verified (R-4) in the phase that first uses it.

| Crate / tool | Version | Date pinned | Notes |
|---|---|---|---|
| Rust toolchain | 1.100.0 | 2026-11-21 | Newest stable (re-checked phase 3). Edition 2024, resolver 3. |
| `nostr` | 0.45.7 | 2026-11-17 | Checked. Newest stable. Features: `std`, `os-rng`, `nip44`, `nip49`, `nip59`. |
| MDK | not pinned | — | Owner decision 2026-11-17: pin the newest MDK at phase 6. One newest `nostr` for the whole workspace; no older copy and no isolation module for MDK. If they cannot be combined, ask the owner. Guide section 5 updated. |
| `negentropy` | 0.5.3 | 2026-11-17 | VERIFY against NIP-77 in phase 3. |
| `arti-client` | 0.48.0 | 2026-11-17 | Crate version; the guide's "2.6+" is the Arti release number. Features and isolation: see VERIFY results. |
| `tor-rtcompat` | 0.48.0 | 2026-11-20 | Same release as `arti-client`; only to name `PreferredRuntime`, which `arti-client` does not re-export. |
| `getrandom` | 0.4.3 | 2026-11-20 | Newest; `default-features = false`. |
| `tokio` | 1.54.1 | 2026-11-17 | |
| `tokio-tungstenite` | 0.30.0 | 2026-11-17 | `default-features = false`. `connect_async` is disallowed (clippy.toml). |
| `hyper` | 1.12.0 | 2026-11-17 | `default-features = false`; low-level connection API only. |
| `rusqlite` | 0.40.2 | 2026-11-21 | **Held back** from 0.43.0: arti-client 0.48 (tor-dirmgr) needs `<0.41` (re-checked phase 3: still `>=0.36, <0.41`; arti-client 0.48.0 is the newest) and both link `sqlite3` (owner decision, see Deviations). Workspace pin has `default-features = false`; the relay enables `bundled`, `cache`. |
| `httparse` | 1.10.1 | 2026-11-18 | Already in the tree through `tungstenite`'s `handshake` feature. |
| `tempfile` | 3.27.0 | 2026-11-18 | Tests only. |
| `tracing-subscriber` | 0.3.23 | 2026-11-18 | `default-features = false`; `fmt`, `std` in `ungov-relayd`. |
| `futures-util` | 0.3.34 | 2026-11-18 | Already in the tree through `tokio-tungstenite`. Features `sink`, `std`. |
| `argon2` / `hkdf` / `sha2` | 0.6.0 / 0.13.0 / 0.11.1 | 2026-11-17 | Vault KDF and sub-keys (`ungov-core`). Dev profile builds argon2, blake2, scrypt, salsa20 at `opt-level = 3` so tests at the floor parameters stay fast. |
| `chacha20poly1305` | 0.11.0 | 2026-11-17 | Vault key wrapping only. |
| `zeroize` / `secrecy` | 1.9.2 / 0.10.3 | 2026-11-20 | Phase 2 refresh: zeroize 1.9.1 → 1.9.2 |
| `serde` / `serde_json` / `toml` | 1.0.229 / 1.0.154 / 1.2.2 | 2026-11-21 | Phase 3 refresh: toml 1.2.1 → 1.2.2 |
| `thiserror` / `tracing` | 2.0.21 / 0.1.44 | 2026-11-17 | |
| `rustix` | 1.1.6 | 2026-11-21 | Newest; already in the tree via Arti and `tempfile`. `default-features = false`, `std`; `process` in `ungov-cored`, `termios` in `ungov-cli`. |
| `clap` | 4.6.9 | 2026-11-21 | Phase 3 refresh: 4.6.8 → 4.6.9 |
| `async-trait` | 0.1.92 | 2026-11-17 | For the `Transport` trait (section 8.1). |
| `gpui` | 0.2.2 | 2026-11-17 | VERIFY in phase 5. |
| `proptest` / `criterion` | 1.12.0 / 0.8.2 | 2026-11-17 | `criterion` with `default-features = false` + `cargo_bench_support` (no rayon/plotters). |
| `libfuzzer-sys` | 0.4.13 | 2026-11-18 | Only in `fuzz/` (not a workspace member). |
| Nightly toolchain | `nightly` (minimal profile) | 2026-11-18 | Only for `cargo fuzz` (sanitizer flags need nightly). The project itself stays on 1.100.0. |
| `cargo-fuzz` | 0.13.2 | 2026-11-18 | Installed with `cargo install --locked`. |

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
| `nostr` `os-rng` feature | Required: `Keys::generate` and `impl SignEvent for Keys` exist only with `std` + `os-rng` (it pulls in `rand` with the OS random source). Enabled. | `nostr-0.45.7/src/key/mod.rs` | 2026-11-17 |
| `nostr` 0.45 API used by `ungov-proto` | Events are built with `EventBuilder` and finished through the `FinalizeEvent` / `FinalizeUnsignedEvent` / `SignEvent` traits; PoW is `PowAdapter` (`SingleThreadPow`), which appends a `nonce` tag and does not touch `created_at`. `Event` deserialisation ignores unknown JSON fields, so the relay must check the exact event shape itself (section 9.3 step 2). | `nostr-0.45.7/src/event/`, `src/nips/nip13/` | 2026-11-17 |
| Kind numbers in section 6.2 (phase 1 item) | Confirmed in the vendored NIPs: 0, 1, 5, 7 (NIP-01/09/25), 13, 1059 (NIP-59), 14, 15, 10050 (NIP-17), 10000, 30000 (NIP-51), 10002 (NIP-65), 22242 (NIP-42). Confirmed in `nostr-protocol/nips@bec0fc8` but not yet vendored (phase 7): 1111 (NIP-22), 1984 (NIP-56), 4550, 34550 (NIP-72). Confirmed in `marmot-protocol/marmot@2c9ba81` (2026-11-15): 444, 445, 30443. **Not confirmed: 443 and 10051** — see conflicts table. Picture/media kinds 20 and 10063 are left for phase 8. | spec texts | 2026-11-17 |
| Arti stops when the `TorClient` is dropped (phase 3) | **No.** Arti 0.48 has no shutdown call, and dropping the client left both guard TCP connections open (`ss`, still open 45 s after `vault.lock`). Fix: `ArtiTransport` runs Arti on a runtime of its own, connects inside it, and shuts it down on drop. Re-run 2026-11-21 against the live Tor network: 0 daemon TCP sockets while locked, 2 while unlocked and ready, 0 two seconds after `vault.lock`; a connect to an unreachable onion relay fails cleanly. Side effect: after a quick lock→unlock, the new client may run read-only on Tor state for up to a minute until the old client's state-file lock is released (Arti log "We now own the lock"). | Manual run in a scratch dir with `ungov-cored` + `ungov-cli`; arti 0.48.0 sources | 2026-11-21 |

| `rusqlite` SQLCipher feature (phase 1 item) | 0.43.0 features: `bundled-sqlcipher` (builds SQLCipher 4.20.0 / SQLite 3.54.1 from source, links system OpenSSL), `bundled-sqlcipher-vendored-openssl`, `sqlcipher` (links a system libsqlcipher). Build on Fedora 44 fails without `openssl-devel` (`openssl/crypto.h: No such file`); section 15 already lists that package. With `openssl-devel` installed (2026-11-18) a test program builds and reports `cipher_version` 4.20.0 community, SQLite 3.54.1. Use `bundled-sqlcipher` in phase 3 (client vault); the relay uses plain `bundled`. Re-checked on 0.40.2 (2026-11-20): builds, `cipher_version` 4.14.0 community, SQLite 3.51.3. | `rusqlite-0.43.0/Cargo.toml`, `0.40.2`; test builds | 2026-11-20 |
| `negentropy` protocol version vs NIP-77 (phase 3) | `negentropy` 0.5.3 implements Negentropy Protocol V1: `PROTOCOL_VERSION = 0x61`, the version byte in the vendored NIP-77 appendix; it rejects other versions with `UnsupportedProtocolVersion`. Range encoding (bound, mode 0/1/2, fingerprint = SHA-256 of the sum of IDs plus varint count, first 16 bytes) matches the appendix. Interop tested: relay conformance tests reconcile against the crate's client side. | `negentropy-0.5.3/src/constants.rs`, `lib.rs`; `docs/specs/nips/77.md`; `ungov-relay` tests `negentropy_*` | 2026-11-21 |
| `nostr` filter semantics | `Filter::match_event`: empty `ids`/`authors`/`kinds` set = no constraint; empty tag-value set = match nothing; tags AND across letters, OR within. Unknown filter keys are ignored. The relay's SQL path mirrors this (property test). `Event::is_expired_at` treats `expiration == now` as not expired; the relay treats it as expired (NIP-40: "at which the message SHOULD be considered expired"). | `nostr-0.45.7/src/filter/mod.rs`, `src/event/mod.rs` | 2026-11-18 |
| `arti-client` feature names (phase 2) | 0.48.0: `onion-service-client`, `vanguards`, `bridge-client`, `pt-client` (implies `bridge-client`), runtime `tokio`, TLS `native-tls`, `compression`, `static-sqlite` (bundled SQLite for tor-dirmgr). Used with `default-features = false`; no `experimental*`, no `keymgr`, no `onion-service-service`. | `arti-client-0.48.0/Cargo.toml` | 2026-11-20 |
| Arti honours stream isolation for onion-service circuits (phase 2) | Yes. `connect_with_prefs` passes `self.isolation(prefs)` (per-client token joined with the prefs token) to `HsClientConnector::get_or_launch_tunnel`. tor-hsclient keys its state by (HsId, client secret keys, isolation) and reuses a record only when `Isolation::join` succeeds; `IsolationToken::join_same_type` is `None` for unequal tokens. The descriptor cache lives in that per-isolation record. HSDir, intro and rendezvous circuits come from a shared `HsCircPool`, but each pooled stem is removed from the pool and owned by one caller (`take_one_where`), so none is shared between isolations. Residual, as in C tor: guards are shared. A doc comment in tor-hsclient `state.rs` mentions `launch_specific_isolated`, which no longer exists; stale, no effect. | arti-client 0.48.0 `src/client.rs`; docs.rs source of tor-hsclient 0.48.0 (`isol_map.rs`, `state.rs`, `connect.rs`), tor-circmgr 0.48.0 (`hspool/pool.rs`, `isolation.rs`) | 2026-11-20 |
| Arti vanguards (phase 2) | Built with the `vanguards` feature; the client default mode is `Lite` (tor-guardmgr 0.48.0 `VanguardParams` default). | docs.rs tor-guardmgr 0.48.0 `vanguards/config.rs` | 2026-11-20 |
| Per-isolation teardown in Arti (phase 2) | No API in arti-client / tor-hsclient 0.48 closes one isolation's circuits. Idle onion-service tunnels close after 10 min (`RETAIN_CIRCUIT_AFTER_LAST_USE`); cached descriptor data is dropped 48 h after last use. `ArtiTransport::retire` therefore rotates the key's token (see Deviations). | docs.rs tor-hsclient 0.48.0 `state.rs` | 2026-11-20 |
| Arti bridges and pluggable transports (phase 2) | Bridge lines parse into `BridgeConfigBuilder` (`builder.bridges().bridges().push(line.parse()?)`); transports via `config::pt::TransportConfigBuilder` (`protocols`, `path`). Bridges are used when listed (`enabled` defaults to auto). Tested: a malformed bridge line is refused at start. | `arti-client-0.48.0/src/config.rs` doc example; `ungov-transport` unit test | 2026-11-20 |
| Fedora package for the bridge transport binary (phase 2) | Package `obfs4` (0.0.14, in Fedora 43/44/45), binary `/usr/bin/obfs4proxy`; there is no `lyrebird` package. | packages.fedoraproject.org; `dnf repoquery -l obfs4` | 2026-11-20 |
| Arti onion-service hosting status (phase 2) | No definitive statement found. tor-hsservice 0.48 docs call the crate low-level; the Arti 2.8.0 release post (2026-11-03) urges onion-service operators to upgrade for low-severity security fixes; gitlab.torproject.org (where `doc/OnionService.md` lives) refuses automated fetches. Relays keep using the tor daemon (guide 8.4); switching needs owner approval. | docs.rs tor-hsservice 0.48.0; blog.torproject.org/arti_2_8_0_released | 2026-11-20 |
| Fedora tor and the 8.4 `torrc` options (phase 2) | Installed `tor` 0.4.9.15-1.fc44 (repo has 0.4.9.16). Every option in `deploy/tor/ungov-relay.conf` is in `man tor` and the fragment passes `tor --verify-config`; `tor --list-modules` reports `pow: yes`. The Fedora unit runs tor as `toranon`, reads `/etc/tor/torrc.d/*.conf`, and tor drops supplementary groups when switching user (`/usr/bin/tor` imports `setgroups`, not `initgroups`). | `man tor`; `tor --list-modules`; `nm -D /usr/bin/tor`; `systemctl cat tor` | 2026-11-20 |
| SELinux: tor reaching the relay socket (phase 2) | Enforcing, selinux-policy-targeted 44.11. Two denials, observed one at a time: `tor_t` write on `sock_file` labelled `var_run_t`, then `tor_t` `connectto` `unconfined_service_t` (`ungov-relayd`). Granting either generically would let tor reach other services, including abstract sockets of any unconfined service (found by the invariant review). Local module `deploy/selinux/ungov_relay` 2.1 (refpolicy macros, needs `selinux-policy-devel`): the relay runs in its own domain `ungov_relayd_t` (still unconfined inside until phase 9), `/run/ungov-relay` has type `ungov_relay_sock_t`, and tor may only search that directory, write that socket and connect to `ungov_relayd_t`. The unit's `NoNewPrivileges=yes` needs `init_nnp_daemon_domain` (without it the transition is refused, the relay stays in `init_t`, and SQLite fails with "disk I/O error" on mmap). The admin socket lives in `/run/ungov-relay-admin` with the default label. No stock boolean was needed. Live check with module 2.1: relay in `ungov_relayd_t`, no new denials, Arti reached the relay's onion address through the system tor (first connect 3.7 s, round trip 0.48 s). | `ausearch -m avc`; `deploy/check-local.sh`; `tests/arti_live.rs` with `UNGOV_TEST_ONION` | 2026-11-20 |
| tor SOCKS isolation and error codes (phase 2) | Installed tor 0.4.9.15 (`man tor`): `IsolateSOCKSAuth` "Don't share circuits with streams for which different SOCKS authentication was provided", on by default; `ExtendedErrors` adds SOCKS replies F0–F7 for onion-service failures. `SocksTransport` gives each `IsolationKey` a random 128-bit password (username `ungov`) and maps 04/05/F0–F7 to `Unreachable` and 06 (tor's generic stream timeout) to `NotReady`; readiness comes from a local SOCKS-greeting probe. Live test through a private tor (`SocksPort unix:… ExtendedErrors`) fetched the torproject.org onion. | `man tor` 0.4.9.15; `tests/socks_live.rs` | 2026-11-20 |

## Relay reason prefixes

| Condition | Reply |
|---|---|
| Message over `max_message_bytes`, not a JSON array, wrong event shape | `NOTICE "invalid: …"` (no event ID can be trusted yet) |
| Kind not allowed (incl. 13, 14, 15, 444), key banned, event deleted by its author | `OK false "blocked: …"` |
| Event/content too large, too many tags, `created_at` too far ahead, expired, bad ID, bad signature, recently rejected | `OK false "invalid: …"` |
| Proof of work too low | `OK false "pow: …"` |
| Event rate per connection or per key | `OK false "rate-limited: …"` |
| Already stored, or a newer replaceable version is stored | `OK true "duplicate: …"` |
| Too many filters, bad subscription ID length, `search`, `COUNT` | `CLOSED "invalid: …"` |
| Too many subscriptions, REQ rate | `CLOSED "rate-limited: …"` |
| Unscoped filter with `reject_unscoped_filters` on | `CLOSED "restricted: …"` |
| Outbound queue full | `CLOSED "rate-limited: …"`, second time the connection is closed |

## Deviations from the guide

| Date | Guide says | Done instead | Why |
|---|---|---|---|
| 2026-11-18 | 9.3 step 8: rejected-**ID** cache. | The cache holds a keyed hash (`RandomState`) of the whole event text. Guide step 8 reworded. | Keyed on the claimed ID, anyone could block a real event by first sending a forgery with the same ID and a bad signature. |
| 2026-11-18 | 9.9: `deleted (id PRIMARY KEY, pubkey)`. | Primary key `(id, pubkey)`. | With `id` alone, a deletion request from another key claims the row first and the author's own deletion is ignored (found by a test). |
| 2026-11-18 | 9.4: reject broad filters "if the operator enables that option"; Appendix A sets `reject_unscoped_filters = true`. | Default `false` in code; the example file enables it. | Follows the section 9.4 wording. |
| 2026-11-20 | Section 5 / owner rule: every dependency on its newest version. | `rusqlite` held at 0.40.2 (newest is 0.43.0). `RUSTSEC-2026-0459` (bundled SQLite < 3.54.0 can return stale memory when opening a crafted database + `-wal` pair) ignored in `deny.toml` and `.cargo/audit.toml`. | Owner decisions 2026-11-20. arti-client 0.48's tor-dirmgr requires `rusqlite >=0.36,<0.41`; Cargo allows one `sqlite3` link per workspace. Exploiting the CVE needs write access to our own 0700 data dirs, which already means full compromise. The system SQLite (3.51.2) is affected too. Undo both at the first `/phase-start` where Arti accepts `>=0.41`. |
| 2026-11-20 | 8.1: `retire` tears down the circuits tied to a key. | `ArtiTransport::retire` drops the key's `IsolationToken`; the next connect under that key gets new circuits, and the old ones close when their streams drop or after 10 idle minutes. Guide 8.1 reworded. | Arti 0.48 has no per-isolation teardown API (VERIFY results). |
| 2026-11-20 | 8.4 / 9.1 / Appendix A: relay socket 0660, "group shared with tor"; admin socket in `/run/ungov-relay`. SELinux: local module **or** bind the relay to `127.0.0.1`. | Public socket stays 0660, in a setgid directory `/run/ungov-relay` (2750 `ungov-relay:toranon`) so its group is `toranon` without the relay joining that group. Admin socket moved to `/run/ungov-relay-admin/` (0700, default SELinux label). SELinux: local module only. Guide 8.4, 9.1 and Appendix A updated. | tor drops supplementary groups and keeps only its primary group `toranon`; membership in `toranon` would let the relay read tor's data directory. Separating the admin socket keeps it out of everything tor may touch (invariant review). A TCP listener in release would break INV-11. |
| 2026-11-20 | R-6 / section 14: `cargo deny` and `cargo audit` pass with no exceptions. | Owner decision 2026-11-20, all transitive via arti-client 0.48 with no reachable fix: ignored RUSTSEC-2023-0071 (`rsa` Marvin; needs RSA private-key decryption, an Arti client only verifies RSA signatures), RUSTSEC-2026-0387 (`crypto-bigint` 0.5 via `elliptic-curve` 0.13 via Arti's ssh-key fork; needs secret EC key operations, which the client never performs) (in `.cargo/audit.toml` only: the crate is in `Cargo.lock` but not in the resolved Linux graph, so `cargo deny` never matches it; dropped from `deny.toml` at phase close), RUSTSEC-2024-0436 / RUSTSEC-2026-0542 (`paste`, `humantime` unmaintained, no advisory). Licence exception: `async_executors` under the Unlicense (public domain, OSI). | Arti is mandated by the guide (section 5). Re-check every `/phase-start`; drop each entry when Arti's tree no longer needs it. |
| 2026-11-20 | 4.3 / INV-2: the CLI cannot reach the network. Phase 2 acceptance: "the CLI posts a note through the onion address". | `ungov-cli dev post/query --relay ws://….onion --tor-dir <dir>` use `ArtiTransport` (onion-only, retry with backoff 2→60 s, 8 attempts; bootstrap wait capped at 5 min; a fresh random isolation key per command). Only under the `dev` feature, so the INV-2 check (non-dev tree) and the INV-11 release guard are unchanged. Task 4's "remove direct-to-relay paths from non-dev builds" was already true since phase 1: the non-dev CLI has no commands and no network dependency. | The daemon arrives in phase 3; until then the dev CLI is the only client. Phase 3 rewrites the CLI as an IPC client. |
| 2026-11-21 | 10.3: `note_stat (event_rowid ...)`; reactions not in the schema. | `note_stat` is keyed by the target's event ID; a `reaction (event_rowid, target, positive)` table holds each like's target; `event` has a `pow` column. Counts are recomputed for each affected target from stored rows inside the ingest transaction. | Likes and replies can arrive before their target, which then has no rowid. Recounting (distinct authors, PoW ≥ the local minimum) keeps counts right after duplicates and unlikes, which counters would drift on. |
| 2026-11-21 | 11.1 "Counts": the total counts events "meeting the local PoW minimum", which the guide never sets. | `ungov_core::ingest::LOCAL_MIN_POW = 16`, the relays' default minimum (Appendix A). Below it, events are stored but not counted. | One number for both, until a preset needs a different one. |
| 2026-11-21 | 10.3/10.4: client storage semantics. | The client store re-implements `ungov-relay`'s NIP-01 replacement and NIP-09 deletion code for its own schema instead of sharing it. | `ungov-relay` carries server dependencies (WebSocket, HTTP), and the client updates derived tables in the same transaction. |
| 2026-11-21 | 10.2: SQLCipher keyed from the data key. | Raw 256-bit key (`PRAGMA key = "x'…'"`), so SQLCipher skips its own PBKDF2; the key is the HKDF sub-key `ungov main.db v1`. `cipher_memory_security = ON` (freed pages and key copies are wiped, so nothing decrypted outlives `lock()`), `temp_store = MEMORY`, WAL (SQLCipher encrypts it too), files 0600, directory 0700; `Store::open` refuses a SQLite without SQLCipher. Vault parameters outside 64 MiB–1 GiB, 3–64 passes, 1–16 lanes are refused on create and on unlock (before any KDF run). A new vault is published with a hard link, so it never replaces one; `create` refuses when a `main.db` without a vault exists. NIP-49 export uses the vault passphrase (guide 10.2), so a leaked `ncryptsec` can be attacked at scrypt 2^18 cost to find that passphrase. Byte search test: `ungov-core tests::database_files_hold_no_plaintext`. | The key is already derived with Argon2id; a second KDF adds only unlock time. |
| 2026-11-21 | Phase 1 note: the relay links plain SQLite (`bundled`). | Workspace builds link SQLCipher for every crate, because Cargo unifies `libsqlite3-sys` features and `ungov-core` needs `bundled-sqlcipher`. A relay built alone (`-p ungov-relayd`) still links plain SQLite. Without a key SQLCipher opens and writes plain databases, so the relay is unaffected (its tests pass on both). | One `sqlite3` link per binary is a hard rule of `libsqlite3-sys`. |
| 2026-11-21 | 9.4: "a cap on the number of IDs per session" without a number. | `limits.max_negentropy_records = 100000` (Appendix A and the example config updated); above it `NEG-ERR blocked:`. A filter's own `limit` still narrows the set. At most `max_negentropy_sessions = 2` per connection and `max_negentropy_items_total = 2000000` items across the relay (about 80 MB; over it `NEG-ERR rate-limited:`); `NEG-MSG` is charged to the `REQ` rate bucket. | 100k items are about 4 MB per session; without a relay-wide budget, free Tor connections could exhaust memory (phase 3 review). |
| 2026-11-21 | 10.5 / section 7: the sync engine. | Per (identity, relay): an Identity task (long-lived connection, sends only that identity's own events; a row with another author is failed, not sent), a Oneshot task (one fresh isolation key, connection and `retire` per row) and a Feed task (reconcile with NIP-77 per standing filter, fetch what is missing with `REQ ids`, then live `REQ`; reconciles again every `resync`, default 10 min). Feed never sends `EVENT`. `AUTH` challenges are ignored on every class until NIP-42 arrives (phase 4). Identities and relays are read at engine start; adding one needs a restart until task 4 adds a refresh. | Smallest engine that meets the class rules; the test harness checks them on every run. |
| 2026-11-21 | 10.5 "Repair". | Events the Feed holds and the relay lacks are queued if the author lists that relay: the identity's own events by its relay table (its Identity class), others by their stored kind 10002 (Oneshot). Events of *another* identity of the vault are skipped (it repairs its own from its own Feed). A pending or failed row blocks a new one; an event is offered to one relay at most 3 times. | A relay that silently withholds cannot be detected from `OK`; the cap bounds re-offers and Oneshot circuits. Repairing another identity's event from this Feed would link the two by timing (INV-6). |
| 2026-11-21 | 10.5: `pow:` refusals trigger re-mining. | Re-mining changes the event ID: the new event (same content, kind, tags and `created_at`, more work) is stored locally and replaces the original in every still-pending outbox row; relays that already took the original keep it. Only own events, only when the asked difficulty exceeds the event's, at most 24 bits and 2 attempts per row, mined off the store lock. Repair never offers either version (`remined` table). | NIP-13 commits the nonce into the ID; there is no way to add work to an existing event. |
| 2026-11-21 | 10.3 `outbox`. | Adds `event_id` (repair checks it), `not_before` is Unix **milliseconds** (sub-second delays of the Fast preset). | |
| 2026-11-21 | 10.5 "Catch-up" fallback: page backwards with `until`. | One `REQ` page from `last_sync - 1 h` when a relay lacks NIP-77 (our relays all have it). | `shortcut:` in `engine.rs`; paging when a third-party relay needs it. |
| 2026-11-21 | Store access from async tasks. | `Arc<Mutex<Store>>`, held only for short synchronous calls; ingest runs on the task's own thread, never in `spawn_blocking`. `Core::lock` aborts and joins every task, so when it returns no connection is open and the store handle is the last one (checked by a debug assertion). | A blocking task would outlive the abort and keep the database open after locking. |
| 2026-11-21 | INV-6 in the engine. | `follow_add` refuses the vault's own identities, and Feed filters drop them if present. The client caps relay messages at 1 MiB, one `fetch` at 5,000 events, and every request has an overall deadline. | Following one's own other identity would put both keys in one Feed filter; a hostile relay must not be able to exhaust memory. |
| 2026-11-21 | 10.6 initial method set. | Task 3 implements `status.get`, `vault.*`, `identity.list/create/export`, `relay.list/add`. The feature methods, `*.subscribe` notifications, `identity.delete/import`, `relay.remove/info` and `mute.*` come with task 4 or the phase that needs them. | Smallest set that the task 3 acceptance items and the CLI need. |
| 2026-11-21 | 10.6 (no ordering stated). | The daemon handles requests one at a time behind one mutex; Argon2 and scrypt run under `block_in_place`. Request IDs are unsigned integers only; requests without an ID (notifications) are refused. | Serialising requests rules out two concurrent vault writes (the temp-file race noted in task 1). An unlock blocks other requests for about a second, which is fine for one user. |
| 2026-11-21 | 10.1 socket at `$XDG_RUNTIME_DIR/ungov/core.sock`. | No fallback when `XDG_RUNTIME_DIR` is unset: the daemon and CLI then need `--socket`. One daemon per data directory and per socket directory (`core.lock` in each, `flock`); the stale socket is removed only while holding the socket-directory lock. | A shared `/tmp` path could be squatted by another user. |
| 2026-11-21 | 10.2 "`vault.lock` closes everything". | The Tor client is created on each unlock and dropped on lock; `ArtiTransport` owns a separate Tokio runtime for Arti and shuts it down on drop. | A locked daemon then holds no Tor client at all. See the VERIFY row on Arti shutdown. |
| 2026-11-21 | 10.5 "On demand": fetch what a thread or profile is missing. | On-demand reads (thread, relay view) use **Oneshot** connections, one fresh isolation key per relay, retired after; not the identity's Feed connection. | What a user browses stays unlinked from their identities. Costs a new circuit per read. |
| 2026-11-21 | 10.5: connections per identity and relay (no update rule). | New identities and relays restart the engine (`Core::refresh_sync`); follow changes and new own notes only wake the Feed sessions, which recompute their filters and catch up. | Restarts are rare and simple; follows change often and must not drop every connection. |
| 2026-11-21 | 11.1 "Relay list. Kind 10002". | The core publishes a new kind 10002 after every relay add or remove. | Others find the identity's relays without a separate step; repair relies on 10002. |
| 2026-11-21 | 11.1 Reply/Like; P-11. | Replying to, liking or deleting an event of another identity in the same vault is refused (`LinksIdentities`); inherited `p` tags drop every identity of the vault. | P-11 forbids automatic cross-identity actions; a reply or like links the two keys publicly. |
| 2026-11-21 | 11.1 "Counts". | "Followed" counts include the identity's own like/reply. Totals are the PoW-qualified `note_stat` numbers. | The user's own like should show up immediately in the primary number. |
| 2026-11-21 | 10.6 notifications (`*.subscribe`). | Deferred to phase 5 (the UI is the first consumer). | No phase 3 acceptance item needs push. |
| 2026-11-21 | P-5: `created_at` rounded down to the preset granularity. | A replaceable event (profile, relay list) published again within one rounding window gets `created_at` = stored version + 1 s. | Otherwise both versions share a timestamp and NIP-01's tie rule (lowest ID wins) can silently keep the old one. The +1 s only says "edited again shortly after". |
| 2026-11-21 | INV-6 for on-demand reads. | The relay view's profile request leaves out the vault's own identities (their profiles are local). Another user following two of our identities from one identity is outside our control; the acceptance test gives each follower identity one followee. | A broad request naming two of our keys together would link them, even on a Oneshot circuit. |

## Conflicts between guide and specs

| Topic | Guide says | Spec says | Resolution |
|---|---|---|---|
| Marmot kinds 10051 and 443 | Section 6.2 lists kind 10051 (key-package relay list) and legacy kind 443 (key package). | Marmot `transports/nostr.md` ("Migration from kind 10051", change dated 2026-10-05): kind 10051 is no longer part of the protocol; key packages (30443) are published to the relays in the account's kind 10002 list. Kind 443 is not mentioned anywhere in the current spec. | Wire format: the spec wins (R-2). Both kinds are left out of `ALLOWED_KINDS`. Guide sections 6.2, 7, 11.3 and Appendix A corrected on 2026-11-17 (owner request): key packages go to the kind 10002 write relays. |

## Dependencies added

| Crate | Why | Opens network? |
|---|---|---|
| `sha3` 0.12.0 | SHA3-256 for the v3 onion address checksum (`ungov-proto`); R-3 forbids writing it ourselves. | No |
| `nostr` 0.45.7 | Event types, IDs, signatures, PoW (section 5). | No (see VERIFY results) |
| `tokio` 1.54.1 | Async runtime, Unix sockets, channels (section 5). Features are enabled per crate; `net` only where sockets are legitimate (`ungov-core` has no `net` outside tests). | Only when our code calls it |
| `async-trait` 0.1.92 | `dyn Transport` with async methods (section 8.1). | No |
| `arti-client` 0.48.0 (features in VERIFY results) | Embedded Tor client, `ArtiTransport` (section 8.2). Brings Unlicense-licensed `async_executors` via tor-rtcompat. | **Yes, by design**: it is the network owner (INV-1); only `ungov-transport` depends on it, and the INV-2 boundary check keeps it out of the UI, CLI and IPC crates. |
| `tor-rtcompat` 0.48.0 | Names Arti's `PreferredRuntime` type. | Only through Arti |
| `getrandom` 0.4.3 | Random per-key SOCKS credentials in `SocksTransport`; vault data key, salt and nonce (`std::random` is unstable). Already in the tree via Arti. | No |
| `thiserror` 2.0.21 | Error types (section 5). | No |

| `rusqlite` 0.40.2 (`bundled`, `cache`) | Relay storage (section 9.9). Bundled so the SQLite version is the same everywhere. `ungov-core` uses `bundled-sqlcipher` (client `main.db`, guide 10.2). | No |
| `tokio-tungstenite` 0.30.0 (`handshake` only) | WebSocket framing for the relay (section 5). The handshake is done by hand so one endpoint can also answer NIP-11; `connect` is not enabled. `ungov-core` uses `client_async` over `dyn Transport` streams for relay sync. | No |
| `httparse` 1.10.1 | Parses the HTTP request head before the upgrade. Already a dependency of `tungstenite`. | No |
| `futures-util` 0.3.34 | `split`/`SinkExt`/`StreamExt` for the WebSocket stream. Already a dependency of `tokio-tungstenite`. | No |
| `serde` / `serde_json` (`raw_value`) / `toml` | Config, the exact event-shape check and NIP-11 (section 5). `toml` is a relay test dependency until `ungov-relayd` reads the file. | No |
| `tracing` 0.1.44 | Aggregate warnings only (guide 9.7, R-10). | No |
| `clap` 4.6.9 (`derive`) | Command lines of `ungov-relayd`, `relayctl`, `ungov-cli` (section 5). `ungov-cli` uses it for the IPC commands too. | No |
| `tracing-subscriber` 0.3.23 (`fmt`) | Prints the relay daemon's aggregate log lines to stderr. No `env-filter` (avoids the regex stack); level fixed at INFO. | No |
| `ungov-cli` `dev` dependencies (`nostr`, `tokio`, `tokio-tungstenite`, `futures-util`, `ungov-proto`) | Phase 1 task 5: talk to a relay socket directly. All optional behind `dev`; the boundary check (normal edges, default features) stays clean. | Unix socket only, `dev` builds only |
| `criterion` 0.8.2 | Relay storage benchmark at 1M events (dev only). | No |
| `libfuzzer-sys` 0.4.13 | Fuzz target for the client-message parser (`fuzz/`, nightly, on demand). Building it needs a C++ compiler (`gcc-c++`). | No |
| `proptest` 1.12.0 | Property test of the relay query path (dev only). | No |
| `tempfile` 3.27.0 | Temporary databases in tests (dev only). | No |
| `argon2` 0.6.0, `chacha20poly1305` 0.11.0, `hkdf` 0.13.0, `sha2` 0.11.1 | Vault (guide 10.2): Argon2id passphrase KDF, XChaCha20-Poly1305 key wrap, HKDF-SHA256 sub-keys. RustCrypto, as section 5 names; R-3 forbids our own. | No |
| `zeroize` 1.9.2, `secrecy` 0.10.3 | Wipe the data key, wrapping key, SQLCipher key string and passphrases from memory (guide 10.2). | No |

| `ungov-ipc` deps: `serde`, `serde_json` (`raw_value`), `secrecy` (`serde`), `zeroize`, `thiserror` | IPC types and blocking client (guide 10.6). Requests are parsed with borrowed `RawValue` params so a passphrase goes straight into a `SecretString`. All already pinned. | No (Unix socket only) |
| `rustix` 1.1.6 | Safe wrappers for `getuid`, `setrlimit(RLIMIT_CORE, 0)` and `PR_SET_DUMPABLE` in the daemon (guide 10.2, 10.6; `unsafe_code` is denied), and terminal echo-off for passphrase input in the CLI. Already in the tree. | No |
| `ungov-cored` deps: `ungov-core`, `ungov-ipc`, `ungov-transport`, `tokio` (`net`, `signal`, `io-util`, `rt-multi-thread`), `clap`, `toml`, `tracing-subscriber` | The daemon binary (guide 4.1). All already pinned. | Through `ungov-transport` only |
| `negentropy` 0.5.3 | NIP-77 set reconciliation, relay side (`ungov-relay`) and client sync (`ungov-core`). Section 5 names it. | No |
Each crate gets its row when first used.

## Measurements

| Phase | Metric | Value | Machine |
|---|---|---|---|
| 1 | Store inserts at 1M events (batches of 512 in one transaction) | ~4,200 events/s (121 ms per batch) | AMD Ryzen 5 5600, 15 GiB, NVMe on btrfs |
| 1 | Query `kinds:[1]`, limit 500 | 1.43 ms | AMD Ryzen 5 5600, 15 GiB, NVMe on btrfs |
| 1 | Query one author, kind 1, limit 100 | 0.16 ms | AMD Ryzen 5 5600, 15 GiB, NVMe on btrfs |
| 1 | Query 100 authors, kind 1, limit 500 | 10.0 ms | AMD Ryzen 5 5600, 15 GiB, NVMe on btrfs |
| 1 | Query `#p` one value, limit 100 | 1.38 ms | AMD Ryzen 5 5600, 15 GiB, NVMe on btrfs |
| 1 | Query 10 IDs | 0.008 ms | AMD Ryzen 5 5600, 15 GiB, NVMe on btrfs |
| 1 | Fuzz `client_message` (`message::parse`), 10 min | 26.6M runs, no crash; 44k exec/s, coverage 3016, corpus 3980 | AMD Ryzen 5 5600, 15 GiB, NVMe on btrfs |
| 2 | Store re-run on rusqlite 0.40.2 (SQLite 3.53.2): inserts / `kinds:[1]` / one author / 100 authors / `#p` / 10 IDs | 130 ms per batch (~3,900/s) / 0.81 / 0.17 / 3.1 / 0.69 / 0.008 ms | AMD Ryzen 5 5600, 15 GiB, NVMe on btrfs |
| 2 | Arti cold bootstrap (empty state dir) | 8.75 s | AMD Ryzen 5 5600, home broadband |
| 2 | Arti warm bootstrap (persisted state) | 3.5 s (two runs: 3.49, 3.56) | AMD Ryzen 5 5600, home broadband |
| 2 | First onion connection after bootstrap (torproject.org onion, port 80) | 2.2–4.4 s (three runs) | AMD Ryzen 5 5600, home broadband |
| 2 | Second connection, same isolation (tunnel reused) | 0.12–0.38 s | AMD Ryzen 5 5600, home broadband |
| 2 | Request round trip (HTTP HEAD, first byte) | 0.10–0.51 s | AMD Ryzen 5 5600, home broadband |
| 2 | Onion connection through a local tor daemon (SOCKS over Unix socket, tor already bootstrapped) | 1.74 s first key, 0.65 s second key | AMD Ryzen 5 5600, home broadband |
| 2 | `scripts/tor-session.sh`: dev CLI post to the local relay's onion (warm Arti bootstrap + PoW 16 in a debug build + connect + OK) / read back (bootstrap + connect + REQ to EOSE) | 11.34 s / 9.53 s | AMD Ryzen 5 5600, home broadband |
| 2 | DNS packets (ports 53, 853) during that session | 0 | AMD Ryzen 5 5600, home broadband |
| 2 | `CUT=1`: networking off (confirmed `connectivity none`) for 30 s from the start of the post | Bootstrap waited, completed after the network returned, post accepted at 56.98 s; read back 9.63 s. 22 DNS packets, all from system services at the two moments the network came up (NetworkManager connectivity check `fedoraproject.org`, geoclue `api.beacondb.net`, the Claude Code session `api.anthropic.com`, a PTR for the host's own address); none from ungov. | AMD Ryzen 5 5600, home broadband |
| 2 | Connect retry with the relay down (onion not published) | Retried at 2, 4, 8, 16, 32, 60, 60 s, then exited `Unreachable`; no other connection attempted | AMD Ryzen 5 5600, home broadband |
| 3 | Vault Argon2id tuned for about 1 s (`vault::tuned`, release) | 512 MiB, 3 passes, 1 lane: 0.88 s per unlock | AMD Ryzen 5 5600, 15 GiB |

Phase 1 notes: `cargo bench -p ungov-relay --bench store`, release build, synthetic events (random IDs, `created_at` uniform over one year, 1,000 authors, a third with a `p` or `e` tag; database 0.95 GB). Storage only: signature checks are not included. Random timestamps are pessimistic for inserts, since real traffic is mostly recent. `PRAGMA cache_size = -65536` (64 MiB) and cached statements on the insert path gave about +14% inserts; the rest is index page writes. The guide's 16.2 targets are for a Raspberry Pi 5 at 10M events and are measured in phase 9.

## Questions for the owner

| Date | Question | Answer |
|---|---|---|
| 2026-11-17 | MDK's published release is outdated and pins an old `nostr`; current MDK is git-only. What to do? | Always use the newest version of every dependency. `nostr` moved to 0.45.7; MDK is chosen fresh at phase 6. No older library copies and no isolation of MDK behind a module; an incompatibility is escalated to the owner. Guide sections 5 and Appendix C edited accordingly. |
| 2026-11-17 | Project licence? Crates are `publish = false` with no licence, and `deny.toml` skips the licence check for them. | Decided when the implementation is finished (owner, 2026-11-21). |
| 2026-11-17 | `Cargo.toml` allows the `unused_workspace_dependencies` cargo lint so that pins can be recorded before first use. Acceptable, or should pins live only in this file until used? | Keep the allow (owner, 2026-11-21). |
