# ungov

Anonymous, censorship-resistant social platform: Rust, Nostr events over onion-service relays,
embedded Arti, SQLCipher, MLS (Marmot/MDK), iced desktop UI.

**`docs/IMPLEMENTATION_GUIDE.md` is the spec.** Rules R-1…R-10 (section 0), invariants
INV-1…INV-11 (section 3) and phases 0–9 (section 13) are binding. `docs/DECISIONS.md` records
pins, VERIFY results, deviations, measurements and open owner questions. Read the guide section
for the current task before writing code; don't re-read the whole file each session.

## Status
Phases 0–8 are done (relay behind the system tor as an onion service; Arti and SOCKS
transports; client daemon `ungov-cored` with vault, SQLCipher store, sync engine, IPC and
feature 11.1; `ungov-cli` is an IPC client; NIP-17 DMs: Oneshot sending, NIP-42 inbox sync,
the relay's kind-1059 policy, NIP-49 import; desktop app `ungov-app` in iced, talking to the
daemon over IPC only, with notifications, paging, settings, on-demand profiles, Groups tab
and Communities tab; group chats and channels via Marmot/MDK with per-identity encrypted MLS
databases, Groups connection class with NIP-77 catch-up, 2 MiB welcomes/445s, size-relaxed
PoW, relay byte limits, history rule, invitation review, past groups and the 500-member
simulation; public communities via NIP-72/22/56 with client-side moderation views, delta-based
trusted-moderator overrides, followed-first vote ranking, Feed standing filters and bounded
Oneshot fetch/discovery, `community.*` IPC/CLI and Communities tab; media per section 11.5 and
`docs/MEDIA_DESIGN.md`: onion Blossom server, image pipeline, encrypted cache, group/DM media,
IPC/CLI, desktop UI in `ungov-app/src/media.rs`, fuzz targets `imeta`, `onion_url`,
`blossom_http` run by `scripts/fuzz-media.sh`). Phase 9 is in progress (pins refreshed 2026-12-05; task 1 done: `ungov-sandbox` = bubblewrap + seccomp for `ungov-app` and the hardened `ungov-cored --tor-socks`; both need `/usr/bin/bwrap`, and their self-tests run with `--sandbox-self-test`; task 2 done: hardened units in `deploy/systemd/` and `deploy/systemd/user/`, group `ungov` (memlock, `/run/ungov-tor` SOCKS socket of the client-only `tor@ungov-client`), `memlock_low` in `status.get`, checks `scripts/units-check.sh` and `scripts/tor-hardened.sh`; task 3 done: relay live-subscription index `ungov-relay/src/live.rs` and adaptive PoW `[pow.adaptive]`, driven by `Relay::pow_tick`; task 4: 14 fuzz targets run by `scripts/fuzz.sh`, dev-only crate `ungov-soak` run by `scripts/soak.sh [hours]` (public Tor, guide 14.5); the owner's 24-hour soak result is still to be recorded). Attachment names are never
taken from local files. For any
`ungov-app` design or UI code, invoke the `ungov-ui` skill first; it applies the UI safety
rules and then `frontend-design`. Check `CHANGELOG.md` and `git log` for where things stand.

## Owner rules (beyond the guide)
- Every dependency on its newest stable version; no module isolated on an older one.
  Refresh all pins at the start of each phase (`/phase-start`). The guide may be edited where
  it is outdated; record why in DECISIONS.md.
- An incompatibility between MDK and the newest `nostr` goes to the owner (R-7).
- Never send the owner's name, email or project details to external services.

## Workflow
- `./ci.sh` must pass before every commit (fmt, clippy -D warnings plain and `--features dev`,
  deny, audit, nextest `--locked`, dependency boundary INV-2, INV-11 release guard).
  `.githooks/pre-push` runs it before every push and refuses a dirty tree; enable it once per
  clone with `git config core.hooksPath .githooks`. Never bypass it with `--no-verify`.
- After adding a dependency: exact `=` pin in the root `Cargo.toml`, a justification row in
  DECISIONS.md (R-5), then `cargo update -w`.
- Small commits (R-9); keep CHANGELOG.md and DECISIONS.md current.
- Manual tests (guide 14.1): script everything `ungov-cli` can drive (real-Tor runs against
  the local relay, restarts, lock/unlock, timings) and run it yourself; give scripts
  timeouts. Ask the owner only for what a script cannot check: UI look and feel, root steps
  (starting tor and the relay, packet capture), judgement calls. When the owner must run
  something, give one command that copies its output (`| wl-copy`) and ends with
  `notify-send`.
- When a task is complete, run the `invariant-reviewer` agent on the task's diff without being
  asked, fix its blockers and should-fixes (or record why not in DECISIONS.md), and only then
  report the task finished.
- Keep context small: run `./ci.sh > <scratchpad>/ci.log 2>&1` and show only step names, the test
  summary and failures. Read dependency and spec sources with `grep` or narrow line ranges, never a
  whole README, test file or long spec.
- Never weaken a test, lint or invariant check to get green (R-6). Stop and ask on R-7 triggers.
- `fuzz/` is its own workspace (nightly, `cargo +nightly fuzz run …`); its corpus is git-ignored.
- Dev-only code (loopback transport, `--dev-listen`, `ungov-cli dev`) lives behind the `dev`
  feature; a release build with it must fail (INV-11).

## Library API notes (pinned versions; R-4: check docs, not memory — context7 helps)
- nostr 0.45.10 (crates.io, patched onto MDK's git `nostrdevkit/nostr` pin via `[patch]` so the
  workspace keeps one `nostr`): no root re-exports. Import by module: `nostr::event::{Event, EventId, Kind, Tag,
  EventBuilder, FinalizeEvent}`, `nostr::filter::{Filter, SingleLetterTag}`,
  `nostr::key::{Keys, PublicKey, SecretKey}`, `nostr::types::Timestamp`,
  `nostr::nips::nip19::ToBech32`. Sign with `.finalize(&keys)`. `as_json`/`from_json` are
  inherent methods. Empty tag-value set in a `Filter` matches nothing.
- MDK (git `marmot-protocol/mdk` @ `abf100f1`, tag `v0.21.0` / `marmotkit-v0.21.0`): only `cgka-traits`,
  `cgka-engine`, `storage-sqlite`, `transport-nostr-peeler`; its networking crates are banned in `deny.toml` (`transport-nostr-peeler`
  is protocol code, not banned). Never open `SqliteSharedStorage` (unencrypted, cross-identity). `EngineBuilder` →
  `Engine` (`create_group`, `join_welcome(msg, unsealed)`, `send`, `ingest`, `confirm_published`, `drain_events`); we
  pass `NostrMlsPeeler::default()` for kind 445, seal/unseal welcomes outside the engine (`groups::seal_welcome`, `groups::unseal_welcome` via `NostrInboxSealer`), and sign the identity proof with the identity's `Keys`.
  `SqliteAccountStorage::open_encrypted(path, &SqlCipherKey)` takes a raw key. Example:
  `crates/ungov-core/tests/mls_smoke.rs`; per-identity engines, key packages, welcome sealing/unsealing (`seal_welcome`, `unseal_welcome`, `welcomes_fit`) and key package selection: `ungov-core/src/groups.rs`; create/invite/accept, publish-before-apply (`group_publish_check`) and the MDK driver loop (`group_process`: ingest, convergence passes incl. `deferred_peel_cutoff_delay_ms`, auto-publish, events): `ungov-core/src/lib.rs`. `.cargo/config.toml` sets `OPENSSL_NO_VENDOR=1` (MDK turns on
  vendored OpenSSL; we link the system one).
- rusqlite **0.40.2, held back** for MDK `v0.21.0` (`storage-sqlite` / `cgka-engine` need `^0.40.1`, `<0.41`; Arti 0.49 widened to `<0.43`; one `sqlite3` link per
  workspace). RUSTSEC-2026-0459 is ignored in deny.toml + .cargo/audit.toml until then: at each
  `/phase-start` check whether MDK and Arti both allow >=0.41, and if so bump and drop both ignores.
  `u64` is not `FromSql` (use i64).
  SQLCipher via `bundled-sqlcipher` (needs `openssl-devel`).
- arti-client 0.49: `ArtiTransport` owns a Tokio runtime for Arti and shuts it down on drop (Arti has no shutdown call); `connect` runs inside it. `DataStream` buffers writes, so flush after writing (tokio-tungstenite's
  `send` does). Isolation = one `IsolationToken` per `IsolationKey`. Building the transport crate
  alone needs the `static-sqlite` feature (no system `libsqlite3` on Fedora).
- iced 0.14 (replaced GPUI, which always links an HTTP client): `default-features = false`, Wayland
  only, `thread-pool` executor (no `time::every` there: poll by chaining a `Task` that sleeps).
  `iced::run(update, view)`; views return `Element<'_, Message>`.
  Fonts: Atkinson bundled, system fonts for fallback; `fonts::install` drops system faces with our
  names (`ungov-app/src/fonts.rs`, RUSTSEC-2026-0192 ignore; re-check it at
  each `/phase-start` together with the rusqlite hold).
- tokio-tungstenite 0.30 with only `handshake`: server side uses
  `WebSocketStream::from_partially_read`; client side wraps a transport stream with
  `client_async` (`connect_async` is banned by clippy.toml, INV-1).

## Hooks in `.claude/`
- Edited `.rs` files are run through rustfmt automatically.
- Tool input containing a full `nsec1…` key is refused (R-10, INV-3).
