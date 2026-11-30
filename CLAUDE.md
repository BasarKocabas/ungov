# ungov

Anonymous, censorship-resistant social platform: Rust, Nostr events over onion-service relays,
embedded Arti, SQLCipher, MLS (Marmot/MDK), iced desktop UI.

**`docs/IMPLEMENTATION_GUIDE.md` is the spec.** Rules R-1…R-10 (section 0), invariants
INV-1…INV-11 (section 3) and phases 0–9 (section 13) are binding. `docs/DECISIONS.md` records
pins, VERIFY results, deviations, measurements and open owner questions. Read the guide section
for the current task before writing code; don't re-read the whole file each session.

## Status
Phases 0–4 are done (relay behind the system tor as an onion service; Arti and SOCKS
transports; client daemon `ungov-cored` with vault, SQLCipher store, sync engine, IPC and
feature 11.1; `ungov-cli` is an IPC client; NIP-17 DMs: Oneshot sending, NIP-42 inbox sync,
the relay's kind-1059 policy, NIP-49 import; desktop app `ungov-app` in iced, talking to the daemon over IPC only, with notifications, paging, settings and on-demand profiles). Phase 6 (group chats, MDK) is under way: key packages, group create/invite/accept, the Groups class (publish and `#h` subscription), MDK ingest and convergence (`Core::group_process`), messages, remove/leave, key rotation, channels (`ungov_core::channels`: directory, per-channel messages, private channels) and the `group.*` / `channel.*` IPC and CLI are done (welcomes and key packages are mined outside the daemon's lock: `Core::welcome_next`), the history rule, invitation review and past groups, and the app's Groups tab (`ungov-app/src/groups.rs`) are done; the 500-member simulation is next. For any `ungov-app` design or UI code, invoke the
`ungov-ui` skill first; it applies the UI safety rules and then `frontend-design`. Check
`CHANGELOG.md` and `git log` for where things stand.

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
- nostr 0.45.7 **from git** (`nostrdevkit/nostr` @ `4904ffb8`, MDK's pin; one `nostr` per workspace,
  so keep the URL spelled as MDK spells it): no root re-exports. Import by module: `nostr::event::{Event, EventId, Kind, Tag,
  EventBuilder, FinalizeEvent}`, `nostr::filter::{Filter, SingleLetterTag}`,
  `nostr::key::{Keys, PublicKey, SecretKey}`, `nostr::types::Timestamp`,
  `nostr::nips::nip19::ToBech32`. Sign with `.finalize(&keys)`. `as_json`/`from_json` are
  inherent methods. Empty tag-value set in a `Filter` matches nothing.
- MDK (git `marmot-protocol/mdk` @ `a3228a2c`, tag `marmotkit-v0.20.0-rc.2`): only `cgka-traits`,
  `cgka-engine`, `storage-sqlite`, `transport-nostr-peeler`; its networking crates are banned in `deny.toml` (`transport-nostr-peeler`
  is protocol code, not banned). Never open `SqliteSharedStorage` (unencrypted, cross-identity). `EngineBuilder` →
  `Engine` (`create_group`, `join_welcome`, `send`, `ingest`, `confirm_published`, `drain_events`); we
  supply the `TransportPeeler` and sign the identity proof with the identity's `Keys`.
  `SqliteAccountStorage::open_encrypted(path, &SqlCipherKey)` takes a raw key. Example:
  `crates/ungov-core/tests/mls_smoke.rs`; per-identity engines, key packages, the PoW-welcome `Peeler` wrapper and key package selection: `ungov-core/src/groups.rs`; create/invite/accept, publish-before-apply (`group_publish_check`) and the MDK driver loop (`group_process`: ingest, convergence passes incl. `deferred_peel_cutoff_delay_ms`, auto-publish, events): `ungov-core/src/lib.rs`. `.cargo/config.toml` sets `OPENSSL_NO_VENDOR=1` (MDK turns on
  vendored OpenSSL; we link the system one).
- rusqlite **0.40.2, held back** for arti-client (tor-dirmgr needs <0.41; one `sqlite3` link per
  workspace). RUSTSEC-2026-0459 is ignored in deny.toml + .cargo/audit.toml until then: at each
  `/phase-start` check whether Arti allows >=0.41, and if so bump and drop both ignores.
  `u64` is not `FromSql` (use i64).
  SQLCipher via `bundled-sqlcipher` (needs `openssl-devel`).
- arti-client 0.48: `ArtiTransport` owns a Tokio runtime for Arti and shuts it down on drop (Arti has no shutdown call); `connect` runs inside it. `DataStream` buffers writes, so flush after writing (tokio-tungstenite's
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
