# Changelog

## Unreleased

### Phase 0 — Foundations

- Workspace of nine crates (section 4.2), toolchain pinned to Rust 1.100.0.
- Dependency versions pinned in `Cargo.toml`; `docs/DECISIONS.md` started.
- `nostr` pinned to the newest release (0.45.7); MDK pin deferred to phase 6 (owner decision, guide section 5 edited).
- NIPs for phases 1–4 vendored into `docs/specs/nips/`.
- `clippy.toml`, `deny.toml` and `./ci.sh` (format, clippy, deny, audit, tests,
  dependency-boundary check, INV-11 check).
- `dev` feature guard: a release build with `--features dev` fails to compile (INV-11).

### Phase 1 — Protocol core and relay on loopback

- `ungov-proto`: `OnionV3Addr` / `OnionUrl` with full validation; PoW mining and checking
  (including the committed target); kind allowlist; privacy presets and timestamp rounding.
- `ungov-transport`: the `Transport` trait and the dev-only `LoopbackTransport`.
- `ungov-relay`: SQLite storage (NIP-01 replacement, NIP-09 deletion, NIP-40 expiry,
  retention), the section 9.3 acceptance pipeline, a single writer thread with group commit,
  WebSocket and NIP-11 on one endpoint over any byte stream, bounded outbound queues,
  section 9.6 limits, and the admin protocol.
- `ungov-relayd` (Unix socket 0660, admin socket 0600, `--dev-listen` with `dev` only) and `relayctl`
  (`stats`, `ban-key`, `unban-key`, `delete-event`, `set`, `export`, `import`).
- `ungov-cli dev keygen | post | query` (dev feature only).
- Guide corrected: Marmot kinds 443 and 10051 removed; exact event-shape check spelled out;
  the rejected cache is keyed by the whole event, not its ID; `deleted` table key is `(id, pubkey)`.

### Phase 2 — Tor

- Dependency pins refreshed: `clap` 4.6.8, `zeroize` 1.9.2, lockfile updated; Rust 1.100.0 is still the newest stable.
- `rusqlite` held at 0.40.2 for arti-client 0.48 compatibility; RUSTSEC-2026-0459 ignored with a recorded rationale.
- `ArtiTransport` (task 1): embedded Arti 0.48 with persistent state, bootstrap status, per-key isolation tokens, bridges and pluggable transports; onion-only, retries bootstrap with backoff. Live test reaches a public onion service over Tor.
- `SocksTransport` (task 2): SOCKS5 to a tor daemon over a Unix socket, random per-key credentials for isolation, tor extended error codes; live test through a private tor.
- Relay deployment (task 3): `deploy/` (torrc fragment, systemd unit, sysusers/tmpfiles entries, SELinux module, `check-local.sh`) and `docs/OPERATOR.md`; public socket 0660 in a setgid `toranon` directory, admin socket in its own 0700 directory, relay in its own SELinux domain. Verified live on Fedora 44 behind the system tor.
- CLI over Tor (task 4): `ungov-cli dev post/query --relay ws://….onion` through embedded Arti, retrying with backoff; `scripts/tor-session.sh` posts and reads back over the onion while capturing DNS. Non-dev builds still have no network path.
- Phase close: `ArtiTransport::new` refuses relative or empty state/cache directories; an unused `cargo deny` advisory ignore removed. All phase 2 acceptance items met (evidence in DECISIONS.md).

### Phase 4 — Direct messages

- Dependency pins re-checked: all 32 pins and Rust 1.100.0 are the newest stable releases; `rusqlite` stays at 0.40.2 (arti-client 0.48.0, still the newest, needs `<0.41`), so the RUSTSEC-2026-0459 ignore stays.
- `url` 2.5.8 → 2.5.9 in `Cargo.lock` (transitive; fixes RUSTSEC-2026-0592, published during task 1).
- NIP-44 (task 1): `ungov_core::dm` wraps `nostr`'s v2 encryption (base64 and version framing, our own 64 KiB encryption limit); the official `nip44.vectors.json` is vendored and every vector passes, plus the extended-prefix rows.
- Gift-wrapped DMs (task 1): `dm::rumor`/`wrap`/`open` (NIP-17/59, wrap with PoW 20 and a one-time key); received wraps open during ingest into `dm_message`, deduplicated by wrap ID (`dm_wrap`) and rumor ID; forged, tampered, group and non-chat wraps are dropped. `relay add --inbox` (IPC `relay.add {inbox}`) and kind 10050 published when the inbox set changes.
- Oneshot class (task 2): one engine-wide sender for Oneshot rows (repair, and DM wraps), also to relays the identity is not attached to; a fresh connection and key per event, 45 s limit, `failed` after 5 unreachable attempts.
- Sending DMs (task 2): `dm.send` / `ungov-cli dm send` fetch the peer's inbox list on Oneshot (from `nprofile` hints, their 10002 and our read relays), wrap for the peer and for ourselves (PoW 20, `Policy::wrap_pow_bits`), keep our copy as `sent`, and queue each wrap per inbox relay on Oneshot with the private delay; `dm.list` / `dm show` list a conversation. Peer-written lists are capped (12 lookup relays, 5 inboxes), Oneshot reads keep only requested events, and DM IPC types hide the text in `Debug`. Receiving from relays comes with task 3.
- Relay NIP-42 (task 3): a challenge on every connection, `AUTH` checked (kind 22242, time within 10 min, challenge, `relay` tag naming `info.onion`, signature); kind 1059 served only to a filter whose `#p` is exactly one authenticated key, for `REQ`, NIP-77 and live delivery (`auth-required:` / `restricted:` when a request asks for nothing else); the recipient's kind 5 deletes its wraps. NIP-11 lists 42.
- Receiving DMs (task 3): an inbox task per inbox relay authenticates on the identity's own connection, reconciles the wrap inbox with NIP-77, then follows new wraps; wraps are stored only when they arrive on the inbox connection of the identity they name. Acceptance tests: A → B, the self-copy in a second vault holding A's key, and a wrap backdated by 47 hours, both found by sync and live.
- NIP-49 import (task 4): `identity.import` / `ungov-cli identity import [--label]` add a key from an `ncryptsec` and its own passphrase (scrypt cost capped at 2^18, duplicates refused). The second-vault acceptance test now moves A's key by export and import.
- Phase close: the phase review's fixes: received wraps need the wrap PoW floor before they are opened; Oneshot rows refused as `rate-limited:` give up after 5 attempts; `relay remove` no longer cancels DM wraps queued for that relay; `dm send` reads the text from stdin; `Debug` of decrypted messages leaves the text out; a NIP-77 test as the wrong key. Fuzzing of the relay parser (now with `AUTH`) recorded under Measurements.

### Phase 5 — Desktop UI

- Phase start: dependency pins re-checked; all already newest (rusqlite still held at 0.40.2 for Arti 0.48).
- UI toolkit switched from GPUI to iced 0.14.0 (owner decision): GPUI 0.2.2 always links an HTTP client. `ungov-app` builds for Wayland only; the dependency-boundary check now also bans HTTP-client forks, TLS and SOCKS crates.
- `ungov-app` bundles Atkinson Hyperlegible Next and Mono (OFL) as its fonts; other scripts and emoji fall back to system fonts, and system fonts named like ours are dropped so keys and fingerprints are always drawn by the bundled ones (font self-test).
- Text sanitiser (`ungov-app/src/text.rs`) for every outside string: drops controls, bidi overrides and isolates, the BOM and invisible format characters (zero-width space, tag characters outside flags, Hangul fillers); caps every grapheme cluster at 10 code points and stacked combining marks at 4; caps length and lines; never interprets markup. Table tests and a property test (bounds, idempotence).
- First screens: no daemon, no vault, Unlock (masked, buffer wiped) and Home (identity rail, the active identity's hue down the window edge, Tor state, one read-only page of the feed). Design tokens in `theme.rs` (contrast checked by a test), identicons from the full key. `identity.list` now returns each identity's fingerprint.
- Navigation shell (task 2): an identity switcher at the top of the rail; tabs Home, Messages, Discover, Relays and Settings (all but Home say which CLI command does the job until their screens land); "Acting as" the active identity on every tab; Lock (`vault.lock`); shortcuts Ctrl+1…5, Ctrl+L and Esc. Emoji draw (monochrome) instead of blank: colour emoji fonts in a format the renderer can't draw (COLR v1 only, as Fedora's Noto Color Emoji) are dropped at startup. The No-daemon screen shows the socket path on its own line.
- DM conversation list and delivery state (task 3, part A): `dm.conversations` (and `ungov-cli dm list`); each sent message carries how many of the peer's inbox relays have it queued, sent or refused.
- Messages tab (task 3, part B): conversation list, open by npub or nprofile, chat view with "queued / sent to n of m relays" on our messages, the no-forward-secrecy notice, sending on its own daemon connection; a failed send keeps the text.
- Relay health in `relay.list` (task 4, part A): last sync, events waiting, refusals in the last 7 days with the relay's reason, and failed attempts in a row; local records only, no probes.
- Relays tab (task 4, part B): add an onion relay with read, write and inbox flags, change flags, remove after a confirmation that names what is lost, and a health line per relay.
- Delivery state for our own notes (task 5, part A): `feed.page`, `feed.relay` and `thread.get` report queued, sent and failed counts over the identity's write relays.
- Home actions (task 5, part B): write notes and replies, like, delete our own notes, threads with indented replies, profiles with Follow and Mute, and a Find field for npub/nprofile; counts follow guide 11.1.
- Fix: liking a note again after unliking it within the same timestamp window failed with "internal error"; the daemon now publishes the like a few seconds later.
- Fix: the window froze for up to seconds while daemon calls ran (iced runs a task's first step on the UI thread); typing on Messages and pressing Reply lagged. Every call now runs on its own thread.
- `identity.delete` (task 6, part A) and `ungov-cli identity delete`: the vault passphrase is asked again; the identity's key, relays, follows, mutes, DMs, unsent posts, sync state and the events it signed are removed from the device (the store now overwrites deleted rows; WAL truncated) and its connections stop. Deleted identity ids are never reused.
- Identities screen (task 6, part B): create, switch, export (`ncryptsec` behind the passphrase, Copy clears the clipboard after 60 s) and delete (passphrase, a confirmation naming what is lost), opened from the identity switcher. Identity hues follow the identity, so deleting one no longer recolours the others.
- `feed.author` and `ungov-cli feed --author` (task 7, part A): the notes this device holds by one author, for the Profile screen.
- Discover tab (task 7, part B): browse one of the identity's relays (read over Tor only when Read is pressed), with likes, replies, threads, profiles and older notes; profiles list the person's notes held on this device.
- First run (task 8): create the vault in the app, then "Getting started": Tor progress, the first identity and the first relay.
- Settings, daemon side (task 9 A): `settings.get` / `settings.set` (privacy preset, bridges, retention, saved to `config.toml` and applied at once), retention pruning, `vault.wipe`.
- Settings screen (task 9 B): privacy preset, bridges, retention, wipe all data; First run offers bridges when Tor can't connect.
- Live updates, daemon side (task 10 A): `status.subscribe` with `status.changed` and `data.changed` notifications; read timeout and notifications in `ungov_ipc::Client`.
- Live updates in the app (task 10 B): no more 2 s polling; screens update on `status.changed` and `data.changed`; 120 s read timeout on the shared connection; a 30 s tick keeps relative times current.
- Paging on Home (task 11 A): older notes load as the end of the list nears, in windows of 300 notes; refreshes re-read what is shown; a post made in an older window is confirmed with a "Go to it".
- Measurement tooling (task 11 B): a seed example for a 100,000-note test vault, a dev-only frame-time log, a `measure` build profile.
- The last CLI-only flows in the UI (task 12): share an identity's `nprofile`, edit its profile, import an identity, change the vault passphrase.
- Manual script findings, daemon side: `relay.list` reports an inbox whose login is refused or unreachable (`inbox_error`); `deploy/check-local.sh` sets the relay's onion address for NIP-42; OPERATOR.md: re-run it after every update.
- Manual script findings, app side: a Following and Muted list on Home (each opens the profile); author names in the text colour; long words wrap in the compose, About and bridge boxes; right-to-left notes sit on the right; fingerprints, times and the Tor label no longer wrap in a narrow window; the Relays tab shows an inbox login failure. `docs/TESTING.md`, the manual script.
- A profile saved before an identity has relays (the first run's name) is queued for each write relay added later.
- Re-check findings, app side: a Message button on profiles and on each Following row opens that conversation; the name given when creating an identity is published as its profile, with a warning that anyone sees it and can take the same one.
- `profile.fetch` (guide 10.5 "On demand"): an opened profile's name, about and recent notes are fetched on Oneshot connections, from the contact's hints, the author's announced relays and the identity's read relays; skipped for followed and own keys.
- Phase close: all phase 5 acceptance items met (evidence in DECISIONS.md: measurements, the manual script, the sanitiser tests, the dependency boundary). The review's fix: a publish still mining when its identity is deleted is no longer stored afterwards.

### Phase 6 — Group chats

- Phase start: pins refreshed (`hyper` 1.13.0, `sha2` 0.11.2, `toml` 1.2.3, `clap` 4.6.10); MDK source decided by the owner: `master` at `marmotkit-v0.20.0-rc.2`, pinned in the first task.
- Marmot spec (replacing MIP-00…03) and NIP-78 vendored. MDK pinned at `marmotkit-v0.20.0-rc.2` (`cgka-traits`, `cgka-engine`, `storage-sqlite`); `nostr` moved to MDK's git revision; MDK's networking crates banned in `deny.toml`; system OpenSSL kept. An MLS smoke test: two Nostr keys share a group on encrypted storage.
- Key packages (task 1): one encrypted MDK database per identity (`mls/<id>.db`, key derived from the vault), MDK's `transport-nostr-peeler` as the engine's peeler. Each identity publishes a kind 30443 key package to its write relays (on `relay.add` with write, and after unlock at a random time within the hour per identity) and replaces it once consumed, near expiry or out of date. `identity.delete` and `vault.wipe` remove the MLS state.
- Welcomes (task 2): engines advertise Nostr routing; welcome gift wraps carry the 20-bit PoW our relays require (MDK's own wrap cannot), through our NIP-59 code.
- Group creation (task 2): `Core::group_create` fetches members' key packages and inbox lists on Oneshot, picks packages per the Marmot selection rules, creates the group on the creator's write relays and queues each welcome to the member's inbox relays.
- Invitations (task 2): a received welcome waits as an invitation; `group_accept` joins through MDK and replaces the used key package, `group_decline` forgets it. Superseded key packages are deleted 16 hours after their replacement; the daemon checks key packages every 6–7 hours.
- Invites (task 2): Groups connection class (publish side); `group_invite` stages MDK's commit, publishes it to the group relays and sends the welcomes only after a relay accepted it; a commit every relay refused is rolled back. The daemon settles staged commits after store changes.
- Relay: no proof of work required on kind 445 (Marmot forbids a nonce tag on it; owner decision), guide P-10 and 9.6 note the exception.
- Task 2 review fixes: a deleted identity's MLS database is removed even when the delete errors after its commit, and unlock sweeps MLS files of identities that no longer exist; MDK results are no longer formatted into errors (their payloads are whole events); an accepted group keeps at most 5 onion relays and is refused with none.
- Two identities of one vault in one group (owner, INV-6): accepting an invitation to a group another identity of the vault is in is refused (`LinksIdentities`); the joined copy is forgotten and the key package replaced.
- Group store (task 3): `mls_inbox` (kind 445s from Groups connections waiting for MDK, at most 10,000 per identity), `mls_backfill` (groups whose relay history is wanted), `group_message` (decrypted messages; withdrawn ones are marked, not shown); a group's `h` and relays can be updated when routing rotates.
- Groups sessions receive (task 3): each follows kind 445 with the `h` tags of its identity's groups on that relay (whole history first, then from an hour before the last catch-up, then live) and queues what arrives for MDK; it publishes only between subscriptions.
- MDK ingest (task 3): `Core::group_process` hands queued kind 445s to MDK (signature checked first), stores decrypted messages, marks withdrawn ones, forgets groups whose copy MDK ended, asks the Groups sessions for a group's whole history when an epoch is missing, queues what MDK publishes on its own (auto commits through publish-before-apply, proposals), runs convergence passes when due and follows routing rotation. The daemon runs it with the commit check, after store changes and when MDK's convergence window ends.
- Group messages and membership (task 3): `group_send` (inner kind 9, our copy kept), `group_remove`, `group_leave` (steps down first when admin), `group_messages`; accepting an invitation now ends with the post-join self-update. Acceptance test: three members talk, a fourth joins and reads only what follows, a removed member reads nothing sent after.
- Competing commits (task 3): MDK settles them; `group_process` runs its passes when one is due, when parked events may be readable, or when sends are held back, and confirms released sends. `group_rotate` (self-update) and `group_epoch`. Acceptance test: two members commit at once, all reach the same epoch, a member offline meanwhile catches up; group events never on Identity connections, each welcome on its own connection.
- Task 3 invariant review fixes: received group events verified before they are queued, the queue capped by bytes too; Groups catch-ups page past floods of events in one second and keep what arrived before a timeout; a routing change onto another identity's group is not followed; one identity's or group's failure no longer stops `group_process` for the others; stored message tags capped.
- Channels, store: `group_message.channel` (channel id of a chat message, `d` tag of app data) with the first schema migration; `group_messages` lists one channel's chat messages; `group_app_data` picks the newest app data event from a set of senders.
- Channels, model (`ungov_core::channels`): the channel directory format (kind 30078, `d` `ungov/channels`) with strict limits; received messages carry their channel, and other app data is dropped.
- Channels, core: `group_send` and `group_messages` take a channel; `group_channels` (the newest valid directory from a current admin), `group_channels_set`, `channel_add`, `channel_rename`, `channel_remove` (admins only) and `channel_create_private` (a new group of workspace members, listed by name and MLS group id); received directories are kept only when valid.
- Channels acceptance test: directory changes reach every member, messages are listed per channel, a non-admin's directory never wins, a private channel is its own group shown locked to the rest of the workspace.
- Task 4 invariant review fixes: directories dated beyond what relays accept do not win, and an edit that cannot win is refused; the winner is looked up per admin; the private channel limit is checked before its group is made; the unchecked app event send is behind ungov-core's `dev` feature (INV-11 guard).
- No slow work under the daemon's lock (task 5): welcome gift wraps are no longer mined inside MDK calls. The peeler hands MDK a placeholder (the seal, unmined, NIP-70 protected), released welcomes wait in `group_welcome` and are mined by `welcome_next` / `WelcomePending::mine` / `welcome_finish`. Contact lookups (`group_fetch`) and the MDK steps (`group_create_for`, `group_invite_for`, `channel_create_private_for`) are separate, and so are key package preparation (`key_package_prepare`) and joining (`group_join`); at most 20 contacts per call, group names 1 to 64 bytes.
- Group IPC types (task 5): `GroupRef`, `GroupCreate`, `GroupMembers`, `InviteRef`, `GroupSend`, `GroupPage`, `ChannelAdd`, `ChannelRef`, `ChannelRename`, `ChannelPrivate`; results `Groups`, `Members`, `Invites`, `GroupCreated`, `GroupMessages`, `Channels`. Message text never appears in `Debug`.

### Phase 3 — Client daemon and social basics

- Dependency pins refreshed: `clap` 4.6.9, `toml` 1.2.2; everything else, including Rust 1.100.0, is already the newest. `rusqlite` stays at 0.40.2 (Arti 0.48 still needs `<0.41`).
- Vault, client store and ingest (task 1): `ungov-core` starts locked; Argon2id (tuned to about 1 s, never below 64 MiB / 3 passes) wraps a random data key with XChaCha20-Poly1305; `main.db` is SQLCipher keyed by an HKDF sub-key; identities with NIP-49 export; one ingest function (size, kind allowlist, dedupe with `seen_on`, ID and signature check, future-timestamp check, NIP-01/NIP-09 semantics, profile, thread and count tables). A byte search of the files finds no note text or secret key.
- Relay NIP-77 (task 2): `NEG-OPEN`/`NEG-MSG`/`NEG-CLOSE` over the same filter query path, capped by `limits.max_negentropy_records` (`NEG-ERR blocked:`); NIP-11 lists 77.
- Sync engine (task 2): Identity, Oneshot and Feed connections per (identity, relay) with isolation keys from a per-start secret; NIP-77 catch-up, live subscriptions, repair of relays that miss an event; outbox with rounded timestamps, no `client` tag, PoW and per-relay random delay; `Core::lock` stops sync before closing the store. Test harness (guide 14.4): instrumented relays check INV-6 and the class rules.
- `ungov-ipc` (task 3): JSON-RPC 2.0 types, one line per message up to 1 MiB, typed params and results (no secret field in any result), blocking client.
- `ungov-cored` (task 3): starts locked, core dumps off, one instance per data directory and per socket directory, socket 0600 serving only the same user ID; lines over 1 MiB are refused. Unlock creates the Tor client and starts sync; lock stops both and closes the database. `ArtiTransport` now runs Arti on its own runtime and shuts it down on drop, which closes every Tor connection. Methods: `status.get`, `vault.*`, `identity.list/create/export`, `relay.list/add`.
- Feature 11.1 in the core (task 4): posts, NIP-10 replies, likes and unlikes, deletions, profiles (name and about only), kind 10002 relay lists, follows and mutes, `nprofile` sharing; home feed, relay view and threads from the local database with "followed" and PoW-qualified total counts; on-demand reads on Oneshot connections; the engine picks up new identities, relays and follows without a restart of the daemon.
- Two-vault acceptance test (task 4): follows via `nprofile`, post, reply, like and unlike with correct followed and total counts across vaults, one relay withholding; INV-6 and Feed-class checks; a re-opened core without transport serves the same feed. Found and fixed: replaceable events re-published within one rounding window were dropped by the NIP-01 tie rule; the relay view's profile request could name two of the vault's identities.
- `ungov-cli` (task 3) is an IPC client: `status`, `vault create|unlock|lock|passwd`, `identity list|create|export`, `relay list|add`. Passphrases are read from the terminal with echo off, or from stdin. The `dev` commands stay behind the feature.
- IPC and CLI for feature 11.1 (task 4): `identity.share`, `relay.remove`, `profile.get|set`, `follow.list|add|remove`, `mute.list|add|remove`, `feed.page`, `feed.relay`, `thread.get`, `note.publish`, `reaction.set`, `event.delete`; CLI `post`, `like`, `unlike`, `delete`, `feed`, `thread`, `follow`, `mute`, `profile`, `identity share`, `relay remove`. `config.toml` gains `pow_bits` (16–24, default 16).
- Task 4 review fixes: replies that would tag or point at another identity of the vault are refused instead of silently trimmed; the relay view no longer asks for profiles; sync changes and wakes touch only the identity concerned (no lockstep reconnects); live subscriptions start 600 s back so rounded timestamps arrive live; mining and relay reads no longer hold the daemon lock, and lock stops reads; strangers' notes need PoW in relay view and threads; response size is bounded (note text 16 KiB, profile fields capped, 128 KiB of text per response).
- Phase close: Feed connections never name an own event that is still queued for their relay; outbox rows of deleted, replaced or relay-removed events are cancelled; re-mined notes show and count once and delete everywhere. Client ingest measured at about 6,400 verified events/s; a home page at 20,000 events takes 4–6 ms; the relay message parser (now with NIP-77) fuzzed 10 min, 15.6M runs, no crash. Test: `vault.lock` returns at once while a relay read hangs, and stops that read.
