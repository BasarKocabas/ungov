# ungov — Implementation Guide

**Working name:** `ungov` (placeholder; rename freely).
**Audience:** an AI coding agent that will implement the project, and the human owner who reviews its work.
**Design date:** 2026-11-17.
**First target:** Fedora 44, KDE Plasma (Wayland), x86_64.

`ungov` is an anonymous, censorship-resistant social platform: a public feed with comments and likes, direct messages, group chats with channels, forum-style communities, and (last) media. No party, including relay operators and the project's author, should be able to identify users, read private content, or remove a user from the network.

---

## 0. Rules for the implementing agent

Read this whole file before writing code. Then follow these rules for the entire project.

| # | Rule |
|---|---|
| R-1 | Work phase by phase (section 13). Do not start a phase until every acceptance criterion of the previous phase passes. |
| R-2 | Before implementing anything defined by an external spec, read the vendored copy in `docs/specs/`. If this guide and a spec disagree about **wire format**, the spec wins. If they disagree about **privacy behaviour** (sections 3, 6.3, 7), this guide wins. Record every such conflict in `docs/DECISIONS.md`. |
| R-3 | Never implement cryptographic primitives or protocols yourself. Use the libraries in section 5. This includes signatures, NIP-44 encryption, gift wrapping, MLS, key derivation, and hashing for event IDs. |
| R-4 | The libraries used here change fast and several are pre-1.0. Never write against an API from memory. Read the documentation for the exact pinned version. Items marked **VERIFY** must be checked, and the result written to `docs/DECISIONS.md`, before the code that depends on them is written. |
| R-5 | Every new dependency needs a one-line justification in `docs/DECISIONS.md` and must not open network connections on its own. |
| R-6 | Write tests with the code. Never delete or weaken a test, a lint, or an invariant check to get a green build. |
| R-7 | Stop and ask the human owner when: an invariant in section 3 cannot be met; a pinned library lacks something this guide assumes; a spec has changed incompatibly; a choice would change the threat model in section 2; or anything marked "requires human approval" comes up. |
| R-8 | No placeholder code in release paths. No `todo!()`, no mock transports, no disabled verification outside `#[cfg(test)]` or the `dev` feature. |
| R-9 | Commit in small steps with descriptive messages. Keep `CHANGELOG.md` and `docs/DECISIONS.md` current. |
| R-10 | Never log secret keys, passphrases, decrypted message content, or full event JSON above `trace` level. Never log a public key next to an onion address at `info` level or above. |

---

## 1. Scope

### 1.1 Goals

- One desktop application that covers a person's social and working life online: feed, comments, likes, direct messages, group chats with channels, communities, and later media.
- Anonymity by default. Users are pseudonymous key pairs. Their network location is hidden from relays, from other users, and from network observers.
- Ungovernable as a network. Anyone can run a relay. No relay is special. No single relay can delete a user or forge content.
- Usable. One install, no proxy configuration, an interface that responds instantly because it reads local data.
- Small enough to run a relay on a Raspberry Pi; scalable by adding relays.

### 1.2 Non-goals

- Interoperating with the public (clearnet) Nostr network.
- A web client or browser extension.
- Payments, tips, or any wallet integration.
- Identity verification of any kind.
- Push notifications, online presence, typing indicators, read receipts.
- Global search or global "trending". There is no global view by design.
- Defeating an adversary who controls the user's device.

### 1.3 Decisions already made by the owner

Do not reopen these without asking.

| Topic | Decision |
|---|---|
| Language | Rust for everything. |
| Protocol | Nostr event format and the specs listed in section 6, on a private network of onion-service relays, with the stricter privacy rules of section 6.3. |
| Anonymity network | Tor first. I2P later, behind the same transport interface. |
| Tor on the client | Embedded Arti (the Tor Project's Rust implementation). |
| Tor on the relay | The standard `tor` daemon publishes the onion service (see section 8.4 for why not Arti). |
| Local storage | SQLite, encrypted with SQLCipher. Local-first: the UI only reads local data. |
| Group encryption | MLS for every group chat from the start, through the Marmot protocol and its Rust kit (MDK). |
| 1:1 messages | Nostr gift-wrapped private messages (NIP-17). |
| Process model | A core daemon owns keys, database, and network. The UI is a separate process with no network access. |
| UI toolkit | iced (pure Rust, GPU-rendered, no web engine, no HTTP client in its dependency tree). Not Tauri, not Electron. (GPUI was the first choice; it always links an HTTP client, see DECISIONS.md 2026-11-23.) |
| First platform | Linux desktop, Fedora 44 KDE on Wayland. Mobile later with native UIs over the same Rust core. |
| Media | Last phase. Text only until then. |

### 1.4 Glossary for the owner

| Term | Meaning |
|---|---|
| Event | A small signed JSON object. Every post, like, profile, and message envelope is one. |
| Kind | A number in each event that says what type it is. |
| Relay | A simple server that stores events and returns them on request. |
| Onion service | A server reachable only inside Tor, with an address ending in `.onion`. Neither side learns the other's location. |
| Circuit | One path through Tor. Traffic on different circuits is hard to link. |
| Gift wrap | An encrypted envelope signed by a throwaway key, so a relay cannot see who sent it. |
| MLS | Messaging Layer Security, an IETF standard for encrypted group chat that scales to large groups. |
| NIP / MIP | A numbered Nostr / Marmot specification document. |

---

## 2. Threat model

### 2.1 Adversaries the design must resist

| Adversary | What they can do | What they must not learn or achieve |
|---|---|---|
| Relay operator (curious or malicious) | Sees every event and every connection to their relay. Can drop, delay, or withhold events. | A user's network location. Who sent a DM or group message. Who is in a group. Which identity a read-only connection belongs to. They must not be able to forge or alter events. |
| Several relay operators colluding | Same, across relays. | Same. Timing correlation across relays is a known residual risk (section 17). |
| Local network observer or ISP | Sees that the user talks to Tor (or to a bridge). | Which relays, which identity, any content. |
| Other users | See public events. Can send anything to anyone. | Network location. Links between a person's separate identities. Private follow lists. |
| Spammer or flooder | Unlimited free key pairs, no IP to block. | Must not be able to take a relay down cheaply or make feeds unusable. |
| Someone who seizes a powered-off device | Reads the disk. | Keys, messages, contacts, or reading history. |

### 2.2 Out of scope

- A global passive adversary who watches both ends of Tor circuits and correlates timing.
- Malware or a hostile user on the same machine while the vault is unlocked.
- Writing-style analysis, activity-time analysis, and users identifying themselves in what they write.
- Vulnerabilities in Tor itself.

The UI must never claim more than this. Any in-app security description must state these limits.

---

## 3. Invariants

These hold in every phase. A change that breaks one is a bug, whatever else it achieves. Each has an automated check where one is possible (section 14).

| # | Invariant |
|---|---|
| INV-1 | **Onion-only networking.** Every byte the client sends goes through `ungov-transport` to a v3 onion service. No DNS lookups, no clearnet connections, no fallback of any kind. |
| INV-2 | **One network owner.** On the client, only the `cored` process can open network connections. The UI and the CLI cannot. |
| INV-3 | **Keys stay in the core.** Secret keys never cross the IPC boundary, are never logged, and are never written to disk unencrypted. |
| INV-4 | **Content never causes a fetch.** Nothing inside an event (a link, an image address, a relay hint, a profile field) triggers a network request on its own. |
| INV-5 | **Verify before trust.** An event's ID and signature are checked before it is stored, displayed, or forwarded. |
| INV-6 | **Identities are unlinkable.** Two identities in one vault never share a circuit or a connection, and are never referenced together in any event or request. |
| INV-7 | **One-time keys stay unlinked.** An event signed by a throwaway key is never sent over a connection that an identity has authenticated on or published on (section 7). |
| INV-8 | **Encrypted at rest.** Everything the client stores is inside an encrypted database, except Tor's own state, the vault header, and a config file that holds no identities, relays, or content. |
| INV-9 | **No phone-home.** No analytics, crash upload, update check, time sync, or any other automatic request that this guide does not list. |
| INV-10 | **No custom cryptography** (rule R-3). |
| INV-11 | **Development shortcuts cannot ship.** The loopback transport and plain TCP listeners exist only behind a `dev` cargo feature, and a release build with that feature fails to compile. |

---

## 4. Architecture

### 4.1 Processes

```
 CLIENT MACHINE                                         RELAY MACHINE
 ┌──────────────┐  Unix socket   ┌───────────────────┐
 │ ungov-app    │◄──────────────►│ ungov-cored       │
 │ (iced UI)    │  JSON-RPC      │  vault            │
 │ no network   │                │  store (SQLCipher)│
 └──────────────┘                │  ingest · sync    │
 ┌──────────────┐  same socket   │  outbox · ipc     │
 │ ungov-cli    │◄──────────────►│        │          │
 │ no network   │                │  ungov-transport  │
 └──────────────┘                │  (embedded Arti)  │
                                 └────────┬──────────┘
                                          │ Tor circuits to .onion only
                                          ▼
                                 ┌───────────────────┐
                                 │ tor daemon        │  publishes the onion service
                                 │   │ Unix socket   │
                                 │   ▼               │
                                 │ ungov-relayd      │  Nostr relay + SQLite
                                 └───────────────────┘
```

- `ungov-cored` is the only client process with keys or network access.
- `ungov-app` and `ungov-cli` are thin clients of the same local API. The CLI is the first "UI" and remains as a debugging tool.
- `ungov-relayd` never opens a public port. It listens on a Unix socket that the local `tor` daemon forwards onion traffic to.

### 4.2 Workspace layout

```
ungov/
├── Cargo.toml                 # workspace; all versions pinned here
├── Cargo.lock                 # committed
├── rust-toolchain.toml
├── clippy.toml                # disallowed methods/types (section 14.2)
├── deny.toml                  # banned crates, licences, advisories
├── CHANGELOG.md
├── docs/
│   ├── IMPLEMENTATION_GUIDE.md   # this file
│   ├── DECISIONS.md              # pinned versions, VERIFY results, conflicts
│   └── specs/                    # vendored spec texts at pinned commits
├── crates/
│   ├── ungov-proto/       # onion URL types, event helpers, validation, PoW, policy
│   ├── ungov-transport/   # Transport trait; Arti, SOCKS, loopback (dev) backends
│   ├── ungov-relay/       # relay logic as a library
│   ├── ungov-relayd/      # relay binary + relayctl admin tool
│   ├── ungov-core/        # client logic: vault, store, ingest, sync, features
│   ├── ungov-cored/       # client daemon binary + IPC server
│   ├── ungov-ipc/         # IPC message types and a client; no network deps
│   ├── ungov-cli/         # command-line client of the IPC API
│   ├── ungov-app/         # iced desktop UI (phase 5)
│   └── ungov-sandbox/     # network sandbox: bubblewrap + seccomp (phase 9; no network deps)
├── tests/                 # cross-crate integration tests
├── fuzz/                  # cargo-fuzz targets
└── benches/
```

### 4.3 Dependency rules between crates

- `ungov-app` and `ungov-cli` depend on `ungov-ipc` only (plus UI or argument-parsing crates). They must not depend, even transitively, on `ungov-transport`, `arti-client`, any `tor-*` crate, `tokio-tungstenite`, `hyper`, or any HTTP client. A CI check enforces this (section 14.2).
- Only `ungov-transport` may create sockets to anything other than a local Unix socket.
- `ungov-proto` has no I/O at all.

---

## 5. Technology choices

Owner's rule: every dependency is on its newest stable release. Pin the newest of each at the start of phase 0, record it in `docs/DECISIONS.md`, and at the start of every later phase update all pins to the newest stable releases (run `./ci.sh`, record the new versions) before writing that phase's code. No dependency may hold another one back on an old version, and no part of the program may use an older copy of a library than the rest. The only exception is a major issue (it does not build, it breaks an invariant of section 3, or it has a known vulnerability): then stop and ask the owner (R-7) and record the outcome in `docs/DECISIONS.md`.

| Purpose | Choice | Notes |
|---|---|---|
| Nostr primitives | `nostr` crate (rust-nostr) | Always the newest stable release (0.45.7 when phase 0 ran); it describes itself as alpha with breaking API changes. Use it for event types, IDs, signatures, filters, NIP-44, NIP-49, NIP-59, and PoW. Enable only the feature flags you need; do not enable an "all NIPs" flag. **VERIFY** feature names. |
| Nostr client SDK | **Not used** | Do not depend on `nostr-sdk` or `nostr-relay-pool`. Their connection pooling and automatic behaviours (for example automatic relay authentication) conflict with section 7. We write a thin sync layer over our own transport. |
| Set reconciliation | `negentropy` crate | For NIP-77. **VERIFY** it matches the protocol version in the vendored NIP-77. |
| Group encryption | MDK (Marmot Development Kit) | Pinned by git revision (owner, 2026-11-27; refreshed 2026-12-05): MDK tag `v0.21.0`, crates `cgka-traits`, `cgka-engine`, `storage-sqlite` and `transport-nostr-peeler`; the crates.io release (`mdk-core` 0.8.0) is outdated and tied to `nostr` 0.44. The workspace has exactly one `nostr` (crates.io `0.45.10` via `[patch]`, owner 2026-12-01) and never walls MDK off behind a module. Our own crates use only the newest version of every library; older majors that MDK pulls in underneath are allowed and listed in DECISIONS.md (owner, 2026-11-28). If a newer MDK cannot build against the newest `nostr`, that is a major issue: stop and ask the owner (R-7). Use only the protocol and storage crates. Never use any MDK component that opens relay connections itself. **VERIFY** the crate layout, source and `nostr` requirement again at each `/phase-start`. |
| Tor client | `arti-client` | 2.6+ on the design date. Features needed: onion-service client, vanguards, bridges and pluggable transports, tokio runtime. **VERIFY** feature names and defaults. |
| Tor onion-service host | System `tor` daemon | See section 8.4. |
| Async runtime | `tokio` | |
| WebSocket | `tokio-tungstenite` | Client side must use the function that wraps an existing stream (`client_async` or equivalent). `connect_async` is forbidden because it resolves DNS and opens TCP itself. |
| HTTP (relay info only) | `hyper` low-level connection API | Over a transport stream. No `reqwest`, no `ureq`, no connection pools. |
| Database | `rusqlite` with bundled SQLCipher | **VERIFY** the feature name (`bundled-sqlcipher-vendored-openssl` or current equivalent). WAL mode. |
| Key derivation | `argon2`, `hkdf`, `sha2` | |
| Vault key wrapping | `chacha20poly1305` (XChaCha20-Poly1305) | Only for wrapping the data key in the vault header. |
| Secret hygiene | `zeroize`, `secrecy` | |
| Serialisation | `serde`, `serde_json`, `toml` | |
| Errors and logs | `thiserror`, `tracing` | |
| CLI | `clap` | |
| UI | `iced` | Published on crates.io, pre-1.0, breaking changes between minor versions. Pin an exact version, `default-features = false`, Wayland backend only. |
| Tooling | `cargo-deny`, `cargo-audit`, `cargo-nextest`, `cargo-fuzz`, `proptest`, `criterion` | |

---

## 6. Protocol profile

`ungov` speaks Nostr on the wire. This section lists exactly which specs are used, which are forbidden, and the extra rules applied on top.

Spec sources (vendor these into `docs/specs/` at a pinned commit in phase 0):

- Nostr NIPs: `https://github.com/nostr-protocol/nips` (each spec is `<number>.md`).
- Marmot spec: `https://github.com/marmot-protocol/marmot`.
- MDK: `https://github.com/marmot-protocol/mdk`.
- Blossom (phase 8): the BUD documents referenced by NIP-B7.

### 6.1 Specs in use

| Spec | Used for | Phase |
|---|---|---|
| NIP-01 | Event format, IDs, signatures, filters, the `EVENT`/`REQ`/`CLOSE`/`EOSE`/`OK`/`CLOSED`/`NOTICE` messages, storage classes (regular, replaceable, addressable, ephemeral). | 1 |
| NIP-09 | Deletion requests (kind 5). | 1 |
| NIP-11 | Relay information document, including advertised limits. | 1 |
| NIP-13 | Proof of work on events. | 1 |
| NIP-40 | Expiration tag. | 1 |
| NIP-10 | Reply threading for text notes. | 3 |
| NIP-19 | Human-readable encodings (`npub`, `nprofile`, `nevent`, `naddr`) for display and sharing. | 3 |
| NIP-25 | Reactions (kind 7) as likes and votes. | 3 |
| NIP-51 | Lists with private (self-encrypted) items: mute list, follow-set backup. | 3 |
| NIP-65 | Relay list (kind 10002). | 3 |
| NIP-77 | Negentropy sync (`NEG-OPEN`, `NEG-MSG`, `NEG-CLOSE`, `NEG-ERR`). | 3 |
| NIP-42 | Relay authentication, used only to protect DM inboxes. | 4 |
| NIP-44 | Versioned encryption (use the latest version the spec defines). | 4 |
| NIP-49 | Passphrase-encrypted secret key export (`ncryptsec`). | 4 |
| NIP-59 | Seals and gift wraps. | 4 |
| NIP-17 | Private direct messages (kinds 14, 15 inside 13 inside 1059; inbox relay list kind 10050). | 4 |
| Marmot spec (`foundation/`, `protocol-core/`, `app-components/`, `transports/nostr.md`; replaces MIP-00 to MIP-03, see its `mip-coverage.md`) | MLS group chat over Nostr. | 6 |
| NIP-78 | Application data kind 30078, used only **inside** encrypted group messages for the channel directory. | 6 |
| NIP-22 | Comments (kind 1111). | 7 |
| NIP-72 | Communities (kind 34550 definitions, kind 4550 approvals). | 7 |
| NIP-56 | Reports (kind 1984), used as moderator "hide" signals. | 7 |
| NIP-68, NIP-B7, Blossom BUDs, Marmot MIP-04 | Picture posts and hash-addressed media. | 8 |

Note on NIP-72: the upstream repository marks it "unrecommended" and points to NIP-29. We use NIP-72 on purpose. NIP-29 makes the relay the authority over group membership and moderation, which contradicts the goal that no relay governs anything. Vendor the NIP-72 text at the pinned commit and implement that.

### 6.2 Event kinds

**Visible on relays**

| Kind | Meaning | Signed by | Connection class (section 7) |
|---|---|---|---|
| 0 | Profile metadata | identity | Identity |
| 1 | Text note or reply | identity | Identity |
| 5 | Deletion request | identity | Identity |
| 7 | Reaction (like, vote) | identity | Identity |
| 1111 | Comment (community posts and replies) | identity | Identity |
| 1984 | Report (moderator hide signal) | identity | Identity |
| 4550 | Community post approval | moderator identity | Identity |
| 34550 | Community definition | owner identity | Identity |
| 10000 | Mute list (private items only) | identity | Identity |
| 10002 | Relay list | identity | Identity |
| 10050 | DM inbox relay list | identity | Identity |
| 30000 | Follow-set backup (private items only) | identity | Identity |
| 30443 | MLS key package, published to the write relays of the identity's kind 10002 list | identity | Identity |
| 1059 | Gift wrap (carries DMs and group welcomes) | one-time key | Oneshot to send, Identity to receive |
| 445 | MLS group event | one-time key | Groups |
| 22242 | Relay authentication | identity | Identity; never stored |
| 20, 10063 | Picture post, media server list | identity | Identity (phase 8) |

**Never visible on relays in the clear** (relays must reject them if received bare): 13 (seal), 14 (chat message), 15 (file message), 444 (MLS welcome), and the inner events of group chats (kind 9 chat messages, kind 7 reactions, kind 30078 channel directory).

**VERIFY** every kind number against the vendored specs before use. The Marmot kinds in particular have changed over time: kind 10051 (a separate key-package relay list) and legacy kind 443 were removed from the Marmot spec before phase 1 and must not be used.

### 6.3 Hardening profile

Nostr was designed for censorship resistance, not anonymity. These rules close the gaps. They override spec defaults (rule R-2).

| # | Rule |
|---|---|
| P-1 | **Onion-only addresses.** The only relay URL form accepted anywhere is `ws://<56 base32 chars>.onion[:port][/path]`, with the v3 address checksum and version byte validated. `wss://`, IP addresses, and ordinary hostnames are rejected at parse time. Implement this as a type (`OnionUrl`) that cannot be constructed any other way, and use that type in every API that takes a relay address. |
| P-2 | **Inert content.** Event content is rendered as plain text. Links are shown as text and can be copied. They are never fetched, previewed, or opened in a browser by the app. |
| P-3 | **Forbidden features.** Do not implement, request, or publish: NIP-05 identifiers; lightning or zap fields and NIP-57; NIP-46 remote signing; NIP-96/98 HTTP uploads; NIP-50 relay search; link previews; remote avatars or banners (until phase 8, and then onion media servers only); the `client` tag; NIP-29 relay-managed groups; public follow lists (kind 3). |
| P-4 | **Private social graph.** Follows and mutes live in the local database. Optional backup uses NIP-51 lists whose items are all in the encrypted `content`, never in public tags. Never request other people's kind 3 events. |
| P-5 | **Coarse public timestamps.** `created_at` on events signed by an identity is rounded down to the preset's granularity (section 6.4). Seals and gift wraps use the randomised timestamps NIP-59 specifies. Inner (encrypted) messages keep exact time. |
| P-6 | **Publish jitter.** Events wait a random delay in the outbox before sending (section 6.4). Each identity and each connection class draws its delays independently. |
| P-7 | **Hints are untrusted.** Relay hints inside tags are used only if they parse as `OnionUrl`, and only as candidates for the user to add or for Oneshot lookups. They never cause an automatic long-lived connection. Write only onion hints, or none. |
| P-8 | **Uniform handshake.** WebSocket and HTTP requests send the minimum required headers. No `User-Agent`, no `Origin`, no cookies. All clients must look the same on the wire. |
| P-9 | **Kind allowlist.** The client stores and forwards only the kinds in section 6.2. Relays accept only an operator-configured allowlist that defaults to the same set. |
| P-10 | **Proof of work everywhere.** Every published event carries NIP-13 proof of work at least as high as the target relay advertises. The one exception is kind 445: the Marmot spec allows no tag on it but `expiration`, so it cannot carry a nonce, and relays require none on it (owner, 2026-11-28). The client also applies its own minimum when counting likes or showing content from unknown authors. |
| P-11 | **No cross-identity actions.** The app never tags, follows, messages, or mentions one local identity from another automatically, and never batches their publishes together. |

### 6.4 Privacy presets

A user-facing setting. The default is Balanced.

| Preset | Public publish delay | `created_at` rounding | DM and group send delay |
|---|---|---|---|
| Fast | 0–2 s | 60 s | 0–0.5 s |
| Balanced | 2–20 s | 60 s | 0–3 s |
| Paranoid | 30–300 s | 300 s | 5–60 s |

Delays are drawn uniformly at random per event per target relay.

---

## 7. Connection classes and linkability

A relay can link everything that happens on one connection, and probably everything on one circuit. The client therefore splits its traffic into classes. Each class uses its own Tor circuit isolation.

| Class | Lifetime | May authenticate (NIP-42) | Used for | Never used for |
|---|---|---|---|---|
| **Identity** | Long-lived, one per (identity, relay) | Yes | Publishing events signed by the identity key. Reading the identity's own gift-wrap inbox (`kinds:[1059]`, `#p:[self]`). | Anything signed by a one-time key. Reading the public feed. Looking up other people. |
| **Feed** | Long-lived, one per (identity, relay) | Never | Reading public content: profiles, notes, reactions, relay lists, communities. Negentropy sync of public data. | Publishing anything. |
| **Groups** | Long-lived, one per (identity, relay) by default | Never | Subscribing to group events (`kinds:[445]`, `#h:[…]`) and publishing them. | Anything signed by the identity key. |
| **Oneshot** | One short task, then closed and its circuit retired | Never | Sending gift wraps to other people's inbox relays and the self-copy to one's own. Fetching another person's inbox list, relay list, or key package just before messaging or inviting them. | Anything long-lived. |

Rules:

1. Isolation keys are derived per (identity, class, relay) from a random value generated at daemon start, so they are not stable across restarts. Oneshot uses a fresh random key every time.
2. If a relay sends an `AUTH` challenge on a Feed, Groups, or Oneshot connection, do not answer it. If the relay then refuses service, record that and move on.
3. The Feed class reveals a set of followed authors to the relay as a pseudonymous reader. To reduce this, split author filters across relays according to each author's relay list, and offer a per-relay "broad sync" mode that downloads everything of the allowed public kinds and filters locally (sensible for small relays).
4. An optional setting isolates the Groups class per group instead of per identity. It costs one circuit per group per relay. Default off.
5. A single relay can still correlate the timing of an identity's activity with a Oneshot arrival. The publish jitter (P-6) is the mitigation; section 17 records the residual risk.

---

## 8. Transport layer (`ungov-transport`)

### 8.1 Interface

Illustrative; adapt names to taste.

```rust
/// A validated address on an anonymity network. Only constructible by parsing.
pub enum PeerAddr {
    OnionV3(OnionV3Addr),
    // I2pB32(I2pAddr) is added in a later phase.
}

/// Streams opened with different keys must never share a circuit.
/// Streams opened with the same key may.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct IsolationKey([u8; 32]);

#[async_trait::async_trait]
pub trait Transport: Send + Sync + 'static {
    async fn connect(
        &self,
        addr: &PeerAddr,
        port: u16,
        isolation: &IsolationKey,
    ) -> Result<Box<dyn AnonStream>, TransportError>;

    /// Bootstrap progress and health, for the UI.
    fn status(&self) -> tokio::sync::watch::Receiver<TransportStatus>;

    /// Stop using circuits tied to this key (after a Oneshot task, or when an identity is deleted).
    /// Arti 0.48 cannot close them on demand: the key gets new circuits from now on, and the old
    /// ones close when their streams end or go idle (docs/DECISIONS.md, 2026-11-20).
    async fn retire(&self, isolation: &IsolationKey);
}

pub trait AnonStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin {}
```

Everything above this crate (WebSocket, HTTP for NIP-11, sync) takes a `dyn Transport` and never touches sockets.

### 8.2 Backends

| Backend | When | Notes |
|---|---|---|
| `ArtiTransport` | Default on the client | Embeds `arti-client`. State and cache under the app data directory. Maps each `IsolationKey` to Arti's stream isolation (an isolated client handle or an isolation token per key). **VERIFY** that onion-service circuits honour isolation, and that vanguards are enabled in the pinned version. |
| `SocksTransport` | Fallback; hardened mode (`ungov-cored --tor-socks <path>`, phase 9); relay-side outbound connections later | Speaks SOCKS5 to a `tor` daemon over a Unix socket. Maps each `IsolationKey` to unique SOCKS credentials so Tor isolates the streams. In hardened mode the daemon runs in the same sandbox as the UI (section 12.1) and can reach nothing but that socket; bridges then belong in tor's configuration. |
| `LoopbackTransport` | Tests and local development only | Maps fake onion addresses to local Unix sockets or loopback ports. Compiled only with the `dev` feature (INV-11). |

### 8.3 Client requirements

- Start bootstrapping as soon as the vault unlocks. Publish progress through `status()`.
- Persist Tor state between runs so later starts are fast.
- Reconnect with exponential backoff and random jitter. Send WebSocket pings at a randomised interval (60–120 s) to keep circuits warm.
- **Bridges.** On networks that block Tor, direct connections fail. Support bridge lines and pluggable-transport binaries in configuration from phase 2, and expose them in the UI in phase 5. **VERIFY** the Arti features and the Fedora package that provides the obfs4 or equivalent transport binary.
- Never fall back to a direct connection when Tor is unavailable. Show the state and keep working from local data.

### 8.4 Relay hosting

The relay's onion service is published by the system `tor` daemon, which forwards to a Unix socket owned by `ungov-relayd`.

Reason: on the design date, Arti's own onion-service hosting document (`doc/OnionService.md` in the Arti repository) still described Arti-hosted services as suitable for testing and experimentation only. Other sources say important pieces such as vanguards have since shipped, so that document may be partly out of date. Until the Tor Project removes the warning, use the `tor` daemon. Re-check in phase 2; switching to Arti hosting requires human approval.

Example `torrc` fragment (**VERIFY** each option against the installed tor version):

```
HiddenServiceDir /var/lib/tor/ungov_relay/
HiddenServiceVersion 3
HiddenServicePort 80 unix:/run/ungov-relay/relay.sock
HiddenServiceEnableIntroDoSDefense 1
HiddenServicePoWDefensesEnabled 1
HiddenServiceMaxStreams 8
HiddenServiceMaxStreamsCloseCircuit 1
```

Notes:

- The relay's address is the contents of `hostname` in that directory; its URL is `ws://<address>.onion`.
- Never enable any "single hop" or "non-anonymous" onion-service mode.
- On Fedora, SELinux stops `tor` from connecting to a Unix socket outside its own directories. The project ships a small local policy module (`deploy/selinux/ungov_relay.te`, see `docs/OPERATOR.md`). Do not bind the relay to TCP instead: a TCP listener in a release build breaks INV-11.
- The firewall needs no inbound rule. The relay machine makes outbound connections only.

---

## 9. Relay (`ungov-relay`, `ungov-relayd`)

A relay stores events and returns them on request. It is deliberately simple, holds no user accounts, and trusts nothing it receives.

### 9.1 Listener

- Default: a Unix socket speaking HTTP/1.1 with WebSocket upgrade. Mode 0660 in a setgid directory (`/run/ungov-relay`, 2750, group `toranon`), so tor reaches it through its primary group (tor drops supplementary groups). The admin socket lives in a separate 0700 directory (`docs/DECISIONS.md`, 2026-11-20).
- The same endpoint answers a plain `GET` with header `Accept: application/nostr+json` by returning the NIP-11 document.
- The server code must accept any `AsyncRead + AsyncWrite` stream, so tests can drive it in-process.
- A `--dev-listen 127.0.0.1:<port>` flag exists only with the `dev` feature.

### 9.2 Messages

| Direction | Messages |
|---|---|
| Client to relay | `EVENT`, `REQ`, `CLOSE`, `AUTH`, `NEG-OPEN`, `NEG-MSG`, `NEG-CLOSE` |
| Relay to client | `EVENT`, `EOSE`, `OK`, `CLOSED`, `NOTICE`, `AUTH`, `NEG-MSG`, `NEG-ERR` |

Use the standard machine-readable prefixes in `OK` and `CLOSED` reasons: `duplicate:`, `pow:`, `blocked:`, `rate-limited:`, `invalid:`, `restricted:`, `auth-required:`, `error:`.

### 9.3 Accepting an event

Run these checks in this order and stop at the first failure. Cheap checks come first so floods cost the relay little.

1. Message size within `max_message_bytes`.
2. JSON parses and has the exact event shape: an object with exactly the seven NIP-01 fields (`id`, `pubkey`, `created_at`, `kind`, `tags`, `content`, `sig`) and nothing else. The relay checks this itself, because the `nostr` crate's event parser silently ignores unknown fields.
3. Kind is in the allowlist. Kinds 13, 14, 15, 444 are always rejected.
4. Per-kind content and tag-count limits.
5. `created_at` is not more than `created_at_future_secs` ahead of the relay clock. There is **no lower bound**: gift wraps are backdated by design and sync delivers old events.
6. Expiration tag (NIP-40) is not already in the past.
7. Event ID already known: reply `OK true` with `duplicate:` and stop.
8. The same event was rejected recently: reject. The in-memory cache is keyed by a hash of the whole event, not by its claimed ID, so a forged copy cannot block the real event.
9. Proof-of-work difficulty, counted from the ID, meets the minimum for that kind. If the event commits to a target difficulty in its nonce tag, that target must also meet the minimum.
10. Rate limits for the connection and for the author key.
11. Recompute the ID from the canonical serialisation and compare.
12. Verify the signature.
13. Apply storage semantics and write.

Storage semantics follow NIP-01: regular events are kept; replaceable kinds keep only the newest per (author, kind); addressable kinds keep the newest per (author, kind, `d` tag); ephemeral kinds are relayed to live subscribers and not stored. On a timestamp tie, keep the lowest ID.

Deletion (NIP-09): a kind 5 event removes the referenced events that have the same author, and is itself kept so the deleted events cannot be re-inserted. For gift wraps, a deletion request from the authenticated recipient named in the `p` tag removes the wrap. **VERIFY** the exact rule in NIP-59 and NIP-17.

### 9.4 Serving requests

- Translate each filter to an indexed SQL query. Several filters in one `REQ` are a union. Order by `created_at` descending, then ID ascending. Apply `limit` to the stored-events phase only.
- Clamp `limit` to `max_limit`. A filter with no `limit` gets `default_limit`.
- After `EOSE`, push newly accepted matching events to the subscription.
- Reject filters that are too broad to serve cheaply if the operator enables that option (for example, no `kinds`, `authors`, `ids`, or tag constraint).
- NIP-77: implement negentropy over the same filter-to-query path, with a cap on the number of IDs per session.

### 9.5 Authentication policy (NIP-42)

Authentication exists for one purpose: keeping inbox metadata away from third parties.

- Send an `AUTH` challenge when a connection opens. The `relay` tag must name the relay's own onion address, `info.onion` in `relay.toml`; without it every `AUTH` is refused.
- Kind 1059 events are returned only to a connection authenticated as the key named in the `p` tag, and only when the filter's `#p` is exactly that key. This applies to `REQ` and to negentropy.
- A `REQ` that asks only for kind 1059 without authentication gets `CLOSED` with `auth-required:`. A mixed `REQ` simply omits kind 1059 results.
- Writing kind 1059 never requires authentication (the sender is anonymous by design) but always requires proof of work.
- Nothing else requires authentication.

### 9.6 Limits and defaults

All configurable in `relay.toml` and advertised through NIP-11 where the spec has a field.

| Setting | Default |
|---|---|
| `max_message_bytes` | 2098176 (the largest event and its frame) |
| `max_event_bytes` | 65536; kinds 445 and 1059: 2097152 (Marmot: a welcome carries the group's member tree); kind 30443: 262144 |
| `max_content_bytes` | kind 0: 8192; kinds 1 and 1111: 16384; kind 7: 1024 |
| `max_event_tags` | 2000 |
| `max_subscriptions` per connection | 20 |
| `max_live_values` per connection (IDs, authors, kinds and tag values in all its subscriptions, counted after kind 1059 scoping) | 10000 |
| `max_filters` per `REQ` | 10 |
| `default_limit` / `max_limit` | 100 / 500 |
| `created_at_future_secs` | 900 |
| `max_negentropy_records` per NIP-77 session | 100000 |
| `max_negentropy_sessions` per connection / `max_negentropy_items_total` per relay | 2 / 2000000 |
| `min_pow` | 16 bits; kind 1059: 20 bits; kind 445: 0 (P-10). Above 64 KiB of content, one bit less per fourfold size (`ungov_proto::pow::required_bits`; owner, 2026-11-30) |
| Adaptive `min_pow` (`pow.adaptive`) | On. Every 60 s window: more than 600 events of adapting kinds passing the signature check add a bit; 3 windows in a row under 150 take one away; at most 24 bits (the client's re-mine cap). Kinds with a minimum of 0 and kind 1059 never adapt (owner, 2026-12-06). A refusal only for the load is not remembered as rejected. NIP-11 `min_pow_difficulty` shows the current default |
| Events per connection | 30 per minute, burst 10 |
| `REQ` per connection | 60 per minute |
| Events per author key | 120 per hour |
| Bytes of large kinds (those with their own larger `max_event_bytes`: 445, 1059, 30443) | 8 MiB per minute per connection; 1 GiB per hour for the whole relay (PoW prices events, not bytes; owner, 2026-11-30) |
| Messages other than `EVENT` | at most 262144 bytes |
| One `REQ`'s answer | at most 32 MiB of event text, newest first (8 queries at once); a client pages on with `until` |
| Live events queued per connection | 256 messages and 4 MiB; a send waits up to `send_wait_secs` (60) for the client to take a message, then the connection closes |
| `max_connections` | 2000 |
| Idle timeout | 10 minutes without any frame |
| Retention | unlimited; kinds 445 and 1059: 90 days |

These are starting values. Tune them from measurements in phase 9.

### 9.7 Robustness

- **Backpressure.** Each connection has a bounded outbound queue. If it fills, close the slowest subscription with `CLOSED rate-limited:`; if it fills again, close the connection. Never buffer without bound.
- **Single writer.** One writer task owns the SQLite write connection and group-commits batches. Readers use a pool of read-only connections.
- **Live index.** Live subscriptions are filed relay-wide under each filter's most selective constraint (`ids`, `authors`, the tag letter with the fewest values, `kinds`, or a broad list), so a new event is matched only against filters that could match it; candidates are confirmed with the full filter. Each connection has an inbox of 1024 matched events and the same byte budget as its outbound queue (4 MiB); one that overflows is closed as too slow. A subscription is checked against its current filters again when an event is delivered.
- **Caches.** An in-memory set of recently seen event IDs and one of recently rejected events (keyed by a hash of the whole event), both bounded.
- **Expiry and retention.** A background task deletes expired events (NIP-40) and events past retention.
- **Logging.** By default, log only aggregate counters. There are no IP addresses to log; do not log per-connection activity or public keys at `info`.

### 9.8 Operator tools (`relayctl`)

Over a separate admin Unix socket (mode 0600):

- `stats` — counts, sizes, rates, queue depths.
- `ban-key <pubkey>` / `unban-key` — refuse events from a key on this relay.
- `delete-event <id>` — remove one event from this relay.
- `set` — change limits, allowlist, retention, minimum PoW at runtime.
- `export` / `import` — JSON-lines dump and load.

These affect one relay only. They exist because each operator is responsible for what their machine stores.

### 9.9 Storage schema (starting point)

```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;

CREATE TABLE event (
  rowid       INTEGER PRIMARY KEY,
  id          BLOB NOT NULL UNIQUE,      -- 32 bytes
  pubkey      BLOB NOT NULL,             -- 32 bytes
  created_at  INTEGER NOT NULL,
  kind        INTEGER NOT NULL,
  d_tag       TEXT,                      -- addressable kinds only
  expires_at  INTEGER,
  raw         BLOB NOT NULL              -- canonical JSON as received
);
CREATE INDEX event_author_kind_time ON event (pubkey, kind, created_at DESC);
CREATE INDEX event_kind_time        ON event (kind, created_at DESC);
CREATE INDEX event_time             ON event (created_at DESC);
CREATE INDEX event_expiry           ON event (expires_at) WHERE expires_at IS NOT NULL;
CREATE UNIQUE INDEX event_addressable ON event (pubkey, kind, d_tag) WHERE d_tag IS NOT NULL;

CREATE TABLE tag (                      -- single-letter tags only
  event_rowid INTEGER NOT NULL REFERENCES event(rowid) ON DELETE CASCADE,
  name        TEXT NOT NULL,
  value       TEXT NOT NULL,
  created_at  INTEGER NOT NULL
);
CREATE INDEX tag_lookup ON tag (name, value, created_at DESC);

CREATE TABLE deleted (id BLOB NOT NULL, pubkey BLOB NOT NULL, PRIMARY KEY (id, pubkey));
CREATE TABLE banned_key (pubkey BLOB PRIMARY KEY, note TEXT);
```

Handle the uniqueness of replaceable kinds in code or with a second partial index; the schema above shows the idea, not the final form.

---

## 10. Client core (`ungov-core`, `ungov-cored`)

### 10.1 Files

| Path | Contents | Encrypted |
|---|---|---|
| `$XDG_DATA_HOME/ungov/vault.json` | KDF parameters, salt, wrapped data key | Header is plain; the key inside is wrapped |
| `$XDG_DATA_HOME/ungov/main.db` | Everything in section 10.3 | SQLCipher |
| `$XDG_DATA_HOME/ungov/mls/<identity id>.db` | MLS group state (MDK storage), one database per identity | SQLCipher |
| `$XDG_DATA_HOME/ungov/tor/` | Arti state and cache | No (contains no user content) |
| `$XDG_CONFIG_HOME/ungov/config.toml` | Privacy preset, bridges, UI preferences | No (contains no identities or relays) |
| `$XDG_RUNTIME_DIR/ungov/core.sock` | IPC socket | — |

Directories are mode 0700. Relay lists and identities live in the database, not in the config file.

### 10.2 Vault

- First run: the user chooses a passphrase. Generate a random 32-byte data key. Derive a wrapping key from the passphrase with Argon2id (tune to about one second on the machine; never below 64 MiB memory and 3 passes; store the parameters). Wrap the data key with XChaCha20-Poly1305 and write `vault.json`.
- Derive sub-keys from the data key with HKDF-SHA256 and distinct labels: one for `main.db`, one for MLS, from which each identity's MLS database key is derived.
- The daemon starts **locked**: no database open, no network. `vault.unlock` opens the databases and starts Tor. `vault.lock` closes everything and zeroises keys.
- Changing the passphrase re-wraps the data key only.
- Disable core dumps for the process. Use `zeroize` and `secrecy` for every secret. Never pass secrets in arguments or environment variables.
- Identity secret keys are stored as rows in `main.db`. Export uses NIP-49 and requires the passphrase again. Import takes an `ncryptsec` and the passphrase it was encrypted with, which need not be the vault's.

### 10.3 Store schema (starting point)

```sql
CREATE TABLE identity (
  id INTEGER PRIMARY KEY, pubkey BLOB NOT NULL UNIQUE, seckey BLOB NOT NULL,
  label TEXT, created_at INTEGER NOT NULL
);
CREATE TABLE relay (
  id INTEGER PRIMARY KEY, url TEXT NOT NULL UNIQUE, info_json TEXT,
  last_ok_at INTEGER, fail_count INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE identity_relay (
  identity_id INTEGER NOT NULL, relay_id INTEGER NOT NULL,
  can_read INTEGER NOT NULL, can_write INTEGER NOT NULL, is_inbox INTEGER NOT NULL,
  PRIMARY KEY (identity_id, relay_id)
);

CREATE TABLE event (
  rowid INTEGER PRIMARY KEY, id BLOB NOT NULL UNIQUE, pubkey BLOB NOT NULL,
  created_at INTEGER NOT NULL, kind INTEGER NOT NULL, d_tag TEXT,
  raw TEXT NOT NULL, received_at INTEGER NOT NULL
);
CREATE INDEX event_author ON event (pubkey, kind, created_at DESC);
CREATE INDEX event_kind   ON event (kind, created_at DESC);
CREATE TABLE tag (
  event_rowid INTEGER NOT NULL REFERENCES event(rowid) ON DELETE CASCADE,
  name TEXT NOT NULL, value TEXT NOT NULL
);
CREATE INDEX tag_lookup ON tag (name, value, event_rowid);
CREATE TABLE seen_on (event_rowid INTEGER NOT NULL, relay_id INTEGER NOT NULL,
  PRIMARY KEY (event_rowid, relay_id));

CREATE TABLE follow (identity_id INTEGER NOT NULL, pubkey BLOB NOT NULL, petname TEXT,
  PRIMARY KEY (identity_id, pubkey));
CREATE TABLE mute (identity_id INTEGER NOT NULL, pubkey BLOB NOT NULL,
  PRIMARY KEY (identity_id, pubkey));

CREATE TABLE outbox (
  id INTEGER PRIMARY KEY, identity_id INTEGER NOT NULL, class TEXT NOT NULL,
  relay_id INTEGER NOT NULL, event_raw TEXT NOT NULL, not_before INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0, state TEXT NOT NULL, last_error TEXT
);
CREATE TABLE sync_state (
  identity_id INTEGER NOT NULL, relay_id INTEGER NOT NULL, class TEXT NOT NULL,
  filter_hash BLOB NOT NULL, last_synced_at INTEGER NOT NULL,
  PRIMARY KEY (identity_id, relay_id, class, filter_hash)
);

-- Derived data, rebuilt from `event` if lost
CREATE TABLE profile (pubkey BLOB PRIMARY KEY, event_rowid INTEGER NOT NULL,
  name TEXT, about TEXT, updated_at INTEGER NOT NULL);
CREATE TABLE thread_edge (child_rowid INTEGER PRIMARY KEY, parent_id BLOB, root_id BLOB);
CREATE INDEX thread_parent ON thread_edge (parent_id);
CREATE INDEX thread_root   ON thread_edge (root_id);
CREATE TABLE note_stat (event_rowid INTEGER PRIMARY KEY,
  reply_count INTEGER NOT NULL DEFAULT 0, like_count INTEGER NOT NULL DEFAULT 0);
CREATE TABLE dm_message (
  id INTEGER PRIMARY KEY, identity_id INTEGER NOT NULL, peer BLOB NOT NULL,
  rumor_id BLOB NOT NULL, sender BLOB NOT NULL, created_at INTEGER NOT NULL,
  content TEXT NOT NULL, state TEXT NOT NULL, UNIQUE (identity_id, rumor_id)
);
```

Group, community, and media tables are added in their phases. Add an FTS5 index over note and message text for local search.

### 10.4 Ingest pipeline

Every event from every source goes through one function:

1. Size and shape checks.
2. Kind allowlist (P-9).
3. Already stored? Record `seen_on` and stop.
4. Recompute the ID; verify the signature (INV-5). Mark verified so it is never checked again.
5. Sanity-check `created_at` (not far in the future).
6. Store the event and its tags; apply replaceable, addressable, and deletion semantics.
7. Update derived tables in the same transaction.
8. Emit a change notification for the IPC layer.

Encrypted kinds branch after step 4: gift wraps go to the DM or welcome handler, group events go to MDK. Decrypted results are stored in their own tables; the outer event is kept only as long as needed for deduplication.

### 10.5 Sync engine

For each unlocked identity and each of its relays, maintain the connections of section 7.

- **Catch-up.** On connect, reconcile with NIP-77 over the identity's standing filters (own events; followed authors' profiles, notes, and relay lists; reactions and replies to locally stored notes). If the relay lacks NIP-77, fall back to `REQ` with `since` set to the last sync time minus an overlap, paging backwards with `until`.
- **Live.** After catch-up, hold `REQ` subscriptions open for new events.
- **Inbox.** Gift wraps have randomised timestamps up to two days in the past. Always sync the inbox with negentropy, or with `since` at least three days before the last sync, and deduplicate by rumor ID.
- **On demand.** When the UI opens a thread or profile, fetch what is missing, batched and deduplicated.
- **Outbox.** Publishing writes rows to `outbox` and returns immediately. A worker sends each row after its `not_before` time on the connection class recorded in the row, waits for `OK`, and retries with backoff. An `OK false` with `pow:` triggers re-mining at the required difficulty; `rate-limited:` delays; other refusals are surfaced to the UI.
- **Repair.** When an event is on one of its author's write relays but missing from another (negentropy shows this directly), queue it for the relay that lacks it. The user's own events go on the Identity class. Events by other people go on the Oneshot class, because rebroadcasting them over an Identity connection would reveal whom the user reads. Never send one-time-key events on an Identity connection (INV-7).
- **Relay health.** Track failures per relay; back off; show state in the UI. Warn the user when an identity has fewer than three write relays.

### 10.6 Local API (IPC)

- Unix socket, mode 0600. On accept, check the peer's user ID matches the daemon's.
- JSON-RPC 2.0, one JSON object per line, maximum line length 1 MiB.
- Requests from clients, responses from the daemon, and daemon-initiated notifications for subscribed topics.
- Every method validates its input. No method accepts a URL to fetch, returns a secret key, or signs arbitrary caller-supplied event JSON.

Initial method set (extend per phase):

| Group | Methods |
|---|---|
| Status | `status.get`, `status.subscribe` |
| Vault | `vault.create`, `vault.unlock`, `vault.lock`, `vault.change_passphrase`, `vault.wipe` (needs passphrase; deletes all data, then the daemon exits) |
| Settings (phase 5) | `settings.get`, `settings.set` (privacy preset, bridges, retention; written to `config.toml`) |
| Identity | `identity.list`, `identity.create`, `identity.delete`, `identity.export` (needs passphrase), `identity.import` |
| Relays | `relay.list`, `relay.add`, `relay.remove`, `relay.info` |
| Profile | `profile.get`, `profile.set` |
| Follows | `follow.list`, `follow.add`, `follow.remove`, `mute.add`, `mute.remove` |
| Feed | `feed.page`, `thread.get`, `note.publish`, `reaction.set`, `event.delete` |
| DMs (phase 4) | `dm.conversations`, `dm.messages`, `dm.send` |
| Groups (phase 6) | `group.list`, `group.members`, `group.create`, `group.invite`, `group.remove`, `group.invites`, `group.review`, `group.confirm`, `group.accept`, `group.decline`, `group.leave`, `group.past`, `group.past_delete`, `group.messages`, `group.send`, `channel.list`, `channel.add`, `channel.rename`, `channel.remove`, `channel.create_private` |
| Communities (phase 7) | `community.list`, `community.create`, `community.posts`, `community.post`, `community.moderate`, `community.view.set` |
| Notifications | `status.changed`, `data.changed` (phase 5: one coalesced "the database changed"; per-topic ones such as `feed.updated`, `dm.message`, `group.message` when a client needs them) |

Pagination uses opaque cursors. All calls that act for an identity take its ID explicitly.

---

## 11. Feature specifications

Each feature is a set of event kinds plus local views. Wire details come from the vendored specs.

### 11.1 Feed, comments, likes (phase 3)

- **Post.** Kind 1. Mine PoW. Queue to all of the identity's write relays on the Identity class.
- **Reply.** Kind 1 with NIP-10 tags marking the root and the parent, and `p` tags for the authors in the thread.
- **Like.** Kind 7 with content `+`, tagging the target event, its author, and its kind. One like per (identity, target); liking again is a no-op; unlike is a deletion request for the like.
- **Profile.** Kind 0 with only `name` and `about`. Ignore every other field on receipt. Show a locally generated identicon and a short key fingerprint next to every name, because names are not unique.
- **Relay list.** Kind 10002, onion URLs only.
- **Home feed.** Notes by followed keys, newest first, from the local database.
- **Relay view.** Everything recent on one relay (broad mode). This is how new users discover people, since follow lists are private.
- **Counts.** Show "likes from people you follow" as the primary number. Show the total (events meeting the local PoW minimum) as secondary and labelled as unverified. The same applies to reply counts.
- **Sharing an identity.** `nprofile` strings with onion relay hints, as text or QR code.

### 11.2 Direct messages (phase 4)

Follow NIP-17 and NIP-59.

Sending from A to B:

1. On a Oneshot connection, fetch B's kind 10050 inbox list from B's known relays. If B has none, tell the user B cannot receive messages yet.
2. Build the unsigned kind 14 message.
3. Seal it (kind 13, signed by A, encrypted to B).
4. Gift-wrap the seal (kind 1059, signed by a fresh random key, tagged to B), with PoW mined on the wrap.
5. Repeat steps 3–4 for a copy addressed to A.
6. Queue B's wrap for each of B's inbox relays and A's copy for each of A's inbox relays, all on the Oneshot class, each with its own delay.

Receiving: the Identity connection to each of the user's inbox relays authenticates and subscribes to its own gift wraps. Unwrap, verify the seal's signature, check that the inner message's author equals the seal's author, then store the plaintext in `dm_message`.

Requirements:

- Publish kind 10050 when an identity is created or its inbox relays change.
- Reject and never publish kind 4 (the old, leaky DM format).
- NIP-17 has no forward secrecy: a stolen identity key decrypts stored wraps. State this in the UI. A later improvement is to carry 1:1 chats as two-member MLS groups.

### 11.3 Group chats and channels (phase 6)

Follow the Marmot specs through MDK. Do not reimplement any of it.

- **Key packages.** Each identity publishes MLS key packages (kind 30443) to the write relays in its kind 10002 relay list, and replaces them as they are consumed or expire.
- **Create and invite.** The creator makes the MLS group, adds members using their key packages (fetched on Oneshot), publishes the commit as a group event, then sends each new member a welcome inside a gift wrap on Oneshot. Publish the commit before the welcome, as the spec requires. A received welcome is kept as an invitation until the user accepts it (the group is joined, its relays contacted, the used key package replaced) or declines it (owner, 2026-11-28).
- **Messages.** Application messages are unsigned inner events, MLS-encrypted, then published as kind 445 under a fresh one-time key with the group's `h` tag, on the Groups class.
- **Membership changes and key rotation.** Through MDK. Feed incoming group events to MDK in order; when an epoch is missing, fetch the gap before processing further. Follow the spec's rule for resolving competing commits.
- **History rule.** The creator picks what a member's device does with the group's messages once the member leaves or is removed: delete them, or keep them read-only. There is no default, and the rule is fixed for the group's life. An invitation is opened locally (`group.review`, nothing sent) and shows the rule before the person joins. The UI states the limits: deletion is done by the member's own app, and kept messages are a record, not proof (owner, 2026-11-30; format in DECISIONS.md).
- **Storage.** MDK's encrypted SQLite storage, one database per identity under `mls/` (MDK keeps one account per database), each keyed from the vault.
- **Channels.** One MLS group is one workspace. Inner chat messages carry a `channel` tag with a channel ID. The channel directory is an inner kind 30078 event with a fixed `d` tag; the newest one from a group admin wins. All members can read all channels of that workspace. A private channel is a separate MLS group linked from the directory. The directory's `d` tag is `ungov/channels`; a message without a `channel` tag belongs to the workspace's default channel; a private channel's entry carries only its MLS group id (owner, 2026-11-28; format in DECISIONS.md).
- **What a relay sees.** Ciphertext, a group tag, sizes, and timing. It does not see members or senders. It can tell which messages belong to the same group.

### 11.4 Communities (phase 7)

Follow NIP-72 with NIP-22 comments.

- **Definition.** Kind 34550 by the owner: name, description, moderator keys, preferred relays.
- **Posts and replies.** Kind 1111. Uppercase tags always point at the community definition; lowercase tags point at the community for top-level posts and at the parent for replies.
- **Votes.** Kind 7 with `+` or `-`. Ranking uses votes from the reader's follows first, then PoW-qualified totals.
- **Moderation is a client-side view, never deletion.** Each reader chooses, per community:
  - *All except hidden* (default): everything, minus posts that a trusted moderator has reported (kind 1984), minus the reader's own mutes.
  - *Approved only*: only posts with a kind 4550 approval from a trusted moderator.
  - *Everything*: no filtering except the reader's mutes and the PoW minimum.
- **Trusted moderators** default to those in the community definition. The reader can add or remove moderators locally.
- Communities are public. Do not present them as private.

### 11.5 Media (phase 8)

Outline only; write a detailed design and get human approval before starting.

- Media lives on separate hash-addressed blob servers (Blossom), which are also onion services. Events reference blobs by SHA-256.
- The client fetches a blob only on explicit user action or within a size cap the user sets, always through the transport, and verifies the hash.
- Before upload: strip all metadata and re-encode images. Enforce size caps.
- Group media is encrypted per Marmot MIP-04 before upload.
- Blob servers need the same operator controls and limits as relays.

---

## 12. Desktop UI (`ungov-app`, phase 5)

### 12.1 Rules

- The UI talks only to `ungov-cored` over the IPC socket. It holds no keys and opens no network connections (INV-2).
- The UI's dependency tree contains no HTTP, TLS or SOCKS crate (checked by `ci.sh`). Never load an image from a URL or a path supplied by the network. Images, when they arrive in phase 8, are decoded from bytes handed over by the core.
- Render all user-generated text as plain text. No markup interpretation beyond line breaks and, optionally, a small safe subset implemented locally.
- Lists are virtualised and paged through IPC cursors. The UI never loads a whole feed.
- At startup the UI applies an operating-system sandbox that removes network access (phase 9), and has a self-test that proves it. Mechanism (owner, 2026-12-05; `crates/ungov-sandbox`): the process re-runs itself through bubblewrap in new user, network, PID, IPC and UTS namespaces on a root of `/usr`, `/etc` and `/sys` plus named paths (the Wayland socket, the daemon's socket directory, `/dev/dri`, the XDG Pictures/Download/Desktop/Documents folders read-only when they resolve to a plain folder under home and hold no socket), lets no inherited descriptor through, installs a seccomp filter that refuses every socket family but `AF_UNIX` and all of io_uring, and refuses to start unless it can verify all of that. `ungov-app --sandbox-self-test` prints each check.

### 12.2 Screens

| Screen | Contents |
|---|---|
| First run | Create passphrase; Tor progress; optional bridges; create identity; add a relay by pasting an onion address or from the bundled list. |
| Unlock | Passphrase entry. |
| Home | Feed for the active identity; compose box; sync and Tor status indicator. |
| Thread | Root note, replies as a tree, reply box. |
| Profile | Name, about, fingerprint, follow and mute buttons, notes. |
| Relay view | Recent notes on one relay. |
| Messages | Conversation list and chat view for DMs (phase 5). |
| Groups | Groups, their channels and chat; invitations reviewed before joining; past groups kept under the keep rule (phase 6; own tab, owner 2026-11-30). |
| Communities | List, post list with view selector, post detail (phase 7). |
| Identities | Create, switch, export, delete. Switching identities must be visually unmistakable. |
| Relays | Per-identity read, write, and inbox relays with health. |
| Settings | Privacy preset, bridges, retention, wipe all data. |

### 12.3 Behaviour

- Every screen renders from local data immediately and updates on notifications. Network state is shown, never waited on.
- Outgoing items appear at once with a "queued / sent to n relays" state.
- "Wipe all data" deletes the data directory after confirmation and exits.
- A retention setting prunes old cached events from the local database.

---

## 13. Phases

Each phase ends in something that runs and is tested. Acceptance criteria are tests or recorded measurements unless marked manual.

### Phase 0 — Foundations

Tasks:

1. Create the workspace of section 4.2 with a pinned stable toolchain.
2. Pin dependency versions; start `docs/DECISIONS.md` (Appendix B).
3. Vendor the specs for phases 1–4 into `docs/specs/` and record the source commit of each.
4. Add `clippy.toml`, `deny.toml`, and a local `./ci.sh` that runs: format check, clippy with warnings as errors, `cargo deny check`, `cargo audit`, the test suite, and the dependency-boundary check (section 14.2).
5. Add the `dev` feature guard: a `compile_error!` when `dev` is enabled without debug assertions.

Acceptance:

- `./ci.sh` passes.
- `cargo build --release --features dev` fails with a message naming INV-11.
- Every spec listed for phases 1–4 is present with its commit recorded.

### Phase 1 — Protocol core and relay on loopback

Tasks:

1. `ungov-proto`: `OnionV3Addr` and `OnionUrl` with full validation; event validation helpers over the `nostr` crate; PoW mining and checking; kind allowlist; privacy presets and timestamp rounding.
2. `ungov-transport`: the trait and `LoopbackTransport`.
3. `ungov-relay` and `ungov-relayd`: all of section 9 except authentication (phase 4) and negentropy (phase 3).
4. `relayctl`.
5. `ungov-cli dev …` commands (dev feature only) that generate a key, post a note, and run a query directly against a relay, to exercise it before the daemon exists.

Acceptance:

- `OnionUrl` accepts valid v3 addresses (normalising case) and rejects: bad checksum, wrong length, wrong version byte, `wss://`, IP addresses, ordinary hostnames, embedded credentials.
- Relay conformance tests cover: valid event stored and returned; bad ID rejected; bad signature rejected; duplicate acknowledged; replaceable and addressable replacement including tie-break; ephemeral not stored; deletion by author works and by another key does not; deleted event cannot be re-inserted; expired event not served; each limit in section 9.6 enforced with the right reason prefix; disallowed kinds rejected; live subscription receives new matches after `EOSE`; `CLOSE` stops delivery.
- Property test: for random events and filters, the SQL query path returns exactly what an in-memory reference matcher returns.
- A fuzz target on the client-message parser runs for ten minutes without a crash.
- Flood test: one connection sending invalid events as fast as it can does not grow relay memory beyond a fixed bound, and a second, honest connection is still served.
- Benchmarks recorded in `docs/DECISIONS.md`: inserts per second and query latency at 1 million stored events.

### Phase 2 — Tor

Tasks:

1. `ArtiTransport` with persistent state, status reporting, isolation mapping, and bridge configuration.
2. `SocksTransport`.
3. Relay deployment: sample `torrc`, a systemd unit for `ungov-relayd`, and a short operator guide.
4. Remove direct-to-relay CLI paths from non-dev builds.

Acceptance:

- From the development machine, the CLI posts a note to a relay through its onion address and reads it back (manual, scripted).
- Unit test: different isolation keys map to different isolation handles or SOCKS credentials; equal keys map to the same one.
- With the network cut mid-session, the client retries with backoff and never attempts a direct connection (section 14.3).
- No DNS query leaves the machine during a scripted session (manual packet capture; section 14.3).
- Recorded: cold bootstrap time, first onion connection time, warm reconnect time, request round-trip latency.
- All Arti and tor **VERIFY** items resolved.

### Phase 3 — Client daemon and social basics

Tasks:

1. Vault (10.2), store (10.3), ingest (10.4).
2. Sync engine with the Identity and Feed classes, negentropy on client and relay, outbox with jitter, repair.
3. IPC server, `ungov-ipc`, and the CLI rewritten as an IPC client.
4. Feature 11.1 complete, with multiple identities.

Acceptance:

- Two daemons with separate vaults on loopback can follow each other, post, reply, and like, and each sees the other's activity with correct counts.
- With three relays of which one silently withholds, a note still arrives; repair offers it to the relay that lacks it.
- With the transport down, a restarted daemon serves the full feed from local data.
- Wrong passphrase fails cleanly. A byte search of the database files finds neither known note text nor the secret key.
- While locked, the daemon performs no network I/O and opens no database.
- IPC: a peer with a different user ID is refused; an oversized line is rejected; no response type contains a secret-key field.
- Relay test harness (section 14.4) shows: two identities in one vault never appear on the same connection (INV-6); Feed connections never authenticate and never publish.
- Published identity-signed events have rounded timestamps, no `client` tag, and outbox delays within the preset's bounds (tested with an injected clock and random source).

### Phase 4 — Direct messages

Tasks:

1. NIP-44, NIP-59, NIP-17 through the `nostr` crate; kind 10050 handling.
2. Oneshot connection class.
3. Relay authentication policy (9.5).
4. NIP-49 export and import.

Acceptance:

- The official NIP-44 test vectors pass through our wrapper functions.
- A message from A reaches B and decrypts. A second vault holding A's key receives the self-copy.
- Harness: no gift wrap is ever sent on a connection that has authenticated or has carried identity-signed events (INV-7).
- Reading another key's gift wraps fails both unauthenticated and when authenticated as a different key.
- A wrap whose inner author differs from the seal's author is dropped. Tampered wraps and seals are dropped without a crash.
- The inbox sync finds a wrap backdated by 47 hours.

### Phase 5 — Desktop UI

Tasks: section 12 for everything built in phases 3–4, including first run and bridge settings.

Acceptance:

- The dependency-boundary check passes for `ungov-app`.
- With 100,000 stored notes: cold start to a rendered feed and 95th-percentile frame time while scrolling are measured and recorded. Targets: under one second, and under 16 ms.
- Every flow from phases 3–4 can be completed in the UI (manual script in `docs/TESTING.md`).
- Text containing markup, control characters, direction overrides, or very long strings is displayed as text and does not break layout (automated tests on the text sanitiser).
- Runs natively on Wayland under KDE Plasma, including fractional scaling (manual).

### Phase 6 — Group chats and channels

Tasks: section 11.3, with the Groups class.

Acceptance:

- On loopback: create a group of three, exchange messages, add a fourth member, remove one. The removed member cannot decrypt later messages.
- Two members committing at the same time converge to the same state on all members.
- A simulated 500-member group works; commit and welcome sizes and timings are recorded.
- Harness: group events never travel on Identity connections; welcomes travel only on Oneshot.
- Channel directory updates propagate; messages are filtered by channel.
- No MDK networking component is linked (dependency check). MDK version and audit status recorded.

### Phase 7 — Communities

Tasks: section 11.4.

Acceptance:

- Create a community, post, reply to depth five, vote.
- The three moderation views show exactly what section 11.4 specifies, given a moderator's report and a moderator's approval.
- Changing the trusted-moderator set changes the view; no event is removed from the local store by moderation.

### Phase 8 — Media

Write the design document for section 11.5, get human approval, then implement to that document's acceptance criteria.

### Phase 9 — Hardening, scale, packaging

Tasks:

1. UI sandbox: at startup, drop the ability to create internet sockets (seccomp filter or Landlock, or launch as a systemd transient unit with a private network namespace). Include a hidden self-test command that tries to open a TCP socket and must fail. **VERIFY** the mechanism against what iced (winit) needs on Wayland (Unix sockets for the compositor and D-Bus must still work). Done as bubblewrap plus seccomp (section 12.1; owner, 2026-12-05: a private network namespace is required, which needs a private PID namespace and `/proc` too). The app needs no D-Bus. The same sandbox serves the daemon's hardened mode (`--tor-socks`, section 8.2).
2. systemd units with hardening for `ungov-cored` (user unit) and `ungov-relayd` (system unit): no new privileges, no core dumps, restricted address families, read-only system directories. Also a unit for the hardened mode (`--tor-socks`, owner 2026-12-05) with the system tor's `SocksPort unix:` setup, and a real-Tor script for it. Memlock: SQLCipher's locked memory passes the default 8 MiB with a few groups, so ship a `limits.d` file and `LimitMEMLOCK` of 64 MiB, and report a lower limit in `status.get` (owner, 2026-12-05). Done as `deploy/systemd/` (relay and blob server, exposure 0.5) and `deploy/systemd/user/` (`ungov-cored.service` with kernel-side limits only, since Arti refuses a user unit's file-system namespacing, owner 2026-12-06; `ungov-cored-hardened.service`), group `ungov` for memlock and the SOCKS socket in `/run/ungov-tor` of a client-only tor instance `tor@ungov-client` (never the tor that serves onion services; owner 2026-12-06), `scripts/units-check.sh` and `scripts/tor-hardened.sh`.
3. Relay: adaptive minimum PoW under load; an index over live subscriptions so matching a new event does not scan every subscription. Done as `pow.adaptive` (section 9.6; kinds with a minimum of 0 and kind 1059 never adapt, ceiling 24 bits; owner, 2026-12-06) and `ungov-relay/src/live.rs` (section 9.7), with new `relayctl stats` counters for task 4.
4. Fuzzing campaigns for every parser; a 24-hour soak test with synthetic users. Done as 14 cargo-fuzz targets run by `scripts/fuzz.sh` (section 14.1; parsers inside network code moved into functions of their own first) and `scripts/soak.sh` with the dev-only crate `ungov-soak` (section 14.5). The soak runs over public Tor (owner, 2026-12-06): a release relay published as a temporary onion service by a tor run as the user, 1500 synthetic users through it who act like people within about 3 GB of tor traffic a day, a control group on the relay's Unix socket that carries the volume, and four real daemons (two on Arti, two hardened).
5. Scripted leak check (section 14.3).
6. Relay scaling guide: several `ungov-relayd` backends behind one onion address with Onionbalance; relay-to-relay mirroring over NIP-77 through `SocksTransport`.
7. Packaging: RPM for Fedora; documented reproducible build; signed releases; no automatic update mechanism (INV-9).
8. A written security review against sections 2 and 3. Recommend an external review before any public release.

Acceptance: every item has a test, a recorded measurement, or a signed-off document.

### Later

- **I2P transport.** A third `Transport` backend over the SAM interface of an I2P router, with a new `PeerAddr` variant and URL form. A relay served on both networks can be correlated by uptime; document that.
- **Mobile.** Bindings to `ungov-core` (for example with UniFFI) and native UIs. Android first. Background sync and battery limits need their own design.

---

## 14. Testing strategy

### 14.1 Layers

| Layer | What | When it runs |
|---|---|---|
| Unit | Pure logic in every crate, including spec test vectors. | Always |
| Property | Parsers, filter matching, replaceable-event rules, ingest idempotence. | Always |
| Integration | In-process relays plus daemons over `LoopbackTransport`. | Always |
| Fuzz | Every parser of untrusted input, 14 targets (`scripts/fuzz.sh` lists them): the relay's connection, client messages and admin socket; the client's relay frames, negentropy and `pow:` refusals; ingest of every handled kind; images; DMs and NIP-44; group messages, channels and welcomes; IPC requests and replies; configs and SOCKS replies; `imeta`, onion URLs, Blossom HTTP. | On demand and in phase 9 (`scripts/fuzz.sh [secs] [targets…]`) |
| Tor end-to-end | Real onion round trips. Marked ignored by default. | Per phase, as a script in `scripts/` that the agent runs against the local relay |
| Performance | Criterion benchmarks and load scripts. | Per phase, results recorded |

Tests never touch the real network unless explicitly marked.

### 14.5 Soak test

`scripts/soak.sh [hours]` (default 24, no root; needs `tor`, `bwrap` and a network
connection). It runs a release relay in a fresh directory behind a temporary onion service
of a tor it starts as the user, and for the given time: synthetic users through that tor on
50 isolated circuits, a control group on the relay's Unix socket, four `ungov-cored` daemons
(two on Arti, two hardened) that post a note, a DM, a group message and a channel message
every 5 minutes and are locked, unlocked and restarted, and a sampler that records
`relayctl stats` and `/proc` figures every minute. The load repeats a cycle of baseline,
peak (above `pow.adaptive.raise_above`), hostile users (junk, forged IDs, readers that never
read, broad and maximal subscriptions) and a quiet phase. `ungov-soak report` then checks:
no process exited; relay memory and file descriptors do not grow from cycle to cycle; live
delivery p99 under 2 s for the control group and under 30 s through Tor outside the hostile
phase; no honest user cut off as a slow reader; every daemon item delivered; no `ERROR` in
the relay log; the adaptive minimum back to its base after every quiet phase; at most 1% of
the events the adaptive minimum refused lost after the client's re-mining.

"Manual" means scripted wherever a script can observe the result: real-Tor runs, restarts,
lock/unlock and timings are driven from `ungov-cli` by a script the agent writes and runs
itself. The owner is asked only for what no script can check: how the UI looks and feels
(phase 5+), steps that need root (starting the system tor and relay, packet capture), and
judgement calls.

### 14.2 Static checks

`clippy.toml` (starting point):

```toml
disallowed-methods = [
  { path = "std::net::TcpStream::connect",              reason = "INV-1: use ungov-transport" },
  { path = "std::net::TcpStream::connect_timeout",      reason = "INV-1" },
  { path = "tokio::net::TcpStream::connect",            reason = "INV-1" },
  { path = "std::net::UdpSocket::bind",                 reason = "INV-1" },
  { path = "tokio::net::UdpSocket::bind",               reason = "INV-1" },
  { path = "tokio::net::lookup_host",                   reason = "INV-1: no DNS" },
  { path = "std::net::ToSocketAddrs::to_socket_addrs",  reason = "INV-1: no DNS" },
  { path = "tokio_tungstenite::connect_async",          reason = "INV-1: wrap a transport stream" },
]
```

The few legitimate uses inside `ungov-transport` and the dev listener carry an explicit `#[allow]` with a comment.

`deny.toml` bans at least: `reqwest`, `ureq`, `isahc`, `curl`, `surf`, `attohttpc`, `nostr-sdk`, `nostr-relay-pool`. Where a banned crate is an unavoidable transitive dependency of Arti, allow it only through that path and record why.

Dependency-boundary check (in `ci.sh`): the normal dependency tree of `ungov-app`, `ungov-cli`, and `ungov-ipc` must contain none of `ungov-transport`, `arti-client`, any crate starting with `tor-`, `tokio-tungstenite`, `hyper`, or any banned crate.

### 14.3 Leak tests

1. **Namespace test.** Run the integration suite inside a network namespace that has only a loopback interface, using `LoopbackTransport` over Unix sockets. Passing shows no feature depends on any other network path.
2. **No-DNS check.** During a scripted session with `ArtiTransport`, capture packets and assert there are none to ports 53 or 853. Manual in phase 2, scripted in phase 9.
3. **Endpoint check (phase 9).** During the same session, every remote endpoint contacted must be a Tor relay in the cached directory or a configured bridge.
4. **UI sandbox self-test** (phase 9).

### 14.4 Relay test harness

Build an instrumented in-process relay for tests that records, per connection: whether it authenticated and as which key; which keys signed the events it sent; which kinds; which filters. Provide assertion helpers for INV-6 and INV-7 and for the class rules of section 7. Use it in every integration test from phase 3 on, so a linkability regression fails the build.

---

## 15. Development environment (Fedora 44)

Starting point; **VERIFY** package names and iced's current Linux build requirements.

```bash
sudo dnf install -y \
  gcc gcc-c++ clang cmake make pkgconf-pkg-config perl-core \
  openssl-devel sqlite-devel \
  libwayland-client libxkbcommon vulkan-loader mesa-vulkan-drivers \
  tor strace tcpdump

# Rust via rustup, then:
cargo install cargo-deny cargo-audit cargo-nextest cargo-fuzz
```

Notes:

- KDE Plasma on Fedora runs on Wayland. Build iced with its Wayland backend only (no `x11` feature). The UI needs no `-devel` package to build: winit and wgpu load `libwayland-client`, `libxkbcommon` and the Vulkan loader at runtime, and fonts are parsed in Rust (fontdb). Without a Vulkan driver iced falls back to its software renderer (tiny-skia).
- SELinux is enforcing by default. See section 8.4 for the relay socket.
- For local Tor testing, run the relay and the client on the same machine through a real onion address; it works, just slowly.
- If Tor does not bootstrap on your network, configure bridges before concluding anything is broken.

---

## 16. Performance and scaling

### 16.1 Where time goes

The anonymity network dominates. An onion round trip costs hundreds of milliseconds to seconds; code speed is rarely the limit. The design answers this with local-first reads, kept-alive circuits, difference-only sync, and small events.

### 16.2 Initial targets

Measure, record, and adjust. These are goals, not promises.

| Component | Target |
|---|---|
| UI | First frame from local data in under 1 s; interactions never wait on the network. |
| Client | Ingest at least 2,000 verified events per second on a desktop. |
| Relay on a Raspberry Pi 5 with SSD | At least 500 concurrent connections; at least 500 accepted events per second sustained; a 500-event query answered locally in under 100 ms at 10 million stored events. |
| Sync | A reconnect after one hour offline transfers only missing events plus reconciliation overhead. |

### 16.3 Scaling path

1. More relays. This is the primary mechanism; each holds what its users and communities chose to put there.
2. A bigger machine for a busy relay.
3. Several backends behind one onion address (Onionbalance), sharing or mirroring a database.
4. Per-relay storage engine change, only if measurements demand it.

Do not add message queues, service meshes, or container orchestration. They work against "anyone can run a relay".

---

## 17. Known limitations and residual risks

Keep this list current. The UI's security description must be consistent with it.

1. **Timing correlation at one relay.** A relay that sees an identity's connection and a Oneshot arrival close together can guess they are related. Jitter reduces this; it does not remove it.
2. **Reader fingerprint.** A Feed connection's filters form a recurring pattern even without an identity attached.
3. **Global observers.** Low-latency anonymity networks do not resist an adversary who watches both ends.
4. **No forward secrecy for 1:1 messages** (NIP-17).
5. **Group traffic is groupable.** A relay can tell which group events belong together, and their volume and timing.
6. **Public relay lists** reveal which relays an identity uses.
7. **Small network.** A new network with few users and few relays gives each user a small crowd to hide in.
8. **Young dependencies.** Arti is younger than the C tor client; Marmot and MDK describe themselves as still maturing; iced and the `nostr` crate are pre-1.0.
9. **Spam.** Proof of work and follow-based filtering raise the cost; they do not stop a determined flooder.
10. **Device compromise** defeats everything while the vault is unlocked.
11. **Deletion is a request.** Anyone who already has an event can keep it.
12. **Relay operators carry responsibility** for what their machines store, under whatever law applies to them. The software gives them per-relay controls (section 9.8) and nothing more.

---

## Appendix A — Example `relay.toml`

```toml
[listen]
unix_socket = "/run/ungov-relay/relay.sock"
admin_socket = "/run/ungov-relay-admin/admin.sock"

[storage]
path = "/var/lib/ungov-relay/relay.db"

[info]                       # NIP-11
name = "example relay"
description = ""
# onion = "<56 characters>.onion"   # this relay's address; needed for NIP-42 (9.5)

[limits]
max_message_bytes = 2098176
max_event_bytes = 65536
max_event_tags = 2000
max_subscriptions = 20
max_live_values = 10000
max_filters = 10
default_limit = 100
max_limit = 500
created_at_future_secs = 900
max_connections = 2000
idle_timeout_secs = 600
send_wait_secs = 60
max_negentropy_records = 100000
max_negentropy_sessions = 2
max_negentropy_items_total = 2000000

[limits.kind.445]
max_event_bytes = 2097152
[limits.kind.1059]
max_event_bytes = 2097152
[limits.kind.30443]
max_event_bytes = 262144

[pow]
default_min_bits = 16
[pow.kind]
445 = 0
1059 = 20
[pow.adaptive]
enabled = true
window_secs = 60
raise_above = 600            # events passing the signature check per window
lower_below = 150
cooldown_windows = 3
max_bits = 24

[rate]
events_per_minute_per_connection = 30
events_burst = 10
reqs_per_minute_per_connection = 60
events_per_hour_per_key = 120
large_bytes_per_minute_per_connection = 8388608
large_bytes_per_hour = 1073741824

[retention]
default_days = 0             # 0 = keep forever
[retention.kind]
445 = 90
1059 = 90

[policy]
allowed_kinds = [0, 1, 5, 7, 445, 1059, 1111, 1984, 4550,
                 10000, 10002, 10050, 30000, 30443, 34550]
reject_unscoped_filters = true
```

## Appendix B — `docs/DECISIONS.md` skeleton

```markdown
# Decisions

## Pinned versions
| Crate / tool | Version | Date pinned | Notes |

## Vendored specs
| Spec | Source commit | Date |

## VERIFY results
| Item | Result | Evidence (link or doc section) | Date |

## Conflicts between guide and specs
| Topic | Guide says | Spec says | Resolution |

## Dependencies added
| Crate | Why | Opens network? |

## Measurements
| Phase | Metric | Value | Machine |

## Questions for the owner
| Date | Question | Answer |
```

## Appendix C — VERIFY checklist

Resolve each before the phase shown.

| Phase | Item |
|---|---|
| 0 | `nostr` crate feature names; that it performs no I/O with the chosen features. |
| 6 | Which `nostr` version the newest MDK requires, and whether it is published on crates.io or must be pinned by git revision. |
| 1 | Every kind number in section 6.2 against the vendored specs. |
| 1 | `rusqlite` SQLCipher feature name and build on Fedora 44. |
| 2 | `arti-client` feature names for onion-service client, vanguards, bridges, pluggable transports. |
| 2 | That Arti honours stream isolation for onion-service circuits. |
| 2 | Current status of Arti onion-service hosting (section 8.4). |
| 2 | Each `torrc` option in section 8.4 on the installed tor version; whether its build supports the PoW defence. |
| 2 | SELinux behaviour for tor reaching the relay socket. |
| 2 | Fedora package for the bridge transport binary. |
| 3 | `negentropy` crate protocol version against NIP-77. |
| 4 | Gift-wrap deletion rule in NIP-59 / NIP-17. |
| 4 | Latest NIP-44 version and test vectors. |
| 5 | UI toolkit version, Wayland feature flags, Fedora build dependencies, and that its dependency tree has no network client. |
| 6 | Current MDK crate layout, API, storage encryption, audit findings and fixes; Marmot kind numbers and the status of each Marmot spec file. |
| 9 | Sandbox mechanism compatible with iced on Wayland. |

