# Media Design (Phase 8 — Section 11.5)

**Status:** Approved (owner, 2026-12-02) — ([`docs/IMPLEMENTATION_GUIDE.md`](IMPLEMENTATION_GUIDE.md) section 11.5 and Phase 8).

This document turns the five-line outline in `docs/IMPLEMENTATION_GUIDE.md` section 11.5 into a complete, buildable specification for hash-addressed media in `ungov`: onion Blossom blob servers, metadata-stripped image uploads, user-controlled downloads, Marmot encrypted group media, encrypted local caching, IPC handoff, desktop UI / CLI, and acceptance criteria.

---

## 1. Scope, Non-Goals, and Design Principles

### 1.1 In Scope for Phase 8

1. **Onion Blossom blob server** (`ungov-blob`, `ungov-blobd`, `blobctl`, plus `deploy/` systemd/SELinux/torrc files): hash-addressed blob storage behind the system `tor` daemon with operator controls and limits parallel to `ungov-relayd`.
2. **Public image media**:
   - **NIP-68 picture posts** (`kind:20`) with one or more images (`imeta` tags).
   - **Attached images** on text notes (`kind:1`) and community posts/replies (`kind:1111`) using NIP-92 `imeta` tags (onion Blossom URLs only).
   - **User Blossom server list** (NIP-B7 / BUD-03, `kind:10063`).
   - **Profile avatars and banners** (`kind:0` `picture` and `banner` fields, plus optional NIP-92 `imeta` tags), strictly restricted to onion Blossom URLs (lifting the "until phase 8" hold in rule P-3).
3. **Upload hygiene**: full decode, EXIF-orientation apply, metadata strip, and clean re-encode of **JPEG, PNG, and WebP** images under strict pixel and byte ceilings before upload.
4. **User-controlled downloads**: click-to-load by default (`media_auto_fetch_max_bytes = 0`), optional user-set auto-fetch size cap (UI-view only, never on background ingest, never for strangers, never for `content-warning` posts), always through `ungov-transport` on a fresh `Oneshot` Tor circuit, verifying SHA-256 before caching or decoding.
5. **Marmot encrypted group media** (`encrypted-media-v2`, superseding MIP-04) on kind-9 group chat messages, backed by MDK `v0.20.0`'s `marmot.group.encrypted-media.v2` (`0x800b`) component and per-epoch `MLS-Exporter("marmot", "encrypted-media", 32)` secrets; plus optional encrypted group avatars (`marmot.group.blossom.image.v1`, `0x8002`).
6. **Encrypted DM image attachments** (NIP-17 `kind:15` file messages inside kind-13 seal / kind-1059 gift wrap), reusing the same onion Blossom client, strip/re-encode pipeline, and encrypted local cache (optional — see Open Decisions in §11).
7. **Encrypted local media cache & safe IPC/UI display**: per-identity SQLCipher media database `<data_dir>/media/<identity_id>.db` (INV-8), scoped cache keys preventing cross-scope bypasses/side-channels, bounded IPC handoff without writing plaintext files to disk or adding network crates to `ungov-app` (INV-2, section 12.1), `ungov-cli media` commands for scripted Tor testing, and `ungov-app` UI support.
8. **Deferred Phase 6 Tor-run transport fixes** ([`DECISIONS.md`](DECISIONS.md) 2026-11-30): capped/jittered inbox reconnect backoff and in-place re-subscription on open `Groups` connections when joining a group (optional — see §10 and §11).

### 1.2 Non-Goals for Phase 8

- **No video, audio, PDF, SVG, animated GIF/APNG, TIFF, EXR, or AVIF** in Phase 8. Only static **JPEG, PNG, and WebP** images are decoded, re-encoded, uploaded, or rendered. (Marmot `encrypted-media-v2` wire fields carry arbitrary MIME types; `ungov` displays unsupported attachments as a safe non-rendered notice.)
- **No clearnet URLs, no HTTPS/TLS over `.onion`, no HTTP redirects.** Any non-onion URL or 3xx redirect is ignored/refused.
- **No Blossom server-side mirroring (`BUD-04`), server-side media optimization (`BUD-05`), paid blobs (`BUD-07`), blob reports (`BUD-09`), Blossom URIs (`BUD-10`), or path uploads (`BUD-13`).** `BUD-04` would require outbound HTTP from the blob server; `BUD-05` violates end-to-end metadata stripping and breaks encrypted blobs.
- **No client-side link previews** (P-3 remains binding).
- **No cross-identity or cross-scope blob cache sharing** (INV-5, INV-6).

---

## 2. Invariant & Hardening Compliance (INV-1…INV-11, P-1…P-11)

| Invariant / Rule | How this design satisfies it |
|---|---|
| **INV-1 / P-1** (Onion-only networking) | Every Blossom server URL and `imeta` locator must be `http://<56-char-v3>.onion[:port]` (or with a validated path for explicit blob URLs). Clearnet hosts, IP literals, `https://`, credentials, queries, fragments, and HTTP 3xx redirects are refused. Every blob request goes through `ungov-transport` (`ArtiTransport` / `SocksTransport`, or `LoopbackTransport` under `--features dev`). |
| **INV-2** (One network owner) | `hyper` (`client`/`server`/`http1`) and `http-body-util` live only in `ungov-core` and `ungov-blob`. `ungov-app`, `ungov-cli`, and `ungov-ipc` keep zero network, HTTP, TLS, or SOCKS crates (`ci.sh` boundary check unchanged). `ungov-app` never loads URLs or network-supplied paths (section 12.1). |
| **INV-3 / R-10** (Keys stay in the core) | `EncryptedMediaSecret`, `file_key`, `image_key`, `image_upload_key`, DM `decryption-key`, ephemeral upload delete keys, and vault-derived cache keys stay inside `ungov-core` (`Zeroizing` in RAM, SQLCipher on disk), never cross IPC, and redact in `Debug`. File paths, filenames, captions, alt text, and image bytes are never logged. |
| **INV-4** (Content never causes a fetch) | Receiving or ingesting any event (`kind:20`, `kind:1`, `kind:1111`, `kind:0`, `kind:445`/`kind:9`, `kind:15`) triggers **zero** network requests on its own. Default `media_auto_fetch_max_bytes = 0` means every download requires an explicit user click. Even if the user explicitly raises `media_auto_fetch_max_bytes > 0`, auto-fetch runs **only** when the user opens/views a followed author's or joined group's item in the UI (never during background sync/ingest, never for strangers, never for `content-warning` posts, never when `size` is absent on public media, and always capped at `min(MAX_BLOB_BYTES, media_auto_fetch_max_bytes)` on the wire). |
| **INV-5** (Verify before trust) | Every downloaded blob is streamed under a hard byte ceiling and hashed incrementally; hash mismatch discards bytes before caching or decoding. Group media verifies `ciphertext_sha256`, ChaCha20-Poly1305 AEAD tag with exact canonical AAD, `plaintext_sha256`, and strict image decode limits; cache keys are strictly scoped per `(identity, scope_kind, scope_id, content_hash)` so public cache hits can never bypass group/DM AEAD verification. `ungov-blobd` verifies BUD-11 `kind:24242` event ID, Schnorr signature, shape, tags, PoW, bans, `Content-Length`, and quota **before** opening any temp file or reading body bytes. |
| **INV-6** (Identities are unlinkable) | Every Blossom HTTP request uses a fresh `Oneshot` `IsolationKey` (distinct Tor circuit). Public `GET`/`HEAD` sends zero `Authorization` or fingerprinting headers. Each identity has its own encrypted media SQLCipher database (`<data_dir>/media/<identity_id>.db`) and cache lookups never cross identities or scopes (preventing private group/DM receipt probing via public posts). Multi-server uploads generate a fresh ephemeral BUD-11 keypair per `(blob, server)`. |
| **INV-7** (One-time keys stay unlinked) | Group encrypted-media uploads, group avatar uploads (`image_upload_key`), DM uploads, and default public uploads sign BUD-11 `kind:24242` tokens with fresh one-time keypairs sent exclusively over dedicated `Oneshot` circuits (`Connection: close`) — never over an `Identity`, `Feed`, or `Groups` connection, and never sharing a circuit or keypair with an identity's authenticated requests. |
| **INV-8** (Encrypted at rest) | Cached blobs live inside a per-identity SQLCipher database `<data_dir>/media/<identity_id>.db` (matching `<data_dir>/mls/<identity_id>.db`), keyed via HKDF from the vault data key with `PRAGMA secure_delete = ON` and `PRAGMA auto_vacuum = INCREMENTAL`. No unpadded per-blob files on disk leak blob counts, exact plaintext sizes, or fetch timestamps. Purged on `identity.delete`, `group.past_delete` / `delete`-rule departure, retention pruning, and `vault.wipe`. |
| **INV-9** (No phone-home) | Zero background `OPTIONS`/`HEAD` probes to Blossom servers and zero background media prefetching. |
| **INV-10** (No custom cryptography) | Uses `sha2::Sha256`, `hkdf::Hkdf<Sha256>`, `chacha20poly1305::ChaCha20Poly1305`, `aes-gcm` (only if DM kind `15` is approved — see §7), `getrandom`, `nostr` signing, SQLCipher (`rusqlite`), and MDK `v0.20.0` MLS exporter. |
| **INV-11 / R-8** (Dev code fenced off) | `ungov-blobd --dev-listen` and loopback blob harness live behind `--features dev` with the `compile_error!("INV-11 ...")` release guard. Dev-mode `ungov-blobd` still configures a synthetic valid v3 `.onion` host so BUD-11 `server` validation has full dev/release parity. |
| **P-3** (Forbidden features) | NIP-96/98 remain forbidden. Blossom uses BUD-11 (`kind:24242`, not NIP-98); see §3.3 and §11 for explicit owner sign-off. Remote avatars/banners are allowed **only** for onion Blossom URLs, never clearnet. |

---

## 3. Protocol Profile (`ungov-proto` and Relay Updates)

### 3.1 Verified Event Kinds (Appendix C / Section 6.2)

| Kind | Spec | Role | Storage class | Visible on relays? | Connection class |
|---|---|---|---|---|---|
| `20` | NIP-68 (`docs/specs/nips/68.md`) | Picture post (`title`, `.content`, `imeta` tags) | Regular | Yes | Identity (publish), Feed / Oneshot (read) |
| `10063` | NIP-B7 / BUD-03 (`docs/specs/nips/B7.md`, `docs/specs/blossom/03.md`) | User Blossom server list (`server` tags) | Replaceable | Yes | Identity (publish), Feed / Oneshot (read) |
| `24242` | BUD-11 (`docs/specs/blossom/11.md`) | Blossom HTTP authorization token (`t`, `expiration`, `server`, `x`) | Ephemeral HTTP header only | **No — relays MUST reject** | Oneshot HTTP header to Blossom server only |
| `15` | NIP-17 (`docs/specs/nips/17.md`) | Encrypted DM file message (inside kind `13` seal / kind `1059` wrap) | Inner rumor only | **No** (already in `NEVER_BARE_KINDS`) | Oneshot (send wrap) / Identity inbox (receive wrap) |

Changes to `ungov_proto::policy`:
- Add `20` and `10063` to `ALLOWED_KINDS`.
- Keep `24242` **outside** `ALLOWED_KINDS` (same rule as `22242` NIP-42 auth: relays reject it as `blocked: kind not allowed`).
- Default relay PoW minimums (`ungov_relay::config`): `20` → `16` bits (same as kind `1`/`1111`), `10063` → `16` bits (same as kind `10002`/`10050`).

### 3.2 Onion HTTP URLs (`ungov_proto::onion`)

`OnionUrl` currently enforces `ws://` and forbids paths. Phase 8 adds two strongly typed URL types sharing `OnionV3Addr`:

- **`OnionHttpBase`**: canonical Blossom server root, e.g. `http://<56-char-v3>.onion` (or `http://<v3>.onion:8080`, stripping default port `:80`, no path beyond optional `/`, no credentials, no query, no fragment).
  - Canonical display/storage form (for `kind:10063`, config, IPC): `http://<v3>.onion` or `http://<v3>.onion:<port>` (no trailing slash).
  - WHATWG-canonical form for MDK `EncryptedMediaPolicyV2` (`0x800b`): `http://<v3>.onion/` or `http://<v3>.onion:<port>/` (with trailing `/`, verified against MDK's `validate_and_normalize_blob_endpoint_url_v2`, which accepts `http` and requires `Url::parse(s).as_str() == s`).
- **`OnionBlobUrl`**: a parsed `http://<v3>.onion[:port]/<path>` reference from an `imeta` tag, `kind:0` `picture`/`banner`, or Marmot `locator blossom-v1`:
  - Scheme MUST be `http`. Host MUST be a valid `OnionV3Addr`. No userinfo, no query string, no fragment, no `..` path traversal, path length <= 256 bytes.
  - Extracts the 64-char lowercase hex SHA-256 hash from the path (per BUD-03: last 64-char hex segment), permitting either **no extension** or an optional safe ASCII alphanumeric extension (`\.[a-z0-9]{1,10}`, e.g. `.jpg`, `.jpeg`, `.png`, `.webp`, or `.bin` for encrypted Marmot/DM blobs per BUD-02). Downloaded image bytes are always validated by magic-byte sniffing regardless of URL extension or HTTP `Content-Type`.

### 3.3 Blossom BUD-11 Authorization (`kind:24242`) & P-3 Clarification

Blossom uses **BUD-11** (`Authorization: Nostr <base64url-unpadded kind-24242 JSON>`), not NIP-98 (`kind:27235`):
- Required fields/tags:
  - `kind == 24242`
  - `content`: short human-readable verb (`"Upload blob"`, `"Delete blob"`)
  - `created_at`: client sets `now.saturating_sub(10)` (avoiding minor clock-skew rejections against strict third-party BUD-11 servers requiring `created_at <= server_now`); `ungov-blobd` accepts `created_at <= now + 60` and `created_at >= now - 600`
  - `["t", "upload" | "delete" | "get"]`
  - `["expiration", "<unix_secs>"]` (client sets `now + 120`; `ungov-blobd` enforces `now < expiration <= now + 600` to cap the replay window)
  - `["server", "<56-char-v3>.onion"]` (**always emitted by our client** and verified against the server's configured `.onion` host when present, closing BUD-11's cross-server token replay risk)
  - `["x", "<64-hex-sha256>"]` (**always emitted and required** for `upload` and `delete`; at most 1 `x` tag accepted by `ungov-blobd`, matching BUD-12's single-blob deletion rule)
  - Optional NIP-13 `["nonce", "<n>", "<bits>"]`: `ungov-blobd` can require configurable upload PoW (default `16` bits on `kind:24242` upload tokens) as Sybil/storage spam defence — anonymous one-time keys can still upload without account registration while paying a small PoW cost.
- **Key choice for BUD-11 signing (INV-6, INV-7):**
  - **Group encrypted media (`encrypted-media-v2`):** ALWAYS signed with a **fresh random one-time keypair per `(blob, server)`** (never the identity pubkey, never reused across servers).
  - **Group avatar (`marmot.group.blossom.image.v1`):** signed with the component's fresh random `image_upload_key` (per spec).
  - **DM encrypted media (`kind:15`, if enabled):** ALWAYS signed with a **fresh random one-time keypair per `(blob, server)`**.
  - **Public media (`kind:20`, `kind:1`, `kind:1111`, `kind:0`):** signed with a **fresh random one-time keypair per `(blob, server)`** by default, with each `(blob, server)` delete keypair stored encrypted in SQLCipher `media_upload` so the user can later authorize `DELETE /<sha256>` without ever exposing their identity pubkey to a blob server or linking blobs across servers. (An explicit per-server `auth = "identity"` opt-in can be configured if an operator runs a pubkey-allowlisted Blossom server; default is `"ephemeral"`.)

### 3.4 `imeta` Tag Profiles (`ungov_proto::media`)

Two distinct, strictly typed `imeta` formats:

1. **Public media `imeta` (NIP-68 `kind:20`, NIP-92 `kind:1` / `kind:1111` / `kind:0`):**
   - Parsed fields: `url` (required, `OnionBlobUrl`), `m` (required, allowlisted image MIME: `image/jpeg`, `image/png`, `image/webp`), `x` (required, 64-char lowercase hex SHA-256; if URL also embeds a hash, they MUST match), `size` (optional u64, `<= MAX_BLOB_BYTES`), `dim` (optional `WxH`, each `1..=4096`), `alt` (optional UTF-8 text, `<= 1,000` bytes, sanitised in UI), `fallback` (`0..=4` `OnionBlobUrl`s, each matching `x` if hash-bearing).
   - Ignored/never generated: `blurhash`, `thumbhash`, `annotate-user`, `location`, `g` (geohash — never emitted to avoid location leaks).
   - On `kind:20` (NIP-68): `title` tag (`<= 200` bytes), optional `content-warning` tag (`<= 200` bytes), `1..=10` `imeta` tags, plus top-level `["m", ...]` and `["x", ...]` tags emitted on publish per NIP-68.
   - On `kind:1` / `kind:1111`: client emits up to 4 `imeta` tags and appends the primary `url` to `.content` per NIP-92; on ingest, `imeta` tags are parsed and stored in a derived `event_media` table (ignoring non-onion URLs without failing ingest of the text event).
   - On `kind:0`: `picture` and `banner` JSON fields are accepted **only** if they parse as a valid `OnionBlobUrl` (with an embedded 64-hex hash or a matching `imeta` tag carrying `x`); if both an embedded URL hash and a matching `imeta` `x` are present, they **MUST match** (otherwise the field is ignored). Clearnet URLs are ignored silently, and downloaded avatar/banner bytes are magic-byte sniffed as JPEG/PNG/WebP.

2. **Marmot encrypted group media `imeta` (`docs/specs/marmot/features/encrypted-media.md`):**
   - Exact required fields on inner `kind:9` chat messages:
     - `v encrypted-media-v2`
     - one or more `locator blossom-v1 <url>` (capped at 4; URLs validated structurally per spec; only `OnionBlobUrl` locators are ever contacted by `ungov`)
     - `ciphertext_sha256 <64-hex>`
     - `plaintext_sha256 <64-hex>`
     - `nonce <24-hex>` (12 bytes)
     - `m <canonical media type>` (verified byte-equal to `cgka_traits::app_components::canonicalize_marmot_media_type(m)` — never silently normalized on receive)
     - `filename <1..=255 bytes UTF-8, no NUL>` (when sending, `ungov` uses `image.jpg`/`image.png` unless the user typed a name on purpose; never a local file name or path, which can carry a capture time or a real name — owner, 2026-12-03)
     - optional `dim <W>x<H>`, optional `thumbhash <value>`
   - **Strict rejection rules (attachment-local — never drops the carrying chat message):**
     - Reject if `blurhash` is present.
     - Reject if any single-occurrence field (`v`, `ciphertext_sha256`, `plaintext_sha256`, `nonce`, `m`, `filename`, `dim`, `thumbhash`) appears more than once.
     - Reject if `m` is non-canonical or `nonce`/`sha256` lengths are wrong.
     - Skip any locator whose kind is not in the group's `0x800b` `allowed_locator_kinds` or whose URL is not a valid `OnionBlobUrl` (marking the attachment unfetchable rather than invalidating the message, per spec).

---

## 4. Onion Blossom Blob Server (`ungov-blob`, `ungov-blobd`, `blobctl`)

Mirroring `ungov-relay` / `ungov-relayd` / `relayctl` keeps the exact same operational and security boundary:

```
crates/
├── ungov-blob/     # Library: HTTP/1.1 Blossom handler (hyper), BUD-11 auth,
│                   # content-addressed disk store + SQLite metadata, limits, admin protocol
└── ungov-blobd/    # Two binaries (like ungov-relayd + relayctl):
                    #   ungov-blobd: Unix socket 0660 (behind system tor), admin socket 0600,
                    #                --dev-listen behind `dev` feature only (INV-11)
                    #   blobctl:     operator CLI talking to the 0600 admin socket
```

### 4.1 Listener & Transport
- Listens on a Unix domain socket (`0660`, in a setgid `toranon` directory `/run/ungov-blob/blob.sock`) behind the system `tor` daemon's `HiddenServicePort 80 unix:/run/ungov-blob/blob.sock` — identical to `ungov-relayd` (guide section 8.4) with its own onion address, SELinux domain `ungov_blobd_t`, systemd unit `ungov-blobd.service`, and `deploy/` files.
- Serves HTTP/1.1 via `hyper::server::conn::http1` over the accepted Unix stream (strict header size cap `16 KiB`, header read timeout `15 s`, keep-alive disabled or short `30 s`, body streaming timeout `120 s`).
- `--dev-listen` TCP loopback listener exists **only** under `--features dev`, guarded by `compile_error!("INV-11 ...")` in release builds. Dev-mode `ungov-blobd` still configures a synthetic valid v3 `.onion` host in its config (just like `ungov-relayd` does for NIP-42) so BUD-11 `server` validation runs identically in dev and release (R-8).

### 4.2 Endpoints Supported (BUD-01 / 02 / 06 / 11 / 12)

**Headers on all responses (BUD-01):** `Access-Control-Allow-Origin: *`, `X-Content-Type-Options: nosniff`.
**Unsupported methods on recognized endpoints:** `405 Method Not Allowed` with the endpoint's exact `Allow` header.

| Method & Path | Spec | Auth (BUD-11) | Behaviour |
|---|---|---|---|
| `OPTIONS /upload` | BUD-01 / 02 / 06 | None | `204 No Content`, `Allow: HEAD, PUT, OPTIONS`, `Access-Control-Allow-Methods: HEAD, PUT, OPTIONS`, `Access-Control-Allow-Headers: Authorization, *`, `Access-Control-Expose-Headers: Allow`. |
| `OPTIONS /<64-hex>[.<ext>]` | BUD-01 / 12 | None | `204 No Content`, `Allow: GET, HEAD, DELETE, OPTIONS`, `Access-Control-Allow-Methods: GET, HEAD, DELETE, OPTIONS`, `Access-Control-Allow-Headers: Authorization, *`, `Access-Control-Expose-Headers: Allow`. (Does **not** advertise `PUT`, since BUD-13 is disabled.) |
| `GET /<64-hex>[.<ext>]` | BUD-01 | None (or optional operator `require_get_auth`) | Streams blob from disk; sets `Content-Type`, `Content-Length`, `Accept-Ranges: bytes`, `Cache-Control: public, max-age=31536000, immutable`, and optional RFC 8594 `Sunset` when retention is set. Supports single byte `Range: bytes=a-b` (RFC 9110); rejects multi-range (`416`/`400`). Returns `404` if missing or banned. |
| `HEAD /<64-hex>[.<ext>]` | BUD-01 | Same as `GET` | Identical headers to `GET`, no body. |
| `HEAD /upload` | BUD-06 | Required (`t=upload`, `x=X-SHA-256`) | Runs the exact pre-body validation checks below using `X-SHA-256`, `X-Content-Length`, `X-Content-Type`, and BUD-11 auth without reading a body. Returns `200`, `401`, `403`, `413`, `415`, `429`, or `507` with diagnostic `X-Reason` (and `X-Required-PoW: <u8>` if PoW is insufficient). |
| `PUT /upload` | BUD-02 | Required (`t=upload`, `x=<sha256>`) | **Strict fail-fast pre-body order (no temp file opened and zero body bytes read until all pass):**<br>1. Cap `Authorization` header (`<= 8 KiB`), parse BUD-11 `kind:24242` with exact event shape and `<= 16` tags, verify event ID + Schnorr signature (INV-5), `kind == 24242`, `t == "upload"`, `created_at` window, `expiration` window, `server` matches configured `.onion` (if present), single `x` tag, NIP-13 PoW >= `upload_pow_bits` (else `401`/`403` + `X-Required-PoW: <u8>`), key not in `banned_keys`, matches `allowed_upload_pubkeys` (if configured), within `uploads_per_key_per_hour`.<br>2. Reject `x` in `banned_hashes` (`403`); if `X-SHA-256` present and `!= x`, return `409 Conflict`.<br>3. Require `Content-Length` (`411 Length Required` if missing; reject chunked uploads), enforce `Content-Length <= max_blob_bytes` (`413`), `Content-Type` in `allowed_mime_types` (`415`), per-conn/server byte rate budgets (`429`), and atomically reserve `Content-Length` against `max_total_bytes` (`stored_bytes + inflight_tmp_bytes + content_length <= max_total_bytes`, released via RAII guard on drop/error; else `507`).<br>4. Only then stream body into `<data_dir>/tmp/` under exact `Content-Length` cap and timeout, hashing incrementally; reject mismatch with `409`/`400` and remove temp file. Atomically rename into `<data_dir>/blobs/<aa>/<bb>/<sha256>` (mode `0600`) and record metadata. Return `201 Created` (new) or `200 OK` (already stored, adding uploader ownership) with a BUD-02 JSON Blob Descriptor (`url`: `http://<configured-onion>/<sha256>.<ext>`, using `.jpg`/`.png`/`.webp`/`.bin`). |
| `DELETE /<64-hex>` | BUD-12 | Required (`t=delete`, `x=<sha256>`, single `x` tag) | Verifies BUD-11 signature, `t == "delete"`, `server` (if present), single `x == <sha256>`, and removes the caller's row in `blob_owners`. Deletes the blob file and `blobs` row only when no other uploader owns it. Returns `200 OK`, `401`, `403`, or `404`. |

**Explicitly disabled endpoints:** `GET /list/<pubkey>` (`404`/`403` by default to prevent uploader enumeration), `PUT /mirror`, `PUT /media`, `PUT /<sha256>`, `POST /<sha256>`.

### 4.3 Storage Schema & Disk Layout (`ungov-blob`)

- Files on disk: `<data_dir>/blobs/<sha[0..2]>/<sha[2..4]>/<sha256>` (temp file + `sync_all` + atomic `rename`; `<data_dir>/tmp/` swept on startup).
- SQLite metadata (`<data_dir>/blob.db`, WAL mode, single writer thread mirroring `ungov-relay`):
  - `blobs(sha256 TEXT PRIMARY KEY, size INTEGER NOT NULL, mime TEXT NOT NULL, uploaded_at INTEGER NOT NULL, last_accessed INTEGER NOT NULL)`
  - `blob_owners(sha256 TEXT NOT NULL, pubkey TEXT NOT NULL, uploaded_at INTEGER NOT NULL, PRIMARY KEY (sha256, pubkey))`
  - `banned_keys(pubkey TEXT PRIMARY KEY, banned_at INTEGER NOT NULL, reason TEXT NOT NULL)`
  - `banned_hashes(sha256 TEXT PRIMARY KEY, banned_at INTEGER NOT NULL, reason TEXT NOT NULL)`
  - `meta(k TEXT PRIMARY KEY, v TEXT NOT NULL)` (runtime-editable overrides from `blobctl set`)

### 4.4 Limits, Defaults, and Operator Tools (`blob.toml` & `blobctl`)

Defaults in `blob.example.toml`:
- `onion = "<56-char-v3>.onion"` (required; used for BUD-11 `server` validation and Blob Descriptor `url` generation)
- `max_blob_bytes = 8_388_608` (8 MiB)
- `max_total_bytes = 10_737_418_240` (10 GiB; accounts for both stored blobs and in-flight temp reservations)
- `max_connections = 128`
- `upload_pow_bits = 16` (NIP-13 PoW on `kind:24242` upload tokens; configurable `0..=24`, default `16`)
- `uploads_per_key_per_hour = 60`
- `upload_bytes_per_conn_per_min = 16_777_216` (16 MiB/min)
- `upload_bytes_per_server_per_hour = 1_073_741_824` (1 GiB/h)
- `download_bytes_per_conn_per_min = 33_554_432` (32 MiB/min)
- `allowed_mime_types = ["image/jpeg", "image/png", "image/webp", "application/octet-stream"]` (encrypted Marmot/DM blobs upload as `application/octet-stream`)
- `retention_days = 90` (optional periodic purge of blobs older than `retention_days`, emitting RFC 8594 `Sunset` header when set; `0` = keep until quota/delete)
- `require_upload_auth = true` (default `true`; optional `allowed_upload_pubkeys = []` for private servers)

`blobctl` (over `0600` admin socket, JSON-RPC matching `relayctl`):
- `stats` (blob count, total bytes, in-flight bytes, quota used, active connections, upload/download totals, ban counts)
- `ban-key <pubkey|npub> [--reason ...]` / `unban-key <pubkey|npub>` (also deletes blobs solely owned by the banned key)
- `ban-hash <sha256> [--reason ...]` / `unban-hash <sha256>` (immediately deletes file and prevents re-upload)
- `delete-blob <sha256>`
- `set <key> <value>` (live-tunable: `upload_pow_bits`, `max_blob_bytes`, `max_total_bytes`, `retention_days`)

---

## 5. Client Image Processing & Blossom HTTP Client (`ungov-core`)

### 5.1 Metadata Stripping & Re-encoding Pipeline (`ungov_core::media::sanitize`)

All decode/encode operations run off-lock on `spawn_blocking` behind a **bounded concurrency semaphore (max 2 concurrent jobs)** so simultaneous image views/uploads cannot multiply RAM usage.

Before **any** image is uploaded (public, avatar, group, or DM):

1. **Input cap:** Refuse input files `> 16 MiB` (`MAX_UPLOAD_INPUT_BYTES`) before decoding.
2. **Format sniff & strict decode:** Identify format by magic bytes (ignore filename extension); allow only **JPEG, PNG, WebP**. Read EXIF orientation tag (only the `1..=8` orientation integer via `image`'s decoder orientation hook) before discarding all metadata. Configure `image::Limits`:
   - `max_image_width = 4096`, `max_image_height = 4096`
   - Reject if `width as u64 * height as u64 > 8_388_608` (8 MP max)
   - `max_alloc = 96 * 1024 * 1024` (96 MiB — gives headroom for 16-bit PNGs and decoder scratch space at 8 MP while strictly bounding peak memory).
3. **Pixel normalization:** Apply EXIF orientation transform (rotate/flip) so the displayed image is upright without EXIF. Optionally downscale if requested (e.g., avatars capped at `512×512`, banners capped at `1500×500`).
4. **Clean re-encode from raw pixel buffer:**
   - Opaque images (`Rgb8`, no alpha): encode as baseline **JPEG** (quality 85, no JFIF comment, no EXIF/XMP/IPTC/ICC) — or **PNG** if the source was PNG and PNG output is smaller.
   - Images with alpha (`Rgba8`): encode as **PNG** (default compression, no `tEXt`/`zTXt`/`iTXt`/`eXIf`/`tIME`/`pHYs` chunks).
   - Output cap: re-encoded output MUST be `<= 8 MiB` (`MAX_BLOB_BYTES`). If JPEG at q=85 exceeds the cap, retry once at q=75; otherwise return a clear user error.
5. **Post-encode verification:** Compute `sha256(clean_bytes)`, `dim = (width, height)`, `mime` (`image/jpeg` or `image/png`), and confirm the clean bytes decode back cleanly.

The same strict `image::Limits` decoder and concurrency semaphore are used on **downloaded** images before caching/rendering so malformed network images cannot OOM or hang `ungov-cored`.

### 5.2 Blossom HTTP/1.1 Client (`ungov_core::media::blossom`)

- Built on `hyper::client::conn::http1::handshake` over a thin `TokioIo<AnonStream>` adapter wrapping `transport.connect(&PeerAddr::Onion(addr), port, &fresh_oneshot_key)` — zero `reqwest`, zero connection pooling, zero DNS, zero TLS.
- **Fresh `IsolationKey` per HTTP request** (INV-6, INV-7): every `GET`, `HEAD`, `PUT /upload`, and `DELETE` opens a fresh `Oneshot` Tor circuit and sends `Connection: close`.
- **Minimal headers:**
  - `GET /<sha256>` / `HEAD /<sha256>`: `Host: <onion[:port]>`, `Connection: close`. No `User-Agent`, no `Authorization`, no `Accept-Language`.
  - `PUT /upload`: `Host`, `Content-Type`, `Content-Length`, `X-SHA-256`, `Authorization: Nostr <base64url BUD-11>`, `Connection: close`.
  - `DELETE /<sha256>`: `Host`, `Authorization: Nostr <base64url BUD-11>`, `Connection: close`.
- **Timeouts & ceilings:** Connect + response-header timeout `45 s`, total transfer timeout `120 s`, never follow `3xx` redirects, abort stream immediately if response bytes exceed `max_bytes` (`min(MAX_BLOB_BYTES, media_auto_fetch_max_bytes)` for auto-fetch; `MAX_BLOB_BYTES` for explicit fetch).
- **Upload PoW & multi-server publishing:**
  - Proactively mine `16` bits on `kind:24242` upload tokens off-lock. If a server refuses with a structured `X-Required-PoW: <u8>` header (never parsing `X-Reason`, per BUD-02/BUD-06), allow at most **1 retry** up to a hard client ceiling of **`24` bits** (refusing demands `> 24` bits).
  - For multi-server uploads (up to 5 configured servers), generate a **separate fresh ephemeral keypair per `(blob, server)`** (under default `"ephemeral"` auth), require at least 1 success, verify every returned Blob Descriptor `url` is a valid `OnionBlobUrl` matching our `sha256`, and store each `(blob, server)` delete keypair in SQLCipher `media_upload`.
- **Download fallback order:**
  1. Check identity's scoped cache (`media_cache` keyed by `(scope_kind, scope_id, content_hash)`) first (instant, zero network).
  2. Build candidate onion URLs (capped at 6 total, deduplicated):
     - Explicit `url` / `locator blossom-v1` (valid `OnionBlobUrl` only),
     - Explicit `fallback` `OnionBlobUrl`s,
     - For public media: author's `kind:10063` onion servers (from local store; if absent, a single bounded `Oneshot` lookup **during explicit `media.fetch` only**, querying only the active identity's read relays and the author's already-known onion `kind:10002` write relays — never untrusted non-onion hints), constructing `http://<onion>/<sha256>`,
     - For group media: group's `0x800b` `default_blob_endpoints` (valid onion endpoints only), constructing `server_root || "/" || ciphertext_sha256` (no extension, per `encrypted-media.md`).
  3. Try candidates sequentially, each on a fresh `Oneshot` circuit, verifying streaming SHA-256 on every candidate.

---

## 6. Marmot Encrypted Group Media (`encrypted-media-v2` & Group Avatars)

### 6.1 Group Component Integration with MDK `v0.20.0`

Verified against MDK `v0.20.0` (`cgka-traits` & `cgka-engine` @ `7b5f8426`):

1. **Advertise support in `EngineBuilder` (`ungov-core/src/groups.rs`):**
   - Add `GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID` (`0x800b`) and `GROUP_BLOSSOM_IMAGE_COMPONENT_ID` (`0x8002`) to `.supported_app_components(...)`.
   - New groups created when the founder has at least one onion Blossom server configured install `EncryptedMediaPolicyV2::blossom_default(onion_endpoints_with_trailing_slash)` via `create_group_with_optional_app_components` (so existing Phase-6 groups remain joinable/operable, and admins can enable or update `0x800b` on any group via `group.media_servers_set` → `SendIntent::UpdateAppComponents`).
   - Sending encrypted group media requires `0x800b` to be present on the group with at least one onion `blossom-v1` endpoint (so every Marmot-conformant receiver's `allowed_locator_kinds` permits fetching it); if absent, the UI/CLI prompts an admin to configure the group's Blossom server(s).
2. **Sending an encrypted group image (atomic inside `group.send` — no pre-send epoch drift or crypto over IPC):**
   - `ungov-app` / `ungov-cli` stages the raw image via `media.upload_begin` / `media.upload_chunk` (no encryption or upload happens while composing) and passes the local `upload_id` to `group.send`.
   - Inside `ungov-core`:
     1. Validate identity is an active member and group has `0x800b` with onion `blossom-v1` endpoint(s).
     2. Off-lock: run §5.1 strip & re-encode → `(plaintext, plaintext_sha256, mime, dim)`. Canonicalize `mime` via `cgka_traits::app_components::canonicalize_marmot_media_type`. `filename` is `image.jpg`/`image.png`, or a name the user typed on purpose (sanitized, extension matched to the re-encoded type); never derived from the local file (owner, 2026-12-03).
     3. Under brief lock: call `engine.group_context(&group_id)` to read the live `(epoch, media_secret)` from `GROUP_ENCRYPTED_MEDIA_EXPORTER_CACHE_KEY`.
     4. Off-lock: derive `file_key = HKDF-Expand(media_secret, "encrypted-media-v2" || 0x00 || plaintext_sha256_bytes || 0x00 || mime || 0x00 || filename || 0x00 || "key", 32)`, sample random 12-byte `nonce`, encrypt with `ChaCha20Poly1305` using exact AAD (`"encrypted-media-v2" || 0x00 || plaintext_sha256_bytes || 0x00 || mime || 0x00 || filename`), compute `ciphertext_sha256`.
     5. Off-lock: upload `ciphertext` to the group's onion Blossom endpoint(s) using `Content-Type: application/octet-stream` and a **fresh one-time keypair per server** for BUD-11 `kind:24242` auth.
     6. Under lock: verify `current_epoch == upload_epoch`. If the group advanced during upload, re-derive, re-encrypt, and re-upload under the new epoch (at most 1 retry; otherwise return a retryable error) so the inner kind-9 message is always sent in the exact source epoch matching `media_secret`.
     7. Build the inner kind-9 app event with caption + `imeta` tag (`v encrypted-media-v2`, `locator blossom-v1 ...`, `ciphertext_sha256`, `plaintext_sha256`, `nonce`, `m`, `filename`, `dim`) and send via `SendIntent::ApplicationMessage`. Store the plaintext under the group's scoped cache key `('group', group_id, ciphertext_sha256)` so the sender sees it immediately.
3. **Receiving & decrypting an encrypted group image:**
   - When `Core::group_process` drains `GroupEvent::MessageReceived { group_id, message_id, epoch, payload, encrypted_media_secret, .. }`:
     - Parse valid `encrypted-media-v2` `imeta` tags (invalid tags are skipped attachment-locally, never dropping the message).
     - Derive and store each attachment's **`file_key`** (or per-message `media_secret`) keyed by **`(identity_id, group_id, msg_id, ord)`** in SQLCipher `group_message_media` (not keyed by numeric `epoch`, so competing MLS fork branches sharing an epoch number never overwrite each other!). If `encrypted_media_secret` was `None`, lazily fall back to `engine.retained_encrypted_media_exporter_secret(&group_id, epoch)` at fetch time.
     - When `GroupEvent::AppMessageInvalidated` fires (fork rollback), delete the invalidated message's `group_message_media` rows (and any cached blob for its `ciphertext_sha256`).
     - **History rule compliance:** `Store::group_purge` (when leaving/removed from a `delete`-rule group or on `group.past_delete`) deletes all `group_message_media` rows and all `media_cache` rows with `scope_kind IN ('group', 'group_avatar') AND scope_id = group_id` inside `<data_dir>/media/<identity_id>.db`.
   - On explicit fetch (or auto-fetch if enabled and permitted):
     - Download `ciphertext` from valid onion locator(s) / group `0x800b` fallback endpoint(s) over fresh `Oneshot` circuit.
     - Verify `sha256(ciphertext) == ciphertext_sha256`.
     - Decrypt ChaCha20-Poly1305 with the attachment's `file_key` and exact canonical AAD, verify `sha256(plaintext) == plaintext_sha256`, verify image decode limits, store decrypted image in `<data_dir>/media/<identity_id>.db` under `('group', group_id, ciphertext_sha256)`.
4. **Group avatars (`marmot.group.blossom.image.v1`, `0x8002`, optional):**
   - Admin uploads stripped `512×512` avatar encrypted with fresh random `image_key` (32 B) + `image_nonce` (12 B) + AAD `"marmot-group-image-v1" || 0x00 || canonical_media_type`, signed with fresh `image_upload_key` (32 B), to the group's `0x800b` `default_blob_endpoints`, and commits `0x8002` via `SendIntent::UpdateAppComponents`. Fetchers retrieve `server_root || "/" || hex(image_hash)` from the group's `0x800b` endpoints, verify `image_hash`, decrypt, and cache under `('group_avatar', group_id, image_hash)`.

---

## 7. DM File Attachments (NIP-17 Kind `15` — Optional Scope)

If approved by the owner (see §11 Open Decision #3):
- Sender strips/re-encodes the image (§5.1), generates random 32-byte key (64 lowercase hex) and 12-byte nonce (24 lowercase hex), encrypts with **AES-256-GCM** (`aes-gcm` crate, empty AAD per NIP-17), uploads ciphertext (`application/octet-stream`) to sender's onion Blossom server(s) using a fresh one-time BUD-11 keypair per server, and wraps a kind-15 rumor (`content` = onion blob URL, tags `file-type`, `encryption-algorithm = aes-gcm`, `decryption-key`, `decryption-nonce`, `x` = ciphertext SHA-256, `ox` = plaintext SHA-256, `size`, `dim`, `fallback`) inside the existing NIP-59 kind-13/kind-1059 gift-wrap pipeline (peer copy + self copy).
- **Security constraint:** Never generate NIP-17's optional `thumb` field (NIP-17 specifies encrypting `thumb` with the same `(key, nonce)`, which is catastrophic AES-GCM nonce reuse; ignore incoming `thumb` tags).
- Receiver opens the gift wrap during DM ingest (kind `15` allowed alongside kind `14` inside decrypted DM rumors only; never accepted bare on relays), stores attachment metadata + key/nonce in SQLCipher `dm_media`, and fetches/decrypts on explicit click (or auto-fetch cap) over fresh `Oneshot` circuit, verifying `x`, AES-GCM tag, and `ox`, caching under `('dm', dm_id, ciphertext_sha256)`.
- *Tradeoff:* NIP-17 kind `15` requires adding `aes-gcm`, whereas Marmot `encrypted-media-v2` reuses `chacha20poly1305` (already pinned). Deferring kind `15` keeps Phase 8 smaller with zero extra crypto crates.

---

## 8. Encrypted Local Media Cache, Store Schema & IPC Handoff

### 8.1 Encrypted At-Rest Cache (`ungov-core`, INV-8)

- **Storage:** One per-identity SQLCipher database `<data_dir>/media/<identity_id>.db` (mode `0600` in `<data_dir>/media/` mode `0700`, mirroring `<data_dir>/mls/<identity_id>.db`).
- **Keying:** Per-identity raw SQLCipher key derived via two-step domain-separated HKDF-SHA256: `media_root = HKDF-SHA256(vault_data_key, "ungov/media-cache/v1")` (leaving `vault.rs` as a sub-key, matching `MLS_DB_LABEL`), then `HKDF-SHA256(media_root, identity_id_le_bytes)`. Opened with `PRAGMA secure_delete = ON`, `PRAGMA auto_vacuum = INCREMENTAL`, `PRAGMA journal_mode = WAL`, `PRAGMA synchronous = FULL`, `PRAGMA trusted_schema = OFF`.
- **Why SQLCipher DB instead of per-blob encrypted files:** Hides cached image counts, exact plaintext byte sizes (which otherwise fingerprint public blobs), and per-blob filesystem timestamps from a powered-off disk adversary, and satisfies INV-8 literally (*"Everything the client stores is inside an encrypted database"*).
- **Scoped cache table inside `<data_dir>/media/<identity_id>.db`:**
  - `media_cache(scope_kind TEXT NOT NULL, scope_id TEXT NOT NULL, content_hash TEXT NOT NULL, plaintext_sha256 TEXT NOT NULL, mime TEXT NOT NULL, size INTEGER NOT NULL, width INTEGER NOT NULL, height INTEGER NOT NULL, bytes BLOB NOT NULL, last_used INTEGER NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY (scope_kind, scope_id, content_hash))`
  - Scopes:
    - Public posts / profiles: `('public', '', sha256)`
    - Group message attachment: `('group', group_id_hex, ciphertext_sha256)`
    - Group avatar: `('group_avatar', group_id_hex, image_hash)`
    - DM attachment (if enabled): `('dm', dm_id_hex, ciphertext_sha256)`
  - Strictly capped per identity by `media_cache_max_mb` (default `256 MiB`, LRU eviction + `PRAGMA incremental_vacuum` after purges/evictions).
- **SQLCipher metadata tables inside `main.db` (migration):**
  - `blossom_server(identity_id, url, ord, auth_mode)` — identity's configured onion Blossom servers (published as `kind:10063`).
  - `event_media(event_id, ord, url, sha256, mime, size, width, height, alt, fallbacks_json)` — derived from `kind:20`, `kind:1`, `kind:1111`, `kind:0` on ingest.
  - `group_message_media(identity_id, group_id, msg_id, ord, locator_urls_json, ciphertext_sha256, plaintext_sha256, nonce_hex, mime, filename, width, height, file_key_blob)` — derived from inner kind-9 `imeta` tags; `file_key_blob` is derived at `MessageReceived` time (never keyed by numeric epoch) and deleted on `AppMessageInvalidated`, retention pruning, or `group_purge`.
  - `media_upload(identity_id, sha256, server_url, blob_url, mime, size, width, height, delete_key_enc, uploaded_at)` — tracks uploads and per-`(blob, server)` ephemeral delete keys for `media.delete` and `UploadRef` ownership checks.
- **Lifecycle & erasure:**
  - `identity.delete` closes and deletes `<data_dir>/media/<identity_id>.db` (including `-wal`/`-shm`, even on post-commit error, plus an unlock sweep of orphaned `media/*.db` files mirroring `mls/`).
  - `vault.wipe` removes `<data_dir>/media/` completely.
  - `group.past_delete` and `delete`-rule leave/removal delete matching rows from `group_message_media` and from `<data_dir>/media/<identity_id>.db`, followed by `PRAGMA incremental_vacuum`.
  - Retention pruning evicts cache rows older than retention days and enforces the per-identity LRU byte budget.

### 8.2 IPC Transfer Beyond `MAX_LINE = 1 MiB` (`ungov-ipc` & `ungov-cored`)

`ungov-ipc` keeps `MAX_LINE = 1 MiB` unchanged (INV-5):

1. **Display rendering (`media.image` — single fast IPC call, strictly `< MAX_LINE`):**
   - `ungov-app` requests `media.image { identity, scope, max_dim: 64..=1024 }` (where `scope` is `{ kind, scope_id, hash }`, never an arbitrary URL or unscoped hash).
   - `ungov-cored` reads the cached blob from `<data_dir>/media/<identity_id>.db`, decodes under strict limits (behind the decode semaphore), scales to fit `max_dim`, and encodes a stripped PNG/JPEG using a **progressive size-enforcement loop** (JPEG q=85 → q=70 → downscale ×0.75; PNG → downscale ×0.75 or JPEG fallback when opaque) guaranteeing output `<= 600 KiB` raw (`<= 800 KiB` base64, strictly below `MAX_LINE = 1 MiB`).
   - **Zero plaintext files written to disk**, **zero URL/path loading in `ungov-app`**, single round-trip per displayed image.
   - *Decoder choice in `ungov-app` (Open Decision #4):*
     - **Recommended:** `ungov-app` enables `iced`'s `image-without-codecs` feature + pure-Rust `png` and `zune-jpeg` (zero network crates, verified by `ci.sh` INV-2), decoding only `ungov-cored`-re-encoded bytes into `iced::widget::image::Handle::from_rgba(w, h, rgba)`.
     - *Alternative:* `ungov-cored` returns chunked raw RGBA (`iced/image-without-codecs` only, zero codec crates in `ungov-app`), at ~4–6 MiB IPC traffic per lightbox image.
2. **Staged upload & full-resolution export (chunked IPC, `<= 512 KiB` raw / `<= 684 KiB` base64 per line):**
   - **Upload staging:** `media.upload_begin { identity, filename }` → returns `upload_id`; `media.upload_chunk { upload_id, seq, data_b64 }` (capped at `16 MiB` total per session; bounded to **max 4 concurrent sessions per IPC connection [matching `MAX_NOTE_ATTACHMENTS = 4` for `group.send`], 8 daemon-wide, 64 MiB daemon-wide staged RAM cap, 5-minute idle TTL**, zeroized and dropped on disconnect/lock/wipe).
   - **Public upload commit:** `media.upload_commit { upload_id, purpose: "post" | "avatar" | "banner" }` runs §5.1 strip/re-encode off-lock (`spawn_blocking`) and uploads over `Oneshot` to the identity's Blossom server(s), returning `{ upload_ref, sha256, url, mime, size, width, height, fallbacks }` and recording it in `media_upload`.
   - **Group upload:** `group.send` takes the staged `upload_id` directly (running sanitize → epoch read → encrypt → upload → epoch check → send inside `ungov-core`; zero crypto fields cross IPC).
   - **`UploadRef` validation (INV-1, INV-6):** `picture.publish`, `note.publish`, `community.post`, and `profile.set` validate every `UploadRef` against the active identity's `media_upload` rows (rejecting cross-identity refs, non-onion URLs, or disallowed MIME types).
   - **Download / Fetch:** `media.fetch { identity, target }` (where `target` names an event attachment, group message attachment, group avatar, or profile avatar/banner by local ID — **never** an arbitrary client-supplied URL) runs off-lock over `Oneshot` (abortable on `vault.lock`), verifies SHA-256 / AEAD, populates `<data_dir>/media/<identity_id>.db`, emits `data.changed`, and returns `{ scope, mime, size, width, height }`.
   - **Save full-res to file:** `media.read_chunk { identity, scope, offset, len <= 524_288 }` lets `ungov-cli` or `ungov-app` export a verified cached image to a user-chosen path without `ungov-cored` touching arbitrary user directories.

### 8.3 IPC Methods & CLI Commands

- **Blossom server management:** `media.server_list`, `media.server_add { identity, url, auth_mode }`, `media.server_remove { identity, url }` (publishes updated `kind:10063`).
- **Settings extension (`settings.get` / `settings.set`):** `media_auto_fetch_max_bytes` (`u64`, default `0`, cap `8_388_608`), `media_cache_max_mb` (`u32`, default `256`, range `16..=4096`).
- **Media operations:** `media.upload_begin` / `media.upload_chunk` / `media.upload_commit`, `media.fetch`, `media.image`, `media.read_chunk`, `media.delete { identity, sha256 }` (local public cache + Blossom `DELETE /<sha256>` using stored per-server delete key), `media.cache_clear { identity }`.
- **Content publishing extensions:**
  - `picture.publish { identity, title, content, images: [UploadRef], content_warning? }` (`kind:20`)
  - `note.publish` / `community.post` gain optional `attachments: [UploadRef]` (NIP-92 `imeta`)
  - `profile.set` gains optional `picture: Option<UploadRef>`, `banner: Option<UploadRef>`
  - `group.send` gains optional `attachments: [StagedUploadId]` (`encrypted-media-v2`), plus `group.media_servers_set` (`0x800b`) and `group.avatar_set` (`0x8002`)
- **CLI (`ungov-cli media …`):** `server list|add|remove`, `upload <file>`, `fetch <target>`, `save <scope> <out>`, `delete <sha256>`, `post-picture <title> <file>...`, plus `--attach <file>` on `post`, `community post`, `group send`, and `--avatar <file>` on `profile set`. Every Phase 8 flow is scriptable for `scripts/tor-media.sh`.

---

## 9. Desktop UI (`ungov-app`)

All UI work follows the `ungov-ui` skill (safety rules win over aesthetics):

- **Attachment names:** the file chooser's name is never sent; `media.upload_begin.filename` stays `None` unless the user types a name into a field meant for it (owner, 2026-12-03).
- **Explicit fetch & honest status (INV-4):** Unfetched images render a calm, bounded card showing sanitized filename/alt text, MIME type, declared byte size (if known), target onion server short-id, and an explicit **"Load image"** button. When the user enables `media_auto_fetch_max_bytes > 0`:
  - Auto-fetch triggers **only** when a followed author's or joined group's item is rendered in the active UI view (never on background sync/ingest, never for strangers on Discover or unjoined communities).
  - Public posts and `kind:0` avatars without a declared `size` **always require a click**.
  - Marmot `encrypted-media-v2` (which carries no `size` field in the spec) requires a click unless the user opts in to streaming up to `media_auto_fetch_max_bytes` (aborting cleanly if exceeded).
  - Settings UI explicitly warns that auto-fetching reveals when the user views a post to the blob server operator (timing correlation, also recorded in `DECISIONS.md` Known Residual Risks).
- **Content-warning gating:** NIP-68 `content-warning` posts **never auto-fetch**; they render an explicit **"Load & show sensitive image (<sanitized reason>)"** click gate before any network request is made.
- **No layout shift or overflow:** Reserve aspect-ratio box from `dim` (clamped to sane bounds), clip/sanitise `alt`, `title`, `filename`, and `content-warning` through `ungov_app::text::sanitise`, display click-to-open lightbox for full view.
- **Composer:** Starts with a local path input (any native file-picker crate such as `rfd` requires a separate R-5 / INV-2 / Phase-9 sandbox check before pinning); shows pre-upload strip notice ("Metadata will be stripped and image re-encoded before upload") and per-image alt-text field.
- **Avatars:** Profile avatars (when onion-only and loaded) appear alongside the permanent identicon/fingerprint — never replacing or hiding the key fingerprint.
- **Settings & Media servers:** Manage the active identity's onion Blossom servers (`kind:10063`), set `media_auto_fetch_max_bytes` (default `0` — "Click to load"), and view/clear the encrypted media cache.

---

## 10. Deferred Phase 6 Tor-Run Improvements

Two findings from Phase 6 manual Tor runs ([`DECISIONS.md`](DECISIONS.md) 2026-11-30) were queued for Phase 8:

1. **Inbox reconnect backoff:** Cap exponential backoff on inbox connections at `90 s` (down from `300 s`) with jitter so a transient Arti onion-circuit failure does not delay DM/group-invite delivery by 10 minutes.
2. **In-place `Groups` re-subscription:** When joining a new group on an already-open `Groups` relay connection, send updated `REQ` / NIP-77 catch-up over the existing WebSocket instead of tearing down and opening a brand-new Tor onion circuit (which took `>120 s` in Phase 6 run 3).

---

## 11. New Dependencies (R-5) & Open Owner Decisions (R-7)

### 11.1 Candidate Dependencies (Verified Before Pinning)

| Crate | Newest stable | License | Purpose | Where used | INV-2 / Safety notes |
|---|---|---|---|---|---|
| `image` | `0.25.10` | MIT OR Apache-2.0 | Decode/resize/re-encode JPEG, PNG, WebP (`default-features = false`, features `["png", "jpeg", "webp"]` only) | `ungov-core` only | Pure Rust (`png`, `zune-jpeg`, `image-webp`, `bytemuck`, `moxcms`, `num-traits`); no `rayon`, no C codecs (`dav1d`), no `gif`/`tiff`/`exr`/`avif`, zero network/I/O crates. |
| `http-body-util` | `0.1.5` | MIT | Streaming bounded HTTP/1.1 body combinators for `hyper 1.13` (`default-features = false`) | `ungov-core`, `ungov-blob` | Zero network crates; banned from `ungov-app`/`ungov-cli`/`ungov-ipc` by `ci.sh` (`http-body`). |
| `png` & `zune-jpeg` (only if recommended §8.2 option is chosen) | `0.18.0` / `0.5.5` | MIT OR Apache-2.0 | Decode `ungov-cored`-re-encoded display bytes in `ungov-app` (`iced/image-without-codecs`) | `ungov-app` (already in tree via `image`) | Zero network crates; `ci.sh` INV-2 check verifies. |
| `aes-gcm` (only if DM kind `15` is approved) | check at Task 2 | MIT OR Apache-2.0 | NIP-17 kind-15 `aes-gcm` file encryption | `ungov-core` | Pure RustCrypto; omit if DM kind `15` is deferred. |

*Note:* `hyper 1.13.0` is already pinned in the root `Cargo.toml` (`default-features = false`); we enable `["client", "http1"]` in `ungov-core` and `["server", "http1"]` in `ungov-blob` without adding `hyper-util`.

### 11.2 Owner Decisions (Resolved 2026-12-02)

1. **Overall approval:** `docs/MEDIA_DESIGN.md` approved (owner, 2026-12-02).
2. **Blossom BUD-11 (`kind:24242`) vs P-3:** Approved — P-3's ban on NIP-96/98 remains strictly enforced; Blossom uses BUD-11 (`kind:24242`) with per-`(blob, server)` ephemeral upload keys by default and `server`-scoped tokens.
3. **DM kind `15` (`aes-gcm`) scope:** Included in Phase 8 (Task 4, alongside Marmot encrypted group media; `thumb` forbidden to prevent AES-GCM nonce reuse).
4. **`ungov-app` display decoding:** Approved — `ungov-cored`-re-encoded PNG/JPEG over single `<1 MiB` IPC + pure-Rust `png`/`zune-jpeg` in `ungov-app` (`iced/image-without-codecs`).
5. **Deferred Phase 6 Tor-run transport fixes (§10):** Included in Phase 8 (Task 5).

---

## 12. Proposed Implementation Task Breakdown

Once `docs/MEDIA_DESIGN.md` is approved:

- **Task 2 — Proto & Onion Blossom Server (`ungov-proto`, `ungov-relay`, `ungov-blob`, `ungov-blobd` + `blobctl`, `deploy/`):**
  - `OnionHttpBase`, `OnionBlobUrl`, `imeta` parsers/builders (public + Marmot `encrypted-media-v2`), kinds `20`/`10063` in `ALLOWED_KINDS`, `24242` rejected on relays.
  - `ungov-blob` library + `ungov-blobd` + `blobctl`, fail-fast pre-body BUD-11/PoW/quota validation, streaming SHA-256 store, BUD-01/02/06/11/12, `deploy/` systemd/SELinux/torrc, unit & conformance tests.
- **Task 3 — Client Image Pipeline, Blossom HTTP Client, Encrypted Cache & Public Media (`ungov-core`):**
  - Pin `image` + `http-body-util`; metadata stripping & re-encoding (EXIF/XMP/IPTC/ICC removal tests + pixel/byte/concurrency cap tests); `Oneshot` Blossom HTTP client; per-identity SQLCipher cache (`<data_dir>/media/<id>.db`) with scoped keys; `kind:10063`, `kind:20`, `kind:1`/`1111` `imeta`, onion-only `kind:0` avatars/banners; multi-vault loopback tests.
- **Task 4 — Marmot Encrypted Group Media (and optional DM kind `15`) (`ungov-core`):**
  - MDK `0x800b` (`EncryptedMediaPolicyV2`) & `0x8002` (`MarmotGroupBlossomImageV1`), per-message `file_key` storage & `AppMessageInvalidated` cleanup, HKDF + ChaCha20-Poly1305 AEAD, atomic `group.send` encrypt+upload+epoch check, `delete`/`keep` history-rule purge, loopback group media tests (incl. fork safety, post-removal confidentiality, and hash/AEAD tamper rejection).
- **Task 5 — IPC, Daemon, CLI, Deferred Phase 6 Fixes & Real-Tor Script (`ungov-ipc`, `ungov-cored`, `ungov-cli`, `scripts/tor-media.sh`):**
  - Bounded staged upload sessions + single-call `media.image` (progressive `<= 600 KiB` loop) + `media.read_chunk`, `media.*` & `picture.publish` handlers off-lock (`vault.lock` never blocked), `ungov-cli media …`, §10 inbox-backoff & Groups in-place re-subscribe fixes, loopback IPC tests, and live Tor end-to-end `scripts/tor-media.sh`.
- **Task 6 — Desktop UI (`ungov-app`, following `ungov-ui` skill) & UI Seed Script:**
  - Safe click-to-load image cards, `content-warning` click-before-fetch gates, lightbox, image attachment composer, picture post rendering, onion-only profile/group avatars, Blossom server & auto-fetch settings, `scripts/ui-media.sh`.
- **Task 7 — Fuzzing & Phase 8 Close:**
  - Fuzz targets for `imeta` parser, `OnionHttpBase`/`OnionBlobUrl`, and BUD-11/Blossom HTTP parsing (10 min each, 0 crashes), full phase-wide `invariant-reviewer` pass, measurements in `DECISIONS.md`, `./ci.sh` green.

---

## 13. Phase 8 Acceptance Criteria

Phase 8 is complete only when every item below has a passing automated test, real-Tor script measurement, or static CI check:

1. **Onion Blossom server & operator controls:** `ungov-blobd` runs behind the system `tor` daemon as an onion service (with SELinux enforcing on Fedora 44); `OPTIONS`, `PUT /upload`, `HEAD /upload`, `GET /<sha256>` (incl. `Range`), `HEAD /<sha256>`, and `DELETE /<sha256>` conform to BUD-01/02/06/11/12; invalid/expired/wrong-server/wrong-hash/low-PoW BUD-11 tokens, missing `Content-Length`, oversized blobs, quota exhaustion (including concurrent in-flight reservations), rate floods, and banned keys/hashes are rejected **before** writing temp files; `blobctl` `stats`, `ban-key`, `ban-hash`, `delete-blob`, and `set` work over the `0600` admin socket.
2. **Metadata stripping & re-encoding:** Uploading a JPEG/PNG/WebP containing EXIF GPS/camera tags, XMP, IPTC, ICC profile, PNG text/time chunks, and EXIF rotation produces a blob with zero metadata chunks/headers, correct upright pixel orientation, and matching SHA-256 and `dim` (verified by automated binary inspection of the stored blob).
3. **Hash verification, scoped caching & tamper resistance (INV-5):** A blob server returning bytes whose SHA-256 does not match the requested hash (public or encrypted ciphertext), or a tampered AEAD ciphertext / mismatched `plaintext_sha256` in a group message, is rejected without caching or displaying; a public cache hit never bypasses group/DM AEAD verification or suppresses a public fetch for a privately received hash; malformed/oversized/decompression-bomb images are refused under `image::Limits` and concurrency caps.
4. **Download gating, onion-only & unlinkability (INV-1, INV-4, INV-6, INV-7, INV-9):** With default `media_auto_fetch_max_bytes = 0`, receiving a picture post, avatar, or group attachment triggers **zero** HTTP connections to any Blossom server until the user explicitly requests fetch; with `media_auto_fetch_max_bytes > 0`, background ingest, strangers, `content-warning` posts, and sizeless public posts still trigger zero fetches, and auto-fetch aborts above the cap even when `size` is forged; clearnet URLs and HTTP 3xx redirects are never contacted; every Blossom request runs on a fresh `Oneshot` Tor circuit with zero `Authorization` header on `GET` and fresh one-time upload keys per `(blob, server)` (verified by instrumented loopback relays/blob servers and live Tor run).
5. **Marmot encrypted group media (MIP-04 / `encrypted-media-v2`):** Two group members exchange an encrypted image via an onion Blossom server; the blob stored on the server is opaque ciphertext (no image magic bytes, no plaintext bytes, no identity pubkey on upload auth); a member added later cannot decrypt prior-epoch media and a removed member cannot decrypt media sent after removal; competing forks and `AppMessageInvalidated` clean up keys properly; `delete`-rule departure / `group.past_delete` purges both `group_message_media` keys and cached blobs.
6. **Encrypted at rest & clean erasure (INV-8, INV-6):** All cached blobs live inside `<data_dir>/media/<identity_id>.db` (SQLCipher); byte search across `<data_dir>` finds no plaintext image bytes, no unencrypted blob files, and no plaintext media secrets; two sibling identities in one vault never share cached blobs; `identity.delete` and `vault.wipe` leave zero media files behind.
7. **UI & dependency boundary (INV-2, INV-11):** `ungov-app` displays fetched public picture posts, inline images, avatars, and encrypted group images exclusively from bytes handed over by `ungov-cored`, sanitising all alt/title/filename/warning text; `ci.sh` INV-2 and INV-11 checks pass; `scripts/tor-media.sh` passes end-to-end over real Tor with 0 failures/warnings.
8. **Parser robustness:** Fuzz targets for `imeta`, `OnionHttpBase`/`OnionBlobUrl`, and BUD-11/Blossom HTTP parsing run 10 minutes each with 0 crashes.
