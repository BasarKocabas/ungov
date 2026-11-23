---
name: ungov-ui
description: Use for any design or code work on the ungov desktop UI (`crates/ungov-app`, iced, phase 5+): screens, layout, colour, typography, components, mockups. Loads ungov's safety rules for the UI, then the frontend-design skill for visual direction. The safety rules win over any design advice.
---

# ungov UI: design inside the safety rules

1. Invoke the `frontend-design:frontend-design` skill and follow its process (brief, token plan,
   self-review, build, critique), adapted as in "Translating web advice" below.
2. Check every proposal and every diff against the rules below before showing or committing it.
   A rule beats an aesthetic choice; if a design idea needs a rule broken, drop the idea and say so.
3. Read guide section 12 (and 11.1 / 11.2 for the feature being drawn) before designing a screen.

## Hard rules (guide 12.1, INV-1/2/3, R-10)

- **No network from the UI.** No HTTP, TLS or SOCKS crate in `ungov-app`'s tree (`ci.sh`); no
  remote fonts, icons, images, avatars, emoji packs or link previews. Fonts and icons are bundled in the binary (licence checked, OFL or
  similar, R-5 row in DECISIONS.md). Images arrive as bytes from the core (phase 8), never a URL.
- **IPC only.** The app talks to `ungov-cored` through `ungov-ipc`. No keys, no vault, no store
  access. `./ci.sh`'s dependency-boundary check must pass for `ungov-app`.
- **User text is plain text.** Names, notes, DMs, relay info, error strings from relays: all go
  through the one text sanitiser. No markup, no Markdown, no autolinking. Strip or neutralise
  control characters, bidi overrides and isolates (U+202A–202E, U+2066–2069, U+200E/200F,
  U+061C), and cap length and line count so a hostile string cannot break layout or spoof chrome.
- **Names are not identity.** Every displayed name sits next to the locally generated identicon
  and the short key fingerprint (guide 11.1). Never style user text so it can pass for app UI
  (system banners, warnings, "verified" marks). Never truncate the fingerprint away.
- **Switching identities is unmistakable.** The active identity is always visible on screens that
  act as it (compose, follow, DM). An action never silently uses another identity.
- **Secrets.** Passphrase fields never echo and are cleared after use. Never show a secret key;
  export shows the `ncryptsec` only on explicit request, with a warning. Avoid the clipboard for
  secrets; if offered, warn and clear it after a short time. Nothing secret or user-written in
  logs, panics or `Debug` (R-10).
- **Honest state.** Network and Tor state are shown, never waited on. Outgoing items show
  "queued / sent to n relays". DMs state that they have no forward secrecy (guide 11.2).
  No read receipts, typing indicators or "online" presence: they leak metadata.
- **No telemetry**, crash reporter, update check or analytics.
- **Destructive actions** (wipe all data, delete identity, remove relay) need a confirmation that
  names what is lost.
- **Lists are virtualised** and paged with IPC cursors; never load a whole feed. Frame time
  target 16 ms at the 95th percentile with 100,000 notes.
- Dev-only screens or shortcuts live behind the `dev` feature (INV-11).

## Translating web advice to iced

- frontend-design talks in HTML/CSS; build the same tokens as Rust constants (colours, type
  scale, spacing) in one theme module, and iced widgets and styles instead of CSS selectors.
- "Responsive down to mobile" becomes: usable from a narrow window to a wide one, and correct at
  fractional scaling on Wayland (KDE Plasma).
- Keep its quality floor: visible keyboard focus, full keyboard use, contrast, reduced motion.
- Mockups stay local (ASCII wireframes, or the running app via `/run`). Don't publish
  mockups or screenshots to an external service without the owner's say-so (owner rule: no
  project details to external services).
