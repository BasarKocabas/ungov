---
name: phase-start
description: Start a phase of docs/IMPLEMENTATION_GUIDE.md - refresh every dependency pin to its newest stable version, re-run CI, record results, and list the phase's tasks and VERIFY items.
disable-model-invocation: true
argument-hint: "<phase number>"
---

Start phase $ARGUMENTS of `docs/IMPLEMENTATION_GUIDE.md`.

1. **Gate (R-1).** Confirm every acceptance criterion of the previous phase is met, citing the
   test or the DECISIONS.md measurement for each. If one is missing, stop and report it.
2. **Refresh pins (owner rule).** For each `=` pin in the root `Cargo.toml` and `fuzz/Cargo.toml`,
   find the newest stable release (`cargo search <crate> --limit 1`, or `cargo info <crate>`),
   plus the Rust toolchain in `rust-toolchain.toml`. Bump them, then `cargo update -w`.
   - For a major or pre-1.0 minor bump, read that version's changelog before touching code (R-4).
   - If a bump breaks the build: fix the code. If the newest version is unusable (MDK vs newest
     `nostr`, a missing feature the guide assumes), stop and ask the owner (R-7). Don't hold a crate back
     silently.
3. **Verify.** `./ci.sh` must pass.
4. **Record.** Update the pinned versions table in `docs/DECISIONS.md` (old → new). Edit the
   guide where it names an outdated version or API and note why. Add a CHANGELOG line.
   Commit: `Phase N start: refresh dependency pins`.
5. **Brief.** Print the phase's tasks, acceptance criteria and every VERIFY item it touches
   (Appendix C), and which `docs/specs/` files must be read first (R-2). Recommend entering
   plan mode for the first task.
