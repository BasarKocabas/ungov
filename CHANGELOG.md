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
