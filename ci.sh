#!/usr/bin/env bash
# Local CI (guide phase 0, section 14.2). Run from the repository root.
set -euo pipefail
cd "$(dirname "$0")"

step() { printf '\n== %s\n' "$*"; }

step "format";  cargo fmt --all --check
step "clippy";  cargo clippy --workspace --all-targets --locked -- -D warnings
step "clippy (dev feature)"
cargo clippy --workspace --all-targets --locked --features dev -- -D warnings
step "deny";    cargo deny check
step "audit";   cargo audit
step "tests";   cargo nextest run --workspace --locked --features dev --no-tests=warn

step "dependency boundary (INV-2, section 4.3)"
# The UI, the CLI, the IPC crate and the sandbox must not be able to reach the network.
banned='^(ungov-transport|arti-client|tor-.*|tokio-tungstenite|hyper(-.*)?|(.*-)?reqwest|ureq|isahc|curl|surf|attohttpc|http-body|rustls|native-tls|tokio-socks|nostr-sdk|nostr-relay-pool|iced_beacon|iced_devtools) '
for p in ungov-app ungov-cli ungov-ipc ungov-sandbox; do
  tree=$(cargo tree --locked -p "$p" -e normal --prefix none)
  [ -n "$tree" ] || { echo "boundary check broken: empty tree for $p"; exit 1; }
  if hits=$(grep -E "$banned" <<<"$tree" | sort -u); then
    echo "FAIL: $p depends on:"; echo "$hits"; exit 1
  fi
done
echo ok

step "dev feature cannot ship (INV-11)"
# Every package with a `dev` feature must refuse it in a release build with its own guard
# (cargo stops at the first failing crate, so one workspace build would test only one guard).
dev_pkgs=$(grep -l '^dev = ' crates/*/Cargo.toml | sed 's#crates/\([^/]*\)/Cargo.toml#\1#')
[ -n "$dev_pkgs" ] || { echo "INV-11 check broken: no package has a dev feature"; exit 1; }
for p in $dev_pkgs; do
  if out=$(cargo check --release --locked -p "$p" --features dev 2>&1); then
    echo "FAIL: $p: release build with --features dev succeeded"; exit 1
  fi
  if ! grep -q 'INV-11' <<<"$out" || ! grep -q "could not compile \`$p\`" <<<"$out"; then
    echo "FAIL: $p: release build failed, but not on its own INV-11 guard:"; echo "$out"; exit 1
  fi
done
echo ok

printf '\nci.sh: all checks passed\n'
