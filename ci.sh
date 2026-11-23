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
# The UI, the CLI and the IPC crate must not be able to reach the network.
banned='^(ungov-transport|arti-client|tor-.*|tokio-tungstenite|hyper(-.*)?|(.*-)?reqwest|ureq|isahc|curl|surf|attohttpc|http-body|rustls|native-tls|tokio-socks|nostr-sdk|nostr-relay-pool|iced_beacon|iced_devtools) '
for p in ungov-app ungov-cli ungov-ipc; do
  tree=$(cargo tree --locked -p "$p" -e normal --prefix none)
  [ -n "$tree" ] || { echo "boundary check broken: empty tree for $p"; exit 1; }
  if hits=$(grep -E "$banned" <<<"$tree" | sort -u); then
    echo "FAIL: $p depends on:"; echo "$hits"; exit 1
  fi
done
echo ok

step "dev feature cannot ship (INV-11)"
if out=$(cargo build --release --locked --workspace --features dev 2>&1); then
  echo "FAIL: release build with --features dev succeeded"; exit 1
fi
grep -q 'INV-11' <<<"$out" || { echo "FAIL: build failed, but not on INV-11:"; echo "$out"; exit 1; }
echo ok

printf '\nci.sh: all checks passed\n'
