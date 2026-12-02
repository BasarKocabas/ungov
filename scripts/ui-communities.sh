#!/usr/bin/env bash
# Phase 7 look-and-feel run (guide 14.1): the desktop app's Communities tab, seeded over real
# Tor through the local relay. Three throwaway daemons (A "Alice", B "Bob", C "Carol"); the
# script builds, seeds, then opens the app as A and waits until its window is closed. Only the
# look is for the owner to judge: what each screen should show is printed before the window
# opens.
#
# Seeded for A:
#   Rust & Tor: A owner/moderator, joined; top-level posts (one with a bidi override + markup),
#     a 5-deep reply thread, followed-first vote ranking, one approved post, one reported post.
#   Linux Kernel: C owner, discovered by A (not yet joined), ready to inspect/join/fetch.
# Needs the relay running (`sudo systemctl start tor ungov-relayd`). Vaults under
# target/tmp/ui-communities; the passphrase is printed (throwaway). SEED_ONLY=1 seeds and lists
# what A holds without opening the app.
set -u
cd "$(dirname "$0")/.." || exit 1

T=$PWD/target/tmp/ui-communities
BIN=$PWD/target/release
PW="ungov ui test"
FAILS=0

h() { printf '\n===== %s =====\n' "$*"; }
ok() { printf '  [ok] %s\n' "$*"; }
bad() { printf '  [FAIL] %s\n' "$*"; FAILS=$((FAILS + 1)); }
a() { timeout 120 "$BIN/ungov-cli" --socket "$T/a/core.sock" "$@"; }
b() { timeout 120 "$BIN/ungov-cli" --socket "$T/b/core.sock" "$@"; }
c() { timeout 120 "$BIN/ungov-cli" --socket "$T/c/core.sock" "$@"; }
waitfor() {
  local s=$SECONDS
  until eval "$1" 2>/dev/null | grep -q -- "$2"; do
    if (( SECONDS - s >= $3 )); then echo "  TIMEOUT after $3s waiting for '$2'"; FAILS=$((FAILS + 1)); return 1; fi
    sleep 1
  done
  echo "  got '$2' after $(( SECONDS - s ))s"
}
hexid() {
  if [[ ! $1 =~ ^[0-9a-f]{64}$ ]]; then
    echo "  [FAIL] not an event id: '$1'" >&2
    return 1
  fi
  printf '%s' "$1"
}
down() {
  pkill -INT -f -- "--data-dir $T/$1/data" 2>/dev/null
  local s=$SECONDS
  while pgrep -f -- "--data-dir $T/$1/data" >/dev/null; do
    if (( SECONDS - s > 30 )); then pkill -KILL -f -- "--data-dir $T/$1/data"; sleep 1; break; fi
    sleep 1
  done
}
start() {
  mkdir -p "$T/$1"
  nohup "$BIN/ungov-cored" --data-dir "$T/$1/data" --socket "$T/$1/core.sock" \
    --config "$T/$1/config.toml" >>"$T/$1/daemon.log" 2>&1 &
  local s=$SECONDS
  until $1 status >/dev/null 2>&1; do
    if (( SECONDS - s > 30 )); then bad "daemon $1 did not start"; return 1; fi
    sleep 1
  done
}
ready() {
  local s=$SECONDS
  until $1 status 2>/dev/null | grep -q '"ready"'; do
    if (( SECONDS - s > 180 )); then bad "$1 Tor did not reach ready"; return 1; fi
    sleep 1
  done
  echo "  $1 ready in $(( SECONDS - s ))s"
}
cleanup() {
  for x in a b c; do
    if pgrep -f -- "--data-dir $T/$x/data" >/dev/null 2>&1; then
      down "$x" >/dev/null 2>&1 || true
    fi
  done
}
trap cleanup EXIT

h "preflight and build"
for cmd in jq timeout pkill pgrep; do
  command -v "$cmd" >/dev/null || { echo "needs $cmd"; exit 1; }
done
systemctl is-active --quiet tor ungov-relayd || { echo "start the relay first: sudo systemctl start tor ungov-relayd"; exit 1; }
if [[ -n ${RELAY:-} ]]; then
  echo "  relay (from RELAY): $RELAY"
elif host=$(cat /var/lib/tor/ungov_relay/hostname 2>/dev/null); then
  RELAY="ws://$host"
elif [[ -f /etc/ungov-relay/relay.toml ]]; then
  host=$(awk -F'"' '/^onion *=/{print $2; exit}' /etc/ungov-relay/relay.toml)
  [[ -n $host ]] || { echo "set RELAY=ws://<onion>"; exit 1; }
  RELAY="ws://$host"
else
  echo "set RELAY=ws://<onion>"
  exit 1
fi
[[ $RELAY =~ ^ws://[a-z2-7]{56}\.onion(:[0-9]+)?$ ]] || { echo "bad RELAY: '$RELAY'"; exit 1; }
echo "  relay: $RELAY"

if [[ -n ${SEED_ONLY:-} ]]; then
  cargo build --release --locked -p ungov-cored -p ungov-cli || exit 1
else
  cargo build --release --locked -p ungov-cored -p ungov-cli -p ungov-app || exit 1
fi

h "fresh daemons (Alice, Bob, Carol)"
cleanup
rm -rf "$T"
for x in a b c; do
  mkdir -p "$T/$x"
  printf 'preset = "fast"\n' >"$T/$x/config.toml"
  start "$x"
  printf '%s\n' "$PW" | $x vault create || { bad "$x vault create"; exit 1; }
done
a identity create --label Alice >/dev/null || { bad "Alice identity create"; exit 1; }
b identity create --label Bob >/dev/null || { bad "Bob identity create"; exit 1; }
c identity create --label Carol >/dev/null || { bad "Carol identity create"; exit 1; }
a profile set 1 --name Alice >/dev/null || { bad "Alice profile set"; exit 1; }
b profile set 1 --name Bob >/dev/null || { bad "Bob profile set"; exit 1; }
c profile set 1 --name Carol >/dev/null || { bad "Carol profile set"; exit 1; }
for x in a b c; do $x relay add 1 "$RELAY" >/dev/null || { bad "$x relay add"; exit 1; }; done
for x in a b c; do ready "$x" || exit 1; done

B_NPUB=$(b identity list | jq -r '.[0].npub')
[[ $B_NPUB == npub1* ]] || { bad "bad Bob npub: '$B_NPUB'"; exit 1; }
a follow add 1 "$B_NPUB" >/dev/null || { bad "Alice follow Bob"; exit 1; }

h "seed communities"
C1=$(a community create 1 rust-tor "Rust & Tor" \
  --description "Public discussion of anonymous Rust systems." \
  --relay "$RELAY" | jq -r .id)
[[ $C1 =~ ^34550:[0-9a-f]{64}:[A-Za-z0-9._-]+$ ]] && ok "created Rust & Tor ($C1)" || { bad "C1"; exit 1; }

C2=$(c community create 1 linux-kernel "Linux Kernel" \
  --description "Public kernel notes (discovered, not yet joined by Alice)." \
  --relay "$RELAY" | jq -r .id)
[[ $C2 =~ ^34550:[0-9a-f]{64}:[A-Za-z0-9._-]+$ ]] && ok "created Linux Kernel ($C2)" || { bad "C2"; exit 1; }

b community join 1 "$C1" >/dev/null || { bad "Bob join C1"; exit 1; }
c community join 1 "$C1" >/dev/null || { bad "Carol join C1"; exit 1; }

# Wait until Alice discovers Carol's community
s=$SECONDS
found=0
while (( SECONDS - s < 120 )); do
  if [[ $(a community discover 1 2>/dev/null) == true ]] && a community list 1 | grep -q "$C2"; then
    found=1
    break
  fi
  sleep 3
done
(( found )) && ok "Alice discovered Linux Kernel" || bad "Alice did not discover Linux Kernel"

P1=$(hexid "$(b community post 1 "$C1" "Welcome to Rust & Tor — this post is approved and upvoted by Bob." | jq -r .id)") || { bad "P1"; exit 1; }
P2=$(hexid "$(c community post 1 "$C1" $'Reported spam post with <b>markup</b> and bidi safe \u202Etxt.exe' | jq -r .id)") || { bad "P2"; exit 1; }
waitfor "a community posts 1 '$C1'" "Welcome to Rust" 120
waitfor "a community posts 1 '$C1'" "Reported spam" 120

# 5-deep thread under P1
parent=$P1
for d in 1 2 3 4 5; do
  if (( d % 2 == 1 )); then who=a; else who=b; fi
  waitfor "$who community thread 1 '$C1' '$P1'" "$parent" 120
  parent=$(hexid "$($who community post 1 "$C1" "Nested reply at depth $d" --reply-to "$parent" | jq -r .id)") || { bad "depth $d"; exit 1; }
done
waitfor "a community thread 1 '$C1' '$P1'" "Nested reply at depth 5" 120 && ok "5-deep thread seeded"

b community vote 1 "$P1" up >/dev/null || { bad "Bob vote P1"; exit 1; }
a community approve 1 "$C1" "$P1" >/dev/null || { bad "Alice approve P1"; exit 1; }
a community report 1 "$C1" "$P2" --reason spam --note "off topic" >/dev/null || { bad "Alice report P2"; exit 1; }
waitfor "a community posts 1 '$C1' | jq -c '[.posts[].id]'" "\\[\"$P1\"\\]" 120 && ok "moderation views seeded"

h "seeded state on A"
a community list 1 | jq -c '.communities[]|{name,joined,moderator_count,view}'
echo "  passphrase (throwaway): $PW"
echo "  failures during seed: $FAILS"

if [[ -n ${SEED_ONLY:-} ]]; then
  exit $(( FAILS > 0 ))
fi

cat <<'EOF'

Open the Communities tab (Ctrl+4) and check:
  1. "Acting as Alice" + fingerprint + "Public communities" banner at top.
  2. Sidebar: "Rust & Tor" under Joined; "Linux Kernel" under Discovered.
  3. Open "Rust & Tor":
     - Default "All except hidden" shows Bob's approved post (P1) and hides Carol's reported post (P2).
     - "Approved only" shows only P1 with "Approved" badge.
     - "Everything" shows both; P2 displays plain text (<b>markup</b> literal, no bidi reordering) + "Reported" badge.
     - Open P1's replies: depths 0..=5 indented cleanly, reply target shows identicon + name + fingerprint.
     - Open Moderators: Alice shown as "From community"; test adding/removing/restoring a local moderator.
  4. Open "Linux Kernel" under Discovered: Join / Fetch / Leave confirmation.
EOF

"$BIN/ungov-app" "$T/a/core.sock"
exit $(( FAILS > 0 ))
