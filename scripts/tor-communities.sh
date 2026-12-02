#!/usr/bin/env bash
# Phase 7 Tor end-to-end run (guide 14.1): public communities between three daemons on this
# machine, each with its own Arti client, through the local relay's onion service.
# Needs the relay installed and running (deploy/check-local.sh, `systemctl start tor
# ungov-relayd`: the owner's root step); everything else is driven from ungov-cli.
#
# Fresh throwaway vaults every run, under target/tmp/tor-communities, with a random passphrase
# held only in this script's memory (it reaches the CLI on stdin). Every wait has a limit.
# Prints [ok] / [FAIL] / TIMEOUT per check and the timings; exits non-zero if any check failed.
set -u
cd "$(dirname "$0")/.." || exit 1

T=$PWD/target/tmp/tor-communities
BIN=$PWD/target/release
FAILS=0
LATE=()

h() { printf '\n===== %s =====\n' "$*"; }
ok() { printf '  [ok] %s\n' "$*"; }
bad() { printf '  [FAIL] %s\n' "$*"; FAILS=$((FAILS + 1)); }
a() { timeout 120 "$BIN/ungov-cli" --socket "$T/a/core.sock" "$@"; }
b() { timeout 120 "$BIN/ungov-cli" --socket "$T/b/core.sock" "$@"; }
c() { timeout 120 "$BIN/ungov-cli" --socket "$T/c/core.sock" "$@"; }

waitfor() {
  local s=$SECONDS
  until eval "$1" 2>/dev/null | grep -q -- "$2"; do
    if (( SECONDS - s >= $3 )); then
      echo "  TIMEOUT after $3s waiting for '$2'"; FAILS=$((FAILS + 1)); LATE+=("$1"$'\t'"$2"); health; return 1
    fi
    sleep 1
  done
  echo "  got '$2' after $(( SECONDS - s ))s"
}
check() { local d=$1; shift; if "$@"; then ok "$d"; else bad "$d"; fi; }
lacks() {
  local d=$1 text=$2 out; shift 2
  if ! out=$("$@" 2>&1); then bad "$d (command failed: $out)"
  elif grep -q -- "$text" <<<"$out"; then bad "$d"
  else ok "$d"; fi
}
hexid() {
  if [[ ! $1 =~ ^[0-9a-f]{64}$ ]]; then
    echo "  [FAIL] not an event id: '$1'" >&2
    return 1
  fi
  printf '%s' "$1"
}
refused_with() {
  local d=$1 why=$2 out; shift 2
  if out=$("$@" 2>&1); then bad "$d (was accepted: $out)"
  elif grep -q -- "$why" <<<"$out"; then ok "$d: ${out#ungov-cli: }"
  else bad "$d (failed for another reason: $out)"; fi
}
timed() { local s=$SECONDS; "$@"; local r=$?; echo "  ($* took $(( SECONDS - s ))s)" >&2; return $r; }

down() {
  pkill -INT -f -- "--data-dir $T/$1/data" 2>/dev/null
  local s=$SECONDS
  while pgrep -f -- "--data-dir $T/$1/data" >/dev/null; do
    if (( SECONDS - s > 30 )); then pkill -KILL -f -- "--data-dir $T/$1/data"; sleep 1; break; fi
    sleep 1
  done
  echo "  daemon $1 stopped"
}
start() {
  mkdir -p "$T/$1"
  echo "----- start $(date -Is) -----" >>"$T/$1/daemon.log"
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
up() { start "$1" && printf '%s\n' "$PW" | $1 vault unlock && ready "$1"; }
health() {
  for x in a b c; do
    echo "    health $x: $($x relay list 1 2>/dev/null | jq -c '.[0]|{synced:.last_synced_at,q:.queued,fail:.failed,err:.last_error}' 2>/dev/null || echo down)"
  done
}
cleanup() {
  for x in a b c; do
    if pgrep -f -- "--data-dir $T/$x/data" >/dev/null 2>&1; then
      down "$x" >/dev/null 2>&1 || true
    fi
  done
}
trap cleanup EXIT

h "preflight"
for bin in ungov-cored ungov-cli; do
  [[ -x $BIN/$bin ]] || { echo "build first: cargo build --release -p ungov-cored -p ungov-cli"; exit 1; }
done
for cmd in jq timeout pkill pgrep; do
  command -v "$cmd" >/dev/null || { echo "needs $cmd"; exit 1; }
done
systemctl is-active --quiet tor ungov-relayd || { echo "start the relay first: sudo systemctl start tor ungov-relayd"; exit 1; }
if [[ -n ${RELAY:-} ]]; then
  echo "  relay (from RELAY): $RELAY"
elif host=$(cat /var/lib/tor/ungov_relay/hostname 2>/dev/null); then
  RELAY="ws://$host"
  echo "  relay: $RELAY"
elif [[ -f /etc/ungov-relay/relay.toml ]]; then
  host=$(awk -F'"' '/^onion *=/{print $2; exit}' /etc/ungov-relay/relay.toml)
  [[ -n $host ]] || { echo "set RELAY=ws://<onion> (could not read hostname or relay.toml)"; exit 1; }
  RELAY="ws://$host"
  echo "  relay (from relay.toml): $RELAY"
else
  echo "set RELAY=ws://<onion> (hostname is readable only by root)"
  exit 1
fi

h "fresh daemons (a, b, c)"
cleanup
rm -rf "$T"
PW=$(head -c 24 /dev/urandom | base64)
for x in a b c; do
  mkdir -p "$T/$x"
  printf 'preset = "fast"\n' >"$T/$x/config.toml"
  start "$x"
  printf '%s\n' "$PW" | $x vault create || { bad "$x vault create"; exit 1; }
  $x identity create >/dev/null || { bad "$x identity create"; exit 1; }
  $x relay add 1 "$RELAY" >/dev/null || { bad "$x relay add"; exit 1; }
done
for x in a b c; do ready "$x" || exit 1; done

A_NPUB=$(a identity list | jq -r '.[0].npub')
C_NPUB=$(c identity list | jq -r '.[0].npub')
[[ $A_NPUB == npub1* && $C_NPUB == npub1* ]] || { bad "bad npub"; exit 1; }
echo "  identities ready"

h "1: create, discover, fetch and join"
refused_with "clearnet relay refused" "not an onion relay URL" \
  a community create 1 bad "Bad" --relay wss://relay.example.com

created=$(timed a community create 1 tor-comm "Tor Community" \
  --description "Public phase 7 Tor test" --relay "$RELAY") || { bad "create"; exit 1; }
COORD=$(jq -r .id <<<"$created")
NADDR=$(jq -r .naddr <<<"$created")
[[ $COORD =~ ^34550:[0-9a-f]{64}:[A-Za-z0-9._-]+$ && $NADDR == naddr1* ]] \
  && ok "created $COORD" || { bad "bad create: $created"; exit 1; }

# Wait until B discovers the community via Oneshot from the onion relay.
s=$SECONDS
found=0
while (( SECONDS - s < 180 )); do
  if [[ $(b community discover 1 2>/dev/null) == true ]] && b community list 1 | grep -q "$COORD"; then
    found=1
    break
  fi
  sleep 3
done
(( found )) && ok "B discovered community in $(( SECONDS - s ))s" || bad "B did not discover community"

check "B joins via naddr" b community join 1 "$NADDR"
check "C joins via coord" c community join 1 "$COORD"
[[ $(timed b community fetch 1 "$NADDR") == true ]] \
  && ok "B fetches via naddr" || bad "B fetches via naddr"

h "2: post and 5-deep nested reply thread"
P1=$(hexid "$(timed b community post 1 "$COORD" "Top post one" | jq -r .id)") || { bad "post P1"; exit 1; }
P2=$(hexid "$(timed b community post 1 "$COORD" "Top post two" | jq -r .id)") || { bad "post P2"; exit 1; }
waitfor "a community posts 1 '$COORD'" "Top post one" 120
waitfor "a community posts 1 '$COORD'" "Top post two" 120
waitfor "c community posts 1 '$COORD'" "Top post two" 120

parent=$P1
for d in 1 2 3 4 5; do
  if (( d % 2 == 1 )); then who=a; else who=b; fi
  waitfor "$who community thread 1 '$COORD' '$P1'" "$parent" 120
  parent=$(hexid "$($who community post 1 "$COORD" "depth-$d reply" --reply-to "$parent" | jq -r .id)") \
    || { bad "reply depth $d"; exit 1; }
done
waitfor "b community thread 1 '$COORD' '$P1'" "depth-5 reply" 120
depths=$(b community thread 1 "$COORD" "$P1" | jq -c '[.posts[].depth]')
[[ $depths == "[0,1,2,3,4,5]" ]] && ok "5-deep thread depths $depths" || bad "unexpected depths: $depths"

h "3: votes and followed-first ranking"
# P2 was posted after P1 (newer). Have followed author A upvote the older P1 and unfollowed
# author C upvote the newer P2, then verify both votes arrive and P1 jumps ahead of P2.
check "B follows A" b follow add 1 "$A_NPUB"
check "A upvotes older P1" timed a community vote 1 "$P1" up
check "C upvotes newer P2" timed c community vote 1 "$P2" up
waitfor "b community posts 1 '$COORD' | jq -c '{first:.posts[0].id,sf:.posts[0].score_followed,st1:.posts[1].score_total_unverified}'" \
  "\"first\":\"$P1\",\"sf\":1,\"st1\":1" 180 \
  && ok "followed vote ranks older P1 ahead of newer P2 (sf=1, st1=1)"

h "4: moderation views (approve + report, never deletion)"
check "A approves P1" timed a community approve 1 "$COORD" "$P1"
check "A reports P2" timed a community report 1 "$COORD" "$P2" --reason spam --note "off topic"
waitfor "b community posts 1 '$COORD' | jq -c '[.posts[].id]'" "\\[\"$P1\"\\]" 180 \
  && ok "all_except_hidden hides P2 and keeps P1"

check "B switches to approved_only" b community view 1 "$COORD" approved-only
ids=$(b community posts 1 "$COORD" | jq -c '[.posts[].id]')
[[ $ids == "[\"$P1\"]" ]] && ok "approved_only shows only P1" || bad "approved_only got $ids"

check "B switches to everything" b community view 1 "$COORD" everything
all_out=$(b community posts 1 "$COORD")
grep -q "$P1" <<<"$all_out" && grep -q "$P2" <<<"$all_out" && ok "everything shows both (no deletion)" || bad "everything missing posts"

h "5: local trusted-moderator overrides"
check "C approves P2" timed c community approve 1 "$COORD" "$P2"
check "C reports P1" timed c community report 1 "$COORD" "$P1" --reason other
check "B untrusts A" b community mod 1 "$COORD" "$A_NPUB" remove
check "B trusts C" b community mod 1 "$COORD" "$C_NPUB" add
check "B switches to all_except_hidden" b community view 1 "$COORD" all-except-hidden
waitfor "b community posts 1 '$COORD' | jq -c '[.posts[].id]'" "\\[\"$P2\"\\]" 180 \
  && ok "local trusted moderator C hides P1 and keeps P2"

check "B resets A override" b community mod 1 "$COORD" "$A_NPUB" reset
check "B resets C override" b community mod 1 "$COORD" "$C_NPUB" reset
ids=$(b community posts 1 "$COORD" | jq -c '[.posts[].id]')
[[ $ids == "[\"$P1\"]" ]] && ok "resetting overrides restores A's view" || bad "reset got $ids"

h "6: restart persistence and INV-6 sibling guard"
ID2=$(a identity create | jq -r .id)
lacks "sibling identity list hides A's community" "$COORD" a community list "$ID2"
refused_with "sibling identity join refused" "link two of this vault's identities" \
  a community join "$ID2" "$COORD"

down b
up b
ids=$(b community posts 1 "$COORD" | jq -c '[.posts[].id]')
[[ $ids == "[\"$P1\"]" ]] && ok "B's community view and posts survive restart" || bad "after restart got $ids"

if (( ${#LATE[@]} )); then
  h "timed-out waits, again"
  for w in "${LATE[@]}"; do
    if eval "${w%%$'\t'*}" 2>/dev/null | grep -q -- "${w#*$'\t'}"; then
      echo "  '${w#*$'\t'}' arrived late"
    else
      echo "  '${w#*$'\t'}' still missing"
    fi
  done
fi

h "relay state"
for x in a b c; do echo "  $x: $($x relay list 1 | jq -c '.[]|{last_error,failed}')"; done

h "daemon warnings"
for x in a b c; do
  echo "  -- $x"
  grep -E "WARN|ERROR" "$T/$x/daemon.log" | grep -v tor_guardmgr | tail -15 | sed 's/^/    /'
done

h "result: $FAILS failed"
exit $(( FAILS > 0 ))
