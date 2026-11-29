#!/usr/bin/env bash
# Phase 6 Tor end-to-end run (guide 14.1): group chats and channels between three daemons on
# this machine, each with its own Arti client, through the local relay's onion service.
# Needs the relay installed and running (deploy/check-local.sh, `systemctl start tor
# ungov-relayd`: the owner's root step); everything else is driven from ungov-cli.
#
# Fresh throwaway vaults every run, under target/tmp/tor-groups, with a random passphrase
# held only in this script's memory (it reaches the CLI on stdin). Every wait has a limit.
# Prints [ok] / [FAIL] / TIMEOUT per check and the timings; exits non-zero if any check failed.
set -u
cd "$(dirname "$0")/.." || exit 1

T=$PWD/target/tmp/tor-groups
BIN=$PWD/target/release
FAILS=0

h() { printf '\n===== %s =====\n' "$*"; }
ok() { printf '  [ok] %s\n' "$*"; }
bad() { printf '  [FAIL] %s\n' "$*"; FAILS=$((FAILS + 1)); }
a() { timeout 120 "$BIN/ungov-cli" --socket "$T/a/core.sock" "$@"; }
b() { timeout 120 "$BIN/ungov-cli" --socket "$T/b/core.sock" "$@"; }
c() { timeout 120 "$BIN/ungov-cli" --socket "$T/c/core.sock" "$@"; }
# waitfor 'command' 'text' SECONDS: rerun every 5 s until the output contains text
waitfor() {
  local s=$SECONDS
  until eval "$1" 2>/dev/null | grep -q -- "$2"; do
    if (( SECONDS - s >= $3 )); then echo "  TIMEOUT after $3s waiting for '$2'"; FAILS=$((FAILS + 1)); return 1; fi
    sleep 5
  done
  echo "  got '$2' after $(( SECONDS - s ))s"
}
# waitgone 'command' 'text' SECONDS: until the output no longer contains text
waitgone() {
  local s=$SECONDS
  while eval "$1" 2>/dev/null | grep -q -- "$2"; do
    if (( SECONDS - s >= $3 )); then echo "  TIMEOUT after $3s: '$2' still there"; FAILS=$((FAILS + 1)); return 1; fi
    sleep 5
  done
  echo "  '$2' gone after $(( SECONDS - s ))s"
}
check() { local d=$1; shift; if "$@"; then ok "$d"; else bad "$d"; fi; }
# refused 'description' command...: must fail; shows the reason
refused() {
  local d=$1 out; shift
  if out=$("$@" 2>&1); then bad "$d (was accepted: $out)"; else ok "$d: ${out#ungov-cli: }"; fi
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
ready() { waitfor "$1 status" '"ready"' 180 >/dev/null || bad "network of $1 not ready"; }
up() {
  local s=$SECONDS
  start "$1" || return 1
  printf '%s\n' "$PW" | $1 vault unlock || { bad "unlock $1"; return 1; }
  ready "$1"
  echo "  daemon $1 up and unlocked after $(( SECONDS - s ))s"
}
texts() { $1 group show 1 "$2" | jq -r '.messages[].text'; }
cleanup() { for x in a b c; do down $x >/dev/null; done; }
trap cleanup EXIT

h "preflight"
for tool in jq timeout pkill; do command -v $tool >/dev/null || { echo "needs $tool"; exit 2; }; done
systemctl is-active --quiet tor ungov-relayd || {
  echo "the relay is not running: sudo systemctl start tor ungov-relayd"; exit 2; }
onion=$(sed -n 's/^[[:space:]]*onion[[:space:]]*=[[:space:]]*"\(.*\)".*/\1/p' /etc/ungov-relay/relay.toml)
[[ $onion =~ ^[a-z2-7]{56}\.onion$ ]] || { echo "no onion in /etc/ungov-relay/relay.toml: run deploy/check-local.sh"; exit 2; }
RELAY=ws://$onion
grep -A5 '^\[pow.kind\]' /etc/ungov-relay/relay.toml | grep -qE '^445[[:space:]]*=[[:space:]]*0' || {
  echo "relay.toml lacks '445 = 0' under [pow.kind]: group messages would be refused"; exit 2; }
echo "  relay $RELAY"
echo "  commit $(git rev-parse --short HEAD)$(git diff --quiet || echo ' (dirty)')"

h "build"
cargo build --release --locked -p ungov-cored -p ungov-cli 2>&1 | tail -1

h "setup: three fresh vaults"
cleanup
rm -rf "$T"
PW=$(head -c 24 /dev/urandom | base64)
for x in a b c; do
  start $x || exit 1
  printf '%s\n%s\n' "$PW" "$PW" | $x vault create >/dev/null || { bad "vault create $x"; exit 1; }
  $x identity create >/dev/null || { bad "identity create $x"; exit 1; }
  $x relay add 1 "$RELAY" --inbox || { bad "relay add $x"; exit 1; }
done
for x in a b c; do ready $x; done
A=$(a identity share 1 | jq -r .nprofile)
B=$(b identity share 1 | jq -r .nprofile)
C=$(c identity share 1 | jq -r .nprofile)
ok "three identities, network ready"

h "1: create and join"
refused "empty name" a group create 1 "" "$B"
refused "21 members" a group create 1 team $(for _ in $(seq 21); do printf '%s ' "$B"; done)
G=
for attempt in 1 2 3; do
  s=$SECONDS
  if out=$(a group create 1 team "$B" 2>&1); then
    G=$(jq -r .group <<<"$out"); echo "  created on attempt $attempt after $(( SECONDS - s ))s"; break
  fi
  echo "  attempt $attempt failed after $(( SECONDS - s ))s: $out"
done
[ -n "$G" ] || { bad "group create"; exit 1; }
a group list 1 | jq -c '.groups[]|{name,epoch,members,admin}'
waitfor "b group invites 1" "inviter" 300
check "B accepts" b group accept 1 "$(b group invites 1 | jq -r '.invites[0].id')"
b group list 1 | jq -c '.groups[]|{name,admin}'
echo "hello B" | a group send 1 "$G"
waitfor "b group show 1 $G" "hello B" 200
echo "hello A" | b group send 1 "$G"
waitfor "a group show 1 $G" "hello A" 200

h "2: invite while C is offline"
down c
echo "before carol" | a group send 1 "$G"
check "A invites C" timed a group invite 1 "$G" "$C"
refused "B cannot invite" b group invite 1 "$G" "$A"
up c
waitfor "c group invites 1" "inviter" 400
check "C accepts" c group accept 1 "$(c group invites 1 | jq -r '.invites[0].id')"
waitfor "c group list 1" "team" 60
check "C does not see 'before carol'" bash -c "! $BIN/ungov-cli --socket $T/c/core.sock group show 1 $G | grep -q 'before carol'"
echo "hi carol" | a group send 1 "$G"
waitfor "c group show 1 $G" "hi carol" 200
waitfor "b group show 1 $G" "hi carol" 200
a group members 1 "$G" | jq -c '.members[]|{admin,fp:.author.fingerprint}'

h "3: channels"
D=$(a channel add 1 "$G" design | jq -r .channel)
O=$(a channel add 1 "$G" ops | jq -r .channel)
echo "  design=$D ops=$O"
waitfor "b channel list 1 $G" '"ops"' 120
waitfor "c channel list 1 $G" '"ops"' 120
refused "B cannot add a channel" b channel add 1 "$G" mine
echo "in design" | a group send 1 "$G" --channel "$D"
waitfor "b group show 1 $G --channel $D" "in design" 120
check "'in design' not in B's default channel" bash -c "! $BIN/ungov-cli --socket $T/b/core.sock group show 1 $G | grep -q 'in design'"
refused "unknown channel" bash -c "echo x | $BIN/ungov-cli --socket $T/a/core.sock group send 1 $G --channel 00000000000000000000000000000000"
a channel rename 1 "$G" "$O" studio
waitfor "c channel list 1 $G" '"studio"' 120
a channel remove 1 "$G" "$O"
waitgone "b channel list 1 $G" '"studio"' 120
waitgone "c channel list 1 $G" '"studio"' 120

h "4: private channel"
P=$(a channel private 1 "$G" board "$B" | jq -r .group)
echo "  board=$P"
X=$(c identity create | jq -r .npub)
refused "members must be in the workspace" a channel private 1 "$G" board2 "$X"
waitfor "c channel list 1 $G" '"board"' 120
c channel list 1 "$G" | jq -c '.channels[]|{name,private,joined}'
waitfor "b group invites 1" "inviter" 300
check "B accepts board" b group accept 1 "$(b group invites 1 | jq -r '.invites[0].id')"
b channel list 1 "$G" | jq -c '.channels[]|{name,private,joined}'
echo "board only" | a group send 1 "$P"
waitfor "b group show 1 $P" "board only" 120
refused "C cannot read board" c group show 1 "$P"

h "5a: A restarts right after sending"
echo "after restart" | a group send 1 "$G"
down a
up a
waitfor "b group show 1 $G" "after restart" 200
check "A sends after its restart" bash -c "echo 'restarted A' | $BIN/ungov-cli --socket $T/a/core.sock group send 1 $G"
waitfor "b group show 1 $G" "restarted A" 200

h "5b: B offline while A sends two"
down b
echo "offline one" | a group send 1 "$G" || bad "send one"
echo "offline two" | a group send 1 "$G" || bad "send two"
up b
waitfor "b group show 1 $G" "offline two" 300
check "B has them in order" bash -c "$BIN/ungov-cli --socket $T/b/core.sock group show 1 $G | jq -r '.messages[].text' | grep -x 'offline [a-z]*' | tr '\n' ' ' | grep -q '^offline one offline two $'"

h "5c: lock during group create"
( s=$SECONDS; out=$(a group create 1 g2 "$B" 2>&1); echo "  create answered after $(( SECONDS - s ))s: $out" ) &
creating=$!
sleep 2
s=$SECONDS
a vault lock && echo "  lock answered after $(( SECONDS - s ))s" || bad "lock"
(( SECONDS - s <= 3 )) || bad "lock took over 3 s"
wait "$creating" # not a bare `wait`: that also waits for the daemons started in the background
printf '%s\n' "$PW" | a vault unlock || bad "A unlock"
ready a
if a group list 1 | grep -q '"g2"'; then
  waitfor "b group invites 1" "inviter" 300
  check "B declines g2" b group decline 1 "$(b group invites 1 | jq -r '.invites[0].id')"
  check "B's invites empty" bash -c "[ \"\$($BIN/ungov-cli --socket $T/b/core.sock group invites 1 | jq '.invites|length')\" = 0 ]"
else
  echo "  g2 was not created (the lock came first)"
fi

h "6: remove and leave"
refused "B cannot remove" b group remove 1 "$G" "$C"
check "A removes C" timed a group remove 1 "$G" "$C"
waitgone "c group list 1" '"team"' 120
echo "after carol left" | a group send 1 "$G"
waitfor "b group show 1 $G" "after carol left" 200
check "C never gets 'after carol left'" bash -c "! $BIN/ungov-cli --socket $T/c/core.sock group show 1 $G 2>/dev/null | grep -q 'after carol left'"
check "B leaves" timed b group leave 1 "$G"
waitfor "a group members 1 $G | jq '.members|length'" '^1$' 180
waitgone "b group list 1" '"team"' 120
b group list 1 | jq -c '.groups[]|{name,members}'

h "relay state"
for x in a b c; do echo "  $x: $($x relay list 1 | jq -c '.[]|{inbox_error,last_error,failed}')"; done

h "daemon warnings"
for x in a b c; do
  echo "  -- $x"
  grep -E "WARN|ERROR" "$T/$x/daemon.log" | grep -v tor_guardmgr | tail -15 | sed 's/^/    /'
done

h "result: $FAILS failed"
exit $(( FAILS > 0 ))
