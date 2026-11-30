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
LATE=() # timed-out waits, checked again at the end: late, or never

h() { printf '\n===== %s =====\n' "$*"; }
ok() { printf '  [ok] %s\n' "$*"; }
bad() { printf '  [FAIL] %s\n' "$*"; FAILS=$((FAILS + 1)); }
a() { timeout 120 "$BIN/ungov-cli" --socket "$T/a/core.sock" "$@"; }
b() { timeout 120 "$BIN/ungov-cli" --socket "$T/b/core.sock" "$@"; }
c() { timeout 120 "$BIN/ungov-cli" --socket "$T/c/core.sock" "$@"; }
# Waits poll the local daemon once a second: a CLI call over its Unix socket, never Tor.
# waitfor 'command' 'text' SECONDS: rerun until the output contains text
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
# waitgone 'command' 'text' SECONDS: until the output no longer contains text
waitgone() {
  local s=$SECONDS
  while eval "$1" 2>/dev/null | grep -q -- "$2"; do
    if (( SECONDS - s >= $3 )); then echo "  TIMEOUT after $3s: '$2' still there"; FAILS=$((FAILS + 1)); return 1; fi
    sleep 1
  done
  echo "  '$2' gone after $(( SECONDS - s ))s"
}
check() { local d=$1; shift; if "$@"; then ok "$d"; else bad "$d"; fi; }
# lacks 'description' 'text' command...: the command must succeed and its output lack text
# (a failing CLI must not pass a privacy check)
lacks() {
  local d=$1 text=$2 out; shift 2
  if ! out=$("$@" 2>&1); then bad "$d (command failed: $out)"
  elif grep -q -- "$text" <<<"$out"; then bad "$d"
  else ok "$d"; fi
}
# hexid VALUE: a group or channel id from the daemon, checked before it reaches an eval
hexid() { [[ $1 =~ ^[0-9a-f]{1,128}$ ]] || { bad "not an id: '$1'"; exit 1; }; printf '%s' "$1"; }
# refused 'description' command...: must fail; shows the reason
refused() {
  local d=$1 out; shift
  if out=$("$@" 2>&1); then bad "$d (was accepted: $out)"; else ok "$d: ${out#ungov-cli: }"; fi
}
# refused_with 'description' 'reason' command...: must fail with that reason (a dead daemon or
# a timeout is not the refusal a privacy check is after)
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
ready() { waitfor "$1 status" '"ready"' 180 >/dev/null || bad "network of $1 not ready"; }
up() {
  local s=$SECONDS
  start "$1" || return 1
  printf '%s\n' "$PW" | $1 vault unlock || { bad "unlock $1"; return 1; }
  ready "$1"
  echo "  daemon $1 up and unlocked after $(( SECONDS - s ))s"
}
# health: each daemon's view of the relay (connection failures in a row, last sync, errors)
health() {
  local x
  for x in a b c; do
    pgrep -f -- "--data-dir $T/$x/data" >/dev/null || continue
    echo "    $x relay: $($x relay list 1 2>&1 | jq -c '.[]|{fail_streak,last_synced_at,queued,inbox_error}' 2>&1)"
  done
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
awk '/^[[:space:]]*\[/ { sec = $0; gsub(/[][[:space:]]/, "", sec); sub(/#.*/, "", sec); next }
  sec == "pow.kind" && /^[[:space:]]*445[[:space:]]*=[[:space:]]*0[[:space:]]*(#.*)?$/ { found = 1 }
  END { exit !found }' /etc/ungov-relay/relay.toml || {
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
refused "empty name" a group create 1 "" --history delete "$B"
refused "21 members" a group create 1 team --history delete $(for _ in $(seq 21); do printf '%s ' "$B"; done)
refused "no history rule" a group create 1 team "$B"
G=
# B's key package may not be on the relay yet right after setup (DECISIONS, Tor run findings).
for attempt in 1 2 3 4 5 6; do
  s=$SECONDS
  if out=$(a group create 1 team --history delete "$B" 2>&1); then
    G=$(hexid "$(jq -r .group <<<"$out")"); echo "  created on attempt $attempt after $(( SECONDS - s ))s"; break
  fi
  echo "  attempt $attempt failed after $(( SECONDS - s ))s: $out"
  sleep 10
done
[ -n "$G" ] || { bad "group create"; exit 1; }
a group list 1 | jq -c '.groups[]|{name,epoch,members,admin,history}'
waitfor "b group invites 1" "inviter" 300
INV=$(b group invites 1 | jq -r '.invites[0].id')
refused_with "B cannot join before reviewing" "review the invitation first" b group confirm 1 "$INV"
s=$SECONDS; review=$(b group review 1 "$INV")
echo "  review after $(( SECONDS - s ))s: $(jq -c '{name,members,history}' <<<"$review")"
[[ $(jq -r .history <<<"$review") == delete ]] && ok "B sees the delete rule" || bad "review: $review"
[[ $(b group list 1 | jq '.groups|length') == 0 ]] && ok "reviewed, not joined" || bad "joined on review"
check "B confirms" timed b group confirm 1 "$INV"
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
lacks "C does not see 'before carol'" 'before carol' c group show 1 "$G"
echo "hi carol" | a group send 1 "$G"
waitfor "c group show 1 $G" "hi carol" 200
waitfor "b group show 1 $G" "hi carol" 200
a group members 1 "$G" | jq -c '.members[]|{admin,fp:.author.fingerprint}'

h "3: channels"
D=$(hexid "$(a channel add 1 "$G" design | jq -r .channel)")
O=$(hexid "$(a channel add 1 "$G" ops | jq -r .channel)")
echo "  design=$D ops=$O"
waitfor "b channel list 1 $G" '"ops"' 120
waitfor "c channel list 1 $G" '"ops"' 120
refused "B cannot add a channel" b channel add 1 "$G" mine
echo "in design" | a group send 1 "$G" --channel "$D"
waitfor "b group show 1 $G --channel $D" "in design" 120
lacks "'in design' not in B's default channel" 'in design' b group show 1 "$G"
refused "unknown channel" a group send 1 "$G" --channel 00000000000000000000000000000000 <<<x
a channel rename 1 "$G" "$O" studio
waitfor "c channel list 1 $G" '"studio"' 120
a channel remove 1 "$G" "$O"
waitgone "b channel list 1 $G" '"studio"' 120
waitgone "c channel list 1 $G" '"studio"' 120

h "4: private channel"
P=$(hexid "$(a channel private 1 "$G" board "$B" | jq -r .group)")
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
refused_with "C cannot read board" "no such group" c group show 1 "$P"

h "5a: A restarts right after sending"
echo "after restart" | a group send 1 "$G"
down a
up a
waitfor "b group show 1 $G" "after restart" 200
check "A sends after its restart" a group send 1 "$G" <<<"restarted A"
waitfor "b group show 1 $G" "restarted A" 200

h "5b: B offline while A sends two"
down b
echo "offline one" | a group send 1 "$G" || bad "send one"
echo "offline two" | a group send 1 "$G" || bad "send two"
up b
waitfor "b group show 1 $G" "offline two" 300
order=$(texts b "$G" | grep -x 'offline [a-z]*' | tr '\n' ' ')
[[ $order == "offline one offline two " ]] && ok "B has them in order" || bad "B's order: '$order'"

h "5c: lock during group create"
( s=$SECONDS; out=$(a group create 1 g2 --history keep "$B" 2>&1); echo "  create answered after $(( SECONDS - s ))s: $out" ) &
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
  n=$(b group invites 1 | jq '.invites|length')
  [[ $n == 0 ]] && ok "B's invites empty" || bad "B still has '$n' invites"
else
  echo "  g2 was not created (the lock came first)"
fi

h "6: remove and leave"
refused "B cannot remove" b group remove 1 "$G" "$C"
check "A removes C" timed a group remove 1 "$G" "$C"
waitgone "c group list 1" '"team"' 120
echo "after carol left" | a group send 1 "$G"
waitfor "b group show 1 $G" "after carol left" 200
# Removed, C no longer holds the group at all: refused, so 'after carol left' cannot be shown.
refused_with "C cannot read the group after removal" "no such group" c group show 1 "$G"
[[ $(c group past 1 | jq '.groups|length') == 0 ]] && ok "delete rule: no past group on C" || bad "C kept a past group"
check "B leaves" timed b group leave 1 "$G"
waitfor "a group members 1 $G | jq '.members|length'" '^1$' 180
waitgone "b group list 1" '"team"' 120
b group list 1 | jq -c '.groups[]|{name,members}'

h "7: keep rule"
K=$(hexid "$(a group create 1 record --history keep "$B" | jq -r .group)")
waitfor "b group invites 1" "inviter" 300
check "B accepts record" b group accept 1 "$(b group invites 1 | jq -r '.invites[0].id')"
echo "kept message" | a group send 1 "$K"
waitfor "b group show 1 $K" "kept message" 200
check "A removes B" timed a group remove 1 "$K" "$B"
waitfor "b group past 1" '"record"' 120
b group past 1 | jq -c '.groups[]|{name,voluntary,messages}'
waitfor "b group show 1 $K" "kept message" 10
refused "B cannot send to a past group" b group send 1 "$K" <<<"x"
check "B deletes the kept history" b group forget 1 "$K"
[[ $(b group past 1 | jq '.groups|length') == 0 ]] && ok "past group gone" || bad "past group still listed"
refused_with "B's kept history is gone" "no such group" b group show 1 "$K"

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
for x in a b c; do echo "  $x: $($x relay list 1 | jq -c '.[]|{inbox_error,last_error,failed}')"; done

h "daemon warnings"
for x in a b c; do
  echo "  -- $x"
  grep -E "WARN|ERROR" "$T/$x/daemon.log" | grep -v tor_guardmgr | tail -15 | sed 's/^/    /'
done

h "result: $FAILS failed"
exit $(( FAILS > 0 ))
