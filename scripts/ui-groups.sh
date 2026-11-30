#!/usr/bin/env bash
# Phase 6 look-and-feel run (guide 14.1): the desktop app's Groups tab, seeded over real Tor
# through the local relay. Three throwaway daemons (A "Work", B "Bob", C "Carol"); the script
# builds, seeds, then opens the app as A and waits until its window is closed. Only the look is
# for the owner to judge: what each screen should show is printed before the window opens.
#
# Seeded for A:
#   Design team: A admin, delete rule; channels general, design, ops, private "leads" (A, B);
#     messages from all three, one with a bidi override in it.
#   Book club: an invitation from Carol, keep rule, not yet opened.
#   Old project: keep rule; Bob removed A, so it is a past group with its history.
# Needs the relay running (`sudo systemctl start tor ungov-relayd`). Vaults under
# target/tmp/ui-groups; the passphrase is printed (throwaway). SEED_ONLY=1 seeds and lists
# what A holds without opening the app.
cd "$(dirname "$0")/.." || exit 1

T=$PWD/target/tmp/ui-groups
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
hexid() { [[ $1 =~ ^[0-9a-f]{1,128}$ ]] || { bad "not an id: '$1'"; exit 1; }; printf '%s' "$1"; }
# retry 'what' command...: key packages may not be on the relay yet; a few tries
retry() {
  local d=$1 out n; shift
  for n in 1 2 3 4 5; do
    if out=$("$@" 2>&1); then printf '%s' "$out"; return 0; fi
    echo "  $d: attempt $n: $out" >&2; sleep 5
  done
  bad "$d"; return 1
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
accept_from() { # member inviter-npub: accept that inviter's unopened invitation once it is there
  waitfor "$1 group invites 1 | jq -r '.invites[]|select(.reviewed==false).inviter.npub'" "$2" 300 \
    >/dev/null || return 1
  local id
  id=$($1 group invites 1 | jq -r --arg n "$2" \
    '[.invites[]|select(.reviewed==false and .inviter.npub==$n)][0].id')
  $1 group accept 1 "$id" | jq -r .group
}
cleanup() { for x in a b c; do down $x; done; }
trap cleanup EXIT

h "preflight"
for tool in jq timeout pkill; do command -v $tool >/dev/null || { echo "needs $tool"; exit 2; }; done
systemctl is-active --quiet tor ungov-relayd || {
  echo "the relay is not running: sudo systemctl start tor ungov-relayd"; exit 2; }
onion=$(sed -n 's/^[[:space:]]*onion[[:space:]]*=[[:space:]]*"\(.*\)".*/\1/p' /etc/ungov-relay/relay.toml)
[[ $onion =~ ^[a-z2-7]{56}\.onion$ ]] || { echo "no onion in /etc/ungov-relay/relay.toml"; exit 2; }
RELAY=ws://$onion
echo "  relay $RELAY, commit $(git rev-parse --short HEAD)$(git diff --quiet || echo ' (dirty)')"

h "build"
cargo build --release --locked -p ungov-cored -p ungov-cli -p ungov-app 2>&1 | tail -1

h "seed (over Tor, a few minutes)"
cleanup
rm -rf "$T"
for x in a b c; do
  start $x || exit 1
  printf '%s\n%s\n' "$PW" "$PW" | $x vault create >/dev/null || { bad "vault create $x"; exit 1; }
done
a identity create --label Work >/dev/null
b identity create --label Bob >/dev/null
c identity create --label Carol >/dev/null
for x in a b c; do $x relay add 1 "$RELAY" --inbox || { bad "relay add $x"; exit 1; }; done
for x in a b c; do waitfor "$x status" '"ready"' 180 >/dev/null || bad "network of $x"; done
b profile set 1 --name Bob >/dev/null
c profile set 1 --name Carol >/dev/null
A=$(a identity share 1 | jq -r .nprofile)
AN=$(a identity list | jq -r '.[0].npub')
BN=$(b identity list | jq -r '.[0].npub')
CN=$(c identity list | jq -r '.[0].npub')
B=$(b identity share 1 | jq -r .nprofile)
C=$(c identity share 1 | jq -r .nprofile)
a follow add 1 "$B" >/dev/null
a follow add 1 "$C" >/dev/null
ok "three identities, network ready"

G=$(hexid "$(retry "create Design team" a group create 1 "Design team" --history delete "$B" "$C" | jq -r .group)")
[[ $(accept_from b "$AN") == "$G" ]] && ok "Bob joined" || bad "Bob joined"
[[ $(accept_from c "$AN") == "$G" ]] && ok "Carol joined" || bad "Carol joined"
echo "Welcome, both of you." | a group send 1 "$G"
waitfor "b group show 1 $G" "Welcome" 200 >/dev/null
echo "Thanks! Glad to be here." | b group send 1 "$G"
printf 'Hi all. A long one, to see wrapping: %s\nand a second line.\n' \
  "$(printf 'word %.0s' $(seq 60))" | c group send 1 "$G"
printf 'Direction override here: safe ‮txt.exe end\n' | b group send 1 "$G"
D=$(hexid "$(a channel add 1 "$G" design | jq -r .channel)")
a channel add 1 "$G" ops >/dev/null
waitfor "b channel list 1 $G" '"ops"' 120 >/dev/null
echo "New logo drafts are up." | b group send 1 "$G" --channel "$D"
echo "Looks good." | a group send 1 "$G" --channel "$D"
L=$(hexid "$(retry "private leads" a channel private 1 "$G" leads "$B" | jq -r .group)")
[[ $(accept_from b "$AN") == "$L" ]] && ok "Bob in leads" || bad "Bob in leads"
echo "Only the two of us see this." | a group send 1 "$L"
waitfor "a group show 1 $G" "Direction override" 200 >/dev/null
# Carol's first message waits in MDK until her post-join update settles: it comes late.
waitfor "a group show 1 $G" "A long one" 300 >/dev/null
ok "Design team seeded"

K=$(hexid "$(retry "create Book club" c group create 1 "Book club" --history keep "$A" | jq -r .group)")
waitfor "a group invites 1 | jq -r '.invites[].inviter.npub'" "$CN" 300 >/dev/null \
  && ok "Book club invitation for A"

O=$(hexid "$(retry "create Old project" b group create 1 "Old project" --history keep "$A" | jq -r .group)")
[[ $(accept_from a "$BN") == "$O" ]] && ok "A joined Old project" || bad "A joined Old project"
echo "Kept for the record." | b group send 1 "$O"
waitfor "a group show 1 $O" "Kept for the record" 200 >/dev/null
b group remove 1 "$O" "$A" >/dev/null
waitfor "a group past 1" '"Old project"' 180 >/dev/null && ok "Old project is a past group for A"
# Carol's invitation must still be unopened.
n=$(a group invites 1 | jq '[.invites[]|select(.reviewed==false)]|length')
[[ $n -ge 1 ]] && ok "an unopened invitation is waiting" || bad "no unopened invitation"
h "seeded: $FAILS failed"

h "look at these (app window opens as Work; passphrase if asked: $PW)"
cat <<'EOF'
  Rail: Groups is the third tab (Ctrl+3); Discover, Relays, Settings move down one.
  Groups list: Invitations (Carol, "Invited you …"), Groups (Design team, 3 members), Past
    groups (Old project, "You were removed"). Group marks are round, people's identicons square.
  Design team: channel column # general, # design, # ops, leads (private). Head shows the
    group name, "# general", Remove/Rename only on a channel you picked, "3 members".
    The rule line: "Leaving or being removed deletes this group's messages …".
    Each sender's run starts with identicon, name, fingerprint; your own messages are on the
    right with "Sent to 1 of 1 relay". The bidi line reads "safe txt.exe end" in order.
  Send a message: "Sending…", then queued/sent.
  3 members → Members: admin and you marks, Remove (asks first, names the rule), Invite field,
    Leave group (asks first).
  Add channel / Private channel / Rename / Remove channel: forms and confirmations.
  New group: Create stays disabled until a name and a history rule are chosen; each rule has
    its limits line and "can't be changed later".
  Invitation from Carol: opening it shows Book club, 2 members, the keep rule and its limits,
    "Join as Work" and "Decline".
  Old project: read-only, "You were removed from this group …", Delete history asks first and
    names the message count.
  Narrow the window to about 900 px and widen it: nothing overlaps.
EOF
if [[ ${SEED_ONLY:-} == 1 ]]; then
  echo "  SEED_ONLY=1: not opening the app"
  a group list 1 | jq -c '.groups[]|{name,members,admin,history,channel_of}'
  a group invites 1 | jq -c '.invites[]|{reviewed,inviter:.inviter.name}'
  a group past 1 | jq -c '.groups[]|{name,voluntary,messages}'
  a channel list 1 "$G" | jq -c '.channels[]|{name,private,joined}'
  a group show 1 "$G" | jq -c '.messages[]|{from_me,delivery,text:.text[0:40]}'
else
  "$BIN/ungov-app" "$T/a/core.sock" >"$T/app.log" 2>&1
fi
echo "  app closed"
grep -E "WARN|ERROR" "$T/a/daemon.log" | grep -v tor_guardmgr | tail -10 | sed 's/^/  a: /'
h "result: $FAILS failed"
exit $(( FAILS > 0 ))
