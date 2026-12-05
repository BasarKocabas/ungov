#!/usr/bin/env bash
# Phase 8 look-and-feel run (guide 14.1, docs/MEDIA_DESIGN.md §9): images in the desktop app,
# seeded over real Tor through the local relay and the local onion Blossom server. Three
# throwaway daemons (A "Work", B "Bob", followed by A, C "Carol", not followed); the script
# builds, seeds, then opens the app as A and waits until its window is closed. Only the look is
# for the owner to judge: what each screen should show is printed before the window opens.
#
# Seeded for A (auto-fetch stays at its default, off):
#   Home: Bob's picture post "Harbour at dusk" (landscape, alt text with a bidi override), his
#     note with a portrait image, his content-warning picture post, his profile picture.
#   Discover: Carol's picture post (a stranger: never loads without a click).
#   Communities: "Harbour photos" (Bob's, A joined) with an image post.
#   Groups: "Photo club" (A admin, Bob): A's group picture, an image from Bob.
#   Messages: an image from Bob.
#   A has an image server, so every composer can upload.
# Needs `sudo systemctl start tor ungov-relayd ungov-blobd`. Vaults under target/tmp/ui-media;
# the passphrase is printed (throwaway). SEED_ONLY=1 seeds and lists what A holds without
# opening the app.
set -u
cd "$(dirname "$0")/.." || exit 1

T=$PWD/target/tmp/ui-media
BIN=$PWD/target/release
PW="ungov ui test"
FAILS=0

h() { printf '\n===== %s =====\n' "$*"; }
ok() { printf '  [ok] %s\n' "$*"; }
bad() { printf '  [FAIL] %s\n' "$*"; FAILS=$((FAILS + 1)); }
a() { timeout 180 "$BIN/ungov-cli" --socket "$T/a/core.sock" "$@"; }
b() { timeout 180 "$BIN/ungov-cli" --socket "$T/b/core.sock" "$@"; }
c() { timeout 180 "$BIN/ungov-cli" --socket "$T/c/core.sock" "$@"; }
waitfor() {
  local s=$SECONDS
  until eval "$1" 2>/dev/null | grep -q -- "$2"; do
    if (( SECONDS - s >= $3 )); then echo "  TIMEOUT after $3s waiting for '$2'"; FAILS=$((FAILS + 1)); return 1; fi
    sleep 1
  done
  echo "  got '$2' after $(( SECONDS - s ))s"
}
hexid() { [[ $1 =~ ^[0-9a-f]{64}$ ]] || { bad "not an id: '$1'"; exit 1; }; printf '%s' "$1"; }
# Group ids: MDK v0.21.0 makes them 16 bytes (32 hex), earlier releases 32 bytes.
gid() { [[ $1 =~ ^[0-9a-f]{32,128}$ ]] || { bad "not a group id: '$1'"; exit 1; }; printf '%s' "$1"; }
# retry 'what' command...: key packages may not be on the relay yet; a few tries
retry() {
  local d=$1 out n; shift
  for n in 1 2 3 4 5 6; do
    if out=$("$@" 2>&1); then printf '%s' "$out"; return 0; fi
    echo "  $d: attempt $n: $out" >&2; sleep 10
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
cached() { a media cache stats 1 | jq -r .entries; }
cleanup() { for x in a b c; do down $x; done; [[ -n ${PICS:-} ]] && rm -rf -- "$PICS"; }
trap cleanup EXIT

h "preflight"
for tool in jq timeout pkill pgrep python3; do command -v $tool >/dev/null || { echo "needs $tool"; exit 2; }; done
systemctl is-active --quiet tor ungov-relayd ungov-blobd || {
  echo "start the services first: sudo systemctl start tor ungov-relayd ungov-blobd"; exit 2; }
relay=$(cat /var/lib/tor/ungov_relay/hostname 2>/dev/null ||
  sed -n 's/^[[:space:]]*onion[[:space:]]*=[[:space:]]*"\(.*\)".*/\1/p' /etc/ungov-relay/relay.toml)
blob=$(cat /var/lib/tor/ungov_blob/hostname 2>/dev/null ||
  sed -n 's/^[[:space:]]*onion[[:space:]]*=[[:space:]]*"\(.*\)".*/\1/p' /etc/ungov-blob/blob.toml)
[[ $relay =~ ^[a-z2-7]{56}\.onion$ ]] || { echo "no relay onion (set it in /etc/ungov-relay/relay.toml)"; exit 2; }
[[ $blob =~ ^[a-z2-7]{56}\.onion$ ]] || { echo "no blob onion (set it in /etc/ungov-blob/blob.toml)"; exit 2; }
RELAY=ws://$relay
BLOB=http://$blob
echo "  relay $RELAY, blob $BLOB, commit $(git rev-parse --short HEAD)$(git diff --quiet || echo ' (dirty)')"

h "build"
cargo build --release --locked -p ungov-cored -p ungov-cli -p ungov-app 2>&1 | tail -1

h "images"
cleanup
rm -rf "$T"
mkdir -p "$T/img"
python3 - "$T/img" <<'PY'
import os, struct, sys, zlib
out = sys.argv[1]
def png(name, w, h, px):
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
    raw = bytearray()
    for y in range(h):
        raw.append(0)
        for x in range(w):
            raw.extend(px(x, y))
    data = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(bytes(raw), 6)) + chunk(b"IEND", b""))
    open(os.path.join(out, name), "wb").write(data)
# Dusk: sky gradient over dark water with a light band.
png("harbour.png", 960, 480, lambda x, y: (
    (40 + y // 3, 50 + y // 4, 110 + y // 5) if y < 300 else
    (20, 30 + (x * 7 + y) % 25, 50 + (x % 40 == 0) * 120)))
png("portrait.png", 360, 720, lambda x, y: ((x * 3) % 200 + 40, 120, (y // 3) % 200 + 40))
png("flash.png", 400, 400, lambda x, y: (255, 255, 255) if ((x // 50) + (y // 50)) % 2 else (230, 30, 40))
png("bob.png", 160, 160, lambda x, y: (60, 140 + x // 4, 90 + y // 4))
png("club.png", 200, 200, lambda x, y: (200, 150 + (x * y) % 60, 60))
png("stranger.png", 640, 640, lambda x, y: ((x ^ y) % 256, 80, 160))
PY
ls "$T/img" | tr '\n' ' '; echo
# The sandboxed app reads only the XDG picture/download/desktop/documents folders (phase 9).
PICS="$(xdg-user-dir PICTURES 2>/dev/null || echo "$HOME/Pictures")/ungov-ui-test"
mkdir -p "$PICS" && cp "$T"/img/*.png "$PICS"/

h "seed (over Tor, a few minutes)"
for x in a b c; do
  start $x || exit 1
  printf '%s\n%s\n' "$PW" "$PW" | $x vault create >/dev/null || { bad "vault create $x"; exit 1; }
done
a identity create --label Work >/dev/null
b identity create --label Bob >/dev/null
c identity create --label Carol >/dev/null
for x in a b c; do
  $x relay add 1 "$RELAY" --inbox >/dev/null || { bad "relay add $x"; exit 1; }
done
for x in a b c; do waitfor "$x status" '"ready"' 180 >/dev/null || bad "network of $x"; done
for x in a b c; do
  $x media server add 1 "$BLOB" >/dev/null || bad "image server for $x"
done
A=$(a identity share 1 | jq -r .nprofile)
AN=$(a identity list | jq -r '.[0].npub')
B=$(b identity share 1 | jq -r .nprofile)
BN=$(b identity list | jq -r '.[0].npub')
a follow add 1 "$B" >/dev/null
b follow add 1 "$A" >/dev/null
ok "three identities with an image server; A follows Bob, not Carol"

b profile set 1 --name Bob --about "Boats, mostly." --avatar "$T/img/bob.png" >/dev/null \
  && ok "Bob's profile picture" || bad "Bob's profile picture"
c profile set 1 --name Carol >/dev/null
P1=$(hexid "$(b media post-picture 1 "Harbour at dusk" "$T/img/harbour.png" \
  --content "Last light over the moorings." \
  --alt $'Boats at dusk, safe ‮txt.exe end' | jq -r .id)")
P2=$(hexid "$(b post 1 "Tall one for the layout." --attach "$T/img/portrait.png" | jq -r .id)")
P3=$(hexid "$(b media post-picture 1 "Lighthouse test" "$T/img/flash.png" \
  --content-warning "flashing pattern" | jq -r .id)")
P4=$(hexid "$(c media post-picture 1 "From someone you don't follow" "$T/img/stranger.png" \
  --alt "A purple pattern" | jq -r .id)")
ok "Bob: picture post, note with image, content-warning post; Carol: picture post"

COMM=$(b community create 1 harbour "Harbour photos" --description "Photos of boats." \
  --relay "$RELAY" | jq -r .id)
[[ $COMM =~ ^34550: ]] && ok "community Harbour photos" || bad "community"
a community join 1 "$COMM" >/dev/null || bad "A joins the community"
CP=$(hexid "$(b community post 1 "$COMM" "Morning fog." --attach "$T/img/harbour.png" | jq -r .id)")

G=$(gid "$(retry "create Photo club" a group create 1 "Photo club" --history keep "$B" | jq -r .group)")
# `exit` inside $(...) only leaves the subshell: stop here rather than seed with a bad id.
[[ $G =~ ^[0-9a-f]+$ ]] || { echo "$G"; bad "create Photo club"; exit 1; }
waitfor "b group invites 1 | jq -r '.invites[].inviter.npub'" "$AN" 300 >/dev/null
INV=$(b group invites 1 | jq -r '[.invites[]|select(.reviewed==false)][0].id')
[[ $(b group accept 1 "$INV" | jq -r .group) == "$G" ]] && ok "Bob joined Photo club" || bad "Bob joined"
a group avatar set 1 "$G" "$T/img/club.png" >/dev/null && ok "group picture set" || bad "group picture"
echo "Welcome to the club." | a group send 1 "$G" >/dev/null
waitfor "b group show 1 $G" "Welcome to the club" 200 >/dev/null
echo "From the pier this morning." | b group send 1 "$G" --attach "$T/img/harbour.png" >/dev/null \
  && ok "Bob's group image" || bad "Bob's group image"

b dm send 1 "$A" --attach "$T/img/portrait.png" >/dev/null && ok "Bob's DM image" || bad "Bob's DM image"

h "A receives"
for id in "$P1" "$P2" "$P3"; do waitfor "a feed 1" "$id" 180 >/dev/null; done
waitfor "a profile get '$BN'" '"picture"' 180 >/dev/null
waitfor "a community posts 1 '$COMM'" "$CP" 180 >/dev/null
waitfor "a group show 1 $G" '"ciphertext_sha256"' 240 >/dev/null
waitfor "a group list 1" '"image_hash"' 240 >/dev/null
waitfor "a dm show 1 '$BN'" '"ciphertext_sha256"' 240 >/dev/null
[[ $(a settings get | jq -r .media_auto_fetch_max_bytes) == 0 ]] && ok "auto-fetch is off" || bad "auto-fetch is off"
BEFORE=$(cached)
echo "  A's cache before the app: $BEFORE images (A's own uploads only)"
h "seeded: $FAILS failed"

h "look at these (app window opens as Work; passphrase if asked: $PW)"
cat <<EOF
  First, without clicking any image: open Home, Discover, Communities (Harbour photos),
  Groups (Photo club), Messages (Bob). Every image is a recessed card at the image's shape with
  its alt text, "PNG, n KB, from xxxxxx…xxxx.onion" and "Load image". Nothing loads by itself.
  Home: "Harbour at dusk" leads with its image, then its text; the alt line reads
    "Boats at dusk, safe txt.exe end" in order (no reversed text). The portrait note's card is
    taller than wide, capped. "Lighthouse test" shows "Content warning", "flashing pattern" and
    "Show sensitive image" instead of an alt text.
  Load image: "Fetching over Tor…", then the image in the same box; nothing below it moves.
    Click it: the lightbox, alt text under it, "Save full size" (type a new path, e.g.
    /tmp/x.png: "Saved full size (… KB). The saved file is not encrypted."), Close or Esc.
  Bob's name in note headers: identicon, then his picture once loaded, then name, fingerprint.
    Open his profile: "Load profile picture".
  Discover: Carol's post waits for a click even after you turn auto-loading on.
  Settings, Images: "Click to load" chosen; Up to 1/2/4/8 MiB with the warning; group
    images option once on; cache sizes; "Work holds n images"; Clear cache asks first;
    image servers of Work with Remove (asks first) and Add server.
    Turn on "Up to 4 MiB", go back to Home: Bob's images load on their own after a moment on
    screen; the content-warning one and Carol's do not.
  Composers: Home "Add an image: full path" (try a path under $PICS: the app runs sandboxed
    and reads only your Pictures, Downloads, Desktop and Documents folders), alt
    field, "Picture post" with title and content warning, the strip notice. Groups: name field
    ("Name others see"), Members → Images (servers, group picture). Messages: one image, no
    text. Identities → Profile: Picture and Banner.
  Narrow the window to about 900 px and widen it: cards keep their size, nothing overlaps.
EOF
if [[ ${SEED_ONLY:-} == 1 ]]; then
  echo "  SEED_ONLY=1: not opening the app"
  a feed 1 | jq -c '.notes[]|{kind,title,cw:.content_warning,media:[.media[]|{mime,size,dim,alt,cached}]}'
  a group list 1 | jq -c '.groups[]|{name,media_servers,avatar}'
  a dm show 1 "$BN" | jq -c '.messages[]|{from_me,media:(.media|if .==null then null else {mime,size,cached} end)}'
else
  "$BIN/ungov-app" "$T/a/core.sock" >"$T/app.log" 2>&1
  echo "  app closed"
  grep -E "^ungov-app: " "$T/app.log" | sed 's/^/  app: /'
  rm -rf -- "$PICS"
fi
echo "  A's cache after: $(cached) images (was $BEFORE; only what was loaded on purpose or by the setting)"
grep -E "WARN|ERROR" "$T/a/daemon.log" | grep -v tor_guardmgr | tail -10 | sed 's/^/  a: /'
h "result: $FAILS failed"
exit $(( FAILS > 0 ))
