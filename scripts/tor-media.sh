#!/usr/bin/env bash
# Phase 8 Tor end-to-end run (guide 14.1, docs/MEDIA_DESIGN.md §13): public media, EXIF/chunk
# stripping, auto-fetch gating, Marmot encrypted group media (0x800b + 0x8002), NIP-17 kind:15
# DM images, display rendering, full-res export, encrypted-at-rest cache check, and Blossom
# deletion between two daemons on this machine, each with its own Arti client, through the local
# onion relay and local onion Blossom server.
#
# Needs tor, ungov-relayd, and ungov-blobd installed and running (`deploy/check-local.sh` and
# `deploy/check-blob-local.sh`); everything else is driven from `ungov-cli`.
# Fresh throwaway vaults every run under `target/tmp/tor-media`. Every wait has a timeout.
set -u
cd "$(dirname "$0")/.." || exit 1

T=$PWD/target/tmp/tor-media
BIN=$PWD/target/release
FAILS=0
LATE=()

h() { printf '\n===== %s =====\n' "$*"; }
ok() { printf '  [ok] %s\n' "$*"; }
bad() { printf '  [FAIL] %s\n' "$*"; FAILS=$((FAILS + 1)); }
a() { timeout 180 "$BIN/ungov-cli" --socket "$T/a/core.sock" "$@"; }
b() { timeout 180 "$BIN/ungov-cli" --socket "$T/b/core.sock" "$@"; }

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
refused_with() {
  local d=$1 why=$2 out; shift 2
  if out=$("$@" 2>&1); then bad "$d (was accepted: $out)"
  elif grep -qi -- "$why" <<<"$out"; then ok "$d: ${out#ungov-cli: }"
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
health() {
  for x in a b; do
    echo "    health $x: $($x relay list 1 2>/dev/null | jq -c '.[0]|{synced:.last_synced_at,q:.queued,fail:.failed,err:.last_error,inbox_err:.inbox_error}' 2>/dev/null || echo down)"
  done
}
cleanup() {
  for x in a b; do
    if pgrep -f -- "--data-dir $T/$x/data" >/dev/null 2>&1; then
      down "$x" >/dev/null 2>&1 || true
    fi
  done
}
trap cleanup EXIT

h "preflight"
for bin in ungov-cored ungov-cli; do
  [[ -x $BIN/$bin ]] || { echo "build first: cargo build --release --locked -p ungov-cored -p ungov-cli"; exit 1; }
done
for cmd in jq timeout pkill pgrep python3 sha256sum; do
  command -v "$cmd" >/dev/null || { echo "needs $cmd"; exit 1; }
done
systemctl is-active --quiet tor ungov-relayd ungov-blobd || {
  echo "start services first: sudo systemctl start tor ungov-relayd ungov-blobd"
  exit 1
}

if [[ -n ${RELAY:-} ]]; then
  echo "  relay (from RELAY): $RELAY"
elif host=$(cat /var/lib/tor/ungov_relay/hostname 2>/dev/null); then
  RELAY="ws://$host"
  echo "  relay: $RELAY"
elif [[ -f /etc/ungov-relay/relay.toml ]]; then
  host=$(awk -F'"' '/^onion *=/{print $2; exit}' /etc/ungov-relay/relay.toml)
  [[ -n $host ]] || { echo "set RELAY=ws://<onion>"; exit 1; }
  RELAY="ws://$host"
  echo "  relay (from relay.toml): $RELAY"
else
  echo "set RELAY=ws://<onion>"; exit 1
fi

if [[ -n ${BLOB:-} ]]; then
  echo "  blob (from BLOB): $BLOB"
elif host=$(cat /var/lib/tor/ungov_blob/hostname 2>/dev/null); then
  BLOB="http://$host"
  echo "  blob: $BLOB"
elif [[ -f /etc/ungov-blob/blob.toml ]]; then
  host=$(awk -F'"' '/^onion *=/{print $2; exit}' /etc/ungov-blob/blob.toml)
  [[ -n $host ]] || { echo "set BLOB=http://<onion>"; exit 1; }
  BLOB="http://$host"
  echo "  blob (from blob.toml): $BLOB"
else
  echo "set BLOB=http://<onion>"; exit 1
fi

rm -rf "$T"
mkdir -p "$T"
PW=$(python3 -c 'import secrets; print(secrets.token_hex(16))')

h "craft test PNG images with secret tEXt metadata"
python3 - "$T" <<'PY'
import base64, os, struct, sys, zlib

out_dir = sys.argv[1]

def make_png(path, w, h, rgb_fn, secret_text):
    def chunk(ctype, data):
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", zlib.crc32(ctype + data) & 0xffffffff)
    raw = bytearray()
    for y in range(h):
        raw.append(0)
        for x in range(w):
            raw.extend(rgb_fn(x, y))
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes(raw), 6)
    text = b"Comment\x00" + secret_text.encode("ascii")
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"tEXt", text) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")
    with open(path, "wb") as f:
        f.write(png)

make_png(
    os.path.join(out_dir, "photo.png"),
    120, 90,
    lambda x, y: ((x * 5 + y) % 256, (y * 7) % 256, (x * 3 + y * 2) % 256),
    "UNGOV-PNG-SECRET-META-PHOTO",
)
make_png(
    os.path.join(out_dir, "avatar.png"),
    80, 80,
    lambda x, y: ((x * 9) % 256, (y * 9) % 256, 180),
    "UNGOV-PNG-SECRET-META-AVATAR",
)
make_png(
    os.path.join(out_dir, "extra.png"),
    64, 64,
    lambda x, y: (40, (x * 4) % 256, (y * 4) % 256),
    "UNGOV-PNG-SECRET-META-DELETE",
)
PY
check "crafted PNG fixtures with tEXt metadata" test -s "$T/photo.png" -a -s "$T/avatar.png"

h "start daemons A & B and wait for Arti ready"
for x in a b; do
  start "$x" || exit 1
  printf '%s\n' "$PW" | $x vault create >/dev/null || { bad "$x vault create"; exit 1; }
  ready "$x" || exit 1
  $x identity create --label "$x" >/dev/null || { bad "$x identity create"; exit 1; }
  $x relay add 1 "$RELAY" --inbox >/dev/null || { bad "$x relay add"; exit 1; }
  $x media server add 1 "$BLOB" >/dev/null || { bad "$x media server add"; exit 1; }
done

A_NPUB=$(a identity list | jq -r '.[0].npub')
B_NPUB=$(b identity list | jq -r '.[0].npub')
A_NPROF=$(a identity share 1 | jq -r '.nprofile')
B_NPROF=$(b identity share 1 | jq -r '.nprofile')
a follow add 1 "$B_NPROF" >/dev/null
b follow add 1 "$A_NPROF" >/dev/null
ok "identities, relays, follows, and onion Blossom server configured"

h "public media upload, metadata stripping & NIP-68/92/kind:0 publish"
UP_JSON=$(timed a media upload 1 "$T/photo.png")
SHA=$(jq -r '.sha256' <<<"$UP_JSON")
check "public upload returned 64-char sha256" test "${#SHA}" -eq 64

a media save public 1 "$SHA" "$T/a_saved.png" >/dev/null
SAVED_SHA=$(sha256sum "$T/a_saved.png" | awk '{print $1}')
check "saved blob SHA-256 matches upload hash" test "$SAVED_SHA" = "$SHA"
check "metadata marker stripped from re-encoded blob" bash -c "! grep -qa 'UNGOV-PNG-SECRET-META-PHOTO' '$T/a_saved.png'"

PIC_ID=$(timed a media post-picture 1 "Tor Sunset" "$T/photo.png" --content "Over onion Blossom" --alt "gradient" | jq -r '.id')
CW_ID=$(timed a media post-picture 1 "Tor Spoiler" "$T/avatar.png" --content-warning "spoilers" | jq -r '.id')
NOTE_ID=$(timed a post 1 "Inline attachment test" --attach "$T/photo.png" | jq -r '.id')
timed a profile set 1 --name "Alice" --about "Tor media" --avatar "$T/avatar.png" >/dev/null
check "published NIP-68 normal + CW pictures, NIP-92 note, and kind:0 avatar" test "${#PIC_ID}" -eq 64 -a "${#CW_ID}" -eq 64 -a "${#NOTE_ID}" -eq 64

h "B syncs public posts (zero auto-fetch) & verifies gating + render + export"
waitfor "b feed 1" "$PIC_ID" 90
waitfor "b feed 1" "$CW_ID" 90
waitfor "b feed 1" "$NOTE_ID" 90
waitfor "b profile get '$A_NPUB'" '"picture"' 90

B_CACHED=$(b feed 1 | jq -r --arg id "$PIC_ID" '.notes[] | select(.id == $id) | .media[0].cached')
check "public picture is NOT auto-fetched at default cap 0 (INV-4)" test "$B_CACHED" = "false"
refused_with "auto-fetch refused when cap is 0" "auto-fetch is disabled" \
  b media fetch event 1 "$PIC_ID" --ord 0 --auto

b settings set --media-auto-fetch-max-bytes 1048576 >/dev/null
refused_with "content-warning picture still refuses auto-fetch" "content-warning" \
  b media fetch event 1 "$CW_ID" --ord 0 --auto

FETCH_OUT=$(timed b media fetch event 1 "$PIC_ID" --ord 0 --auto)
check "followed normal picture fetched via auto-fetch over Tor" test "$(jq -r '.plaintext_sha256' <<<"$FETCH_OUT")" = "$SHA"

RENDER_OUT=$(b media render public 1 "$SHA" --max-dim 128 --out "$T/b_render.bin" 2>/dev/null || true)
RENDER_BYTES=$(jq -r '.bytes // 0' <<<"$RENDER_OUT" 2>/dev/null || echo 0)
check "single-call media.image rendered <= 600 KiB" test "${RENDER_BYTES:-0}" -gt 0 -a "${RENDER_BYTES:-0}" -le 614400

b media save public 1 "$SHA" "$T/b_saved.png" >/dev/null
check "B exported public image matches exact SHA-256" test "$(sha256sum "$T/b_saved.png" | awk '{print $1}')" = "$SHA"

AV_FETCH=$(timed b media fetch profile-picture 1 "$A_NPUB")
check "B explicitly fetched Alice's onion profile avatar" test "$(jq -r '.mime' <<<"$AV_FETCH")" = "image/png"

h "Marmot encrypted group media (0x800b + 0x8002) over Tor"
GID=""
for attempt in 1 2 3 4 5 6; do
  if out=$(a group create 1 "TorMediaGroup" --history delete "$B_NPROF" 2>"$T/create.err"); then
    GID=$(jq -r '.group' <<<"$out")
    echo "  group created on attempt $attempt: $GID"
    break
  fi
  echo "  create attempt $attempt: $(cat "$T/create.err") (waiting 10s for B's key package)"
  sleep 10
done
check "group created over Tor" test -n "$GID"

waitfor "b group invites 1" '"id"' 120
INV_ID=$(b group invites 1 | jq -r '.invites[0].id')
b group accept 1 "$INV_ID" >/dev/null
ok "B accepted group invitation"

if a group list 1 | jq -e --arg b "$BLOB" '.groups[0].media_servers | index($b) != null' >/dev/null; then
  ok "group auto-installed 0x800b onion Blossom server"
else
  bad "group auto-installed 0x800b onion Blossom server"
fi

timed a group avatar set 1 "$GID" "$T/avatar.png" >/dev/null
waitfor "a group list 1" '"image_hash"' 90
printf 'encrypted group image\n' | timed a group send 1 "$GID" --attach "$T/photo.png" >/dev/null
ok "A set encrypted 0x8002 group avatar and sent encrypted group image"

waitfor "b group list 1" '"image_hash"' 120
waitfor "b group show 1 '$GID'" '"ciphertext_sha256"' 120

GMSG=$(b group show 1 "$GID" | jq -c '[.messages[] | select((.media | length) > 0)][0]')
GMSG_ID=$(jq -r '.id' <<<"$GMSG")
GCT_SHA=$(jq -r '.media[0].ciphertext_sha256' <<<"$GMSG")
GPT_SHA=$(jq -r '.media[0].plaintext_sha256' <<<"$GMSG")

GFETCH=$(timed b media fetch group 1 "$GID" "$GMSG_ID" --ord 0)
check "B fetched & decrypted Marmot group image over Tor" test "$(jq -r '.plaintext_sha256' <<<"$GFETCH")" = "$GPT_SHA"
b media save group 1 "$GID" "$GCT_SHA" "$T/b_group.png" >/dev/null
check "B exported group image matches plaintext SHA-256" test "$(sha256sum "$T/b_group.png" | awk '{print $1}')" = "$GPT_SHA"
check "group image has zero secret metadata" bash -c "! grep -qa 'UNGOV-PNG-SECRET-META-PHOTO' '$T/b_group.png'"

GAV_FETCH=$(timed b media fetch group-avatar 1 "$GID")
check "B fetched & decrypted 0x8002 group avatar over Tor" test "$(jq -r '.mime' <<<"$GAV_FETCH")" = "image/png"

h "NIP-17 kind:15 DM image over Tor"
timed a dm send 1 "$B_NPROF" --attach "$T/photo.png" >/dev/null
waitfor "b dm show 1 '$A_NPUB'" '"ciphertext_sha256"' 120
DMSG=$(b dm show 1 "$A_NPUB" | jq -c '[.messages[] | select(.media != null)][0]')
DM_ID=$(jq -r '.id' <<<"$DMSG")
DM_CT=$(jq -r '.media.ciphertext_sha256' <<<"$DMSG")
DM_PT=$(jq -r '.media.plaintext_sha256' <<<"$DMSG")

DM_FETCH=$(timed b media fetch dm 1 "$DM_ID")
check "B fetched & decrypted kind:15 DM image over Tor" test "$(jq -r '.plaintext_sha256' <<<"$DM_FETCH")" = "$DM_PT"
b media save dm 1 "$DM_ID" "$DM_CT" "$T/b_dm.png" >/dev/null
check "B exported DM image matches plaintext SHA-256" test "$(sha256sum "$T/b_dm.png" | awk '{print $1}')" = "$DM_PT"

h "encrypted-at-rest disk scan (INV-8)"
python3 - "$T/a/data" "$T/b/data" <<'PY'
import os, sys
needles = [b"UNGOV-PNG-SECRET-META", b"\x89PNG\r\n\x1a\n", b"encrypted group image"]
bad = []
for root_dir in sys.argv[1:]:
    for dirpath, _, filenames in os.walk(root_dir):
        for name in filenames:
            p = os.path.join(dirpath, name)
            with open(p, "rb") as f:
                data = f.read()
            for n in needles:
                if n in data:
                    bad.append((p, n))
if bad:
    print("LEAKED PLAINTEXT ON DISK:", bad)
    sys.exit(1)
PY
check "zero plaintext image bytes or metadata on disk under data/ (INV-8)" test $? -eq 0

h "Blossom DELETE /<sha256> & lock/unlock persistence"
DEL_SHA=$(timed a media upload 1 "$T/extra.png" | jq -r '.sha256')
DEL_OUT=$(timed a media delete 1 "$DEL_SHA")
check "media.delete removed blob from onion Blossom server" test "$(jq -r '.removed_servers' <<<"$DEL_OUT")" -eq 1
refused_with "deleted blob removed from local cache" "not cached" \
  a media save public 1 "$DEL_SHA" "$T/should_not_exist.png"

S_LOCK=$SECONDS
a vault lock >/dev/null
check "vault.lock returned promptly" test $(( SECONDS - S_LOCK )) -le 5
printf '%s\n' "$PW" | a vault unlock >/dev/null
ready a || exit 1
if a media cache stats 1 | jq -e '.entries >= 1' >/dev/null; then
  ok "encrypted media cache survives lock/unlock"
else
  bad "encrypted media cache survives lock/unlock"
fi

h "summary"
if (( ${#LATE[@]} > 0 )); then
  echo "  late waits:"
  printf '    %s\n' "${LATE[@]}"
fi
echo "  total failures: $FAILS"
exit "$FAILS"
