#!/usr/bin/env bash
# Phase 9 task 2, real Tor: ungov-cored-hardened.service (a test copy, under ungov-test) reaches
# the local relay's onion address only through the SOCKS socket of tor@ungov-client, while a second
# daemon with embedded Arti reads the note back. Also: the sandbox self-test against the real
# socket, the memlock limit from group ungov, and every hardened process outside the host's
# network namespace.
#
# Needs deploy/check-local.sh (relay) and deploy/check-hardened-local.sh (socket, group), then a
# new login so that group ungov applies. Fresh vaults every run; every wait has a timeout.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

T=$PWD/target/tmp/tor-hardened
BIN=$PWD/target/release
U=$HOME/.config/systemd/user
SOCKS=${SOCKS:-/run/ungov-tor/socks.sock}
PW="tor-hardened passphrase $$"
FAILS=0

h() { printf '\n===== %s =====\n' "$*"; }
ok() { printf '  [ok] %s\n' "$*"; }
bad() {
  printf '  [FAIL] %s\n' "$*"
  FAILS=$((FAILS + 1))
}
# shellcheck source=units-lib.sh
. scripts/units-lib.sh

A_SOCK=$XDG_RUNTIME_DIR/ungov-test/ungov/core.sock
a() { timeout 180 "$BIN/ungov-cli" --socket "$A_SOCK" "$@"; }
b() { timeout 180 "$BIN/ungov-cli" --socket "$T/b/core.sock" "$@"; }
waitfor() {
  local s=$SECONDS
  until eval "$1" 2>/dev/null | grep -q -- "$2"; do
    if ((SECONDS - s >= $3)); then
      bad "timeout after $3 s waiting for '$2' in '$1'"
      return 1
    fi
    sleep 1
  done
  ok "'$2' after $((SECONDS - s)) s"
}
cleanup() {
  systemctl --user stop ungov-cored-hardened-test 2>/dev/null
  rm -f "$U/ungov-cored-hardened-test.service"
  systemctl --user daemon-reload
  [[ -n ${b_pid:-} ]] && kill -INT "$b_pid" 2>/dev/null && wait "$b_pid" 2>/dev/null
  rm -rf "$HOME/.local/share/ungov-test" "$HOME/.config/ungov-test"
}
trap cleanup EXIT

h "preconditions"
[[ -S $SOCKS ]] || {
  echo "no SOCKS socket at $SOCKS: run deploy/check-hardened-local.sh"
  exit 1
}
id -nG | grep -qw ungov || {
  echo "not in group ungov yet: log in again after deploy/check-hardened-local.sh"
  exit 1
}
if host=$(cat /var/lib/tor/ungov_relay/hostname 2>/dev/null); then
  RELAY="ws://$host"
elif [[ -n ${RELAY:-} ]]; then
  :
else
  host=$(awk -F'"' '/^onion *=/ { print $2; exit }' /etc/ungov-relay/relay.toml 2>/dev/null)
  [[ -n $host ]] || {
    echo "set RELAY=ws://<onion>"
    exit 1
  }
  RELAY="ws://$host"
fi
echo "  relay: $RELAY"
echo "  memlock (KiB): soft $(ulimit -S -l), hard $(ulimit -H -l)"
cargo build --release --locked -p ungov-cored -p ungov-cli 2>&1 | tail -1
rm -rf "$T" && mkdir -p "$T/b"

h "sandbox self-test against the real socket"
out=$(timeout 60 "$BIN/ungov-cored" --tor-socks "$SOCKS" --data-dir "$T/st/data" \
  --socket "$T/st/run/core.sock" --config "$T/st/cfg/config.toml" --sandbox-self-test 2>&1)
sed 's/^/    /' <<<"$out"
grep -q "sandbox self-test: passed" <<<"$out" && ok "self-test" || bad "self-test"

h "the socket refuses clearnet and DNS (OnionTrafficOnly, INV-1)"
# SOCKS5 without auth; CONNECT by name (DNS at the exit) and by IPv4 address. 0 = granted.
for target in "name example.com" "ipv4 192.0.2.1"; do
  rep=$(timeout 60 python3 -I -c 'import socket, struct, sys
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(b"\x05\x01\x00")
assert s.recv(2) == b"\x05\x00"
kind, host = sys.argv[2], sys.argv[3]
if kind == "name":
    addr = b"\x03" + bytes([len(host)]) + host.encode()
else:
    addr = b"\x01" + socket.inet_aton(host)
s.sendall(b"\x05\x01\x00" + addr + struct.pack(">H", 80))
print(s.recv(2)[1])' "$SOCKS" $target 2>&1)
  [[ $rep =~ ^[1-9][0-9]*$ ]] && ok "CONNECT to ${target#* } refused (SOCKS reply $rep)" ||
    bad "CONNECT to ${target#* }: $rep"
done

h "A: hardened unit through tor@ungov-client"
user_copy ungov-cored-hardened "$SOCKS"
systemctl --user daemon-reload
t0=$SECONDS
systemctl --user start ungov-cored-hardened-test
for _ in $(seq 50); do
  [[ -S $A_SOCK ]] && break
  sleep 0.2
done
printf '%s\n' "$PW" | a vault create >/dev/null && ok "vault create" || bad "vault create"
s=$(a status | tr -d ' \n')
[[ $s != *'"memlock_low":'[0-9]* ]] && ok "memlock 64 MiB (no memlock_low)" || bad "memlock: $s"
check_procs ungov-cored-hardened-test $((64 << 20))
host_ns=$(readlink /proc/self/ns/net)
while read -r pid comm _; do
  [[ $(readlink "/proc/$pid/ns/net") != "$host_ns" ]] || bad "$comm ($pid) in the host's network namespace"
done < <(procs ungov-cored-hardened-test)
waitfor "a status" '"ready"' 60
A_NPUB=$(a identity create --label a | jq -r '.npub')
a relay add 1 "$RELAY" >/dev/null && ok "relay added" || bad "relay add"

h "B: Arti daemon"
"$BIN/ungov-cored" --data-dir "$T/b/data" --socket "$T/b/core.sock" --config "$T/b/config.toml" \
  >"$T/b/daemon.log" 2>&1 &
b_pid=$!
for _ in $(seq 50); do
  [[ -S $T/b/core.sock ]] && break
  sleep 0.2
done
printf '%s\n' "$PW" | b vault create >/dev/null && ok "vault create" || bad "vault create"
b identity create --label b >/dev/null
b relay add 1 "$RELAY" >/dev/null
b follow add 1 "$A_NPUB" >/dev/null && ok "B follows A" || bad "follow"

h "A posts through tor@ungov-client, B reads it through Arti"
t1=$SECONDS
NOTE=$(a post 1 "hardened mode over tor@ungov-client $$" | jq -r '.id')
[[ $NOTE =~ ^[0-9a-f]{64}$ ]] && ok "posted $NOTE ($((SECONDS - t1)) s)" || bad "post: $NOTE"
waitfor "a relay list 1" '"queued": 0' 120
echo "  A relay health: $(a relay list 1 | jq -c '.[0] | {synced: .last_synced_at, q: .queued, failed, err: .last_error}')"
waitfor "b feed 1" "$NOTE" 180
echo "  A: start to post accepted $((SECONDS - t0)) s in all"

h "result"
((FAILS == 0)) && echo "all checks passed" || echo "$FAILS check(s) FAILED"
exit $((FAILS > 0))
