#!/usr/bin/env bash
# Phase 9 task 2: checks the systemd units in deploy/systemd without root.
#   1. systemd-analyze verify and the offline exposure score of every unit.
#   2. The relay and the blob server run under their system units' [Service] directives, as a
#      transient user unit (no User=, no StateDirectory=): the syscall filter, MDWE and the
#      namespaces are the same; capabilities and users are not, so the owner's root run of
#      deploy/check-local.sh stays the final word.
#   3. Test copies of both user units (ungov-cored, ungov-cored-hardened), with every directory
#      moved under "ungov-test" and no Conflicts= (the owner's own daemon is left alone): create
#      and unlock a vault, read status.get, and check each process's NoNewPrivs, capabilities,
#      seccomp mode and memlock limit. The Arti unit also bootstraps Tor (REAL TOR).
# Run from anywhere as your normal user. ARTI=0 skips the Tor bootstrap.
set -euo pipefail
cd "$(dirname "$0")/.."

step() { printf '\n== %s\n' "$*"; }
fail=0
bad() { echo "FAIL: $*"; fail=1; }
ok() { echo "ok    $*"; }

PW="units-check passphrase $$"
T=$PWD/target/tmp/units
U=$HOME/.config/systemd/user
TESTS=(ungov-relayd-test ungov-blobd-test ungov-cored-test ungov-cored-hardened-test)
cleanup() {
  for u in "${TESTS[@]}"; do systemctl --user stop "$u" 2>/dev/null || true; done
  rm -f "$U/ungov-cored-test.service" "$U/ungov-cored-hardened-test.service"
  systemctl --user daemon-reload
  [[ -n ${socks_pid:-} ]] && kill "$socks_pid" 2>/dev/null || true
  rm -rf "$HOME/.local/share/ungov-test" "$HOME/.config/ungov-test"
}
trap cleanup EXIT

# shellcheck source=units-lib.sh
. scripts/units-lib.sh

step "build"
cargo build --release --locked -p ungov-cored -p ungov-cli -p ungov-relayd -p ungov-blobd 2>&1 | tail -1
cargo build --locked -p ungov-cli --features dev 2>&1 | tail -1
BIN=$PWD/target/release
DEV=$PWD/target/debug/ungov-cli
rm -rf "$T" && mkdir -p "$T"

step "verify and exposure"
for f in deploy/systemd/*.service; do
  out=$(systemd-analyze verify "$f" 2>&1 | grep -v 'is not executable' || true)
  [[ -z $out ]] || bad "$f: $out"
  echo "$(basename "$f"): $(systemd-analyze security --offline=yes --no-pager "$f" | tail -1 | sed 's/.*: //')"
done
for f in deploy/systemd/user/*.service; do
  out=$(systemd-analyze --user verify "$f" 2>&1 | grep -v 'is not executable' || true)
  [[ -z $out ]] || bad "$f: $out"
  echo "$(basename "$f") (user): $(systemd-analyze --user security --offline=yes --no-pager "$f" | tail -1 | sed 's/.*: //')"
done

# The [Service] directives of a system unit, minus what only the system manager can do.
props() {
  awk '/^\[/ { s = $0; next } s == "[Service]" && /^[A-Za-z]+=/' "$1" |
    grep -vE '^(User|Group|ExecStart|Type|Restart|StateDirectory|StateDirectoryMode|ReadWritePaths)=' |
    while IFS= read -r l; do printf -- '-p\n%s\n' "$l"; done
}
# Wait until a unit is active and its socket exists.
up() {
  for _ in $(seq 50); do
    [[ -S $2 ]] && systemctl --user is-active -q "$1" && return 0
    sleep 0.2
  done
  journalctl --user -u "$1" --no-pager -n 20 -o cat
  return 1
}

step "relay under ungov-relayd.service's directives"
d=$T/relay
mkdir -p "$d/run" "$d/admin" "$d/state"
sed -e "s#/run/ungov-relay/relay.sock#$d/run/relay.sock#" \
  -e "s#/run/ungov-relay-admin/admin.sock#$d/admin/admin.sock#" \
  -e "s#/var/lib/ungov-relay/relay.db#$d/state/relay.db#" \
  crates/ungov-relay/relay.example.toml >"$d/relay.toml"
mapfile -t p < <(props deploy/systemd/ungov-relayd.service)
systemd-run --user -q --unit=ungov-relayd-test --collect "${p[@]}" -p "ProtectHome=read-only" \
  -p "ReadWritePaths=$d" "$BIN/ungov-relayd" --config "$d/relay.toml"
if up ungov-relayd-test "$d/run/relay.sock"; then
  "$DEV" dev keygen --out "$d/key" >/dev/null
  # The dev client reads the relay's AUTH challenge as a refusal (also without the unit):
  # the relay's own counters are what counts here.
  timeout 60 "$DEV" dev post --key "$d/key" --socket "$d/run/relay.sock" "units check" \
    >/dev/null 2>&1 || true
  stats=$(timeout 10 "$BIN/relayctl" --socket "$d/admin/admin.sock" stats)
  [[ $stats == *'"events_stored_total":1'* ]] && ok "relay stored the note: $stats" || bad "relay: $stats"
  check_procs ungov-relayd-test
else
  bad "relay did not start"
fi
systemctl --user stop ungov-relayd-test 2>/dev/null || true

step "blob server under ungov-blobd.service's directives"
d=$T/blob
mkdir -p "$d/run" "$d/admin" "$d/state"
sed -e "s#/run/ungov-blob/blob.sock#$d/run/blob.sock#" \
  -e "s#/run/ungov-blob-admin/admin.sock#$d/admin/admin.sock#" \
  -e "s#/var/lib/ungov-blob#$d/state#" \
  crates/ungov-blob/blob.example.toml >"$d/blob.toml"
# Any valid v3 address (zero key): the server only names itself with it.
onion=$(python3 -I -c 'import base64, hashlib
k = bytes(32); v = b"\x03"
c = hashlib.sha3_256(b".onion checksum" + k + v).digest()[:2]
print(base64.b32encode(k + c + v).decode().lower() + ".onion")')
sed -i "s#^onion = .*#onion = \"$onion\"#" "$d/blob.toml"
grep -q "^onion = \"$onion\"" "$d/blob.toml" || sed -i "/^\[server\]/a onion = \"$onion\"" "$d/blob.toml"
mapfile -t p < <(props deploy/systemd/ungov-blobd.service)
systemd-run --user -q --unit=ungov-blobd-test --collect "${p[@]}" -p "ProtectHome=read-only" \
  -p "ReadWritePaths=$d" "$BIN/ungov-blobd" --config "$d/blob.toml"
if up ungov-blobd-test "$d/run/blob.sock"; then
  code=$(timeout 10 curl -s -o /dev/null -w '%{http_code}' --unix-socket "$d/run/blob.sock" \
    "http://localhost/$(printf '0%.0s' {1..64})" || true)
  [[ $code == 404 ]] && ok "blob server answers (404 for a missing blob)" || bad "blob GET: $code"
  stats=$(timeout 10 "$BIN/blobctl" --socket "$d/admin/admin.sock" stats) && ok "blobctl stats" ||
    bad "blobctl: $stats"
  check_procs ungov-blobd-test
else
  bad "blob server did not start"
fi
systemctl --user stop ungov-blobd-test 2>/dev/null || true

sock=$XDG_RUNTIME_DIR/ungov-test/ungov/core.sock
cli() { timeout 120 "$BIN/ungov-cli" --socket "$sock" "$@"; }
hard=$(ulimit -H -l)
# The unit asks for 64 MiB; without the limits.d file the hard limit caps it.
want=$((64 << 20))
[[ $hard != unlimited ]] && ((hard * 1024 < want)) && want=$((hard * 1024))
echo "memlock hard limit of this session: $hard KiB (group ungov raises it to 65536)"
vault() {
  printf '%s\n' "$PW" | cli vault create >/dev/null && ok "vault create" || bad "vault create"
  cli vault lock >/dev/null && ok "vault lock" || bad "vault lock"
  printf '%s\n' "$PW" | cli vault unlock >/dev/null && ok "vault unlock" || bad "vault unlock"
  local s
  s=$(cli status | tr -d ' \n') && echo "      status: $s" || bad "status.get"
  if ((want < 64 << 20)); then
    [[ $s == *"\"memlock_low\":$want"* ]] && ok "status.get reports the low limit" ||
      bad "status.get lacks memlock_low $want"
  else
    [[ $s != *'"memlock_low":'[0-9]* ]] && ok "status.get: memlock is enough" ||
      bad "status.get reports memlock_low at 64 MiB"
  fi
}

step "ungov-cored.service (Arti)"
user_copy ungov-cored
systemctl --user daemon-reload
systemctl --user start ungov-cored-test
if up ungov-cored-test "$sock"; then
  vault
  check_procs ungov-cored-test "$want"
  if [[ ${ARTI:-1} == 1 ]]; then
    t0=$(date +%s)
    for _ in $(seq 120); do
      s=$(cli status | tr -d ' \n')
      [[ $s == *'"state":"ready"'* ]] && break
      sleep 1
    done
    [[ $s == *'"state":"ready"'* ]] && ok "Arti bootstrapped in $(($(date +%s) - t0)) s" || bad "Arti: $s"
  fi
  inv=$(systemctl --user show -P InvocationID ungov-cored-test)
  journalctl --user "_SYSTEMD_INVOCATION_ID=$inv" --no-pager -o cat | grep -iE 'warn|error' | head -5 || true
else
  bad "ungov-cored-test did not start"
fi
systemctl --user stop ungov-cored-test 2>/dev/null || true
rm -rf "$HOME/.local/share/ungov-test" "$HOME/.config/ungov-test"

step "ungov-cored-hardened.service (stand-in SOCKS socket: no Tor)"
# A listener that accepts and closes stands in for tor; only the sandbox and the vault are checked.
fake=$T/socks/socks.sock
mkdir -p "$(dirname "$fake")"
python3 -I -c 'import socket, sys
s = socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.listen()
while True: s.accept()[0].close()' "$fake" &
socks_pid=$!
user_copy ungov-cored-hardened "$fake"
systemctl --user daemon-reload
systemctl --user start ungov-cored-hardened-test
if up ungov-cored-hardened-test "$sock"; then
  vault
  check_procs ungov-cored-hardened-test "$want"
  host=$(readlink /proc/self/ns/net)
  while read -r pid comm _; do
    [[ $(readlink "/proc/$pid/ns/net") != "$host" ]] || bad "$comm ($pid) is in the host's network namespace"
  done < <(procs ungov-cored-hardened-test)
  comms=$(procs ungov-cored-hardened-test | awk '{ print $2 }' | sort | tr '\n' ' ')
  [[ $comms == *bwrap* && $comms == *ungov-cored* ]] && ok "inside bubblewrap: $comms" ||
    bad "processes: $comms"
else
  bad "ungov-cored-hardened-test did not start"
fi
systemctl --user stop ungov-cored-hardened-test 2>/dev/null || true

step "result"
((fail == 0)) && echo "all checks passed" || echo "SOME CHECKS FAILED"
exit $fail
