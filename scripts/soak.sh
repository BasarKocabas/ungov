#!/usr/bin/env bash
# Phase 9 task 4: soak test over public Tor (owner, 2026-12-06). Usage: scripts/soak.sh [hours]
#
# A release ungov-relayd in a fresh directory, published as a temporary onion service by a tor
# run as this user (no root), and for HOURS (default 24):
#   - USERS synthetic users (default 1500) through that tor on CIRCUITS isolated circuits
#     (default 50), acting like people (most read, a few post) within about 3 GB of tor
#     traffic a day; and CONTROL users (default 450) on the relay's Unix socket at three times
#     the full rate, the volume that drives the relay's adaptive PoW (owner, 2026-12-06);
#   - four real ungov-cored daemons: a and b with embedded Arti, c and d hardened
#     (--tor-socks, sandboxed) through the same tor;
#   - a sampler (relayctl stats and /proc, each minute).
# Phases repeat every CYCLE seconds (default 6 h; a run shorter than that uses its own length):
# baseline, peak, hostile, quiet. Prints `ungov-soak report` at the end and exits non-zero on
# any FAIL. Needs tor, bwrap and a network connection. Everything stays under
# target/tmp/soak-<time>. Every step has a timeout.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

HOURS=${1:-24}
USERS=${USERS:-1500}
CONTROL=${CONTROL:-450}
CIRCUITS=${CIRCUITS:-50}
MINE_THREADS=${MINE_THREADS:-$(($(nproc) / 2 > 4 ? $(nproc) / 2 : 4))}
SECS=$(awk -v h="$HOURS" 'BEGIN { printf "%d", h * 3600 }')
CYCLE=${CYCLE:-$((SECS < 21600 ? SECS : 21600))}
WARMUP=$((CYCLE / 3 < 7200 ? CYCLE / 3 : 7200))
T=$PWD/target/tmp/soak-$(date +%Y%m%d-%H%M%S)
BIN=$PWD/target/release
SOAK=$PWD/target/soak/debug/ungov-soak

h() { printf '\n===== %s =====\n' "$*"; }
die() {
	echo "soak: $*"
	exit 2
}

h "preflight"
for tool in tor bwrap timeout awk; do command -v $tool >/dev/null || die "needs $tool"; done
[ -x /usr/bin/bwrap ] || die "the hardened daemons need /usr/bin/bwrap"
ulimit -n "$(ulimit -Hn)" 2>/dev/null
[ "$(ulimit -n)" -ge 8192 ] || die "open-file limit $(ulimit -n) is too low for $((USERS + CONTROL)) users"
echo "  $HOURS h, cycle ${CYCLE}s, $USERS tor users on $CIRCUITS circuits, $CONTROL control users"
echo "  commit $(git rev-parse --short HEAD)$(git diff --quiet || echo ' (dirty)')"
echo "  directory $T"

h "build"
timeout 3600 cargo build --release --locked -p ungov-relayd -p ungov-cored 2>&1 | tail -1
# The soak tool is dev-only (INV-11), so it is optimised through the profile, not --release.
CARGO_PROFILE_DEV_OPT_LEVEL=3 timeout 3600 cargo build --locked -p ungov-soak --features dev \
	--target-dir target/soak 2>&1 | tail -1
[ -x "$BIN/ungov-relayd" ] && [ -x "$BIN/ungov-cored" ] && [ -x "$SOAK" ] || die "build failed"

mkdir -p "$T" && chmod 700 "$T"
mkdir -m 700 -p "$T/tor/data" "$T/tor/socks" "$T/tor/control" "$T/tor/hs" "$T/relay" "$T/drive"
: >"$T/exits.log"
PIDS=()
cleanup() {
	for p in "${PIDS[@]}"; do kill -TERM "$p" 2>/dev/null; done
	sleep 5
	for p in "${PIDS[@]}"; do kill -KILL "$p" 2>/dev/null; done
}
trap cleanup EXIT

h "tor"
cat >"$T/tor/torrc" <<EOF
DataDirectory $T/tor/data
SocksPort unix:$T/tor/socks/socks.sock
ControlSocket unix:$T/tor/control/control.sock
CookieAuthentication 1
CookieAuthFile $T/tor/control/cookie
HiddenServiceDir $T/tor/hs
HiddenServicePort 80 unix:$T/relay/relay.sock
Log notice file $T/tor/tor.log
EOF
# An empty defaults file: the distribution's (Fedora: `User`, `%include /etc/torrc.d`) could add
# a TCP listener; this tor has Unix sockets only.
: >"$T/tor/defaults-torrc"
tor --defaults-torrc "$T/tor/defaults-torrc" -f "$T/tor/torrc" --RunAsDaemon 0 >/dev/null 2>&1 &
TOR_PID=$!
PIDS+=("$TOR_PID")
s=$SECONDS
until [ -s "$T/tor/hs/hostname" ] && grep -q "Bootstrapped 100%" "$T/tor/tor.log" 2>/dev/null; do
	kill -0 "$TOR_PID" 2>/dev/null || die "tor exited: $(tail -3 "$T/tor/tor.log")"
	((SECONDS - s < 600)) || die "tor did not bootstrap in 600 s"
	sleep 2
done
ONION=$(cat "$T/tor/hs/hostname")
echo "  bootstrapped after $((SECONDS - s)) s, relay at $ONION"

h "relay"
awk -v t="$T" -v onion="$ONION" '
  /^\[/ { sec = $1 }
  sec == "[listen]" && /^unix_socket/ { print "unix_socket = \"" t "/relay/relay.sock\""; next }
  sec == "[listen]" && /^admin_socket/ { print "admin_socket = \"" t "/relay/admin.sock\""; next }
  sec == "[storage]" && /^path/ { print "path = \"" t "/relay/relay.db\""; next }
  sec == "[info]" && /^# onion =/ { print "onion = \"" onion "\""; next }
  { print }' crates/ungov-relay/relay.example.toml >"$T/relay/relay.toml"
grep -q "^onion = \"$ONION\"" "$T/relay/relay.toml" || die "relay.toml: onion not set"
"$BIN/ungov-relayd" --config "$T/relay/relay.toml" >"$T/relay.log" 2>&1 &
RELAY_PID=$!
PIDS+=("$RELAY_PID")
s=$SECONDS
until [ -S "$T/relay/relay.sock" ] && [ -S "$T/relay/admin.sock" ]; do
	((SECONDS - s < 60)) || die "relay did not start: $(tail -3 "$T/relay.log")"
	sleep 1
done
timeout 120 "$SOAK" probe --onion "$ONION" --relay-socket "$T/relay/relay.sock" || die "relay probe failed"
# The onion service descriptor takes a while to be published and found.
s=$SECONDS
until timeout 180 "$SOAK" probe --onion "$ONION" --tor-socks "$T/tor/socks/socks.sock"; do
	((SECONDS - s < 900)) || die "the relay is not reachable through tor after 900 s"
	sleep 10
done
echo "  reachable through tor after $((SECONDS - s)) s"

h "sampler, daemons, load"
"$SOAK" sample --admin-socket "$T/relay/admin.sock" --relay-pid "$RELAY_PID" --tor-pid "$TOR_PID" \
	--tor-control "$T/tor/control/control.sock" --tor-cookie "$T/tor/control/cookie" \
	--dir "$T/drive" --out "$T/samples.csv" --hours "$HOURS" >"$T/sample.log" 2>&1 &
SAMPLE_PID=$!
PIDS+=("$SAMPLE_PID")
# Locked memory for the daemons' SQLCipher pages (guide 9 task 2), where the user manager allows it.
SCOPE=()
systemd-run --user --scope -p LimitMEMLOCK=64M true >/dev/null 2>&1 &&
	SCOPE=(systemd-run --user --scope --quiet -p LimitMEMLOCK=64M --)
"${SCOPE[@]}" "$SOAK" drive --cored "$BIN/ungov-cored" --dir "$T/drive" --onion "$ONION" \
	--tor-socks "$T/tor/socks/socks.sock" --hours "$HOURS" --cycle-secs "$CYCLE" >"$T/drive.log" 2>&1 &
DRIVE_PID=$!
PIDS+=("$DRIVE_PID")
"$SOAK" load --onion "$ONION" --tor-socks "$T/tor/socks/socks.sock" --relay-socket "$T/relay/relay.sock" \
	--users "$USERS" --control "$CONTROL" --circuits "$CIRCUITS" --mine-threads "$MINE_THREADS" \
	--hours "$HOURS" --cycle-secs "$CYCLE" --out "$T" >"$T/load.log" 2>&1 &
LOAD_PID=$!
PIDS+=("$LOAD_PID")
echo "  started; results in $T"

# Watch every process; one that ends early is recorded for the report.
declare -A WATCH=([relay]=$RELAY_PID [tor]=$TOR_PID [sample]=$SAMPLE_PID [drive]=$DRIVE_PID [load]=$LOAD_PID)
END=$((SECONDS + SECS))
while ((SECONDS < END)); do
	for name in "${!WATCH[@]}"; do
		if ! kill -0 "${WATCH[$name]}" 2>/dev/null; then
			echo "$((SECONDS)) $name exited early" | tee -a "$T/exits.log"
			unset "WATCH[$name]"
		fi
	done
	sleep 30
done

h "finishing"
# The load and the sampler stop on their own; the driver gives late items their full time.
for p in $LOAD_PID $SAMPLE_PID $DRIVE_PID; do
	s=$SECONDS
	while kill -0 "$p" 2>/dev/null && ((SECONDS - s < 900)); do sleep 5; done
done
kill -0 "$RELAY_PID" 2>/dev/null || echo "relay gone before the end" >>"$T/exits.log"
kill -TERM "$RELAY_PID" "$TOR_PID" 2>/dev/null
sleep 5

h "report"
"$SOAK" report --dir "$T" --cycle-secs "$CYCLE" --warmup-secs "$WARMUP"
