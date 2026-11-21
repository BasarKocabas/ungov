#!/usr/bin/env bash
# Phase 2 acceptance, run by hand (uses sudo for tcpdump and the services):
#   the dev CLI posts a note through the local relay's onion address and reads it back, while
#   tcpdump watches for DNS (ports 53/853; guide 14.3 item 2).
# CUT=1 also turns networking off for 30 s while the post is running, to show the retries.
# ONION=<56 chars>.onion targets another relay instead of the one installed by deploy/check-local.sh.
set -euo pipefail
cd "$(dirname "$0")/.."

step() { printf '\n== %s\n' "$*"; }
now() { date +%s.%N; }
since() { echo "$(now) - $1" | bc | xargs printf '%.2fs'; }

cargo build --locked -p ungov-cli --features dev
cli=target/debug/ungov-cli
dir=target/tmp/tor-session
mkdir -p "$dir"
sudo -v # ask for the password now, not hidden inside a background job

if [ -z "${ONION:-}" ]; then
  sudo systemctl start ungov-relayd tor
  for _ in $(seq 30); do sudo test -s /var/lib/tor/ungov_relay/hostname && break; sleep 1; done
  ONION=$(sudo cat /var/lib/tor/ungov_relay/hostname)
fi
relay="ws://$ONION"
echo "relay: $relay"

cap=$(mktemp -d)
pcap=$cap/dns.pcap
cleanup() {
  [ ! -s "$cap/pid" ] || sudo kill "$(cat "$cap/pid")" 2>/dev/null || true
  [ "${CUT:-0}" != 1 ] || nmcli networking on || true
  sudo rm -rf "$cap" # the capture holds every DNS query this machine made
  rm -f "$dir/key"   # throwaway identity of this run
}
trap cleanup EXIT

# A name already cached by systemd-resolved would be answered without any packet.
sudo resolvectl flush-caches
sudo sh -c "echo \$\$ > '$cap/pid'; exec tcpdump -i any -nn -U -Z root -w '$pcap' 'port 53 or port 853'" 2>/dev/null &
for _ in $(seq 50); do [ -s "$cap/pid" ] && sudo test -e "$pcap" && break; sleep 0.1; done
sudo test -e "$pcap" || { echo "tcpdump did not start"; exit 1; }

"$cli" dev keygen --out "$dir/key" >/dev/null
nonce="tor session $(od -An -N8 -tx8 /dev/urandom | tr -d ' ')"

step "post"
t=$(now)
if [ "${CUT:-0}" = 1 ]; then
  nmcli networking off
  for _ in $(seq 20); do [ "$(nmcli networking connectivity)" = none ] && break; sleep 0.5; done
  echo "network: $(nmcli networking) / connectivity $(nmcli networking connectivity)"
  (sleep 30; nmcli networking on) &
  restore=$!
fi
"$cli" dev post --key "$dir/key" --relay "$relay" --tor-dir "$dir/arti" "$nonce" # default PoW 16, the relay minimum
echo "post: $(since "$t")"
[ -z "${restore:-}" ] || wait "$restore" # not a bare wait: tcpdump runs in the background too

step "read back"
t=$(now)
events=$("$cli" dev query --relay "$relay" --tor-dir "$dir/arti" '{"kinds":[1],"limit":50}')
if grep -qF "$nonce" <<<"$events"; then
  echo "read back: ok ($(since "$t"))"
else
  echo "read back: FAIL, note not found"; status=1
fi

step "DNS packets (ports 53, 853) during the session"
sudo kill "$(cat "$cap/pid")"; sleep 1
n=$(sudo tcpdump -nn -r "$pcap" 2>/dev/null | tee /dev/stderr | wc -l)
echo "packets: $n (other programs on this machine are captured too; check any listed above)"
exit "${status:-0}"
