#!/usr/bin/env bash
# Install the relay on this machine behind the system tor and report the result
# (phase 2 task 3 live check). Run as your normal user from the repository root;
# it calls sudo for the privileged steps. Undo: see docs/OPERATOR.md, "Remove".
# Re-run it after every update: it reinstalls the current relay and keeps relay.toml.
set -euo pipefail
cd "$(dirname "$0")/.."

step() { printf '\n== %s\n' "$*"; }

step "build"
cargo build --release --locked -p ungov-relayd

step "install"
sudo install -m 0755 target/release/ungov-relayd target/release/relayctl /usr/local/bin/
sudo install -D -m 0644 deploy/sysusers.d/ungov-relay.conf /usr/lib/sysusers.d/ungov-relay.conf
sudo install -D -m 0644 deploy/tmpfiles.d/ungov-relay.conf /usr/lib/tmpfiles.d/ungov-relay.conf
sudo install -D -m 0644 deploy/systemd/ungov-relayd.service /etc/systemd/system/ungov-relayd.service
sudo install -D -m 0644 deploy/tor/ungov-relay.conf /etc/tor/torrc.d/ungov-relay.conf
if ! sudo test -e /etc/ungov-relay/relay.toml; then
  sudo install -D -m 0644 crates/ungov-relay/relay.example.toml /etc/ungov-relay/relay.toml
fi
# The admin socket moved out of the tor-reachable directory (2026-11-20).
sudo sed -i 's#/run/ungov-relay/admin.sock#/run/ungov-relay-admin/admin.sock#' /etc/ungov-relay/relay.toml
rpm -q selinux-policy-devel >/dev/null || sudo dnf install -y selinux-policy-devel
tmp=$(mktemp -d)
cp deploy/selinux/ungov_relay.te deploy/selinux/ungov_relay.fc "$tmp/"
make -s -C "$tmp" -f /usr/share/selinux/devel/Makefile ungov_relay.pp
sudo semodule -i "$tmp/ungov_relay.pp"
rm -r "$tmp"
sudo systemd-sysusers /usr/lib/sysusers.d/ungov-relay.conf
sudo systemd-tmpfiles --create /usr/lib/tmpfiles.d/ungov-relay.conf
sudo restorecon -v /usr/local/bin/ungov-relayd
sudo restorecon -R /run/ungov-relay /run/ungov-relay-admin
sudo systemctl daemon-reload

step "start"
sudo systemctl restart ungov-relayd
sudo tor --verify-config --defaults-torrc /usr/share/tor/defaults-torrc -f /etc/tor/torrc | tail -1
sudo systemctl restart tor
for _ in $(seq 30); do sudo test -s /var/lib/tor/ungov_relay/hostname && break; sleep 1; done

step "relay address (NIP-42 needs it)"
onion=$(sudo cat /var/lib/tor/ungov_relay/hostname 2>/dev/null || true)
cfg=/etc/ungov-relay/relay.toml
key='^[[:space:]]*onion[[:space:]]*='
if [[ -z $onion ]]; then
  echo "no onion hostname yet: run this again once tor has published the service"
elif [[ ! $onion =~ ^[a-z2-7]{56}\.onion$ ]]; then
  echo "unexpected content in /var/lib/tor/ungov_relay/hostname; set onion in $cfg by hand"
else
  want="onion = \"$onion\""
  if ! sudo grep -qx "$want" "$cfg"; then
    if sudo grep -q "$key" "$cfg"; then
      sudo sed -i "s#$key.*#$want#" "$cfg"
    elif sudo grep -q '^\[info\]' "$cfg"; then
      sudo sed -i "/^\[info\]/a $want" "$cfg"
    else
      printf '\n[info]\n%s\n' "$want" | sudo tee -a "$cfg" >/dev/null
    fi
    sudo systemctl restart ungov-relayd
  fi
  sudo grep -qx "$want" "$cfg" && echo "$want" || echo "could not set onion in $cfg: set it by hand"
fi

step "settings missing from the installed relay.toml"
# relay.toml is kept across updates, so settings added to the example later are not in it
# (a stale [pow.kind] without 445 = 0 refused every group message, 2026-11-29).
keys() { awk '/^[[:space:]]*\[/ { gsub(/[][[:space:]]/, ""); sub(/#.*/, ""); sec = $0; next }
  /^[[:space:]]*[A-Za-z0-9_]+[[:space:]]*=/ { k = $0; sub(/[[:space:]]*=.*/, "", k); gsub(/[[:space:]]/, "", k); print sec "." k }' | sort -u; }
missing=$(comm -23 <(keys < crates/ungov-relay/relay.example.toml) <(sudo cat "$cfg" | keys))
if [[ -n $missing ]]; then
  echo "WARNING: $cfg lacks these settings of relay.example.toml (defaults apply; compare and add them):"
  sed 's/^/  /' <<<"$missing"
else
  echo "none"
fi

step "size limits below relay.example.toml"
# Raised for group welcomes (2 MiB, 2026-11-30); an older relay.toml keeps the old values.
vals() { awk '/^[[:space:]]*\[/ { gsub(/[][[:space:]]/, ""); sub(/#.*/, ""); sec = $0; next }
  /^[[:space:]]*[A-Za-z0-9_]+[[:space:]]*=/ { k = $0; sub(/[[:space:]]*=.*/, "", k); gsub(/[[:space:]]/, "", k);
    v = $0; sub(/^[^=]*=[[:space:]]*/, "", v); sub(/[[:space:]]*#.*/, "", v); print sec "." k " " v }'; }
low=$(join <(vals < crates/ungov-relay/relay.example.toml | sort) <(sudo cat "$cfg" | vals | sort) |
  awk '$1 ~ /bytes$/ && $3 + 0 < $2 + 0 { print "  " $1 " = " $3 " (example: " $2 ")" }')
if [[ -n $low ]]; then
  echo "WARNING: $cfg has smaller limits than relay.example.toml (large group welcomes will be refused):"
  echo "$low"
else
  echo "none"
fi

step "allowed_kinds missing from the installed relay.toml"
kinds() { awk '/^[[:space:]]*allowed_kinds[[:space:]]*=/ { f = 1 } f { print; if (/\]/) exit }' | grep -oE '[0-9]+' | sort -u; }
missing_kinds=$(comm -23 <(kinds < crates/ungov-relay/relay.example.toml) <(sudo cat "$cfg" | kinds) | sort -n)
if [[ -n $missing_kinds ]]; then
  echo "WARNING: $cfg lacks these allowed_kinds of relay.example.toml (Phase 8 media needs 20, 10063):"
  echo "  $(tr '\n' ' ' <<<"$missing_kinds")"
else
  echo "none"
fi

step "report"
systemctl is-active ungov-relayd tor || true
sudo ls -laZ /run/ungov-relay /run/ungov-relay-admin
ps -eZ | grep ungov-relayd || true
echo "onion: $(sudo cat /var/lib/tor/ungov_relay/hostname 2>/dev/null || echo MISSING)"
step "tor log (last 20)"
sudo journalctl -u tor -n 20 --no-pager -o cat || true
step "relay log (last 10)"
sudo journalctl -u ungov-relayd -n 10 --no-pager -o cat || true
step "SELinux denials (last 10 min)"
sudo ausearch -m avc -ts recent 2>&1 | tail -20 || true
