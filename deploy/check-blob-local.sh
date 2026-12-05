#!/usr/bin/env bash
# Install the Blossom blob server on this machine behind the system tor and report the result.
# Run as your normal user from the repository root; it calls sudo for the privileged steps.
# Re-run it after every update: it reinstalls the current blob server and keeps blob.toml.
set -euo pipefail
cd "$(dirname "$0")/.."

step() { printf '\n== %s\n' "$*"; }

step "build"
cargo build --release --locked -p ungov-blobd

step "install"
sudo install -m 0755 target/release/ungov-blobd target/release/blobctl /usr/local/bin/
sudo install -D -m 0644 deploy/sysusers.d/ungov-blob.conf /usr/lib/sysusers.d/ungov-blob.conf
sudo install -D -m 0644 deploy/tmpfiles.d/ungov-blob.conf /usr/lib/tmpfiles.d/ungov-blob.conf
sudo install -D -m 0644 deploy/systemd/ungov-blobd.service /etc/systemd/system/ungov-blobd.service
sudo install -D -m 0644 deploy/tor/ungov-blob.conf /etc/tor/torrc.d/ungov-blob.conf
if ! sudo test -e /etc/ungov-blob/blob.toml; then
  sudo install -D -m 0644 crates/ungov-blob/blob.example.toml /etc/ungov-blob/blob.toml
fi
rpm -q selinux-policy-devel >/dev/null || sudo dnf install -y selinux-policy-devel
tmp=$(mktemp -d)
cp deploy/selinux/ungov_blob.te deploy/selinux/ungov_blob.fc "$tmp/"
make -s -C "$tmp" -f /usr/share/selinux/devel/Makefile ungov_blob.pp
sudo semodule -i "$tmp/ungov_blob.pp"
rm -r "$tmp"
sudo systemd-sysusers /usr/lib/sysusers.d/ungov-blob.conf
sudo systemd-tmpfiles --create /usr/lib/tmpfiles.d/ungov-blob.conf
sudo restorecon -v /usr/local/bin/ungov-blobd
sudo restorecon -R /run/ungov-blob /run/ungov-blob-admin
sudo systemctl daemon-reload

step "tor onion address"
sudo tor --verify-config --defaults-torrc /usr/share/tor/defaults-torrc -f /etc/tor/torrc | tail -1
sudo systemctl restart tor
for _ in $(seq 30); do sudo test -s /var/lib/tor/ungov_blob/hostname && break; sleep 1; done

onion=$(sudo cat /var/lib/tor/ungov_blob/hostname 2>/dev/null || true)
cfg=/etc/ungov-blob/blob.toml
key='^[[:space:]]*onion[[:space:]]*='
if [[ -z $onion ]]; then
  echo "no onion hostname yet: run this again once tor has published the service"
  exit 1
elif [[ ! $onion =~ ^[a-z2-7]{56}\.onion$ ]]; then
  echo "unexpected content in /var/lib/tor/ungov_blob/hostname; set onion in $cfg by hand"
  exit 1
else
  want="onion = \"$onion\""
  if ! sudo grep -qx "$want" "$cfg"; then
    if sudo grep -q "$key" "$cfg"; then
      sudo sed -i "s#$key.*#$want#" "$cfg"
    elif sudo grep -q '^\[server\]' "$cfg"; then
      sudo sed -i "/^\[server\]/a $want" "$cfg"
    else
      printf '\n[server]\n%s\n' "$want" | sudo tee -a "$cfg" >/dev/null
    fi
  fi
  echo "$want"
fi

step "start"
sudo systemctl restart ungov-blobd
# Type=simple: the unit is active before the server has bound its sockets.
for _ in $(seq 50); do sudo test -S /run/ungov-blob/blob.sock && break; sleep 0.2; done

step "report"
systemctl is-active ungov-blobd tor || true
sudo ls -laZ /run/ungov-blob /run/ungov-blob-admin
ps -eZ | grep ungov-blobd || true
echo "onion: $onion"
sudo -u ungov-blob /usr/local/bin/blobctl stats || true
step "blob log (last 10)"
sudo journalctl -u ungov-blobd -n 10 --no-pager -o cat || true
step "SELinux denials (last 10 min)"
sudo ausearch -m avc -ts recent 2>&1 | tail -20 || true
