#!/usr/bin/env bash
# Set up this machine for ungov-cored's hardened mode (phase 9 task 2) and report the result:
# group ungov (memlock and the SOCKS socket), the limits.d file, a client-only tor instance
# (tor@ungov-client) with its SOCKS socket in /run/ungov-tor, tmpfiles entry, drop-in and SELinux
# module, and the user units. Run as your normal user from the repository root; it calls sudo
# for the privileged steps and adds you to group ungov (log in again afterwards). Undo:
# docs/OPERATOR.md, "Client units", "Remove".
set -euo pipefail
cd "$(dirname "$0")/.."

step() { printf '\n== %s\n' "$*"; }
me=$(id -un)

step "build"
cargo build --release --locked -p ungov-cored -p ungov-cli 2>&1 | tail -1

step "install"
sudo install -m 0755 target/release/ungov-cored target/release/ungov-cli /usr/local/bin/
sudo install -D -m 0644 deploy/sysusers.d/ungov.conf /usr/lib/sysusers.d/ungov.conf
sudo install -D -m 0644 deploy/limits.d/ungov.conf /etc/security/limits.d/10-ungov.conf
sudo install -D -m 0644 deploy/tmpfiles.d/ungov-tor.conf /usr/lib/tmpfiles.d/ungov-tor.conf
sudo install -D -m 0644 deploy/tor/ungov-client.torrc /etc/tor/ungov-client.torrc
sudo install -D -m 0644 "deploy/systemd/tor@ungov-client.service.d/ungov-socks.conf" \
  "/etc/systemd/system/tor@ungov-client.service.d/ungov-socks.conf"
# An earlier draft put the SOCKS port into the system tor, next to the onion services.
for old in /etc/tor/torrc.d/ungov-socks.conf /etc/systemd/system/tor.service.d/ungov-socks.conf; do
  if sudo test -e "$old"; then
    sudo rm "$old"
    restart_system_tor=1
  fi
done
sudo install -D -m 0644 -t /usr/local/lib/systemd/user \
  deploy/systemd/user/ungov-cored.service deploy/systemd/user/ungov-cored-hardened.service
rpm -q bubblewrap >/dev/null || sudo dnf install -y bubblewrap
rpm -q selinux-policy-devel >/dev/null || sudo dnf install -y selinux-policy-devel
tmp=$(mktemp -d)
cp deploy/selinux/ungov_tor.te deploy/selinux/ungov_tor.fc "$tmp/"
make -s -C "$tmp" -f /usr/share/selinux/devel/Makefile ungov_tor.pp >"$tmp/make.log" 2>&1 || true
[[ -f $tmp/ungov_tor.pp ]] || {
  cat "$tmp/make.log"
  echo "the SELinux module did not build"
  exit 1
}
sudo semodule -i "$tmp/ungov_tor.pp"
rm -r "$tmp"
sudo systemd-sysusers /usr/lib/sysusers.d/ungov.conf
sudo systemd-tmpfiles --create /usr/lib/tmpfiles.d/ungov-tor.conf
sudo restorecon -R /run/ungov-tor /var/lib/ungov-tor
# An earlier draft ran the instance as toranon with its data under /var/lib/tor.
sudo rm -rf /var/lib/tor/ungov-client
sudo restorecon /usr/local/bin/ungov-cored /usr/local/bin/ungov-cli
id -nG "$me" | grep -qw ungov || sudo usermod -aG ungov "$me"
sudo systemctl daemon-reload

step "start tor@ungov-client"
since=$(date '+%Y-%m-%d %H:%M:%S')
if [[ -n ${restart_system_tor:-} ]]; then
  sudo systemctl restart tor
  echo "removed the SOCKS port from the system tor"
fi
sudo grep -rl '^[[:space:]]*HiddenServiceDir' /etc/tor/ungov-client.torrc &&
  { echo "refusing: the client instance must not host onion services"; exit 1; }
sudo tor --verify-config --defaults-torrc /usr/share/tor/defaults-torrc \
  -f /etc/tor/ungov-client.torrc | tail -1
sudo systemctl enable tor@ungov-client
sudo systemctl restart tor@ungov-client
for _ in $(seq 30); do sudo test -S /run/ungov-tor/socks.sock && break; sleep 1; done

step "socket"
sudo stat -c '%A %U:%G %C %n' /run/ungov-tor /run/ungov-tor/socks.sock || echo "no socket"
sudo ls -A /run/ungov-tor
sudo journalctl -u tor@ungov-client --since "$since" --no-pager -o cat | grep -iE 'socks|unix|permission|warn|err' | head -20

step "SELinux denials since the restart"
sudo ausearch -m avc,user_avc -ts "${since#* }" 2>/dev/null | grep -E 'avc:' | head -20 || echo "none"

step "group and limits"
getent group ungov
echo "in group ungov now: $(id -nG | grep -qw ungov && echo yes || echo 'no: log in again')"
echo "memlock of this session (KiB): soft $(ulimit -S -l), hard $(ulimit -H -l)"

step "relay and blob units (if installed)"
for u in ungov-relayd ungov-blobd; do
  systemctl cat "$u" >/dev/null 2>&1 || continue
  echo "$u: $(systemctl is-active "$u"); $(systemd-analyze security --no-pager "$u" | tail -1)"
done
