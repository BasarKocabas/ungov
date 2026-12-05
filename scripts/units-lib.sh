# Shared by scripts/units-check.sh and scripts/tor-hardened.sh (phase 9 task 2). Expects BIN
# (the built binaries), U (~/.config/systemd/user) and a bad() that records a failure.
# shellcheck shell=bash

# A test copy of a user unit: directories under ungov-test/ungov, the built daemon, no Conflicts=.
user_copy() {
  local args="--data-dir %h/.local/share/ungov-test/ungov --socket %t/ungov-test/ungov/core.sock"
  args+=" --config %E/ungov-test/ungov/config.toml"
  mkdir -p "$U"
  sed -e '/^Conflicts=/d' \
    -e 's#%h/.local/share/ungov#%h/.local/share/ungov-test/ungov#g' \
    -e 's#^ConfigurationDirectory=ungov$#ConfigurationDirectory=ungov-test/ungov#' \
    -e 's#^RuntimeDirectory=ungov$#RuntimeDirectory=ungov-test/ungov#' \
    -e "s#^ExecStart=/usr/local/bin/ungov-cored#ExecStart=$BIN/ungov-cored $args#" \
    -e "s#/run/ungov-tor/socks.sock#${2:-/run/ungov-tor/socks.sock}#" \
    "deploy/systemd/user/$1.service" >"$U/$1-test.service"
}

# Every process of a unit: pid, then NoNewPrivs, CapEff, Seccomp and the memlock soft limit.
procs() {
  local cg
  cg=$(systemctl --user show -P ControlGroup "$1")
  while read -r pid; do
    [[ -r /proc/$pid/status ]] || continue
    printf '%s %s %s %s %s %s\n' "$pid" "$(cat /proc/"$pid"/comm)" \
      "$(awk '/^NoNewPrivs:/ { print $2 }' /proc/"$pid"/status)" \
      "$(awk '/^CapEff:/ { print $2 }' /proc/"$pid"/status)" \
      "$(awk '/^Seccomp:/ { print $2 }' /proc/"$pid"/status)" \
      "$(awk '/^Max locked memory/ { print $4 }' /proc/"$pid"/limits)"
  done < <(find "/sys/fs/cgroup$cg" -name cgroup.procs -exec cat {} +)
}
# Check every process of a unit: NoNewPrivs 1, no capabilities, a seccomp filter, and the memlock
# limit $2 (bytes).
check_procs() {
  local n=0
  while read -r pid comm nnp cap sec lim; do
    n=$((n + 1))
    [[ $nnp == 1 ]] || bad "$1 $comm ($pid): NoNewPrivs $nnp"
    [[ $cap == 0000000000000000 ]] || bad "$1 $comm ($pid): CapEff $cap"
    [[ $sec == 2 ]] || bad "$1 $comm ($pid): Seccomp $sec"
    [[ -z ${2:-} || $lim == "$2" ]] || bad "$1 $comm ($pid): memlock $lim, want $2"
    echo "      $comm: NoNewPrivs $nnp, CapEff $cap, Seccomp $sec, memlock $lim"
  done < <(procs "$1")
  ((n > 0)) || bad "$1: no processes"
}
