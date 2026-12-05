# Running an ungov relay

A relay is `ungov-relayd` behind the system `tor` daemon on Fedora. tor publishes the onion
service and forwards each stream to the relay's Unix socket; the relay has no network access
of its own (guide 8.4, 9). `deploy/check-local.sh` does steps 1–4 on one machine.

## 1. Build and install

```sh
sudo dnf install -y tor gcc-c++ openssl-devel selinux-policy-devel
cargo build --release --locked -p ungov-relayd
sudo install -m 0755 target/release/ungov-relayd target/release/relayctl /usr/local/bin/
sudo install -D -m 0644 deploy/sysusers.d/ungov-relay.conf  /usr/lib/sysusers.d/ungov-relay.conf
sudo install -D -m 0644 deploy/tmpfiles.d/ungov-relay.conf  /usr/lib/tmpfiles.d/ungov-relay.conf
sudo install -D -m 0644 deploy/systemd/ungov-relayd.service /etc/systemd/system/ungov-relayd.service
sudo install -D -m 0644 deploy/tor/ungov-relay.conf         /etc/tor/torrc.d/ungov-relay.conf
sudo install -D -m 0644 crates/ungov-relay/relay.example.toml /etc/ungov-relay/relay.toml
tmp=$(mktemp -d) && cp deploy/selinux/ungov_relay.{te,fc} "$tmp/"     # SELinux, see below
make -C "$tmp" -f /usr/share/selinux/devel/Makefile ungov_relay.pp && sudo semodule -i "$tmp/ungov_relay.pp"
sudo restorecon -v /usr/local/bin/ungov-relayd
sudo systemd-sysusers /usr/lib/sysusers.d/ungov-relay.conf
sudo systemd-tmpfiles --create /usr/lib/tmpfiles.d/ungov-relay.conf
sudo restorecon -R /run/ungov-relay /run/ungov-relay-admin
sudo systemctl daemon-reload
```

What this sets up:

| Path | Owner, mode | Purpose |
|---|---|---|
| `/run/ungov-relay/` | `ungov-relay:toranon`, 2750 (setgid) | Only the relay and tor can enter it. Setgid makes the socket's group `toranon` without the relay joining that group. |
| `/run/ungov-relay/relay.sock` | `ungov-relay:toranon`, 0660 | Public socket; tor forwards onion streams here. |
| `/run/ungov-relay-admin/` | `ungov-relay`, 0700 | Kept apart from the public socket so tor can never reach it. |
| `/run/ungov-relay-admin/admin.sock` | 0600 | Operator socket for `relayctl`. |
| `/var/lib/ungov-relay/` | `ungov-relay`, 0700 | Database. |
| `/var/lib/tor/ungov_relay/` | `toranon`, 0700 | Onion service keys and `hostname`. **Back this up, encrypted and offline**: losing it changes the address, and anyone holding `hs_ed25519_secret_key` can impersonate the relay. Restore it as `toranon`, mode 0700. |

## 2. Configure

Edit `/etc/ungov-relay/relay.toml` (every option is in that file, with defaults from the guide,
section 9.6). Keep `[listen]` and `[storage]` as installed; the unit and tmpfiles entry match them.
Most settings can also be changed at runtime with `relayctl set` (not saved to the file).

## 3. Start

```sh
sudo systemctl enable --now ungov-relayd
sudo systemctl enable tor && sudo systemctl restart tor
sudo cat /var/lib/tor/ungov_relay/hostname     # the relay URL is ws://<this>
```

Then put that address into `/etc/ungov-relay/relay.toml` under `[info]` as
`onion = "<address>"` and `sudo systemctl restart ungov-relayd`. Without it the relay refuses
every NIP-42 login, so nobody can read their direct messages there; it says so in its log at
start (`journalctl -u ungov-relayd`), and clients show "Inbox: login refused" on Relays.
`deploy/check-local.sh` does this step.

## 4. Check

```sh
systemctl is-active ungov-relayd tor
sudo journalctl -u ungov-relayd -n 10 --no-pager  # no "info.onion is unset" warning
sudo journalctl -u tor -n 30 --no-pager        # look for errors about the onion service
sudo ausearch -m avc -ts recent                # SELinux denials, see below
```

From any machine with tor, the relay answers HTTP on the onion address; a NIP-11 request
(`Accept: application/nostr+json`) returns the relay information document.

### After an update

Run `deploy/check-local.sh` again (or steps 1 and 3 by hand): it rebuilds and reinstalls the
relay and keeps `relay.toml`, which is only created when missing. An old binary keeps running
otherwise, without the features newer clients expect (phase 5 found a phase 2 relay that had
no NIP-42 at all).

## 5. Operate

`relayctl` talks to the admin socket (`/run/ungov-relay-admin/admin.sock`), so run it as the relay user:

```sh
sudo -u ungov-relay relayctl stats
sudo -u ungov-relay relayctl ban-key <npub or hex> --note "spam"
sudo -u ungov-relay relayctl delete-event <id>
sudo -u ungov-relay relayctl set limits.max_limit 300
sudo -u ungov-relay relayctl export > backup.jsonl      # backup of all events
sudo -u ungov-relay relayctl import - < backup.jsonl    # restore (signatures are re-checked)
```

Upgrade: build, install the new binaries, `sudo systemctl restart ungov-relayd`. Logs go to
the journal (`journalctl -u ungov-relayd`).

## Never

- Never enable a single-hop or non-anonymous onion-service mode
  (`HiddenServiceSingleHopMode`, `HiddenServiceNonAnonymousMode`).
- Never give the relay a TCP listener or network access. Release builds have none; `--dev-listen`
  exists only in development builds (INV-11).
- On a tor daemon that clients use through `SocksTransport`, never set `NoIsolateSOCKSAuth`:
  it silently removes the per-identity circuit isolation, and the client cannot detect it.

## SELinux

Fedora runs tor confined (`tor_t`). By default it may not write the relay's socket file or
connect to the relay process, so onion streams fail with "network failure at exit" on the client.
The local module `deploy/selinux/ungov_relay.te` (built with `selinux-policy-devel`) gives the
relay its own domain (`ungov_relayd_t`, still unconfined inside until phase 9) and
`/run/ungov-relay` its own type, and lets tor search that directory, write that socket and
connect to that process, nothing more. The admin socket's directory keeps the default label, so
tor cannot reach it. Check with `ls -Z /run/ungov-relay` and `ps -eZ | grep ungov-relayd`.

## Remove

```sh
sudo systemctl disable --now ungov-relayd
sudo rm /etc/tor/torrc.d/ungov-relay.conf && sudo systemctl restart tor
sudo rm -rf /run/ungov-relay /run/ungov-relay-admin          # before the module that labels them
sudo semodule -r ungov_relay
sudo rm /etc/systemd/system/ungov-relayd.service /usr/lib/tmpfiles.d/ungov-relay.conf \
        /usr/lib/sysusers.d/ungov-relay.conf /usr/local/bin/ungov-relayd /usr/local/bin/relayctl
sudo systemctl daemon-reload
# Kept until you delete them: /var/lib/ungov-relay (data), /var/lib/tor/ungov_relay (onion key),
# /etc/ungov-relay (config), and the ungov-relay user (sudo userdel ungov-relay).
```

> **Upgrading from Phase 7:** add kinds `20` (picture posts) and `10063` (Blossom server lists)
> to `[policy].allowed_kinds` in `/etc/ungov-relay/relay.toml` so media events are accepted.

---

# Running an ungov Blossom blob server (`ungov-blobd`)

The blob server (`ungov-blobd` + `blobctl`) mirrors the relay's deployment model: a dedicated
unprivileged user (`ungov-blob`), Unix sockets only (`PrivateNetwork=yes`,
`RestrictAddressFamilies=AF_UNIX`), its own SELinux domain (`ungov_blobd_t`), and its own v3 onion
service behind the system `tor` daemon.

### Quick install on Fedora 44

```sh
./deploy/check-blob-local.sh
```

The script builds release `ungov-blobd` and `blobctl`, installs `deploy/tor/ungov-blob.conf`,
`deploy/systemd/ungov-blobd.service`, `deploy/sysusers.d/ungov-blob.conf`,
`deploy/tmpfiles.d/ungov-blob.conf`, and `deploy/selinux/ungov_blob.{te,fc}`, writes tor's
generated `.onion` hostname into `/etc/ungov-blob/blob.toml` (`[server].onion`), starts
`ungov-blobd`, and checks `blobctl stats` and SELinux denials.

### Operate (`blobctl`)

```sh
sudo -u ungov-blob blobctl stats
sudo -u ungov-blob blobctl ban-key <pubkey-or-npub> --reason "spam"
sudo -u ungov-blob blobctl unban-key <pubkey-or-npub>
sudo -u ungov-blob blobctl ban-hash <64-char-sha256> --reason "illegal"
sudo -u ungov-blob blobctl unban-hash <64-char-sha256>
sudo -u ungov-blob blobctl delete-blob <64-char-sha256>
sudo -u ungov-blob blobctl set pow.upload_min_bits 18
```

### Remove

```sh
sudo systemctl disable --now ungov-blobd
sudo rm /etc/tor/torrc.d/ungov-blob.conf && sudo systemctl restart tor
sudo rm -rf /run/ungov-blob /run/ungov-blob-admin
sudo semodule -r ungov_blob
sudo rm /etc/systemd/system/ungov-blobd.service /usr/lib/tmpfiles.d/ungov-blob.conf \
        /usr/lib/sysusers.d/ungov-blob.conf /usr/local/bin/ungov-blobd /usr/local/bin/blobctl
sudo systemctl daemon-reload
# Kept until you delete them: /var/lib/ungov-blob (data), /var/lib/tor/ungov_blob (onion key),
# /etc/ungov-blob (config), and the ungov-blob user (sudo userdel ungov-blob).
```

---

# Hardened client mode (`ungov-cored --tor-socks`)

`ungov-cored --tor-socks <path>` reaches Tor only through a tor daemon's SOCKS socket and runs
in the same sandbox as `ungov-app` (bubblewrap and a seccomp filter: no network at all). Needs the
`bubblewrap` package. What the daemon checks before it starts:

- The socket is a `SocksPort unix:<path>` in a directory of its own: any other socket there
  (for example tor's `ControlSocket`) is refused. Recommended flags: `OnionTrafficOnly`
  (refuses clearnet and DNS requests) and `ExtendedErrors`.
- Never `NoIsolateSOCKSAuth` (see "Never" above).
- No `bridges` or `transports` in `config.toml`: with the system tor they belong in torrc.

`ungov-cored --tor-socks <path> --sandbox-self-test` prints each sandbox check and exits.

### Set up on Fedora 44

`deploy/check-hardened-local.sh` (as your normal user; it calls sudo) builds and installs
`ungov-cored` and `ungov-cli` to `/usr/local/bin`, and installs:

| File | Installed as | What it does |
|---|---|---|
| `deploy/sysusers.d/ungov.conf` | `/usr/lib/sysusers.d/ungov.conf` | Group `ungov` (its members get the 64 MiB memlock limit and the SOCKS socket; the script adds you to it) and user `ungov-tor`, which the tor instance runs as. |
| `deploy/limits.d/ungov.conf` | `/etc/security/limits.d/10-ungov.conf` | Locked memory 64 MiB (soft and hard) for group `ungov`. An early name, so a later file that grants more (such as `25-pw-rlimits.conf` for `@pipewire`) still wins. |
| `deploy/tmpfiles.d/ungov-tor.conf` | `/usr/lib/tmpfiles.d/ungov-tor.conf` | `/run/ungov-tor` (`ungov-tor:ungov`, mode `0750`) and `/var/lib/ungov-tor` (`0700`). |
| `deploy/tor/ungov-client.torrc` | `/etc/tor/ungov-client.torrc` | A client-only tor instance, `tor@ungov-client`, running as its own user `ungov-tor` (primary group `ungov`) with its own data directory `/var/lib/ungov-tor` and one port: `SocksPort unix:/run/ungov-tor/socks.sock GroupWritable OnionTrafficOnly ExtendedErrors`. |
| `deploy/systemd/tor@ungov-client.service.d/ungov-socks.conf` | `/etc/systemd/system/tor@ungov-client.service.d/` | Lets the instance write `/run/ungov-tor` (Fedora's unit makes `/run` read-only). |
| `deploy/selinux/ungov_tor.{te,fc}` | module `ungov_tor` | `/run/ungov-tor` gets type `ungov_tor_sock_t`, where tor may make its socket; `/var/lib/ungov-tor` gets tor's `tor_var_lib_t`. |
| `deploy/systemd/user/*.service` | `/usr/local/lib/systemd/user/` | The client units (below). |

The client gets a tor of its own, never the one that serves onion services (the relay or the
blob server on the same machine): one process would give your identity the same guards and
uptime as those services, and a guard-discovery attack on a service would find your guards too.
The system tor is left as it is. Then **log in again** so that group `ungov` applies, and start
the daemon:

```sh
systemctl --user enable --now ungov-cored-hardened
```

## Client units

Two systemd user units; they conflict, so only one runs at a time. Both set `LimitCORE=0`,
`LimitMEMLOCK=64M` (capped by your hard limit: join group `ungov`), `NoNewPrivileges`, a
system-call filter and the address families they need. Logs: `journalctl --user -u <unit>`.

- `ungov-cored.service`: embedded Arti. Kernel-side limits only (exposure 5.9 in
  `systemd-analyze --user security`): a user unit's file-system options all run in a user
  namespace where `/` belongs to "nobody", and Arti then refuses its state directory.
- `ungov-cored-hardened.service`: `--tor-socks /run/ungov-tor/socks.sock`, inside bubblewrap
  (exposure 4.2). Adds `PrivateUsers`, `PrivateNetwork`, a read-only home except
  `~/.local/share/ungov`, and private `/tmp` and `/dev`.

`status.get` (and `ungov-cli status`) reports `memlock_low` while the daemon's locked-memory
limit is below 64 MiB, and Settings in the app says so. SQLCipher locks the memory of every open
database. Past the limit, memory is still wiped when freed, but it may reach swap.

### Remove

```sh
systemctl --user disable --now ungov-cored-hardened ungov-cored
sudo systemctl disable --now tor@ungov-client
sudo rm -r /etc/tor/ungov-client.torrc /etc/systemd/system/tor@ungov-client.service.d \
        /etc/security/limits.d/10-ungov.conf /usr/lib/tmpfiles.d/ungov-tor.conf \
        /usr/lib/sysusers.d/ungov.conf /usr/local/lib/systemd/user/ungov-cored*.service
sudo semodule -r ungov_tor
sudo systemctl daemon-reload && sudo rm -r /run/ungov-tor /var/lib/ungov-tor
# Kept: user ungov-tor and group ungov (sudo userdel ungov-tor; sudo groupdel ungov), and your
# data in ~/.local/share/ungov.
```
