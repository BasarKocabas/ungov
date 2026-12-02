# Manual test script: the desktop app (phase 5)

Guide 13, phase 5: "Every flow from phases 3–4 can be completed in the UI." This script walks
through all of them in `ungov-app`, with two vaults (**A** and **B**) on one machine talking
through the local relay as an onion service over Tor. Nothing here touches your real vault:
each vault lives in a scratch folder of its own.

Automated checks are not repeated here (`./ci.sh`: dependency boundary, sanitiser tests,
daemon and app tests). Write down the date, the commit and anything that does not match.

## Setup

1. Build: `cargo build --release -p ungov-cored -p ungov-app -p ungov-cli`.
2. Start the local relay (installed by `deploy/check-local.sh`, see `docs/OPERATOR.md`):
   `sudo systemctl start tor ungov-relayd`. Its address:
   `sudo cat /var/lib/tor/ungov_relay/hostname`. The relay URL is `ws://<that address>`;
   it is called **RELAY** below. After every update of ungov, re-run `deploy/check-local.sh`
   first: it installs the new relay and sets its onion address (NIP-42 logins need it).
3. Two daemons, each in its own folder (`T` is any empty scratch folder):

   ```sh
   T=/path/to/scratch
   target/release/ungov-cored --data-dir $T/a/data --socket $T/a/core.sock --config $T/a/config.toml
   target/release/ungov-cored --data-dir $T/b/data --socket $T/b/core.sock --config $T/b/config.toml
   ```

4. Two app windows: `target/release/ungov-app $T/a/core.sock` and
   `target/release/ungov-app $T/b/core.sock`.

## 1. First run (both windows)

| Step | Expected |
|---|---|
| Passphrases that differ, then one under 12 characters | Create stays off; the hint says why. |
| A valid passphrase, Create vault | "Creating…", then Getting started. |
| Tor step | Percentages move by themselves to "Connected." |
| Name the identity (A: "Alice", B: "Bob"), Create | Identicon, name and fingerprint; "Done."; the hint warns that the name is public. Once they follow each other, each sees the other's name, not "No name". |
| Paste RELAY, Add | "Done."; Go to Home is enabled. |
| Go to Home | Rail, tabs and "Acting as" with the identity's colour. |

## 2. Identities and sharing

| Step | Expected |
|---|---|
| Identities (switcher → Manage identities): create a second identity in A | Listed, not active, "has no relays yet". |
| Switch to it, then back | The window frame, rail and "Acting as" change colour and name each time. |
| Profile on Alice: name "Alice A.", about "Testing", Save | "Saved."; B sees the new name once it follows A. |
| Share on Bob (in B), Copy | An `nprofile1…` naming RELAY; it is on the clipboard. |
| Export on Alice: a wrong passphrase, then the right one | Refused, then the `ncryptsec1…` after the warning; Hide removes it. |
| Copy the exported key, then Delete the second identity with the vault passphrase | The warning names what is lost; it disappears. |
| Import an identity: the copied `ncryptsec`, a wrong passphrase, then the right one, into B | Refused, then Alice appears in B's list too, not active. Delete it again from B afterwards (B must not keep A's key). |

## 3. Relays

| Step | Expected |
|---|---|
| Relays: change RELAY's flags (read, write, inbox), then back | Saved each time; health shows "last synced" once Tor is ready. |
| Add a second, made-up onion URL, then remove it | Removal asks first and names the relay. |
| Discover: choose RELAY, Read | Recent notes on the relay (after section 4, Bob's posts). |

## 4. Social basics (A follows B)

| Step | Expected |
|---|---|
| In A, Home → Find: paste Bob's `nprofile`, Open (before following) | "Looking on relays…", then Bob's name and notes, without following. |
| In A, Home → Find: paste Bob's `nprofile`, Open, Follow | Bob's profile with fingerprint; Follow turns into Unfollow. |
| In B, post a note | It appears at once as "Queued", then "Sent to 1 of 1 relay". |
| In A, Home | Bob's note arrives on its own (no refresh needed). |
| In A, Like it, then Unlike | Counts move; B sees the like count follow. |
| In A, Reply | The reply shows in the thread in both windows. |
| In B, open the thread from the note | Root first, replies indented. |
| In B, Delete own note | Asks first, says relays may keep copies; it goes from both feeds. |
| In A, Mute Bob, then unmute | Bob's notes go from Home, then come back. |
| In A, Home → Following | Bob under Following with identicon and fingerprint; "no followers list" note. |
| Message beside Bob (and on Bob's profile) | Messages opens on the conversation with Bob, acting as Alice; nothing to paste. |
| Open Bob from there, Mute, Back | Back to the list, Bob now under Muted too. Unmute him again. |
| A in an older window (scroll past 300 notes, if any) posts | The confirmation card says where the note went. |

## 5. Direct messages (both directions, over the onion relay)

| Step | Expected |
|---|---|
| In A, Messages: paste Bob's `nprofile`, write, Send | The no-forward-secrecy line names Alice; "Queued", then "Sent to 1 of 1 relay". |
| In B, Messages | Alice's message arrives on its own, in the conversation list and the chat. |
| In B, answer | It arrives in A. Neither side shows "read" or "typing": there is none. |

## 6. Vault and settings

| Step | Expected |
|---|---|
| Lock (Ctrl+L), then Unlock with a wrong passphrase, then the right one | Refused, then Home as before. |
| Settings → Vault passphrase: wrong current one, then right; Lock; Unlock with the new one | Refused, then "Changed."; the new one unlocks. |
| Settings → Privacy: Paranoid, post in B | Saved; the note waits longer before "Sent". Back to Balanced. |
| Settings → Bridges: a garbage line, Save | "bridge line 1 is invalid", no text echoed. Clear it. |
| Settings → Keep posts from others: 30 days | "Saved."; Home still loads. Back to Keep everything. |
| Lock from the CLI (`ungov-cli --socket $T/a/core.sock vault lock`) | A's window shows Unlock within about a second. |

## 7. Text safety

Paste each of these as a note in B and as Bob's profile name; check them in A's feed, thread,
profile and B's Messages. Expected everywhere: shown as plain text, no formatting, nothing
outside its box, the identicon and fingerprint always visible next to the name.

- Markup: `<b>bold</b> **star** [link](http://example.com)`
- Direction override: `safe ‮txt.exe` (contains U+202E)
- A name that tries to look like app text: `Alice ✓ verified (Acting as)`
- A 10,000-character line, and 500 short lines
- Mixed scripts: `שלום مرحبا 你好 👍🏽`

## 8. Wayland and scaling

At 100 % and at 125 % (System Settings → Display): text is crisp, nothing is cut off, the
window can be made narrow (about 700 px) and wide without overlap: the top bar's fingerprint and
"Tor ready" stay on one line each, and note times never break ("8 min", not "8" over "min").
A right-to-left note (`שלום`) sits on the right in the feed, as in the compose box; a long word
wraps in the compose box.

## 9. Wipe and clean up

| Step | Expected |
|---|---|
| In B, Settings → Wipe all data: a wrong passphrase, then the right one | Refused, then the app closes; `$T/b` keeps only the socket lock (no data, no config). |
| Stop A's daemon (Ctrl+C), then the relay: `sudo systemctl stop ungov-relayd tor` | — |

---

# Look and feel: the Groups tab (phase 6)

**Scripted seed:** `scripts/ui-groups.sh` makes three throwaway daemons over real Tor (A "Work",
Bob, Carol), seeds a workspace with channels, a private channel, messages (one with a bidi
override), an unopened invitation and a past group, then opens the app as A. What each screen
should show is printed before the window opens; only the look is the owner's to judge.
`SEED_ONLY=1` seeds and prints what A holds without opening the window.

---

# Manual test script: groups over Tor (phase 6)

**Scripted:** `scripts/tor-groups.sh` runs every step below with fresh throwaway vaults and
reports `[ok]`/`[FAIL]` and timings (guide 14.1). It needs only the relay running. The table
stays as the reference for what each step expects.

Guide 14: Tor end-to-end runs "manually, per phase". This drives group chats and channels from
`ungov-cli` with three vaults (**A**, **B**, **C**) on one machine, each daemon on its own Tor
client, all talking through the local relay as an onion service. Automated checks are not
repeated here (`./ci.sh` runs the same flows on loopback). Write down the date, the commit,
how long the slow steps took, and anything that does not match.

## Setup

1. Build: `cargo build --release -p ungov-cored -p ungov-cli`.
2. Start the local relay as in the phase 5 setup (`sudo systemctl start tor ungov-relayd`,
   re-run `deploy/check-local.sh` after an update). `RELAY=ws://$(sudo cat /var/lib/tor/ungov_relay/hostname)`.
3. Three daemons, each in its own terminal (`T` is an empty scratch folder; `x` is `a`, `b`, `c`):

   ```sh
   T=/path/to/scratch
   target/release/ungov-cored --data-dir $T/x/data --socket $T/x/core.sock --config $T/x/config.toml
   ```

4. In a fourth terminal, one short command per vault, and the relay:

   ```sh
   a() { target/release/ungov-cli --socket $T/a/core.sock "$@"; }
   b() { target/release/ungov-cli --socket $T/b/core.sock "$@"; }
   c() { target/release/ungov-cli --socket $T/c/core.sock "$@"; }
   ```

5. For each of `a`, `b`, `c`: `x vault create` (a passphrase of 12 characters or more),
   `x identity create`, `x relay add 1 $RELAY --inbox`, and wait for `x status` to show the
   network ready. Then
   `A=$(a identity share 1 | jq -r .nprofile)`, and the same for `B` and `C`.

Every identity has id 1 in its own vault. Send a message with `echo 'text' | a group send 1 $G`.

## 1. Create and join

| Step | Expected |
|---|---|
| `a group create 1 "" $B`, then `a group create 1 team $B $B …` with 21 members | Both refused at once with a reason; nothing goes to the network. |
| `G=$(a group create 1 team $B \| jq -r .group)`; note how long it takes | A group id (hex). Takes the key package lookup over Tor (seconds), not much more. |
| `a group list 1` | `team`, epoch 1, 2 members, `admin: true`. |
| `b group invites 1`, repeated until one shows | One invite, inviter A's npub and fingerprint; note how long it took to arrive (PoW mining plus the private delay). |
| `I=$(b group invites 1 \| jq -r '.invites[0].id')`; `b group accept 1 $I` | `{"group": "$G"}`; `b group list 1` shows `team`, `admin: false`. |
| A sends "hello B"; B: `b group show 1 $G` | Arrives within seconds; `from_me: false`, A as sender. B answers, A reads it. |

## 2. Invite while offline

| Step | Expected |
|---|---|
| Stop C's daemon (Ctrl+C) | — |
| A sends "before carol"; `a group invite 1 $G $C` | Accepted (C's key package is already on the relay). |
| `b group invite 1 $G $A` | Refused: only a group admin can invite. |
| Start C's daemon again, `c vault unlock`, wait for `c group invites 1` | The invite arrives after the restart. |
| C accepts; `c group show 1 $G` | Nothing from before C joined ("before carol" is not there). A sends "hi carol": B and C both read it. |
| `a group members 1 $G` | Three members, only A an admin. |

## 3. Channels

| Step | Expected |
|---|---|
| `D=$(a channel add 1 $G design \| jq -r .channel)`, `a channel add 1 $G ops` | Two ids; B and C see both in `x channel list 1 $G` within seconds. |
| `b channel add 1 $G mine` | Refused: only a group admin can change its channels. |
| `echo 'in design' \| a group send 1 $G --channel $D` | B reads it with `--channel $D`; it is not in B's default channel (`b group show 1 $G`). |
| `echo x \| a group send 1 $G --channel 00000000000000000000000000000000` | Refused: unknown channel. |
| `a channel rename 1 $G <ops id> studio`, then `a channel remove 1 $G <studio id>` | B and C see the rename, then only `design`. |

## 4. Private channel

| Step | Expected |
|---|---|
| `P=$(a channel private 1 $G board $B \| jq -r .group)` | A group id for `board`. |
| `a channel private 1 $G board2 <an npub not in the group>` | Refused: members must be in the workspace. |
| `c channel list 1 $G` | `board` with `private: true`, `joined: false`. |
| B accepts the new invite; `b channel list 1 $G` | `board` with `joined: true`. |
| A sends "board only" to `$P`; `b group show 1 $P` | B reads it; `c group show 1 $P` is refused (no such group), and it is in none of C's channels. |

## 5. Restarts and lock

| Step | Expected |
|---|---|
| A sends "after restart", then at once stops A's daemon; start it again and unlock | The message goes out after the unlock; B reads it. |
| Stop B's daemon; A sends two messages; start B again and unlock | B catches up on both, in order. |
| `a group create 1 g2 $B &` then at once `a vault lock` | The lock answers at once. The create either fails with "locked" or went through; if it went through, B's invite still arrives after `a vault unlock`. |

## 6. Remove and leave

| Step | Expected |
|---|---|
| `b group remove 1 $G $C` | Refused: only a group admin can remove members. |
| `a group remove 1 $G $C` | C's `group list` loses `team` within seconds to a minute; A's later messages never reach C. |
| `b group leave 1 $G` | Within a minute A's `group members 1 $G` shows only A; B's `group list` loses `team` (B keeps `board`). |

## 7. Record

Write down in DECISIONS (Measurements): the commit, the time from `group create` to the
invite showing at B, from `invite` to C's invite, and from `send` to the other side reading.
Then stop the daemons and the relay, and delete `$T`.

---

# Manual test script: communities over Tor (phase 7)

**Scripted:** `scripts/tor-communities.sh` runs the full phase 7 end-to-end flow over real Tor
with three fresh throwaway vaults (**A** owner/moderator, **B** reader/poster, **C** second
moderator) through the local onion relay (`sudo systemctl start tor ungov-relayd`).

It checks:

1. Clearnet preferred relay refusal (INV-1), `community create`, `community discover`, `community join` and `community fetch` via `naddr1…`.
2. Top-level posts and a 5-deep nested reply chain (`depths [0,1,2,3,4,5]`).
3. `+` voting and followed-first ranking (`follow add` + `community vote`).
4. Moderator `community approve` (kind 4550) and `community report` (kind 1984) across all three views (`all-except-hidden`, `approved-only`, `everything`), verifying moderation never deletes stored events.
5. Local trusted-moderator overrides (`community mod … remove|add|reset`).
6. Cross-identity refusal (INV-6) and restart persistence.

Record the date, commit, pass/fail summary, and timings in `docs/DECISIONS.md` (Measurements).

---

# Look and feel: the Communities tab (phase 7)

**Scripted seed:** `scripts/ui-communities.sh` makes three throwaway daemons over real Tor
(Alice, Bob, Carol), seeds a joined public community ("Rust & Tor": approved post, reported
post with markup and a bidi override, 5-deep nested thread, followed-first vote) and a
discovered unjoined community ("Linux Kernel"), then opens `ungov-app` as Alice. What to check
is printed before the window opens; only look and feel is for the owner to judge. `SEED_ONLY=1`
seeds and prints Alice's state without opening the window.
