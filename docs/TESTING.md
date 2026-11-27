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
