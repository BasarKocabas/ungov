//! Measurement aid (phase 5): fill a test vault with N notes from one author its first
//! identity follows, for the 100,000-note frame-time check. Never part of a shipped binary.
//!
//! Only for a throwaway vault: it refuses one with more than one identity or with relays (a
//! follow nobody else has would make that identity's relay filters stand out). Stop
//! `ungov-cored` first (the data directory's lock is taken here too), then:
//! `cargo run --profile measure -p ungov-core --example seed_feed -- <data dir> [count]`
//! with the vault passphrase on standard input (never an argument, guide 10.2).

use std::io::BufRead;
use std::path::Path;

use nostr::event::{EventBuilder, FinalizeEvent, Kind};
use nostr::key::Keys;
use nostr::types::Timestamp;
use secrecy::SecretString;
use ungov_core::Core;
use ungov_core::ingest::{self, Ingested};
use zeroize::Zeroizing;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let dir = args.next().ok_or("usage: seed_feed <data dir> [count]")?;
    let count: u64 = args.next().map_or(Ok(100_000), |c| c.parse())?;

    let dir = Path::new(&dir);
    if !dir.join("vault.json").exists() {
        return Err("no vault there: create one with ungov-cli first".into());
    }
    // As ungov-cored does: never next to a running daemon.
    let lock = std::fs::OpenOptions::new()
        .write(true)
        .open(dir.join("core.lock"))?;
    lock.try_lock()
        .map_err(|_| "ungov-cored is running on this vault: stop it first")?;

    // shortcut: echo stays on for a terminal; meant for a passphrase piped in.
    let mut pass = Zeroizing::new(String::new());
    std::io::stdin().lock().read_line(&mut pass)?;
    let pass = SecretString::from(pass.trim_end_matches(['\r', '\n']));

    let mut core = Core::new(dir)?;
    core.unlock(&pass)?;
    let author = Keys::generate();
    let me = {
        let mut store = core.store()?;
        let ids = store.identity_list()?;
        let [only] = ids.as_slice() else {
            return Err("a test vault has exactly one identity".into());
        };
        let me = only.id;
        if !store.relays(me)?.is_empty() {
            return Err("this identity has relays: use a throwaway test vault".into());
        }
        store.follow_add(me, &author.public_key())?;
        me
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    for i in 0..count {
        // One a minute going back, so the feed spans months like a real one.
        let at = Timestamp::from_secs(now - 60 - i * 60);
        let note = EventBuilder::new(Kind::TextNote, format!("Seed note {i} for identity {me}."))
            .custom_created_at(at)
            .finalize(&author)?;
        match ingest::ingest(&mut *core.store()?, &note.as_json(), None, now)? {
            Ingested::Stored(_) => {}
            other => return Err(format!("note {i} not stored: {other:?}").into()),
        }
        if (i + 1) % 10_000 == 0 {
            eprintln!("{} of {count}", i + 1);
        }
    }
    eprintln!("done: {count} notes from a followed author");
    Ok(())
}
