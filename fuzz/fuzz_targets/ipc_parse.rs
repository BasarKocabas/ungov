//! The client's reading of the daemon (`ungov_ipc::Client`) and the pure parsers behind IPC
//! parameters. The first input byte picks a mode:
//!
//! - `0`: the rest (after a byte picking the result type) as a daemon's reply to a typed
//!   `Client::call`, then as a notification stream (`Client::next_notification`), from a fake
//!   daemon on a Unix socket.
//! - `1`: contacts (`social::parse_contact`: npub, hex, nprofile with relay hints) and
//!   community references (`CommunityId::parse_ref` / `parse_coord`): hints are onion only.
//! - `2`: paging cursors (`social::parse_cursor`, `community::parse_ranked_cursor`) and the
//!   moderation-view and report-reason names.
//! - `3`: a NIP-49 export through `parse_ncryptsec`: a result has a scrypt cost within
//!   `MAX_LOG_N`.
#![no_main]

use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use nostr::nips::nip49::EncryptedSecretKey;
use serde_json::{Value, json};
use ungov_core::community::{CommunityId, ModerationView, ReportReason};

struct State {
    reply: Arc<Mutex<Vec<u8>>>,
    fake: PathBuf,
    _dir: tempfile::TempDir,
}

fn state() -> &'static State {
    static S: OnceLock<State> = OnceLock::new();
    S.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        // The fake daemon: answers every connection with the current input.
        let fake = dir.path().join("fake.sock");
        let listener = UnixListener::bind(&fake).unwrap();
        let reply = Arc::new(Mutex::new(Vec::new()));
        let r = reply.clone();
        std::thread::spawn(move || {
            for mut conn in listener.incoming().flatten() {
                let bytes = r.lock().unwrap().clone();
                let _ = conn.write_all(&bytes);
                let _ = conn.shutdown(std::net::Shutdown::Write);
                // Keep reading until the client hangs up, so it never writes into a closed
                // socket (libFuzzer's `main` leaves SIGPIPE at its default).
                let _ = conn.set_read_timeout(Some(Duration::from_secs(5)));
                let mut sink = [0u8; 4096];
                while let Ok(1..) = conn.read(&mut sink) {}
            }
        });
        State {
            reply,
            fake,
            _dir: dir,
        }
    })
}

fn client(s: &State, pick: u8) {
    use ungov_ipc::Client;
    let Ok(mut c) = Client::connect(&s.fake) else {
        return;
    };
    let _ = c.set_read_timeout(Some(Duration::from_secs(5)));
    let p = json!({});
    let _ = match pick % 6 {
        0 => c.call::<_, ungov_ipc::Status>("status.get", &p).map(drop),
        1 => c.call::<_, ungov_ipc::FeedPage>("feed.page", &p).map(drop),
        2 => c
            .call::<_, ungov_ipc::Settings>("settings.get", &p)
            .map(drop),
        3 => c
            .call::<_, Vec<ungov_ipc::RelayInfo>>("relay.list", &p)
            .map(drop),
        4 => c
            .call::<_, Vec<ungov_ipc::GroupInfo>>("group.list", &p)
            .map(drop),
        _ => c.call::<_, Value>("x", &p).map(drop),
    };
    // One connection at a time: the fake daemon serves them in turn.
    drop(c);
    let Ok(mut n) = Client::connect(&s.fake) else {
        return;
    };
    let _ = n.set_read_timeout(Some(Duration::from_secs(5)));
    for _ in 0..16 {
        if n.next_notification().is_err() {
            break;
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let text = String::from_utf8_lossy(rest);
    match mode % 4 {
        0 => {
            let Some((&pick, reply)) = rest.split_first() else {
                return;
            };
            let s = state();
            *s.reply.lock().unwrap() = reply.to_vec();
            client(s, pick);
        }
        1 => {
            if let Ok((_, hints)) = ungov_core::social::parse_contact(&text) {
                for h in hints {
                    assert!(h.to_string().contains(".onion"));
                }
            }
            if let Ok((id, hints)) = CommunityId::parse_ref(&text) {
                for h in hints {
                    assert!(h.to_string().contains(".onion"));
                }
                let _ = id;
            }
            let _ = CommunityId::parse_coord(&text);
        }
        2 => {
            let _ = ungov_core::social::parse_cursor(Some(&text));
            let _ = ungov_core::community::parse_ranked_cursor(Some(&text));
            let _ = text.parse::<ModerationView>();
            let _ = text.parse::<ReportReason>();
        }
        _ => {
            if let Ok(k) = ungov_core::parse_ncryptsec(&text) {
                assert!(k.log_n() <= EncryptedSecretKey::MAX_LOG_N);
            }
        }
    }
});
