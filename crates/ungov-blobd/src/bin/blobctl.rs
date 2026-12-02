//! `blobctl`: operator commands over the blob server's 0600 admin socket
//! (`docs/MEDIA_DESIGN.md` §4.4).

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use serde_json::{Value, json};

#[derive(Parser)]
#[command(version, about = "Operate one ungov Blossom blob server")]
struct Args {
    /// Admin socket of the blob server.
    #[arg(long, default_value = "/run/ungov-blob-admin/admin.sock")]
    socket: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Counts, sizes, quota, and rates.
    Stats,
    /// Refuse uploads from a key and delete blobs solely owned by it.
    BanKey {
        pubkey: String,
        #[arg(long, default_value = "")]
        reason: String,
    },
    UnbanKey {
        pubkey: String,
    },
    /// Delete a blob immediately and refuse future uploads/reads of its hash.
    BanHash {
        sha256: String,
        #[arg(long, default_value = "")]
        reason: String,
    },
    UnbanHash {
        sha256: String,
    },
    /// Delete one blob from this server.
    DeleteBlob {
        sha256: String,
    },
    /// Change a setting until restart, e.g. `set pow.upload_min_bits 20` or `set retention.days 30`.
    Set {
        key: String,
        value: String,
    },
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let stream = UnixStream::connect(&args.socket)?;
    let mut w = stream.try_clone()?;
    let mut r = BufReader::new(stream);
    let mut call = |req: Value| -> Result<Value, Box<dyn std::error::Error>> {
        writeln!(w, "{req}")?;
        let mut line = String::new();
        r.read_line(&mut line)?;
        Ok(serde_json::from_str(&line)?)
    };
    let reply = match args.cmd {
        Cmd::Stats => call(json!({"cmd": "stats"}))?,
        Cmd::BanKey { pubkey, reason } => {
            call(json!({"cmd": "ban-key", "pubkey": pubkey, "reason": reason}))?
        }
        Cmd::UnbanKey { pubkey } => call(json!({"cmd": "unban-key", "pubkey": pubkey}))?,
        Cmd::BanHash { sha256, reason } => {
            call(json!({"cmd": "ban-hash", "sha256": sha256, "reason": reason}))?
        }
        Cmd::UnbanHash { sha256 } => call(json!({"cmd": "unban-hash", "sha256": sha256}))?,
        Cmd::DeleteBlob { sha256 } => call(json!({"cmd": "delete-blob", "sha256": sha256}))?,
        Cmd::Set { key, value } => {
            let value = serde_json::from_str(&value).unwrap_or(Value::String(value));
            call(json!({"cmd": "set", "key": key, "value": value}))?
        }
    };
    println!("{reply}");
    if reply.get("error").is_some() {
        std::process::exit(1);
    }
    Ok(())
}
