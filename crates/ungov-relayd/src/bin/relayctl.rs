//! `relayctl`: operator commands over the relay's admin socket (guide 9.8).

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use serde_json::{Value, json};

#[derive(Parser)]
#[command(version, about = "Operate one ungov relay")]
struct Args {
    /// Admin socket of the relay.
    #[arg(long, default_value = "/run/ungov-relay-admin/admin.sock")]
    socket: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Counts, sizes and rates.
    Stats,
    /// Refuse events from a key on this relay.
    BanKey {
        pubkey: String,
        #[arg(long, default_value = "")]
        note: String,
    },
    UnbanKey {
        pubkey: String,
    },
    /// Remove one event from this relay.
    DeleteEvent {
        id: String,
    },
    /// Change a setting until restart, e.g. `set limits.max_limit 200` or `set pow.kind.1059 22`.
    /// The value is read as JSON, or as a string if it is not valid JSON.
    Set {
        key: String,
        value: String,
    },
    /// Write every stored event to stdout as JSON lines.
    Export,
    /// Load JSON-lines events from a file, or stdin with `-`.
    Import {
        file: PathBuf,
    },
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    if let Cmd::Export = args.cmd {
        return export(&args.socket);
    }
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
        Cmd::BanKey { pubkey, note } => {
            call(json!({"cmd": "ban-key", "pubkey": pubkey, "note": note}))?
        }
        Cmd::UnbanKey { pubkey } => call(json!({"cmd": "unban-key", "pubkey": pubkey}))?,
        Cmd::DeleteEvent { id } => call(json!({"cmd": "delete-event", "id": id}))?,
        Cmd::Set { key, value } => {
            let value = serde_json::from_str(&value).unwrap_or(Value::String(value));
            call(json!({"cmd": "set", "key": key, "value": value}))?
        }
        Cmd::Export => unreachable!("handled above"),
        Cmd::Import { file } => {
            let input: Box<dyn BufRead> = if file.as_os_str() == "-" {
                Box::new(std::io::stdin().lock())
            } else {
                Box::new(BufReader::new(std::fs::File::open(file)?))
            };
            let (mut stored, mut other) = (0u64, 0u64);
            // shortcut: one round trip per event; pipeline the requests if imports get large.
            for line in input.lines() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                let event: Value = serde_json::from_str(&line)?;
                let reply = call(json!({"cmd": "import", "event": event}))?;
                if reply["ok"] == true {
                    stored += 1;
                } else {
                    other += 1;
                    eprintln!("{reply}");
                }
            }
            json!({"stored": stored, "not_stored": other})
        }
    };
    println!("{reply}");
    if reply.get("error").is_some() {
        std::process::exit(1);
    }
    Ok(())
}

fn export(socket: &PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    let mut stream = UnixStream::connect(socket)?;
    writeln!(stream, "{}", json!({"cmd": "export"}))?;
    let out = std::io::stdout();
    let mut out = out.lock();
    for line in BufReader::new(stream).lines() {
        let line = line?;
        if line.starts_with(r#"{"done""#) {
            return Ok(());
        }
        if line.starts_with(r#"{"error""#) {
            return Err(line.into());
        }
        writeln!(out, "{line}")?;
    }
    Err("relay closed the connection before the export finished".into())
}
