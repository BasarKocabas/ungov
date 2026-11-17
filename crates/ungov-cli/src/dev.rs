//! `ungov-cli dev …`: talk to a relay's Unix socket directly, before the daemon exists
//! (guide phase 1, task 5). Development builds only (INV-11).

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use futures_util::{SinkExt, StreamExt};
use nostr::event::{EventBuilder, FinalizeUnsignedEvent, Kind, SignEvent};
use nostr::key::Keys;
use nostr::nips::nip19::ToBech32;
use serde_json::{Value, json};
use tokio::net::UnixStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;

#[derive(Parser)]
#[command(about = "ungov command-line client")]
struct Args {
    #[command(subcommand)]
    cmd: Top,
}

#[derive(Subcommand)]
enum Top {
    /// Development commands that bypass the client daemon.
    #[command(subcommand)]
    Dev(Dev),
}

#[derive(Subcommand)]
enum Dev {
    /// Generate a key; writes the secret key to a 0600 file and prints the public key.
    Keygen {
        #[arg(long)]
        out: PathBuf,
    },
    /// Post a kind 1 note.
    Post {
        #[arg(long)]
        key: PathBuf,
        /// The relay's Unix socket.
        #[arg(long)]
        socket: PathBuf,
        /// Proof-of-work bits to mine.
        #[arg(long, default_value_t = 16)]
        pow: u8,
        text: String,
    },
    /// Run one filter (JSON) and print matching events as JSON lines.
    Query {
        #[arg(long)]
        socket: PathBuf,
        filter: String,
    },
}

pub fn main() -> Result<(), Box<dyn std::error::Error>> {
    let Top::Dev(cmd) = Args::parse().cmd;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(run(cmd))
}

async fn connect(
    socket: &PathBuf,
) -> Result<WebSocketStream<UnixStream>, Box<dyn std::error::Error>> {
    let stream = UnixStream::connect(socket).await?;
    // The host is never resolved: the stream is already connected.
    Ok(
        tokio_tungstenite::client_async("ws://relay.invalid/", stream)
            .await?
            .0,
    )
}

async fn next_json(
    ws: &mut WebSocketStream<UnixStream>,
) -> Result<Value, Box<dyn std::error::Error>> {
    while let Some(m) = ws.next().await {
        if let Message::Text(t) = m? {
            return Ok(serde_json::from_str(t.as_str())?);
        }
    }
    Err("relay closed the connection".into())
}

async fn run(cmd: Dev) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        Dev::Keygen { out } => {
            let keys = Keys::generate();
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&out)?;
            writeln!(f, "{}", keys.secret_key().to_bech32()?)?;
            println!("{}", keys.public_key().to_bech32()?);
        }
        Dev::Post {
            key,
            socket,
            pow,
            text,
        } => {
            let keys = Keys::parse(std::fs::read_to_string(key)?.trim())?;
            let unsigned =
                EventBuilder::new(Kind::TextNote, text).finalize_unsigned(keys.public_key());
            let event = keys.sign_event(ungov_proto::pow::mine(unsigned, pow))?;
            let mut ws = connect(&socket).await?;
            ws.send(Message::text(format!(r#"["EVENT",{}]"#, event.as_json())))
                .await?;
            let reply = next_json(&mut ws).await?;
            println!("{reply}");
            if reply[2] != true {
                return Err("relay refused the event".into());
            }
        }
        Dev::Query { socket, filter } => {
            let filter: Value = serde_json::from_str(&filter)?;
            let mut ws = connect(&socket).await?;
            ws.send(Message::text(json!(["REQ", "q", filter]).to_string()))
                .await?;
            loop {
                let m = next_json(&mut ws).await?;
                match m[0].as_str() {
                    Some("EVENT") => println!("{}", m[2]),
                    Some("EOSE") => break,
                    _ => return Err(format!("relay: {m}").into()),
                }
            }
        }
    }
    Ok(())
}
