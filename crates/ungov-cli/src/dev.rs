//! `ungov-cli dev …`: talk to a relay directly, before the daemon exists (guide phase 1 task 5,
//! phase 2 task 4): over its Unix socket, or over Tor (embedded Arti) to its onion address.
//! Development builds only (INV-11).

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, Subcommand};
use futures_util::{SinkExt, StreamExt};
use nostr::event::{EventBuilder, FinalizeUnsignedEvent, Kind, SignEvent};
use nostr::key::Keys;
use nostr::nips::nip19::ToBech32;
use serde_json::{Value, json};
use tokio::net::UnixStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use ungov_proto::OnionUrl;
use ungov_transport::{
    AnonStream, ArtiConfig, ArtiTransport, IsolationKey, PeerAddr, Transport, TransportError,
    TransportStatus,
};

type Ws = WebSocketStream<Box<dyn AnonStream>>;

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
        #[command(flatten)]
        to: Target,
        /// Proof-of-work bits to mine.
        #[arg(long, default_value_t = 16)]
        pow: u8,
        text: String,
    },
    /// Run one filter (JSON) and print matching events as JSON lines.
    Query {
        #[command(flatten)]
        to: Target,
        filter: String,
    },
}

/// Where the relay is: its Unix socket, or its onion URL reached through Tor.
#[derive(clap::Args)]
struct Target {
    /// The relay's Unix socket.
    #[arg(long, conflicts_with = "relay", required_unless_present = "relay")]
    socket: Option<PathBuf>,
    /// The relay's onion URL (ws://<56 chars>.onion), reached through embedded Arti.
    #[arg(long, requires = "tor_dir")]
    relay: Option<OnionUrl>,
    /// Arti state and cache directory (kept between runs, so later bootstraps are warm).
    #[arg(long, requires = "relay")]
    tor_dir: Option<PathBuf>,
}

pub fn main() -> Result<(), Box<dyn std::error::Error>> {
    let Top::Dev(cmd) = Args::parse().cmd;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(run(cmd))
}

async fn connect(to: &Target, isolation: IsolationKey) -> Result<Ws, Box<dyn std::error::Error>> {
    let (stream, uri): (Box<dyn AnonStream>, String) = match (&to.socket, &to.relay, &to.tor_dir) {
        (Some(path), ..) => (
            Box::new(UnixStream::connect(path).await?),
            "ws://relay.invalid/".into(),
        ),
        (None, Some(url), Some(dir)) => (onion(url, dir, &isolation).await?, url.to_string()),
        _ => unreachable!("clap requires --socket, or --relay with --tor-dir"),
    };
    // The host is never resolved: the stream is already connected.
    Ok(tokio_tungstenite::client_async(uri, stream).await?.0)
}

/// Bootstrap Arti and open a stream to the onion, retrying with backoff.
/// Arti is the only network path here, so a failure can never fall back to a direct connection.
async fn onion(
    url: &OnionUrl,
    dir: &std::path::Path,
    isolation: &IsolationKey,
) -> Result<Box<dyn AnonStream>, Box<dyn std::error::Error>> {
    let dir = std::path::absolute(dir)?;
    let tor = ArtiTransport::new(&ArtiConfig {
        state_dir: dir.join("state"),
        cache_dir: dir.join("cache"),
        ..ArtiConfig::default()
    })?;
    let mut status = tor.status();
    tor.start_bootstrap();
    let ready = async {
        loop {
            let now = status.borrow_and_update().clone();
            eprintln!("tor: {now:?}");
            if now == TransportStatus::Ready {
                return Ok(());
            }
            status.changed().await?;
        }
    };
    tokio::time::timeout(BOOTSTRAP_TIMEOUT, ready)
        .await
        .map_err(|_| "tor: not ready after 5 minutes, giving up")?
        .map_err(|e: tokio::sync::watch::error::RecvError| e)?;
    let addr = PeerAddr::OnionV3(*url.addr());
    let mut failures = 0;
    loop {
        match tor.connect(&addr, url.port(), isolation).await {
            Ok(s) => return Ok(s),
            Err(e @ TransportError::Config(_)) => return Err(e.into()),
            Err(e) => {
                let Some(wait) = backoff(failures) else {
                    return Err(e.into());
                };
                eprintln!("tor: connect failed ({e}), retry in {}s", wait.as_secs());
                tokio::time::sleep(wait).await;
                failures += 1;
            }
        }
    }
}

/// Arti keeps retrying the bootstrap on its own (5 s → 300 s); the CLI stops waiting after this.
const BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(300);

/// A new circuit per command, so a process run never links to another. (The daemon derives its
/// keys per identity, class and relay from a per-start secret, guide section 7.)
fn fresh_isolation() -> Result<IsolationKey, getrandom::Error> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b)?;
    Ok(IsolationKey::from_bytes(b))
}

/// Wait before retry number `failures + 1`; `None` after the last of 8 attempts (about 3 min).
fn backoff(failures: usize) -> Option<Duration> {
    const SECS: [u64; 7] = [2, 4, 8, 16, 32, 60, 60];
    SECS.get(failures).map(|&s| Duration::from_secs(s))
}

async fn next_json(ws: &mut Ws) -> Result<Value, Box<dyn std::error::Error>> {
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
        Dev::Post { key, to, pow, text } => {
            let keys = Keys::parse(std::fs::read_to_string(key)?.trim())?;
            let unsigned =
                EventBuilder::new(Kind::TextNote, text).finalize_unsigned(keys.public_key());
            let event = keys.sign_event(ungov_proto::pow::mine(unsigned, pow))?;
            let mut ws = connect(&to, fresh_isolation()?).await?;
            ws.send(Message::text(format!(r#"["EVENT",{}]"#, event.as_json())))
                .await?;
            let reply = next_json(&mut ws).await?;
            println!("{reply}");
            if reply[2] != true {
                return Err("relay refused the event".into());
            }
        }
        Dev::Query { to, filter } => {
            let filter: Value = serde_json::from_str(&filter)?;
            let mut ws = connect(&to, fresh_isolation()?).await?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_then_gives_up() {
        let waits: Vec<u64> = (0..).map_while(backoff).map(|d| d.as_secs()).collect();
        assert_eq!(waits, [2, 4, 8, 16, 32, 60, 60]);
        assert!(waits.windows(2).all(|w| w[0] <= w[1]));
    }

    #[test]
    fn target_flags() {
        let parse = |a: &[&str]| {
            Args::try_parse_from([&["ungov-cli", "dev", "query"], a, &["{}"]].concat())
        };
        let onion = "ws://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
        assert!(parse(&["--socket", "/s"]).is_ok());
        assert!(parse(&["--relay", onion, "--tor-dir", "/t"]).is_ok());
        assert!(parse(&[]).is_err());
        assert!(
            parse(&["--relay", onion]).is_err(),
            "--relay needs --tor-dir"
        );
        assert!(parse(&["--socket", "/s", "--relay", onion, "--tor-dir", "/t"]).is_err());
        assert!(
            parse(&["--relay", "ws://example.com", "--tor-dir", "/t"]).is_err(),
            "only onion URLs"
        );
    }
}
