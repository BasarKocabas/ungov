//! Command-line client of the IPC API (guide 4.1). Talks only to `ungov-cored` over its Unix
//! socket; holds no keys and opens no network connections (INV-2).

#[cfg(all(feature = "dev", not(debug_assertions)))]
compile_error!("INV-11: the `dev` feature must never be enabled in a release build");

#[cfg(feature = "dev")]
mod dev;

use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use secrecy::SecretString;
use serde_json::Value;
use ungov_ipc::{
    ChangePassphrase, Client, IdentityCreate, IdentityExport, IdentityRef, NoParams, PassParams,
    Passphrase, RelayAdd,
};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(about = "ungov command-line client")]
struct Args {
    /// Daemon socket, given before the command. Default: `$XDG_RUNTIME_DIR/ungov/core.sock`.
    #[arg(long)]
    socket: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Vault and network state.
    Status,
    #[command(subcommand)]
    Vault(Vault),
    #[command(subcommand)]
    Identity(Identity),
    #[command(subcommand)]
    Relay(Relay),
    /// Development commands that bypass the client daemon.
    #[cfg(feature = "dev")]
    #[command(subcommand)]
    Dev(dev::Dev),
}

/// Passphrases are read from the terminal (echo off) or from standard input, never from
/// arguments or the environment (guide 10.2).
#[derive(Subcommand)]
enum Vault {
    /// Create the vault (first run) and unlock it.
    Create,
    Unlock,
    Lock,
    /// Change the vault passphrase.
    Passwd,
}

#[derive(Subcommand)]
enum Identity {
    List,
    Create {
        #[arg(long)]
        label: Option<String>,
    },
    /// Print the identity's key as NIP-49 `ncryptsec`, encrypted with the vault passphrase.
    Export {
        id: i64,
    },
}

#[derive(Subcommand)]
enum Relay {
    List {
        identity: i64,
    },
    Add {
        identity: i64,
        /// `ws://<56 characters>.onion[:port]`
        url: String,
        /// Do not read from this relay.
        #[arg(long)]
        no_read: bool,
        /// Do not publish to this relay.
        #[arg(long)]
        no_write: bool,
    },
}

/// Longest passphrase accepted from stdin.
const MAX_PASS: usize = 1024;

/// One line from stdin; with echo off if stdin is a terminal. Read a byte at a time straight
/// from the descriptor into a fixed `Zeroizing` buffer, so no unwiped copy is left in std's
/// stdin buffer or in a reallocated string.
fn read_secret(prompt: &str) -> std::io::Result<Passphrase> {
    use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};
    let stdin = std::io::stdin();
    let tty = stdin.is_terminal();
    if tty {
        eprint!("{prompt}: ");
        std::io::stderr().flush()?;
    }
    let saved = if tty { Some(tcgetattr(&stdin)?) } else { None };
    if let Some(t) = &saved {
        let mut quiet = t.clone();
        quiet.local_modes.remove(LocalModes::ECHO);
        tcsetattr(&stdin, OptionalActions::Now, &quiet)?;
    }
    let mut buf = Zeroizing::new([0u8; MAX_PASS]);
    let mut len = 0;
    let read = loop {
        let mut byte = [0u8; 1];
        match rustix::io::read(&stdin, &mut byte) {
            Ok(0) => break Ok(()),
            Ok(_) if byte[0] == b'\n' => break Ok(()),
            Ok(_) if len == MAX_PASS => {
                break Err(std::io::Error::other("passphrase too long"));
            }
            Ok(_) => {
                buf[len] = byte[0];
                len += 1;
            }
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => break Err(e.into()),
        }
    };
    if let Some(t) = &saved {
        tcsetattr(&stdin, OptionalActions::Now, t)?;
        eprintln!();
    }
    read?;
    let line = buf[..len].strip_suffix(b"\r").unwrap_or(&buf[..len]);
    let text =
        std::str::from_utf8(line).map_err(|_| std::io::Error::other("passphrase is not UTF-8"))?;
    Ok(Passphrase(SecretString::from(text)))
}

/// A new passphrase, asked twice on a terminal.
fn new_secret(prompt: &str) -> Result<Passphrase, Box<dyn std::error::Error>> {
    use secrecy::ExposeSecret;
    let p = read_secret(prompt)?;
    if std::io::stdin().is_terminal() {
        let again = read_secret("Repeat")?;
        if again.0.expose_secret() != p.0.expose_secret() {
            return Err("passphrases differ".into());
        }
    }
    Ok(p)
}

fn run(args: Args) -> Result<Value, Box<dyn std::error::Error>> {
    let socket = match args.socket {
        Some(s) => s,
        None => ungov_ipc::default_socket().ok_or("XDG_RUNTIME_DIR is not set; pass --socket")?,
    };
    let mut c = Client::connect(&socket)
        .map_err(|e| format!("cannot reach ungov-cored at {}: {e}", socket.display()))?;
    let none = &NoParams {};
    Ok(match args.cmd {
        Cmd::Status => c.call("status.get", none)?,
        Cmd::Vault(Vault::Create) => {
            let passphrase = new_secret("New passphrase")?;
            c.call("vault.create", &PassParams { passphrase })?
        }
        Cmd::Vault(Vault::Unlock) => {
            let passphrase = read_secret("Passphrase")?;
            c.call("vault.unlock", &PassParams { passphrase })?
        }
        Cmd::Vault(Vault::Lock) => c.call("vault.lock", none)?,
        Cmd::Vault(Vault::Passwd) => {
            let old = read_secret("Current passphrase")?;
            let new = new_secret("New passphrase")?;
            c.call("vault.change_passphrase", &ChangePassphrase { old, new })?
        }
        Cmd::Identity(Identity::List) => c.call("identity.list", none)?,
        Cmd::Identity(Identity::Create { label }) => {
            c.call("identity.create", &IdentityCreate { label })?
        }
        Cmd::Identity(Identity::Export { id }) => {
            let passphrase = read_secret("Passphrase")?;
            c.call("identity.export", &IdentityExport { id, passphrase })?
        }
        Cmd::Relay(Relay::List { identity }) => c.call("relay.list", &IdentityRef { identity })?,
        Cmd::Relay(Relay::Add {
            identity,
            url,
            no_read,
            no_write,
        }) => c.call(
            "relay.add",
            &RelayAdd {
                identity,
                url,
                read: !no_read,
                write: !no_write,
            },
        )?,
        #[cfg(feature = "dev")]
        Cmd::Dev(_) => unreachable!("handled in main"),
    })
}

fn main() -> ExitCode {
    let args = Args::parse();
    #[cfg(feature = "dev")]
    if let Cmd::Dev(cmd) = args.cmd {
        return match dev::main(cmd) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("ungov-cli: {e}");
                ExitCode::FAILURE
            }
        };
    }
    match run(args) {
        Ok(Value::Null) => ExitCode::SUCCESS,
        Ok(v) => {
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("ungov-cli: {e}");
            ExitCode::FAILURE
        }
    }
}
