//! Command-line client of the IPC API (guide 4.1). Talks only to `ungov-cored` over its Unix
//! socket; holds no keys and opens no network connections (INV-2).

#[cfg(all(feature = "dev", not(debug_assertions)))]
compile_error!("INV-11: the `dev` feature must never be enabled in a release build");

#[cfg(feature = "dev")]
mod dev;
mod media;

use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use secrecy::SecretString;
use serde_json::Value;
use ungov_ipc::{
    AuthorPage, ChangePassphrase, ChannelAdd, ChannelPrivate, ChannelRef, ChannelRename, Client,
    CommunityApprove, CommunityCreate, CommunityDiscover, CommunityModeratorSet,
    CommunityPostPublish, CommunityPosts, CommunityRef, CommunityReport, CommunityThreadRef,
    CommunityViewSet, CommunityVote, Contact, DmRef, DmSend, EventRef, FeedPage, GroupAvatarSet,
    GroupCreate, GroupMediaServersSet, GroupMembers, GroupPage, GroupRef, GroupSend, HistoryRule,
    IdentityCreate, IdentityDelete, IdentityExport, IdentityImport, IdentityRef, InviteRef, KeyRef,
    ModerationView, NoParams, NotePublish, PassParams, Passphrase, ProfileSet, ReactionSet,
    RelayAdd, RelayRef, ReportReason, UploadPurpose, UploadRef, Vote,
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
    /// Post a note, or a reply.
    Post {
        identity: i64,
        text: String,
        #[arg(long)]
        reply_to: Option<String>,
        /// Image files to upload and attach via NIP-92 `imeta` (up to 4).
        #[arg(long = "attach")]
        attach: Vec<PathBuf>,
    },
    Like {
        identity: i64,
        id: String,
    },
    Unlike {
        identity: i64,
        id: String,
    },
    /// Delete one of the identity's own events.
    Delete {
        identity: i64,
        id: String,
    },
    /// Home feed, one relay's recent notes with `--relay`, or the notes this device holds
    /// by one author (npub or nprofile) with `--author`.
    Feed {
        identity: i64,
        #[arg(long, conflicts_with = "author")]
        relay: Option<String>,
        #[arg(long)]
        author: Option<String>,
        #[arg(long)]
        cursor: Option<String>,
        #[arg(long)]
        limit: Option<u32>,
    },
    Thread {
        identity: i64,
        id: String,
    },
    #[command(subcommand)]
    Follow(Contacts),
    #[command(subcommand)]
    Mute(Contacts),
    #[command(subcommand)]
    Profile(Profile),
    /// Direct messages (NIP-17). No forward secrecy: anyone who later gets the identity's key
    /// can read every message sent to or from it.
    #[command(subcommand)]
    Dm(Dm),
    /// Group chats (MLS, forward secrecy). A group is named by the id `group list` shows.
    #[command(subcommand)]
    Group(Group),
    /// Channels of a group. The default channel is always there and has no id.
    #[command(subcommand)]
    Channel(Channel),
    /// Public communities (NIP-72 + NIP-22). Communities are public, not private.
    #[command(subcommand)]
    Community(Community),
    /// Blossom media servers, uploads, gated fetches, display renders, exports and cache.
    #[command(subcommand)]
    Media(media::MediaCmd),
    /// Daemon settings (`config.toml`), including media auto-fetch and cache limits.
    #[command(subcommand)]
    Settings(media::SettingsCmd),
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
    /// Delete the identity from this device, secret key included. Asks for the vault
    /// passphrase. What it published stays on relays.
    Delete {
        id: i64,
    },
    /// Add a key from a NIP-49 `ncryptsec`. Asks for the `ncryptsec`, then the passphrase it
    /// was encrypted with (on a terminal without echo; otherwise one per line on stdin).
    Import {
        #[arg(long)]
        label: Option<String>,
    },
    /// Print an `nprofile` (key and write relays) to give to others.
    Share {
        id: i64,
    },
}

/// Follows and mutes are local only; contacts are `npub`, hex or `nprofile`.
#[derive(Subcommand)]
enum Contacts {
    List { identity: i64 },
    Add { identity: i64, contact: String },
    Remove { identity: i64, contact: String },
}

#[derive(Subcommand)]
enum Profile {
    /// Name and about of any key (`npub`, hex or `nprofile`).
    Get { pubkey: String },
    Set {
        identity: i64,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        about: Option<String>,
        /// Image file to upload as this identity's onion-only profile avatar.
        #[arg(long)]
        avatar: Option<PathBuf>,
        /// Image file to upload as this identity's onion-only profile banner.
        #[arg(long)]
        banner: Option<PathBuf>,
    },
}

/// The peer is `npub`, hex or `nprofile`.
#[derive(Subcommand)]
enum Dm {
    /// Send a message (fails if the peer has published no inbox relays). Text is read from
    /// stdin unless `--attach <file>` is given (sends an encrypted NIP-17 `kind:15` image).
    Send {
        identity: i64,
        peer: String,
        /// Image file to encrypt and send as a NIP-17 `kind:15` DM attachment.
        #[arg(long)]
        attach: Option<PathBuf>,
    },
    /// The newest messages of one conversation.
    Show { identity: i64, peer: String },
    /// The identity's conversations, newest first.
    List { identity: i64 },
}

/// Members are `npub`, hex or `nprofile`.
#[derive(Subcommand)]
enum Group {
    /// The identity's groups.
    List {
        identity: i64,
    },
    /// A new group of the identity (its only admin) and up to 20 members.
    Create {
        identity: i64,
        name: String,
        /// What a member's device does with the group's messages once it leaves or is
        /// removed. Required, and fixed for the group's life.
        #[arg(long, value_enum)]
        history: Rule,
        members: Vec<String>,
    },
    /// Add members (admins only).
    Invite {
        identity: i64,
        group: String,
        #[arg(required = true)]
        members: Vec<String>,
    },
    /// Remove members (admins only).
    Remove {
        identity: i64,
        group: String,
        #[arg(required = true)]
        members: Vec<String>,
    },
    Members {
        identity: i64,
        group: String,
    },
    /// Invitations waiting for an answer.
    Invites {
        identity: i64,
    },
    /// Review then join in one step.
    Accept {
        identity: i64,
        invite: String,
    },
    /// Open an invitation without joining: its name, members and history rule. Nothing is
    /// sent but the replacement of the key package it used.
    Review {
        identity: i64,
        invite: String,
    },
    /// Join a reviewed invitation.
    Confirm {
        identity: i64,
        invite: String,
    },
    /// Groups left or removed from whose history this device kept (keep rule).
    Past {
        identity: i64,
    },
    /// Delete a past group's kept history from this device.
    Forget {
        identity: i64,
        group: String,
    },
    /// Forget an invitation; the inviter is not told.
    Decline {
        identity: i64,
        invite: String,
    },
    Leave {
        identity: i64,
        group: String,
    },
    /// Send a message, read from stdin (never an argument, so it stays out of shell history).
    /// May attach 1..=4 images via `--attach <file>` (encrypted via Marmot `encrypted-media-v2`).
    Send {
        identity: i64,
        group: String,
        #[arg(long)]
        channel: Option<String>,
        #[arg(long = "attach")]
        attach: Vec<PathBuf>,
    },
    /// Set the group's `0x800b` onion Blossom media servers (admins only).
    MediaServers {
        identity: i64,
        group: String,
        #[arg(required = true)]
        servers: Vec<String>,
    },
    /// Set or clear the group's encrypted `0x8002` Blossom avatar (admins only).
    #[command(subcommand)]
    Avatar(media::GroupAvatarCmd),
    /// The newest messages of a channel (default: the default channel).
    Show {
        identity: i64,
        group: String,
        #[arg(long)]
        channel: Option<String>,
        #[arg(long)]
        limit: Option<u32>,
        /// The `cursor` a previous page gave: older messages.
        #[arg(long)]
        before: Option<String>,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum Rule {
    /// Delete it from their device.
    Delete,
    /// They keep it, read-only.
    Keep,
}

/// Changing channels is for the group's admins.
#[derive(Subcommand)]
enum Channel {
    List {
        identity: i64,
        group: String,
    },
    Add {
        identity: i64,
        group: String,
        name: String,
    },
    Rename {
        identity: i64,
        group: String,
        channel: String,
        name: String,
    },
    Remove {
        identity: i64,
        group: String,
        channel: String,
    },
    /// A private channel: a separate group of the identity and these workspace members,
    /// listed in the workspace by name and a lock.
    Private {
        identity: i64,
        group: String,
        name: String,
        #[arg(required = true)]
        members: Vec<String>,
    },
}

/// Communities are public (never private). A community is named by `"34550:<hex>:<d>"` or
/// `naddr1…`; moderators are `npub`, hex or `nprofile`.
#[derive(Subcommand)]
enum Community {
    /// Known and tracked communities for the identity (joined first).
    List { identity: i64 },
    /// Full details and moderator lists for one community.
    Get { identity: i64, community: String },
    /// Create (or update) a public community and track it locally.
    Create {
        identity: i64,
        /// Short identifier (`d` tag, 1–64 non-whitespace chars without `:`).
        d: String,
        name: String,
        #[arg(long)]
        description: Option<String>,
        /// Additional moderator keys (`npub`, hex or `nprofile`). May be repeated.
        #[arg(long = "mod")]
        moderators: Vec<String>,
        /// Preferred onion relay URLs (`ws://….onion[:port]`). May be repeated.
        #[arg(long = "relay")]
        relays: Vec<String>,
    },
    /// Track a community locally so Feed connections follow its posts and moderation signals.
    Join { identity: i64, community: String },
    /// Stop tracking a community locally. Stored events are never deleted.
    Leave { identity: i64, community: String },
    /// Ranked top-level posts in a community under the identity's active moderation view.
    Posts {
        identity: i64,
        community: String,
        #[arg(long)]
        cursor: Option<String>,
        #[arg(long)]
        limit: Option<u32>,
    },
    /// A community post and its nested replies under the identity's active moderation view.
    Thread {
        identity: i64,
        community: String,
        post_id: String,
    },
    /// Publish a public top-level post or nested reply (`--reply-to`) in a community.
    Post {
        identity: i64,
        community: String,
        text: String,
        #[arg(long)]
        reply_to: Option<String>,
        /// Image files to upload and attach via NIP-92 `imeta` (up to 4).
        #[arg(long = "attach")]
        attach: Vec<PathBuf>,
    },
    /// Cast, change, or withdraw a `+` / `-` vote on a community post or reply.
    Vote {
        identity: i64,
        target: String,
        #[arg(value_enum)]
        vote: VoteArg,
    },
    /// Publish a NIP-72 moderator approval (kind 4550) for a post or reply.
    Approve {
        identity: i64,
        community: String,
        post_id: String,
    },
    /// Publish a NIP-56 report (kind 1984; moderator hide signal) for a post or reply.
    Report {
        identity: i64,
        community: String,
        post_id: String,
        #[arg(long, value_enum)]
        reason: Option<ReportReasonArg>,
        #[arg(long)]
        note: Option<String>,
    },
    /// Set the local moderation view for a community (client-side only, never deletes events).
    View {
        identity: i64,
        community: String,
        #[arg(value_enum)]
        view: ViewArg,
    },
    /// Locally add, remove, or reset a trusted moderator override for a community.
    Mod {
        identity: i64,
        community: String,
        moderator: String,
        #[arg(value_enum)]
        action: ModAction,
    },
    /// On-demand Oneshot fetch of a community's definition, posts, moderation signals and votes.
    Fetch { identity: i64, community: String },
    /// Discover recent public communities on Oneshot from one relay or all read relays.
    Discover {
        identity: i64,
        #[arg(long)]
        relay: Option<String>,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum VoteArg {
    Up,
    Down,
    None,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum ViewArg {
    AllExceptHidden,
    ApprovedOnly,
    Everything,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum ModAction {
    Add,
    Remove,
    Reset,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum ReportReasonArg {
    Nudity,
    Malware,
    Profanity,
    Illegal,
    Spam,
    Impersonation,
    Other,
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
        /// Receive direct messages here (published as the inbox relay list). Adding a relay
        /// again replaces its read, write and inbox flags.
        #[arg(long)]
        inbox: bool,
    },
    Remove {
        identity: i64,
        url: String,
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

/// Largest message read for `dm send`; the core refuses more than 16 KiB of text anyway.
const MAX_MESSAGE: u64 = 64 * 1024;

/// A DM's text: one line on a terminal, otherwise all of stdin (trailing newline dropped).
fn read_message() -> Result<String, Box<dyn std::error::Error>> {
    use std::io::{BufRead, Read};
    let stdin = std::io::stdin();
    let mut text = String::new();
    if stdin.is_terminal() {
        eprint!("Message: ");
        std::io::stderr().flush()?;
        stdin.lock().read_line(&mut text)?;
    } else {
        stdin
            .lock()
            .take(MAX_MESSAGE + 1)
            .read_to_string(&mut text)?;
        if text.len() as u64 > MAX_MESSAGE {
            return Err("message too long".into());
        }
    }
    let end = text.trim_end_matches(['\n', '\r']).len();
    text.truncate(end);
    Ok(text)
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

fn contacts(c: &mut Client, group: &str, sub: Contacts) -> Result<Value, ungov_ipc::ClientError> {
    match sub {
        Contacts::List { identity } => c.call(&format!("{group}.list"), &IdentityRef { identity }),
        Contacts::Add { identity, contact } => {
            c.call(&format!("{group}.add"), &Contact { identity, contact })
        }
        Contacts::Remove { identity, contact } => {
            c.call(&format!("{group}.remove"), &Contact { identity, contact })
        }
    }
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
        Cmd::Identity(Identity::Delete { id }) => {
            let passphrase = read_secret("Passphrase")?;
            c.call("identity.delete", &IdentityDelete { id, passphrase })?
        }
        Cmd::Identity(Identity::Import { label }) => {
            let ncryptsec = read_secret("ncryptsec")?;
            let passphrase = read_secret("Its passphrase")?;
            let p = IdentityImport {
                ncryptsec,
                passphrase,
                label,
            };
            c.call("identity.import", &p)?
        }
        Cmd::Identity(Identity::Share { id }) => {
            c.call("identity.share", &IdentityRef { identity: id })?
        }
        Cmd::Relay(Relay::Remove { identity, url }) => {
            c.call("relay.remove", &RelayRef { identity, url })?
        }
        Cmd::Post {
            identity,
            text,
            reply_to,
            attach,
        } => {
            if attach.len() > 4 {
                return Err("a note accepts at most 4 attachments".into());
            }
            let mut attachments = Vec::with_capacity(attach.len());
            for file in &attach {
                let uploaded =
                    media::upload_public_file(&mut c, identity, file, UploadPurpose::Post)?;
                attachments.push(UploadRef {
                    sha256: uploaded.sha256,
                    alt: None,
                });
            }
            c.call(
                "note.publish",
                &NotePublish {
                    identity,
                    content: text,
                    reply_to,
                    attachments,
                },
            )?
        }
        Cmd::Like { identity, id } => c.call(
            "reaction.set",
            &ReactionSet {
                identity,
                target: id,
                like: true,
            },
        )?,
        Cmd::Unlike { identity, id } => c.call(
            "reaction.set",
            &ReactionSet {
                identity,
                target: id,
                like: false,
            },
        )?,
        Cmd::Delete { identity, id } => c.call("event.delete", &EventRef { identity, id })?,
        Cmd::Feed {
            identity,
            author: Some(pubkey),
            cursor,
            limit,
            ..
        } => c.call(
            "feed.author",
            &AuthorPage {
                identity,
                pubkey,
                cursor,
                limit,
            },
        )?,
        Cmd::Feed {
            identity,
            relay,
            cursor,
            limit,
            ..
        } => {
            let method = if relay.is_some() {
                "feed.relay"
            } else {
                "feed.page"
            };
            c.call(
                method,
                &FeedPage {
                    identity,
                    url: relay,
                    cursor,
                    limit,
                },
            )?
        }
        Cmd::Thread { identity, id } => c.call("thread.get", &EventRef { identity, id })?,
        Cmd::Follow(sub) => contacts(&mut c, "follow", sub)?,
        Cmd::Mute(sub) => contacts(&mut c, "mute", sub)?,
        Cmd::Profile(Profile::Get { pubkey }) => c.call("profile.get", &KeyRef { pubkey })?,
        Cmd::Profile(Profile::Set {
            identity,
            name,
            about,
            avatar,
            banner,
        }) => {
            let picture = match avatar {
                Some(file) => {
                    let u =
                        media::upload_public_file(&mut c, identity, &file, UploadPurpose::Avatar)?;
                    Some(UploadRef {
                        sha256: u.sha256,
                        alt: None,
                    })
                }
                None => None,
            };
            let banner = match banner {
                Some(file) => {
                    let u =
                        media::upload_public_file(&mut c, identity, &file, UploadPurpose::Banner)?;
                    Some(UploadRef {
                        sha256: u.sha256,
                        alt: None,
                    })
                }
                None => None,
            };
            c.call(
                "profile.set",
                &ProfileSet {
                    identity,
                    name,
                    about,
                    picture,
                    banner,
                },
            )?
        }
        Cmd::Dm(Dm::Send {
            identity,
            peer,
            attach,
        }) => {
            if let Some(file) = attach {
                let upload_id = media::stage_file(&mut c, identity, &file)?;
                c.call(
                    "dm.send",
                    &DmSend {
                        identity,
                        peer,
                        text: String::new(),
                        attachment: Some(upload_id),
                    },
                )?
            } else {
                let text = read_message()?;
                c.call(
                    "dm.send",
                    &DmSend {
                        identity,
                        peer,
                        text,
                        attachment: None,
                    },
                )?
            }
        }
        Cmd::Dm(Dm::Show { identity, peer }) => c.call("dm.list", &DmRef { identity, peer })?,
        Cmd::Dm(Dm::List { identity }) => c.call("dm.conversations", &IdentityRef { identity })?,
        Cmd::Group(g) => group(&mut c, g)?,
        Cmd::Channel(ch) => channel(&mut c, ch)?,
        Cmd::Community(cm) => community(&mut c, cm)?,
        Cmd::Media(m) => media::run_media(&mut c, m)?,
        Cmd::Settings(s) => media::run_settings(&mut c, s)?,
        Cmd::Relay(Relay::List { identity }) => c.call("relay.list", &IdentityRef { identity })?,
        Cmd::Relay(Relay::Add {
            identity,
            url,
            no_read,
            no_write,
            inbox,
        }) => c.call(
            "relay.add",
            &RelayAdd {
                identity,
                url,
                read: !no_read,
                write: !no_write,
                inbox,
            },
        )?,
        #[cfg(feature = "dev")]
        Cmd::Dev(_) => unreachable!("handled in main"),
    })
}

fn group(c: &mut Client, cmd: Group) -> Result<Value, Box<dyn std::error::Error>> {
    Ok(match cmd {
        Group::List { identity } => c.call("group.list", &IdentityRef { identity })?,
        Group::Create {
            identity,
            name,
            history,
            members,
        } => c.call(
            "group.create",
            &GroupCreate {
                identity,
                name,
                history: match history {
                    Rule::Delete => HistoryRule::Delete,
                    Rule::Keep => HistoryRule::Keep,
                },
                members,
            },
        )?,
        Group::Review { identity, invite } => {
            c.call("group.review", &InviteRef { identity, invite })?
        }
        Group::Confirm { identity, invite } => {
            c.call("group.confirm", &InviteRef { identity, invite })?
        }
        Group::Past { identity } => c.call("group.past", &IdentityRef { identity })?,
        Group::Forget { identity, group } => {
            c.call("group.past_delete", &GroupRef { identity, group })?
        }
        Group::Invite {
            identity,
            group,
            members,
        } => c.call(
            "group.invite",
            &GroupMembers {
                identity,
                group,
                members,
            },
        )?,
        Group::Remove {
            identity,
            group,
            members,
        } => c.call(
            "group.remove",
            &GroupMembers {
                identity,
                group,
                members,
            },
        )?,
        Group::Members { identity, group } => {
            c.call("group.members", &GroupRef { identity, group })?
        }
        Group::Invites { identity } => c.call("group.invites", &IdentityRef { identity })?,
        Group::Accept { identity, invite } => {
            c.call("group.accept", &InviteRef { identity, invite })?
        }
        Group::Decline { identity, invite } => {
            c.call("group.decline", &InviteRef { identity, invite })?
        }
        Group::Leave { identity, group } => c.call("group.leave", &GroupRef { identity, group })?,
        Group::Send {
            identity,
            group,
            channel,
            attach,
        } => {
            if attach.len() > 4 {
                return Err("a group message accepts at most 4 attachments".into());
            }
            let text = read_message()?;
            let mut attachments = Vec::with_capacity(attach.len());
            for file in &attach {
                attachments.push(media::stage_file(c, identity, file)?);
            }
            c.call(
                "group.send",
                &GroupSend {
                    identity,
                    group,
                    channel,
                    text,
                    attachments,
                },
            )?
        }
        Group::MediaServers {
            identity,
            group,
            servers,
        } => c.call(
            "group.media_servers_set",
            &GroupMediaServersSet {
                identity,
                group,
                servers,
            },
        )?,
        Group::Avatar(media::GroupAvatarCmd::Set {
            identity,
            group,
            file,
        }) => {
            let upload_id = media::stage_file(c, identity, &file)?;
            c.call(
                "group.avatar_set",
                &GroupAvatarSet {
                    identity,
                    group,
                    upload_id: Some(upload_id),
                },
            )?
        }
        Group::Avatar(media::GroupAvatarCmd::Clear { identity, group }) => c.call(
            "group.avatar_set",
            &GroupAvatarSet {
                identity,
                group,
                upload_id: None,
            },
        )?,
        Group::Show {
            identity,
            group,
            channel,
            limit,
            before,
        } => c.call(
            "group.messages",
            &GroupPage {
                identity,
                group,
                channel,
                limit,
                before,
            },
        )?,
    })
}

fn channel(c: &mut Client, cmd: Channel) -> Result<Value, Box<dyn std::error::Error>> {
    Ok(match cmd {
        Channel::List { identity, group } => {
            c.call("channel.list", &GroupRef { identity, group })?
        }
        Channel::Add {
            identity,
            group,
            name,
        } => c.call(
            "channel.add",
            &ChannelAdd {
                identity,
                group,
                name,
            },
        )?,
        Channel::Rename {
            identity,
            group,
            channel,
            name,
        } => c.call(
            "channel.rename",
            &ChannelRename {
                identity,
                group,
                channel,
                name,
            },
        )?,
        Channel::Remove {
            identity,
            group,
            channel,
        } => c.call(
            "channel.remove",
            &ChannelRef {
                identity,
                group,
                channel,
            },
        )?,
        Channel::Private {
            identity,
            group,
            name,
            members,
        } => c.call(
            "channel.create_private",
            &ChannelPrivate {
                identity,
                group,
                name,
                members,
            },
        )?,
    })
}

fn community(c: &mut Client, cmd: Community) -> Result<Value, Box<dyn std::error::Error>> {
    Ok(match cmd {
        Community::List { identity } => c.call("community.list", &IdentityRef { identity })?,
        Community::Get {
            identity,
            community,
        } => c.call(
            "community.get",
            &CommunityRef {
                identity,
                community,
            },
        )?,
        Community::Create {
            identity,
            d,
            name,
            description,
            moderators,
            relays,
        } => c.call(
            "community.create",
            &CommunityCreate {
                identity,
                d,
                name,
                description,
                moderators,
                relays,
            },
        )?,
        Community::Join {
            identity,
            community,
        } => c.call(
            "community.join",
            &CommunityRef {
                identity,
                community,
            },
        )?,
        Community::Leave {
            identity,
            community,
        } => c.call(
            "community.leave",
            &CommunityRef {
                identity,
                community,
            },
        )?,
        Community::Posts {
            identity,
            community,
            cursor,
            limit,
        } => c.call(
            "community.posts",
            &CommunityPosts {
                identity,
                community,
                cursor,
                limit,
            },
        )?,
        Community::Thread {
            identity,
            community,
            post_id,
        } => c.call(
            "community.thread",
            &CommunityThreadRef {
                identity,
                community,
                post_id,
            },
        )?,
        Community::Post {
            identity,
            community,
            text,
            reply_to,
            attach,
        } => {
            if attach.len() > 4 {
                return Err("a community post accepts at most 4 attachments".into());
            }
            let mut attachments = Vec::with_capacity(attach.len());
            for file in &attach {
                let uploaded = media::upload_public_file(c, identity, file, UploadPurpose::Post)?;
                attachments.push(UploadRef {
                    sha256: uploaded.sha256,
                    alt: None,
                });
            }
            c.call(
                "community.post",
                &CommunityPostPublish {
                    identity,
                    community,
                    content: text,
                    reply_to,
                    attachments,
                },
            )?
        }
        Community::Vote {
            identity,
            target,
            vote,
        } => c.call(
            "community.vote",
            &CommunityVote {
                identity,
                target,
                vote: match vote {
                    VoteArg::Up => Vote::Up,
                    VoteArg::Down => Vote::Down,
                    VoteArg::None => Vote::None,
                },
            },
        )?,
        Community::Approve {
            identity,
            community,
            post_id,
        } => c.call(
            "community.approve",
            &CommunityApprove {
                identity,
                community,
                post_id,
            },
        )?,
        Community::Report {
            identity,
            community,
            post_id,
            reason,
            note,
        } => c.call(
            "community.report",
            &CommunityReport {
                identity,
                community,
                post_id,
                reason: reason.map(|r| match r {
                    ReportReasonArg::Nudity => ReportReason::Nudity,
                    ReportReasonArg::Malware => ReportReason::Malware,
                    ReportReasonArg::Profanity => ReportReason::Profanity,
                    ReportReasonArg::Illegal => ReportReason::Illegal,
                    ReportReasonArg::Spam => ReportReason::Spam,
                    ReportReasonArg::Impersonation => ReportReason::Impersonation,
                    ReportReasonArg::Other => ReportReason::Other,
                }),
                note,
            },
        )?,
        Community::View {
            identity,
            community,
            view,
        } => c.call(
            "community.view_set",
            &CommunityViewSet {
                identity,
                community,
                view: match view {
                    ViewArg::AllExceptHidden => ModerationView::AllExceptHidden,
                    ViewArg::ApprovedOnly => ModerationView::ApprovedOnly,
                    ViewArg::Everything => ModerationView::Everything,
                },
            },
        )?,
        Community::Mod {
            identity,
            community,
            moderator,
            action,
        } => c.call(
            "community.moderator_set",
            &CommunityModeratorSet {
                identity,
                community,
                moderator,
                trust: match action {
                    ModAction::Add => Some(true),
                    ModAction::Remove => Some(false),
                    ModAction::Reset => None,
                },
            },
        )?,
        Community::Fetch {
            identity,
            community,
        } => c.call(
            "community.fetch",
            &CommunityRef {
                identity,
                community,
            },
        )?,
        Community::Discover { identity, relay } => {
            c.call("community.discover", &CommunityDiscover { identity, relay })?
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Args, clap::Error> {
        Args::try_parse_from(std::iter::once("ungov-cli").chain(args.iter().copied()))
    }

    #[test]
    fn group_and_channel_commands_parse() {
        let a = parse(&[
            "group",
            "create",
            "1",
            "team",
            "--history",
            "delete",
            "npub1a",
            "npub1b",
        ])
        .unwrap();
        assert!(matches!(
            a.cmd,
            Cmd::Group(Group::Create { identity: 1, ref name, history: Rule::Delete, ref members })
                if name == "team" && members.len() == 2
        ));
        assert!(
            parse(&["group", "create", "1", "team", "npub1a"]).is_err(),
            "the history rule has no default"
        );
        assert!(parse(&["group", "create", "1", "t", "--history", "maybe"]).is_err());
        let a = parse(&["group", "review", "1", "ab"]).unwrap();
        assert!(matches!(
            a.cmd,
            Cmd::Group(Group::Review { identity: 1, .. })
        ));
        let a = parse(&["group", "show", "1", "ab", "--before", "5.0.00"]).unwrap();
        assert!(matches!(
            a.cmd,
            Cmd::Group(Group::Show { ref before, .. }) if before.as_deref() == Some("5.0.00")
        ));
        let a = parse(&["group", "send", "1", "ab", "--channel", "cd"]).unwrap();
        assert!(matches!(
            a.cmd,
            Cmd::Group(Group::Send { ref channel, .. }) if channel.as_deref() == Some("cd")
        ));
        assert!(
            parse(&["group", "send", "1", "ab", "the text"]).is_err(),
            "message text is never an argument"
        );
        assert!(parse(&["group", "invite", "1", "ab"]).is_err(), "no member");
        assert!(
            parse(&["channel", "private", "1", "ab", "board"]).is_err(),
            "no member"
        );
        let a = parse(&["channel", "rename", "1", "ab", "cd", "studio"]).unwrap();
        assert!(matches!(a.cmd, Cmd::Channel(Channel::Rename { .. })));
    }

    #[test]
    fn community_commands_parse() {
        let a = parse(&[
            "community",
            "create",
            "1",
            "rust",
            "Rust Lang",
            "--description",
            "Systems",
            "--mod",
            "npub1a",
            "--mod",
            "npub1b",
            "--relay",
            "ws://x.onion",
        ])
        .unwrap();
        assert!(matches!(
            a.cmd,
            Cmd::Community(Community::Create {
                identity: 1,
                ref d,
                ref name,
                ref description,
                ref moderators,
                ref relays,
            }) if d == "rust"
                && name == "Rust Lang"
                && description.as_deref() == Some("Systems")
                && moderators.len() == 2
                && relays.len() == 1
        ));
        let a = parse(&[
            "community",
            "post",
            "1",
            "naddr1x",
            "hello world",
            "--reply-to",
            "00",
        ])
        .unwrap();
        assert!(matches!(
            a.cmd,
            Cmd::Community(Community::Post {
                identity: 1,
                ref reply_to,
                ..
            }) if reply_to.as_deref() == Some("00")
        ));
        assert!(parse(&["community", "vote", "1", "00", "up"]).is_ok());
        assert!(parse(&["community", "vote", "1", "00", "down"]).is_ok());
        assert!(parse(&["community", "vote", "1", "00", "none"]).is_ok());
        assert!(parse(&["community", "vote", "1", "00", "maybe"]).is_err());
        assert!(parse(&["community", "view", "1", "c", "all-except-hidden"]).is_ok());
        assert!(parse(&["community", "view", "1", "c", "approved-only"]).is_ok());
        assert!(parse(&["community", "view", "1", "c", "everything"]).is_ok());
        assert!(parse(&["community", "view", "1", "c", "hidden"]).is_err());
        assert!(parse(&["community", "mod", "1", "c", "npub1a", "add"]).is_ok());
        assert!(parse(&["community", "mod", "1", "c", "npub1a", "remove"]).is_ok());
        assert!(parse(&["community", "mod", "1", "c", "npub1a", "reset"]).is_ok());
        assert!(parse(&["community", "report", "1", "c", "00", "--reason", "spam"]).is_ok());
        assert!(parse(&["community", "discover", "1", "--relay", "ws://x.onion"]).is_ok());
    }

    #[test]
    fn media_and_settings_commands_parse() {
        assert!(parse(&["media", "server", "list", "1"]).is_ok());
        assert!(
            parse(&[
                "media",
                "server",
                "add",
                "1",
                "http://x.onion",
                "--auth",
                "identity"
            ])
            .is_ok()
        );
        assert!(parse(&["media", "server", "remove", "1", "http://x.onion"]).is_ok());
        assert!(parse(&["media", "upload", "1", "a.jpg", "--purpose", "avatar"]).is_ok());
        assert!(
            parse(&[
                "media",
                "post-picture",
                "1",
                "Sunset",
                "a.jpg",
                "b.png",
                "--content",
                "nice",
                "--content-warning",
                "spoiler",
                "--alt",
                "sky"
            ])
            .is_ok()
        );
        assert!(parse(&["media", "fetch", "event", "1", "aa", "--ord", "0", "--auto"]).is_ok());
        assert!(parse(&["media", "fetch", "profile-picture", "1", "npub1x"]).is_ok());
        assert!(parse(&["media", "fetch", "profile-banner", "1", "npub1x"]).is_ok());
        assert!(parse(&["media", "fetch", "group", "1", "aa", "bb", "--ord", "1"]).is_ok());
        assert!(parse(&["media", "fetch", "group-avatar", "1", "aa"]).is_ok());
        assert!(parse(&["media", "fetch", "dm", "1", "cc"]).is_ok());
        assert!(parse(&["media", "save", "public", "1", "aa", "out.jpg"]).is_ok());
        assert!(parse(&["media", "save", "group", "1", "gg", "aa", "out.jpg"]).is_ok());
        assert!(parse(&["media", "save", "group-avatar", "1", "gg", "aa", "out.jpg"]).is_ok());
        assert!(parse(&["media", "save", "dm", "1", "dd", "aa", "out.jpg"]).is_ok());
        assert!(parse(&["media", "render", "public", "1", "aa", "--max-dim", "256"]).is_ok());
        assert!(parse(&["media", "delete", "1", "aa"]).is_ok());
        assert!(parse(&["media", "cache", "stats", "1"]).is_ok());
        assert!(parse(&["media", "cache", "clear", "1"]).is_ok());
        assert!(parse(&["post", "1", "hi", "--attach", "a.jpg", "--attach", "b.png"]).is_ok());
        assert!(parse(&["community", "post", "1", "c", "hi", "--attach", "a.jpg"]).is_ok());
        assert!(
            parse(&[
                "profile", "set", "1", "--avatar", "a.jpg", "--banner", "b.jpg"
            ])
            .is_ok()
        );
        assert!(parse(&["group", "send", "1", "aa", "--attach", "a.jpg"]).is_ok());
        assert!(parse(&["group", "media-servers", "1", "aa", "http://x.onion"]).is_ok());
        assert!(parse(&["group", "avatar", "set", "1", "aa", "a.jpg"]).is_ok());
        assert!(parse(&["group", "avatar", "clear", "1", "aa"]).is_ok());
        assert!(parse(&["dm", "send", "1", "npub1x", "--attach", "a.jpg"]).is_ok());
        assert!(parse(&["settings", "get"]).is_ok());
        assert!(
            parse(&[
                "settings",
                "set",
                "--media-auto-fetch-max-bytes",
                "1048576",
                "--media-auto-fetch-group-stream",
                "true",
                "--media-cache-max-mb",
                "512"
            ])
            .is_ok()
        );
    }
}
