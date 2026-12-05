//! Desktop UI (phase 5): an IPC client of `ungov-cored`. Holds no keys, opens no network
//! connections (INV-2). Fonts: see `fonts.rs`.

#[cfg(all(feature = "dev", not(debug_assertions)))]
compile_error!("INV-11: the `dev` feature must never be enabled in a release build");

mod communities;
mod dm;
mod feed;
mod fonts;
#[cfg(feature = "dev")]
mod frames;
mod groups;
mod ident;
mod identicon;
mod media;
mod relays;
mod settings;
mod setup;
mod text;
mod theme;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iced::keyboard::{self, Key, key::Named};
use iced::widget::{
    Column, Space, button, column, container, operation, row, rule, scrollable, stack,
    text as label, text_input,
};
use iced::{Alignment, Color, Element, Length, Subscription, Task, Theme};
use secrecy::SecretString;
use ungov_ipc::{
    Client, ClientError, Conversation, Conversations, DmRef, DmSend, IdentityInfo, IdentityRef,
    Network, NoParams, Notification, PassParams, Passphrase, Preset, Published, RelayAdd,
    RelayInfo, RelayRef, Settings, Status, VaultState, code,
};
use zeroize::Zeroizing;

use theme as t;

const PASS_ID: &str = "passphrase";
/// How long a call on the shared connection may wait for its answer: only to notice a daemon
/// that hangs. The slowest there is `relay.add` / `relay.remove`, which mine the relay list
/// under the daemon lock (tens of seconds at 24 bits), and other calls may wait behind them;
/// slow calls use `alone`, without a limit.
const TIMEOUT: Duration = Duration::from_secs(120);
/// Redraw (relative times) and reload the shown tab this often, also catching a reload that
/// was skipped because one was already running when `data.changed` came.
const TICK: Duration = Duration::from_secs(30);
// Display limits for outside text (sanitiser bounds).
const NAME_CHARS: usize = 64;
const NOTE_CHARS: usize = 4000;
const NOTE_LINES: usize = 40;
const REASON_CHARS: usize = 120;

// shortcut: one blocking Client behind a Mutex, requests serialised; fine because the daemon
// serialises requests too (DECISIONS 10.6). Calls run on threads of their own (`off_ui`).
#[derive(Clone)]
/// `None` once a call on it failed with an I/O or protocol error (a timeout among them):
/// calls queued behind it fail at once instead of reading a late answer as theirs.
struct Conn(Arc<Mutex<Option<Client>>>);

impl Conn {
    fn new(c: Client) -> Self {
        Conn(Arc::new(Mutex::new(Some(c))))
    }

    /// Run `f` on the client; an I/O or protocol failure retires it.
    fn with<T>(&self, f: impl FnOnce(&mut Client) -> Result<T, ClientError>) -> Result<T, Fail> {
        let mut slot = self
            .0
            .lock()
            .map_err(|_| Fail::Gone("client lock poisoned".into()))?;
        let c = slot
            .as_mut()
            .ok_or_else(|| Fail::Gone("the connection failed earlier".into()))?;
        let r = f(c);
        if matches!(r, Err(ClientError::Io(_) | ClientError::Protocol(_))) {
            *slot = None;
        }
        r.map_err(Fail::from)
    }
}

impl std::fmt::Debug for Conn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Conn")
    }
}

struct App {
    socket: PathBuf,
    conn: Option<Conn>,
    status: Option<Status>,
    screen: Screen,
    /// Goes up on every lock; an identity list asked for before the last lock is dropped.
    epoch: u64,
    /// Goes up on every connection: a notification read still running on a dead connection
    /// (calls run off the UI thread, so one can outlive it) must not tear down the new one.
    link: u64,
    /// The notification socket, to wake its blocked reader when the connection is left.
    watching: Option<std::os::unix::net::UnixStream>,
    /// A `vault.wipe` is with the daemon: its answer counts whatever the screen.
    wiping: bool,
}

enum Screen {
    Connecting,
    NoDaemon(String),
    /// First run: no vault yet.
    Create {
        pass: Zeroizing<String>,
        again: Zeroizing<String>,
        error: Option<String>,
        busy: bool,
    },
    Unlock {
        pass: Zeroizing<String>,
        error: Option<String>,
        busy: bool,
    },
    Home(Box<Home>),
    /// A wipe did not finish cleanly; the daemon has stopped. Final: nothing replaces it.
    WipeFailed(String),
}

struct Home {
    identities: Vec<Ident>,
    active: usize,
    feed: feed::Feed,
    /// The Discover tab: one relay's recent notes, with its own thread and profile.
    discover: feed::Feed,
    tab: Tab,
    switcher_open: bool,
    /// Belongs to the active identity: reset on every switch, so a draft or an open
    /// conversation never carries over to another identity.
    messages: dm::Messages,
    /// Belongs to the active identity, as `messages`.
    groups: groups::Groups,
    /// Belongs to the active identity, as `messages` and `groups`.
    communities: communities::Communities,
    relays: relays::Relays,
    manage: ident::Manage,
    /// Where Esc returns to from Identities.
    back: Tab,
    /// "Getting started" instead of the tabs: set when Home first opens with no identity.
    setup: bool,
    settings: settings::State,
    /// Images of the active identity, as `messages`: replaced on every switch.
    media: media::Media,
    /// The time animations are drawn at, refreshed every frame only while one runs.
    now: std::time::Instant,
}

impl Home {
    /// The active identity's hue: the window frame and every control acting as it.
    fn accent(&self) -> Color {
        self.identities
            .get(self.active)
            .map_or(t::HUES[0], |i| i.hue)
    }
}

/// The rail's tabs (guide 12.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Home,
    Messages,
    Groups,
    Communities,
    Discover,
    Relays,
    Settings,
    /// Opened from the identity switcher; no rail row and no Ctrl+number.
    Identities,
}

impl Tab {
    const ALL: [Tab; 7] = [
        Tab::Home,
        Tab::Messages,
        Tab::Groups,
        Tab::Communities,
        Tab::Discover,
        Tab::Relays,
        Tab::Settings,
    ];

    fn title(self) -> &'static str {
        match self {
            Tab::Home => "Home",
            Tab::Messages => "Messages",
            Tab::Groups => "Groups",
            Tab::Communities => "Communities",
            Tab::Discover => "Discover",
            Tab::Relays => "Relays",
            Tab::Settings => "Settings",
            Tab::Identities => "Identities",
        }
    }
}

/// Outside text is sanitised once, when it arrives.
struct Ident {
    id: i64,
    label: String,
    fingerprint: String,
    npub: String,
    hue: Color,
}

#[derive(Debug, Clone)]
enum Message {
    Retry,
    Connected(Result<(Conn, Status), String>),
    /// The notification connection is open (`status.subscribe`), with the status as of now.
    Watching(u64, Result<(Conn, Status), Fail>),
    /// One notification, read on the connection it came with; reading goes on from there.
    Notified(u64, Conn, Result<Notification, Fail>),
    /// Every `TICK`: redraw and reload the shown tab.
    Tick,
    /// A frame while an animation runs: its time.
    Animate(std::time::Instant),
    /// Dev only: a frame was drawn (frame-time measurement).
    #[cfg(feature = "dev")]
    Frame(std::time::Instant),
    PassChanged(Typed),
    Unlock,
    Unlocked(Result<(), Fail>),
    Identities(u64, Result<Vec<IdentityInfo>, Fail>),
    Select(usize),
    Feed(feed::FeedMsg),
    Discover(feed::FeedMsg),
    Groups(groups::GroupMsg),
    Communities(communities::CommunityMsg),
    Media(media::MediaMsg),
    MediaSet(settings::MediaSet),
    Tab(Tab),
    ToggleSwitcher,
    CloseSwitcher,
    Lock,
    Locked(Result<(), Fail>),
    Conversations(i64, Result<Conversations, Fail>),
    PeerInput(String),
    /// Message someone (from a profile or Following): the Messages tab, on that conversation.
    Write(String),
    /// Open a conversation by npub or nprofile.
    Open(String),
    ChatLoaded(i64, String, Result<Conversation, Fail>),
    DraftChanged(dm::Draft),
    DmPicks(media::PickMsg),
    Send,
    Sent(i64, String, dm::Draft, Result<Published, Fail>),
    RelaysLoaded(i64, Result<Vec<RelayInfo>, Fail>),
    RelayInput(String),
    /// Flags for the relay about to be added.
    NewFlags(relays::Flags),
    AddRelay,
    SetFlags(String, relays::Flags),
    /// Ask to remove a relay (`None`: keep it).
    AskRemove(Option<String>),
    RemoveRelay(String),
    /// An add, change or removal finished; `Some(url)`: an add of what the field held.
    RelaySaved(i64, Option<String>, Result<(), Fail>),
    IdentityName(String),
    CreateIdentity,
    /// The new identity, and whether its name was published (`profile.set`).
    Created(u64, Result<(IdentityInfo, bool), Fail>),
    /// Open an export or delete panel for an identity (`None`: close it).
    IdentityPanel(Option<(i64, ident::Kind)>),
    IdentityPass(Typed),
    /// Export or delete, whichever panel is open.
    IdentityGo,
    /// Share, profile and import on the Identities screen.
    Ident(ident::IdentMsg),
    Exported(u64, i64, Result<ungov_ipc::Exported, Fail>),
    Deleted(u64, i64, Result<(), Fail>),
    CopyKey,
    CreatePass(Typed),
    CreateAgain(Typed),
    CreateVault,
    VaultCreated(Result<(), Fail>),
    /// Leave "Getting started" (done or skipped).
    FinishSetup,
    /// Tab (`true`) or Shift+Tab between the Create screen's fields.
    FocusNext(bool),
    SettingsLoaded(Result<Settings, Fail>),
    SetPreset(Preset),
    SetRetention(Option<u32>),
    BridgesEdit(feed::EditAction),
    SaveBridges,
    SettingsSaved(Result<(), Fail>),
    /// First run: open the bridge editor while Tor is still connecting.
    ShowBridges,
    /// Open (`true`) or close the wipe panel.
    WipePanel(bool),
    WipePass(Typed),
    Wipe,
    VaultPassOld(Typed),
    VaultPassNew(Typed),
    VaultPassAgain(Typed),
    ChangeVaultPass,
    VaultPassChanged(u64, Result<(), Fail>),
    Wiped(Result<(), Fail>),
}

/// Passphrase text as typed. `Debug` never shows it (R-10; iced's debug tooling prints messages).
#[derive(Clone)]
struct Typed(Zeroizing<String>);

impl std::fmt::Debug for Typed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Typed(..)")
    }
}

/// A failed call, reduced to what the screens need. Never carries secrets.
#[derive(Debug, Clone)]
enum Fail {
    Gone(String),
    Locked,
    WrongPassphrase,
    Other(String),
}

impl From<ClientError> for Fail {
    fn from(e: ClientError) -> Self {
        match e {
            ClientError::Rpc(e) if e.code == code::LOCKED => Fail::Locked,
            ClientError::Rpc(e) if e.code == code::WRONG_PASSPHRASE => Fail::WrongPassphrase,
            ClientError::Rpc(e) => Fail::Other(text::line(&e.message, REASON_CHARS)),
            // The read timeout of the shared connection (see `TIMEOUT`).
            ClientError::Io(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                Fail::Gone(format!("it didn't answer within {} s", TIMEOUT.as_secs()))
            }
            e @ (ClientError::Io(_) | ClientError::Protocol(_)) => Fail::Gone(e.to_string()),
        }
    }
}

impl std::fmt::Display for Fail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Fail::Gone(e) => write!(f, "Lost the connection to ungov-cored: {e}"),
            Fail::Locked => f.write_str("The vault is locked."),
            Fail::WrongPassphrase => f.write_str("Wrong passphrase. Try again."),
            Fail::Other(e) => f.write_str(e),
        }
    }
}

fn call<P, R>(
    conn: &Conn,
    method: &'static str,
    params: P,
) -> impl Future<Output = Result<R, Fail>> + use<P, R>
where
    P: serde::Serialize + Send + 'static,
    R: serde::de::DeserializeOwned + Send + 'static,
{
    let conn = conn.clone();
    let work = off_ui(move || conn.with(|c| c.call(method, &params)));
    async move {
        work.await
            .unwrap_or_else(|| Err(Fail::Gone(WORKER_GONE.into())))
    }
}

const WORKER_GONE: &str = "a worker thread stopped";

/// Runs blocking work on a thread of its own. iced 0.14 polls every new task once on the UI
/// thread until it is pending ("run immediately available actions synchronously",
/// iced_winit 0.14.1 lib.rs:1320), so a future that blocks in that first poll (a socket call,
/// a sleep) froze the window: keys typed meanwhile arrived seconds later, all at once.
/// `None`: the thread could not start or panicked.
fn off_ui<T: Send + 'static>(
    f: impl FnOnce() -> T + Send + 'static,
) -> impl Future<Output = Option<T>> {
    let (tx, rx) = iced::futures::channel::oneshot::channel();
    let _ = std::thread::Builder::new()
        .name("ungov-app-call".into())
        .spawn(move || {
            let _ = tx.send(f());
        });
    async move { rx.await.ok() }
}

pub const UNSENT: &str = "The open conversation has a message that isn't sent yet. Send or \
     clear it, then choose Message again.";

pub const NAME_NOT_PUBLIC: &str =
    "Created, but its name isn't public yet. You can publish it later under Identities, Profile.";

/// Name hint at creation (owner: say plainly that a public name can be misused).
pub const NAME_HINT: &str = "Others see this name, and anyone can take the same one. Don't use \
     your real name or one you use elsewhere: it could be used to find or impersonate you. Each \
     identity is a separate key; relays can't link them to each other.";

/// A slow call (proof of work, fetching over Tor) on a connection of its own, so polling and
/// other calls on the shared one never wait behind it.
fn alone<P, R>(
    socket: PathBuf,
    method: &'static str,
    params: P,
) -> impl Future<Output = Result<R, Fail>> + use<P, R>
where
    P: serde::Serialize + Send + 'static,
    R: serde::de::DeserializeOwned + Send + 'static,
{
    let work = off_ui(move || {
        let mut c = Client::connect(&socket).map_err(|e| Fail::Gone(e.to_string()))?;
        c.call(method, &params).map_err(Fail::from)
    });
    async move {
        work.await
            .unwrap_or_else(|| Err(Fail::Gone(WORKER_GONE.into())))
    }
}

impl App {
    fn new(socket: PathBuf) -> (Self, Task<Message>) {
        let app = App {
            socket,
            conn: None,
            status: None,
            screen: Screen::Connecting,
            epoch: 0,
            link: 0,
            wiping: false,
            watching: None,
        };
        let task = Task::batch([app.connect(), Self::tick()]);
        (app, task)
    }

    fn connect(&self) -> Task<Message> {
        let socket = self.socket.clone();
        let work = off_ui(move || {
            let mut c = Client::connect(&socket).map_err(|e| e.to_string())?;
            // A daemon that stops answering must not hold this connection for ever: after a
            // timeout the connection is dropped (`lost`), never reused.
            c.set_read_timeout(Some(TIMEOUT))
                .map_err(|e| e.to_string())?;
            let status: Status = c
                .call("status.get", &NoParams {})
                .map_err(|e| e.to_string())?;
            Ok((Conn::new(c), status))
        });
        Task::perform(
            async move { work.await.unwrap_or_else(|| Err(WORKER_GONE.into())) },
            Message::Connected,
        )
    }

    /// Open the notification connection (guide 10.6): no polling, the daemon says when the
    /// status or the data changed. No read timeout there: silence is normal.
    fn watch(&self) -> Task<Message> {
        let (socket, link) = (self.socket.clone(), self.link);
        let work = off_ui(move || {
            let mut c = Client::connect(&socket).map_err(|e| Fail::Gone(e.to_string()))?;
            let status = c.subscribe().map_err(Fail::from)?;
            Ok((Conn::new(c), status))
        });
        Task::perform(
            async move {
                work.await
                    .unwrap_or_else(|| Err(Fail::Gone(WORKER_GONE.into())))
            },
            move |r| Message::Watching(link, r),
        )
    }

    fn tick() -> Task<Message> {
        Task::perform(off_ui(|| std::thread::sleep(TICK)), |_| Message::Tick)
    }

    /// Stop reading notifications on the old socket: its reader wakes with an error, dropped
    /// by the connection number.
    fn unwatch(&mut self) {
        if let Some(s) = self.watching.take() {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
    }

    /// Wait for the next notification, off the UI thread.
    fn next(link: u64, watcher: Conn) -> Task<Message> {
        let on = watcher.clone();
        let work = off_ui(move || on.with(Client::next_notification));
        Task::perform(
            async move {
                work.await
                    .unwrap_or_else(|| Err(Fail::Gone(WORKER_GONE.into())))
            },
            move |r| Message::Notified(link, watcher.clone(), r),
        )
    }

    /// Moves to the screen the vault state calls for, unless already there.
    fn follow_vault(&mut self, vault: VaultState) -> Task<Message> {
        match (vault, &self.screen) {
            (VaultState::None, Screen::Create { .. }) => Task::none(),
            (VaultState::None, _) => {
                self.epoch += 1;
                self.screen = Screen::Create {
                    pass: Zeroizing::default(),
                    again: Zeroizing::default(),
                    error: None,
                    busy: false,
                };
                operation::focus(setup::PASS_ID)
            }
            (VaultState::Locked, Screen::Unlock { .. }) => Task::none(),
            (VaultState::Locked, _) => {
                self.epoch += 1;
                self.screen = Screen::Unlock {
                    pass: Zeroizing::default(),
                    error: None,
                    busy: false,
                };
                operation::focus(PASS_ID)
            }
            (VaultState::Unlocked, Screen::Home(_)) => Task::none(),
            (VaultState::Unlocked, _) => self.load_identities(),
        }
    }

    fn load_identities(&mut self) -> Task<Message> {
        let Some(conn) = &self.conn else {
            return Task::none();
        };
        let epoch = self.epoch;
        Task::perform(call(conn, "identity.list", NoParams {}), move |r| {
            Message::Identities(epoch, r)
        })
    }

    /// Home, if `identity` is still the active one; replies for another identity are dropped.
    fn home_for(&mut self, identity: i64) -> Option<(&mut Home, i64)> {
        match &mut self.screen {
            Screen::Home(home)
                if home.identities.get(home.active).map(|i| i.id) == Some(identity) =>
            {
                Some((home, identity))
            }
            _ => None,
        }
    }

    /// Reload what the shown tab lists (Messages, Relays), and load the settings once where
    /// they are shown. Cheap local queries; one of each at a time.
    fn refresh_tab(&mut self) -> Task<Message> {
        let (Screen::Home(home), Some(conn)) = (&mut self.screen, &self.conn) else {
            return Task::none();
        };
        let st = &mut home.settings;
        // Needs no identity: Settings and first run's bridges work without one.
        let settings =
            if (home.tab == Tab::Settings || home.setup) && st.saved.is_none() && !st.loading {
                st.loading = true;
                Task::perform(
                    call(conn, "settings.get", NoParams {}),
                    Message::SettingsLoaded,
                )
            } else {
                Task::none()
            };
        let media = if matches!(&self.screen, Screen::Home(h) if h.tab == Tab::Settings) {
            self.load_media_settings()
        } else {
            Task::none()
        };
        Task::batch([settings, media, self.refresh_lists()])
    }

    fn refresh_lists(&mut self) -> Task<Message> {
        let (Screen::Home(home), Some(conn)) = (&mut self.screen, &self.conn) else {
            return Task::none();
        };
        let Some(identity) = home.identities.get(home.active).map(|i| i.id) else {
            return Task::none();
        };
        if home.tab == Tab::Home && !home.setup {
            return self.load_feed();
        }
        // Discover picks from the same list, and setup's relay step shows it; reading it is
        // local and cheap.
        if home.setup || matches!(home.tab, Tab::Relays | Tab::Discover) {
            let r = &mut home.relays;
            if r.loading {
                return Task::none();
            }
            r.loading = true;
            return Task::perform(
                call(conn, "relay.list", IdentityRef { identity }),
                move |res| Message::RelaysLoaded(identity, res),
            );
        }
        if home.tab == Tab::Groups {
            return self.groups_refresh();
        }
        if home.tab == Tab::Communities {
            return self.communities_refresh();
        }
        if home.tab != Tab::Messages {
            return Task::none();
        }
        let m = &mut home.messages;
        let mut tasks = Vec::new();
        if !m.list_loading {
            m.list_loading = true;
            tasks.push(Task::perform(
                call(conn, "dm.conversations", IdentityRef { identity }),
                move |r| Message::Conversations(identity, r),
            ));
        }
        if let Some(chat) = m.chat.as_mut().filter(|c| !c.loading) {
            chat.loading = true;
            let contact = chat.contact.clone();
            let params = DmRef {
                identity,
                peer: contact.clone(),
            };
            tasks.push(Task::perform(call(conn, "dm.list", params), move |r| {
                Message::ChatLoaded(identity, contact.clone(), r)
            }));
        }
        Task::batch(tasks)
    }

    /// `relay.add` is an upsert: it adds a relay or changes its flags, then the daemon
    /// republishes the identity's relay list.
    fn save_relay(&mut self, url: String, flags: relays::Flags, add: bool) -> Task<Message> {
        let (Screen::Home(home), Some(conn)) = (&mut self.screen, &self.conn) else {
            return Task::none();
        };
        let Some(identity) = home.identities.get(home.active).map(|i| i.id) else {
            return Task::none();
        };
        let r = &mut home.relays;
        if r.busy {
            return Task::none();
        }
        if !flags.read && !flags.write {
            r.error = Some("A relay must be read, write or both.".into());
            return Task::none();
        }
        r.busy = true;
        r.error = None;
        let params = RelayAdd {
            identity,
            url,
            read: flags.read,
            write: flags.write,
            inbox: flags.inbox,
        };
        let added = add.then_some(params.url.clone());
        Task::perform(call(conn, "relay.add", params), move |res| {
            Message::RelaySaved(identity, added.clone(), res)
        })
    }

    fn load_chat(&mut self, contact: String) -> Task<Message> {
        let (Screen::Home(home), Some(conn)) = (&mut self.screen, &self.conn) else {
            return Task::none();
        };
        let Some(identity) = home.identities.get(home.active).map(|i| i.id) else {
            return Task::none();
        };
        if let Some(chat) = home.messages.chat.as_mut().filter(|c| c.contact == contact) {
            chat.loading = true;
        }
        let params = DmRef {
            identity,
            peer: contact.clone(),
        };
        Task::perform(call(conn, "dm.list", params), move |r| {
            Message::ChatLoaded(identity, contact.clone(), r)
        })
    }

    /// Send the saved settings with one change; one change at a time. On a connection of its
    /// own: new bridges restart Tor in the daemon.
    fn save_settings(&mut self, change: impl FnOnce(&mut Settings)) -> Task<Message> {
        let Screen::Home(home) = &mut self.screen else {
            return Task::none();
        };
        let st = &mut home.settings;
        let Some(saved) = st.saved.as_ref().filter(|_| st.pending.is_none()) else {
            return Task::none();
        };
        let mut next = saved.clone();
        change(&mut next);
        if &next == saved {
            return Task::none();
        }
        st.pending = Some(next.clone());
        st.done = false;
        st.error = None;
        Task::perform(
            alone(self.socket.clone(), "settings.set", next),
            Message::SettingsSaved,
        )
    }

    /// A field of the passphrase change; the old buffer is wiped when its Zeroizing drops.
    fn vault_field(
        &mut self,
        field: fn(&mut settings::VaultPass) -> &mut Zeroizing<String>,
        s: Zeroizing<String>,
    ) -> Task<Message> {
        if let Screen::Home(home) = &mut self.screen
            && !home.settings.vault.busy
        {
            let v = &mut home.settings.vault;
            *field(v) = s;
            v.error = None;
            v.done = false;
        }
        Task::none()
    }

    fn lost(&mut self, why: String) -> Task<Message> {
        self.conn = None;
        self.status = None;
        // Whatever is still in flight on the old connections is now stale.
        self.link += 1;
        self.unwatch();
        if matches!(self.screen, Screen::WipeFailed(_)) {
            return Task::none();
        }
        self.screen = Screen::NoDaemon(why);
        Task::none()
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Retry => {
                self.screen = Screen::Connecting;
                self.connect()
            }
            Message::Connected(Ok((conn, status))) => {
                self.unwatch();
                self.conn = Some(conn);
                self.link += 1;
                let vault = status.vault;
                self.status = Some(status);
                Task::batch([self.follow_vault(vault), self.watch()])
            }
            Message::Connected(Err(e)) => self.lost(e),
            // From an earlier connection: says nothing about this one.
            Message::Watching(link, _) | Message::Notified(link, ..) if link != self.link => {
                Task::none()
            }
            Message::Watching(link, Ok((watcher, status)))
            | Message::Notified(link, watcher, Ok(Notification::Status(status))) => {
                if self.watching.is_none() {
                    // Not yet read from: the lock is free.
                    self.watching = watcher
                        .0
                        .lock()
                        .ok()
                        .and_then(|c| c.as_ref().and_then(|c| c.try_clone_socket().ok()));
                }
                let vault = status.vault;
                self.status = Some(status);
                Task::batch([
                    self.follow_vault(vault),
                    self.refresh_tab(),
                    Self::next(link, watcher),
                ])
            }
            Message::Notified(link, watcher, Ok(Notification::Data)) => {
                Task::batch([self.refresh_tab(), Self::next(link, watcher)])
            }
            Message::Watching(_, Err(e)) | Message::Notified(_, _, Err(e)) => {
                self.lost(e.to_string())
            }
            Message::Tick => Task::batch([self.refresh_tab(), Self::tick()]),
            Message::Animate(at) => {
                if let Screen::Home(home) = &mut self.screen {
                    home.now = at;
                }
                Task::none()
            }
            #[cfg(feature = "dev")]
            Message::Frame(at) => {
                frames::tick(at);
                Task::none()
            }
            Message::PassChanged(Typed(s)) => {
                if let Screen::Unlock { pass, error, .. } = &mut self.screen {
                    // The old buffer is wiped when the Zeroizing it was in drops. iced's own
                    // copies of the field are not (DECISIONS, residual risks).
                    *pass = s;
                    *error = None;
                }
                Task::none()
            }
            Message::Unlock => {
                let (Screen::Unlock { pass, busy, .. }, Some(conn)) =
                    (&mut self.screen, &self.conn)
                else {
                    return Task::none();
                };
                if *busy || pass.is_empty() {
                    return Task::none();
                }
                *busy = true;
                // Copied into an exact-size box; the old buffer is wiped when its Zeroizing drops.
                let secret = SecretString::from(pass.as_str());
                *pass = Zeroizing::default();
                let params = PassParams {
                    passphrase: Passphrase(secret),
                };
                Task::perform(call(conn, "vault.unlock", params), Message::Unlocked)
            }
            Message::Unlocked(Ok(())) => self.load_identities(),
            Message::Unlocked(Err(Fail::Gone(e))) => self.lost(e),
            Message::Unlocked(Err(e)) => {
                if let Screen::Unlock { error, busy, .. } = &mut self.screen {
                    *busy = false;
                    *error = Some(e.to_string());
                }
                operation::focus(PASS_ID)
            }
            Message::Identities(epoch, _) if epoch != self.epoch => Task::none(),
            Message::Identities(_, Ok(list)) => {
                let identities = ident::idents(list);
                let old_media = match &mut self.screen {
                    Screen::Home(h) => Some(std::mem::replace(
                        &mut h.media,
                        media::Media::new(self.socket.clone(), 0, false),
                    )),
                    _ => None,
                };
                // A late or repeated list never switches away from the identity the user chose.
                let (
                    chosen,
                    tab,
                    back,
                    switcher_open,
                    messages,
                    group_state,
                    community_state,
                    relay_tab,
                    feed_state,
                    discover,
                    mut manage,
                    setup,
                    settings,
                ) = match &mut self.screen {
                    Screen::Home(h) => (
                        h.identities.get(h.active).map(|i| i.id),
                        h.tab,
                        h.back,
                        h.switcher_open,
                        std::mem::take(&mut h.messages),
                        std::mem::take(&mut h.groups),
                        std::mem::take(&mut h.communities),
                        std::mem::take(&mut h.relays),
                        std::mem::take(&mut h.feed),
                        std::mem::replace(&mut h.discover, feed::Feed::discover()),
                        std::mem::take(&mut h.manage),
                        h.setup,
                        std::mem::take(&mut h.settings),
                    ),
                    _ => (
                        None,
                        Tab::Home,
                        Tab::Home,
                        false,
                        dm::Messages::default(),
                        groups::Groups::default(),
                        communities::Communities::default(),
                        relays::Relays::default(),
                        feed::Feed::default(),
                        feed::Feed::discover(),
                        ident::Manage::default(),
                        identities.is_empty(),
                        settings::State::default(),
                    ),
                };
                // A panel (and an exported key in it) goes with its identity.
                if manage
                    .panel
                    .as_ref()
                    .is_some_and(|p| !identities.iter().any(|i| i.id == p.id))
                {
                    manage.panel = None;
                }
                let active = chosen
                    .and_then(|c| identities.iter().position(|i| i.id == c))
                    .unwrap_or(0);
                let id = identities.get(active).map(|i| i.id);
                // The chosen identity is kept, so its conversation and draft are too; a vanished
                // one takes them with it.
                let (
                    messages,
                    mut group_state,
                    mut community_state,
                    relay_tab,
                    mut feed_state,
                    discover,
                ) = if id == chosen {
                    (
                        messages,
                        group_state,
                        community_state,
                        relay_tab,
                        feed_state,
                        discover,
                    )
                } else {
                    (
                        Default::default(),
                        Default::default(),
                        Default::default(),
                        Default::default(),
                        Default::default(),
                        feed::Feed::discover(),
                    )
                };
                // A refresh may have been in flight for the old screen; ask again.
                feed_state.loading = false;
                group_state.loading = false;
                group_state.channels_loading = false;
                if let Some(c) = &mut group_state.chat {
                    c.loading = false;
                }
                community_state.loading = false;
                community_state.detail_loading = false;
                community_state.posts_loading = false;
                if let communities::Pane::Thread(th) = &mut community_state.pane {
                    th.loading = false;
                }
                let auto_on = settings.auto_fetch();
                let media = old_media
                    .filter(|m| Some(m.identity()) == id)
                    .unwrap_or_else(|| {
                        media::Media::new(self.socket.clone(), id.unwrap_or(0), auto_on)
                    });
                self.screen = Screen::Home(Box::new(Home {
                    identities,
                    active,
                    feed: feed_state,
                    discover,
                    tab,
                    switcher_open,
                    messages,
                    groups: group_state,
                    communities: community_state,
                    relays: relay_tab,
                    manage,
                    back,
                    setup,
                    settings,
                    media,
                    now: std::time::Instant::now(),
                }));
                Task::batch([self.load_feed(), self.refresh_tab()])
            }
            Message::Identities(_, Err(Fail::Gone(e))) => self.lost(e),
            Message::Identities(_, Err(Fail::Locked)) => self.follow_vault(VaultState::Locked),
            Message::Identities(_, Err(e)) => self.lost(e.to_string()),
            Message::Select(i) => {
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                // A send in flight keeps its identity and conversation, so a failure can put
                // the text back where it was written.
                if home.messages.sending()
                    || home.groups.busy()
                    || home.communities.busy()
                    || home.posting()
                {
                    return Task::none();
                }
                if i >= home.identities.len() {
                    return Task::none();
                }
                home.active = i;
                home.feed = feed::Feed::default();
                home.discover = feed::Feed::discover();
                home.switcher_open = false;
                home.messages = dm::Messages::default();
                home.groups = groups::Groups::default();
                home.communities = communities::Communities::default();
                home.relays = relays::Relays::default();
                home.media = media::Media::new(
                    self.socket.clone(),
                    home.identities[i].id,
                    home.settings.auto_fetch(),
                );
                Task::batch([self.load_feed(), self.refresh_tab()])
            }
            Message::Tab(tab) => {
                if let Screen::Home(home) = &mut self.screen {
                    // Nothing opens behind "Getting started".
                    if home.setup {
                        return Task::none();
                    }
                    if tab == Tab::Identities && home.tab != Tab::Identities {
                        home.back = home.tab;
                    }
                    if tab != Tab::Identities {
                        // Leaving the screen drops an open panel and any key shown in it, and a
                        // half-typed import; never one with the daemon.
                        if !home.manage.panel.as_ref().is_some_and(ident::Panel::held) {
                            home.manage.panel = None;
                        }
                        if !home.manage.import.as_ref().is_some_and(|i| i.busy) {
                            home.manage.import = None;
                        }
                    }
                    if tab != Tab::Settings && !home.settings.vault.busy {
                        // Typed passphrases don't wait in memory for a return.
                        home.settings.vault = settings::VaultPass::default();
                    }
                    if tab != Tab::Settings && !home.settings.wiping() {
                        home.settings.wipe = None;
                    }
                    home.tab = tab;
                    home.switcher_open = false;
                }
                self.refresh_tab()
            }
            Message::ToggleSwitcher => {
                if let Screen::Home(home) = &mut self.screen {
                    home.switcher_open = !home.switcher_open;
                }
                Task::none()
            }
            // Esc: close the switcher, else leave a thread or profile.
            Message::CloseSwitcher => {
                if let Screen::Home(home) = &mut self.screen {
                    if home.media.lightbox.is_some() {
                        return home.media.update(media::MediaMsg::Close);
                    }
                    if home.setup {
                    } else if home.switcher_open {
                        home.switcher_open = false;
                    } else if home.tab == Tab::Home
                        && home.feed.posted.is_some()
                        && matches!(home.feed.view, feed::View::Feed)
                    {
                        home.feed.posted = None;
                    } else if home.tab == Tab::Groups {
                        home.groups.back();
                    } else if home.tab == Tab::Communities {
                        home.communities.back();
                    } else if home.tab == Tab::Settings {
                        // A wipe already sent can't be called back.
                        if !home.settings.wiping() {
                            home.settings.wipe = None;
                        }
                    } else if home.tab == Tab::Identities {
                        if home.manage.panel.as_ref().is_some_and(ident::Panel::held) {
                            return Task::none();
                        }
                        if home.manage.panel.take().is_none() {
                            home.tab = home.back;
                            return self.refresh_tab();
                        }
                    } else if let Some(pane) = match home.tab {
                        Tab::Home => Some(feed::Pane::Home),
                        Tab::Discover => Some(feed::Pane::Discover),
                        _ => None,
                    } {
                        return self.feed_update(pane, feed::FeedMsg::Back);
                    }
                }
                Task::none()
            }
            Message::Lock => {
                // A wipe in flight runs on; locking would only hide its answer.
                // A wipe, passphrase change or import in flight runs on regardless; locking
                // would only hide its answer (a changed passphrase never confirmed).
                let busy = matches!(&self.screen, Screen::Home(h)
                    if h.settings.vault.busy || h.manage.creating
                        || h.manage.import.as_ref().is_some_and(|i| i.busy));
                if self.wiping || busy {
                    return Task::none();
                }
                let (Screen::Home(_), Some(conn)) = (&self.screen, &self.conn) else {
                    return Task::none();
                };
                Task::perform(call(conn, "vault.lock", NoParams {}), Message::Locked)
            }
            Message::Conversations(identity, r) => {
                let Some((home, _)) = self.home_for(identity) else {
                    return Task::none();
                };
                let m = &mut home.messages;
                m.list_loading = false;
                match r {
                    Ok(c) => {
                        (m.list, m.more) = dm::list(c);
                        m.loaded = true;
                    }
                    Err(Fail::Gone(e)) => return self.lost(e),
                    Err(Fail::Locked) => return self.follow_vault(VaultState::Locked),
                    Err(e) => m.error = Some(e.to_string()),
                }
                Task::none()
            }
            Message::PeerInput(s) => {
                if let Screen::Home(home) = &mut self.screen {
                    let m = &mut home.messages;
                    // A field holds one line, laid out again on every frame: a long paste is
                    // refused, not kept (it made typing lag).
                    if s.chars().count() > dm::PEER_CHARS {
                        m.error = Some("That's too long for an npub or nprofile.".into());
                    } else {
                        m.peer_input = s;
                        m.error = None;
                    }
                }
                Task::none()
            }
            Message::Write(contact) => {
                let tab = self.update(Message::Tab(Tab::Messages));
                // Never drop or misdirect what was typed to someone else: their conversation
                // stays open, on screen, until it is sent or cleared.
                if let Screen::Home(home) = &mut self.screen
                    && let Some(c) = &home.messages.chat
                    && c.contact != contact
                    && c.peer.npub != contact
                    && (c.sending.is_some() || !c.draft.0.trim().is_empty())
                {
                    home.messages.error = Some(UNSENT.into());
                    return tab;
                }
                Task::batch([tab, self.update(Message::Open(contact))])
            }
            Message::Open(contact) => {
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                if contact.is_empty() || home.messages.sending() {
                    return Task::none();
                }
                // The open conversation again: refresh it, keeping its draft.
                if let Some(open) = home
                    .messages
                    .chat
                    .as_ref()
                    .filter(|c| c.contact == contact || c.peer.npub == contact)
                {
                    let open = open.contact.clone();
                    return self.load_chat(open);
                }
                home.messages.opening = Some(contact.clone());
                home.messages.error = None;
                self.load_chat(contact)
            }
            Message::ChatLoaded(identity, contact, r) => {
                let Some((home, _)) = self.home_for(identity) else {
                    return Task::none();
                };
                let m = &mut home.messages;
                let is_open = m.chat.as_ref().is_some_and(|c| c.contact == contact);
                let is_opening = m.opening.as_deref() == Some(contact.as_str());
                match r {
                    Err(Fail::Gone(e)) => return self.lost(e),
                    Err(Fail::Locked) => return self.follow_vault(VaultState::Locked),
                    Ok(c) if is_opening => {
                        m.opening = None;
                        if m.peer_input.trim() == contact {
                            m.peer_input.clear();
                        }
                        m.chat = Some(dm::chat(contact, c));
                        return operation::focus(dm::DRAFT_ID);
                    }
                    Ok(c) if is_open => {
                        if let Some(chat) = &mut m.chat {
                            dm::refresh(chat, c);
                        }
                    }
                    Err(e) if is_opening => {
                        m.opening = None;
                        m.error = Some(e.to_string());
                    }
                    Err(_) if is_open => {
                        if let Some(chat) = &mut m.chat {
                            chat.loading = false;
                        }
                    }
                    _ => {}
                }
                Task::none()
            }
            Message::DraftChanged(d) => {
                if let Screen::Home(home) = &mut self.screen
                    && let Some(chat) = &mut home.messages.chat
                {
                    if d.0.chars().count() > dm::DRAFT_CHARS {
                        chat.error = Some(format!(
                            "A message holds at most {} characters here.",
                            dm::DRAFT_CHARS
                        ));
                    } else {
                        chat.draft = d;
                        chat.error = None;
                    }
                }
                Task::none()
            }
            Message::DmPicks(m) => {
                if let Screen::Home(home) = &mut self.screen
                    && let Some(chat) = home.messages.chat.as_mut().filter(|c| c.sending.is_none())
                {
                    chat.picks.update(m, 1);
                    chat.error = None;
                }
                Task::none()
            }
            Message::Send => {
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                let Some(identity) = home.identities.get(home.active).map(|i| i.id) else {
                    return Task::none();
                };
                let Some(chat) = &mut home.messages.chat else {
                    return Task::none();
                };
                let image = !chat.picks.is_empty();
                if chat.sending.is_some() || (chat.draft.0.trim().is_empty() && !image) {
                    return Task::none();
                }
                if image && !chat.draft.0.trim().is_empty() {
                    chat.error = Some(dm::IMAGE_ALONE.into());
                    return Task::none();
                }
                let text = std::mem::take(&mut chat.draft);
                chat.sending = Some(text.clone());
                chat.sending_image = image;
                chat.error = None;
                let contact = chat.contact.clone();
                let mut params = DmSend {
                    identity,
                    peer: contact.clone(),
                    text: text.0.clone(),
                    attachment: None,
                };
                let done = move |r| Message::Sent(identity, contact.clone(), text.clone(), r);
                if image {
                    // Staged on a connection of its own; `dm.send` must run on the same one.
                    let picks = chat.picks.items.clone();
                    return Task::perform(
                        media::staged_then(self.socket.clone(), identity, picks, false, {
                            move |cl, ids| {
                                params.attachment = ids.into_iter().next();
                                Ok(cl.call("dm.send", &params)?)
                            }
                        }),
                        done,
                    );
                }
                // Finding the inbox over Tor and the proof of work can take tens of seconds: a
                // connection of its own keeps other calls from waiting behind it.
                Task::perform(alone(self.socket.clone(), "dm.send", params), done)
            }
            Message::Sent(identity, contact, text, r) => {
                // A reply for another identity or conversation is dropped; the message was still
                // sent, as the identity that sent it.
                let Some((home, _)) = self.home_for(identity) else {
                    return Task::none();
                };
                let Some(chat) = home.messages.chat.as_mut().filter(|c| c.contact == contact)
                else {
                    return Task::none();
                };
                chat.sending = None;
                chat.sending_image = false;
                match r {
                    Ok(_) => {
                        chat.picks = media::Picks::default();
                        self.load_chat(contact)
                    }
                    Err(Fail::Locked) => self.follow_vault(VaultState::Locked),
                    Err(e) => {
                        dm::restore(chat, text);
                        chat.error = Some(e.to_string());
                        Task::none()
                    }
                }
            }
            Message::RelaysLoaded(identity, res) => {
                let Some((home, _)) = self.home_for(identity) else {
                    return Task::none();
                };
                let r = &mut home.relays;
                r.loading = false;
                match res {
                    Ok(list) => {
                        // It has relays now: the "no relays yet" note is done.
                        if !list.is_empty() && home.manage.created == Some(identity) {
                            home.manage.created = None;
                        }
                        let r = &mut home.relays;
                        r.list = relays::rows(list);
                        r.loaded = true;
                    }
                    Err(Fail::Gone(e)) => return self.lost(e),
                    Err(Fail::Locked) => return self.follow_vault(VaultState::Locked),
                    Err(e) => r.error = Some(e.to_string()),
                }
                Task::none()
            }
            Message::RelayInput(s) => {
                if let Screen::Home(home) = &mut self.screen {
                    let r = &mut home.relays;
                    if s.chars().count() > relays::URL_CHARS {
                        r.error = Some("That's too long for a relay address.".into());
                    } else {
                        r.input = s;
                        r.error = None;
                    }
                }
                Task::none()
            }
            Message::NewFlags(f) => {
                if let Screen::Home(home) = &mut self.screen {
                    home.relays.flags = f;
                }
                Task::none()
            }
            Message::AddRelay => {
                let Screen::Home(home) = &self.screen else {
                    return Task::none();
                };
                let r = &home.relays;
                let Some(url) = relays::relay_url(&r.input) else {
                    return Task::none();
                };
                // A first relay also takes direct messages.
                let flags = if home.setup {
                    relays::Flags {
                        inbox: true,
                        ..relays::Flags::default()
                    }
                } else {
                    r.flags
                };
                self.save_relay(url, flags, true)
            }
            Message::SetFlags(url, flags) => self.save_relay(url, flags, false),
            Message::AskRemove(url) => {
                if let Screen::Home(home) = &mut self.screen {
                    home.relays.confirm = url;
                }
                Task::none()
            }
            Message::RemoveRelay(url) => {
                let (Screen::Home(home), Some(conn)) = (&mut self.screen, &self.conn) else {
                    return Task::none();
                };
                let Some(identity) = home.identities.get(home.active).map(|i| i.id) else {
                    return Task::none();
                };
                let r = &mut home.relays;
                if r.busy || r.confirm.as_deref() != Some(url.as_str()) {
                    return Task::none();
                }
                r.busy = true;
                r.error = None;
                Task::perform(
                    call::<_, bool>(conn, "relay.remove", RelayRef { identity, url }),
                    move |res| Message::RelaySaved(identity, None, res.map(|_| ())),
                )
            }
            Message::RelaySaved(identity, added, res) => {
                let Some((home, _)) = self.home_for(identity) else {
                    return Task::none();
                };
                let r = &mut home.relays;
                r.busy = false;
                match res {
                    Ok(()) => {
                        r.confirm = None;
                        // Only if it still holds what was added: never what was typed since.
                        if added.is_some_and(|u| r.input.trim() == u) {
                            r.input.clear();
                        }
                    }
                    Err(Fail::Gone(e)) => return self.lost(e),
                    Err(Fail::Locked) => return self.follow_vault(VaultState::Locked),
                    Err(e) => r.error = Some(e.to_string()),
                }
                self.refresh_tab()
            }
            // Leaving Home drops its identities and notes.
            Message::Locked(Ok(())) => self.follow_vault(VaultState::Locked),
            Message::Locked(Err(Fail::Gone(e))) => self.lost(e),
            // The next `status.changed` shows the true vault state.
            Message::Locked(Err(_)) => Task::none(),
            Message::CreatePass(Typed(s)) => {
                if let Screen::Create { pass, error, .. } = &mut self.screen {
                    *pass = s;
                    *error = None;
                }
                Task::none()
            }
            Message::CreateAgain(Typed(s)) => {
                if let Screen::Create { again, error, .. } = &mut self.screen {
                    *again = s;
                    *error = None;
                }
                Task::none()
            }
            Message::CreateVault => {
                let Screen::Create {
                    pass, again, busy, ..
                } = &mut self.screen
                else {
                    return Task::none();
                };
                if *busy || setup::pass_ok(pass, again).is_err() {
                    return Task::none();
                }
                *busy = true;
                // As for Unlock: copied into an exact-size box, the typed buffers wiped.
                let secret = SecretString::from(pass.as_str());
                *pass = Zeroizing::default();
                *again = Zeroizing::default();
                let params = PassParams {
                    passphrase: Passphrase(secret),
                };
                // Argon2id is tuned to about a second: a connection of its own.
                Task::perform(
                    alone(self.socket.clone(), "vault.create", params),
                    Message::VaultCreated,
                )
            }
            // Only the form that sent it: a late answer must not tear down a newer connection.
            Message::VaultCreated(_)
                if !matches!(self.screen, Screen::Create { busy: true, .. }) =>
            {
                Task::none()
            }
            Message::VaultCreated(Ok(())) => self.load_identities(),
            Message::VaultCreated(Err(Fail::Gone(e))) => self.lost(e),
            Message::VaultCreated(Err(e)) => {
                if let Screen::Create { error, busy, .. } = &mut self.screen {
                    *busy = false;
                    *error = Some(e.to_string());
                }
                // Another client may have created it meanwhile: `status.changed` follows the vault.
                operation::focus(setup::PASS_ID)
            }
            Message::FocusNext(true) => operation::focus_next(),
            Message::FocusNext(false) => operation::focus_previous(),
            Message::FinishSetup => {
                if let Screen::Home(home) = &mut self.screen {
                    home.setup = false;
                }
                Task::batch([self.load_feed(), self.refresh_tab()])
            }
            Message::SettingsLoaded(r) => {
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                let st = &mut home.settings;
                st.loading = false;
                match r {
                    Ok(s) => {
                        home.media.set_auto(s.media_auto_fetch_max_bytes > 0);
                        st.bridges =
                            iced::widget::text_editor::Content::with_text(&s.bridges.join("\n"));
                        st.saved = Some(s);
                        st.error = None;
                    }
                    Err(Fail::Gone(e)) => return self.lost(e),
                    Err(e) => st.error = Some(e.to_string()),
                }
                Task::none()
            }
            Message::SetPreset(preset) => self.save_settings(|s| s.preset = preset),
            Message::SetRetention(days) => self.save_settings(|s| s.retention_days = days),
            Message::SaveBridges => {
                let lines = match &self.screen {
                    Screen::Home(home) => home.settings.lines(),
                    _ => return Task::none(),
                };
                self.save_settings(|s| s.bridges = lines)
            }
            Message::BridgesEdit(feed::EditAction(a)) => {
                if let Screen::Home(home) = &mut self.screen {
                    let st = &mut home.settings;
                    // Sent text stays put until the daemon answers.
                    if st.pending.is_none() || !a.is_edit() {
                        if a.is_edit() {
                            st.done = false;
                            st.error = None;
                        }
                        st.bridges.perform(a);
                    }
                }
                Task::none()
            }
            Message::SettingsSaved(r) => {
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                let st = &mut home.settings;
                let Some(sent) = st.pending.take() else {
                    return Task::none();
                };
                match r {
                    Ok(()) => {
                        // After a bridges save: show the list as the daemon keeps it (no blank
                        // lines), so line numbers in a later error match. Any other save
                        // leaves unsaved edits in the editor alone.
                        if st
                            .saved
                            .as_ref()
                            .is_some_and(|old| old.bridges != sent.bridges)
                        {
                            st.bridges = iced::widget::text_editor::Content::with_text(
                                &sent.bridges.join("\n"),
                            );
                        }
                        st.saved = Some(sent);
                        st.done = true;
                    }
                    Err(Fail::Gone(e)) => return self.lost(e),
                    Err(e) => st.error = Some(e.to_string()),
                }
                let on = home.settings.auto_fetch();
                home.media.set_auto(on);
                Task::none()
            }
            Message::ShowBridges => {
                if let Screen::Home(home) = &mut self.screen {
                    home.settings.show_bridges = true;
                }
                Task::none()
            }
            Message::WipePanel(open) => {
                if let Screen::Home(home) = &mut self.screen
                    && !home.settings.wiping()
                {
                    // Closing drops the typed passphrase with the panel.
                    home.settings.wipe = open.then(settings::Wipe::default);
                    if open {
                        return operation::focus(settings::WIPE_ID);
                    }
                }
                Task::none()
            }
            Message::WipePass(Typed(s)) => {
                if let Screen::Home(home) = &mut self.screen
                    && let Some(w) = &mut home.settings.wipe
                    && !w.busy
                {
                    w.pass = s;
                    w.error = None;
                }
                Task::none()
            }
            Message::Wipe => {
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                let Some(w) = &mut home.settings.wipe else {
                    return Task::none();
                };
                if w.busy || w.pass.is_empty() {
                    return Task::none();
                }
                w.busy = true;
                w.error = None;
                let secret = SecretString::from(w.pass.as_str());
                w.pass = Zeroizing::default();
                let params = PassParams {
                    passphrase: Passphrase(secret),
                };
                self.wiping = true;
                // Argon2id in the daemon: a connection of its own.
                Task::perform(
                    alone(self.socket.clone(), "vault.wipe", params),
                    Message::Wiped,
                )
            }
            Message::VaultPassOld(Typed(s)) => self.vault_field(|v| &mut v.old, s),
            Message::VaultPassNew(Typed(s)) => self.vault_field(|v| &mut v.new, s),
            Message::VaultPassAgain(Typed(s)) => self.vault_field(|v| &mut v.again, s),
            Message::ChangeVaultPass => {
                let (socket, epoch) = (self.socket.clone(), self.epoch);
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                let v = &mut home.settings.vault;
                if v.busy || v.old.is_empty() || setup::pass_ok(&v.new, &v.again).is_err() {
                    return Task::none();
                }
                v.busy = true;
                v.error = None;
                let params = ungov_ipc::ChangePassphrase {
                    old: Passphrase(SecretString::from(v.old.as_str())),
                    new: Passphrase(SecretString::from(v.new.as_str())),
                };
                v.old = Zeroizing::default();
                v.new = Zeroizing::default();
                v.again = Zeroizing::default();
                // Argon2id twice in the daemon: a connection of its own.
                Task::perform(alone(socket, "vault.change_passphrase", params), move |r| {
                    Message::VaultPassChanged(epoch, r)
                })
            }
            Message::VaultPassChanged(epoch, _) if epoch != self.epoch => Task::none(),
            Message::VaultPassChanged(_, r) => {
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                let v = &mut home.settings.vault;
                if !v.busy {
                    return Task::none();
                }
                v.busy = false;
                match r {
                    Ok(()) => {
                        v.done = true;
                        Task::none()
                    }
                    Err(Fail::Gone(e)) => self.lost(e),
                    Err(Fail::Locked) => self.follow_vault(VaultState::Locked),
                    Err(e) => {
                        v.error = Some(e.to_string());
                        operation::focus(settings::VAULT_OLD_ID)
                    }
                }
            }
            // Only an answer to a wipe this app sent.
            Message::Wiped(_) if !self.wiping => Task::none(),
            Message::Wiped(r) => {
                self.wiping = false;
                match r {
                    // Everything is gone and the daemon is exiting: so does the app (12.3).
                    Ok(()) => iced::exit(),
                    // Nothing was deleted: the panel may try again.
                    Err(Fail::WrongPassphrase) => {
                        if let Screen::Home(home) = &mut self.screen
                            && let Some(w) = &mut home.settings.wipe
                        {
                            w.busy = false;
                            w.error = Some(Fail::WrongPassphrase.to_string());
                            return operation::focus(settings::WIPE_ID);
                        }
                        Task::none()
                    }
                    // Past the passphrase the daemon exits whatever happened: say so, finally.
                    Err(e) => {
                        let why = match e {
                            Fail::Gone(_) => "The connection closed during the wipe, so it may \
                                 not have finished."
                                .to_owned(),
                            e => format!("The wipe did not finish: {e}."),
                        };
                        self.screen = Screen::WipeFailed(why);
                        Task::none()
                    }
                }
            }
            Message::Feed(m) => self.feed_update(feed::Pane::Home, m),
            Message::Discover(m) => self.feed_update(feed::Pane::Discover, m),
            Message::IdentityName(s) => {
                if let Screen::Home(home) = &mut self.screen {
                    if ident::name_ok(&s) {
                        home.manage.name = s;
                        home.manage.error = None;
                    } else {
                        home.manage.error = Some(format!(
                            "A name is at most {} characters on one line.",
                            ident::NAME_CHARS
                        ));
                    }
                }
                Task::none()
            }
            Message::CreateIdentity => {
                let (Screen::Home(home), Some(conn)) = (&mut self.screen, &self.conn) else {
                    return Task::none();
                };
                let m = &mut home.manage;
                if m.creating || !ident::name_ok(&m.name) {
                    return Task::none();
                }
                m.creating = true;
                m.error = None;
                let name = m.name.trim();
                let params = ungov_ipc::IdentityCreate {
                    label: (!name.is_empty()).then(|| name.to_owned()),
                };
                let epoch = self.epoch;
                let (socket, name) = (self.socket.clone(), params.label.clone());
                let create = call::<_, IdentityInfo>(conn, "identity.create", params);
                // The name is public (the hint says so): saved as the profile at once. It
                // reaches the identity's write relays once there are any (core relay_add).
                let publish = async move {
                    let info = create.await?;
                    let published = match name {
                        None => true,
                        Some(name) => {
                            let p = ungov_ipc::ProfileSet {
                                identity: info.id,
                                name: Some(name),
                                about: None,
                                picture: None,
                                banner: None,
                            };
                            // Mines its proof of work: a connection of its own.
                            alone::<_, serde::de::IgnoredAny>(socket, "profile.set", p)
                                .await
                                .is_ok()
                        }
                    };
                    Ok((info, published))
                };
                Task::perform(publish, move |r| Message::Created(epoch, r))
            }
            Message::Created(epoch, _) if epoch != self.epoch => Task::none(),
            Message::Created(_, r) => {
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                let m = &mut home.manage;
                m.creating = false;
                match r {
                    Ok((info, published)) => {
                        m.created = Some(info.id);
                        m.name.clear();
                        if !published {
                            m.error = Some(NAME_NOT_PUBLIC.into());
                        }
                        self.load_identities()
                    }
                    Err(Fail::Gone(e)) => self.lost(e),
                    Err(Fail::Locked) => self.follow_vault(VaultState::Locked),
                    Err(e) => {
                        m.error = Some(e.to_string());
                        Task::none()
                    }
                }
            }
            Message::IdentityPanel(open) => {
                if let Screen::Home(home) = &mut self.screen {
                    // A delete already sent can't be called back: never look as if it were.
                    if home.manage.panel.as_ref().is_some_and(ident::Panel::held) {
                        return Task::none();
                    }
                    // Closing one, or opening another, drops the old one's passphrase and key.
                    home.manage.panel = open.map(|(id, kind)| ident::Panel::new(id, kind));
                    if let Some((id, kind)) = open {
                        return ident::open_panel(self, id, kind);
                    }
                }
                Task::none()
            }
            Message::Ident(m) => self.ident_update(m),
            Message::Groups(m) => self.groups_update(m),
            Message::Communities(m) => self.communities_update(m),
            Message::MediaSet(m) => self.media_settings(m),
            Message::Media(m) => match &mut self.screen {
                Screen::Home(home) => home.media.update(m),
                _ => Task::none(),
            },
            Message::IdentityPass(Typed(s)) => {
                if let Screen::Home(home) = &mut self.screen
                    && let Some(p) = &mut home.manage.panel
                {
                    p.pass = s;
                    p.error = None;
                }
                Task::none()
            }
            Message::IdentityGo => {
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                // Nothing of the identity may be on its way (a like or deletion mines too).
                let blocked = home.messages.sending()
                    || home.groups.busy()
                    || home.communities.busy()
                    || home.posting()
                    || !home.feed.busy.is_empty()
                    || !home.discover.busy.is_empty();
                let Some(p) = &mut home.manage.panel else {
                    return Task::none();
                };
                if p.busy || p.pass.is_empty() || p.key.is_some() {
                    return Task::none();
                }
                if !matches!(p.kind, ident::Kind::Export | ident::Kind::Delete) {
                    return Task::none();
                }
                if p.kind == ident::Kind::Delete && blocked {
                    return Task::none();
                }
                p.busy = true;
                p.error = None;
                let secret = SecretString::from(p.pass.as_str());
                p.pass = Zeroizing::default();
                let (id, epoch, socket) = (p.id, self.epoch, self.socket.clone());
                // scrypt in the daemon: a connection of its own, so other calls go on meanwhile.
                match p.kind {
                    ident::Kind::Export => {
                        let params = ungov_ipc::IdentityExport {
                            id,
                            passphrase: Passphrase(secret),
                        };
                        Task::perform(alone(socket, "identity.export", params), move |r| {
                            Message::Exported(epoch, id, r)
                        })
                    }
                    ident::Kind::Share | ident::Kind::Profile => Task::none(),
                    ident::Kind::Delete => {
                        let params = ungov_ipc::IdentityDelete {
                            id,
                            passphrase: Passphrase(secret),
                        };
                        Task::perform(alone(socket, "identity.delete", params), move |r| {
                            Message::Deleted(epoch, id, r)
                        })
                    }
                }
            }
            Message::Exported(epoch, ..) | Message::Deleted(epoch, ..) if epoch != self.epoch => {
                Task::none()
            }
            Message::Exported(_, id, r) => {
                let Some(p) = self.panel_for(id, ident::Kind::Export) else {
                    // Closed meanwhile: the key is dropped unseen.
                    return Task::none();
                };
                p.busy = false;
                match r {
                    Ok(mut e) => {
                        p.key = Some(ident::Secret(Zeroizing::new(std::mem::take(
                            &mut e.ncryptsec,
                        ))));
                    }
                    Err(Fail::Gone(e)) => return self.lost(e),
                    Err(Fail::Locked) => return self.follow_vault(VaultState::Locked),
                    Err(e) => {
                        p.error = Some(e.to_string());
                        return operation::focus(ident::PASS_ID);
                    }
                }
                Task::none()
            }
            Message::Deleted(_, id, r) => {
                let panel = self.panel_for(id, ident::Kind::Delete);
                match r {
                    Ok(()) => {
                        if let Screen::Home(home) = &mut self.screen {
                            if home.manage.panel.as_ref().is_some_and(|p| p.id == id) {
                                home.manage.panel = None;
                            }
                            if home.manage.created == Some(id) {
                                home.manage.created = None;
                            }
                        }
                        // The list arrives without it; if it was the active one, the first
                        // remaining identity becomes active and its screens start afresh.
                        self.load_identities()
                    }
                    Err(Fail::Gone(e)) => self.lost(e),
                    Err(Fail::Locked) => self.follow_vault(VaultState::Locked),
                    Err(e) => {
                        let Some(p) = panel else {
                            return Task::none();
                        };
                        p.busy = false;
                        p.error = Some(e.to_string());
                        operation::focus(ident::PASS_ID)
                    }
                }
            }
            Message::CopyKey => {
                let Screen::Home(home) = &self.screen else {
                    return Task::none();
                };
                match home.manage.panel.as_ref().and_then(|p| p.key.as_ref()) {
                    Some(key) => ident::copy(&key.0),
                    None => Task::none(),
                }
            }
        }
    }

    /// The open panel, if it still waits for this `kind` of answer for identity `id`. A panel
    /// closed and opened again meanwhile is not waiting: a late answer is dropped.
    fn panel_for(&mut self, id: i64, kind: ident::Kind) -> Option<&mut ident::Panel> {
        match &mut self.screen {
            Screen::Home(home) => home
                .manage
                .panel
                .as_mut()
                .filter(|p| p.id == id && p.kind == kind && p.busy),
            _ => None,
        }
    }

    fn view(&self) -> Element<'_, Message> {
        match &self.screen {
            Screen::Connecting => centred(column![label("Connecting to ungov-cored…").color(t::QUIET)]),
            Screen::NoDaemon(why) => centred(column![
                label("ungov-cored isn't running").size(t::TITLE).font(t::SANS_BOLD),
                label(
                    "The app talks only to the local daemon. Start it with ungov-cored, then retry. \
                     Expected its socket at:"
                )
                .line_height(t::LEADING),
                // Its own line: a path wraps only when it must, never at a `/` inside the prose.
                label(self.socket.display().to_string())
                    .font(t::MONO)
                    .size(t::META)
                    .wrapping(iced::widget::text::Wrapping::Glyph),
                label(text::line(why, REASON_CHARS)).size(t::META).color(t::QUIET),
                button(label("Retry"))
                    .padding([t::S2, t::S3])
                    .style(t::primary(t::HUES[0]))
                    .on_press(Message::Retry),
            ]),
            Screen::Create {
                pass,
                again,
                error,
                busy,
            } => setup::create_view(pass, again, error.as_deref(), *busy),
            Screen::Unlock { pass, error, busy } => {
                let input = text_input("Passphrase", pass)
                    .id(PASS_ID)
                    .secure(true)
                    .on_input(|s| Message::PassChanged(Typed(Zeroizing::new(s))))
                    .on_submit(Message::Unlock)
                    .padding(t::S2 + 2.0)
                    .size(t::BODY)
                    .style(t::input(t::HUES[0]));
                let mut col = column![
                    label("Unlock ungov").size(t::TITLE).font(t::SANS_BOLD),
                    label("Enter the passphrase of your vault.").color(t::QUIET),
                    input,
                ];
                if let Some(e) = error {
                    col = col.push(label(e.clone()).color(t::FAILED));
                }
                col = col.push(
                    button(label(if *busy { "Unlocking…" } else { "Unlock" }))
                        .padding([t::S2, t::S3])
                        .style(t::primary(t::HUES[0]))
                        .on_press_maybe((!*busy && !pass.is_empty()).then_some(Message::Unlock)),
                );
                centred(col)
            }
            Screen::Home(home) => self.home(home),
            Screen::WipeFailed(why) => centred(column![
                label("Wipe incomplete").size(t::TITLE).font(t::SANS_BOLD),
                label(why.as_str()).line_height(t::LEADING),
                label(
                    "ungov-cored has stopped. Whatever is left is in its data folder (by \
                     default ~/.local/share/ungov) and config file (~/.config/ungov/config.toml): \
                     check them and delete what remains by hand. Files ungov didn't make there \
                     were left alone."
                )
                .color(t::QUIET)
                .line_height(t::LEADING),
            ]),
        }
    }

    fn home<'a>(&'a self, home: &'a Home) -> Element<'a, Message> {
        let accent = home.accent();
        let memlock = self.status.as_ref().and_then(|s| s.memlock_low);
        if home.setup {
            let network = self.status.as_ref().map(|s| &s.network);
            return row![
                container(Space::new())
                    .width(t::BAND)
                    .height(Length::Fill)
                    .style(t::fill(accent)),
                setup::view(home, network, accent),
            ]
            .into();
        }
        row![
            container(Space::new())
                .width(t::BAND)
                .height(Length::Fill)
                .style(t::fill(accent)),
            container(rail(home))
                .width(t::RAIL)
                .height(Length::Fill)
                .style(t::raised),
            column![
                self.top_bar(home),
                rule::horizontal(1).style(line_rule),
                match media::lightbox(&home.media, accent) {
                    Some(lb) => stack![body(home, memlock), lb].into(),
                    None => body(home, memlock),
                }
            ]
            .width(Length::Fill),
        ]
        .into()
    }

    /// Shown on every tab: the identity the app acts as is never out of sight.
    fn top_bar<'a>(&'a self, home: &'a Home) -> Element<'a, Message> {
        let accent = home.accent();
        let who = home.identities.get(home.active).map_or_else(
            || row![],
            |a| {
                row![
                    label("Acting as").color(t::QUIET),
                    identicon(&a.npub, 18.0, Some(accent)),
                    name(label(&a.label).font(t::SANS_BOLD).color(accent)),
                    label(&a.fingerprint)
                        .font(t::MONO)
                        .size(t::META)
                        .color(t::QUIET)
                        .wrapping(iced::widget::text::Wrapping::None),
                ]
                .spacing(t::S2)
                .align_y(Alignment::Center)
            },
        );
        row![
            label(home.tab.title())
                .size(t::TITLE)
                .font(t::SANS_BOLD)
                .wrapping(iced::widget::text::Wrapping::None),
            Space::new().width(t::S4),
            who,
            Space::new().width(Length::Fill),
            self.network(),
        ]
        .align_y(Alignment::Center)
        .padding([t::S3, t::S4])
        .into()
    }

    fn subscription(&self) -> Subscription<Message> {
        let keys = match self.screen {
            Screen::Home(_) => keyboard::listen().filter_map(shortcut),
            Screen::Create { .. } => keyboard::listen().filter_map(tab_key),
            _ => Subscription::none(),
        };
        // Frames only while something moves: otherwise the window stays idle.
        let moving = match &self.screen {
            Screen::Home(h) => h
                .feed
                .posted
                .as_ref()
                .is_some_and(|p| p.shown.is_animating(h.now)),
            _ => false,
        };
        let animate = if moving {
            iced::window::frames().map(Message::Animate)
        } else {
            Subscription::none()
        };
        Subscription::batch([keys, animate, frame_log()])
    }

    fn network(&self) -> Element<'_, Message> {
        let (words, color) = match self.status.as_ref().map(|s| &s.network) {
            None | Some(Network::Off) => ("Tor off".to_owned(), t::QUIET),
            Some(Network::Bootstrapping { percent }) => (format!("Tor {percent}%"), t::QUEUED),
            Some(Network::Ready) => ("Tor ready".to_owned(), t::SENT),
            Some(Network::Offline { reason }) => (
                format!("Offline: {}", text::line(reason, REASON_CHARS)),
                t::FAILED,
            ),
        };
        label(words)
            .size(t::META)
            .color(color)
            .wrapping(iced::widget::text::Wrapping::None)
            .into()
    }
}

/// Identity switcher on top, then the tabs (or, while the switcher is open, the identity list),
/// then Lock at the bottom.
fn rail(home: &Home) -> Element<'_, Message> {
    let accent = home.accent();
    let mut top = Column::new().spacing(t::S1);
    if let Some(a) = home.identities.get(home.active) {
        top = top.push(
            button(
                row![
                    ident_entry(a, Some(accent)),
                    Space::new().width(Length::Fill),
                    label(if home.switcher_open { "▴" } else { "▾" }).color(t::QUIET),
                ]
                .align_y(Alignment::Center),
            )
            .width(Length::Fill)
            .padding(t::S2)
            .style(t::rail_item(true, accent))
            .on_press(Message::ToggleSwitcher),
        );
    } else {
        top = top.push(
            button(label("No identities yet. Create one").size(t::META))
                .width(Length::Fill)
                .padding(t::S2)
                .style(t::rail_item(home.tab == Tab::Identities, accent))
                .on_press(Message::Tab(Tab::Identities)),
        );
    }
    top = top.push(rule::horizontal(1).style(line_rule));

    if home.switcher_open {
        for (i, ident) in home.identities.iter().enumerate() {
            let is_active = i == home.active;
            top = top.push(
                button(ident_entry(ident, is_active.then_some(ident.hue)))
                    .width(Length::Fill)
                    .padding(t::S2)
                    .style(t::rail_item(is_active, ident.hue))
                    .on_press_maybe(
                        (!home.messages.sending()
                            && !home.groups.busy()
                            && !home.communities.busy()
                            && !home.posting())
                        .then_some(Message::Select(i)),
                    ),
            );
        }
        top = top.push(
            button(label("Manage identities"))
                .width(Length::Fill)
                .padding([t::S2, t::S3])
                .style(t::rail_item(home.tab == Tab::Identities, accent))
                .on_press(Message::Tab(Tab::Identities)),
        );
    } else {
        for (n, tab) in Tab::ALL.into_iter().enumerate() {
            let on = tab == home.tab;
            top = top.push(
                button(
                    row![
                        label(tab.title()),
                        Space::new().width(Length::Fill),
                        label(format!("Ctrl+{}", n + 1))
                            .size(t::META)
                            .color(t::QUIET),
                    ]
                    .align_y(Alignment::Center),
                )
                .width(Length::Fill)
                .padding([t::S2, t::S3])
                .style(t::rail_item(on, accent))
                .on_press(Message::Tab(tab)),
            );
        }
    }

    let lock = button(
        row![
            label("Lock"),
            Space::new().width(Length::Fill),
            label("Ctrl+L").size(t::META).color(t::QUIET),
        ]
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding([t::S2, t::S3])
    .style(t::rail_item(false, accent))
    .on_press(Message::Lock);

    column![scrollable(top).height(Length::Fill), lock]
        .spacing(t::S1)
        .padding(t::S2)
        .into()
}

/// Identicon, name and fingerprint; `ring` marks the user's active identity.
fn ident_entry(ident: &Ident, ring: Option<Color>) -> Element<'_, Message> {
    row![
        identicon(&ident.npub, 28.0, ring),
        column![
            name(label(&ident.label).font(t::SANS_BOLD).size(t::BODY)),
            label(&ident.fingerprint)
                .font(t::MONO)
                .size(t::META)
                .color(t::QUIET)
                .wrapping(iced::widget::text::Wrapping::None),
        ]
        .spacing(2),
    ]
    .spacing(t::S2)
    .align_y(Alignment::Center)
    .into()
}

fn body(home: &Home, memlock_low: Option<u64>) -> Element<'_, Message> {
    let content: Element<'_, Message> = match (home.tab, ()) {
        (Tab::Home, _) => return feed::view(home, feed::Pane::Home, home.accent()),
        (Tab::Discover, _) => return feed::view(home, feed::Pane::Discover, home.accent()),
        (Tab::Messages, _) => match home.identities.get(home.active) {
            Some(me) => return dm::view(&home.messages, &home.media, me, home.accent()),
            None => hint(
                "Create an identity first: open the identity switcher, then Manage identities.",
            ),
        },
        (Tab::Groups, _) => match home.identities.get(home.active) {
            Some(me) => return groups::view(&home.groups, &home.media, me, home.accent()),
            None => hint(
                "Create an identity first: open the identity switcher, then Manage identities.",
            ),
        },
        (Tab::Communities, _) => match home.identities.get(home.active) {
            Some(me) => {
                return communities::view(&home.communities, &home.media, me, home.accent());
            }
            None => hint(
                "Create an identity first: open the identity switcher, then Manage identities.",
            ),
        },
        (Tab::Relays, _) => match home.identities.get(home.active) {
            Some(me) => return relays::view(&home.relays, me, home.accent()),
            None => hint(
                "Create an identity first: open the identity switcher, then Manage identities.",
            ),
        },
        (Tab::Identities, _) => ident::view(home, home.accent()),
        (Tab::Settings, _) => settings::view(home, home.accent(), memlock_low),
    };
    scrollable(
        container(container(content).max_width(t::COLUMN))
            .padding([t::S3, t::S4])
            .width(Length::Fill),
    )
    .height(Length::Fill)
    .into()
}

/// Dev only: every frame, for the frame-time log (`frames.rs`).
#[cfg(feature = "dev")]
fn frame_log() -> Subscription<Message> {
    iced::window::frames().map(Message::Frame)
}

#[cfg(not(feature = "dev"))]
fn frame_log() -> Subscription<Message> {
    Subscription::none()
}

fn hint(words: &str) -> Element<'_, Message> {
    label(words).color(t::QUIET).line_height(t::LEADING).into()
}

/// Shortcuts on Home. iced 0.14 buttons take no keyboard focus, so these are the keyboard path.
fn shortcut(event: keyboard::Event) -> Option<Message> {
    let keyboard::Event::KeyPressed {
        key,
        modifiers,
        repeat: false,
        ..
    } = event
    else {
        return None;
    };
    match key.as_ref() {
        Key::Named(Named::Escape) => Some(Message::CloseSwitcher),
        Key::Character(c) if modifiers.command() => match c {
            "l" | "L" => Some(Message::Lock),
            _ => {
                let n: usize = c.parse().ok()?;
                Tab::ALL.get(n.checked_sub(1)?).map(|&t| Message::Tab(t))
            }
        },
        _ => None,
    }
}

/// The Create screen's two fields: Tab moves between them.
fn tab_key(event: keyboard::Event) -> Option<Message> {
    match event {
        keyboard::Event::KeyPressed {
            key: Key::Named(Named::Tab),
            modifiers,
            ..
        } => Some(Message::FocusNext(!modifiers.shift())),
        _ => None,
    }
}

fn line_rule(_: &Theme) -> rule::Style {
    rule::Style {
        color: t::LINE,
        radius: 0.0.into(),
        fill_mode: rule::FillMode::Full,
        snap: true,
    }
}

/// Text from outside, clipped to its own box: marks stacked above or below the line, or a tall
/// fallback glyph, can never draw over the fingerprint or the app's own labels.
fn user<'a>(t: iced::widget::Text<'a>) -> Element<'a, Message> {
    container(t).clip(true).into()
}

/// A name: one line, at most `NAME_WIDTH` wide, so the fingerprint beside it always shows.
fn name<'a>(t: iced::widget::Text<'a>) -> Element<'a, Message> {
    container(t.wrapping(iced::widget::text::Wrapping::None))
        .max_width(t::NAME_WIDTH)
        .clip(true)
        .into()
}

fn ago(created_at: u64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let s = now.saturating_sub(created_at);
    match s {
        0..60 => "now".into(),
        60..3600 => format!("{} min", s / 60),
        3600..86_400 => format!("{} h", s / 3600),
        _ => format!("{} d", s / 86_400),
    }
}

/// `ring`: the identity hue around the user's own active identity.
fn identicon<'a>(npub: &str, size: f32, ring: Option<Color>) -> Element<'a, Message> {
    let icon = identicon::of(npub);
    let cell = size / 5.0;
    let grid = Column::with_children(icon.cells.iter().map(|r| {
        iced::widget::Row::with_children(r.iter().map(|&on| {
            container(Space::new())
                .width(cell)
                .height(cell)
                .style(t::fill(if on { icon.color } else { Color::TRANSPARENT }))
                .into()
        }))
        .into()
    }));
    container(grid)
        .padding(2)
        .style(move |_| container::Style {
            background: Some(t::GROUND.into()),
            border: iced::Border {
                color: ring.unwrap_or(t::LINE),
                width: if ring.is_some() { 2.0 } else { 1.0 },
                radius: 4.0.into(),
            },
            ..container::Style::default()
        })
        .into()
}

fn centred<'a>(content: Column<'a, Message>) -> Element<'a, Message> {
    container(content.spacing(t::S3).max_width(400))
        .center(Length::Fill)
        .into()
}

/// The network sandbox (guide 12.1, phase 9 task 1): `ungov_sandbox::enter` replaces this
/// process with bubblewrap on the first run and checks the sandbox on the second. Creates the
/// daemon's socket directory if needed, so it can be bound before the daemon starts.
fn sandbox(socket: &std::path::Path) -> Result<ungov_sandbox::UiPaths, String> {
    if !ungov_sandbox::is_inner()
        && let Some(dir) = socket.parent()
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("socket directory: {e}"))?;
    }
    let paths = ungov_sandbox::UiPaths::from_env(socket).map_err(|e| e.to_string())?;
    ungov_sandbox::enter(&ungov_sandbox::Profile::Ui(paths.clone())).map_err(|e| e.to_string())?;
    Ok(paths)
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let mut first = args.next();
    if first.as_deref() == Some("--font-self-test".as_ref()) {
        return match fonts::self_test() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("ungov-app: font self-test failed: {e}");
                ExitCode::FAILURE
            }
        };
    }
    // Hidden `--sandbox-self-test [SOCKET]`: enter the sandbox, then prove it (probe.rs).
    let self_test = first.as_deref() == Some("--sandbox-self-test".as_ref());
    if self_test {
        first = args.next();
    }
    // `ungov-app [SOCKET]`; default as for the CLI.
    let socket = match first.map(PathBuf::from).or_else(ungov_ipc::default_socket) {
        Some(s) => s,
        None => {
            eprintln!("ungov-app: XDG_RUNTIME_DIR is not set; pass the daemon socket path");
            return ExitCode::FAILURE;
        }
    };
    let socket = match std::path::absolute(&socket) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("ungov-app: socket path: {e}");
            return ExitCode::FAILURE;
        }
    };
    if self_test && !ungov_sandbox::is_inner() {
        let c = ungov_sandbox::probe::control();
        println!(
            "{} {}: {}",
            if c.passed { "ok  " } else { "FAIL" },
            c.name,
            c.detail
        );
        if !c.passed {
            return ExitCode::FAILURE;
        }
    }
    let paths = match sandbox(&socket) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("ungov-app: {e}");
            return ExitCode::FAILURE;
        }
    };
    if self_test {
        let report = ungov_sandbox::self_test(&[paths.wayland, socket]);
        print!("{}", report.render());
        return if report.passed() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    #[cfg(feature = "dev")]
    frames::start();

    if let Err(e) = fonts::install() {
        eprintln!("ungov-app: {e}");
        return ExitCode::FAILURE;
    }
    let app = iced::application(move || App::new(socket.clone()), App::update, App::view)
        .title("ungov")
        .theme(|_: &App| t::theme())
        .subscription(App::subscription)
        .default_font(t::SANS)
        .window_size((1100.0, 720.0));
    match app.run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ungov-app: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(id: i64) -> IdentityInfo {
        IdentityInfo {
            id,
            label: Some(format!("i{id}")),
            npub: format!("npub1{id}"),
            fingerprint: "abcd ef01".into(),
        }
    }

    fn app_on_home() -> App {
        let mut app = App {
            socket: PathBuf::new(),
            conn: None,
            status: None,
            screen: Screen::Connecting,
            epoch: 0,
            link: 0,
            wiping: false,
            watching: None,
        };
        let _ = app.update(Message::Identities(0, Ok(vec![info(1), info(2)])));
        app
    }

    fn home(app: &App) -> &Home {
        match &app.screen {
            Screen::Home(h) => h,
            _ => panic!("not on Home"),
        }
    }

    #[test]
    fn tabs_switcher_and_late_lists_keep_the_users_choices() {
        let mut app = app_on_home();
        let _ = app.update(Message::Tab(Tab::Relays));
        let _ = app.update(Message::ToggleSwitcher);
        assert!(home(&app).switcher_open);
        let _ = app.update(Message::Select(1));
        let h = home(&app);
        assert_eq!((h.active, h.tab, h.switcher_open), (1, Tab::Relays, false));
        assert!(matches!(h.feed.notes, feed::Notes::Loading));

        // A late identity list, in another order, keeps the tab and the chosen identity.
        let _ = app.update(Message::Identities(0, Ok(vec![info(2), info(1), info(3)])));
        let h = home(&app);
        assert_eq!((h.identities[h.active].id, h.tab), (2, Tab::Relays));
    }

    #[test]
    fn communities_tab_resets_on_switch_and_blocks_while_busy() {
        let mut app = app_on_home();
        assert_eq!(Tab::ALL[3], Tab::Communities);
        let _ = app.update(Message::Tab(Tab::Communities));
        assert_eq!(home(&app).tab, Tab::Communities);
        home_mut(&mut app).communities.selected = Some("34550:aa:rust".into());
        home_mut(&mut app).communities.compose.sending = true;
        // Busy community action blocks switching identity.
        let _ = app.update(Message::Select(1));
        assert_eq!(home(&app).active, 0);
        // Once idle, switching resets community state so nothing carries over.
        home_mut(&mut app).communities.compose.sending = false;
        let _ = app.update(Message::Select(1));
        assert_eq!(home(&app).active, 1);
        assert!(home(&app).communities.selected.is_none());
    }

    #[test]
    fn locking_leaves_home() {
        let mut app = app_on_home();
        let _ = app.update(Message::Locked(Ok(())));
        assert!(matches!(app.screen, Screen::Unlock { .. }));
        // An identity list asked for before the lock does not bring Home back.
        let _ = app.update(Message::Identities(0, Ok(vec![info(1)])));
        assert!(matches!(app.screen, Screen::Unlock { .. }));
    }

    fn home_mut(app: &mut App) -> &mut Home {
        match &mut app.screen {
            Screen::Home(h) => h,
            _ => panic!("not on Home"),
        }
    }

    /// Opens a conversation with `contact` holding `draft`, as identity 1.
    fn with_chat(contact: &str, draft: &str) -> App {
        let mut app = app_on_home();
        let conv = Conversation {
            peer: ungov_ipc::Author {
                npub: "npub1bob".into(),
                name: Some("bob".into()),
                fingerprint: "1a2b 3c4d".into(),
                picture: None,
            },
            messages: vec![],
            more: false,
        };
        let mut chat = dm::chat(contact.into(), conv);
        chat.draft = dm::Draft(draft.into());
        home_mut(&mut app).messages.chat = Some(chat);
        app
    }

    fn chat(app: &App) -> Option<&dm::Chat> {
        home(app).messages.chat.as_ref()
    }

    #[test]
    fn switching_identity_closes_the_conversation_and_its_draft() {
        let mut app = with_chat("npub1bob", "half written");
        // A late identity list keeps them: the chosen identity did not change.
        let _ = app.update(Message::Identities(0, Ok(vec![info(1), info(2)])));
        assert_eq!(chat(&app).unwrap().draft.0, "half written");
        let _ = app.update(Message::Select(1));
        assert!(chat(&app).is_none());
    }

    #[test]
    fn send_replies_land_only_where_they_were_sent() {
        let mut app = with_chat("npub1bob", "");
        home_mut(&mut app).messages.chat.as_mut().unwrap().sending = Some(dm::Draft("hi".into()));
        let failed = || Err(Fail::Other("this contact has no inbox relays".into()));
        // Another identity's, or another conversation's, reply is dropped.
        let _ = app.update(Message::Sent(
            2,
            "npub1bob".into(),
            dm::Draft("x".into()),
            failed(),
        ));
        let _ = app.update(Message::Sent(
            1,
            "npub1eve".into(),
            dm::Draft("x".into()),
            failed(),
        ));
        assert!(chat(&app).unwrap().sending.is_some());
        assert_eq!(chat(&app).unwrap().draft.0, "");

        // A failure puts the text back in front of what was typed since, with the reason.
        home_mut(&mut app).messages.chat.as_mut().unwrap().draft = dm::Draft("more".into());
        let _ = app.update(Message::Sent(
            1,
            "npub1bob".into(),
            dm::Draft("hi".into()),
            failed(),
        ));
        let c = chat(&app).unwrap();
        assert!(c.sending.is_none());
        assert_eq!(c.draft.0, "hi more");
        assert!(c.error.as_deref().unwrap().contains("no inbox"));
    }

    #[test]
    fn delivery_lines() {
        let d = |queued, sent, failed| {
            dm::delivery(Some(ungov_ipc::Delivery {
                queued,
                sent,
                failed,
            }))
            .0
        };
        assert_eq!(d(2, 0, 0), "Queued");
        assert_eq!(d(1, 1, 1), "Sent to 1 of 3 relays");
        assert_eq!(d(0, 1, 0), "Sent to 1 of 1 relay");
        assert_eq!(d(0, 0, 2), "Couldn't be delivered to any relay");
        assert_eq!(dm::delivery(None).0, "Delivery unknown");
    }

    #[test]
    fn a_send_in_flight_holds_its_identity_and_conversation() {
        let mut app = with_chat("nprofile1bob", "");
        let _ = app.update(Message::DraftChanged(dm::Draft("hi".into())));
        let _ = app.update(Message::Send);
        assert!(chat(&app).unwrap().sending.is_some());
        let _ = app.update(Message::Select(1));
        let _ = app.update(Message::Open("npub1eve".into()));
        assert_eq!(home(&app).active, 0);
        assert!(home(&app).messages.opening.is_none());
        // A failure still finds its conversation and puts the text back.
        let _ = app.update(Message::Sent(
            1,
            "nprofile1bob".into(),
            dm::Draft("hi".into()),
            Err(Fail::Other("no inbox".into())),
        ));
        assert_eq!(chat(&app).unwrap().draft.0, "hi");
    }

    #[test]
    fn reopening_the_open_conversation_keeps_its_draft() {
        let mut app = with_chat("nprofile1bob", "half");
        // The list offers the npub of the conversation opened by nprofile.
        let _ = app.update(Message::Open("npub1bob".into()));
        assert!(home(&app).messages.opening.is_none());
        assert_eq!(chat(&app).unwrap().draft.0, "half");
    }

    #[test]
    fn only_public_key_forms_open_a_conversation() {
        assert_eq!(dm::contact(" npub1abc "), Some("npub1abc".into()));
        assert_eq!(dm::contact("nprofile1abc"), Some("nprofile1abc".into()));
        assert_eq!(
            dm::contact(&"ab".repeat(32)),
            None,
            "hex could be a secret key"
        );
        assert_eq!(dm::contact("nsec1abc"), None);
    }

    #[test]
    fn the_empty_list_hint_does_not_blink_while_refreshing() {
        let mut app = app_on_home();
        let empty = || {
            Ok(Conversations {
                conversations: vec![],
                more: false,
            })
        };
        assert!(
            !home(&app).messages.empty_hint(),
            "not before the first list"
        );
        let _ = app.update(Message::Conversations(1, empty()));
        assert!(home(&app).messages.empty_hint());
        home_mut(&mut app).messages.list_loading = true; // a refresh in flight
        assert!(home(&app).messages.empty_hint());
    }

    #[test]
    fn long_pastes_are_refused_and_keep_the_old_text() {
        let mut app = with_chat("npub1bob", "kept");
        let long = "x".repeat(dm::DRAFT_CHARS + 1);
        let _ = app.update(Message::DraftChanged(dm::Draft(long.clone())));
        assert_eq!(chat(&app).unwrap().draft.0, "kept");
        assert!(chat(&app).unwrap().error.is_some());
        let _ = app.update(Message::PeerInput(long));
        assert_eq!(home(&app).messages.peer_input, "");
        assert!(home(&app).messages.error.is_some());
        let _ = app.update(Message::PeerInput("npub1".into()));
        assert_eq!(home(&app).messages.peer_input, "npub1");
    }

    fn relay(url: &str, read: bool, write: bool, inbox: bool) -> RelayInfo {
        RelayInfo {
            url: url.into(),
            read,
            write,
            inbox,
            last_synced_at: None,
            queued: 0,
            failed: 0,
            last_error: Some("blocked: \u{202e}evil".into()),
            fail_streak: 0,
            inbox_error: None,
        }
    }

    #[test]
    fn relay_lists_follow_the_active_identity() {
        let mut app = app_on_home();
        let _ = app.update(Message::RelaysLoaded(
            2,
            Ok(vec![relay("ws://b.onion", true, true, false)]),
        ));
        assert!(
            !home(&app).relays.loaded,
            "another identity's list is dropped"
        );
        let _ = app.update(Message::RelaysLoaded(
            1,
            Ok(vec![relay("ws://a.onion", true, true, false)]),
        ));
        let r = &home(&app).relays;
        assert_eq!(r.list.len(), 1);
        assert_eq!(
            r.list[0].last_error.as_deref(),
            Some("blocked: evil"),
            "sanitised"
        );
        // "Has no relays yet" goes once the new identity has one.
        home_mut(&mut app).manage.created = Some(1);
        let _ = app.update(Message::RelaysLoaded(1, Ok(vec![])));
        assert_eq!(home(&app).manage.created, Some(1), "still no relays");
        let _ = app.update(Message::RelaysLoaded(
            1,
            Ok(vec![relay("ws://a.onion", true, true, false)]),
        ));
        assert_eq!(home(&app).manage.created, None);
        let _ = app.update(Message::Select(1));
        assert!(home(&app).relays.list.is_empty());
    }

    #[test]
    fn removing_a_relay_names_what_is_lost() {
        let list = relays::rows(vec![
            relay("ws://a.onion", true, true, true),
            relay("ws://b.onion", true, false, false),
        ]);
        let w = relays::remove_warning(&list, "ws://a.onion", "alice");
        assert!(w.contains("only relay alice publishes to"));
        assert!(w.contains("alice's only inbox relay"));
        assert!(!w.contains("reads from"), "b still reads");
        assert!(!w.contains("cancelled"), "nothing waiting");
        let mut list = list;
        list[1].queued = 2;
        let w = relays::remove_warning(&list, "ws://b.onion", "alice");
        assert!(!w.contains("only"));
        assert!(w.contains("waiting for it are cancelled"));
        assert!(w.contains("direct messages"));
    }

    #[test]
    fn only_onion_relay_addresses_are_offered() {
        let onion = "ws://abc.onion";
        assert_eq!(relays::relay_url(" ws://abc.onion "), Some(onion.into()));
        assert!(relays::relay_url("ws://abc.onion:80/x").is_some());
        assert!(
            relays::relay_url("wss://abc.onion").is_none(),
            "the daemon takes ws:// only"
        );
        assert!(relays::relay_url("ws://example.com").is_none());
        assert!(relays::relay_url("ws://abc.onion.example.com").is_none());
        assert!(relays::relay_url("http://abc.onion").is_none());
        assert!(relays::relay_url(&"ab".repeat(32)).is_none());

        let mut app = app_on_home();
        let _ = app.update(Message::RelayInput("x".repeat(relays::URL_CHARS + 1)));
        assert_eq!(home(&app).relays.input, "");
        assert!(home(&app).relays.error.is_some());
    }

    #[test]
    fn a_finished_add_keeps_what_was_typed_since() {
        let mut app = app_on_home();
        home_mut(&mut app).relays.input = "ws://next.onion".into();
        let _ = app.update(Message::RelaySaved(
            1,
            Some("ws://first.onion".into()),
            Ok(()),
        ));
        assert_eq!(home(&app).relays.input, "ws://next.onion");
        let _ = app.update(Message::RelaySaved(
            1,
            Some("ws://next.onion".into()),
            Ok(()),
        ));
        assert_eq!(home(&app).relays.input, "");
    }

    fn ipc_note(id: &str, author: &str, reply_to: Option<&str>) -> ungov_ipc::Note {
        ungov_ipc::Note {
            id: id.into(),
            kind: 1,
            author: ungov_ipc::Author {
                npub: author.into(),
                name: None,
                fingerprint: "abcd ef01".into(),
                picture: None,
            },
            created_at: 1,
            title: None,
            content_warning: None,
            content: "hi".into(),
            media: Vec::new(),
            reply_to: reply_to.map(Into::into),
            root: None,
            likes_followed: 0,
            likes_total_unverified: 0,
            replies_followed: 0,
            replies_total_unverified: 0,
            liked_by_me: false,
            truncated: false,
            delivery: None,
        }
    }

    fn paste(app: &mut App, target: feed::Target, text: &str) {
        let a = iced::widget::text_editor::Action::Edit(iced::widget::text_editor::Edit::Paste(
            std::sync::Arc::new(text.into()),
        ));
        let _ = app.update(Message::Feed(feed::FeedMsg::Edit(
            target,
            feed::EditAction(a),
        )));
    }

    #[test]
    fn a_failed_post_keeps_its_text_and_late_replies_are_dropped() {
        let mut app = app_on_home();
        paste(&mut app, feed::Target::Note, "hello world");
        let _ = app.update(Message::Feed(feed::FeedMsg::Post(feed::Target::Note)));
        assert!(home(&app).feed.compose.posting);
        let err = || Err(Fail::Other("relay said no".into()));
        // Another identity's reply changes nothing.
        let _ = app.update(Message::Feed(feed::FeedMsg::Posted(
            2,
            feed::Target::Note,
            err(),
        )));
        assert!(home(&app).feed.compose.posting);
        let _ = app.update(Message::Feed(feed::FeedMsg::Posted(
            1,
            feed::Target::Note,
            err(),
        )));
        let c = &home(&app).feed.compose;
        assert!(!c.posting);
        assert_eq!(c.content.text().trim_end(), "hello world");
        assert!(c.error.is_some());
    }

    #[test]
    fn a_reply_in_flight_holds_its_thread_box_and_identity() {
        let mut app = app_on_home();
        let _ = app.update(Message::Feed(feed::FeedMsg::OpenThread("a".into(), true)));
        paste(&mut app, feed::Target::Reply, "my reply");
        let _ = app.update(Message::Feed(feed::FeedMsg::Post(feed::Target::Reply)));
        assert!(home(&app).feed.posting());
        // Leaving, opening another thread, switching identity, typing: all held.
        let _ = app.update(Message::Feed(feed::FeedMsg::Back));
        let _ = app.update(Message::CloseSwitcher);
        let _ = app.update(Message::Feed(feed::FeedMsg::OpenThread("b".into(), false)));
        let _ = app.update(Message::Select(1));
        paste(&mut app, feed::Target::Reply, " more");
        assert_eq!(home(&app).active, 0);
        let feed::View::Thread(th) = &home(&app).feed.view else {
            panic!()
        };
        assert_eq!(th.id, "a");
        assert_eq!(th.reply.content.text().trim_end(), "my reply");
        // A failure puts it back in its own box.
        let r = Err(Fail::Other("no".into()));
        let _ = app.update(Message::Feed(feed::FeedMsg::Posted(
            1,
            feed::Target::Reply,
            r,
        )));
        let feed::View::Thread(th) = &home(&app).feed.view else {
            panic!()
        };
        assert!(!th.reply.posting && th.reply.error.is_some());
        assert_eq!(th.reply.content.text().trim_end(), "my reply");
    }

    #[test]
    fn a_note_longer_than_the_daemons_limit_is_refused() {
        let mut app = app_on_home();
        paste(&mut app, feed::Target::Note, "kept");
        paste(&mut app, feed::Target::Note, &"x".repeat(feed::MAX_NOTE));
        let c = &home(&app).feed.compose;
        assert_eq!(c.content.text().trim_end(), "kept");
        assert!(c.error.is_some());
    }

    #[test]
    fn switching_identity_clears_drafts_and_open_views() {
        let mut app = app_on_home();
        paste(&mut app, feed::Target::Note, "draft as alice");
        let _ = app.update(Message::Feed(feed::FeedMsg::OpenThread("n1".into(), true)));
        assert!(matches!(home(&app).feed.view, feed::View::Thread(_)));
        let _ = app.update(Message::Select(1));
        let f = &home(&app).feed;
        assert!(matches!(f.view, feed::View::Feed));
        assert!(f.compose.content.text().trim().is_empty());
    }

    #[test]
    fn threads_and_profiles_take_only_their_own_replies() {
        let mut app = app_on_home();
        let _ = app.update(Message::Feed(feed::FeedMsg::OpenThread(
            "root".into(),
            false,
        )));
        let view = ungov_ipc::ThreadView {
            root: "root".into(),
            notes: vec![
                ipc_note("root", "npub1x", None),
                ipc_note("r1", "npub11", Some("root")),
            ],
            more: false,
        };
        let _ = app.update(Message::Feed(feed::FeedMsg::ThreadLoaded(
            2,
            "root".into(),
            Ok(view.clone()),
        )));
        let _ = app.update(Message::Feed(feed::FeedMsg::ThreadLoaded(
            1,
            "other".into(),
            Ok(view.clone()),
        )));
        let feed::View::Thread(th) = &home(&app).feed.view else {
            panic!()
        };
        assert!(th.notes.is_empty());
        let _ = app.update(Message::Feed(feed::FeedMsg::ThreadLoaded(
            1,
            "root".into(),
            Ok(view),
        )));
        let feed::View::Thread(th) = &home(&app).feed.view else {
            panic!()
        };
        assert_eq!(th.notes.len(), 2);
        assert!(th.notes[1].1.mine, "npub11 is identity 1's npub");
        assert!(!th.notes[0].1.mine);
        // Esc goes back to the feed.
        let _ = app.update(Message::CloseSwitcher);
        assert!(matches!(home(&app).feed.view, feed::View::Feed));

        // A hex string never opens a profile (it could be a secret key).
        let _ = app.update(Message::Feed(feed::FeedMsg::OpenProfile("ab".repeat(32))));
        assert!(matches!(home(&app).feed.view, feed::View::Feed));
        let _ = app.update(Message::Feed(feed::FeedMsg::OpenProfile("npub12".into())));
        let feed::View::Profile(p) = &home(&app).feed.view else {
            panic!()
        };
        assert!(p.mine, "identity 2 is ours");
    }

    #[test]
    fn counts_put_people_you_follow_first() {
        assert_eq!(feed::counts("like", "likes", 0, 0), None);
        assert_eq!(
            feed::counts("like", "likes", 1, 1).unwrap(),
            "1 like from people you follow"
        );
        assert_eq!(
            feed::counts("reply", "replies", 2, 9).unwrap(),
            "2 replies from people you follow, 9 in all (unverified)"
        );
    }

    #[test]
    fn thread_depth_follows_replies_and_is_capped() {
        let mut list = vec![feed::note_view(ipc_note("root", "a", None), "me")];
        let mut parent = "root".to_string();
        for i in 0..10 {
            let id = format!("n{i}");
            list.push(feed::note_view(ipc_note(&id, "a", Some(&parent)), "me"));
            parent = id;
        }
        list.push(feed::note_view(
            ipc_note("orphan", "a", Some("missing")),
            "me",
        ));
        let d: Vec<usize> = feed::depths("root", list).iter().map(|(d, _)| *d).collect();
        assert_eq!(d[0], 0);
        assert_eq!(&d[1..4], &[1, 2, 3]);
        assert!(d.iter().all(|&x| x <= 6));
        assert_eq!(
            *d.last().unwrap(),
            1,
            "parent not in the thread: shown under the root"
        );
    }

    /// iced runs a new task's first poll on the UI thread; blocking work must never happen
    /// there (owner's report: typing froze for seconds while a status poll slept).
    #[test]
    fn blocking_work_never_runs_in_the_first_poll() {
        use iced::futures::FutureExt;
        let started = std::time::Instant::now();
        let mut work = Box::pin(off_ui(|| {
            std::thread::sleep(Duration::from_millis(300));
            7
        }));
        assert!((&mut work).now_or_never().is_none(), "pending at first");
        assert!(started.elapsed() < Duration::from_millis(100));
        assert_eq!(iced::futures::executor::block_on(work), Some(7));
    }

    /// A real (idle) notification connection, for messages that carry one.
    fn watcher() -> (tempfile::TempDir, std::os::unix::net::UnixListener, Conn) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let c = Client::connect(&path).unwrap();
        (dir, listener, Conn::new(c))
    }

    #[test]
    fn notifications_from_a_dead_connection_leave_the_new_one_alone() {
        let mut app = app_on_home();
        app.link = 2;
        let (_d, _l, w) = watcher();
        let _ = app.update(Message::Watching(1, Err(Fail::Gone("old socket".into()))));
        let _ = app.update(Message::Notified(
            1,
            w.clone(),
            Err(Fail::Gone("old socket".into())),
        ));
        assert!(matches!(app.screen, Screen::Home(_)));
        let _ = app.update(Message::Notified(
            2,
            w,
            Err(Fail::Gone("this socket".into())),
        ));
        assert!(matches!(app.screen, Screen::NoDaemon(_)));
    }

    #[test]
    fn status_and_data_notifications_drive_the_screens() {
        let mut app = app_on_home();
        let (_d, _l, w) = watcher();
        let _ = app.update(Message::Tab(Tab::Relays));
        let _ = app.update(Message::Notified(
            app.link,
            w.clone(),
            Ok(Notification::Data),
        ));
        assert_eq!(
            home(&app).tab,
            Tab::Relays,
            "data only reloads what is shown"
        );
        let locked = Status {
            vault: VaultState::Locked,
            network: Network::Off,
            memlock_low: None,
        };
        let _ = app.update(Message::Notified(
            app.link,
            w,
            Ok(Notification::Status(locked.clone())),
        ));
        assert!(matches!(app.screen, Screen::Unlock { .. }));
        assert_eq!(app.status, Some(locked));
    }

    #[test]
    fn nothing_from_before_a_lost_connection_counts() {
        let mut app = app_on_home();
        let (_d, _l, w) = watcher();
        let old = app.link;
        let _ = app.lost("timed out".into());
        // The old notification connection was still open: its news must not bring a dead
        // Unlock screen over "No daemon".
        let locked = Status {
            vault: VaultState::Locked,
            network: Network::Off,
            memlock_low: None,
        };
        let _ = app.update(Message::Notified(old, w, Ok(Notification::Status(locked))));
        assert!(matches!(app.screen, Screen::NoDaemon(_)));
    }

    #[test]
    fn a_failed_connection_is_never_used_again() {
        let (_d, listener, w) = watcher();
        drop(listener.accept().unwrap()); // the daemon side closes
        let r: Result<Status, Fail> = w.with(|c| c.call("status.get", &NoParams {}));
        assert!(matches!(r, Err(Fail::Gone(_))));
        let r: Result<Status, Fail> = w.with(|c| c.call("status.get", &NoParams {}));
        assert!(
            matches!(&r, Err(Fail::Gone(e)) if e.contains("failed earlier")),
            "{r:?}"
        );
    }

    #[test]
    fn a_daemon_that_stops_answering_is_lost_after_the_timeout() {
        let e = std::io::Error::from(std::io::ErrorKind::WouldBlock);
        let f = Fail::from(ClientError::Io(e));
        assert!(matches!(&f, Fail::Gone(w) if w.contains("120 s")), "{f:?}");
    }

    #[test]
    fn drafts_never_show_in_debug() {
        let m = Message::DraftChanged(dm::Draft("secret words".into()));
        assert!(!format!("{m:?}").contains("secret"));
        let a = iced::widget::text_editor::Action::Edit(iced::widget::text_editor::Edit::Paste(
            std::sync::Arc::new("secret words".into()),
        ));
        let m = Message::Feed(feed::FeedMsg::Edit(feed::Target::Note, feed::EditAction(a)));
        assert!(!format!("{m:?}").contains("secret"));
    }

    #[test]
    fn shortcuts() {
        let event = |key: Key, modifiers, repeat| keyboard::Event::KeyPressed {
            key: key.clone(),
            modified_key: key,
            physical_key: keyboard::key::Physical::Unidentified(
                keyboard::key::NativeCode::Unidentified,
            ),
            location: keyboard::Location::Standard,
            modifiers,
            text: None,
            repeat,
        };
        let press = |key, modifiers| event(key, modifiers, false);
        let ctrl = keyboard::Modifiers::CTRL;
        let ch = |c: &str| Key::Character(c.into());
        assert!(matches!(
            shortcut(press(ch("3"), ctrl)),
            Some(Message::Tab(Tab::Groups))
        ));
        assert!(matches!(
            shortcut(press(ch("4"), ctrl)),
            Some(Message::Tab(Tab::Communities))
        ));
        assert!(matches!(
            shortcut(press(ch("5"), ctrl)),
            Some(Message::Tab(Tab::Discover))
        ));
        assert!(matches!(
            shortcut(press(ch("7"), ctrl)),
            Some(Message::Tab(Tab::Settings))
        ));
        assert!(matches!(
            shortcut(press(ch("l"), ctrl)),
            Some(Message::Lock)
        ));
        assert!(shortcut(event(ch("l"), ctrl, true)).is_none());
        assert!(shortcut(press(ch("8"), ctrl)).is_none());
        assert!(shortcut(press(ch("0"), ctrl)).is_none());
        assert!(shortcut(press(ch("1"), keyboard::Modifiers::empty())).is_none());
        assert!(matches!(
            shortcut(press(
                Key::Named(Named::Escape),
                keyboard::Modifiers::empty()
            )),
            Some(Message::CloseSwitcher)
        ));
    }

    fn panel(app: &App) -> Option<&ident::Panel> {
        home(app).manage.panel.as_ref()
    }

    fn type_pass(app: &mut App, pass: &str) {
        let _ = app.update(Message::IdentityPass(Typed(Zeroizing::new(pass.into()))));
    }

    #[test]
    fn identities_opens_from_the_switcher_and_esc_returns() {
        let mut app = app_on_home();
        let _ = app.update(Message::Tab(Tab::Messages));
        let _ = app.update(Message::ToggleSwitcher);
        let _ = app.update(Message::Tab(Tab::Identities));
        assert_eq!(home(&app).tab, Tab::Identities);
        assert!(!home(&app).switcher_open);
        // Esc closes an open panel first, then goes back.
        let _ = app.update(Message::IdentityPanel(Some((2, ident::Kind::Export))));
        let _ = app.update(Message::CloseSwitcher);
        assert!(panel(&app).is_none());
        assert_eq!(home(&app).tab, Tab::Identities);
        let _ = app.update(Message::CloseSwitcher);
        assert_eq!(home(&app).tab, Tab::Messages);
    }

    #[test]
    fn an_exported_key_is_never_printed_and_goes_on_hide_leave_or_lock() {
        let mut app = app_on_home();
        let _ = app.update(Message::Tab(Tab::Identities));
        let _ = app.update(Message::IdentityPanel(Some((2, ident::Kind::Export))));
        type_pass(&mut app, "pw");
        let _ = app.update(Message::IdentityGo);
        let p = panel(&app).unwrap();
        assert!(
            p.busy && p.pass.is_empty(),
            "the passphrase is cleared once sent"
        );
        let done = Message::Exported(
            0,
            2,
            Ok(ungov_ipc::Exported {
                ncryptsec: "ncryptsec1canary".into(),
            }),
        );
        assert!(!format!("{done:?}").contains("canary"));
        let _ = app.update(done.clone());
        let key = panel(&app).unwrap().key.as_ref().unwrap();
        assert_eq!(key.0.as_str(), "ncryptsec1canary");
        assert!(!format!("{key:?}").contains("canary"));

        let _ = app.update(Message::IdentityPanel(None));
        assert!(panel(&app).is_none());
        // An answer for a panel closed meanwhile is dropped unseen.
        let _ = app.update(done.clone());
        assert!(panel(&app).is_none());

        let _ = app.update(Message::IdentityPanel(Some((2, ident::Kind::Export))));
        home_mut(&mut app).manage.panel.as_mut().unwrap().busy = true;
        let _ = app.update(done.clone());
        let _ = app.update(Message::Tab(Tab::Home));
        assert!(panel(&app).is_none());

        let _ = app.update(Message::Tab(Tab::Identities));
        let _ = app.update(Message::IdentityPanel(Some((2, ident::Kind::Export))));
        home_mut(&mut app).manage.panel.as_mut().unwrap().busy = true;
        let _ = app.update(done);
        let _ = app.update(Message::Locked(Ok(())));
        assert!(matches!(app.screen, Screen::Unlock { .. }));
    }

    #[test]
    fn a_wrong_passphrase_keeps_the_panel_open_with_the_reason() {
        let mut app = app_on_home();
        let _ = app.update(Message::Tab(Tab::Identities));
        let _ = app.update(Message::IdentityPanel(Some((2, ident::Kind::Delete))));
        type_pass(&mut app, "nope");
        let _ = app.update(Message::IdentityGo);
        let _ = app.update(Message::Deleted(0, 2, Err(Fail::WrongPassphrase)));
        let p = panel(&app).unwrap();
        assert!(!p.busy && p.pass.is_empty());
        assert_eq!(p.error.as_deref(), Some("Wrong passphrase. Try again."));
        assert_eq!(home(&app).identities.len(), 2);
    }

    #[test]
    fn deleting_the_active_identity_switches_and_starts_afresh() {
        let mut app = with_chat("nprofile1bob", "half");
        let hue_of_2 = home(&app).identities[1].hue;
        let _ = app.update(Message::Tab(Tab::Identities));
        let _ = app.update(Message::IdentityPanel(Some((1, ident::Kind::Delete))));
        type_pass(&mut app, "pw");
        let _ = app.update(Message::IdentityGo);
        let _ = app.update(Message::Deleted(0, 1, Ok(())));
        assert!(panel(&app).is_none());
        let _ = app.update(Message::Identities(0, Ok(vec![info(2)])));
        let h = home(&app);
        assert_eq!((h.active, h.identities[0].id), (0, 2));
        assert!(
            h.messages.chat.is_none(),
            "identity 1's conversation and draft are gone"
        );
        assert_eq!(h.tab, Tab::Identities);
        assert_eq!(h.accent(), hue_of_2, "the other identity keeps its colour");

        // Deleting the last one leaves the empty state.
        let _ = app.update(Message::Identities(0, Ok(vec![])));
        assert!(home(&app).identities.is_empty());
    }

    #[test]
    fn delete_waits_for_a_send_in_flight() {
        let mut app = with_chat("nprofile1bob", "");
        let _ = app.update(Message::DraftChanged(dm::Draft("hi".into())));
        let _ = app.update(Message::Send);
        let _ = app.update(Message::Tab(Tab::Identities));
        let _ = app.update(Message::IdentityPanel(Some((1, ident::Kind::Delete))));
        type_pass(&mut app, "pw");
        let _ = app.update(Message::IdentityGo);
        let p = panel(&app).unwrap();
        assert!(!p.busy);
        assert_eq!(p.pass.as_str(), "pw");
    }

    #[test]
    fn creating_checks_the_name_and_says_where_relays_go() {
        let mut app = app_on_home();
        let _ = app.update(Message::Tab(Tab::Identities));
        let _ = app.update(Message::IdentityName("carol".into()));
        let _ = app.update(Message::IdentityName("x".repeat(65)));
        let _ = app.update(Message::IdentityName("car\nol".into()));
        assert_eq!(home(&app).manage.name, "carol");
        assert!(home(&app).manage.error.is_some());
        let _ = app.update(Message::IdentityName("carol".into()));
        assert!(home(&app).manage.error.is_none());
        let _ = app.update(Message::Created(0, Ok((info(3), true))));
        let m = &home(&app).manage;
        assert_eq!(
            (m.created, m.name.as_str(), m.creating),
            (Some(3), "", false)
        );
        assert!(m.error.is_none(), "name published");
        // The identity exists even when its name could not be published: say so.
        let _ = app.update(Message::Created(0, Ok((info(4), false))));
        let m = &home(&app).manage;
        assert_eq!(m.created, Some(4));
        assert_eq!(m.error.as_deref(), Some(NAME_NOT_PUBLIC));
        assert!(ident::delete_warning("carol").contains("carol"));
    }

    #[test]
    fn a_late_export_never_fills_a_reopened_panel_and_keep_waits_for_a_delete() {
        let mut app = app_on_home();
        let _ = app.update(Message::Tab(Tab::Identities));
        let _ = app.update(Message::IdentityPanel(Some((2, ident::Kind::Export))));
        type_pass(&mut app, "pw");
        let _ = app.update(Message::IdentityGo);
        let _ = app.update(Message::IdentityPanel(None));
        let _ = app.update(Message::IdentityPanel(Some((2, ident::Kind::Export))));
        let _ = app.update(Message::Exported(
            0,
            2,
            Ok(ungov_ipc::Exported {
                ncryptsec: "ncryptsec1late".into(),
            }),
        ));
        assert!(panel(&app).unwrap().key.is_none());

        let _ = app.update(Message::IdentityPanel(Some((2, ident::Kind::Delete))));
        type_pass(&mut app, "pw");
        let _ = app.update(Message::IdentityGo);
        let _ = app.update(Message::IdentityPanel(None));
        let _ = app.update(Message::CloseSwitcher);
        assert!(
            panel(&app).unwrap().held(),
            "a delete underway is not called off"
        );
    }

    fn page(ids: &[&str], next: Option<&str>) -> ungov_ipc::Page {
        ungov_ipc::Page {
            notes: ids.iter().map(|id| ipc_note(id, "npub1x", None)).collect(),
            next: next.map(Into::into),
        }
    }

    fn ids(notes: &feed::Notes) -> Vec<String> {
        match notes {
            feed::Notes::Loaded(l) => l.iter().map(|n| n.id.clone()).collect(),
            _ => vec![],
        }
    }

    const A: &str = "ws://a.onion";

    fn discovering() -> App {
        let mut app = app_on_home();
        let _ = app.update(Message::Tab(Tab::Discover));
        assert!(home(&app).discover.relay.is_none() && !home(&app).discover.reading);
        let _ = app.update(Message::Discover(feed::FeedMsg::Browse(A.into())));
        // Choosing reads nothing (the pick list also moves on Ctrl+wheel): Read does.
        assert!(!home(&app).discover.reading);
        let _ = app.update(Message::Discover(feed::FeedMsg::Refresh));
        assert!(home(&app).discover.reading);
        app
    }

    #[test]
    fn discover_takes_only_answers_for_its_relay_and_identity_and_pages() {
        let mut app = discovering();
        let d = |m| Message::Discover(m);
        let _ = app.update(d(feed::FeedMsg::RelayLoaded(
            1,
            "ws://b.onion".into(),
            false,
            Ok(page(&["x"], None)),
        )));
        let _ = app.update(d(feed::FeedMsg::RelayLoaded(
            2,
            A.into(),
            false,
            Ok(page(&["x"], None)),
        )));
        assert!(ids(&home(&app).discover.notes).is_empty());
        let _ = app.update(d(feed::FeedMsg::RelayLoaded(
            1,
            A.into(),
            false,
            Ok(page(&["n1", "n2"], Some("c"))),
        )));
        let f = &home(&app).discover;
        assert_eq!(
            (ids(&f.notes), f.reading, f.next.as_deref()),
            (vec!["n1".to_owned(), "n2".into()], false, Some("c"))
        );
        // The next page overlaps the last: shown once.
        let _ = app.update(d(feed::FeedMsg::RelayLoaded(
            1,
            A.into(),
            true,
            Ok(page(&["n2", "n3"], None)),
        )));
        let f = &home(&app).discover;
        assert_eq!(ids(&f.notes), ["n1", "n2", "n3"]);
        assert!(f.next.is_none());
        assert!(
            ids(&home(&app).feed.notes).is_empty(),
            "Home's list untouched"
        );
    }

    #[test]
    fn a_like_in_discover_marks_discover_and_back_stays_there() {
        let mut app = discovering();
        let epoch = home(&app).feed.epoch;
        let _ = app.update(Message::Feed(feed::FeedMsg::Loaded(
            1,
            epoch,
            feed::Load::Refresh,
            Ok(page(&["n1"], None)),
        )));
        let _ = app.update(Message::Discover(feed::FeedMsg::RelayLoaded(
            1,
            A.into(),
            false,
            Ok(page(&["n1"], None)),
        )));
        let _ = app.update(Message::Discover(feed::FeedMsg::Like("n1".into(), true)));
        let _ = app.update(Message::Discover(feed::FeedMsg::Liked(
            1,
            "n1".into(),
            true,
            Ok(Published { id: None }),
        )));
        let liked = |n: &feed::Notes| match n {
            feed::Notes::Loaded(l) => l[0].liked_by_me,
            _ => panic!(),
        };
        assert!(liked(&home(&app).discover.notes));
        assert!(!liked(&home(&app).feed.notes));

        let _ = app.update(Message::Discover(feed::FeedMsg::OpenThread(
            "n1".into(),
            false,
        )));
        assert!(matches!(home(&app).discover.view, feed::View::Thread(_)));
        assert!(matches!(home(&app).feed.view, feed::View::Feed));
        let _ = app.update(Message::CloseSwitcher);
        let h = home(&app);
        assert!(matches!(h.discover.view, feed::View::Feed));
        assert_eq!(h.tab, Tab::Discover);
    }

    #[test]
    fn a_reply_in_discover_holds_the_identity_and_a_switch_clears_the_relay() {
        let mut app = discovering();
        let _ = app.update(Message::Discover(feed::FeedMsg::OpenThread(
            "a".into(),
            true,
        )));
        let a = iced::widget::text_editor::Action::Edit(iced::widget::text_editor::Edit::Paste(
            std::sync::Arc::new("hi".into()),
        ));
        let _ = app.update(Message::Discover(feed::FeedMsg::Edit(
            feed::Target::Reply,
            feed::EditAction(a),
        )));
        let _ = app.update(Message::Discover(feed::FeedMsg::Post(feed::Target::Reply)));
        let _ = app.update(Message::Select(1));
        assert_eq!(home(&app).active, 0);
        let _ = app.update(Message::Discover(feed::FeedMsg::Posted(
            1,
            feed::Target::Reply,
            Err(Fail::Other("no".into())),
        )));
        let _ = app.update(Message::Select(1));
        let h = home(&app);
        assert_eq!(h.active, 1);
        assert!(h.discover.relay.is_none() && matches!(h.discover.view, feed::View::Feed));
        assert_eq!(h.discover.pane, feed::Pane::Discover);
    }

    #[test]
    fn following_lists_open_profiles_and_come_back() {
        let mut app = app_on_home();
        let f = |m| Message::Feed(m);
        let who = |npub: &str, name: &str| ungov_ipc::Author {
            npub: npub.into(),
            name: Some(name.into()),
            fingerprint: "abcd ef01".into(),
            picture: None,
        };
        let _ = app.update(f(feed::FeedMsg::OpenFollowing));
        let first = match &home(&app).feed.view {
            feed::View::Following(fl) => fl.asked,
            _ => panic!(),
        };
        let _ = app.update(f(feed::FeedMsg::OpenFollowing));
        let epoch = match &home(&app).feed.view {
            feed::View::Following(fl) => fl.asked,
            _ => panic!(),
        };
        // An answer to an earlier load, or for another identity, is dropped.
        let stale = first;
        let _ = app.update(f(feed::FeedMsg::FollowingLoaded(
            1,
            stale,
            Ok((vec![who("npub1x", "x")], vec![])),
        )));
        let _ = app.update(f(feed::FeedMsg::FollowingLoaded(
            2,
            epoch,
            Ok((vec![who("npub1x", "x")], vec![])),
        )));
        let feed::View::Following(fl) = &home(&app).feed.view else {
            panic!()
        };
        assert!(fl.loading && fl.follows.is_empty());
        let _ = app.update(f(feed::FeedMsg::FollowingLoaded(
            1,
            epoch,
            Ok((
                vec![who("npub1bob", "Bob\u{202e}")],
                vec![who("npub1eve", "Eve")],
            )),
        )));
        let feed::View::Following(fl) = &home(&app).feed.view else {
            panic!()
        };
        assert!(!fl.loading);
        assert_eq!(fl.follows[0].name.as_deref(), Some("Bob"), "sanitised");
        assert_eq!(fl.mutes[0].npub, "npub1eve");

        // A row opens the profile; Back (and Esc) return to Following.
        let _ = app.update(f(feed::FeedMsg::OpenProfile("npub1bob".into())));
        assert!(matches!(home(&app).feed.view, feed::View::Profile(_)));
        let _ = app.update(Message::CloseSwitcher);
        assert!(matches!(
            home(&app).feed.view,
            feed::View::Following(feed::Following { loading: true, .. })
        ));
        let _ = app.update(Message::CloseSwitcher);
        assert!(matches!(home(&app).feed.view, feed::View::Feed));
        // A profile opened from Home goes back to Home.
        let _ = app.update(f(feed::FeedMsg::OpenProfile("npub1bob".into())));
        let _ = app.update(f(feed::FeedMsg::Back));
        assert!(matches!(home(&app).feed.view, feed::View::Feed));
    }

    #[test]
    fn an_opened_profile_looks_on_relays_once() {
        let mut app = app_on_home();
        let f = |m| Message::Feed(m);
        let fetching = |app: &App| match &home(app).feed.view {
            feed::View::Profile(p) => (p.fetching, p.fetch_failed),
            _ => panic!(),
        };
        // One of the vault's own identities: nothing to look for.
        let _ = app.update(f(feed::FeedMsg::OpenProfile("npub12".into())));
        assert_eq!(fetching(&app), (false, false));

        let _ = app.update(f(feed::FeedMsg::OpenProfile("npub1bob".into())));
        assert_eq!(fetching(&app), (true, false));
        let done = |who: &str, id, r| f(feed::FeedMsg::ProfileFetched(id, who.into(), r));
        // Another identity's or another profile's answer is dropped.
        let _ = app.update(done("npub1bob", 2, Ok(true)));
        let _ = app.update(done("npub1eve", 1, Ok(true)));
        assert_eq!(fetching(&app), (true, false));
        // No relay answered: said so, never an empty profile.
        let _ = app.update(done("npub1bob", 1, Ok(false)));
        assert_eq!(fetching(&app), (false, true));
        // Reopened while the first fetch is still on its way: the reopen's own fetch is not
        // needed and answers at once; the first one's later answer still counts.
        let _ = app.update(f(feed::FeedMsg::OpenProfile("npub1bob".into())));
        let _ = app.update(done("npub1bob", 1, Ok(true)));
        assert_eq!(fetching(&app), (false, false));
        let _ = app.update(done("npub1bob", 1, Ok(true)));
        assert_eq!(fetching(&app), (false, false));
    }

    #[test]
    fn message_opens_that_conversation() {
        let mut app = app_on_home();
        let _ = app.update(Message::Feed(feed::FeedMsg::OpenProfile("npub1bob".into())));
        let _ = app.update(Message::Write("npub1bob".into()));
        let h = home(&app);
        assert_eq!(h.tab, Tab::Messages);
        assert_eq!(h.messages.opening.as_deref(), Some("npub1bob"));
    }

    #[test]
    fn message_never_drops_an_unsent_draft() {
        let mut app = with_chat("npub1bob", "half typed");
        let _ = app.update(Message::Write("npub1carol".into()));
        let h = home(&app);
        assert_eq!(h.tab, Tab::Messages);
        assert!(
            h.messages.opening.is_none(),
            "Bob's conversation stays open"
        );
        assert_eq!(h.messages.error.as_deref(), Some(UNSENT));
        assert_eq!(chat(&app).unwrap().draft.0, "half typed");
        // The same person: just the conversation, draft kept.
        let mut app = with_chat("npub1bob", "half typed");
        let _ = app.update(Message::Write("npub1bob".into()));
        assert!(home(&app).messages.error.is_none());
    }

    #[test]
    fn an_inbox_login_failure_shows_sanitised() {
        let mut r = relay("ws://a.onion", true, true, true);
        r.inbox_error = Some("login refused: \u{202e}evil".into());
        let rows = relays::rows(vec![r, relay("ws://b.onion", true, true, true)]);
        assert_eq!(rows[0].inbox_error.as_deref(), Some("login refused: evil"));
        assert!(rows[1].inbox_error.is_none());
    }

    #[test]
    fn profile_notes_load_page_and_take_a_like() {
        let mut app = app_on_home();
        let f = |m| Message::Feed(m);
        let _ = app.update(f(feed::FeedMsg::OpenProfile("npub12".into())));
        let _ = app.update(f(feed::FeedMsg::AuthorLoaded(
            1,
            "npub1other".into(),
            false,
            Ok(page(&["x"], None)),
        )));
        let _ = app.update(f(feed::FeedMsg::AuthorLoaded(
            1,
            "npub12".into(),
            false,
            Ok(page(&["p1"], Some("c"))),
        )));
        let _ = app.update(f(feed::FeedMsg::Like("p1".into(), true)));
        let _ = app.update(f(feed::FeedMsg::Liked(
            1,
            "p1".into(),
            true,
            Ok(Published { id: None }),
        )));
        let feed::View::Profile(p) = &home(&app).feed.view else {
            panic!()
        };
        assert_eq!(p.notes.len(), 1);
        assert!(p.notes[0].liked_by_me);
        assert_eq!(p.next.as_deref(), Some("c"));
    }

    fn app_on_create() -> App {
        let mut app = App {
            socket: PathBuf::new(),
            conn: None,
            status: None,
            screen: Screen::Connecting,
            epoch: 0,
            link: 0,
            wiping: false,
            watching: None,
        };
        let _ = app.follow_vault(VaultState::None);
        app
    }

    fn create_fields(app: &App) -> (&str, &str, Option<&str>, bool) {
        match &app.screen {
            Screen::Create {
                pass,
                again,
                error,
                busy,
            } => (pass.as_str(), again.as_str(), error.as_deref(), *busy),
            _ => panic!("not on Create"),
        }
    }

    #[test]
    fn passphrase_rules() {
        assert!(setup::pass_ok("short", "short").is_err());
        assert!(setup::pass_ok("twelve chars", "twelve charz").is_err());
        assert!(setup::pass_ok("twelve chars", "twelve chars").is_ok());
        // Characters, not bytes.
        assert!(setup::pass_ok("ééééééééééé", "ééééééééééé").is_err());
    }

    #[test]
    fn create_sends_only_a_valid_form_and_wipes_it() {
        let mut app = app_on_create();
        let typed = |s: &str| Typed(Zeroizing::new(s.into()));
        let _ = app.update(Message::CreatePass(typed("correct horse battery")));
        let _ = app.update(Message::CreateAgain(typed("correct horse batter")));
        let _ = app.update(Message::CreateVault);
        assert!(!create_fields(&app).3, "a mismatch sends nothing");

        let _ = app.update(Message::CreateAgain(typed("correct horse battery")));
        let _ = app.update(Message::CreateVault);
        assert_eq!(create_fields(&app), ("", "", None, true));
        // A second press while busy sends nothing either.
        let _ = app.update(Message::CreateVault);

        let _ = app.update(Message::VaultCreated(Err(Fail::Other("no".into()))));
        assert_eq!(create_fields(&app), ("", "", Some("no"), false));
        // A late answer for no form in flight changes nothing (it could tear down a newer
        // connection).
        let _ = app.update(Message::VaultCreated(Err(Fail::Gone("old".into()))));
        assert_eq!(create_fields(&app).2, Some("no"));
        // A poll that still says "no vault" keeps the form.
        let _ = app.follow_vault(VaultState::None);
        assert_eq!(create_fields(&app).2, Some("no"));
    }

    #[test]
    fn a_new_vault_opens_getting_started_until_finished() {
        let mut app = app_on_create();
        let _ = app.update(Message::VaultCreated(Ok(())));
        let _ = app.update(Message::Identities(1, Ok(vec![])));
        assert!(home(&app).setup);
        // Nothing opens behind it, and Esc has nowhere to go.
        let _ = app.update(Message::Tab(Tab::Relays));
        let _ = app.update(Message::CloseSwitcher);
        assert_eq!(home(&app).tab, Tab::Home);

        let _ = app.update(Message::Created(1, Ok((info(1), true))));
        let _ = app.update(Message::Identities(1, Ok(vec![info(1)])));
        let h = home(&app);
        assert!(h.setup && h.identities[h.active].id == 1);
        assert!(!setup::done(h), "no relay yet");

        let _ = app.update(Message::RelaysLoaded(
            1,
            Ok(vec![relay("ws://a.onion", true, true, true)]),
        ));
        assert!(setup::done(home(&app)));
        let _ = app.update(Message::FinishSetup);
        assert!(!home(&app).setup);
        let _ = app.update(Message::Tab(Tab::Relays));
        assert_eq!(home(&app).tab, Tab::Relays);
    }

    #[test]
    fn identities_already_there_skip_getting_started() {
        assert!(!home(&app_on_home()).setup);
        // Deleting the last identity later keeps the tabs.
        let mut app = app_on_home();
        let _ = app.update(Message::Identities(0, Ok(vec![])));
        assert!(!home(&app).setup);
    }

    fn on_settings() -> App {
        let mut app = app_on_home();
        let _ = app.update(Message::Tab(Tab::Settings));
        let _ = app.update(Message::SettingsLoaded(Ok(Settings {
            bridges: vec!["obfs4 a".into()],
            ..Settings::default()
        })));
        app
    }

    fn st(app: &App) -> &settings::State {
        &home(app).settings
    }

    #[test]
    fn settings_send_one_change_at_a_time() {
        let mut app = on_settings();
        assert_eq!(st(&app).lines(), ["obfs4 a"]);
        let _ = app.update(Message::SetPreset(Preset::Paranoid));
        let sent = st(&app).pending.clone().unwrap();
        assert_eq!(
            (sent.preset, sent.retention_days, sent.bridges.len()),
            (Preset::Paranoid, None, 1)
        );
        // Nothing else goes out, and sent bridge text stays put, until the answer.
        let _ = app.update(Message::SetRetention(Some(30)));
        let _ = app.update(Message::BridgesEdit(feed::EditAction(
            iced::widget::text_editor::Action::Edit(iced::widget::text_editor::Edit::Insert('x')),
        )));
        assert_eq!(st(&app).pending.as_ref().unwrap().retention_days, None);
        assert_eq!(st(&app).lines(), ["obfs4 a"]);

        let _ = app.update(Message::SettingsSaved(Ok(())));
        assert_eq!(st(&app).saved.as_ref().unwrap().preset, Preset::Paranoid);
        assert!(st(&app).done && st(&app).pending.is_none());
        // A late second answer changes nothing.
        let _ = app.update(Message::SettingsSaved(Err(Fail::Other("x".into()))));
        assert!(st(&app).error.is_none());

        let _ = app.update(Message::SetRetention(Some(30)));
        let _ = app.update(Message::SettingsSaved(Err(Fail::Other(
            "bridge line 1 is invalid".into(),
        ))));
        let s = st(&app);
        assert_eq!(s.saved.as_ref().unwrap().retention_days, None, "not saved");
        assert_eq!(s.error.as_deref(), Some("bridge line 1 is invalid"));
        // Unchanged bridges send nothing.
        let _ = app.update(Message::SaveBridges);
        assert!(st(&app).pending.is_none());
    }

    #[test]
    fn wipe_wipes_its_passphrase_and_only_its_answer_counts() {
        let mut app = on_settings();
        let typed = |s: &str| Typed(Zeroizing::new(s.into()));
        // No panel: nothing to send, and a stray answer is dropped.
        let _ = app.update(Message::Wipe);
        let _ = app.update(Message::Wiped(Err(Fail::Gone("x".into()))));
        assert!(matches!(app.screen, Screen::Home(_)));

        let _ = app.update(Message::WipePanel(true));
        let _ = app.update(Message::WipePass(typed("vault pass")));
        let _ = app.update(Message::Wipe);
        let w = st(&app).wipe.as_ref().unwrap();
        assert!(w.busy && w.pass.is_empty());
        // Once sent, Keep, Esc and other tabs keep the panel.
        let _ = app.update(Message::WipePanel(false));
        let _ = app.update(Message::CloseSwitcher);
        let _ = app.update(Message::Tab(Tab::Home));
        let _ = app.update(Message::Tab(Tab::Settings));
        assert!(st(&app).wiping());

        // Lock waits for the answer.
        let _ = app.update(Message::Lock);
        assert!(app.wiping);
        let _ = app.update(Message::Wiped(Err(Fail::WrongPassphrase)));
        let w = st(&app).wipe.as_ref().unwrap();
        assert!(!w.busy && w.error.is_some() && !app.wiping);
        let _ = app.update(Message::CloseSwitcher);
        assert!(st(&app).wipe.is_none(), "Esc closes it");
        let _ = app.update(Message::WipePanel(true));
        let _ = app.update(Message::Tab(Tab::Home));
        assert!(st(&app).wipe.is_none(), "leaving the tab closes it");
    }

    #[test]
    fn first_run_offers_bridges_until_tor_is_ready() {
        let mut app = app_on_create();
        let _ = app.update(Message::VaultCreated(Ok(())));
        let _ = app.update(Message::Identities(1, Ok(vec![])));
        let _ = app.update(Message::SettingsLoaded(Ok(Settings::default())));
        let h = home(&app);
        let offline = Network::Offline { reason: "x".into() };
        assert!(settings::setup_tor(h, Some(&Network::Ready), t::HUES[0]).is_none());
        assert!(settings::setup_tor(h, Some(&offline), t::HUES[0]).is_some());
        assert!(!h.settings.show_bridges);
        let _ = app.update(Message::ShowBridges);
        assert!(home(&app).settings.show_bridges);
    }

    #[test]
    fn a_wipe_that_fails_past_the_passphrase_ends_on_its_own_screen() {
        let mut app = on_settings();
        let _ = app.update(Message::WipePanel(true));
        let _ = app.update(Message::WipePass(Typed(Zeroizing::new("pw".into()))));
        let _ = app.update(Message::Wipe);
        let _ = app.update(Message::Wiped(Err(Fail::Other(
            "some files could not be deleted".into(),
        ))));
        assert!(matches!(&app.screen, Screen::WipeFailed(w) if w.contains("some files")));
        // The daemon's exit that follows does not replace it.
        let _ = app.update(Message::Watching(app.link, Err(Fail::Gone("eof".into()))));
        assert!(matches!(app.screen, Screen::WipeFailed(_)));
    }

    #[test]
    fn saving_the_preset_keeps_unsaved_bridge_edits() {
        let mut app = on_settings();
        let _ = app.update(Message::BridgesEdit(feed::EditAction(
            iced::widget::text_editor::Action::Edit(iced::widget::text_editor::Edit::Insert('x')),
        )));
        let edited = st(&app).bridges.text();
        let _ = app.update(Message::SetPreset(Preset::Fast));
        let _ = app.update(Message::SettingsSaved(Ok(())));
        assert_eq!(st(&app).bridges.text(), edited);
    }

    fn named(prefix: &str, range: std::ops::Range<usize>) -> Vec<String> {
        range.map(|i| format!("{prefix}{i}")).collect()
    }

    fn loaded(app: &mut App, load: feed::Load, ids: &[String], next: Option<&str>) {
        let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
        let epoch = home(app).feed.epoch;
        let _ = app.update(Message::Feed(feed::FeedMsg::Loaded(
            1,
            epoch,
            load,
            Ok(page(&ids, next)),
        )));
    }

    #[test]
    fn home_pages_append_and_refreshes_reread_what_is_shown() {
        let mut app = app_on_home();
        loaded(
            &mut app,
            feed::Load::Refresh,
            &named("n", 0..50),
            Some("c1"),
        );
        loaded(&mut app, feed::Load::More, &named("n", 45..100), Some("c2"));
        let f = &home(&app).feed;
        assert_eq!(ids(&f.notes), named("n", 0..100), "overlap shown once");
        assert_eq!(f.next.as_deref(), Some("c2"));

        // A refresh reads the shown range again from the top and replaces it: new notes, late
        // ones filled in between and gone ones all come right.
        let mut again = vec!["new".to_owned()];
        again.extend(named("n", 0..99));
        loaded(&mut app, feed::Load::Refresh, &again, Some("c3"));
        let f = &home(&app).feed;
        assert_eq!((ids(&f.notes), f.next.as_deref()), (again, Some("c3")));

        // A failed refresh says so; the next good one clears it.
        let epoch = home(&app).feed.epoch;
        let _ = app.update(Message::Feed(feed::FeedMsg::Loaded(
            1,
            epoch,
            feed::Load::Refresh,
            Err(Fail::Other("busy".into())),
        )));
        assert!(home(&app).feed.error.is_some());
        loaded(
            &mut app,
            feed::Load::Refresh,
            &named("n", 0..50),
            Some("c1"),
        );
        assert!(home(&app).feed.error.is_none());
    }

    #[test]
    fn a_page_for_an_earlier_feed_is_dropped() {
        let mut app = app_on_home();
        let old = home(&app).feed.epoch;
        // Switching away and back starts a new feed.
        let _ = app.update(Message::Select(1));
        let _ = app.update(Message::Select(0));
        let _ = app.update(Message::Feed(feed::FeedMsg::Loaded(
            1,
            old,
            feed::Load::Window(false),
            Ok(page(&["deep"], Some("x"))),
        )));
        let f = &home(&app).feed;
        assert!(ids(&f.notes).is_empty() && !f.older_window);
    }

    #[test]
    fn home_stops_growing_at_the_window_and_moves_it_instead() {
        let mut app = app_on_home();
        let (_d, _l, w) = watcher();
        app.conn = Some(w);
        loaded(
            &mut app,
            feed::Load::Refresh,
            &named("n", 0..feed::WINDOW),
            Some("c"),
        );
        let _ = app.update(Message::Feed(feed::FeedMsg::Older));
        assert!(!home(&app).feed.older, "full: no more pages");
        let _ = app.update(Message::Feed(feed::FeedMsg::NextWindow));
        assert!(home(&app).feed.older);
        loaded(
            &mut app,
            feed::Load::Window(false),
            &named("o", 0..50),
            Some("d"),
        );
        let f = &home(&app).feed;
        assert!(f.older_window && !f.older);
        assert_eq!(ids(&f.notes), named("o", 0..50));

        // An older window is not refreshed under the reader.
        loaded(&mut app, feed::Load::Refresh, &named("n", 0..50), Some("c"));
        assert_eq!(ids(&home(&app).feed.notes), named("o", 0..50));
        let _ = app.update(Message::Feed(feed::FeedMsg::Older));
        assert!(home(&app).feed.older, "below the cap it pages again");
        loaded(&mut app, feed::Load::More, &named("o", 50..100), None);

        let _ = app.update(Message::Feed(feed::FeedMsg::Newest));
        loaded(
            &mut app,
            feed::Load::Window(true),
            &named("n", 0..50),
            Some("c"),
        );
        let f = &home(&app).feed;
        assert!(!f.older_window);
        assert_eq!(ids(&f.notes), named("n", 0..50));
    }

    #[test]
    fn a_home_page_for_another_identity_is_dropped() {
        let mut app = app_on_home();
        let epoch = home(&app).feed.epoch;
        let _ = app.update(Message::Feed(feed::FeedMsg::Loaded(
            2,
            epoch,
            feed::Load::Refresh,
            Ok(page(&["x"], None)),
        )));
        assert!(ids(&home(&app).feed.notes).is_empty());
    }

    fn posted_state(app: &mut App, r: Result<Vec<RelayInfo>, Fail>) {
        let epoch = home(app).feed.epoch;
        let _ = app.update(Message::Feed(feed::FeedMsg::PostedState(1, epoch, r)));
    }

    #[test]
    fn a_post_in_an_older_window_says_where_it_went() {
        let mut app = app_on_home();
        loaded(&mut app, feed::Load::Refresh, &named("n", 0..50), Some("c"));
        // In the newest window the note is on top already: nothing to say.
        posted_state(&mut app, Ok(vec![]));
        assert!(home(&app).feed.posted.is_none());

        loaded(
            &mut app,
            feed::Load::Window(false),
            &named("o", 0..50),
            Some("d"),
        );
        posted_state(&mut app, Ok(vec![relay("ws://a.onion", true, true, false)]));
        let p = home(&app).feed.posted.clone().unwrap();
        assert_eq!(
            (p.words.as_str(), p.failed),
            ("Your note is queued for 1 relay.", false)
        );
        // Esc closes it first.
        let _ = app.update(Message::CloseSwitcher);
        assert!(home(&app).feed.posted.is_none());

        posted_state(
            &mut app,
            Ok(vec![relay("ws://a.onion", true, false, false)]),
        );
        let p = home(&app).feed.posted.clone().unwrap();
        assert!(p.failed && p.words.contains("wasn't queued"), "{}", p.words);
        let _ = app.update(Message::Feed(feed::FeedMsg::ClosePosted));
        assert!(home(&app).feed.posted.is_none());

        posted_state(&mut app, Err(Fail::Other("x".into())));
        assert_eq!(
            home(&app).feed.posted.as_ref().map(|p| p.words.as_str()),
            Some("Your note is saved.")
        );
        // Back at the newest notes it has done its job.
        loaded(
            &mut app,
            feed::Load::Window(true),
            &named("n", 0..50),
            Some("c"),
        );
        assert!(home(&app).feed.posted.is_none());
    }

    #[test]
    fn go_to_post_closes_it_and_asks_for_the_newest_notes() {
        let mut app = app_on_home();
        let (_d, _l, w) = watcher();
        app.conn = Some(w);
        loaded(
            &mut app,
            feed::Load::Window(false),
            &named("o", 0..50),
            Some("d"),
        );
        posted_state(&mut app, Ok(vec![]));
        let _ = app.update(Message::Feed(feed::FeedMsg::GoToPost));
        let f = &home(&app).feed;
        assert!(
            f.posted.is_some() && f.older,
            "newest window asked for, shown until it comes"
        );
        loaded(
            &mut app,
            feed::Load::Window(true),
            &named("n", 0..50),
            Some("c"),
        );
        assert!(home(&app).feed.posted.is_none());
        loaded(
            &mut app,
            feed::Load::Window(false),
            &named("o", 0..50),
            Some("d"),
        );
        posted_state(&mut app, Ok(vec![]));

        // In a thread, Esc goes back; the confirmation waits on the feed.
        home_mut(&mut app).feed.view = feed::View::Thread(feed::Thread {
            id: "o1".into(),
            notes: vec![],
            more: false,
            loading: false,
            error: None,
            reply_to: "o1".into(),
            reply: feed::Compose::default(),
        });
        let _ = app.update(Message::CloseSwitcher);
        let f = &home(&app).feed;
        assert!(matches!(f.view, feed::View::Feed) && f.posted.is_some());

        // A confirmation for an earlier feed is dropped.
        let old = home(&app).feed.epoch;
        let _ = app.update(Message::Select(1));
        let _ = app.update(Message::Select(0));
        let _ = app.update(Message::Feed(feed::FeedMsg::PostedState(
            1,
            old,
            Ok(vec![]),
        )));
        assert!(home(&app).feed.posted.is_none());
    }

    fn typed(s: &str) -> Typed {
        Typed(Zeroizing::new(s.into()))
    }

    fn id_msg(m: ident::IdentMsg) -> Message {
        Message::Ident(m)
    }

    #[test]
    fn import_wipes_its_secrets_and_takes_only_its_answer() {
        let mut app = app_on_home();
        let _ = app.update(id_msg(ident::IdentMsg::ImportOpen(true)));
        let _ = app.update(id_msg(ident::IdentMsg::ImportKey(typed("ncryptsec1abc"))));
        let _ = app.update(id_msg(ident::IdentMsg::ImportPass(typed("old pass"))));
        let _ = app.update(id_msg(ident::IdentMsg::ImportName("Old me".into())));
        let _ = app.update(id_msg(ident::IdentMsg::Import));
        let im = home(&app).manage.import.as_ref().unwrap();
        assert!(im.busy && im.key.is_empty() && im.pass.is_empty());
        // Cancel waits while it is with the daemon.
        let _ = app.update(id_msg(ident::IdentMsg::ImportOpen(false)));
        assert!(home(&app).manage.import.is_some());

        let _ = app.update(id_msg(ident::IdentMsg::Imported(
            0,
            Err(Fail::WrongPassphrase),
        )));
        let im = home(&app).manage.import.as_ref().unwrap();
        assert!(!im.busy && im.error.as_deref().unwrap().contains("Wrong passphrase"));
        // Nothing in flight: a late answer is dropped.
        let _ = app.update(id_msg(ident::IdentMsg::Imported(0, Ok(info(9)))));
        assert!(home(&app).manage.import.is_some() && home(&app).manage.created.is_none());

        let _ = app.update(id_msg(ident::IdentMsg::ImportKey(typed("ncryptsec1abc"))));
        let _ = app.update(id_msg(ident::IdentMsg::ImportPass(typed("old pass"))));
        let _ = app.update(id_msg(ident::IdentMsg::Import));
        let _ = app.update(id_msg(ident::IdentMsg::Imported(0, Ok(info(9)))));
        let m = &home(&app).manage;
        assert!(m.import.is_none() && m.created == Some(9));
        assert_eq!(
            home(&app).identities[home(&app).active].id,
            1,
            "not made active"
        );
    }

    #[test]
    fn changing_the_vault_passphrase_checks_the_form_and_wipes_it() {
        let mut app = app_on_home();
        let _ = app.update(Message::VaultPassOld(typed("current one")));
        let _ = app.update(Message::VaultPassNew(typed("short")));
        let _ = app.update(Message::VaultPassAgain(typed("short")));
        let _ = app.update(Message::ChangeVaultPass);
        assert!(!home(&app).settings.vault.busy, "too short: nothing sent");

        let _ = app.update(Message::VaultPassNew(typed("a much longer one")));
        let _ = app.update(Message::VaultPassAgain(typed("a much longer one")));
        let _ = app.update(Message::ChangeVaultPass);
        let v = &home(&app).settings.vault;
        assert!(v.busy && v.old.is_empty() && v.new.is_empty() && v.again.is_empty());

        // From before a lock: dropped.
        let _ = app.update(Message::VaultPassChanged(app.epoch + 1, Ok(())));
        assert!(home(&app).settings.vault.busy);
        let _ = app.update(Message::VaultPassChanged(
            app.epoch,
            Err(Fail::WrongPassphrase),
        ));
        let v = &home(&app).settings.vault;
        assert!(!v.busy && !v.done && v.error.is_some());
    }

    #[test]
    fn profile_and_share_panels_fill_from_their_own_answers() {
        let mut app = app_on_home();
        let _ = app.update(Message::Tab(Tab::Identities));
        let _ = app.update(Message::IdentityPanel(Some((1, ident::Kind::Profile))));
        let prof = ungov_ipc::ProfileInfo {
            author: ungov_ipc::Author {
                npub: "npub11".into(),
                name: Some("Me".into()),
                fingerprint: "abcd ef01".into(),
                picture: None,
            },
            about: Some("Hello".into()),
            banner: None,
        };
        // For another identity: ignored.
        let _ = app.update(id_msg(ident::IdentMsg::Profile(0, 2, Ok(prof.clone()))));
        assert!(home(&app).manage.panel.as_ref().unwrap().loading);
        let _ = app.update(id_msg(ident::IdentMsg::Profile(0, 1, Ok(prof))));
        let p = home(&app).manage.panel.as_ref().unwrap();
        assert!(!p.loading && p.name == "Me" && p.about.text().starts_with("Hello"));

        let _ = app.update(id_msg(ident::IdentMsg::ProfileName("x".repeat(65))));
        assert_eq!(
            home(&app).manage.panel.as_ref().unwrap().name,
            "Me",
            "over 64: refused"
        );
        let _ = app.update(id_msg(ident::IdentMsg::SaveProfile));
        assert!(home(&app).manage.panel.as_ref().unwrap().busy);
        let _ = app.update(id_msg(ident::IdentMsg::ProfileSaved(
            0,
            1,
            Ok((None, None)),
        )));
        assert!(home(&app).manage.panel.as_ref().unwrap().saved);

        // Share: only its own panel takes the answer.
        let _ = app.update(Message::IdentityPanel(Some((2, ident::Kind::Share))));
        let shared = |np: &str| {
            Ok(ungov_ipc::Shared {
                nprofile: np.into(),
            })
        };
        let _ = app.update(id_msg(ident::IdentMsg::Shared(0, 1, shared("nprofile1a"))));
        assert!(home(&app).manage.panel.as_ref().unwrap().shared.is_none());
        let _ = app.update(id_msg(ident::IdentMsg::Shared(0, 2, shared("nprofile1b"))));
        assert_eq!(
            home(&app).manage.panel.as_ref().unwrap().shared.as_deref(),
            Some("nprofile1b")
        );
    }

    #[test]
    fn a_profile_save_in_flight_is_held_and_a_failed_load_offers_no_form() {
        let mut app = app_on_home();
        let _ = app.update(Message::Tab(Tab::Identities));
        let _ = app.update(Message::IdentityPanel(Some((1, ident::Kind::Profile))));
        // Loading failed: nothing to save, so an empty profile can't be published.
        let _ = app.update(id_msg(ident::IdentMsg::Profile(
            0,
            1,
            Err(Fail::Other("busy".into())),
        )));
        let _ = app.update(id_msg(ident::IdentMsg::SaveProfile));
        assert!(!home(&app).manage.panel.as_ref().unwrap().busy);

        let _ = app.update(Message::IdentityPanel(Some((1, ident::Kind::Profile))));
        let info = ungov_ipc::ProfileInfo {
            author: ungov_ipc::Author {
                npub: "npub11".into(),
                name: Some("Me\u{202e}gnp".into()),
                fingerprint: "abcd ef01".into(),
                picture: None,
            },
            about: None,
            banner: None,
        };
        let _ = app.update(id_msg(ident::IdentMsg::Profile(0, 1, Ok(info))));
        assert!(
            !home(&app)
                .manage
                .panel
                .as_ref()
                .unwrap()
                .name
                .contains('\u{202e}')
        );
        let _ = app.update(id_msg(ident::IdentMsg::SaveProfile));
        // Esc, another panel and another tab all wait for the answer.
        let _ = app.update(Message::CloseSwitcher);
        let _ = app.update(Message::IdentityPanel(Some((2, ident::Kind::Share))));
        let _ = app.update(Message::Tab(Tab::Home));
        let _ = app.update(Message::Tab(Tab::Identities));
        let p = home(&app).manage.panel.as_ref().unwrap();
        assert!(p.kind == ident::Kind::Profile && p.busy);
    }

    #[test]
    fn typed_secrets_go_when_leaving_and_lock_waits_for_a_change() {
        let mut app = app_on_home();
        let _ = app.update(Message::Tab(Tab::Identities));
        let _ = app.update(id_msg(ident::IdentMsg::ImportOpen(true)));
        let _ = app.update(id_msg(ident::IdentMsg::ImportKey(typed("ncryptsec1abc"))));
        let _ = app.update(Message::Tab(Tab::Settings));
        assert!(home(&app).manage.import.is_none());
        let _ = app.update(Message::VaultPassOld(typed("current one")));
        let _ = app.update(Message::Tab(Tab::Home));
        assert!(home(&app).settings.vault.old.is_empty());

        let _ = app.update(Message::Tab(Tab::Settings));
        let _ = app.update(Message::VaultPassOld(typed("current one")));
        let _ = app.update(Message::VaultPassNew(typed("a much longer one")));
        let _ = app.update(Message::VaultPassAgain(typed("a much longer one")));
        let _ = app.update(Message::ChangeVaultPass);
        let (_d, _l, w) = watcher();
        app.conn = Some(w);
        // Lock sends nothing while the change is with the daemon, so its answer still counts.
        let epoch = app.epoch;
        let _ = app.update(Message::Lock);
        assert_eq!(app.epoch, epoch);
        let _ = app.update(Message::VaultPassChanged(app.epoch, Ok(())));
        assert!(
            home(&app).settings.vault.done,
            "the change is confirmed, not hidden"
        );
    }
}
