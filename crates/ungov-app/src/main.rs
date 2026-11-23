//! Desktop UI (phase 5): an IPC client of `ungov-cored`. Holds no keys, opens no network
//! connections (INV-2). Fonts: see `fonts.rs`.

mod fonts;
mod identicon;
mod text;
mod theme;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iced::keyboard::{self, Key, key::Named};
use iced::widget::{
    Column, Space, button, column, container, operation, row, rule, scrollable, text as label,
    text_input,
};
use iced::{Alignment, Color, Element, Length, Subscription, Task, Theme};
use secrecy::SecretString;
use ungov_ipc::{
    Client, ClientError, FeedPage, IdentityInfo, Network, NoParams, Page, PassParams, Passphrase,
    Status, VaultState, code,
};
use zeroize::Zeroizing;

use theme as t;

const PASS_ID: &str = "passphrase";
const POLL: Duration = Duration::from_secs(2);
const FEED_LIMIT: u32 = 50;
// Display limits for outside text (sanitiser bounds).
const NAME_CHARS: usize = 64;
const NOTE_CHARS: usize = 4000;
const NOTE_LINES: usize = 40;
const REASON_CHARS: usize = 120;

// shortcut: one blocking Client behind a Mutex, requests serialised; fine because the daemon
// serialises requests too (DECISIONS 10.6). Calls run on iced's thread pool, off the UI thread.
#[derive(Clone)]
struct Conn(Arc<Mutex<Client>>);

impl std::fmt::Debug for Conn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Conn")
    }
}

struct App {
    socket: PathBuf,
    conn: Option<Conn>,
    status: Option<Status>,
    polling: bool,
    screen: Screen,
    /// Goes up on every lock; an identity list asked for before the last lock is dropped.
    epoch: u64,
}

enum Screen {
    Connecting,
    NoDaemon(String),
    NoVault,
    Unlock {
        pass: Zeroizing<String>,
        error: Option<String>,
        busy: bool,
    },
    Home(Home),
}

struct Home {
    identities: Vec<Ident>,
    active: usize,
    feed: Feed,
    tab: Tab,
    switcher_open: bool,
}

/// The rail's tabs (guide 12.2). Communities joins in phase 7.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Home,
    Messages,
    Discover,
    Relays,
    Settings,
}

impl Tab {
    const ALL: [Tab; 5] = [
        Tab::Home,
        Tab::Messages,
        Tab::Discover,
        Tab::Relays,
        Tab::Settings,
    ];

    fn title(self) -> &'static str {
        match self {
            Tab::Home => "Home",
            Tab::Messages => "Messages",
            Tab::Discover => "Discover",
            Tab::Relays => "Relays",
            Tab::Settings => "Settings",
        }
    }
}

/// Outside text is sanitised once, when it arrives.
struct Ident {
    id: i64,
    label: String,
    fingerprint: String,
    npub: String,
}

enum Feed {
    Loading,
    Loaded(Vec<NoteView>),
    Failed(String),
}

struct NoteView {
    name: Option<String>,
    fingerprint: String,
    npub: String,
    created_at: u64,
    content: String,
}

#[derive(Debug, Clone)]
enum Message {
    Retry,
    Connected(Result<(Conn, Status), String>),
    Polled(Result<Status, Fail>),
    PassChanged(Typed),
    Unlock,
    Unlocked(Result<(), Fail>),
    Identities(u64, Result<Vec<IdentityInfo>, Fail>),
    Select(usize),
    FeedLoaded(i64, Result<Page, Fail>),
    Tab(Tab),
    ToggleSwitcher,
    CloseSwitcher,
    Lock,
    Locked(Result<(), Fail>),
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
    async move {
        let mut c = conn
            .0
            .lock()
            .map_err(|_| Fail::Gone("client lock poisoned".into()))?;
        c.call(method, &params).map_err(Fail::from)
    }
}

impl App {
    fn new(socket: PathBuf) -> (Self, Task<Message>) {
        let app = App {
            socket,
            conn: None,
            status: None,
            polling: false,
            screen: Screen::Connecting,
            epoch: 0,
        };
        let task = app.connect();
        (app, task)
    }

    fn connect(&self) -> Task<Message> {
        let socket = self.socket.clone();
        Task::perform(
            async move {
                let mut c = Client::connect(&socket).map_err(|e| e.to_string())?;
                let status: Status = c
                    .call("status.get", &NoParams {})
                    .map_err(|e| e.to_string())?;
                Ok((Conn(Arc::new(Mutex::new(c))), status))
            },
            Message::Connected,
        )
    }

    fn poll(&mut self) -> Task<Message> {
        let Some(conn) = &self.conn else {
            return Task::none();
        };
        if self.polling {
            return Task::none();
        }
        self.polling = true;
        let status = call(conn, "status.get", NoParams {});
        // shortcut: polls status.get every 2 s; switch to status.subscribe when it exists.
        Task::perform(
            async move {
                std::thread::sleep(POLL);
                status.await
            },
            Message::Polled,
        )
    }

    /// Moves to the screen the vault state calls for, unless already there.
    fn follow_vault(&mut self, vault: VaultState) -> Task<Message> {
        match (vault, &self.screen) {
            (VaultState::None, Screen::NoVault) => Task::none(),
            (VaultState::None, _) => {
                self.screen = Screen::NoVault;
                Task::none()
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

    fn load_feed(&self, identity: i64) -> Task<Message> {
        let Some(conn) = &self.conn else {
            return Task::none();
        };
        let params = FeedPage {
            identity,
            url: None,
            cursor: None,
            limit: Some(FEED_LIMIT),
        };
        Task::perform(call(conn, "feed.page", params), move |r| {
            Message::FeedLoaded(identity, r)
        })
    }

    fn lost(&mut self, why: String) -> Task<Message> {
        self.conn = None;
        self.status = None;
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
                self.conn = Some(conn);
                let vault = status.vault;
                self.status = Some(status);
                Task::batch([self.follow_vault(vault), self.poll()])
            }
            Message::Connected(Err(e)) => self.lost(e),
            Message::Polled(r) => {
                self.polling = false;
                match r {
                    Ok(status) => {
                        let vault = status.vault;
                        self.status = Some(status);
                        Task::batch([self.follow_vault(vault), self.poll()])
                    }
                    Err(Fail::Gone(e)) => self.lost(e),
                    Err(_) => self.poll(),
                }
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
                let identities: Vec<Ident> = list
                    .into_iter()
                    .map(|i| Ident {
                        id: i.id,
                        label: i
                            .label
                            .map(|l| text::line(&l, NAME_CHARS))
                            .filter(|l| !l.is_empty())
                            .unwrap_or_else(|| format!("Identity {}", i.id)),
                        fingerprint: text::line(&i.fingerprint, 16),
                        npub: i.npub,
                    })
                    .collect();
                // A late or repeated list never switches away from the identity the user chose.
                let (chosen, tab, switcher_open) = match &self.screen {
                    Screen::Home(h) => (
                        h.identities.get(h.active).map(|i| i.id),
                        h.tab,
                        h.switcher_open,
                    ),
                    _ => (None, Tab::Home, false),
                };
                let active = chosen
                    .and_then(|c| identities.iter().position(|i| i.id == c))
                    .unwrap_or(0);
                let id = identities.get(active).map(|i| i.id);
                self.screen = Screen::Home(Home {
                    identities,
                    active,
                    feed: Feed::Loading,
                    tab,
                    switcher_open,
                });
                id.map_or(Task::none(), |id| self.load_feed(id))
            }
            Message::Identities(_, Err(Fail::Gone(e))) => self.lost(e),
            Message::Identities(_, Err(Fail::Locked)) => self.follow_vault(VaultState::Locked),
            Message::Identities(_, Err(e)) => self.lost(e.to_string()),
            Message::Select(i) => {
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                let Some(id) = home.identities.get(i).map(|x| x.id) else {
                    return Task::none();
                };
                home.active = i;
                home.feed = Feed::Loading;
                home.switcher_open = false;
                self.load_feed(id)
            }
            Message::Tab(tab) => {
                if let Screen::Home(home) = &mut self.screen {
                    home.tab = tab;
                    home.switcher_open = false;
                }
                Task::none()
            }
            Message::ToggleSwitcher => {
                if let Screen::Home(home) = &mut self.screen {
                    home.switcher_open = !home.switcher_open;
                }
                Task::none()
            }
            Message::CloseSwitcher => {
                if let Screen::Home(home) = &mut self.screen {
                    home.switcher_open = false;
                }
                Task::none()
            }
            Message::Lock => {
                let (Screen::Home(_), Some(conn)) = (&self.screen, &self.conn) else {
                    return Task::none();
                };
                Task::perform(call(conn, "vault.lock", NoParams {}), Message::Locked)
            }
            // Leaving Home drops its identities and notes.
            Message::Locked(Ok(())) => self.follow_vault(VaultState::Locked),
            Message::Locked(Err(Fail::Gone(e))) => self.lost(e),
            // The next poll shows the true vault state.
            Message::Locked(Err(_)) => Task::none(),
            Message::FeedLoaded(identity, r) => {
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                // A late reply for an identity that is no longer active is dropped.
                if home.identities.get(home.active).map(|i| i.id) != Some(identity) {
                    return Task::none();
                }
                home.feed = match r {
                    Ok(page) => Feed::Loaded(page.notes.into_iter().map(note_view).collect()),
                    Err(Fail::Gone(e)) => return self.lost(e),
                    Err(Fail::Locked) => return self.follow_vault(VaultState::Locked),
                    Err(e) => Feed::Failed(e.to_string()),
                };
                Task::none()
            }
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
                    .style(t::primary(t::hue(0)))
                    .on_press(Message::Retry),
            ]),
            Screen::NoVault => centred(column![
                label("No vault yet").size(t::TITLE).font(t::SANS_BOLD),
                label("Create one with ungov-cli vault create. Setting up from the app comes in a later version.")
                    .line_height(t::LEADING),
            ]),
            Screen::Unlock { pass, error, busy } => {
                let input = text_input("Passphrase", pass)
                    .id(PASS_ID)
                    .secure(true)
                    .on_input(|s| Message::PassChanged(Typed(Zeroizing::new(s))))
                    .on_submit(Message::Unlock)
                    .padding(t::S2 + 2.0)
                    .size(t::BODY)
                    .style(t::input(t::hue(0)));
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
                        .style(t::primary(t::hue(0)))
                        .on_press_maybe((!*busy && !pass.is_empty()).then_some(Message::Unlock)),
                );
                centred(col)
            }
            Screen::Home(home) => self.home(home),
        }
    }

    fn home<'a>(&'a self, home: &'a Home) -> Element<'a, Message> {
        let accent = t::hue(home.active);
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
                body(home)
            ]
            .width(Length::Fill),
        ]
        .into()
    }

    /// Shown on every tab: the identity the app acts as is never out of sight.
    fn top_bar<'a>(&'a self, home: &'a Home) -> Element<'a, Message> {
        let accent = t::hue(home.active);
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
                        .color(t::QUIET),
                ]
                .spacing(t::S2)
                .align_y(Alignment::Center)
            },
        );
        row![
            label(home.tab.title()).size(t::TITLE).font(t::SANS_BOLD),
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
        match self.screen {
            Screen::Home(_) => keyboard::listen().filter_map(shortcut),
            _ => Subscription::none(),
        }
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
        label(words).size(t::META).color(color).into()
    }
}

/// Identity switcher on top, then the tabs (or, while the switcher is open, the identity list),
/// then Lock at the bottom.
fn rail(home: &Home) -> Element<'_, Message> {
    let accent = t::hue(home.active);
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
            label("No identities. Create one with ungov-cli identity create.")
                .size(t::META)
                .color(t::QUIET),
        );
    }
    top = top.push(rule::horizontal(1).style(line_rule));

    if home.switcher_open {
        for (i, ident) in home.identities.iter().enumerate() {
            let is_active = i == home.active;
            top = top.push(
                button(ident_entry(ident, is_active.then_some(t::hue(i))))
                    .width(Length::Fill)
                    .padding(t::S2)
                    .style(t::rail_item(is_active, t::hue(i)))
                    .on_press(Message::Select(i)),
            );
        }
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
                .color(t::QUIET),
        ]
        .spacing(2),
    ]
    .spacing(t::S2)
    .align_y(Alignment::Center)
    .into()
}

fn body(home: &Home) -> Element<'_, Message> {
    let content: Element<'_, Message> = match (home.tab, &home.feed) {
        (Tab::Home, Feed::Loading) => label("Loading the feed…").color(t::QUIET).into(),
        (Tab::Home, Feed::Failed(e)) => label(e.clone()).color(t::FAILED).into(),
        (Tab::Home, Feed::Loaded(notes)) if notes.is_empty() => hint(
            "Nothing here yet. Notes from the people this identity follows appear here; \
             follow someone with ungov-cli follow add.",
        ),
        // shortcut: renders one page of FEED_LIMIT notes; paging and a windowed list come with
        // the 100,000-note measurement.
        (Tab::Home, Feed::Loaded(notes)) => Column::with_children(notes.iter().map(note))
            .spacing(t::S4)
            .into(),
        (Tab::Messages, _) => hint(
            "Direct messages to and from this identity will be listed here. \
             Until then, use ungov-cli dm show and ungov-cli dm send.",
        ),
        (Tab::Discover, _) => hint(
            "Browse the recent notes on one relay, from people you don't follow yet. \
             Until then, use ungov-cli feed --relay.",
        ),
        (Tab::Relays, _) => hint(
            "The read, write and inbox relays of this identity, and how each one is doing. \
             Until then, use ungov-cli relay list.",
        ),
        (Tab::Settings, _) => hint(
            "Privacy preset, bridges, retention and wiping all data. \
             Until then, use the daemon's config file.",
        ),
    };
    scrollable(
        container(container(content).max_width(t::COLUMN))
            .padding([t::S3, t::S4])
            .width(Length::Fill),
    )
    .height(Length::Fill)
    .into()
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

fn line_rule(_: &Theme) -> rule::Style {
    rule::Style {
        color: t::LINE,
        radius: 0.0.into(),
        fill_mode: rule::FillMode::Full,
        snap: true,
    }
}

fn note_view(n: ungov_ipc::Note) -> NoteView {
    let mut content = text::block(&n.content, NOTE_CHARS, NOTE_LINES);
    if n.truncated && !content.ends_with('…') {
        content.push('…');
    }
    NoteView {
        name: n
            .author
            .name
            .map(|s| text::line(&s, NAME_CHARS))
            .filter(|s| !s.is_empty()),
        fingerprint: text::line(&n.author.fingerprint, 16),
        npub: n.author.npub,
        created_at: n.created_at,
        content,
    }
}

fn note(n: &NoteView) -> Element<'_, Message> {
    let mut head = row![identicon(&n.npub, 20.0, None)]
        .spacing(t::S2)
        .align_y(Alignment::Center);
    if let Some(who) = &n.name {
        head = head.push(name(label(who).font(t::SANS_BOLD)));
    }
    head = head
        .push(
            label(&n.fingerprint)
                .font(t::MONO)
                .size(t::META)
                .color(t::QUIET),
        )
        .push(label(ago(n.created_at)).size(t::META).color(t::QUIET));
    column![
        head,
        user(
            label(&n.content)
                .size(t::BODY)
                .line_height(t::LEADING)
                .wrapping(iced::widget::text::Wrapping::WordOrGlyph)
                // Full column width: a right-to-left paragraph aligns to the column's right
                // edge, not to the right of its own widest line (which looked like an indent).
                .width(Length::Fill)
        ),
    ]
    .spacing(t::S1)
    .into()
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

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let first = args.next();
    if first.as_deref() == Some("--font-self-test".as_ref()) {
        return match fonts::self_test() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("ungov-app: font self-test failed: {e}");
                ExitCode::FAILURE
            }
        };
    }
    // `ungov-app [SOCKET]`; default as for the CLI.
    let socket = match first.map(PathBuf::from).or_else(ungov_ipc::default_socket) {
        Some(s) => s,
        None => {
            eprintln!("ungov-app: XDG_RUNTIME_DIR is not set; pass the daemon socket path");
            return ExitCode::FAILURE;
        }
    };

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
            polling: false,
            screen: Screen::Connecting,
            epoch: 0,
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
        assert!(matches!(h.feed, Feed::Loading));

        // A late identity list, in another order, keeps the tab and the chosen identity.
        let _ = app.update(Message::Identities(0, Ok(vec![info(2), info(1), info(3)])));
        let h = home(&app);
        assert_eq!((h.identities[h.active].id, h.tab), (2, Tab::Relays));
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
            Some(Message::Tab(Tab::Discover))
        ));
        assert!(matches!(
            shortcut(press(ch("l"), ctrl)),
            Some(Message::Lock)
        ));
        assert!(shortcut(event(ch("l"), ctrl, true)).is_none());
        assert!(shortcut(press(ch("6"), ctrl)).is_none());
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
}
