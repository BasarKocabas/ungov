//! Identities screen (guide 12.2): create, import, switch, share, profile, export, delete.
//! Export and delete ask for the vault passphrase again; the daemon checks it.

use std::time::Duration;

use iced::widget::{
    Column, Space, button, column, container, operation, row, text as label, text_editor,
    text_input,
};
use iced::{Alignment, Color, Element, Length, Task};
use secrecy::SecretString;
use ungov_ipc::{
    IdentityImport, IdentityInfo, IdentityRef, KeyRef, Passphrase, ProfileInfo, ProfileSet,
    Published, Shared, UploadPurpose, UploadRef,
};
use zeroize::Zeroizing;

use crate::media;
use crate::theme as t;
use crate::{App, Fail, Home, Ident, Message, Screen, Typed, VaultState, alone, call, ident_entry};

/// The daemon's limit (`MAX_LABEL` in ungov-cored).
pub const NAME_CHARS: usize = 64;
pub const NAME_ID: &str = "identity-name";
pub const PASS_ID: &str = "identity-pass";
pub const PROFILE_NAME_ID: &str = "profile-name";
pub const IMPORT_KEY_ID: &str = "import-key";
/// The daemon's limit on a profile's about (`social::MAX_ABOUT`).
pub const ABOUT_CHARS: usize = 1024;
/// How long a copied key stays on the clipboard.
pub const CLIPBOARD_SECS: u64 = 60;

#[derive(Default)]
pub struct Manage {
    pub name: String,
    pub creating: bool,
    /// Just created: it has no relays yet, so say where to add them.
    pub created: Option<i64>,
    pub error: Option<String>,
    /// Export, delete, share or profile, for one identity at a time.
    pub panel: Option<Panel>,
    pub import: Option<Import>,
}

/// "Import an identity": an `ncryptsec` and the passphrase it was made with.
#[derive(Default)]
pub struct Import {
    pub key: Zeroizing<String>,
    pub pass: Zeroizing<String>,
    pub name: String,
    pub busy: bool,
    pub error: Option<String>,
}

/// What the Identities screen sends beyond the export and delete panels.
#[derive(Debug, Clone)]
pub enum IdentMsg {
    /// lock epoch, identity, answer.
    Shared(u64, i64, Result<Shared, Fail>),
    CopyShare,
    Profile(u64, i64, Result<ProfileInfo, Fail>),
    ProfileName(String),
    ProfileAbout(crate::feed::EditAction),
    SaveProfile,
    /// The picture's and banner's hashes as now published.
    ProfileSaved(u64, i64, Result<(Option<String>, Option<String>), Fail>),
    /// A picture (`false`) or banner (`true`) to upload.
    ProfilePicks(bool, media::PickMsg),
    /// Drop the published picture (`false`) or banner (`true`), or keep it.
    ProfileDrop(bool, bool),
    ImportOpen(bool),
    ImportKey(Typed),
    ImportPass(Typed),
    ImportName(String),
    Import,
    Imported(u64, Result<IdentityInfo, Fail>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Export,
    Delete,
    /// The identity's `nprofile`, to give to others.
    Share,
    /// Its own name and about (kind 0).
    Profile,
}

pub struct Panel {
    pub id: i64,
    pub kind: Kind,
    pub pass: Zeroizing<String>,
    pub busy: bool,
    pub error: Option<String>,
    /// The exported `ncryptsec`, shown until Hide, leaving the screen or Lock.
    pub key: Option<Secret>,
    /// Share and Profile: waiting for what they show.
    pub loading: bool,
    pub shared: Option<String>,
    pub name: String,
    pub about: text_editor::Content,
    /// Profile: saved since the panel opened.
    pub saved: bool,
    /// Profile: the current values arrived; without them there is no form to save.
    pub loaded: bool,
    /// Profile: a new picture or banner to upload, the ones published now (their hashes) and
    /// whether to drop them. A profile is replaced whole: saving resends what is kept.
    pub picture: Look,
    pub banner: Look,
}

pub const UNOWNED_LOOK: &str = "The published picture or banner wasn't uploaded from this \
     device, so it can't be kept from here. Choose \"Remove it\" or a new image, then save.";

/// A profile picture or banner in the editor.
#[derive(Default)]
pub struct Look {
    pub picks: media::Picks,
    pub current: Option<String>,
    pub drop: bool,
}

impl Look {
    /// What `profile.set` gets: a new upload, the current one, or nothing.
    fn kept(&self) -> Option<UploadRef> {
        self.current
            .clone()
            .filter(|_| !self.drop && self.picks.is_empty())
            .map(|sha256| UploadRef { sha256, alt: None })
    }
}

impl Panel {
    /// A delete or a profile save is with the daemon: neither can be called back, so the
    /// panel stays until its answer (never looks cancelled, never reopened on stale values).
    pub fn held(&self) -> bool {
        self.busy && matches!(self.kind, Kind::Delete | Kind::Profile)
    }

    pub fn new(id: i64, kind: Kind) -> Self {
        Panel {
            id,
            kind,
            pass: Zeroizing::default(),
            busy: false,
            error: None,
            key: None,
            loading: matches!(kind, Kind::Share | Kind::Profile),
            shared: None,
            name: String::new(),
            about: text_editor::Content::new(),
            saved: false,
            loaded: false,
            picture: Look::default(),
            banner: Look::default(),
        }
    }
}

/// Key material held by the UI. `Debug` never shows it (R-10).
pub struct Secret(pub Zeroizing<String>);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// A name the daemon will take: at most 64 characters, no control characters.
pub fn name_ok(s: &str) -> bool {
    s.chars().count() <= NAME_CHARS && !s.chars().any(char::is_control)
}

/// What deleting `name` costs, in words (destructive actions name what is lost).
pub fn delete_warning(name: &str) -> String {
    format!(
        "Deleting {name} removes its secret key from this device. Unless you exported it, \
         nobody can post as {name} again. Its direct messages, follows, mutes, relay list and \
         unsent posts on this device go too. Notes it already published stay on relays."
    )
}

pub fn export_warning(name: &str) -> String {
    format!(
        "This shows {name}'s secret key, encrypted with your vault passphrase. Anyone who has \
         it and the passphrase can act as {name}. Keep it offline."
    )
}

/// Put `key` on the clipboard and take it off again after a while, unless something else was
/// copied since. The key stays inside the task: it never travels in a `Message`.
pub fn copy(key: &str) -> Task<Message> {
    let key = Zeroizing::new(key.to_owned());
    let wait = crate::off_ui(|| std::thread::sleep(Duration::from_secs(CLIPBOARD_SECS)));
    Task::batch([
        iced::clipboard::write(key.to_string()),
        Task::future(wait).then(move |_| {
            let key = key.clone();
            iced::clipboard::read().then(move |now| {
                let now = now.map(Zeroizing::new);
                if now.as_deref().is_some_and(|n| n.as_str() == key.as_str()) {
                    iced::clipboard::write(String::new())
                } else {
                    Task::none()
                }
            })
        }),
    ])
}

pub fn view<'a>(home: &'a Home, accent: Color) -> Element<'a, Message> {
    let m = &home.manage;
    let can_create = !m.creating && name_ok(&m.name);
    let mut col = Column::new()
        .spacing(t::S2)
        .push(label("Create an identity").font(t::SANS_BOLD))
        .push(
            row![
                text_input("Name (optional)", &m.name)
                    .id(NAME_ID)
                    .on_input(Message::IdentityName)
                    .on_submit_maybe(can_create.then_some(Message::CreateIdentity))
                    .padding(t::S2)
                    .size(t::BODY)
                    .style(t::input(accent)),
                button(label(if m.creating { "Creating…" } else { "Create" }))
                    .padding([t::S2, t::S3])
                    .style(t::primary(accent))
                    .on_press_maybe(can_create.then_some(Message::CreateIdentity)),
            ]
            .spacing(t::S3)
            .align_y(Alignment::Center),
        )
        .push(
            label(crate::NAME_HINT)
                .size(t::META)
                .color(t::QUIET)
                .line_height(t::LEADING),
        );
    if let Some(e) = &m.error {
        col = col.push(label(e.clone()).size(t::META).color(t::FAILED));
    }
    col = col.push(import_view(m, accent));
    col = col.push(Space::new().height(t::S3));
    if home.identities.is_empty() {
        col = col.push(
            label("No identities yet. Create one to post, follow and send messages.")
                .color(t::QUIET)
                .line_height(t::LEADING),
        );
    }
    for (i, ident) in home.identities.iter().enumerate() {
        col = col.push(entry(home, i, ident));
    }
    col.into()
}

fn entry<'a>(home: &'a Home, i: usize, ident: &'a Ident) -> Element<'a, Message> {
    let m = &home.manage;
    // As `IdentityGo` checks: nothing of an identity on its way (a like or deletion mines too).
    let busy = home.messages.sending()
        || home.groups.busy()
        || home.communities.busy()
        || home.posting()
        || !home.feed.busy.is_empty()
        || !home.discover.busy.is_empty();
    let active = i == home.active;
    let small = |words: String| label(words).size(t::META);
    let switch: Element<'a, Message> = if active {
        label("Active").size(t::META).color(ident.hue).into()
    } else {
        button(small(format!("Switch to {}", ident.label)))
            .padding([t::S1, t::S2])
            .style(t::rail_item(false, ident.hue))
            .on_press_maybe((!busy).then_some(Message::Select(i)))
            .into()
    };
    let open = |kind| {
        let on = m
            .panel
            .as_ref()
            .is_some_and(|p| p.id == ident.id && p.kind == kind);
        Message::IdentityPanel((!on).then_some((ident.id, kind)))
    };
    let head = row![
        container(ident_entry(ident, active.then_some(ident.hue))).width(Length::Fill),
        switch,
        button(small("Share".into()))
            .padding([t::S1, t::S2])
            .style(t::rail_item(false, ident.hue))
            .on_press(open(Kind::Share)),
        button(small("Profile".into()))
            .padding([t::S1, t::S2])
            .style(t::rail_item(false, ident.hue))
            .on_press(open(Kind::Profile)),
        button(small("Export".into()))
            .padding([t::S1, t::S2])
            .style(t::rail_item(false, ident.hue))
            .on_press(open(Kind::Export)),
        button(small("Delete".into()))
            .padding([t::S1, t::S2])
            .style(t::rail_item(false, ident.hue))
            // A post or message in flight keeps its identity until it is done.
            .on_press_maybe((!busy).then(|| open(Kind::Delete))),
    ]
    .spacing(t::S2)
    .align_y(Alignment::Center);

    let mut col = column![
        head,
        label(&ident.npub)
            .font(t::MONO)
            .size(t::META)
            .color(t::QUIET)
            .wrapping(iced::widget::text::Wrapping::Glyph),
    ]
    .spacing(t::S1);
    if m.created == Some(ident.id) {
        col = col.push(
            label(format!(
                "{} has no relays yet: switch to it and add one on Relays.",
                ident.label
            ))
            .size(t::META)
            .color(t::QUEUED),
        );
    }
    if let Some(p) = m.panel.as_ref().filter(|p| p.id == ident.id) {
        col = col.push(panel(p, ident, busy));
    }
    container(col).padding([t::S2, 0.0]).into()
}

fn panel<'a>(p: &'a Panel, ident: &'a Ident, busy: bool) -> Element<'a, Message> {
    match p.kind {
        Kind::Share => return share_panel(p, ident),
        Kind::Profile => return profile_panel(p, ident),
        Kind::Export | Kind::Delete => {}
    }
    let (warning, go, going, colour) = match p.kind {
        Kind::Export => (
            export_warning(&ident.label),
            "Show encrypted key".to_owned(),
            "Decrypting…",
            ident.hue,
        ),
        Kind::Delete | Kind::Share | Kind::Profile => (
            delete_warning(&ident.label),
            format!("Delete {}", ident.label),
            "Deleting…",
            t::FAILED,
        ),
    };
    let mut col = column![label(warning).size(t::META).line_height(t::LEADING)].spacing(t::S2);
    if let Some(key) = &p.key {
        col = col.push(
            label(key.0.as_str())
                .font(t::MONO)
                .size(t::META)
                .wrapping(iced::widget::text::Wrapping::Glyph),
        );
        col = col.push(
            row![
                button(label("Hide"))
                    .padding([t::S1, t::S3])
                    .style(t::rail_item(false, ident.hue))
                    .on_press(Message::IdentityPanel(None)),
                button(label(format!(
                    "Copy (cleared from the clipboard in {CLIPBOARD_SECS} s)"
                )))
                .padding([t::S1, t::S3])
                .style(t::rail_item(false, ident.hue))
                .on_press(Message::CopyKey),
            ]
            .spacing(t::S2),
        );
        col = col.push(
            label("A clipboard history, if you use one, may keep its own copy.")
                .size(t::META)
                .color(t::QUIET),
        );
    } else {
        let ready = !p.busy && !p.pass.is_empty() && !(p.kind == Kind::Delete && busy);
        col = col.push(
            text_input("Vault passphrase", &p.pass)
                .id(PASS_ID)
                .secure(true)
                .on_input(|s| Message::IdentityPass(Typed(Zeroizing::new(s))))
                .on_submit_maybe(ready.then_some(Message::IdentityGo))
                .padding(t::S2)
                .size(t::BODY)
                .style(t::input(colour)),
        );
        if let Some(e) = &p.error {
            col = col.push(label(e.clone()).size(t::META).color(t::FAILED));
        }
        col = col.push(
            row![
                button(label(if p.busy { going.to_owned() } else { go }))
                    .padding([t::S1, t::S3])
                    .style(t::primary(colour))
                    .on_press_maybe(ready.then_some(Message::IdentityGo)),
                button(label(if p.kind == Kind::Delete {
                    "Keep"
                } else {
                    "Cancel"
                }))
                .padding([t::S1, t::S3])
                .style(t::rail_item(false, ident.hue))
                .on_press_maybe((!p.held()).then_some(Message::IdentityPanel(None))),
            ]
            .spacing(t::S2),
        );
    }
    container(col).padding(t::S2).style(t::raised).into()
}

/// Outside text is sanitised once, when it arrives; hues follow the identity, not its place.
pub fn idents(list: Vec<IdentityInfo>) -> Vec<Ident> {
    let hues = t::hues(&list.iter().map(|i| i.id).collect::<Vec<_>>());
    list.into_iter()
        .zip(hues)
        .map(|(i, hue)| Ident {
            id: i.id,
            label: i
                .label
                .map(|l| crate::text::line(&l, crate::NAME_CHARS))
                .filter(|l| !l.is_empty())
                .unwrap_or_else(|| format!("Identity {}", i.id)),
            fingerprint: crate::text::line(&i.fingerprint, 16),
            npub: i.npub,
            hue,
        })
        .collect()
}

fn small<'a>(words: impl Into<String>, colour: Color) -> Element<'a, Message> {
    label(words.into())
        .size(t::META)
        .color(colour)
        .line_height(t::LEADING)
        .into()
}

fn close<'a>(hue: Color, enabled: bool) -> Element<'a, Message> {
    button(label("Close"))
        .padding([t::S1, t::S3])
        .style(t::rail_item(false, hue))
        .on_press_maybe(enabled.then_some(Message::IdentityPanel(None)))
        .into()
}

fn share_panel<'a>(p: &'a Panel, ident: &'a Ident) -> Element<'a, Message> {
    let mut col = column![small(
        format!(
            "Give this to people so they can follow {0} or message {0}. It names {0}'s relays, \
             so share it only where that's fine.",
            ident.label
        ),
        t::TEXT
    )]
    .spacing(t::S2);
    match (&p.shared, &p.error) {
        (Some(np), _) => {
            col = col.push(
                label(np.as_str())
                    .font(t::MONO)
                    .size(t::META)
                    .wrapping(iced::widget::text::Wrapping::Glyph),
            );
        }
        (None, Some(e)) => col = col.push(small(e.clone(), t::FAILED)),
        (None, None) => col = col.push(small("Loading…", t::QUIET)),
    }
    col = col.push(
        row![
            button(label("Copy"))
                .padding([t::S1, t::S3])
                .style(t::primary(ident.hue))
                .on_press_maybe(
                    p.shared
                        .is_some()
                        .then_some(Message::Ident(IdentMsg::CopyShare))
                ),
            close(ident.hue, true),
        ]
        .spacing(t::S2),
    );
    container(col).padding(t::S2).style(t::raised).into()
}

fn profile_panel<'a>(p: &'a Panel, ident: &'a Ident) -> Element<'a, Message> {
    let hue = ident.hue;
    let mut col = column![small(
        format!(
            "What others see for {}. Published to its write relays; anyone can read it.",
            ident.label
        ),
        t::TEXT
    )]
    .spacing(t::S2);
    if p.loading {
        col = col.push(small("Loading…", t::QUIET));
    } else if !p.loaded {
        // An empty form saved would wipe the published profile.
        col = col
            .push(small(p.error.clone().unwrap_or_default(), t::FAILED))
            .push(close(hue, true));
    } else {
        let ready = !p.busy && name_ok(&p.name);
        col = col
            .push(
                text_input("Name", &p.name)
                    .id(PROFILE_NAME_ID)
                    .on_input(|s| Message::Ident(IdentMsg::ProfileName(s)))
                    .padding(t::S2)
                    .size(t::BODY)
                    .style(t::input(hue)),
            )
            .push(
                text_editor(&p.about)
                    .placeholder("About (optional)")
                    .on_action(|a| {
                        Message::Ident(IdentMsg::ProfileAbout(crate::feed::EditAction(a)))
                    })
                    .height(100)
                    .wrapping(iced::widget::text::Wrapping::WordOrGlyph)
                    .padding(t::S2)
                    .size(t::BODY)
                    .style(t::editor(hue)),
            );
        col = col
            .push(look(&p.picture, false, p.busy, hue))
            .push(look(&p.banner, true, p.busy, hue));
        if let Some(e) = &p.error {
            col = col.push(small(e.clone(), t::FAILED));
        } else if p.saved {
            col = col.push(small("Saved.", t::SENT));
        }
        col = col.push(
            row![
                button(label(if p.busy { "Saving…" } else { "Save" }))
                    .padding([t::S1, t::S3])
                    .style(t::primary(hue))
                    .on_press_maybe(ready.then_some(Message::Ident(IdentMsg::SaveProfile))),
                close(hue, !p.busy),
            ]
            .spacing(t::S2),
        );
    }
    container(col).padding(t::S2).style(t::raised).into()
}

/// The picture or banner part of the profile editor.
fn look<'a>(l: &'a Look, banner: bool, busy: bool, hue: Color) -> Element<'a, Message> {
    let what = if banner { "Banner" } else { "Picture" };
    let mut col = column![label(what).size(t::META).font(t::SANS_BOLD)].spacing(t::S1);
    if l.current.is_some() && l.picks.is_empty() {
        let (words, action, drop) = if l.drop {
            ("Removed when you save.", "Keep it", false)
        } else {
            ("The published one stays.", "Remove it", true)
        };
        col = col.push(
            row![
                small(words, t::QUIET),
                button(label(action).size(t::META))
                    .padding([2.0, t::S2])
                    .style(t::rail_item(false, hue))
                    .on_press_maybe(
                        (!busy).then_some(Message::Ident(IdentMsg::ProfileDrop(banner, drop)))
                    ),
            ]
            .spacing(t::S2)
            .align_y(Alignment::Center),
        );
    }
    col = col.push(media::picks_view(
        &l.picks,
        1,
        media::Words::None,
        busy,
        move |m| Message::Ident(IdentMsg::ProfilePicks(banner, m)),
        hue,
    ));
    if !l.picks.is_empty() {
        col = col.push(small(
            "Shown next to your identicon and fingerprint, never instead of them. Anyone can \
             download it from the image server.",
            t::QUIET,
        ));
    }
    col.into()
}

/// "Import an identity", under Create.
fn import_view<'a>(m: &'a Manage, accent: Color) -> Element<'a, Message> {
    let Some(im) = &m.import else {
        return button(label("Import an identity…").size(t::META))
            .padding([t::S1, t::S3])
            .style(t::rail_item(false, accent))
            .on_press(Message::Ident(IdentMsg::ImportOpen(true)))
            .into();
    };
    let ready = !im.busy && !im.key.is_empty() && !im.pass.is_empty() && name_ok(&im.name);
    let mut col = column![
        label("Import an identity").font(t::SANS_BOLD),
        small(
            "From an encrypted key (ncryptsec1…) exported by ungov or another Nostr app, and \
             the passphrase it was encrypted with, which need not be this vault's.",
            t::QUIET
        ),
        text_input("ncryptsec1…", &im.key)
            .id(IMPORT_KEY_ID)
            .secure(true)
            .on_input(|s| Message::Ident(IdentMsg::ImportKey(Typed(Zeroizing::new(s)))))
            .padding(t::S2)
            .size(t::BODY)
            .style(t::input(accent)),
        text_input("Its passphrase", &im.pass)
            .secure(true)
            .on_input(|s| Message::Ident(IdentMsg::ImportPass(Typed(Zeroizing::new(s)))))
            .on_submit_maybe(ready.then_some(Message::Ident(IdentMsg::Import)))
            .padding(t::S2)
            .size(t::BODY)
            .style(t::input(accent)),
        text_input("Name (optional)", &im.name)
            .on_input(|s| Message::Ident(IdentMsg::ImportName(s)))
            .padding(t::S2)
            .size(t::BODY)
            .style(t::input(accent)),
    ]
    .spacing(t::S2);
    if let Some(e) = &im.error {
        col = col.push(small(e.clone(), t::FAILED));
    }
    col.push(
        row![
            button(label(if im.busy { "Importing…" } else { "Import" }))
                .padding([t::S1, t::S3])
                .style(t::primary(accent))
                .on_press_maybe(ready.then_some(Message::Ident(IdentMsg::Import))),
            button(label("Cancel"))
                .padding([t::S1, t::S3])
                .style(t::rail_item(false, accent))
                .on_press_maybe((!im.busy).then_some(Message::Ident(IdentMsg::ImportOpen(false)))),
        ]
        .spacing(t::S2),
    )
    .into()
}

/// What opening a panel asks the daemon for: Share its `nprofile`, Profile its current kind 0.
pub fn open_panel(app: &App, id: i64, kind: Kind) -> Task<Message> {
    let (Screen::Home(home), Some(conn)) = (&app.screen, &app.conn) else {
        return Task::none();
    };
    let epoch = app.epoch;
    match kind {
        Kind::Export | Kind::Delete => operation::focus(PASS_ID),
        Kind::Share => Task::perform(
            call(conn, "identity.share", IdentityRef { identity: id }),
            move |r| Message::Ident(IdentMsg::Shared(epoch, id, r)),
        ),
        Kind::Profile => {
            let Some(npub) = home
                .identities
                .iter()
                .find(|i| i.id == id)
                .map(|i| i.npub.clone())
            else {
                return Task::none();
            };
            Task::perform(
                call(conn, "profile.get", KeyRef { pubkey: npub }),
                move |r| Message::Ident(IdentMsg::Profile(epoch, id, r)),
            )
        }
    }
}

impl App {
    /// The open panel of `kind`, whichever identity it is for.
    fn panel_of_open(&mut self, kind: Kind) -> Option<&mut Panel> {
        match &mut self.screen {
            Screen::Home(home) => home.manage.panel.as_mut().filter(|p| p.kind == kind),
            _ => None,
        }
    }

    /// The open panel of `kind` for identity `id`, if any.
    fn panel_of(&mut self, id: i64, kind: Kind) -> Option<&mut Panel> {
        match &mut self.screen {
            Screen::Home(home) => home
                .manage
                .panel
                .as_mut()
                .filter(|p| p.id == id && p.kind == kind),
            _ => None,
        }
    }

    pub(crate) fn ident_update(&mut self, m: IdentMsg) -> Task<Message> {
        match m {
            IdentMsg::Shared(epoch, ..)
            | IdentMsg::Profile(epoch, ..)
            | IdentMsg::ProfileSaved(epoch, ..)
            | IdentMsg::Imported(epoch, ..)
                if epoch != self.epoch =>
            {
                Task::none()
            }
            IdentMsg::Shared(_, id, r) => {
                if let Err(Fail::Gone(e)) = &r {
                    return self.lost(e.clone());
                }
                if let Some(p) = self.panel_of(id, Kind::Share) {
                    p.loading = false;
                    match r {
                        Ok(s) => p.shared = Some(s.nprofile),
                        Err(e) => p.error = Some(e.to_string()),
                    }
                }
                Task::none()
            }
            IdentMsg::CopyShare => {
                let Screen::Home(home) = &self.screen else {
                    return Task::none();
                };
                // Public: no clearing, unlike an exported key.
                match home.manage.panel.as_ref().and_then(|p| p.shared.clone()) {
                    Some(np) => iced::clipboard::write(np),
                    None => Task::none(),
                }
            }
            IdentMsg::Profile(_, id, r) => {
                match &r {
                    Err(Fail::Gone(e)) => return self.lost(e.clone()),
                    Err(Fail::Locked) => return self.follow_vault(VaultState::Locked),
                    _ => {}
                }
                let Some(p) = self.panel_of(id, Kind::Profile).filter(|p| p.loading) else {
                    return Task::none();
                };
                p.loading = false;
                match r {
                    // Our own profile, as this device has it: what was last published.
                    // Outside text, even from our own key (a profile another app made before
                    // an import): through the sanitiser, as every name and about shown.
                    Ok(info) => {
                        p.name = crate::text::line(
                            info.author.name.as_deref().unwrap_or_default(),
                            NAME_CHARS,
                        );
                        let about = crate::text::block(
                            info.about.as_deref().unwrap_or_default(),
                            ABOUT_CHARS,
                            usize::MAX,
                        );
                        p.about = text_editor::Content::with_text(&about);
                        p.picture = Look {
                            current: info.author.picture.as_ref().map(|m| m.sha256.clone()),
                            ..Look::default()
                        };
                        p.banner = Look {
                            current: info.banner.as_ref().map(|m| m.sha256.clone()),
                            ..Look::default()
                        };
                        p.loaded = true;
                    }
                    Err(e) => {
                        p.error = Some(e.to_string());
                        return Task::none();
                    }
                }
                operation::focus(PROFILE_NAME_ID)
            }
            IdentMsg::ProfileName(s) => {
                if let Screen::Home(home) = &mut self.screen
                    && let Some(p) = home
                        .manage
                        .panel
                        .as_mut()
                        .filter(|p| p.kind == Kind::Profile)
                    && !p.busy
                {
                    if name_ok(&s) {
                        p.name = s;
                        p.error = None;
                    } else {
                        p.error = Some(format!(
                            "A name is at most {NAME_CHARS} characters on one line."
                        ));
                    }
                    p.saved = false;
                }
                Task::none()
            }
            IdentMsg::ProfileAbout(crate::feed::EditAction(a)) => {
                if let Screen::Home(home) = &mut self.screen
                    && let Some(p) = home
                        .manage
                        .panel
                        .as_mut()
                        .filter(|p| p.kind == Kind::Profile)
                    && (!p.busy || !a.is_edit())
                {
                    let before = p.about.text();
                    let edit = a.is_edit();
                    p.about.perform(a);
                    if edit {
                        p.saved = false;
                        if p.about.text().chars().count() > ABOUT_CHARS {
                            p.about = text_editor::Content::with_text(&before);
                            p.error = Some(format!("About is at most {ABOUT_CHARS} characters."));
                        } else {
                            p.error = None;
                        }
                    }
                }
                Task::none()
            }
            IdentMsg::SaveProfile => {
                let socket = self.socket.clone();
                let epoch = self.epoch;
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                let Some(p) = home
                    .manage
                    .panel
                    .as_mut()
                    .filter(|p| p.kind == Kind::Profile)
                else {
                    return Task::none();
                };
                if p.busy || !p.loaded || !name_ok(&p.name) {
                    return Task::none();
                }
                p.busy = true;
                p.error = None;
                let name = p.name.trim().to_owned();
                let about = p.about.text().trim().to_owned();
                let mut params = ProfileSet {
                    identity: p.id,
                    name: (!name.is_empty()).then_some(name),
                    about: (!about.is_empty()).then_some(about),
                    picture: p.picture.kept(),
                    banner: p.banner.kept(),
                };
                let id = p.id;
                let new_picture = p.picture.picks.items.clone();
                let new_banner = p.banner.picks.items.clone();
                // Uploads over Tor, then mines its proof of work: a connection of its own.
                Task::perform(
                    media::uploaded_then(socket, id, new_picture, UploadPurpose::Avatar, {
                        move |c, picture| {
                            if let Some(r) = picture.into_iter().next() {
                                params.picture = Some(r);
                            }
                            let banner =
                                media::upload_on(c, id, &new_banner, UploadPurpose::Banner)?;
                            if let Some(r) = banner.into_iter().next() {
                                params.banner = Some(r);
                            }
                            let _: Published = c.call("profile.set", &params)?;
                            Ok((
                                params.picture.map(|r| r.sha256),
                                params.banner.map(|r| r.sha256),
                            ))
                        }
                    }),
                    move |r| Message::Ident(IdentMsg::ProfileSaved(epoch, id, r)),
                )
            }
            IdentMsg::ProfileSaved(_, id, r) => {
                match &r {
                    Err(Fail::Gone(e)) => return self.lost(e.clone()),
                    Err(Fail::Locked) => return self.follow_vault(VaultState::Locked),
                    _ => {}
                }
                if let Some(p) = self.panel_of(id, Kind::Profile).filter(|p| p.busy) {
                    p.busy = false;
                    match r {
                        Ok((picture, banner)) => {
                            p.saved = true;
                            p.picture = Look {
                                current: picture,
                                ..Look::default()
                            };
                            p.banner = Look {
                                current: banner,
                                ..Look::default()
                            };
                        }
                        // A picture published from another device can't be resent from
                        // this one: say what to do instead of the daemon's words.
                        Err(Fail::Other(m)) if m.contains("unknown or unowned media upload") => {
                            p.error = Some(UNOWNED_LOOK.into());
                        }
                        Err(e) => p.error = Some(e.to_string()),
                    }
                }
                Task::none()
            }
            IdentMsg::ProfilePicks(banner, m) => {
                if let Some(p) = self.panel_of_open(Kind::Profile).filter(|p| !p.busy) {
                    let look = if banner {
                        &mut p.banner
                    } else {
                        &mut p.picture
                    };
                    look.picks.update(m, 1);
                    p.saved = false;
                }
                Task::none()
            }
            IdentMsg::ProfileDrop(banner, drop) => {
                if let Some(p) = self.panel_of_open(Kind::Profile).filter(|p| !p.busy) {
                    let look = if banner {
                        &mut p.banner
                    } else {
                        &mut p.picture
                    };
                    look.drop = drop;
                    p.saved = false;
                }
                Task::none()
            }
            IdentMsg::ImportOpen(open) => {
                if let Screen::Home(home) = &mut self.screen
                    && !home.manage.import.as_ref().is_some_and(|i| i.busy)
                {
                    // Closing drops what was typed.
                    home.manage.import = open.then(Import::default);
                    if open {
                        return operation::focus(IMPORT_KEY_ID);
                    }
                }
                Task::none()
            }
            IdentMsg::ImportKey(Typed(s)) => {
                if let Screen::Home(home) = &mut self.screen
                    && let Some(im) = home.manage.import.as_mut().filter(|i| !i.busy)
                {
                    // The old buffer is wiped when its Zeroizing drops.
                    im.key = s;
                    im.error = None;
                }
                Task::none()
            }
            IdentMsg::ImportPass(Typed(s)) => {
                if let Screen::Home(home) = &mut self.screen
                    && let Some(im) = home.manage.import.as_mut().filter(|i| !i.busy)
                {
                    im.pass = s;
                    im.error = None;
                }
                Task::none()
            }
            IdentMsg::ImportName(s) => {
                if let Screen::Home(home) = &mut self.screen
                    && let Some(im) = home.manage.import.as_mut().filter(|i| !i.busy)
                {
                    if name_ok(&s) {
                        im.name = s;
                        im.error = None;
                    } else {
                        im.error = Some(format!(
                            "A name is at most {NAME_CHARS} characters on one line."
                        ));
                    }
                }
                Task::none()
            }
            IdentMsg::Import => {
                let socket = self.socket.clone();
                let epoch = self.epoch;
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                let Some(im) = home.manage.import.as_mut() else {
                    return Task::none();
                };
                if im.busy || im.key.is_empty() || im.pass.is_empty() || !name_ok(&im.name) {
                    return Task::none();
                }
                im.busy = true;
                im.error = None;
                // Copied into exact-size boxes; the typed buffers are wiped.
                let key = SecretString::from(im.key.trim());
                let pass = SecretString::from(im.pass.as_str());
                im.key = Zeroizing::default();
                im.pass = Zeroizing::default();
                let name = im.name.trim();
                let params = IdentityImport {
                    ncryptsec: Passphrase(key),
                    passphrase: Passphrase(pass),
                    label: (!name.is_empty()).then(|| name.to_owned()),
                };
                // scrypt in the daemon: a connection of its own.
                Task::perform(alone(socket, "identity.import", params), move |r| {
                    Message::Ident(IdentMsg::Imported(epoch, r))
                })
            }
            IdentMsg::Imported(_, r) => {
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                let Some(im) = home.manage.import.as_mut().filter(|i| i.busy) else {
                    return Task::none();
                };
                match r {
                    Ok(info) => {
                        home.manage.import = None;
                        // Not made active, as with Create: it says it has no relays yet.
                        home.manage.created = Some(info.id);
                        self.load_identities()
                    }
                    Err(Fail::Gone(e)) => self.lost(e),
                    Err(Fail::Locked) => self.follow_vault(VaultState::Locked),
                    Err(e) => {
                        im.busy = false;
                        im.error = Some(match e {
                            Fail::WrongPassphrase => {
                                "Wrong passphrase for this key. Try again.".into()
                            }
                            e => e.to_string(),
                        });
                        operation::focus(IMPORT_KEY_ID)
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod look_tests {
    use super::*;

    #[test]
    fn saving_a_profile_keeps_its_picture_unless_removed_or_replaced() {
        let mut l = Look {
            current: Some("ab".repeat(32)),
            ..Look::default()
        };
        // kind 0 is replaced whole: the published picture goes with every save.
        assert_eq!(l.kept().map(|r| r.sha256), Some("ab".repeat(32)));
        l.drop = true;
        assert!(l.kept().is_none());
        l.drop = false;
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("me.png");
        std::fs::write(&f, b"x").unwrap();
        l.picks
            .update(media::PickMsg::Path(f.to_str().unwrap().into()), 1);
        l.picks.update(media::PickMsg::Add, 1);
        // A new one replaces it (uploaded on save).
        assert!(l.kept().is_none());
        assert!(Look::default().kept().is_none());
    }
}
