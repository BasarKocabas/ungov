//! Identities screen (guide 12.2): create, switch, export, delete.
//! Export and delete ask for the vault passphrase again; the daemon checks it.

use std::time::Duration;

use iced::widget::{Column, Space, button, column, container, row, text as label, text_input};
use iced::{Alignment, Color, Element, Length, Task};
use ungov_ipc::IdentityInfo;
use zeroize::Zeroizing;

use crate::theme as t;
use crate::{Home, Ident, Message, Typed, ident_entry};

/// The daemon's limit (`MAX_LABEL` in ungov-cored).
pub const NAME_CHARS: usize = 64;
pub const NAME_ID: &str = "identity-name";
pub const PASS_ID: &str = "identity-pass";
/// How long a copied key stays on the clipboard.
pub const CLIPBOARD_SECS: u64 = 60;

#[derive(Default)]
pub struct Manage {
    pub name: String,
    pub creating: bool,
    /// Just created: it has no relays yet, so say where to add them.
    pub created: Option<i64>,
    pub error: Option<String>,
    /// Export or delete, for one identity at a time.
    pub panel: Option<Panel>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Export,
    Delete,
}

pub struct Panel {
    pub id: i64,
    pub kind: Kind,
    pub pass: Zeroizing<String>,
    pub busy: bool,
    pub error: Option<String>,
    /// The exported `ncryptsec`, shown until Hide, leaving the screen or Lock.
    pub key: Option<Secret>,
}

impl Panel {
    /// A delete is with the daemon.
    pub fn deleting(&self) -> bool {
        self.busy && self.kind == Kind::Delete
    }

    pub fn new(id: i64, kind: Kind) -> Self {
        Panel {
            id,
            kind,
            pass: Zeroizing::default(),
            busy: false,
            error: None,
            key: None,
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
            label("Each identity is a separate key; relays can't link them to each other.")
                .size(t::META)
                .color(t::QUIET),
        );
    if let Some(e) = &m.error {
        col = col.push(label(e.clone()).size(t::META).color(t::FAILED));
    }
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
    let busy = home.messages.sending() || home.feed.posting();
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
    let (warning, go, going, colour) = match p.kind {
        Kind::Export => (
            export_warning(&ident.label),
            "Show encrypted key".to_owned(),
            "Decrypting…",
            ident.hue,
        ),
        Kind::Delete => (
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
                .on_press_maybe((!p.deleting()).then_some(Message::IdentityPanel(None))),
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
