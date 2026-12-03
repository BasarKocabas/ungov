//! Messages tab: NIP-17 direct messages (guide 11.2, 12.2). Outside text is sanitised when it
//! arrives; no read receipts, typing indicators or presence (they leak metadata).

use iced::widget::{
    Column, Space, button, column, container, row, rule, scrollable, text as label, text_input,
};
use iced::{Alignment, Color, Element, Length};
use ungov_ipc::{Author, Conversation, Conversations, Delivery};

use crate::theme as t;
use crate::{
    Ident, Message, NAME_CHARS, NOTE_CHARS, NOTE_LINES, ago, identicon, line_rule, name, text, user,
};

pub const PEER_ID: &str = "dm-peer";
pub const DRAFT_ID: &str = "dm-draft";
/// An nprofile with a handful of onion relay hints fits easily.
pub const PEER_CHARS: usize = 1000;
// shortcut: one-line field capped at 4000 characters; move to a multi-line editor (and the
// NIP-44 limit) when long messages are wanted.
/// An image goes in a message of its own.
pub const IMAGE_ALONE: &str =
    "An image is sent as a message of its own: send the text first, or remove the image.";

pub const DRAFT_CHARS: usize = 4000;

#[derive(Default)]
pub struct Messages {
    pub list: Vec<(Who, u64)>,
    pub more: bool,
    pub list_loading: bool,
    /// The list has arrived once; refreshes then leave what is shown alone (no flicker).
    pub loaded: bool,
    /// Typed npub or nprofile of a new conversation.
    pub peer_input: String,
    /// A contact being opened (`dm.list` in flight).
    pub opening: Option<String>,
    /// Why the list or opening a conversation failed.
    pub error: Option<String>,
    pub chat: Option<Chat>,
}

/// Someone else, sanitised.
#[derive(Clone)]
pub struct Who {
    pub npub: String,
    pub name: Option<String>,
    pub fingerprint: String,
    /// Their onion-only profile picture, if they set one: shown beside the identicon.
    pub picture: Option<Box<crate::media::Attach>>,
}

impl Who {
    pub fn from(a: Author) -> Self {
        Who {
            name: a
                .name
                .map(|s| text::line(&s, NAME_CHARS))
                .filter(|s| !s.is_empty()),
            fingerprint: text::line(&a.fingerprint, 16),
            picture: a
                .picture
                .as_deref()
                .map(|p| Box::new(crate::media::Attach::profile(&a.npub, false, p))),
            npub: a.npub,
        }
    }
}

pub struct Chat {
    /// What `dm.list` and `dm.send` are called with: the npub, or the nprofile the user pasted
    /// (its relay hints help find the inbox list).
    pub contact: String,
    pub peer: Who,
    pub messages: Vec<Dm>,
    pub more: bool,
    pub loading: bool,
    pub draft: Draft,
    /// Sent to the daemon, not yet accepted.
    pub sending: Option<Draft>,
    /// An image to send (on its own: NIP-17 `kind:15` carries no text), and whether the one
    /// being sent is an image.
    pub picks: crate::media::Picks,
    pub sending_image: bool,
    pub error: Option<String>,
}

pub struct Dm {
    pub from_me: bool,
    pub created_at: u64,
    pub text: String,
    pub delivery: Option<Delivery>,
    /// An encrypted image (NIP-17 `kind:15`).
    pub media: Option<crate::media::Attach>,
}

/// Message text as typed. `Debug` never shows it (R-10; iced's debug tooling prints messages).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Draft(pub String);

impl std::fmt::Debug for Draft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Draft(..)")
    }
}

impl Messages {
    /// A message is on its way to the daemon.
    pub fn sending(&self) -> bool {
        self.chat.as_ref().is_some_and(|c| c.sending.is_some())
    }

    /// "No conversations yet": once the list is known to be empty, and not beside a
    /// conversation just opened (it joins the list with its first message).
    pub fn empty_hint(&self) -> bool {
        self.loaded && self.list.is_empty() && self.chat.is_none()
    }
}

/// Only public-key forms: a hex string could be a secret key pasted by mistake, and the
/// contact is looked up on relays.
pub fn contact(input: &str) -> Option<String> {
    let s = input.trim();
    (s.starts_with("npub1") || s.starts_with("nprofile1")).then(|| s.to_owned())
}

pub fn list(c: Conversations) -> (Vec<(Who, u64)>, bool) {
    (
        c.conversations
            .into_iter()
            .map(|c| (Who::from(c.peer), c.last_at))
            .collect(),
        c.more,
    )
}

pub fn chat(contact: String, c: Conversation) -> Chat {
    let mut chat = Chat {
        contact,
        peer: Who::from(c.peer.clone()),
        messages: Vec::new(),
        more: false,
        loading: false,
        draft: Draft::default(),
        sending: None,
        picks: crate::media::Picks::default(),
        sending_image: false,
        error: None,
    };
    refresh(&mut chat, c);
    chat
}

pub fn refresh(chat: &mut Chat, c: Conversation) {
    chat.loading = false;
    chat.peer = Who::from(c.peer);
    chat.more = c.more;
    chat.messages = c
        .messages
        .into_iter()
        .map(|m| {
            let mut text = text::block(&m.text, NOTE_CHARS, NOTE_LINES);
            if m.truncated && !text.ends_with('…') {
                text.push('…');
            }
            Dm {
                media: m.media.as_ref().map(|a| crate::media::Attach::dm(&m.id, a)),
                from_me: m.from_me,
                created_at: m.created_at,
                text,
                delivery: m.delivery,
            }
        })
        .collect();
}

/// A failed send puts its text back in front of whatever was typed since.
pub fn restore(chat: &mut Chat, sent: Draft) {
    chat.draft.0 = if chat.draft.0.is_empty() {
        sent.0
    } else {
        format!("{} {}", sent.0, chat.draft.0)
    };
}

/// "Queued / sent to n relays" (guide 12.3), counted over the peer's inbox relays.
pub fn delivery(d: Option<Delivery>) -> (String, Color) {
    let Some(d) = d else {
        // Sent before delivery was tracked.
        return ("Delivery unknown".into(), t::QUIET);
    };
    let total = d.queued + d.sent + d.failed;
    if d.sent > 0 {
        let s = if total == 1 { "" } else { "s" };
        (format!("Sent to {} of {total} relay{s}", d.sent), t::SENT)
    } else if d.queued > 0 {
        ("Queued".into(), t::QUEUED)
    } else if d.failed > 0 {
        ("Couldn't be delivered to any relay".into(), t::FAILED)
    } else {
        ("Queued".into(), t::QUEUED)
    }
}

pub fn view<'a>(
    m: &'a Messages,
    md: &'a crate::media::Media,
    me: &'a Ident,
    accent: Color,
) -> Element<'a, Message> {
    let open = text_input("npub or nprofile", &m.peer_input)
        .id(PEER_ID)
        .on_input(Message::PeerInput)
        .on_submit_maybe(contact(&m.peer_input).map(Message::Open))
        .padding(t::S2)
        .size(t::BODY)
        .style(t::input(accent));
    let opening = m.opening.is_some();
    let busy = opening || m.sending();
    let mut side = Column::new().spacing(t::S1).push(
        row![
            open,
            button(label(if opening { "Opening…" } else { "Open" }))
                .padding([t::S2, t::S3])
                .style(t::primary(accent))
                .on_press_maybe(contact(&m.peer_input).filter(|_| !busy).map(Message::Open),),
        ]
        .spacing(t::S1),
    );
    if let Some(e) = &m.error {
        side = side.push(label(e.clone()).size(t::META).color(t::FAILED));
    }
    side = side.push(Space::new().height(t::S2));
    if m.empty_hint() {
        side = side.push(
            label("No conversations yet. Paste someone's npub or nprofile above to write to them.")
                .size(t::META)
                .color(t::QUIET)
                .line_height(t::LEADING),
        );
    }
    for (who, last_at) in &m.list {
        let on = m.chat.as_ref().is_some_and(|c| c.peer.npub == who.npub);
        side = side.push(
            button(
                row![
                    identicon(&who.npub, 24.0, None),
                    column![
                        name(label(who.name.as_deref().unwrap_or("No name")).font(t::SANS_BOLD)),
                        label(&who.fingerprint)
                            .font(t::MONO)
                            .size(t::META)
                            .color(t::QUIET),
                    ]
                    .spacing(2),
                    Space::new().width(Length::Fill),
                    label(ago(*last_at)).size(t::META).color(t::QUIET),
                ]
                .spacing(t::S2)
                .align_y(Alignment::Center),
            )
            .width(Length::Fill)
            .padding(t::S2)
            .style(t::rail_item(on, accent))
            .on_press_maybe((!busy).then(|| Message::Open(who.npub.clone()))),
        );
    }
    if m.more {
        side = side.push(
            label("Older conversations aren't listed.")
                .size(t::META)
                .color(t::QUIET),
        );
    }

    let main: Element<'_, Message> = match &m.chat {
        None => container(
            label("Pick a conversation, or open a new one with an npub or nprofile.")
                .color(t::QUIET),
        )
        .padding([t::S3, t::S4])
        .into(),
        Some(c) => chat_view(c, md, me, accent),
    };

    row![
        container(scrollable(side.padding([t::S3, t::S3])))
            .width(t::LIST)
            .height(Length::Fill),
        rule::vertical(1).style(line_rule),
        main,
    ]
    .into()
}

fn chat_view<'a>(
    c: &'a Chat,
    md: &'a crate::media::Media,
    me: &'a Ident,
    accent: Color,
) -> Element<'a, Message> {
    let mut head = row![identicon(&c.peer.npub, 24.0, None)]
        .spacing(t::S2)
        .align_y(Alignment::Center);
    if let Some(n) = &c.peer.name {
        head = head.push(name(label(n).font(t::SANS_BOLD)));
    }
    head = head.push(
        label(&c.peer.fingerprint)
            .font(t::MONO)
            .size(t::META)
            .color(t::QUIET),
    );

    let mut list = Column::new().spacing(t::S3).padding([t::S3, t::S4]);
    if c.more {
        list = list.push(
            label("Older messages aren't shown yet.")
                .size(t::META)
                .color(t::QUIET),
        );
    }
    if c.messages.is_empty() && c.sending.is_none() {
        list = list.push(label("No messages yet.").color(t::QUIET));
    }
    // Someone the user has written to counts as followed for auto-loading; a stranger who
    // wrote first does not.
    let at = if c.messages.iter().any(|m| m.from_me) {
        crate::media::Place::Followed
    } else {
        crate::media::Place::Stranger
    };
    for m in &c.messages {
        list = list.push(bubble(m, md, at, accent));
    }
    if let Some(d) = &c.sending {
        list = list.push(mine(
            &d.0,
            "now".into(),
            if c.sending_image {
                "Preparing: encrypting and uploading the image over Tor, finding their inbox, \
                 proof of work…"
                    .into()
            } else {
                "Preparing: finding their inbox, proof of work…".into()
            },
            t::QUEUED,
        ));
    }

    // Guide 11.2: the UI must say this; permanent, not a dismissable banner.
    let notice = label(format!(
        "No forward secrecy: anyone who later gets {}'s key can read every message in this \
         conversation.",
        me.label
    ))
    .size(t::META)
    .color(t::QUIET);

    let can_send = c.sending.is_none() && (!c.draft.0.trim().is_empty() || !c.picks.is_empty());
    let compose = row![
        text_input(&format!("Message as {}", me.label), &c.draft.0)
            .id(DRAFT_ID)
            .on_input(|s| Message::DraftChanged(Draft(s)))
            .on_submit_maybe(can_send.then_some(Message::Send))
            .padding(t::S2 + 2.0)
            .size(t::BODY)
            .style(t::input(accent)),
        button(label("Send"))
            .padding([t::S2, t::S3])
            .style(t::primary(accent))
            .on_press_maybe(can_send.then_some(Message::Send)),
    ]
    .spacing(t::S2);

    let mut bottom = column![notice].spacing(t::S2).padding([t::S3, t::S4]);
    bottom = bottom.push(crate::media::picks_view(
        &c.picks,
        1,
        crate::media::Words::None,
        c.sending.is_some(),
        Message::DmPicks,
        accent,
    ));
    if let Some(e) = &c.error {
        bottom = bottom.push(label(e.clone()).size(t::META).color(t::FAILED));
    }
    bottom = bottom.push(compose);

    column![
        container(head).padding([t::S2, t::S4]),
        rule::horizontal(1).style(line_rule),
        scrollable(list)
            .anchor_bottom()
            .height(Length::Fill)
            .width(Length::Fill),
        rule::horizontal(1).style(line_rule),
        bottom,
    ]
    .width(Length::Fill)
    .into()
}

fn bubble<'a>(
    m: &'a Dm,
    md: &'a crate::media::Media,
    at: crate::media::Place,
    accent: Color,
) -> Element<'a, Message> {
    let image = m
        .media
        .as_ref()
        .map(|a| crate::media::card(md, a, at, accent));
    if m.from_me {
        let (state, color) = delivery(m.delivery);
        let bubble = mine(&m.text, ago(m.created_at), state, color);
        return match image {
            Some(img) => column![
                container(img)
                    .width(Length::Fill)
                    .align_x(iced::alignment::Horizontal::Right),
                bubble
            ]
            .spacing(2)
            .into(),
            None => bubble,
        };
    }
    // Theirs: left, no background, no status line. A peer's text cannot pass for ours.
    let mut col = column![].spacing(2).max_width(t::COLUMN);
    if !m.text.is_empty() {
        col = col.push(user(
            label(&m.text)
                .size(t::BODY)
                .line_height(t::LEADING)
                .wrapping(iced::widget::text::Wrapping::WordOrGlyph),
        ));
    }
    if let Some(img) = image {
        col = col.push(img);
    }
    col.push(label(ago(m.created_at)).size(t::META).color(t::QUIET))
        .into()
}

/// Ours: right, raised, with the app's own delivery line under it.
pub(crate) fn mine<'a>(
    text: &'a str,
    when: String,
    state: String,
    color: Color,
) -> Element<'a, Message> {
    container(
        container(
            column![
                user(
                    label(text)
                        .size(t::BODY)
                        .line_height(t::LEADING)
                        .wrapping(iced::widget::text::Wrapping::WordOrGlyph)
                ),
                row![
                    label(when).size(t::META).color(t::QUIET),
                    label(state).size(t::META).color(color),
                ]
                .spacing(t::S2),
            ]
            .spacing(2),
        )
        .padding([t::S2, t::S3])
        .max_width(t::COLUMN)
        .style(|th| container::Style {
            border: iced::Border {
                radius: t::RADIUS.into(),
                ..iced::Border::default()
            },
            ..t::raised(th)
        }),
    )
    .width(Length::Fill)
    .align_x(Alignment::End)
    .into()
}
