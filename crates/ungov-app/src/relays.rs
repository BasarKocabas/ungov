//! Relays tab: the active identity's read, write and inbox relays with health (guide 12.2).
//! Health comes from the daemon's local records; nothing here probes a relay.

use iced::widget::{
    Column, Space, button, checkbox, column, container, row, text as label, text_input,
};
use iced::{Alignment, Color, Element, Length};
use ungov_ipc::RelayInfo;

use crate::theme as t;
use crate::{Ident, Message, REASON_CHARS, ago, text, user};

pub const URL_ID: &str = "relay-url";
/// A v3 onion URL with a port and path fits easily.
pub const URL_CHARS: usize = 300;

#[derive(Default)]
pub struct Relays {
    pub list: Vec<Row>,
    /// The list has arrived once; refreshes then leave what is shown alone (no flicker).
    pub loaded: bool,
    pub loading: bool,
    pub input: String,
    pub flags: Flags,
    /// An add, change or removal is with the daemon (it republishes the relay list).
    pub busy: bool,
    pub error: Option<String>,
    /// The relay whose removal waits for confirmation.
    pub confirm: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flags {
    pub read: bool,
    pub write: bool,
    pub inbox: bool,
}

impl Default for Flags {
    fn default() -> Self {
        Flags {
            read: true,
            write: true,
            inbox: false,
        }
    }
}

/// One relay, sanitised.
pub struct Row {
    pub url: String,
    pub flags: Flags,
    pub last_synced_at: Option<u64>,
    pub queued: u32,
    pub failed: u32,
    pub last_error: Option<String>,
    pub fail_streak: u32,
    /// Why the inbox login failed (an inbox relay only); part of it can be the relay's words.
    pub inbox_error: Option<String>,
}

pub fn rows(list: Vec<RelayInfo>) -> Vec<Row> {
    list.into_iter()
        .map(|r| Row {
            url: text::line(&r.url, URL_CHARS),
            flags: Flags {
                read: r.read,
                write: r.write,
                inbox: r.inbox,
            },
            last_synced_at: r.last_synced_at,
            queued: r.queued,
            failed: r.failed,
            last_error: r
                .last_error
                .map(|e| text::line(&e, REASON_CHARS))
                .filter(|e| !e.is_empty()),
            fail_streak: r.fail_streak,
            inbox_error: r
                .inbox_error
                .map(|e| text::line(&e, REASON_CHARS))
                .filter(|e| !e.is_empty()),
        })
        .collect()
}

/// A first sieve so Add is only offered for something shaped like an onion relay; the daemon
/// does the real check (INV-1).
pub fn relay_url(input: &str) -> Option<String> {
    let s = input.trim();
    // `ws://` only: TLS adds nothing inside an onion service and the daemon refuses `wss://`.
    let rest = s.strip_prefix("ws://")?;
    let host = rest.split(['/', ':']).next()?;
    host.ends_with(".onion").then(|| s.to_owned())
}

/// What removing `url` costs, in words (destructive actions name what is lost).
pub fn remove_warning(list: &[Row], url: &str, who: &str) -> String {
    let Some(r) = list.iter().find(|r| r.url == url) else {
        return String::new();
    };
    let only =
        |f: fn(&Flags) -> bool| f(&r.flags) && list.iter().filter(|x| f(&x.flags)).count() == 1;
    let mut s =
        format!("{who} stops using this relay, and {who}'s relay list is republished without it.");
    if only(|f| f.read) {
        s.push_str(&format!(
            " It is the only relay {who} reads from: the feed stops updating."
        ));
    }
    if only(|f| f.write) {
        s.push_str(&format!(
            " It is the only relay {who} publishes to: nothing {who} posts reaches anyone."
        ));
    }
    if only(|f| f.inbox) {
        s.push_str(&format!(
            " It is {who}'s only inbox relay: nobody can send {who} direct messages until \
             another is added."
        ));
    }
    // Removal cancels the identity's queued posts for this relay; DM wraps are not cancelled.
    if r.queued > 0 {
        s.push_str(
            " Posts still waiting for it are cancelled; direct messages already queued still go \
             out.",
        );
    }
    s
}

fn flag_boxes<'a>(
    flags: Flags,
    accent: Color,
    on: Option<impl Fn(Flags) -> Message + Clone + 'a>,
) -> Element<'a, Message> {
    let one = |name: &'static str, value: bool, set: fn(&mut Flags, bool)| {
        let on = on.clone();
        checkbox(value)
            .label(name)
            .size(16)
            .text_size(t::META)
            .style(t::check(accent))
            .on_toggle_maybe(on.map(move |f| {
                move |v| {
                    let mut next = flags;
                    set(&mut next, v);
                    f(next)
                }
            }))
    };
    row![
        one("Read", flags.read, |f, v| f.read = v),
        one("Write", flags.write, |f, v| f.write = v),
        one("Inbox", flags.inbox, |f, v| f.inbox = v),
    ]
    .spacing(t::S3)
    .align_y(Alignment::Center)
    .into()
}

pub fn view<'a>(r: &'a Relays, me: &'a Ident, accent: Color) -> Element<'a, Message> {
    let url = relay_url(&r.input);
    let can_add = !r.busy && url.is_some() && (r.flags.read || r.flags.write);
    let add = row![
        text_input("ws://…onion", &r.input)
            .id(URL_ID)
            .on_input(Message::RelayInput)
            .on_submit_maybe(can_add.then_some(Message::AddRelay))
            .padding(t::S2)
            .size(t::BODY)
            .font(t::MONO)
            .style(t::input(accent)),
        flag_boxes(r.flags, accent, (!r.busy).then_some(Message::NewFlags)),
        button(label(if r.busy { "Saving…" } else { "Add" }))
            .padding([t::S2, t::S3])
            .style(t::primary(accent))
            .on_press_maybe(can_add.then_some(Message::AddRelay)),
    ]
    .spacing(t::S3)
    .align_y(Alignment::Center);

    let mut col = Column::new()
        .spacing(t::S2)
        .push(label("Add a relay").font(t::SANS_BOLD))
        .push(add)
        .push(
            label(format!(
                "Only .onion relays. Saving republishes {}'s relay list.",
                me.label
            ))
            .size(t::META)
            .color(t::QUIET),
        );
    if let Some(e) = &r.error {
        col = col.push(label(e.clone()).size(t::META).color(t::FAILED));
    }
    col = col.push(Space::new().height(t::S3));

    if r.loaded && r.list.is_empty() {
        col = col.push(
            label(
                "No relays yet. This identity can't read or publish anything until it has one. \
                 Paste an onion relay address above.",
            )
            .color(t::QUIET)
            .line_height(t::LEADING),
        );
    }
    for row in &r.list {
        col = col.push(relay_row(r, row, me, accent));
    }

    iced::widget::scrollable(container(col.max_width(t::WIDE)).padding([t::S3, t::S4]))
        .height(Length::Fill)
        .width(Length::Fill)
        .into()
}

fn relay_row<'a>(
    r: &'a Relays,
    row_: &'a Row,
    me: &'a Ident,
    accent: Color,
) -> Element<'a, Message> {
    let url = row_.url.clone();
    let toggle = (!r.busy).then(|| {
        let url = url.clone();
        move |f: Flags| Message::SetFlags(url.clone(), f)
    });
    let head = row![
        container(
            label(&row_.url)
                .font(t::MONO)
                .size(t::META)
                .wrapping(iced::widget::text::Wrapping::Glyph)
        )
        .width(Length::Fill),
        flag_boxes(row_.flags, accent, toggle),
        button(label("Remove").size(t::META))
            .padding([t::S1, t::S2])
            .style(t::rail_item(false, accent))
            .on_press_maybe((!r.busy).then(|| Message::AskRemove(Some(url.clone())))),
    ]
    .spacing(t::S3)
    .align_y(Alignment::Center);

    let mut health = row![
        match row_.last_synced_at {
            Some(at) => label(match ago(at).as_str() {
                "now" => "Synced just now".to_owned(),
                a => format!("Synced {a} ago"),
            }),
            None => label("Not synced yet"),
        }
        .size(t::META)
        .color(t::QUIET)
    ]
    .spacing(t::S3);
    if row_.fail_streak > 0 {
        health = health.push(
            label(format!("{} failed attempts in a row", row_.fail_streak))
                .size(t::META)
                .color(t::FAILED),
        );
    }
    if row_.queued > 0 {
        health = health.push(
            label(format!("{} waiting to send", row_.queued))
                .size(t::META)
                .color(t::QUEUED),
        );
    }
    if row_.failed > 0 {
        health = health.push(
            label(format!("{} refused in 7 days", row_.failed))
                .size(t::META)
                .color(t::FAILED),
        );
        if let Some(e) = &row_.last_error {
            // The relay's own words, quoted and clipped: it cannot pass for the app's.
            health = health.push(user(
                label(format!("\u{201c}{e}\u{201d}"))
                    .size(t::META)
                    .color(t::QUIET)
                    .wrapping(iced::widget::text::Wrapping::None),
            ));
        }
    }

    if let Some(e) = &row_.inbox_error {
        // App words in the failure colour; the relay's reason only quoted and quiet, as above.
        let (words, reason) = match e.strip_prefix("login refused: ") {
            _ if e == "unreachable" => ("Inbox unreachable", None),
            Some(why) => ("Inbox login refused", Some(why)),
            None => ("Inbox login failed", Some(e.as_str())),
        };
        health = health.push(label(words).size(t::META).color(t::FAILED));
        if let Some(why) = reason.filter(|w| !w.is_empty()) {
            health = health.push(user(
                label(format!("\u{201c}{why}\u{201d}"))
                    .size(t::META)
                    .color(t::QUIET)
                    .wrapping(iced::widget::text::Wrapping::None),
            ));
        }
    }

    let mut col = column![head, health].spacing(t::S1);
    if r.confirm.as_deref() == Some(row_.url.as_str()) {
        col = col.push(
            container(
                column![
                    label(remove_warning(&r.list, &row_.url, &me.label))
                        .size(t::META)
                        .line_height(t::LEADING),
                    row![
                        button(label("Remove relay"))
                            .padding([t::S1, t::S3])
                            .style(t::primary(t::FAILED))
                            .on_press_maybe((!r.busy).then(|| Message::RemoveRelay(url.clone()))),
                        button(label("Keep"))
                            .padding([t::S1, t::S3])
                            .style(t::rail_item(false, accent))
                            .on_press(Message::AskRemove(None)),
                    ]
                    .spacing(t::S2),
                ]
                .spacing(t::S2),
            )
            .padding(t::S2)
            .style(t::raised),
        );
    }
    container(col).padding([t::S2, 0.0]).into()
}
