//! First run (guide 12.2): create the vault, then "Getting started": Tor progress, the first
//! identity and the first relay. Bridges, when Tor can't connect, use Settings' editor.

use iced::widget::{Column, Space, button, column, container, row, text as label, text_input};
use iced::{Alignment, Color, Element, Length};
use ungov_ipc::Network;

use crate::theme as t;
use crate::{Home, Message, REASON_CHARS, Typed, ident, ident_entry, relays, settings, text};
use zeroize::Zeroizing;

pub const PASS_ID: &str = "create-pass";
pub const AGAIN_ID: &str = "create-again";
/// The UI's floor; the daemon only refuses an empty passphrase.
pub const MIN_PASS: usize = 12;

const SHORT: &str = "Use at least 12 characters. A few unrelated words work well.";
pub const DIFFERENT: &str = "The two passphrases don't match.";

/// A passphrase the vault may be created with.
pub fn pass_ok(pass: &str, again: &str) -> Result<(), &'static str> {
    if pass.chars().count() < MIN_PASS {
        Err(SHORT)
    } else if pass != again {
        Err(DIFFERENT)
    } else {
        Ok(())
    }
}

pub fn create_view<'a>(
    pass: &'a str,
    again: &'a str,
    error: Option<&'a str>,
    busy: bool,
) -> Element<'a, Message> {
    let accent = t::HUES[0];
    let ready = !busy && pass_ok(pass, again).is_ok();
    let field = |hint: &'static str, value: &'a str, id: &'static str, on: fn(Typed) -> Message| {
        text_input(hint, value)
            .id(id)
            .secure(true)
            .on_input(move |s| on(Typed(Zeroizing::new(s))))
            .on_submit_maybe(if id == PASS_ID {
                Some(Message::FocusNext(true))
            } else {
                ready.then_some(Message::CreateVault)
            })
            .padding(t::S2 + 2.0)
            .size(t::BODY)
            .style(t::input(accent))
    };
    // Hints only once they can be acted on: not on an empty field, not mid-way through the repeat.
    let hint = match pass_ok(pass, again) {
        Err(SHORT) if !pass.is_empty() => Some(SHORT),
        Err(DIFFERENT) if again.chars().count() >= pass.chars().count() => Some(DIFFERENT),
        _ => None,
    };
    let mut col = column![
        label("Welcome to ungov").size(t::TITLE).font(t::SANS_BOLD),
        label("Choose a passphrase. It encrypts everything ungov keeps on this device.")
            .line_height(t::LEADING),
        field("Passphrase", pass, PASS_ID, Message::CreatePass),
        field("Repeat it", again, AGAIN_ID, Message::CreateAgain),
    ];
    if let Some(h) = hint {
        col = col.push(label(h).size(t::META).color(t::QUEUED));
    }
    col = col.push(
        label(
            "There is no recovery. If you forget it, everything on this device is lost: your \
             identities, messages and follows.",
        )
        .size(t::META)
        .color(t::QUIET)
        .line_height(t::LEADING),
    );
    if let Some(e) = error {
        col = col.push(label(e).color(t::FAILED));
    }
    col = col.push(
        button(label(if busy {
            "Creating… this takes a few seconds"
        } else {
            "Create vault"
        }))
        .padding([t::S2, t::S3])
        .style(t::primary(accent))
        .on_press_maybe(ready.then_some(Message::CreateVault)),
    );
    crate::centred(col)
}

/// Both steps that need the user are done: the active identity exists and has a relay.
pub fn done(home: &Home) -> bool {
    !home.identities.is_empty() && !home.relays.list.is_empty()
}

fn step<'a>(
    n: &'static str,
    title: &'static str,
    body: Element<'a, Message>,
) -> Element<'a, Message> {
    row![
        label(n).size(t::TITLE).font(t::SANS_BOLD).color(t::QUIET),
        column![label(title).font(t::SANS_BOLD), body]
            .spacing(t::S2)
            .width(Length::Fill),
    ]
    .spacing(t::S3)
    .into()
}

fn small<'a>(words: impl Into<String>, colour: Color) -> Element<'a, Message> {
    label(words.into())
        .size(t::META)
        .color(colour)
        .line_height(t::LEADING)
        .into()
}

pub fn view<'a>(
    home: &'a Home,
    network: Option<&'a Network>,
    accent: Color,
) -> Element<'a, Message> {
    // Step 1: shown, never waited on (12.3).
    let tor: Element<'a, Message> = match network {
        Some(Network::Ready) => small("Connected.", t::SENT),
        Some(Network::Bootstrapping { percent }) => column![
            small(format!("Connecting: {percent}%"), t::QUEUED),
            small("You can go on meanwhile.", t::QUIET),
        ]
        .spacing(t::S1)
        .into(),
        // Off: the status from before the vault existed, or Tor about to start.
        None | Some(Network::Off) => small("Starting…", t::QUIET),
        Some(Network::Offline { reason }) => column![
            small(
                format!("Offline: {}", text::line(reason, REASON_CHARS)),
                t::FAILED
            ),
            small(
                "If this stays stuck, your network may block Tor: add bridges below.",
                t::QUIET,
            ),
        ]
        .spacing(t::S1)
        .into(),
    };
    let tor: Element<'a, Message> = match settings::setup_tor(home, network, accent) {
        Some(b) => column![tor, b].spacing(t::S2).into(),
        None => tor,
    };

    // Step 2.
    let m = &home.manage;
    let me = home.identities.get(home.active);
    let who: Element<'a, Message> = match me {
        Some(i) => column![ident_entry(i, Some(accent)), small("Done.", t::SENT)]
            .spacing(t::S1)
            .into(),
        None => {
            let can = !m.creating && ident::name_ok(&m.name);
            let mut c = column![
                row![
                    text_input("Name (optional)", &m.name)
                        .id(ident::NAME_ID)
                        .on_input(Message::IdentityName)
                        .on_submit_maybe(can.then_some(Message::CreateIdentity))
                        .padding(t::S2)
                        .size(t::BODY)
                        .style(t::input(accent)),
                    button(label(if m.creating { "Creating…" } else { "Create" }))
                        .padding([t::S2, t::S3])
                        .style(t::primary(accent))
                        .on_press_maybe(can.then_some(Message::CreateIdentity)),
                ]
                .spacing(t::S3)
                .align_y(Alignment::Center),
                small(
                    "Others see this name. Each identity is a separate key; relays can't link \
                     them to each other.",
                    t::QUIET,
                ),
            ]
            .spacing(t::S2);
            if let Some(e) = &m.error {
                c = c.push(small(e.clone(), t::FAILED));
            }
            c.into()
        }
    };

    // Step 3, once there is an identity to add it to.
    let r = &home.relays;
    let relay: Element<'a, Message> = if me.is_none() {
        small("After step 2.", t::QUIET)
    } else if let Some(first) = r.list.first() {
        column![
            label(&first.url)
                .font(t::MONO)
                .size(t::META)
                .wrapping(iced::widget::text::Wrapping::Glyph),
            small("Done. More relays can be added on Relays.", t::SENT),
        ]
        .spacing(t::S1)
        .into()
    } else {
        let can = !r.busy && relays::relay_url(&r.input).is_some();
        let mut c = column![
            row![
                text_input("ws://…onion", &r.input)
                    .id(relays::URL_ID)
                    .on_input(Message::RelayInput)
                    .on_submit_maybe(can.then_some(Message::AddRelay))
                    .padding(t::S2)
                    .size(t::BODY)
                    .font(t::MONO)
                    .style(t::input(accent)),
                button(label(if r.busy { "Adding…" } else { "Add" }))
                    .padding([t::S2, t::S3])
                    .style(t::primary(accent))
                    .on_press_maybe(can.then_some(Message::AddRelay)),
            ]
            .spacing(t::S3)
            .align_y(Alignment::Center),
            small(
                "Paste the onion address of a relay you trust. Your notes and messages go \
                 through it, and others can send you direct messages there.",
                t::QUIET,
            ),
        ]
        .spacing(t::S2);
        if let Some(e) = &r.error {
            c = c.push(small(e.clone(), t::FAILED));
        }
        c.into()
    };

    let finish = row![
        Space::new().width(Length::Fill),
        button(label("Skip for now"))
            .padding([t::S2, t::S3])
            .style(t::rail_item(false, accent))
            .on_press(Message::FinishSetup),
        button(label("Go to Home"))
            .padding([t::S2, t::S3])
            .style(t::primary(accent))
            .on_press_maybe(done(home).then_some(Message::FinishSetup)),
    ]
    .spacing(t::S2);

    let page = Column::new()
        .spacing(t::S4)
        .push(label("Getting started").size(t::TITLE).font(t::SANS_BOLD))
        .push(step("1", "Connect to Tor", tor))
        .push(step("2", "Create your identity", who))
        .push(step("3", "Add a relay", relay))
        .push(finish);
    iced::widget::scrollable(
        container(container(page).max_width(t::COLUMN))
            .padding([t::S4, t::S4])
            .center_x(Length::Fill),
    )
    .into()
}
