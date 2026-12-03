//! Settings (guide 12.2, 12.3): privacy preset, bridges, retention, wipe all data. The daemon
//! keeps them in `config.toml`; preset and retention are saved on click, bridges on Save (it
//! restarts Tor).

use iced::widget::{Column, Space, button, column, row, text as label, text_editor, text_input};
use iced::{Alignment, Color, Element, Length};
use ungov_ipc::{Network, Preset, RETENTION_DAYS, Settings};
use zeroize::Zeroizing;

use crate::theme as t;
use crate::{Home, Message, Typed, feed};

pub const WIPE_ID: &str = "wipe-pass";

#[derive(Default)]
pub struct State {
    /// As the daemon has them; `None` until loaded.
    pub saved: Option<Settings>,
    pub loading: bool,
    /// The bridges as edited (they can be private: never logged).
    pub bridges: text_editor::Content,
    /// Sent and not answered yet; becomes `saved` on success.
    pub pending: Option<Settings>,
    /// "Saved." after the last change, until the next one.
    pub done: bool,
    pub error: Option<String>,
    /// First run: bridges opened by hand while Tor is still connecting.
    pub show_bridges: bool,
    pub wipe: Option<Wipe>,
    pub vault: VaultPass,
}

impl State {
    /// Images load without a click (`media_auto_fetch_max_bytes > 0`); off until loaded.
    pub fn auto_fetch(&self) -> bool {
        self.saved
            .as_ref()
            .is_some_and(|s| s.media_auto_fetch_max_bytes > 0)
    }
}

/// Changing the vault passphrase: the current one, the new one twice.
#[derive(Default)]
pub struct VaultPass {
    pub old: Zeroizing<String>,
    pub new: Zeroizing<String>,
    pub again: Zeroizing<String>,
    pub busy: bool,
    pub error: Option<String>,
    pub done: bool,
}

pub const VAULT_OLD_ID: &str = "vault-old";
pub const VAULT_NEW_ID: &str = "vault-new";

#[derive(Default)]
pub struct Wipe {
    pub pass: Zeroizing<String>,
    pub busy: bool,
    pub error: Option<String>,
}

impl State {
    /// The bridge lines in the editor, without blank lines or surrounding spaces.
    pub fn lines(&self) -> Vec<String> {
        self.bridges
            .text()
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(String::from)
            .collect()
    }

    pub fn wiping(&self) -> bool {
        self.wipe.as_ref().is_some_and(|w| w.busy)
    }
}

const PRESETS: [(Preset, &str, &str); 3] = [
    (
        Preset::Fast,
        "Fast",
        "Posts go out within 2 s, times are rounded to the minute, messages wait up to half a \
         second.",
    ),
    (
        Preset::Balanced,
        "Balanced",
        "Posts wait 2 to 20 s, times are rounded to the minute, messages wait up to 3 s.",
    ),
    (
        Preset::Paranoid,
        "Paranoid",
        "Posts wait 30 s to 5 minutes, times are rounded to 5 minutes, messages wait 5 to 60 s.",
    ),
];

fn retention_name(days: Option<u32>) -> String {
    match days {
        None => "Keep everything".into(),
        Some(365) => "1 year".into(),
        Some(d) => format!("{d} days"),
    }
}

pub const WIPE_WARNING: &str = "Deletes everything ungov keeps on this device: every identity \
     and its secret key, messages, follows, relay lists, cached posts, Tor state and these \
     settings. Unless you exported the keys, nobody can post as these identities again. Notes \
     already published stay on relays. ungov closes afterwards.";

fn heading(words: &'static str) -> Element<'static, Message> {
    label(words).font(t::SANS_BOLD).into()
}

fn small<'a>(words: impl Into<String>, colour: Color) -> Element<'a, Message> {
    label(words.into())
        .size(t::META)
        .color(colour)
        .line_height(t::LEADING)
        .into()
}

fn choice<'a>(
    words: String,
    on: bool,
    accent: Color,
    msg: Option<Message>,
) -> Element<'a, Message> {
    button(label(words))
        .padding([t::S1, t::S3])
        .style(t::rail_item(on, accent))
        .on_press_maybe(msg)
        .into()
}

pub fn view<'a>(home: &'a Home, accent: Color) -> Element<'a, Message> {
    let st = &home.settings;
    let Some(saved) = &st.saved else {
        let words = st.error.clone().unwrap_or_else(|| "Loading…".into());
        return small(words, t::QUIET);
    };
    // What is on screen: a change in flight shows as chosen.
    let shown = st.pending.as_ref().unwrap_or(saved);
    let free = st.pending.is_none();

    let presets = row(PRESETS.iter().map(|&(p, name, _)| {
        let msg = (free && p != shown.preset).then_some(Message::SetPreset(p));
        choice(name.into(), p == shown.preset, accent, msg)
    }))
    .spacing(t::S2);
    let about = PRESETS
        .iter()
        .find(|(p, ..)| *p == shown.preset)
        .map_or("", |(.., a)| a);

    let options = std::iter::once(None).chain(RETENTION_DAYS.map(Some));
    let retention = row(options.map(|d| {
        let msg = (free && d != shown.retention_days).then_some(Message::SetRetention(d));
        choice(retention_name(d), d == shown.retention_days, accent, msg)
    }))
    .spacing(t::S2);

    let mut col = Column::new()
        .spacing(t::S2)
        .push(heading("Privacy"))
        .push(presets)
        .push(small(about, t::TEXT))
        .push(small(
            "Random delays and rounded times make it harder for someone watching relays to tell \
             which connection posted what. Applies to every identity.",
            t::QUIET,
        ));
    col = col
        .push(Space::new().height(t::S3))
        .push(heading("Bridges"));
    col = col.push(bridges(home, accent));
    col = col
        .push(Space::new().height(t::S3))
        .push(heading("Keep posts from others"))
        .push(retention)
        .push(small(
            "Older notes, likes and replies by other people are removed from this device; \
             relays may still have them. Your own posts, your messages, follows and profiles \
             stay.",
            t::QUIET,
        ));
    col = col
        .push(Space::new().height(t::S3))
        .push(heading("Vault passphrase"))
        .push(vault_pass(&st.vault, accent))
        .push(Space::new().height(t::S3))
        .push(heading("Wipe all data"))
        .push(wipe(st));
    col.into()
}

/// The bridge editor with its Save; also shown in First run when Tor can't connect.
pub fn bridges<'a>(home: &'a Home, accent: Color) -> Element<'a, Message> {
    let st = &home.settings;
    let Some(saved) = &st.saved else {
        return small(
            st.error.clone().unwrap_or_else(|| "Loading…".into()),
            t::QUIET,
        );
    };
    let changed = st.lines() != saved.bridges;
    let can = st.pending.is_none() && changed;
    let col = column![
        text_editor(&st.bridges)
            .placeholder("Paste bridge lines here, one per line")
            .on_action(|a| Message::BridgesEdit(feed::EditAction(a)))
            .font(t::MONO)
            .size(t::META)
            .height(120)
            .wrapping(iced::widget::text::Wrapping::WordOrGlyph)
            .padding(t::S2)
            .style(t::editor(accent)),
        small(
            "Use bridges if Tor can't connect on your network. Paste one line each, as \
             bridges.torproject.org gives them. obfs4 bridges need the obfs4 package \
             (sudo dnf install obfs4). Saving restarts Tor; with no lines it connects directly.",
            t::QUIET,
        ),
    ]
    .spacing(t::S2);
    let mut save = row![
        button(label(if st.pending.is_some() {
            "Saving…"
        } else {
            "Save and restart Tor"
        }))
        .padding([t::S1, t::S3])
        .style(t::primary(accent))
        .on_press_maybe(can.then_some(Message::SaveBridges)),
    ]
    .spacing(t::S3)
    .align_y(Alignment::Center);
    if let Some(e) = &st.error {
        save = save.push(small(e.clone(), t::FAILED));
    } else if st.done {
        save = save.push(small("Saved.", t::SENT));
    }
    col.push(save).into()
}

fn wipe(st: &State) -> Element<'_, Message> {
    let red = t::FAILED;
    let mut col = column![small(WIPE_WARNING, t::TEXT)].spacing(t::S2);
    let Some(w) = &st.wipe else {
        return col
            .push(
                button(label("Wipe all data…"))
                    .padding([t::S1, t::S3])
                    .style(t::rail_item(false, red))
                    .on_press(Message::WipePanel(true)),
            )
            .into();
    };
    let ready = !w.busy && !w.pass.is_empty();
    col = col.push(
        text_input("Vault passphrase", &w.pass)
            .id(WIPE_ID)
            .secure(true)
            .on_input(|s| Message::WipePass(Typed(Zeroizing::new(s))))
            .on_submit_maybe(ready.then_some(Message::Wipe))
            .padding(t::S2)
            .size(t::BODY)
            .style(t::input(red)),
    );
    if let Some(e) = &w.error {
        col = col.push(small(e.clone(), red));
    }
    col.push(
        row![
            button(label(if w.busy {
                "Wiping…"
            } else {
                "Wipe everything"
            }))
            .padding([t::S1, t::S3])
            .style(t::primary(red))
            .on_press_maybe(ready.then_some(Message::Wipe)),
            // Once sent it can't be called back: Keep waits for the answer.
            button(label("Keep"))
                .padding([t::S1, t::S3])
                .style(t::rail_item(false, red))
                .on_press_maybe((!w.busy).then_some(Message::WipePanel(false))),
            Space::new().width(Length::Fill),
        ]
        .spacing(t::S2),
    )
    .into()
}

/// First run's Tor step: when Tor is offline, or the user asks, the bridge editor.
pub fn setup_tor<'a>(
    home: &'a Home,
    network: Option<&'a Network>,
    accent: Color,
) -> Option<Element<'a, Message>> {
    match network {
        Some(Network::Offline { .. }) => Some(bridges(home, accent)),
        Some(Network::Ready) => None,
        _ if home.settings.show_bridges => Some(bridges(home, accent)),
        _ => Some(
            button(label("Tor won't connect? Use bridges").size(t::META))
                .padding([t::S1, t::S2])
                .style(t::rail_item(false, accent))
                .on_press(Message::ShowBridges)
                .into(),
        ),
    }
}

fn vault_pass(v: &VaultPass, accent: Color) -> Element<'_, Message> {
    let ready = !v.busy && !v.old.is_empty() && crate::setup::pass_ok(&v.new, &v.again).is_ok();
    let field = |hint: &'static str, value: &str, id: &'static str, on: fn(Typed) -> Message| {
        text_input(hint, value)
            .id(id)
            .secure(true)
            .on_input(move |s| on(Typed(Zeroizing::new(s))))
            .on_submit_maybe(ready.then_some(Message::ChangeVaultPass))
            .padding(t::S2)
            .size(t::BODY)
            .style(t::input(accent))
    };
    let mut col = column![
        small(
            "Changing it re-encrypts only the vault's key; nothing else is touched. Exported \
             keys keep the passphrase they were exported with.",
            t::QUIET
        ),
        field(
            "Current passphrase",
            &v.old,
            VAULT_OLD_ID,
            Message::VaultPassOld
        ),
        field(
            "New passphrase",
            &v.new,
            VAULT_NEW_ID,
            Message::VaultPassNew
        ),
        field(
            "Repeat the new one",
            &v.again,
            "vault-again",
            Message::VaultPassAgain
        ),
    ]
    .spacing(t::S2);
    // Hints only once they can be acted on, as on first run.
    if let Err(h) = crate::setup::pass_ok(&v.new, &v.again)
        && !v.new.is_empty()
        && (h != crate::setup::DIFFERENT || v.again.chars().count() >= v.new.chars().count())
    {
        col = col.push(small(h, t::QUEUED));
    }
    if let Some(e) = &v.error {
        col = col.push(small(e.clone(), t::FAILED));
    } else if v.done {
        col = col.push(small("Changed.", t::SENT));
    }
    col.push(
        button(label(if v.busy {
            "Changing…"
        } else {
            "Change passphrase"
        }))
        .padding([t::S1, t::S3])
        .style(t::primary(accent))
        .on_press_maybe(ready.then_some(Message::ChangeVaultPass)),
    )
    .into()
}
