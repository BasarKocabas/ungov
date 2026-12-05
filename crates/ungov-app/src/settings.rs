//! Settings (guide 12.2, 12.3): privacy preset, bridges, retention, wipe all data. The daemon
//! keeps them in `config.toml`; preset and retention are saved on click, bridges on Save (it
//! restarts Tor).

use iced::widget::{
    Column, Space, button, checkbox, column, row, text as label, text_editor, text_input,
};
use iced::{Alignment, Color, Element, Length, Task};
use serde::de::IgnoredAny;
use ungov_ipc::{
    BlossomAuthMode, IdentityRef, MAX_AUTO_FETCH_BYTES, MediaCacheCleared, MediaCacheStatsInfo,
    MediaServerAdd, MediaServerInfo, MediaServerRemove, Network, Preset, RETENTION_DAYS, Settings,
};
use zeroize::Zeroizing;

use crate::theme as t;
use crate::{App, Fail, Home, Message, Screen, Typed, alone, call, feed, media, text};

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
    pub media: MediaSettings,
}

/// The active identity's image servers and cache. Belongs to one identity: reloaded when the
/// tab shows another.
#[derive(Default)]
pub struct MediaSettings {
    pub identity: Option<i64>,
    pub servers: Option<Vec<MediaServerInfo>>,
    pub stats: Option<MediaCacheStatsInfo>,
    pub loading: bool,
    pub input: String,
    pub busy: bool,
    pub error: Option<String>,
    pub notice: Option<String>,
    /// Asking to remove this server.
    pub remove: Option<String>,
    /// Asking to clear the cache.
    pub clear: bool,
}

/// `Debug` names the step only: server addresses and typed text stay out (R-10).
#[derive(Clone)]
pub enum MediaSet {
    Servers(i64, Result<Vec<MediaServerInfo>, Fail>),
    Stats(i64, Result<MediaCacheStatsInfo, Fail>),
    Input(String),
    Add,
    AskRemove(Option<String>),
    Remove(String),
    /// An add or removal finished.
    Changed(i64, Result<(), Fail>),
    AskClear(bool),
    Clear,
    Cleared(i64, Result<MediaCacheCleared, Fail>),
    AutoFetch(u64),
    GroupStream(bool),
    CacheCap(u32),
}

impl std::fmt::Debug for MediaSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            MediaSet::Servers(..) => "MediaSet::Servers",
            MediaSet::Stats(..) => "MediaSet::Stats",
            MediaSet::Input(_) => "MediaSet::Input",
            MediaSet::Add => "MediaSet::Add",
            MediaSet::AskRemove(_) => "MediaSet::AskRemove",
            MediaSet::Remove(_) => "MediaSet::Remove",
            MediaSet::Changed(..) => "MediaSet::Changed",
            MediaSet::AskClear(_) => "MediaSet::AskClear",
            MediaSet::Clear => "MediaSet::Clear",
            MediaSet::Cleared(..) => "MediaSet::Cleared",
            MediaSet::AutoFetch(_) => "MediaSet::AutoFetch",
            MediaSet::GroupStream(_) => "MediaSet::GroupStream",
            MediaSet::CacheCap(_) => "MediaSet::CacheCap",
        })
    }
}

/// Choices for loading images without a click: off, or up to this size.
const AUTO_FETCH: [u64; 5] = [0, 1 << 20, 2 << 20, 4 << 20, MAX_AUTO_FETCH_BYTES];
const CACHE_MB: [u32; 4] = [64, 256, 1024, 4096];
const SERVER_CHARS: usize = 300;

pub const AUTO_FETCH_WARNING: &str = "Loading images automatically tells the server that \
     stores an image when you look at the post it is in. Images from people you don't follow, \
     posts with a content warning and images of unknown size still wait for a click.";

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

/// `memlock_low`: the daemon's locked-memory limit from `status.get`, when below 64 MiB.
pub fn view<'a>(home: &'a Home, accent: Color, memlock_low: Option<u64>) -> Element<'a, Message> {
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
        .push(images(home, shown, free, accent));
    if let Some(words) = memlock_notice(memlock_low) {
        col = col
            .push(Space::new().height(t::S3))
            .push(heading("Locked memory"))
            .push(small(words, t::QUIET));
    }
    col = col
        .push(Space::new().height(t::S3))
        .push(heading("Vault passphrase"))
        .push(vault_pass(&st.vault, accent))
        .push(Space::new().height(t::S3))
        .push(heading("Wipe all data"))
        .push(wipe(st));
    col.into()
}

/// Shown only while the daemon reports a limit below 64 MiB. Fixed text around one number from
/// the daemon (no outside text).
fn memlock_notice(low: Option<u64>) -> Option<String> {
    let bytes = low?;
    let size = if bytes >= 1 << 20 {
        format!("{} MiB", bytes >> 20)
    } else {
        format!("{} KiB", bytes >> 10)
    };
    Some(format!(
        "ungov-cored can keep only {size} of the unlocked vault out of swap. Several groups \
         need more, and the rest may be swapped out. To allow 64 MiB, add this user to the \
         ungov group and log in again (OPERATOR.md, \"Client units\")."
    ))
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

fn mib(n: u64) -> String {
    format!("{} MiB", n >> 20)
}

/// Images: loading without a click, the cache, and the active identity's servers.
fn images<'a>(home: &'a Home, shown: &Settings, free: bool, accent: Color) -> Element<'a, Message> {
    let ms = &home.settings.media;
    let set = |m: MediaSet| Message::MediaSet(m);
    let mut col = Column::new().spacing(t::S2).push(heading("Images"));

    let auto = row(AUTO_FETCH.iter().map(|&n| {
        let on = n == shown.media_auto_fetch_max_bytes;
        let words = if n == 0 {
            "Click to load".to_owned()
        } else {
            format!("Up to {}", mib(n))
        };
        choice(
            words,
            on,
            accent,
            (free && !on).then(|| set(MediaSet::AutoFetch(n))),
        )
    }))
    .spacing(t::S2)
    .wrap();
    col = col
        .push(small("Load images without a click", t::TEXT))
        .push(auto);
    if !AUTO_FETCH.contains(&shown.media_auto_fetch_max_bytes) {
        col = col.push(small(
            format!(
                "Now: up to {}",
                media::bytes(shown.media_auto_fetch_max_bytes)
            ),
            t::QUIET,
        ));
    }
    col = col.push(small(AUTO_FETCH_WARNING, t::QUIET));
    if shown.media_auto_fetch_max_bytes > 0 {
        col = col.push(
            checkbox(shown.media_auto_fetch_group_stream)
                .label(
                    "Also load group images without a click. Their size is only known while \
                     loading; loading stops at the limit.",
                )
                .size(16)
                .text_size(t::META)
                .style(t::check(accent))
                .on_toggle_maybe(free.then_some(|on| Message::MediaSet(MediaSet::GroupStream(on)))),
        );
    }

    let cap = row(CACHE_MB.iter().map(|&n| {
        let on = n == shown.media_cache_max_mb;
        choice(
            if n >= 1024 {
                format!("{} GiB", n / 1024)
            } else {
                format!("{n} MiB")
            },
            on,
            accent,
            (free && !on).then(|| set(MediaSet::CacheCap(n))),
        )
    }))
    .spacing(t::S2)
    .wrap();
    col = col
        .push(Space::new().height(t::S2))
        .push(small(
            "Keep loaded images on this device, encrypted, up to",
            t::TEXT,
        ))
        .push(cap);
    if !CACHE_MB.contains(&shown.media_cache_max_mb) {
        col = col.push(small(
            format!("Now: {} MiB", shown.media_cache_max_mb),
            t::QUIET,
        ));
    }
    let Some(me) = home.identities.get(home.active) else {
        return col.into();
    };
    if let Some(st) = &ms.stats {
        col = col.push(small(
            format!(
                "{} holds {} image{} ({}).",
                me.label,
                st.entries,
                if st.entries == 1 { "" } else { "s" },
                media::bytes(st.bytes)
            ),
            t::QUIET,
        ));
        if ms.clear {
            col = col.push(
                column![
                    small(
                        format!(
                            "Remove {}'s {} cached image{}? Seeing them again means loading \
                             them over Tor again.",
                            me.label,
                            st.entries,
                            if st.entries == 1 { "" } else { "s" },
                        ),
                        t::TEXT,
                    ),
                    row![
                        button(label("Remove cached images"))
                            .padding([t::S1, t::S3])
                            .style(t::primary(t::FAILED))
                            .on_press_maybe((!ms.busy).then(|| set(MediaSet::Clear))),
                        button(label("Keep"))
                            .padding([t::S1, t::S3])
                            .style(t::rail_item(false, accent))
                            .on_press_maybe((!ms.busy).then(|| set(MediaSet::AskClear(false)))),
                    ]
                    .spacing(t::S2),
                ]
                .spacing(t::S2),
            );
        } else if st.entries > 0 {
            col = col.push(
                button(label("Clear cache"))
                    .padding([t::S1, t::S3])
                    .style(t::rail_item(false, accent))
                    .on_press_maybe((!ms.busy).then(|| set(MediaSet::AskClear(true)))),
            );
        }
    }

    col = col
        .push(Space::new().height(t::S2))
        .push(small(format!("Image servers of {}", me.label), t::TEXT))
        .push(small(
            "Your images are uploaded here (onion addresses only). Others learn the list from \
             your profile; it's published to your write relays.",
            t::QUIET,
        ));
    match &ms.servers {
        None => col = col.push(small(if ms.loading { "Loading…" } else { "" }, t::QUIET)),
        Some(list) if list.is_empty() => {
            col = col.push(small("None yet: add one to post images.", t::QUIET));
        }
        Some(list) => {
            for sv in list {
                let shown_url = text::line(&sv.url, SERVER_CHARS);
                let mut r = row![
                    label(shown_url)
                        .font(t::MONO)
                        .size(t::META)
                        .wrapping(iced::widget::text::Wrapping::Glyph)
                        .width(Length::Fill),
                ]
                .spacing(t::S2)
                .align_y(Alignment::Center);
                if sv.auth_mode == BlossomAuthMode::Identity {
                    r = r.push(small("signs uploads as you", t::QUEUED));
                }
                if ms.remove.as_deref() == Some(sv.url.as_str()) {
                    r = r
                        .push(
                            button(label("Remove server").size(t::META))
                                .padding([2.0, t::S2])
                                .style(t::primary(t::FAILED))
                                .on_press_maybe(
                                    (!ms.busy).then(|| set(MediaSet::Remove(sv.url.clone()))),
                                ),
                        )
                        .push(
                            button(label("Keep").size(t::META))
                                .padding([2.0, t::S2])
                                .style(t::rail_item(false, accent))
                                .on_press(set(MediaSet::AskRemove(None))),
                        );
                } else {
                    r = r.push(
                        button(label("Remove").size(t::META))
                            .padding([2.0, t::S2])
                            .style(t::rail_item(false, accent))
                            .on_press_maybe(
                                (!ms.busy).then(|| set(MediaSet::AskRemove(Some(sv.url.clone())))),
                            ),
                    );
                }
                col = col.push(r);
            }
            if let Some(url) = &ms.remove {
                col = col.push(small(
                    format!(
                        "Remove {}? Images already uploaded there stay there; new ones go to \
                         your other servers.",
                        text::line(url, SERVER_CHARS)
                    ),
                    t::TEXT,
                ));
            }
        }
    }
    let can_add = !ms.busy && !ms.input.trim().is_empty();
    col = col.push(
        row![
            text_input("http://….onion", &ms.input)
                .on_input(|s| Message::MediaSet(MediaSet::Input(s)))
                .on_submit_maybe(can_add.then(|| set(MediaSet::Add)))
                .padding(t::S2)
                .size(t::META)
                .font(t::MONO)
                .style(t::input(accent)),
            button(label(if ms.busy { "Saving…" } else { "Add server" }))
                .padding([t::S1, t::S3])
                .style(t::primary(accent))
                .on_press_maybe(can_add.then(|| set(MediaSet::Add))),
        ]
        .spacing(t::S2)
        .align_y(Alignment::Center),
    );
    if let Some(e) = &ms.error {
        col = col.push(small(e.clone(), t::FAILED));
    } else if let Some(n) = &ms.notice {
        col = col.push(small(n.clone(), t::SENT));
    }
    col.into()
}

impl App {
    /// Load the active identity's servers and cache size when Settings shows another
    /// identity's (or none yet).
    pub fn load_media_settings(&mut self) -> Task<Message> {
        let (Screen::Home(home), Some(conn)) = (&mut self.screen, &self.conn) else {
            return Task::none();
        };
        let Some(identity) = home.identities.get(home.active).map(|i| i.id) else {
            return Task::none();
        };
        let ms = &mut home.settings.media;
        if ms.identity == Some(identity) && (ms.servers.is_some() || ms.loading) {
            return Task::none();
        }
        *ms = MediaSettings {
            identity: Some(identity),
            loading: true,
            ..MediaSettings::default()
        };
        Task::batch([
            Task::perform(
                call(conn, "media.server_list", IdentityRef { identity }),
                move |r| Message::MediaSet(MediaSet::Servers(identity, r)),
            ),
            self.media_stats(identity),
        ])
    }

    fn media_stats(&self, identity: i64) -> Task<Message> {
        let Some(conn) = &self.conn else {
            return Task::none();
        };
        Task::perform(
            call(conn, "media.cache_stats", IdentityRef { identity }),
            move |r| Message::MediaSet(MediaSet::Stats(identity, r)),
        )
    }

    pub fn media_settings(&mut self, m: MediaSet) -> Task<Message> {
        match m {
            MediaSet::AutoFetch(n) => {
                return self.save_settings(|s| s.media_auto_fetch_max_bytes = n);
            }
            MediaSet::GroupStream(on) => {
                return self.save_settings(|s| s.media_auto_fetch_group_stream = on);
            }
            MediaSet::CacheCap(n) => return self.save_settings(|s| s.media_cache_max_mb = n),
            _ => {}
        }
        let socket = self.socket.clone();
        let Screen::Home(home) = &mut self.screen else {
            return Task::none();
        };
        let Some(active) = home.identities.get(home.active).map(|i| i.id) else {
            return Task::none();
        };
        let ms = &mut home.settings.media;
        // Answers for an identity no longer shown are dropped.
        let mine = |id: i64| id == active && ms.identity == Some(id);
        match m {
            MediaSet::Servers(id, r) => {
                if mine(id) {
                    ms.loading = false;
                    match r {
                        Ok(list) => ms.servers = Some(list),
                        Err(Fail::Gone(e)) => return self.lost(e),
                        Err(e) => ms.error = Some(e.to_string()),
                    }
                }
            }
            MediaSet::Stats(id, r) => {
                if mine(id) {
                    match r {
                        Ok(st) => ms.stats = Some(st),
                        Err(Fail::Gone(e)) => return self.lost(e),
                        Err(e) => ms.error = Some(e.to_string()),
                    }
                }
            }
            MediaSet::Input(s) => {
                ms.input = s.chars().take(SERVER_CHARS).collect();
                ms.error = None;
                ms.notice = None;
            }
            MediaSet::Add => {
                let url = ms.input.trim().to_owned();
                if ms.busy || url.is_empty() {
                    return Task::none();
                }
                ms.busy = true;
                ms.error = None;
                ms.notice = None;
                let params = MediaServerAdd {
                    identity: active,
                    url,
                    auth_mode: BlossomAuthMode::Ephemeral,
                };
                return Task::perform(
                    alone::<_, IgnoredAny>(socket, "media.server_add", params),
                    move |r| Message::MediaSet(MediaSet::Changed(active, r.map(|_| ()))),
                );
            }
            MediaSet::AskRemove(url) => {
                if !ms.busy {
                    ms.remove = url;
                }
            }
            MediaSet::Remove(url) => {
                if ms.busy || ms.remove.as_deref() != Some(url.as_str()) {
                    return Task::none();
                }
                ms.busy = true;
                ms.error = None;
                ms.notice = None;
                let params = MediaServerRemove {
                    identity: active,
                    url,
                };
                return Task::perform(
                    alone::<_, IgnoredAny>(socket, "media.server_remove", params),
                    move |r| Message::MediaSet(MediaSet::Changed(active, r.map(|_| ()))),
                );
            }
            MediaSet::Changed(id, r) => {
                if !mine(id) {
                    return Task::none();
                }
                ms.busy = false;
                match r {
                    Ok(()) => {
                        let added = ms.remove.take().is_none();
                        if added {
                            ms.input.clear();
                        }
                        ms.notice =
                            Some("Saved. The new list is queued for your write relays.".into());
                        ms.loading = true;
                        let Some(conn) = &self.conn else {
                            return Task::none();
                        };
                        return Task::perform(
                            call(conn, "media.server_list", IdentityRef { identity: id }),
                            move |r| Message::MediaSet(MediaSet::Servers(id, r)),
                        );
                    }
                    Err(Fail::Gone(e)) => return self.lost(e),
                    Err(e) => ms.error = Some(e.to_string()),
                }
            }
            MediaSet::AskClear(on) => {
                if !ms.busy {
                    ms.clear = on;
                }
            }
            MediaSet::Clear => {
                if ms.busy || !ms.clear {
                    return Task::none();
                }
                ms.busy = true;
                return Task::perform(
                    alone(
                        socket,
                        "media.cache_clear",
                        IdentityRef { identity: active },
                    ),
                    move |r| Message::MediaSet(MediaSet::Cleared(active, r)),
                );
            }
            MediaSet::Cleared(id, r) => {
                if !mine(id) {
                    return Task::none();
                }
                ms.busy = false;
                ms.clear = false;
                match r {
                    Ok(_) => {
                        // What was drawn from the cache goes too.
                        home.media =
                            media::Media::new(self.socket.clone(), id, home.settings.auto_fetch());
                        home.settings.media.notice = Some("Cached images removed.".into());
                        return self.media_stats(id);
                    }
                    Err(Fail::Gone(e)) => return self.lost(e),
                    Err(e) => ms.error = Some(e.to_string()),
                }
            }
            MediaSet::AutoFetch(_) | MediaSet::GroupStream(_) | MediaSet::CacheCap(_) => {}
        }
        Task::none()
    }
}

#[cfg(test)]
mod tests {
    use super::memlock_notice;

    #[test]
    fn memlock_notice_only_for_a_low_limit() {
        assert_eq!(memlock_notice(None), None);
        let n = memlock_notice(Some(8 << 20)).unwrap();
        assert!(n.contains("only 8 MiB"), "{n}");
        assert!(n.contains("ungov group"), "{n}");
        let n = memlock_notice(Some(512 << 10)).unwrap();
        assert!(n.contains("only 512 KiB"), "{n}");
    }
}
