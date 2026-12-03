//! Groups tab (guide 11.3, 12.2; phase 6): MLS group chats and their channels, invitations
//! reviewed before joining, and past groups kept under the keep rule. Outside text (group,
//! channel and member names, messages) is sanitised when it arrives. No read receipts,
//! typing indicators or presence (they leak metadata).

use iced::widget::{
    Column, Space, button, checkbox, column, container, operation, radio, row, rule, scrollable,
    text as label, text_input,
};
use iced::{Alignment, Color, Element, Length, Task};
use ungov_ipc::{
    ChannelAdd, ChannelPrivate, ChannelRef, ChannelRename, Channels, Delivery, GroupAvatarSet,
    GroupCreate, GroupCreated, GroupMediaServersSet, GroupMembers, GroupMessages, GroupPage,
    GroupRef, GroupReview, GroupSend, GroupUpdateResult, Groups as GroupList, HistoryRule,
    IdentityRef, InviteRef, Invites, Members, PastGroups, VaultState,
};

use crate::dm::{self, Draft, Who};
use crate::media;
use crate::theme as t;
use crate::{
    App, Fail, Home, Ident, Message, NAME_CHARS, NOTE_CHARS, NOTE_LINES, Screen, ago, alone, call,
    identicon, line_rule, name, text, user,
};

pub const DRAFT_ID: &str = "group-draft";
pub const INPUT_ID: &str = "group-input";
/// Members one create or invite takes (the daemon's limit).
pub const MAX_MEMBERS: usize = 20;
/// Messages per page.
const PAGE: u32 = 100;
/// The default channel's name: it has no directory entry.
const DEFAULT_CHANNEL: &str = "general";

/// The rule, said the same way everywhere (owner, 2026-11-30: limits stated plainly).
pub fn rule_line(rule: HistoryRule) -> &'static str {
    match rule {
        HistoryRule::Delete => {
            "Leaving or being removed deletes this group's messages from that member's device."
        }
        HistoryRule::Keep => "Members keep this group's messages after they leave or are removed.",
    }
}

pub fn rule_limits(rule: HistoryRule) -> &'static str {
    match rule {
        HistoryRule::Delete => {
            "Their own app does the deleting, once it is online to learn of the leave or \
             removal, so it can't stop anyone who already copied the messages, runs a modified \
             app, or keeps the device offline."
        }
        HistoryRule::Keep => {
            "Kept messages are a record, not proof: group messages aren't signed, so they can't \
             show who wrote them to anyone outside the group."
        }
    }
}

#[derive(Default)]
pub struct Groups {
    pub list: Vec<Group>,
    pub invites: Vec<Invite>,
    pub past: Vec<Past>,
    /// The lists have arrived once.
    pub loaded: bool,
    pub loading: bool,
    pub error: Option<String>,
    /// In-session only, never stored: a group that ended while the tab was watched.
    pub notice: Option<String>,
    /// The open workspace's channels.
    pub channels: Vec<Channel>,
    pub channels_of: Option<String>,
    pub channels_loading: bool,
    pub chat: Option<Chat>,
    pub pane: Pane,
}

/// What the main area shows instead of the chat.
#[derive(Default)]
pub enum Pane {
    #[default]
    Chat,
    New(NewGroup),
    Review(Review),
    Members(MembersPane),
    Channel(ChannelForm),
}

/// Sanitised.
pub struct Group {
    pub id: String,
    pub name: Option<String>,
    pub members: u32,
    pub admin: bool,
    pub history: HistoryRule,
    pub rule_changed: bool,
    pub broken: bool,
    pub channel_of: Option<String>,
    /// The group's encrypted avatar, shown beside its mark once loaded.
    pub avatar: Option<Box<media::Attach>>,
    /// Onion servers for encrypted images (`0x800b`), as the daemon gave them (sent back
    /// unchanged; sanitised where shown); none: images can't be sent.
    pub media_servers: Vec<String>,
}

pub struct Invite {
    pub id: String,
    pub inviter: Who,
    pub received_at: u64,
    pub reviewed: bool,
}

pub struct Past {
    pub id: String,
    pub name: Option<String>,
    pub voluntary: bool,
    pub ended_at: u64,
    pub messages: u64,
}

pub struct Channel {
    pub id: String,
    pub name: String,
    pub private: bool,
    pub joined: bool,
    pub group: Option<String>,
}

/// Where a chat reads and sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    /// A workspace's default channel (`None`) or one of its public channels.
    Channel {
        group: String,
        channel: Option<String>,
    },
    /// A private channel: its own group, listed under `workspace`.
    Private { workspace: String, group: String },
    /// A past group's kept history, read-only.
    Past(String),
}

impl Place {
    pub fn workspace(&self) -> &str {
        match self {
            Place::Channel { group, .. } => group,
            Place::Private { workspace, .. } => workspace,
            Place::Past(g) => g,
        }
    }

    /// The group and channel `group.messages` and `group.send` take.
    pub fn target(&self) -> (&str, Option<&str>) {
        match self {
            Place::Channel { group, channel } => (group, channel.as_deref()),
            Place::Private { group, .. } | Place::Past(group) => (group, None),
        }
    }
}

pub struct Chat {
    pub place: Place,
    /// The newest page, replaced on every refresh.
    pub recent: Vec<Msg>,
    /// Older pages asked for with Older messages, oldest first.
    pub older: Vec<Msg>,
    /// Older messages exist before the oldest shown.
    pub more: bool,
    pub cursor: Option<String>,
    pub loading: bool,
    pub older_loading: bool,
    pub draft: Draft,
    pub sending: Option<Draft>,
    /// Images with the message being written, and how many the one being sent has.
    pub picks: media::Picks,
    pub sending_images: usize,
    pub error: Option<String>,
    /// Asking to delete a past group's history, rename or remove a channel.
    pub confirm: Option<Confirm>,
    pub busy: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confirm {
    Forget,
    RemoveChannel,
}

pub struct Msg {
    pub id: String,
    pub sender: Who,
    pub from_me: bool,
    pub created_at: u64,
    pub text: String,
    pub delivery: Option<Delivery>,
    pub media: Vec<media::Attach>,
}

#[derive(Default)]
pub struct NewGroup {
    pub name: String,
    pub input: String,
    pub members: Vec<String>,
    /// None until chosen: there is no default (owner, 2026-11-30).
    pub rule: Option<HistoryRule>,
    pub busy: bool,
    pub error: Option<String>,
}

pub struct Review {
    pub invite: String,
    pub inviter: Who,
    pub group: Option<ReviewedGroup>,
    pub loading: bool,
    pub busy: bool,
    pub error: Option<String>,
}

pub struct ReviewedGroup {
    pub id: String,
    pub name: Option<String>,
    pub members: u32,
    pub history: HistoryRule,
    /// The group carries a rule (else none: treated as keep).
    pub rule_set: bool,
}

pub struct MembersPane {
    pub group: String,
    pub list: Vec<(Who, bool)>,
    pub loading: bool,
    pub input: String,
    pub busy: bool,
    /// The member whose removal waits for confirmation, or leaving (`None` inside).
    pub confirm: Option<Option<String>>,
    pub error: Option<String>,
    /// Asked to leave: the daemon took it; another member applies it.
    pub left: bool,
    /// Admins: an image server to add, a new avatar, and the state of either change.
    pub server_input: String,
    pub avatar: media::Picks,
    pub media_busy: bool,
    pub media_note: Option<(String, bool)>,
    /// Asking before a change every member gets.
    pub media_confirm: Option<MediaConfirm>,
}

/// A group image change that waits for confirmation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MediaConfirm {
    /// Remove this server.
    Server(text::Hidden),
    /// Remove the group picture.
    Avatar,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormKind {
    Add,
    Rename,
    Private,
}

pub struct ChannelForm {
    pub kind: FormKind,
    pub workspace: String,
    /// The channel renamed.
    pub channel: Option<String>,
    pub name: String,
    /// Private: workspace members to tick (not us), and those ticked.
    pub members: Vec<Who>,
    pub picked: Vec<String>,
    pub busy: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub enum GroupMsg {
    Picks(media::PickMsg),
    ServerInput(text::Hidden),
    /// Ask before removing a server or the picture (`None`: keep it).
    MediaAsk(Option<MediaConfirm>),
    /// Set the group's image servers to this list (admins).
    SetServers(Vec<String>),
    AvatarPicks(media::PickMsg),
    /// Upload the chosen avatar (`true`) or clear the current one.
    SetAvatar(bool),
    MediaSaved(String, Result<GroupUpdateResult, Fail>),
    Loaded(i64, Result<(GroupList, Invites, PastGroups), Fail>),
    Channels(i64, String, Result<Channels, Fail>),
    Pick(Place),
    Page(i64, Place, Result<GroupMessages, Fail>),
    Older,
    OlderPage(i64, Place, Result<GroupMessages, Fail>),
    Draft(Draft),
    Send,
    Sent(i64, Place, Draft, Result<(), Fail>),
    /// Back to the chat from a pane.
    Close,
    New,
    NewName(String),
    Input(String),
    AddMember,
    DropMember(usize),
    Rule(HistoryRule),
    Create,
    Created(i64, Result<GroupCreated, Fail>),
    Review(String),
    Reviewed(i64, String, Result<GroupReview, Fail>),
    Join,
    Joined(i64, Result<GroupCreated, Fail>),
    Decline,
    Declined(i64, Result<(), Fail>),
    Members,
    MembersLoaded(i64, String, Result<Members, Fail>),
    Invite,
    Invited(i64, Result<ungov_ipc::Invited, Fail>),
    /// Ask to remove a member (`Some(npub)`), to leave (`Some(None)`), or neither.
    Ask(Option<Option<String>>),
    Remove(String),
    Leave,
    /// A remove or leave answered; `true`: it was a leave.
    MemberDone(i64, bool, Result<(), Fail>),
    Form(FormKind),
    FormName(String),
    FormPick(String, bool),
    FormGo,
    FormDone(i64, Result<(), Fail>),
    /// Ask to delete a past group's history or remove a channel (`None`: neither).
    Confirm(Option<Confirm>),
    Forget,
    RemoveChannel,
    /// Delete or channel removal answered.
    ChatDone(i64, Result<(), Fail>),
}

impl Groups {
    /// Something the active identity asked for is with the daemon: switching identity waits,
    /// so its answer lands where it was asked.
    pub fn busy(&self) -> bool {
        self.chat
            .as_ref()
            .is_some_and(|c| c.sending.is_some() || c.busy)
            || match &self.pane {
                Pane::New(n) => n.busy,
                Pane::Review(r) => r.busy || r.loading,
                Pane::Members(m) => m.busy || m.media_busy,
                Pane::Channel(f) => f.busy,
                Pane::Chat => false,
            }
    }

    pub fn group(&self, id: &str) -> Option<&Group> {
        self.list.iter().find(|g| g.id == id)
    }

    /// The open workspace or past group (for the head), if listed.
    fn open_group(&self) -> Option<&Group> {
        self.chat
            .as_ref()
            .and_then(|c| self.group(c.place.workspace()))
    }

    /// The group the open place reads and sends in: a private channel's own group, else the
    /// workspace. Its rule, warnings and state are the ones that apply there.
    fn place_group(&self) -> Option<&Group> {
        self.chat
            .as_ref()
            .and_then(|c| self.group(c.place.target().0))
    }

    /// Esc: close a confirmation, then a pane. `false`: nothing to close.
    pub fn back(&mut self) -> bool {
        if self.busy() {
            return true;
        }
        if let Some(c) = self.chat.as_mut().filter(|c| c.confirm.is_some()) {
            c.confirm = None;
            return true;
        }
        if let Pane::Members(m) = &mut self.pane
            && m.confirm.is_some()
        {
            m.confirm = None;
            return true;
        }
        if !matches!(self.pane, Pane::Chat) {
            self.pane = Pane::Chat;
            return true;
        }
        false
    }
}

fn group_name(s: &str) -> Option<String> {
    Some(text::line(s, NAME_CHARS)).filter(|s| !s.is_empty())
}

fn display(name: Option<&str>) -> &str {
    name.unwrap_or("Unnamed group")
}

fn msg(group: &str, m: ungov_ipc::GroupMessageInfo) -> Msg {
    Msg {
        media: m
            .media
            .iter()
            .map(|a| media::Attach::group(group, &m.id, a))
            .collect(),
        id: m.id,
        sender: Who::from(m.sender),
        from_me: m.from_me,
        created_at: m.created_at,
        text: text::block(&m.text, NOTE_CHARS, NOTE_LINES),
        delivery: m.delivery,
    }
}

/// The newest page replaces `recent`; an older page loaded before stays, without what the
/// newest page now shows.
pub fn refresh(chat: &mut Chat, page: GroupMessages) {
    chat.loading = false;
    let group = chat.place.target().0.to_owned();
    let new: Vec<Msg> = page.messages.into_iter().map(|m| msg(&group, m)).collect();
    let old = std::mem::replace(&mut chat.recent, new);
    if !chat.older.is_empty() {
        // Shown before and pushed out of the newest page by new ones: they join the older
        // part, so nothing between the pages drops out of view.
        let now: std::collections::HashSet<&str> =
            chat.recent.iter().map(|m| m.id.as_str()).collect();
        let fell: Vec<Msg> = old
            .into_iter()
            .filter(|m| !now.contains(m.id.as_str()))
            .collect();
        chat.older.extend(fell);
    }
    if chat.older.is_empty() {
        chat.more = page.more;
        chat.cursor = page.cursor;
    } else {
        let shown: std::collections::HashSet<&str> =
            chat.recent.iter().map(|m| m.id.as_str()).collect();
        chat.older.retain(|m| !shown.contains(m.id.as_str()));
    }
}

/// An older page goes in front; messages already shown are skipped.
pub fn prepend(chat: &mut Chat, page: GroupMessages) {
    chat.older_loading = false;
    let group = chat.place.target().0.to_owned();
    let shown: std::collections::HashSet<String> = chat
        .older
        .iter()
        .chain(&chat.recent)
        .map(|m| m.id.clone())
        .collect();
    let mut older: Vec<Msg> = page
        .messages
        .into_iter()
        .filter(|m| !shown.contains(&m.id))
        .map(|m| msg(&group, m))
        .collect();
    older.append(&mut chat.older);
    chat.older = older;
    chat.more = page.more;
    chat.cursor = page.cursor;
}

fn new_chat(place: Place) -> Chat {
    Chat {
        place,
        recent: Vec::new(),
        older: Vec::new(),
        more: false,
        cursor: None,
        loading: true,
        older_loading: false,
        draft: Draft::default(),
        sending: None,
        picks: media::Picks::default(),
        sending_images: 0,
        error: None,
        confirm: None,
        busy: false,
    }
}

/// Images in one group message (MIP-04 / `MAX_NOTE_ATTACHMENTS`).
const MAX_GROUP_IMAGES: usize = 4;
const SERVER_CHARS: usize = 300;
pub const NO_GROUP_SERVER: &str =
    "This group has no image server yet. An admin can set one in the group's details.";

/// Only public-key forms, as for DMs: a hex string could be a secret key pasted by mistake.
pub fn contact(input: &str) -> Option<String> {
    dm::contact(input)
}

/// Members to show in a list: `npub1abcdef…uvwxyz`. Not a name: just the key, shortened, next
/// to its identicon.
fn short(npub: &str) -> String {
    let n = npub.chars().count();
    if n <= 20 {
        return npub.to_owned();
    }
    let head: String = npub.chars().take(12).collect();
    let tail: String = npub.chars().skip(n - 6).collect();
    format!("{head}…{tail}")
}

/// A group or channel name: 1 to 64 characters, one line (the daemon checks bytes too).
fn name_ok(s: &str) -> bool {
    !s.trim().is_empty() && crate::ident::name_ok(s.trim())
}

fn created_ok(n: &NewGroup) -> bool {
    !n.busy && name_ok(&n.name) && n.rule.is_some()
}

impl App {
    /// The active identity, if Home is shown.
    fn group_home(&mut self) -> Option<(&mut Home, i64)> {
        match &mut self.screen {
            Screen::Home(home) => {
                let id = home.identities.get(home.active).map(|i| i.id)?;
                Some((home, id))
            }
            _ => None,
        }
    }

    /// The tab's lists, the open workspace's channels and the open chat's newest page. Local
    /// reads; one of each at a time.
    pub(crate) fn groups_refresh(&mut self) -> Task<Message> {
        let Some(conn) = self.conn.clone() else {
            return Task::none();
        };
        let Some((home, identity)) = self.group_home() else {
            return Task::none();
        };
        let g = &mut home.groups;
        let mut tasks = Vec::new();
        if !g.loading {
            g.loading = true;
            let (l, i, p) = (
                call(&conn, "group.list", IdentityRef { identity }),
                call(&conn, "group.invites", IdentityRef { identity }),
                call(&conn, "group.past", IdentityRef { identity }),
            );
            tasks.push(Task::perform(
                async move { Ok((l.await?, i.await?, p.await?)) },
                move |r| Message::Groups(GroupMsg::Loaded(identity, r)),
            ));
        }
        if let Some(chat) = g.chat.as_mut().filter(|c| !c.loading) {
            chat.loading = true;
            tasks.push(page(&conn, identity, chat.place.clone(), None));
        }
        if let Some(ws) = g.chat.as_ref().map(|c| c.place.clone())
            && !matches!(ws, Place::Past(_))
            && !g.channels_loading
        {
            g.channels_loading = true;
            let ws = ws.workspace().to_owned();
            let params = GroupRef {
                identity,
                group: ws.clone(),
            };
            tasks.push(Task::perform(
                call(&conn, "channel.list", params),
                move |r| Message::Groups(GroupMsg::Channels(identity, ws.clone(), r)),
            ));
        }
        Task::batch(tasks)
    }

    pub(crate) fn groups_update(&mut self, m: GroupMsg) -> Task<Message> {
        // Every answer names the identity it was asked for; another one's is dropped.
        let answer_for = match &m {
            GroupMsg::Loaded(i, _)
            | GroupMsg::Channels(i, ..)
            | GroupMsg::Page(i, ..)
            | GroupMsg::OlderPage(i, ..)
            | GroupMsg::Sent(i, ..)
            | GroupMsg::Created(i, _)
            | GroupMsg::Reviewed(i, ..)
            | GroupMsg::Joined(i, _)
            | GroupMsg::Declined(i, _)
            | GroupMsg::MembersLoaded(i, ..)
            | GroupMsg::Invited(i, _)
            | GroupMsg::MemberDone(i, ..)
            | GroupMsg::FormDone(i, _)
            | GroupMsg::ChatDone(i, _) => Some(*i),
            _ => None,
        };
        if let Some(i) = answer_for {
            if self.home_for(i).is_none() {
                return Task::none();
            }
            if let Some(e) = fail_of(&m) {
                match e {
                    Fail::Gone(e) => return self.lost(e.clone()),
                    Fail::Locked => return self.follow_vault(VaultState::Locked),
                    _ => {}
                }
            }
        }
        let socket = self.socket.clone();
        let Some(conn) = self.conn.clone() else {
            return Task::none();
        };
        let Some((home, identity)) = self.group_home() else {
            return Task::none();
        };
        let g = &mut home.groups;
        match m {
            GroupMsg::Loaded(_, r) => {
                g.loading = false;
                match r {
                    Ok((list, invites, past)) => {
                        loaded(g, list, invites, past);
                        g.error = None;
                    }
                    Err(e) => g.error = Some(e.to_string()),
                }
                Task::none()
            }
            GroupMsg::Channels(_, ws, r) => {
                g.channels_loading = false;
                if g.chat.as_ref().map(|c| c.place.workspace()) != Some(ws.as_str()) {
                    return Task::none();
                }
                if let Ok(c) = r {
                    g.channels = c
                        .channels
                        .into_iter()
                        .map(|c| Channel {
                            name: text::line(&c.name, NAME_CHARS),
                            id: c.id,
                            private: c.private,
                            joined: c.joined,
                            group: c.group,
                        })
                        .collect();
                    g.channels_of = Some(ws);
                }
                Task::none()
            }
            GroupMsg::Pick(place) => {
                if g.busy() {
                    return Task::none();
                }
                g.pane = Pane::Chat;
                if g.chat.as_ref().is_some_and(|c| c.place == place) {
                    return Task::none();
                }
                if g.chat.as_ref().map(|c| c.place.workspace()) != Some(place.workspace()) {
                    g.channels.clear();
                    g.channels_of = None;
                }
                g.chat = Some(new_chat(place.clone()));
                let mut tasks = vec![page(&conn, identity, place.clone(), None)];
                if !matches!(place, Place::Past(_)) {
                    g.channels_loading = true;
                    let ws = place.workspace().to_owned();
                    let params = GroupRef {
                        identity,
                        group: ws.clone(),
                    };
                    tasks.push(Task::perform(
                        call(&conn, "channel.list", params),
                        move |r| Message::Groups(GroupMsg::Channels(identity, ws.clone(), r)),
                    ));
                    tasks.push(operation::focus(DRAFT_ID));
                }
                Task::batch(tasks)
            }
            GroupMsg::Page(_, place, r) => {
                if let Some(chat) = g.chat.as_mut().filter(|c| c.place == place) {
                    match r {
                        Ok(p) => refresh(chat, p),
                        Err(e) => {
                            chat.loading = false;
                            chat.error = Some(e.to_string());
                        }
                    }
                }
                Task::none()
            }
            GroupMsg::Older => {
                let Some(chat) = g.chat.as_mut() else {
                    return Task::none();
                };
                let Some(cursor) = chat.cursor.clone().filter(|_| !chat.older_loading) else {
                    return Task::none();
                };
                chat.older_loading = true;
                let place = chat.place.clone();
                let (group, channel) = place.target();
                let params = GroupPage {
                    identity,
                    group: group.to_owned(),
                    channel: channel.map(str::to_owned),
                    limit: Some(PAGE),
                    before: Some(cursor),
                };
                Task::perform(call(&conn, "group.messages", params), move |r| {
                    Message::Groups(GroupMsg::OlderPage(identity, place.clone(), r))
                })
            }
            GroupMsg::OlderPage(_, place, r) => {
                if let Some(chat) = g.chat.as_mut().filter(|c| c.place == place) {
                    match r {
                        Ok(p) => prepend(chat, p),
                        Err(e) => {
                            chat.older_loading = false;
                            chat.error = Some(e.to_string());
                        }
                    }
                }
                Task::none()
            }
            GroupMsg::Draft(d) => {
                if let Some(chat) = &mut g.chat {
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
            GroupMsg::MediaAsk(c) => {
                if let Pane::Members(p) = &mut g.pane
                    && !p.media_busy
                {
                    p.media_confirm = c;
                }
                Task::none()
            }
            GroupMsg::ServerInput(text::Hidden(v)) => {
                if let Pane::Members(p) = &mut g.pane
                    && !p.media_busy
                {
                    p.server_input = v.chars().take(SERVER_CHARS).collect();
                    p.media_note = None;
                }
                Task::none()
            }
            GroupMsg::AvatarPicks(m) => {
                if let Pane::Members(p) = &mut g.pane
                    && !p.media_busy
                {
                    p.avatar.update(m, 1);
                    p.media_note = None;
                }
                Task::none()
            }
            GroupMsg::SetServers(servers) => {
                let Pane::Members(p) = &mut g.pane else {
                    return Task::none();
                };
                if p.media_busy {
                    return Task::none();
                }
                p.media_busy = true;
                p.media_note = None;
                let group = p.group.clone();
                let params = GroupMediaServersSet {
                    identity,
                    group: group.clone(),
                    servers,
                };
                Task::perform(alone(socket, "group.media_servers_set", params), move |r| {
                    Message::Groups(GroupMsg::MediaSaved(group.clone(), r))
                })
            }
            GroupMsg::SetAvatar(set) => {
                let Pane::Members(p) = &mut g.pane else {
                    return Task::none();
                };
                if p.media_busy || (set && p.avatar.is_empty()) {
                    return Task::none();
                }
                p.media_busy = true;
                p.media_note = None;
                let group = p.group.clone();
                let back = group.clone();
                let done = move |r| Message::Groups(GroupMsg::MediaSaved(back.clone(), r));
                let picks = if set {
                    p.avatar.items.clone()
                } else {
                    Vec::new()
                };
                // Staged on the connection that sets it.
                Task::perform(
                    media::staged_then(socket, identity, picks, false, move |cl, ids| {
                        Ok(cl.call(
                            "group.avatar_set",
                            &GroupAvatarSet {
                                identity,
                                group,
                                upload_id: ids.into_iter().next(),
                            },
                        )?)
                    }),
                    done,
                )
            }
            GroupMsg::MediaSaved(group, r) => {
                let Pane::Members(p) = &mut g.pane else {
                    return Task::none();
                };
                if p.group != group {
                    return Task::none();
                }
                p.media_busy = false;
                p.media_confirm = None;
                match r {
                    Ok(done) => {
                        p.server_input.clear();
                        p.avatar = media::Picks::default();
                        p.media_note = Some((
                            if done.queued {
                                "Saved. It applies once the group settles an earlier change.".into()
                            } else {
                                "Saved.".into()
                            },
                            true,
                        ));
                        return self.groups_refresh();
                    }
                    Err(e) => {
                        p.media_note =
                            Some((text::line(&e.to_string(), crate::REASON_CHARS), false));
                    }
                }
                Task::none()
            }
            GroupMsg::Picks(m) => {
                if let Some(chat) = g.chat.as_mut().filter(|c| c.sending.is_none()) {
                    chat.picks.update(m, MAX_GROUP_IMAGES);
                }
                Task::none()
            }
            GroupMsg::Send => {
                let can = can_send(g);
                let servers = g
                    .chat
                    .as_ref()
                    .and_then(|c| g.group(c.place.target().0))
                    .is_some_and(|x| !x.media_servers.is_empty());
                let Some(chat) = g.chat.as_mut().filter(|_| can) else {
                    return Task::none();
                };
                if chat.sending.is_some()
                    || (chat.draft.0.trim().is_empty() && chat.picks.is_empty())
                {
                    return Task::none();
                }
                if !chat.picks.is_empty() && !servers {
                    chat.error = Some(NO_GROUP_SERVER.into());
                    return Task::none();
                }
                let text = std::mem::take(&mut chat.draft);
                chat.sending = Some(text.clone());
                chat.sending_images = chat.picks.items.len();
                chat.error = None;
                let place = chat.place.clone();
                let (group, channel) = place.target();
                let mut params = GroupSend {
                    identity,
                    group: group.to_owned(),
                    channel: channel.map(str::to_owned),
                    text: text.0.clone(),
                    attachments: Vec::new(),
                };
                let done = move |r| {
                    Message::Groups(GroupMsg::Sent(identity, place.clone(), text.clone(), r))
                };
                if chat.picks.is_empty() {
                    return Task::perform(call(&conn, "group.send", params), done);
                }
                // Staged on a connection of its own; `group.send` must run on the same one.
                let picks = chat.picks.items.clone();
                Task::perform(
                    media::staged_then(socket, identity, picks, true, move |cl, ids| {
                        params.attachments = ids;
                        Ok(cl.call("group.send", &params)?)
                    }),
                    done,
                )
            }
            GroupMsg::Sent(_, place, text, r) => {
                let Some(chat) = g.chat.as_mut().filter(|c| c.place == place) else {
                    return Task::none();
                };
                chat.sending = None;
                chat.sending_images = 0;
                match r {
                    Ok(()) => {
                        chat.picks = media::Picks::default();
                        chat.loading = true;
                        page(&conn, identity, place, None)
                    }
                    Err(e) => {
                        restore(chat, text);
                        chat.error = Some(e.to_string());
                        Task::none()
                    }
                }
            }
            GroupMsg::Close => {
                if !g.busy() {
                    g.pane = Pane::Chat;
                }
                Task::none()
            }
            GroupMsg::New => {
                if g.busy() {
                    return Task::none();
                }
                g.pane = Pane::New(NewGroup::default());
                operation::focus(INPUT_ID)
            }
            GroupMsg::NewName(s) => {
                if let Pane::New(n) = &mut g.pane
                    && !n.busy
                    && s.chars().count() <= NAME_CHARS
                {
                    n.name = s;
                }
                Task::none()
            }
            GroupMsg::Input(s) => {
                match &mut g.pane {
                    Pane::New(n) if !n.busy && s.len() <= dm::PEER_CHARS => n.input = s,
                    Pane::Members(m) if !m.busy && s.len() <= dm::PEER_CHARS => m.input = s,
                    _ => {}
                }
                Task::none()
            }
            GroupMsg::AddMember => {
                if let Pane::New(n) = &mut g.pane
                    && !n.busy
                {
                    match contact(&n.input) {
                        None => n.error = Some("Paste an npub or nprofile.".into()),
                        Some(_) if n.members.len() >= MAX_MEMBERS => {
                            n.error = Some(format!(
                                "A new group takes at most {MAX_MEMBERS} members; invite more \
                                 once it exists."
                            ));
                        }
                        Some(c) if c == home_npub(&home.identities, home.active) => {
                            n.error = Some("You're in the group already.".into());
                        }
                        Some(c) => {
                            if !n.members.contains(&c) {
                                n.members.push(c);
                            }
                            n.input.clear();
                            n.error = None;
                        }
                    }
                }
                Task::none()
            }
            GroupMsg::DropMember(i) => {
                if let Pane::New(n) = &mut g.pane
                    && !n.busy
                    && i < n.members.len()
                {
                    n.members.remove(i);
                }
                Task::none()
            }
            GroupMsg::Rule(r) => {
                if let Pane::New(n) = &mut g.pane
                    && !n.busy
                {
                    n.rule = Some(r);
                }
                Task::none()
            }
            GroupMsg::Create => {
                let Pane::New(n) = &mut g.pane else {
                    return Task::none();
                };
                let Some(history) = n.rule.filter(|_| created_ok(n)) else {
                    return Task::none();
                };
                n.busy = true;
                n.error = None;
                let params = GroupCreate {
                    identity,
                    name: n.name.trim().to_owned(),
                    history,
                    members: n.members.clone(),
                };
                // Key packages and inbox lists come over Tor: a connection of its own.
                Task::perform(alone(socket, "group.create", params), move |r| {
                    Message::Groups(GroupMsg::Created(identity, r))
                })
            }
            GroupMsg::Created(_, r) => {
                let Pane::New(n) = &mut g.pane else {
                    return Task::none();
                };
                n.busy = false;
                match r {
                    Ok(c) => {
                        g.pane = Pane::Chat;
                        let place = Place::Channel {
                            group: c.group,
                            channel: None,
                        };
                        Task::batch([
                            self.groups_update(GroupMsg::Pick(place)),
                            self.groups_refresh(),
                        ])
                    }
                    Err(e) => {
                        n.error = Some(e.to_string());
                        Task::none()
                    }
                }
            }
            GroupMsg::Review(invite) => {
                if g.busy() {
                    return Task::none();
                }
                let Some(i) = g.invites.iter().find(|i| i.id == invite) else {
                    return Task::none();
                };
                g.pane = Pane::Review(Review {
                    invite: invite.clone(),
                    inviter: Who {
                        npub: i.inviter.npub.clone(),
                        name: i.inviter.name.clone(),
                        fingerprint: i.inviter.fingerprint.clone(),
                        picture: None,
                    },
                    group: None,
                    loading: true,
                    busy: false,
                    error: None,
                });
                let params = InviteRef {
                    identity,
                    invite: invite.clone(),
                };
                // Local only, but the key package the welcome used is replaced (mined).
                Task::perform(alone(socket, "group.review", params), move |r| {
                    Message::Groups(GroupMsg::Reviewed(identity, invite.clone(), r))
                })
            }
            GroupMsg::Reviewed(_, invite, r) => {
                let Pane::Review(rv) = &mut g.pane else {
                    return Task::none();
                };
                if rv.invite != invite {
                    return Task::none();
                }
                rv.loading = false;
                match r {
                    Ok(v) => {
                        rv.inviter = Who::from(v.inviter);
                        rv.group = Some(ReviewedGroup {
                            id: v.group,
                            name: group_name(&v.name),
                            members: v.members,
                            history: v.history,
                            rule_set: v.rule_set,
                        });
                    }
                    Err(e) => rv.error = Some(e.to_string()),
                }
                self.groups_refresh()
            }
            GroupMsg::Join => {
                let Pane::Review(rv) = &mut g.pane else {
                    return Task::none();
                };
                if rv.busy || rv.group.is_none() {
                    return Task::none();
                }
                rv.busy = true;
                rv.error = None;
                let params = InviteRef {
                    identity,
                    invite: rv.invite.clone(),
                };
                Task::perform(call(&conn, "group.confirm", params), move |r| {
                    Message::Groups(GroupMsg::Joined(identity, r))
                })
            }
            GroupMsg::Joined(_, r) => {
                let Pane::Review(rv) = &mut g.pane else {
                    return Task::none();
                };
                rv.busy = false;
                match r {
                    Ok(c) => {
                        g.pane = Pane::Chat;
                        let place = Place::Channel {
                            group: c.group,
                            channel: None,
                        };
                        Task::batch([
                            self.groups_update(GroupMsg::Pick(place)),
                            self.groups_refresh(),
                        ])
                    }
                    Err(e) => {
                        // A refused confirm may have dropped the invitation (another identity
                        // of this vault is in the group): nothing left to join.
                        rv.group = None;
                        rv.error = Some(e.to_string());
                        self.groups_refresh()
                    }
                }
            }
            GroupMsg::Decline => {
                let Pane::Review(rv) = &mut g.pane else {
                    return Task::none();
                };
                if rv.busy || rv.loading {
                    return Task::none();
                }
                rv.busy = true;
                let params = InviteRef {
                    identity,
                    invite: rv.invite.clone(),
                };
                Task::perform(call(&conn, "group.decline", params), move |r| {
                    Message::Groups(GroupMsg::Declined(identity, r))
                })
            }
            GroupMsg::Declined(_, r) => {
                let Pane::Review(rv) = &mut g.pane else {
                    return Task::none();
                };
                rv.busy = false;
                match r {
                    Ok(()) => g.pane = Pane::Chat,
                    Err(e) => rv.error = Some(e.to_string()),
                }
                self.groups_refresh()
            }
            GroupMsg::Members => {
                let Some(ws) = g
                    .chat
                    .as_ref()
                    .filter(|c| !matches!(c.place, Place::Past(_)))
                    .map(|c| c.place.workspace().to_owned())
                else {
                    return Task::none();
                };
                if g.busy() {
                    return Task::none();
                }
                g.pane = Pane::Members(MembersPane {
                    group: ws.clone(),
                    list: Vec::new(),
                    loading: true,
                    input: String::new(),
                    busy: false,
                    confirm: None,
                    error: None,
                    left: false,
                    server_input: String::new(),
                    avatar: media::Picks::default(),
                    media_busy: false,
                    media_note: None,
                    media_confirm: None,
                });
                members(&conn, identity, ws)
            }
            GroupMsg::MembersLoaded(_, group, r) => {
                let list = match r {
                    Ok(m) => Ok(m
                        .members
                        .into_iter()
                        .map(|m| (Who::from(m.author), m.admin))
                        .collect::<Vec<_>>()),
                    Err(e) => Err(e.to_string()),
                };
                match &mut g.pane {
                    Pane::Members(p) if p.group == group => {
                        p.loading = false;
                        match list {
                            Ok(l) => p.list = l,
                            Err(e) => p.error = Some(e),
                        }
                    }
                    Pane::Channel(f) if f.workspace == group && f.kind == FormKind::Private => {
                        let me = home_npub(&home.identities, home.active);
                        match list {
                            Ok(l) => {
                                f.members = l
                                    .into_iter()
                                    .map(|(w, _)| w)
                                    .filter(|w| w.npub != me)
                                    .collect()
                            }
                            Err(e) => f.error = Some(e),
                        }
                    }
                    _ => {}
                }
                Task::none()
            }
            GroupMsg::Invite => {
                let Pane::Members(p) = &mut g.pane else {
                    return Task::none();
                };
                if p.busy {
                    return Task::none();
                }
                let Some(c) = contact(&p.input) else {
                    p.error = Some("Paste an npub or nprofile.".into());
                    return Task::none();
                };
                p.busy = true;
                p.error = None;
                let params = GroupMembers {
                    identity,
                    group: p.group.clone(),
                    members: vec![c],
                };
                Task::perform(alone(socket, "group.invite", params), move |r| {
                    Message::Groups(GroupMsg::Invited(identity, r))
                })
            }
            GroupMsg::Invited(_, r) => {
                let Pane::Members(p) = &mut g.pane else {
                    return Task::none();
                };
                p.busy = false;
                match r {
                    // shortcut: a queued invite (`queued`) reads as sent; say "goes out when
                    // the group settles" with the UI pass.
                    Ok(_) => {
                        p.input.clear();
                        p.loading = true;
                        let group = p.group.clone();
                        members(&conn, identity, group)
                    }
                    Err(e) => {
                        p.error = Some(e.to_string());
                        Task::none()
                    }
                }
            }
            GroupMsg::Ask(a) => {
                if let Pane::Members(p) = &mut g.pane
                    && !p.busy
                {
                    p.confirm = a;
                }
                Task::none()
            }
            GroupMsg::Remove(npub) => {
                let Pane::Members(p) = &mut g.pane else {
                    return Task::none();
                };
                if p.busy || p.confirm != Some(Some(npub.clone())) {
                    return Task::none();
                }
                p.busy = true;
                let params = GroupMembers {
                    identity,
                    group: p.group.clone(),
                    members: vec![npub],
                };
                Task::perform(call(&conn, "group.remove", params), move |r| {
                    Message::Groups(GroupMsg::MemberDone(identity, false, r))
                })
            }
            GroupMsg::Leave => {
                let Pane::Members(p) = &mut g.pane else {
                    return Task::none();
                };
                if p.busy || p.confirm != Some(None) {
                    return Task::none();
                }
                p.busy = true;
                let params = GroupRef {
                    identity,
                    group: p.group.clone(),
                };
                Task::perform(call(&conn, "group.leave", params), move |r| {
                    Message::Groups(GroupMsg::MemberDone(identity, true, r))
                })
            }
            GroupMsg::MemberDone(_, leave, r) => {
                let Pane::Members(p) = &mut g.pane else {
                    return Task::none();
                };
                p.busy = false;
                p.confirm = None;
                match r {
                    Ok(()) => {
                        p.left |= leave;
                        p.loading = true;
                        let group = p.group.clone();
                        members(&conn, identity, group)
                    }
                    Err(e) => {
                        p.error = Some(e.to_string());
                        Task::none()
                    }
                }
            }
            GroupMsg::Form(kind) => {
                let Some(chat) = g.chat.as_ref() else {
                    return Task::none();
                };
                if g.busy() {
                    return Task::none();
                }
                let workspace = chat.place.workspace().to_owned();
                let channel = match (&chat.place, kind) {
                    (
                        Place::Channel {
                            channel: Some(c), ..
                        },
                        FormKind::Rename,
                    ) => Some(c.clone()),
                    (_, FormKind::Rename) => return Task::none(),
                    _ => None,
                };
                let name = channel
                    .as_ref()
                    .and_then(|c| g.channels.iter().find(|x| &x.id == c))
                    .map(|c| c.name.clone())
                    .unwrap_or_default();
                g.pane = Pane::Channel(ChannelForm {
                    kind,
                    workspace: workspace.clone(),
                    channel,
                    name,
                    members: Vec::new(),
                    picked: Vec::new(),
                    busy: false,
                    error: None,
                });
                let focus = operation::focus(INPUT_ID);
                if kind == FormKind::Private {
                    Task::batch([focus, members(&conn, identity, workspace)])
                } else {
                    focus
                }
            }
            GroupMsg::FormName(s) => {
                if let Pane::Channel(f) = &mut g.pane
                    && !f.busy
                    && s.chars().count() <= NAME_CHARS
                {
                    f.name = s;
                }
                Task::none()
            }
            GroupMsg::FormPick(npub, on) => {
                if let Pane::Channel(f) = &mut g.pane
                    && !f.busy
                {
                    f.picked.retain(|p| p != &npub);
                    if on && f.picked.len() < MAX_MEMBERS {
                        f.picked.push(npub);
                    }
                }
                Task::none()
            }
            GroupMsg::FormGo => {
                let Pane::Channel(f) = &mut g.pane else {
                    return Task::none();
                };
                let name = f.name.trim().to_owned();
                if f.busy || !name_ok(&name) {
                    return Task::none();
                }
                if f.kind == FormKind::Private && f.picked.is_empty() {
                    f.error = Some("Tick at least one member.".into());
                    return Task::none();
                }
                f.busy = true;
                f.error = None;
                let group = f.workspace.clone();
                let done =
                    move |r: Result<(), Fail>| Message::Groups(GroupMsg::FormDone(identity, r));
                match (f.kind, f.channel.clone()) {
                    (FormKind::Add, _) => {
                        let p = ChannelAdd {
                            identity,
                            group,
                            name,
                        };
                        Task::perform(call::<_, GroupCreated>(&conn, "channel.add", p), move |r| {
                            done(r.map(drop))
                        })
                    }
                    (FormKind::Rename, Some(channel)) => {
                        let p = ChannelRename {
                            identity,
                            group,
                            channel,
                            name,
                        };
                        Task::perform(call(&conn, "channel.rename", p), done)
                    }
                    (FormKind::Rename, None) => Task::none(),
                    (FormKind::Private, _) => {
                        let p = ChannelPrivate {
                            identity,
                            group,
                            name,
                            members: f.picked.clone(),
                        };
                        // A separate group: key packages come over Tor.
                        Task::perform(
                            alone::<_, GroupCreated>(socket, "channel.create_private", p),
                            move |r| done(r.map(drop)),
                        )
                    }
                }
            }
            GroupMsg::FormDone(_, r) => {
                let Pane::Channel(f) = &mut g.pane else {
                    return Task::none();
                };
                f.busy = false;
                match r {
                    Ok(()) => {
                        g.pane = Pane::Chat;
                        self.groups_refresh()
                    }
                    Err(e) => {
                        f.error = Some(e.to_string());
                        Task::none()
                    }
                }
            }
            GroupMsg::Confirm(c) => {
                if let Some(chat) = &mut g.chat
                    && !chat.busy
                {
                    chat.confirm = c;
                }
                Task::none()
            }
            GroupMsg::Forget => {
                let Some(chat) = g.chat.as_mut() else {
                    return Task::none();
                };
                let Place::Past(group) = chat.place.clone() else {
                    return Task::none();
                };
                if chat.busy || chat.confirm != Some(Confirm::Forget) {
                    return Task::none();
                }
                chat.busy = true;
                let params = GroupRef { identity, group };
                Task::perform(call(&conn, "group.past_delete", params), move |r| {
                    Message::Groups(GroupMsg::ChatDone(identity, r))
                })
            }
            GroupMsg::RemoveChannel => {
                let Some(chat) = g.chat.as_mut() else {
                    return Task::none();
                };
                let Place::Channel {
                    group,
                    channel: Some(channel),
                } = chat.place.clone()
                else {
                    return Task::none();
                };
                if chat.busy || chat.confirm != Some(Confirm::RemoveChannel) {
                    return Task::none();
                }
                chat.busy = true;
                let params = ChannelRef {
                    identity,
                    group,
                    channel,
                };
                Task::perform(call(&conn, "channel.remove", params), move |r| {
                    Message::Groups(GroupMsg::ChatDone(identity, r))
                })
            }
            GroupMsg::ChatDone(_, r) => {
                let Some(chat) = g.chat.as_mut() else {
                    return Task::none();
                };
                chat.busy = false;
                chat.confirm = None;
                match r {
                    Ok(()) => {
                        // The past group's history, or the channel, is gone: back to the list.
                        let ws = chat.place.workspace().to_owned();
                        if matches!(chat.place, Place::Past(_)) {
                            g.chat = None;
                        } else {
                            g.chat = Some(new_chat(Place::Channel {
                                group: ws.clone(),
                                channel: None,
                            }));
                            g.channels_loading = false;
                        }
                        self.groups_refresh()
                    }
                    Err(e) => {
                        chat.error = Some(e.to_string());
                        Task::none()
                    }
                }
            }
        }
    }
}

fn fail_of(m: &GroupMsg) -> Option<&Fail> {
    match m {
        GroupMsg::Loaded(_, Err(e))
        | GroupMsg::Channels(_, _, Err(e))
        | GroupMsg::Page(_, _, Err(e))
        | GroupMsg::OlderPage(_, _, Err(e))
        | GroupMsg::Sent(_, _, _, Err(e))
        | GroupMsg::Created(_, Err(e))
        | GroupMsg::Reviewed(_, _, Err(e))
        | GroupMsg::Joined(_, Err(e))
        | GroupMsg::Declined(_, Err(e))
        | GroupMsg::MembersLoaded(_, _, Err(e))
        | GroupMsg::Invited(_, Err(e))
        | GroupMsg::MemberDone(_, _, Err(e))
        | GroupMsg::FormDone(_, Err(e))
        | GroupMsg::ChatDone(_, Err(e)) => Some(e),
        _ => None,
    }
}

fn home_npub(ids: &[Ident], active: usize) -> String {
    ids.get(active).map(|i| i.npub.clone()).unwrap_or_default()
}

fn page(conn: &crate::Conn, identity: i64, place: Place, before: Option<String>) -> Task<Message> {
    let (group, channel) = place.target();
    let params = GroupPage {
        identity,
        group: group.to_owned(),
        channel: channel.map(str::to_owned),
        limit: Some(PAGE),
        before,
    };
    Task::perform(call(conn, "group.messages", params), move |r| {
        Message::Groups(GroupMsg::Page(identity, place.clone(), r))
    })
}

fn members(conn: &crate::Conn, identity: i64, group: String) -> Task<Message> {
    let params = GroupRef {
        identity,
        group: group.clone(),
    };
    Task::perform(call(conn, "group.members", params), move |r| {
        Message::Groups(GroupMsg::MembersLoaded(identity, group.clone(), r))
    })
}

/// A failed send puts its text back in front of whatever was typed since.
pub fn restore(chat: &mut Chat, sent: Draft) {
    chat.draft.0 = if chat.draft.0.is_empty() {
        sent.0
    } else {
        format!("{} {}", sent.0, chat.draft.0)
    };
}

/// New lists: sanitised. A group that was listed and is gone ended on this device while the
/// tab was open: say so (in this session only).
pub fn loaded(g: &mut Groups, list: GroupList, invites: Invites, past: PastGroups) {
    let past: Vec<Past> = past
        .groups
        .into_iter()
        .map(|p| Past {
            name: group_name(&p.name),
            id: p.id,
            voluntary: p.voluntary,
            ended_at: p.ended_at,
            messages: p.messages,
        })
        .collect();
    let list: Vec<Group> = list
        .groups
        .into_iter()
        .map(|i| Group {
            avatar: i
                .avatar
                .as_ref()
                .map(|a| Box::new(media::Attach::group_avatar(&i.id, a))),
            media_servers: i.media_servers.clone(),
            name: group_name(&i.name),
            id: i.id,
            members: i.members,
            admin: i.admin,
            history: i.history,
            rule_changed: i.rule_changed,
            broken: i.broken,
            channel_of: i.channel_of,
        })
        .collect();
    if g.loaded {
        for old in &g.list {
            if list.iter().any(|n| n.id == old.id) || old.channel_of.is_some() {
                continue;
            }
            // Quoted: the name is the admins' text, not the app's.
            let name = display(old.name.as_deref());
            g.notice = Some(if past.iter().any(|p| p.id == old.id) {
                format!(
                    "The group \u{201c}{name}\u{201d} is no longer followed on this device. Its \
                     history is kept under Past groups."
                )
            } else {
                format!(
                    "The group \u{201c}{name}\u{201d} is no longer followed on this device, and \
                     under its rule its messages were deleted here."
                )
            });
        }
    }
    // The open chat follows its group: into Past groups, or away.
    if let Some(chat) = &g.chat {
        let gone = |id: &str| !list.iter().any(|n| n.id == id);
        let ws = chat.place.workspace().to_owned();
        match &chat.place {
            Place::Past(id) if !past.iter().any(|p| &p.id == id) => g.chat = None,
            Place::Past(_) => {}
            _ if gone(&ws) && g.loaded => {
                g.chat = past
                    .iter()
                    .any(|p| p.id == ws)
                    .then(|| new_chat(Place::Past(ws.clone())));
                g.channels.clear();
                g.channels_of = None;
                if matches!(g.pane, Pane::Members(_) | Pane::Channel(_)) {
                    g.pane = Pane::Chat;
                }
            }
            Place::Private { group, .. } if gone(group) && g.loaded => g.chat = None,
            _ => {}
        }
    }
    g.list = list;
    g.past = past;
    g.invites = invites
        .invites
        .into_iter()
        .map(|i| Invite {
            id: i.id,
            inviter: Who::from(i.inviter),
            received_at: i.received_at,
            reviewed: i.reviewed,
        })
        .collect();
    g.loaded = true;
}

/// The open place can take a message: a live, readable group (not past, broken or a private
/// channel we are not in).
fn can_send(g: &Groups) -> bool {
    let Some(chat) = &g.chat else {
        return false;
    };
    match &chat.place {
        Place::Past(_) => false,
        Place::Channel { group, .. } => g.group(group).is_some_and(|x| !x.broken),
        Place::Private { group, .. } => g.group(group).is_some_and(|x| !x.broken),
    }
}

// ---- view ----

fn mark<'a>(id: &str, size: f32) -> Element<'a, Message> {
    // A group's mark is round, a person's identicon square: a group named like a person
    // cannot pass for one.
    let icon = crate::identicon::of(&format!("group:{id}"));
    let cell = (size - 6.0) / 5.0;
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
        .padding(3)
        .style(move |_| container::Style {
            background: Some(t::GROUND.into()),
            border: iced::Border {
                color: t::LINE,
                width: 1.0,
                radius: (size / 2.0).into(),
            },
            ..container::Style::default()
        })
        .into()
}

fn meta<'a>(s: impl iced::widget::text::IntoFragment<'a>) -> iced::widget::Text<'a> {
    label(s)
        .size(t::META)
        .color(t::QUIET)
        .line_height(t::LEADING)
}

fn person<'a>(w: &'a Who, size: f32) -> Element<'a, Message> {
    let mut r = row![identicon(&w.npub, size, None)]
        .spacing(t::S2)
        .align_y(Alignment::Center);
    if let Some(n) = &w.name {
        r = r.push(name(label(n).font(t::SANS_BOLD)));
    }
    r.push(
        label(&w.fingerprint)
            .font(t::MONO)
            .size(t::META)
            .color(t::QUIET),
    )
    .into()
}

pub fn view<'a>(
    g: &'a Groups,
    md: &'a media::Media,
    me: &'a Ident,
    accent: Color,
) -> Element<'a, Message> {
    let busy = g.busy();
    let mut side = Column::new().spacing(t::S1).padding([t::S3, t::S3]);
    if let Some(n) = &g.notice {
        side = side.push(label(n.clone()).size(t::META).line_height(t::LEADING));
        side = side.push(Space::new().height(t::S2));
    }
    if let Some(e) = &g.error {
        side = side.push(label(e.clone()).size(t::META).color(t::FAILED));
    }
    if !g.invites.is_empty() {
        side = side.push(label("Invitations").font(t::SANS_BOLD).size(t::META));
        for i in &g.invites {
            let on = matches!(&g.pane, Pane::Review(r) if r.invite == i.id);
            side = side.push(
                button(
                    column![
                        person(&i.inviter, 20.0),
                        meta(if i.reviewed {
                            format!("Opened, not joined. {}", ago(i.received_at))
                        } else {
                            format!("Invited you {}", ago(i.received_at))
                        }),
                    ]
                    .spacing(2),
                )
                .width(Length::Fill)
                .padding(t::S2)
                .style(t::rail_item(on, accent))
                .on_press_maybe((!busy).then(|| Message::Groups(GroupMsg::Review(i.id.clone())))),
            );
        }
        side = side.push(Space::new().height(t::S2));
    }
    side = side.push(
        row![
            label("Groups").font(t::SANS_BOLD).size(t::META),
            Space::new().width(Length::Fill),
            button(label("New group").size(t::META))
                .padding([t::S1, t::S2])
                .style(t::primary(accent))
                .on_press_maybe((!busy).then_some(Message::Groups(GroupMsg::New))),
        ]
        .align_y(Alignment::Center),
    );
    let top: Vec<&Group> = g.list.iter().filter(|x| x.channel_of.is_none()).collect();
    if g.loaded && top.is_empty() {
        side = side.push(meta(
            "No groups yet. Create one, or accept an invitation when one arrives.",
        ));
    }
    let open = g.chat.as_ref().map(|c| c.place.workspace());
    for x in top {
        let on = open == Some(x.id.as_str()) && matches!(g.pane, Pane::Chat | Pane::Members(_));
        let sub = if x.broken {
            "Can't be opened on this device".to_owned()
        } else {
            let s = if x.members == 1 { "" } else { "s" };
            format!("{} member{s}", x.members)
        };
        side = side.push(
            button(
                row![
                    mark(&x.id, 24.0),
                    match &x.avatar {
                        Some(a) => media::avatar(md, a, 24.0, media::Place::Followed),
                        None => Space::new().width(0).into(),
                    },
                    column![
                        name(label(display(x.name.as_deref())).font(t::SANS_BOLD)),
                        meta(sub),
                    ]
                    .spacing(2),
                ]
                .spacing(t::S2)
                .align_y(Alignment::Center),
            )
            .width(Length::Fill)
            .padding(t::S2)
            .style(t::rail_item(on, accent))
            .on_press_maybe((!busy).then(|| {
                Message::Groups(GroupMsg::Pick(Place::Channel {
                    group: x.id.clone(),
                    channel: None,
                }))
            })),
        );
    }
    if !g.past.is_empty() {
        side = side.push(Space::new().height(t::S2));
        side = side.push(label("Past groups").font(t::SANS_BOLD).size(t::META));
        for p in &g.past {
            let on =
                matches!(g.chat.as_ref().map(|c| &c.place), Some(Place::Past(id)) if id == &p.id);
            side = side.push(
                button(
                    row![
                        mark(&p.id, 24.0),
                        column![
                            name(label(display(p.name.as_deref()))),
                            meta(format!(
                                "{}, {}",
                                if p.voluntary {
                                    "You left"
                                } else {
                                    "You were removed"
                                },
                                ago(p.ended_at)
                            )),
                        ]
                        .spacing(2),
                    ]
                    .spacing(t::S2)
                    .align_y(Alignment::Center),
                )
                .width(Length::Fill)
                .padding(t::S2)
                .style(t::rail_item(on, accent))
                .on_press_maybe(
                    (!busy).then(|| Message::Groups(GroupMsg::Pick(Place::Past(p.id.clone())))),
                ),
            );
        }
    }

    let mut layout = row![
        container(scrollable(side))
            .width(t::LIST)
            .height(Length::Fill),
        rule::vertical(1).style(line_rule),
    ];
    if let Some(chat) = g
        .chat
        .as_ref()
        .filter(|c| !matches!(c.place, Place::Past(_)))
    {
        layout = layout.push(channel_column(g, chat, accent, busy));
        layout = layout.push(rule::vertical(1).style(line_rule));
    }
    let main: Element<'_, Message> = match &g.pane {
        Pane::New(n) => new_view(n, me, accent),
        Pane::Review(r) => review_view(r, me, accent),
        Pane::Members(m) => members_view(g, m, me, accent),
        Pane::Channel(f) => form_view(f, accent),
        Pane::Chat => match &g.chat {
            Some(c) => chat_view(g, md, c, me, accent),
            None => container(meta(
                "Pick a group, or create one. Group messages are end-to-end encrypted for the \
                 members; relays see that the group is active and when, not who wrote.",
            ))
            .padding([t::S3, t::S4])
            .max_width(t::COLUMN)
            .into(),
        },
    };
    layout.push(main).into()
}

fn channel_column<'a>(
    g: &'a Groups,
    chat: &'a Chat,
    accent: Color,
    busy: bool,
) -> Element<'a, Message> {
    let ws = chat.place.workspace();
    let admin = g.group(ws).is_some_and(|x| x.admin && !x.broken);
    let pick = |place: Place| (!busy).then(|| Message::Groups(GroupMsg::Pick(place)));
    let item = |text_: String, on: bool, place: Option<Place>| {
        button(label(text_).size(t::META))
            .width(Length::Fill)
            .padding([t::S1, t::S2])
            .style(t::rail_item(on, accent))
            .on_press_maybe(place.and_then(pick))
    };
    let mut col = Column::new().spacing(2).padding([t::S3, t::S2]);
    col = col.push(item(
        format!("# {DEFAULT_CHANNEL}"),
        matches!(&chat.place, Place::Channel { channel: None, .. }),
        Some(Place::Channel {
            group: ws.to_owned(),
            channel: None,
        }),
    ));
    if g.channels_of.as_deref() == Some(ws) {
        for c in &g.channels {
            if c.private {
                let place = c
                    .group
                    .clone()
                    .filter(|_| c.joined)
                    .map(|group| Place::Private {
                        workspace: ws.to_owned(),
                        group,
                    });
                let on = matches!(&chat.place, Place::Private { group, .. } if Some(group) == c.group.as_ref());
                let note = if c.joined {
                    "private"
                } else {
                    "private, you're not in it"
                };
                col = col.push(
                    column![
                        item(format!("  {}", c.name), on, place),
                        meta(note).size(t::META - 1.0),
                    ]
                    .spacing(0),
                );
            } else {
                let on =
                    matches!(&chat.place, Place::Channel { channel: Some(id), .. } if id == &c.id);
                col = col.push(item(
                    format!("# {}", c.name),
                    on,
                    Some(Place::Channel {
                        group: ws.to_owned(),
                        channel: Some(c.id.clone()),
                    }),
                ));
            }
        }
    }
    if admin {
        col = col.push(Space::new().height(t::S2));
        col = col.push(
            button(label("Add channel").size(t::META))
                .padding([t::S1, t::S2])
                .style(t::rail_item(false, accent))
                .on_press_maybe((!busy).then_some(Message::Groups(GroupMsg::Form(FormKind::Add)))),
        );
        col = col.push(
            button(label("Private channel").size(t::META))
                .padding([t::S1, t::S2])
                .style(t::rail_item(false, accent))
                .on_press_maybe(
                    (!busy).then_some(Message::Groups(GroupMsg::Form(FormKind::Private))),
                ),
        );
    }
    container(scrollable(col))
        .width(200)
        .height(Length::Fill)
        .into()
}

fn channel_name(g: &Groups, place: &Place) -> String {
    match place {
        Place::Channel { channel: None, .. } => format!("# {DEFAULT_CHANNEL}"),
        Place::Channel {
            channel: Some(id), ..
        } => g
            .channels
            .iter()
            .find(|c| &c.id == id)
            .map_or_else(|| "# …".to_owned(), |c| format!("# {}", c.name)),
        Place::Private { group, .. } => g
            .channels
            .iter()
            .find(|c| c.group.as_ref() == Some(group))
            .map_or_else(
                || "Private channel".to_owned(),
                |c| format!("{} (private)", c.name),
            ),
        Place::Past(_) => String::new(),
    }
}

fn chat_view<'a>(
    g: &'a Groups,
    md: &'a media::Media,
    c: &'a Chat,
    me: &'a Ident,
    accent: Color,
) -> Element<'a, Message> {
    let past = match &c.place {
        Place::Past(id) => g.past.iter().find(|p| &p.id == id),
        _ => None,
    };
    let group = g.open_group();
    let gname = past
        .map(|p| display(p.name.as_deref()))
        .or_else(|| group.map(|x| display(x.name.as_deref())))
        .unwrap_or("Unnamed group");
    let avatar = group
        .filter(|_| past.is_none())
        .and_then(|x| x.avatar.as_deref())
        .map_or_else(
            || Space::new().width(0).into(),
            |a| media::avatar(md, a, 24.0, media::Place::Followed),
        );
    let mut head = row![
        mark(c.place.workspace(), 24.0),
        avatar,
        name(label(gname).font(t::SANS_BOLD)),
    ]
    .spacing(t::S2)
    .align_y(Alignment::Center);
    if let Some(x) = group.filter(|_| past.is_none()) {
        head = head.push(meta(channel_name(g, &c.place)));
        head = head.push(Space::new().width(Length::Fill));
        if x.admin
            && matches!(
                c.place,
                Place::Channel {
                    channel: Some(_),
                    ..
                }
            )
            && !x.broken
        {
            head = head.push(
                button(label("Rename").size(t::META))
                    .padding([t::S1, t::S2])
                    .style(t::rail_item(false, accent))
                    .on_press_maybe(
                        (!c.busy).then_some(Message::Groups(GroupMsg::Form(FormKind::Rename))),
                    ),
            );
            head = head.push(
                button(label("Remove channel").size(t::META))
                    .padding([t::S1, t::S2])
                    .style(t::rail_item(false, accent))
                    .on_press_maybe((!c.busy).then_some(Message::Groups(GroupMsg::Confirm(Some(
                        Confirm::RemoveChannel,
                    ))))),
            );
        }
        if !x.broken {
            let s = if x.members == 1 { "" } else { "s" };
            head = head.push(
                button(label(format!("{} member{s}", x.members)).size(t::META))
                    .padding([t::S1, t::S2])
                    .style(t::rail_item(false, accent))
                    .on_press(Message::Groups(GroupMsg::Members)),
            );
        }
    } else if let Some(p) = past {
        head = head.push(Space::new().width(Length::Fill));
        head = head.push(
            button(label("Delete history").size(t::META))
                .padding([t::S1, t::S2])
                .style(t::rail_item(false, accent))
                .on_press_maybe(
                    (!c.busy).then_some(Message::Groups(GroupMsg::Confirm(Some(Confirm::Forget)))),
                ),
        );
        let _ = p;
    }

    let mut top = column![container(head).padding([t::S2, t::S4])].spacing(0);
    let mut notes = Column::new().spacing(t::S1).padding([0.0, t::S4]);
    if let Some(p) = past {
        notes = notes.push(meta(format!(
            "{}. This history is kept on this device, read-only.",
            if p.voluntary {
                "You left this group"
            } else {
                "You were removed from this group"
            }
        )));
    } else if let Some(x) = g.place_group().or(group) {
        // A private channel's own group: its rule and state, not the workspace's.
        if x.broken {
            notes = notes.push(
                label(
                    "This device can't open this group's stored state, so nothing can be read \
                     or sent here.",
                )
                .size(t::META)
                .color(t::FAILED),
            );
        } else {
            notes = notes.push(meta(rule_line(x.history)));
        }
        if x.rule_changed {
            notes = notes.push(
                label(
                    "An admin changed this group's history rule. This device keeps applying the \
                     rule you joined with.",
                )
                .size(t::META)
                .color(t::QUEUED),
            );
        }
    }
    match c.confirm {
        Some(Confirm::Forget) => {
            let n = past.map_or(0, |p| p.messages);
            let s = if n == 1 { "" } else { "s" };
            notes = notes.push(confirm_box(
                format!(
                    "Delete {n} message{s} of \u{201c}{gname}\u{201d} from this device? This \
                     can't be undone. Other members' copies are not affected."
                ),
                "Delete history",
                Message::Groups(GroupMsg::Forget),
                c.busy,
                accent,
            ));
        }
        Some(Confirm::RemoveChannel) => {
            notes = notes.push(confirm_box(
                format!(
                    "Remove \u{201c}{}\u{201d} from the channel list? Members' devices keep the \
                     messages already sent in it.",
                    channel_name(g, &c.place)
                ),
                "Remove channel",
                Message::Groups(GroupMsg::RemoveChannel),
                c.busy,
                accent,
            ));
        }
        None => {}
    }
    top = top.push(notes);

    let mut list = Column::new().spacing(t::S2).padding([t::S3, t::S4]);
    if c.more {
        list = list.push(
            button(
                label(if c.older_loading {
                    "Loading…"
                } else {
                    "Older messages"
                })
                .size(t::META),
            )
            .padding([t::S1, t::S2])
            .style(t::rail_item(false, accent))
            .on_press_maybe((!c.older_loading).then_some(Message::Groups(GroupMsg::Older))),
        );
    }
    let all: Vec<&Msg> = c.older.iter().chain(&c.recent).collect();
    if all.is_empty() && c.sending.is_none() && !c.loading {
        list = list.push(meta("No messages yet."));
    }
    // A group the identity is in counts as followed for auto-fetch; a past one does not.
    let at = if past.is_some() {
        media::Place::Stranger
    } else {
        media::Place::Followed
    };
    let mut last: Option<&str> = None;
    for m in all {
        if m.from_me {
            let (state, color) = match m.delivery {
                Some(d) => dm::delivery(Some(d)),
                None => ("Waiting for the group to settle".into(), t::QUEUED),
            };
            list = list.push(dm::mine(&m.text, ago(m.created_at), state, color));
            if !m.media.is_empty() {
                list = list.push(
                    container(
                        Column::with_children(
                            m.media.iter().map(|a| media::card(md, a, at, accent)),
                        )
                        .spacing(t::S2),
                    )
                    .width(Length::Fill)
                    .align_x(iced::alignment::Horizontal::Right),
                );
            }
            last = None;
        } else {
            // Each run of one sender starts with who it is (identicon, name, fingerprint).
            let mut col = Column::new().spacing(2).max_width(t::COLUMN);
            if last != Some(m.sender.npub.as_str()) {
                col = col.push(
                    row![person(&m.sender, 20.0), meta(ago(m.created_at))]
                        .spacing(t::S2)
                        .align_y(Alignment::Center),
                );
            }
            if !m.text.is_empty() {
                col = col.push(user(
                    label(&m.text)
                        .size(t::BODY)
                        .line_height(t::LEADING)
                        .wrapping(iced::widget::text::Wrapping::WordOrGlyph),
                ));
            }
            for a in &m.media {
                col = col.push(media::card(md, a, at, accent));
            }
            list = list.push(col);
            last = Some(m.sender.npub.as_str());
        }
    }
    if let Some(d) = &c.sending {
        let state = match c.sending_images {
            0 => "Sending…".to_owned(),
            1 => "Encrypting and uploading 1 image over Tor…".to_owned(),
            n => format!("Encrypting and uploading {n} images over Tor…"),
        };
        list = list.push(dm::mine(&d.0, "now".into(), state, t::QUEUED));
    }

    let mut bottom = Column::new().spacing(t::S2).padding([t::S3, t::S4]);
    if let Some(e) = &c.error {
        bottom = bottom.push(label(e.clone()).size(t::META).color(t::FAILED));
    }
    if past.is_none() && can_send(g) {
        let ok = c.sending.is_none() && (!c.draft.0.trim().is_empty() || !c.picks.is_empty());
        let target = channel_name(g, &c.place);
        bottom = bottom.push(media::picks_view(
            &c.picks,
            MAX_GROUP_IMAGES,
            media::Words::Name,
            c.sending.is_some(),
            |m| Message::Groups(GroupMsg::Picks(m)),
            accent,
        ));
        bottom = bottom.push(
            row![
                text_input(&format!("Message {target} as {}", me.label), &c.draft.0)
                    .id(DRAFT_ID)
                    .on_input(|s| Message::Groups(GroupMsg::Draft(Draft(s))))
                    .on_submit_maybe(ok.then_some(Message::Groups(GroupMsg::Send)))
                    .padding(t::S2 + 2.0)
                    .size(t::BODY)
                    .style(t::input(accent)),
                button(label("Send"))
                    .padding([t::S2, t::S3])
                    .style(t::primary(accent))
                    .on_press_maybe(ok.then_some(Message::Groups(GroupMsg::Send))),
            ]
            .spacing(t::S2),
        );
    }

    column![
        top,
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

fn confirm_box<'a>(
    words: String,
    go: &'static str,
    on: Message,
    busy: bool,
    accent: Color,
) -> Element<'a, Message> {
    container(
        column![
            label(words).size(t::META).line_height(t::LEADING),
            row![
                button(label(go))
                    .padding([t::S1, t::S3])
                    .style(t::primary(t::FAILED))
                    .on_press_maybe((!busy).then_some(on)),
                button(label("Keep"))
                    .padding([t::S1, t::S3])
                    .style(t::rail_item(false, accent))
                    .on_press_maybe((!busy).then_some(Message::Groups(GroupMsg::Confirm(None)))),
            ]
            .spacing(t::S2),
        ]
        .spacing(t::S2),
    )
    .padding(t::S2)
    .style(t::raised)
    .into()
}

fn pane<'a>(
    title: String,
    body: Column<'a, Message>,
    accent: Color,
    busy: bool,
) -> Element<'a, Message> {
    let head = row![
        label(title).font(t::SANS_BOLD).size(t::BODY),
        Space::new().width(Length::Fill),
        button(label("Back").size(t::META))
            .padding([t::S1, t::S2])
            .style(t::rail_item(false, accent))
            .on_press_maybe((!busy).then_some(Message::Groups(GroupMsg::Close))),
    ]
    .align_y(Alignment::Center);
    scrollable(
        container(column![head, body.spacing(t::S3)].spacing(t::S3))
            .padding([t::S3, t::S4])
            .max_width(t::COLUMN),
    )
    .height(Length::Fill)
    .width(Length::Fill)
    .into()
}

fn new_view<'a>(n: &'a NewGroup, me: &'a Ident, accent: Color) -> Element<'a, Message> {
    let mut body = Column::new();
    body = body.push(
        column![
            label("Name").size(t::META),
            text_input("Group name", &n.name)
                .id(INPUT_ID)
                .on_input(|s| Message::Groups(GroupMsg::NewName(s)))
                .padding(t::S2)
                .size(t::BODY)
                .style(t::input(accent)),
            meta("Members see this name. It isn't sent to relays."),
        ]
        .spacing(t::S1),
    );
    let mut people = Column::new().spacing(t::S1);
    people = people.push(label("Members").size(t::META));
    people = people.push(
        row![
            text_input("npub or nprofile", &n.input)
                .on_input(|s| Message::Groups(GroupMsg::Input(s)))
                .on_submit(Message::Groups(GroupMsg::AddMember))
                .padding(t::S2)
                .size(t::BODY)
                .style(t::input(accent)),
            button(label("Add"))
                .padding([t::S2, t::S3])
                .style(t::rail_item(false, accent))
                .on_press_maybe((!n.busy).then_some(Message::Groups(GroupMsg::AddMember))),
        ]
        .spacing(t::S1),
    );
    for (i, m) in n.members.iter().enumerate() {
        people = people.push(
            row![
                identicon(m, 20.0, None),
                label(short(m)).font(t::MONO).size(t::META),
                Space::new().width(Length::Fill),
                button(label("Remove").size(t::META))
                    .padding([t::S1, t::S2])
                    .style(t::rail_item(false, accent))
                    .on_press_maybe((!n.busy).then_some(Message::Groups(GroupMsg::DropMember(i)))),
            ]
            .spacing(t::S2)
            .align_y(Alignment::Center),
        );
    }
    people = people.push(meta(format!(
        "Up to {MAX_MEMBERS} now; more can be invited later. Each gets an invitation and decides \
         whether to join."
    )));
    body = body.push(people);

    let mut rules = Column::new().spacing(t::S2);
    rules = rules.push(label("History").size(t::META));
    rules = rules.push(meta(
        "What happens to the group's messages on a member's device when they leave or are \
         removed. Choose one; it can't be changed later.",
    ));
    for (rule, title) in [
        (HistoryRule::Delete, "Delete them from that member's device"),
        (HistoryRule::Keep, "Members keep their history"),
    ] {
        rules = rules.push(
            column![
                radio(title, rule, n.rule, |r| Message::Groups(GroupMsg::Rule(r)))
                    .size(16)
                    .text_size(t::BODY),
                container(meta(rule_limits(rule))).padding([0.0, t::S4]),
            ]
            .spacing(2),
        );
    }
    body = body.push(rules);
    if let Some(e) = &n.error {
        body = body.push(label(e.clone()).size(t::META).color(t::FAILED));
    }
    let mut go = row![
        button(label(if n.busy {
            "Creating…"
        } else {
            "Create group"
        }))
        .padding([t::S2, t::S3])
        .style(t::primary(accent))
        .on_press_maybe(created_ok(n).then_some(Message::Groups(GroupMsg::Create))),
    ]
    .spacing(t::S2)
    .align_y(Alignment::Center);
    if n.busy {
        go = go.push(meta("Fetching the members' key packages over Tor…"));
    } else if n.rule.is_none() {
        go = go.push(meta("Choose a history rule first."));
    }
    body = body.push(go);
    pane(format!("New group as {}", me.label), body, accent, n.busy)
}

fn review_view<'a>(r: &'a Review, me: &'a Ident, accent: Color) -> Element<'a, Message> {
    let mut body = Column::new();
    body = body.push(column![meta("From"), person(&r.inviter, 24.0)].spacing(t::S1));
    if r.loading {
        body = body.push(meta("Opening the invitation on this device…"));
    }
    if let Some(gr) = &r.group {
        let s = if gr.members == 1 { "" } else { "s" };
        body = body.push(
            row![
                mark(&gr.id, 28.0),
                column![
                    name(label(display(gr.name.as_deref())).font(t::SANS_BOLD)),
                    meta(format!("{} member{s}", gr.members)),
                ]
                .spacing(2),
            ]
            .spacing(t::S2)
            .align_y(Alignment::Center),
        );
        body = body.push(
            column![
                label(if gr.rule_set {
                    rule_line(gr.history)
                } else {
                    "This group has no history rule. Members keep its messages after they leave \
                     or are removed."
                })
                .size(t::BODY)
                .line_height(t::LEADING),
                meta(rule_limits(gr.history)),
                meta(if gr.rule_set {
                    "This is the rule in the group now. Once you join, this device applies it \
                     for as long as you're in the group, even if an admin changes it."
                } else {
                    "It was made by another app, or before ungov had history rules."
                }),
            ]
            .spacing(t::S1),
        );
        body = body.push(meta(format!(
            "Joining follows the group's relays as {}. Until you join, nothing is sent.",
            me.label
        )));
        let join = match gr.history {
            HistoryRule::Delete => format!(
                "Join as {}: my copy is deleted if I leave or am removed",
                me.label
            ),
            HistoryRule::Keep => format!("Join as {}", me.label),
        };
        body = body.push(
            row![
                button(label(if r.busy {
                    "Joining…".to_owned()
                } else {
                    join
                }))
                .padding([t::S2, t::S3])
                .style(t::primary(accent))
                .on_press_maybe((!r.busy).then_some(Message::Groups(GroupMsg::Join))),
                button(label("Decline"))
                    .padding([t::S2, t::S3])
                    .style(t::rail_item(false, accent))
                    .on_press_maybe((!r.busy).then_some(Message::Groups(GroupMsg::Decline))),
            ]
            .spacing(t::S2),
        );
        body = body.push(meta("Declining tells nobody."));
    } else if !r.loading {
        body = body.push(
            button(label("Decline"))
                .padding([t::S2, t::S3])
                .style(t::rail_item(false, accent))
                .on_press_maybe((!r.busy).then_some(Message::Groups(GroupMsg::Decline))),
        );
    }
    if let Some(e) = &r.error {
        body = body.push(label(e.clone()).size(t::META).color(t::FAILED));
    }
    pane("Invitation".to_owned(), body, accent, r.busy || r.loading)
}

/// Asks before a group image change every member gets.
fn confirm_media<'a>(
    words: String,
    go: &'static str,
    then: Message,
    busy: bool,
    accent: Color,
) -> Element<'a, Message> {
    container(
        column![
            label(words).size(t::META).line_height(t::LEADING),
            row![
                button(label(go))
                    .padding([t::S1, t::S3])
                    .style(t::primary(t::FAILED))
                    .on_press_maybe((!busy).then_some(then)),
                button(label("Keep"))
                    .padding([t::S1, t::S3])
                    .style(t::rail_item(false, accent))
                    .on_press_maybe((!busy).then_some(Message::Groups(GroupMsg::MediaAsk(None)))),
            ]
            .spacing(t::S2),
        ]
        .spacing(t::S2),
    )
    .padding(t::S2)
    .style(t::raised)
    .into()
}

/// Admins: where the group's encrypted images go, and its avatar.
fn group_media<'a>(x: &'a Group, p: &'a MembersPane, accent: Color) -> Element<'a, Message> {
    let busy = p.media_busy;
    let mut col = column![
        label("Images").size(t::META),
        meta(
            "Members' images are encrypted, then stored on these onion servers. Servers see \
             only encrypted data."
        ),
    ]
    .spacing(t::S1);
    if x.media_servers.is_empty() {
        col = col.push(meta("No image server: members can't send images yet."));
    }
    for url in &x.media_servers {
        let shown = text::line(url, SERVER_CHARS);
        let asking = p.media_confirm == Some(MediaConfirm::Server(text::Hidden(url.clone())));
        col = col.push(
            row![
                label(shown.clone())
                    .font(t::MONO)
                    .size(t::META)
                    .wrapping(iced::widget::text::Wrapping::Glyph)
                    .width(Length::Fill),
                button(label("Remove").size(t::META))
                    .padding([2.0, t::S2])
                    .style(t::rail_item(false, accent))
                    .on_press_maybe((!busy && !asking).then(|| {
                        Message::Groups(GroupMsg::MediaAsk(Some(MediaConfirm::Server(
                            text::Hidden(url.clone()),
                        ))))
                    })),
            ]
            .spacing(t::S2)
            .align_y(Alignment::Center),
        );
        if asking {
            let rest: Vec<String> = x
                .media_servers
                .iter()
                .filter(|u| *u != url)
                .cloned()
                .collect();
            let then = if rest.is_empty() {
                "It is the last one: nobody in the group can send images until an admin adds \
                 another."
            } else {
                "New images go to the other servers; images sent before stay where they are."
            };
            col = col.push(confirm_media(
                format!("Remove {shown} for every member? {then}"),
                "Remove server",
                Message::Groups(GroupMsg::SetServers(rest)),
                busy,
                accent,
            ));
        }
    }
    let new = p.server_input.trim().to_owned();
    let add = (!busy && !new.is_empty()).then(|| {
        let mut all = x.media_servers.clone();
        all.push(new.clone());
        Message::Groups(GroupMsg::SetServers(all))
    });
    col = col.push(
        row![
            text_input("http://….onion", &p.server_input)
                .on_input(|s| Message::Groups(GroupMsg::ServerInput(text::Hidden(s))))
                .on_submit_maybe(add.clone())
                .padding(t::S1)
                .size(t::META)
                .font(t::MONO)
                .style(t::input(accent)),
            button(label("Add server").size(t::META))
                .padding([2.0, t::S2])
                .style(t::rail_item(false, accent))
                .on_press_maybe(add),
        ]
        .spacing(t::S2)
        .align_y(Alignment::Center),
    );
    col = col.push(label("Group picture").size(t::META));
    if x.avatar.is_some() && p.avatar.is_empty() {
        if p.media_confirm == Some(MediaConfirm::Avatar) {
            col = col.push(confirm_media(
                "Remove the group picture for every member?".into(),
                "Remove group picture",
                Message::Groups(GroupMsg::SetAvatar(false)),
                busy,
                accent,
            ));
        } else {
            col = col.push(
                button(label("Remove group picture").size(t::META))
                    .padding([2.0, t::S2])
                    .style(t::rail_item(false, accent))
                    .on_press_maybe((!busy).then_some(Message::Groups(GroupMsg::MediaAsk(Some(
                        MediaConfirm::Avatar,
                    ))))),
            );
        }
    }
    col = col.push(media::picks_view(
        &p.avatar,
        1,
        media::Words::None,
        busy,
        |m| Message::Groups(GroupMsg::AvatarPicks(m)),
        accent,
    ));
    if !p.avatar.is_empty() {
        col = col.push(
            button(label(if busy {
                "Uploading…"
            } else {
                "Set group picture"
            }))
            .padding([t::S1, t::S3])
            .style(t::primary(accent))
            .on_press_maybe((!busy).then_some(Message::Groups(GroupMsg::SetAvatar(true)))),
        );
    }
    if let Some((note, ok)) = &p.media_note {
        col = col.push(label(note.as_str()).size(t::META).color(if *ok {
            t::SENT
        } else {
            t::FAILED
        }));
    }
    col.into()
}

fn members_view<'a>(
    g: &'a Groups,
    p: &'a MembersPane,
    me: &'a Ident,
    accent: Color,
) -> Element<'a, Message> {
    let group = g.group(&p.group);
    let gname = group.map_or("Unnamed group", |x| display(x.name.as_deref()));
    let history = group.map_or(HistoryRule::Keep, |x| x.history);
    let admin = group.is_some_and(|x| x.admin);
    let mut body = Column::new();
    if p.loading && p.list.is_empty() {
        body = body.push(meta("Loading…"));
    }
    let mut list = Column::new().spacing(t::S1);
    for (w, is_admin) in &p.list {
        let mine = w.npub == me.npub;
        let mut r = row![person(w, 20.0)]
            .spacing(t::S2)
            .align_y(Alignment::Center);
        if *is_admin {
            r = r.push(meta("admin"));
        }
        if mine {
            r = r.push(meta("you"));
        }
        r = r.push(Space::new().width(Length::Fill));
        if admin && !mine {
            r = r.push(
                button(label("Remove").size(t::META))
                    .padding([t::S1, t::S2])
                    .style(t::rail_item(false, accent))
                    .on_press_maybe(
                        (!p.busy)
                            .then(|| Message::Groups(GroupMsg::Ask(Some(Some(w.npub.clone()))))),
                    ),
            );
        }
        list = list.push(r);
        if p.confirm.as_ref() == Some(&Some(w.npub.clone())) {
            let who = w.name.as_deref().unwrap_or("This member");
            let then = match history {
                HistoryRule::Delete => {
                    "Under this group's rule their app then deletes the \
                     group's messages it holds."
                }
                HistoryRule::Keep => "Under this group's rule they keep the history they have.",
            };
            list = list.push(
                container(
                    column![
                        label(format!(
                            "\u{201c}{who}\u{201d} stops receiving new messages. {then}"
                        ))
                        .size(t::META)
                        .line_height(t::LEADING),
                        row![
                            button(label("Remove member"))
                                .padding([t::S1, t::S3])
                                .style(t::primary(t::FAILED))
                                .on_press_maybe(
                                    (!p.busy)
                                        .then(|| Message::Groups(GroupMsg::Remove(w.npub.clone()))),
                                ),
                            button(label("Keep"))
                                .padding([t::S1, t::S3])
                                .style(t::rail_item(false, accent))
                                .on_press_maybe(
                                    (!p.busy).then_some(Message::Groups(GroupMsg::Ask(None))),
                                ),
                        ]
                        .spacing(t::S2),
                    ]
                    .spacing(t::S2),
                )
                .padding(t::S2)
                .style(t::raised),
            );
        }
    }
    body = body.push(list);

    if admin {
        body = body.push(
            column![
                label("Invite").size(t::META),
                row![
                    text_input("npub or nprofile", &p.input)
                        .id(INPUT_ID)
                        .on_input(|s| Message::Groups(GroupMsg::Input(s)))
                        .on_submit(Message::Groups(GroupMsg::Invite))
                        .padding(t::S2)
                        .size(t::BODY)
                        .style(t::input(accent)),
                    button(label(if p.busy { "Working…" } else { "Invite" }))
                        .padding([t::S2, t::S3])
                        .style(t::primary(accent))
                        .on_press_maybe(
                            (!p.busy && contact(&p.input).is_some())
                                .then_some(Message::Groups(GroupMsg::Invite)),
                        ),
                ]
                .spacing(t::S1),
                meta(format!(
                    "They get an invitation that shows this group's history rule before they \
                     join. Invited as {}.",
                    me.label
                )),
            ]
            .spacing(t::S1),
        );
    }

    if admin && let Some(x) = group {
        body = body.push(group_media(x, p, accent));
    }

    let admins = p.list.iter().filter(|(_, a)| *a).count();
    let sole_admin = admin && admins <= 1 && p.list.len() > 1;
    if p.left {
        body = body.push(meta(
            "You asked to leave. Another member applies it; until then the group stays here.",
        ));
    } else if sole_admin {
        body = body.push(meta(
            "You're this group's only admin, so you can't leave it yet: groups can't be left \
             without an admin.",
        ));
    } else if p.confirm == Some(None) {
        let then = match history {
            HistoryRule::Delete => "Under its rule, this device then deletes the group's messages.",
            HistoryRule::Keep => "Under its rule, you keep its history under Past groups.",
        };
        body = body.push(confirm_box_members(
            format!("Leave \u{201c}{gname}\u{201d}? You stop receiving its messages. {then}"),
            p.busy,
            accent,
        ));
    } else if !p.list.is_empty() {
        body = body.push(
            button(label("Leave group"))
                .padding([t::S2, t::S3])
                .style(t::rail_item(false, accent))
                .on_press_maybe((!p.busy).then_some(Message::Groups(GroupMsg::Ask(Some(None))))),
        );
    }
    if let Some(e) = &p.error {
        body = body.push(label(e.clone()).size(t::META).color(t::FAILED));
    }
    pane(
        format!("Members of \u{201c}{gname}\u{201d}"),
        body,
        accent,
        p.busy,
    )
}

fn confirm_box_members<'a>(words: String, busy: bool, accent: Color) -> Element<'a, Message> {
    container(
        column![
            label(words).size(t::META).line_height(t::LEADING),
            row![
                button(label("Leave"))
                    .padding([t::S1, t::S3])
                    .style(t::primary(t::FAILED))
                    .on_press_maybe((!busy).then_some(Message::Groups(GroupMsg::Leave))),
                button(label("Stay"))
                    .padding([t::S1, t::S3])
                    .style(t::rail_item(false, accent))
                    .on_press_maybe((!busy).then_some(Message::Groups(GroupMsg::Ask(None)))),
            ]
            .spacing(t::S2),
        ]
        .spacing(t::S2),
    )
    .padding(t::S2)
    .style(t::raised)
    .into()
}

fn form_view<'a>(f: &'a ChannelForm, accent: Color) -> Element<'a, Message> {
    let (title, go) = match f.kind {
        FormKind::Add => ("Add a channel", "Add channel"),
        FormKind::Rename => ("Rename the channel", "Rename"),
        FormKind::Private => ("Private channel", "Create private channel"),
    };
    let mut body = Column::new();
    body = body.push(
        text_input("Channel name", &f.name)
            .id(INPUT_ID)
            .on_input(|s| Message::Groups(GroupMsg::FormName(s)))
            .on_submit(Message::Groups(GroupMsg::FormGo))
            .padding(t::S2)
            .size(t::BODY)
            .style(t::input(accent)),
    );
    match f.kind {
        FormKind::Private => {
            body = body.push(meta(
                "A separate group of you and the members you tick. Everyone in the workspace sees \
                 its name and that it is private, not its messages or members.",
            ));
            if f.members.is_empty() {
                body = body.push(meta("Loading the workspace's members…"));
            }
            let mut list = Column::new().spacing(t::S1);
            for w in &f.members {
                let on = f.picked.contains(&w.npub);
                let npub = w.npub.clone();
                list = list.push(
                    row![
                        checkbox(on)
                            .size(16)
                            .style(t::check(accent))
                            .on_toggle_maybe((!f.busy).then_some(move |v| {
                                Message::Groups(GroupMsg::FormPick(npub.clone(), v))
                            })),
                        person(w, 20.0),
                    ]
                    .spacing(t::S2)
                    .align_y(Alignment::Center),
                );
            }
            body = body.push(list);
        }
        FormKind::Add | FormKind::Rename => {
            body = body.push(meta(
                "Every member of the workspace sees the channel and its name.",
            ));
        }
    }
    if let Some(e) = &f.error {
        body = body.push(label(e.clone()).size(t::META).color(t::FAILED));
    }
    let mut row_ = row![
        button(label(if f.busy { "Working…" } else { go }))
            .padding([t::S2, t::S3])
            .style(t::primary(accent))
            .on_press_maybe(
                (!f.busy && name_ok(&f.name)).then_some(Message::Groups(GroupMsg::FormGo)),
            ),
    ]
    .spacing(t::S2)
    .align_y(Alignment::Center);
    if f.busy && f.kind == FormKind::Private {
        row_ = row_.push(meta("Fetching the members' key packages over Tor…"));
    }
    body = body.push(row_);
    pane(title.to_owned(), body, accent, f.busy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use ungov_ipc::{Author, GroupInfo, GroupMessageInfo, IdentityInfo, InviteInfo, PastGroupInfo};

    fn app() -> (App, tempfile::TempDir, std::os::unix::net::UnixListener) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let conn = crate::Conn::new(ungov_ipc::Client::connect(&path).unwrap());
        let mut app = App {
            socket: PathBuf::new(),
            conn: Some(conn),
            status: None,
            screen: Screen::Connecting,
            epoch: 0,
            link: 0,
            wiping: false,
            watching: None,
        };
        let info = |id: i64| IdentityInfo {
            id,
            label: Some(format!("i{id}")),
            npub: format!("npub1me{id}"),
            fingerprint: "abcd ef01".into(),
        };
        let _ = app.update(Message::Identities(0, Ok(vec![info(1), info(2)])));
        (app, dir, listener)
    }

    fn g(app: &mut App) -> &mut Groups {
        match &mut app.screen {
            Screen::Home(h) => &mut h.groups,
            _ => panic!("not on Home"),
        }
    }

    fn author(npub: &str, name: &str) -> Author {
        Author {
            npub: npub.into(),
            name: Some(name.into()),
            fingerprint: "1234 5678".into(),
            picture: None,
        }
    }

    fn info(id: &str, name: &str) -> GroupInfo {
        GroupInfo {
            id: id.into(),
            name: name.into(),
            epoch: 1,
            members: 2,
            admin: true,
            history: HistoryRule::Delete,
            rule_changed: false,
            broken: false,
            channel_of: None,
            media_servers: Vec::new(),
            avatar: None,
        }
    }

    fn lists(groups: Vec<GroupInfo>, past: Vec<PastGroupInfo>) -> GroupMsg {
        GroupMsg::Loaded(
            1,
            Ok((
                GroupList { groups },
                Invites {
                    invites: vec![InviteInfo {
                        id: "i1".into(),
                        inviter: author("npub1x", "Al\u{202e}ice"),
                        received_at: 5,
                        reviewed: false,
                    }],
                    held: 0,
                },
                PastGroups { groups: past },
            )),
        )
    }

    fn message(id: &str, text: &str, mine: bool) -> GroupMessageInfo {
        GroupMessageInfo {
            id: id.into(),
            sender: author(if mine { "npub1me1" } else { "npub1b" }, "b"),
            from_me: mine,
            created_at: 1,
            text: text.into(),
            delivery: None,
            media: Vec::new(),
        }
    }

    #[test]
    fn outside_names_are_sanitised_and_private_channels_stay_under_their_workspace() {
        let (mut app, _d, _l) = app();
        let mut board = info("bb", "board");
        board.channel_of = Some("aa".into());
        let _ = app.update(Message::Groups(lists(
            vec![info("aa", "Te\u{202e}am\nX"), board],
            vec![],
        )));
        let g = g(&mut app);
        assert_eq!(g.list[0].name.as_deref(), Some("Team X"));
        assert_eq!(g.invites[0].inviter.name.as_deref(), Some("Alice"));
        assert_eq!(g.list[1].channel_of.as_deref(), Some("aa"));
        assert!(g.notice.is_none(), "the first list ends nothing");
    }

    #[test]
    fn answers_for_another_identity_are_dropped() {
        let (mut app, _d, _l) = app();
        let _ = app.update(Message::Groups(GroupMsg::Loaded(
            2,
            Ok((
                GroupList {
                    groups: vec![info("aa", "theirs")],
                },
                Invites {
                    invites: vec![],
                    held: 0,
                },
                PastGroups { groups: vec![] },
            )),
        )));
        assert!(g(&mut app).list.is_empty());
    }

    #[test]
    fn an_ended_group_says_what_its_rule_did() {
        let (mut app, _d, _l) = app();
        let _ = app.update(Message::Groups(lists(
            vec![info("aa", "secret"), info("cc", "record")],
            vec![],
        )));
        let _ = app.update(Message::Groups(GroupMsg::Pick(Place::Channel {
            group: "cc".into(),
            channel: None,
        })));
        // "secret" (delete) is gone; "record" (keep) moved to past groups, the chat with it.
        let past = PastGroupInfo {
            id: "cc".into(),
            name: "record".into(),
            voluntary: false,
            ended_at: 9,
            messages: 3,
        };
        let _ = app.update(Message::Groups(lists(
            vec![info("aa", "secret")],
            vec![past],
        )));
        let g1 = g(&mut app);
        assert!(
            g1.notice
                .as_deref()
                .unwrap()
                .contains("kept under Past groups")
        );
        assert_eq!(
            g1.chat.as_ref().map(|c| c.place.clone()),
            Some(Place::Past("cc".into()))
        );
        assert!(!can_send(g1), "a past group is read-only");
        let _ = app.update(Message::Groups(lists(vec![], vec![])));
        assert!(
            g(&mut app)
                .notice
                .as_deref()
                .unwrap()
                .contains("under its rule its messages were deleted here")
        );
    }

    #[test]
    fn a_new_group_needs_a_name_and_a_chosen_rule() {
        let (mut app, _d, _l) = app();
        let _ = app.update(Message::Groups(GroupMsg::New));
        let _ = app.update(Message::Groups(GroupMsg::NewName("team".into())));
        let _ = app.update(Message::Groups(GroupMsg::Create));
        let Pane::New(n) = &g(&mut app).pane else {
            panic!("no form")
        };
        assert!(!n.busy && n.rule.is_none(), "no rule, no create");
        let _ = app.update(Message::Groups(GroupMsg::Input("deadbeef".into())));
        let _ = app.update(Message::Groups(GroupMsg::AddMember));
        let _ = app.update(Message::Groups(GroupMsg::Input("npub1me1".into())));
        let _ = app.update(Message::Groups(GroupMsg::AddMember));
        let _ = app.update(Message::Groups(GroupMsg::Input(" npub1b ".into())));
        let _ = app.update(Message::Groups(GroupMsg::AddMember));
        let Pane::New(n) = &g(&mut app).pane else {
            panic!("no form")
        };
        assert_eq!(n.members, ["npub1b"], "only someone else's public key");
        let _ = app.update(Message::Groups(GroupMsg::NewName("  ".into())));
        let _ = app.update(Message::Groups(GroupMsg::Rule(HistoryRule::Keep)));
        let _ = app.update(Message::Groups(GroupMsg::Create));
        let Pane::New(n) = &g(&mut app).pane else {
            panic!("no form")
        };
        assert!(!n.busy, "a blank name is refused");
        let _ = app.update(Message::Groups(GroupMsg::NewName("team".into())));
        let _ = app.update(Message::Groups(GroupMsg::Create));
        assert!(g(&mut app).busy());
        // Busy: switching identity waits.
        let _ = app.update(Message::Select(1));
        match &app.screen {
            Screen::Home(h) => assert_eq!(h.active, 0),
            _ => panic!(),
        }
    }

    #[test]
    fn older_pages_skip_what_is_shown_and_a_failed_send_comes_back() {
        let (mut app, _d, _l) = app();
        let _ = app.update(Message::Groups(lists(vec![info("aa", "t")], vec![])));
        let place = Place::Channel {
            group: "aa".into(),
            channel: None,
        };
        let _ = app.update(Message::Groups(GroupMsg::Pick(place.clone())));
        let page = |ids: &[&str], more: bool| GroupMessages {
            messages: ids.iter().map(|i| message(i, i, false)).collect(),
            more,
            cursor: more.then(|| "c".to_owned()),
        };
        let _ = app.update(Message::Groups(GroupMsg::Page(
            1,
            place.clone(),
            Ok(page(&["3", "4"], true)),
        )));
        let _ = app.update(Message::Groups(GroupMsg::Older));
        let _ = app.update(Message::Groups(GroupMsg::OlderPage(
            1,
            place.clone(),
            Ok(page(&["1", "2", "3"], false)),
        )));
        let chat = g(&mut app).chat.as_ref().unwrap();
        let ids: Vec<_> = chat
            .older
            .iter()
            .chain(&chat.recent)
            .map(|m| m.id.as_str())
            .collect();
        assert_eq!(ids, ["1", "2", "3", "4"]);
        assert!(!chat.more);

        let _ = app.update(Message::Groups(GroupMsg::Draft(Draft("hello".into()))));
        let _ = app.update(Message::Groups(GroupMsg::Send));
        assert!(g(&mut app).busy());
        let _ = app.update(Message::Groups(GroupMsg::Draft(Draft("more".into()))));
        let _ = app.update(Message::Groups(GroupMsg::Sent(
            1,
            place,
            Draft("hello".into()),
            Err(Fail::Other("refused".into())),
        )));
        let chat = g(&mut app).chat.as_ref().unwrap();
        assert_eq!(chat.draft.0, "hello more");
        assert_eq!(chat.error.as_deref(), Some("refused"));
    }

    #[test]
    fn removing_and_leaving_need_a_confirmation() {
        let (mut app, _d, _l) = app();
        let _ = app.update(Message::Groups(lists(vec![info("aa", "t")], vec![])));
        let _ = app.update(Message::Groups(GroupMsg::Pick(Place::Channel {
            group: "aa".into(),
            channel: None,
        })));
        let _ = app.update(Message::Groups(GroupMsg::Members));
        let _ = app.update(Message::Groups(GroupMsg::Remove("npub1b".into())));
        let _ = app.update(Message::Groups(GroupMsg::Leave));
        assert!(!g(&mut app).busy(), "nothing sent without asking first");
        let _ = app.update(Message::Groups(GroupMsg::Ask(Some(Some("npub1b".into())))));
        let _ = app.update(Message::Groups(GroupMsg::Remove("npub1b".into())));
        assert!(g(&mut app).busy());
        // Pressed twice: the second press finds it busy.
        let _ = app.update(Message::Groups(GroupMsg::Remove("npub1b".into())));
        let _ = app.update(Message::Groups(GroupMsg::MemberDone(1, false, Ok(()))));
        assert!(!g(&mut app).busy());

        // Deleting a past group's history asks first too.
        let past = PastGroupInfo {
            id: "aa".into(),
            name: "t".into(),
            voluntary: true,
            ended_at: 1,
            messages: 1,
        };
        let _ = app.update(Message::Groups(lists(vec![], vec![past])));
        let _ = app.update(Message::Groups(GroupMsg::Forget));
        assert!(!g(&mut app).busy());
        let _ = app.update(Message::Groups(GroupMsg::Confirm(Some(Confirm::Forget))));
        let _ = app.update(Message::Groups(GroupMsg::Forget));
        assert!(g(&mut app).busy());
    }
}

#[cfg(test)]
mod review_fixes {
    use super::*;

    fn m(id: &str) -> ungov_ipc::GroupMessageInfo {
        ungov_ipc::GroupMessageInfo {
            id: id.into(),
            sender: ungov_ipc::Author {
                npub: "npub1b".into(),
                name: None,
                fingerprint: "f".into(),
                picture: None,
            },
            from_me: false,
            created_at: 1,
            text: id.into(),
            delivery: None,
            media: Vec::new(),
        }
    }

    /// Invariant review (task 6): with an older page loaded, new messages pushing the newest
    /// page along must not drop the ones in between.
    #[test]
    fn a_refresh_keeps_what_fell_out_of_the_newest_page() {
        let mut chat = new_chat(Place::Past("aa".into()));
        let page = |ids: &[&str], more| GroupMessages {
            messages: ids.iter().map(|i| m(i)).collect(),
            more,
            cursor: more.then(|| "c".into()),
        };
        refresh(&mut chat, page(&["3", "4"], true));
        prepend(&mut chat, page(&["1", "2"], false));
        refresh(&mut chat, page(&["5", "6"], true));
        let ids: Vec<_> = chat
            .older
            .iter()
            .chain(&chat.recent)
            .map(|m| m.id.as_str())
            .collect();
        assert_eq!(ids, ["1", "2", "3", "4", "5", "6"]);
    }
}
