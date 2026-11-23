//! Home tab: the feed, writing notes and replies, likes, deletion, threads and profiles
//! (guide 11.1, 12.2). Outside text is sanitised once, when it arrives.

use std::collections::HashSet;

use iced::keyboard::{Key, key::Named};
use iced::widget::{
    Column, Space, button, column, container, row, rule, scrollable, text as label, text_editor,
    text_input,
};
use iced::{Alignment, Color, Element, Length, Task};
use ungov_ipc::{
    Author, Contact, Delivery, EventRef, FeedPage, IdentityRef, KeyRef, NotePublish, Page,
    ProfileInfo, Published, ReactionSet, ThreadView,
};

use crate::theme as t;
use crate::{
    App, Fail, Home, Ident, Message, NAME_CHARS, NOTE_CHARS, NOTE_LINES, Screen, VaultState, ago,
    alone, call, dm, identicon, line_rule, name, text, user,
};

pub const FIND_ID: &str = "find";
/// The daemon's limit on a note, in bytes (`social::MAX_NOTE`).
pub const MAX_NOTE: usize = 16 * 1024;
/// An nprofile with a handful of onion relay hints fits easily.
pub const FIND_CHARS: usize = 1000;
const FEED_LIMIT: u32 = 50;
/// Deeper replies are drawn at this depth.
const MAX_DEPTH: usize = 6;

#[derive(Default)]
pub struct Feed {
    pub notes: Notes,
    pub loading: bool,
    pub compose: Compose,
    /// Notes with a like or deletion on its way.
    pub busy: HashSet<String>,
    /// The note whose deletion waits for confirmation.
    pub confirm: Option<String>,
    pub find: String,
    pub error: Option<String>,
    pub view: View,
}

#[derive(Default)]
pub enum Notes {
    #[default]
    Loading,
    Loaded(Vec<NoteView>),
    Failed(String),
}

#[derive(Default)]
pub enum View {
    #[default]
    Feed,
    Thread(Thread),
    Profile(Profile),
}

#[derive(Default)]
pub struct Compose {
    pub content: text_editor::Content,
    pub posting: bool,
    pub error: Option<String>,
}

pub struct Thread {
    pub id: String,
    /// Depth and note, root first.
    pub notes: Vec<(usize, NoteView)>,
    pub more: bool,
    pub loading: bool,
    pub error: Option<String>,
    /// The note the reply box answers.
    pub reply_to: String,
    pub reply: Compose,
}

pub struct Profile {
    /// What was opened: an npub or nprofile (its hints help `follow.add`).
    pub contact: String,
    pub who: Option<crate::dm::Who>,
    pub about: Option<String>,
    pub followed: bool,
    pub muted: bool,
    /// One of the vault's own identities: no follow or mute buttons.
    pub mine: bool,
    pub loading: bool,
    pub busy: bool,
    pub error: Option<String>,
}

/// A note, sanitised.
#[derive(Clone)]
pub struct NoteView {
    pub id: String,
    pub name: Option<String>,
    pub fingerprint: String,
    pub npub: String,
    pub created_at: u64,
    pub content: String,
    pub reply_to: Option<String>,
    pub likes_followed: u32,
    pub likes_total: u32,
    pub replies_followed: u32,
    pub replies_total: u32,
    pub liked_by_me: bool,
    pub delivery: Option<Delivery>,
    /// Written by the active identity.
    pub mine: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// The compose box above the feed.
    Note,
    /// The reply box of the open thread.
    Reply,
}

/// An editor action. `Debug` never shows it: a paste carries the user's text (R-10).
#[derive(Clone)]
pub struct EditAction(pub text_editor::Action);

impl std::fmt::Debug for EditAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EditAction(..)")
    }
}

#[derive(Debug, Clone)]
pub enum FeedMsg {
    Loaded(i64, Result<Page, Fail>),
    Edit(Target, EditAction),
    Post(Target),
    Posted(i64, Target, Result<Published, Fail>),
    Like(String, bool),
    Liked(i64, String, bool, Result<Published, Fail>),
    AskDelete(Option<String>),
    Delete(String),
    Deleted(i64, String, Result<Published, Fail>),
    /// Open a note's thread; `true`: to reply to that note.
    OpenThread(String, bool),
    ThreadLoaded(i64, String, Result<ThreadView, Fail>),
    ReplyTo(String),
    OpenProfile(String),
    ProfileLoaded(i64, String, Result<(ProfileInfo, bool, bool), Fail>),
    Follow(bool),
    Mute(bool),
    ProfileSaved(i64, String, Result<(), Fail>),
    FindInput(String),
    Back,
}

impl Feed {
    /// A note or reply is with the daemon. Until it returns, its box, its thread and the
    /// identity stay put, so the result lands where it was written (as for DMs).
    pub fn posting(&self) -> bool {
        self.compose.posting || matches!(&self.view, View::Thread(th) if th.reply.posting)
    }
}

fn msg(m: FeedMsg) -> Message {
    Message::Feed(m)
}

pub fn note_view(n: ungov_ipc::Note, me: &str) -> NoteView {
    let mut content = text::block(&n.content, NOTE_CHARS, NOTE_LINES);
    if n.truncated && !content.ends_with('…') {
        content.push('…');
    }
    NoteView {
        mine: n.author.npub == me,
        id: n.id,
        name: n
            .author
            .name
            .map(|s| text::line(&s, NAME_CHARS))
            .filter(|s| !s.is_empty()),
        fingerprint: text::line(&n.author.fingerprint, 16),
        npub: n.author.npub,
        created_at: n.created_at,
        content,
        reply_to: n.reply_to,
        likes_followed: n.likes_followed,
        likes_total: n.likes_total_unverified,
        replies_followed: n.replies_followed,
        replies_total: n.replies_total_unverified,
        liked_by_me: n.liked_by_me,
        delivery: n.delivery,
    }
}

/// Guide 11.1: the count from people you follow first; the total second, labelled.
pub fn counts(one: &str, many: &str, followed: u32, total: u32) -> Option<String> {
    if followed == 0 && total == 0 {
        return None;
    }
    let what = if followed == 1 { one } else { many };
    Some(if total > followed {
        format!("{followed} {what} from people you follow, {total} in all (unverified)")
    } else {
        format!("{followed} {what} from people you follow")
    })
}

/// Depth of each note under the root, following `reply_to` within the thread (capped).
pub fn depths(root: &str, notes: Vec<NoteView>) -> Vec<(usize, NoteView)> {
    let parent: std::collections::HashMap<String, Option<String>> = notes
        .iter()
        .map(|n| (n.id.clone(), n.reply_to.clone()))
        .collect();
    let depth = |id: &str| {
        let mut d = 0;
        let mut at = id.to_owned();
        while at != root && d < MAX_DEPTH {
            match parent.get(&at).cloned().flatten() {
                Some(p) if parent.contains_key(&p) => {
                    d += 1;
                    at = p;
                }
                _ => break,
            }
        }
        d.min(MAX_DEPTH)
    };
    let mut out: Vec<(usize, NoteView)> = notes
        .into_iter()
        .map(|n| (if n.id == root { 0 } else { depth(&n.id).max(1) }, n))
        .collect();
    // Root first; the daemon's order otherwise.
    out.sort_by_key(|(d, _)| usize::from(*d != 0));
    out
}

/// Only public-key forms: a hex string could be a secret key pasted by mistake.
pub fn contact(input: &str) -> Option<String> {
    dm::contact(input)
}

/// Applies an editor action, refusing edits that would pass the daemon's limit.
pub fn edit(c: &mut Compose, a: text_editor::Action) {
    if let text_editor::Action::Edit(e) = &a {
        let add = match e {
            text_editor::Edit::Paste(s) => s.len(),
            text_editor::Edit::Insert(ch) => ch.len_utf8(),
            text_editor::Edit::Enter => 1,
            _ => 0,
        };
        if add > 0 && c.content.text().len() + add > MAX_NOTE {
            c.error = Some(format!("A note holds at most {} KiB.", MAX_NOTE / 1024));
            return;
        }
        c.error = None;
    }
    c.content.perform(a);
}

fn active(home: &Home) -> Option<(i64, &Ident)> {
    home.identities.get(home.active).map(|i| (i.id, i))
}

impl App {
    pub(crate) fn load_feed(&mut self) -> Task<Message> {
        let (Screen::Home(home), Some(conn)) = (&mut self.screen, &self.conn) else {
            return Task::none();
        };
        let Some((id, _)) = active(home) else {
            return Task::none();
        };
        if home.feed.loading {
            return Task::none();
        }
        home.feed.loading = true;
        let params = FeedPage {
            identity: id,
            url: None,
            cursor: None,
            limit: Some(FEED_LIMIT),
        };
        Task::perform(call(conn, "feed.page", params), move |r| {
            msg(FeedMsg::Loaded(id, r))
        })
    }

    fn load_thread(&mut self, id: String) -> Task<Message> {
        let Screen::Home(home) = &mut self.screen else {
            return Task::none();
        };
        let Some((identity, _)) = active(home) else {
            return Task::none();
        };
        if let View::Thread(th) = &mut home.feed.view {
            th.loading = true;
        }
        // May fetch missing notes over Tor: on a connection of its own.
        let params = EventRef {
            identity,
            id: id.clone(),
        };
        Task::perform(alone(self.socket.clone(), "thread.get", params), move |r| {
            msg(FeedMsg::ThreadLoaded(identity, id.clone(), r))
        })
    }

    fn load_profile(&mut self, contact: String) -> Task<Message> {
        let (Screen::Home(home), Some(conn)) = (&mut self.screen, &self.conn) else {
            return Task::none();
        };
        let Some((identity, _)) = active(home) else {
            return Task::none();
        };
        let (profile, follows, mutes) = (
            call::<_, ProfileInfo>(
                conn,
                "profile.get",
                KeyRef {
                    pubkey: contact.clone(),
                },
            ),
            call::<_, Vec<Author>>(conn, "follow.list", IdentityRef { identity }),
            call::<_, Vec<Author>>(conn, "mute.list", IdentityRef { identity }),
        );
        Task::perform(
            async move {
                let p = profile.await?;
                let has = |list: &[Author]| list.iter().any(|a| a.npub == p.author.npub);
                let followed = has(&follows.await?);
                let muted = has(&mutes.await?);
                Ok((p, followed, muted))
            },
            move |r| msg(FeedMsg::ProfileLoaded(identity, contact.clone(), r)),
        )
    }

    pub(crate) fn feed_update(&mut self, m: FeedMsg) -> Task<Message> {
        // Replies for an identity that is no longer active are dropped.
        let for_active = |app: &mut App, identity: i64| app.home_for(identity).is_some();
        match m {
            FeedMsg::Loaded(identity, r) => {
                if !for_active(self, identity) {
                    return Task::none();
                }
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                let me = identity_npub(home);
                home.feed.loading = false;
                home.feed.notes = match r {
                    Ok(page) => {
                        Notes::Loaded(page.notes.into_iter().map(|n| note_view(n, &me)).collect())
                    }
                    Err(Fail::Gone(e)) => return self.lost(e),
                    Err(Fail::Locked) => return self.follow_vault(VaultState::Locked),
                    Err(e) => Notes::Failed(e.to_string()),
                };
                Task::none()
            }
            FeedMsg::Edit(target, EditAction(a)) => {
                if let Some(c) = self.composer(target) {
                    // Read-only while posting: the result clears exactly what was sent.
                    if !c.posting || !a.is_edit() {
                        edit(c, a);
                    }
                }
                Task::none()
            }
            FeedMsg::Post(target) => {
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                let Some((identity, _)) = active(home) else {
                    return Task::none();
                };
                let reply_to = match (&home.feed.view, target) {
                    (View::Thread(th), Target::Reply) => Some(th.reply_to.clone()),
                    (_, Target::Reply) => return Task::none(),
                    (_, Target::Note) => None,
                };
                let Some(c) = self.composer(target) else {
                    return Task::none();
                };
                let content = c.content.text();
                if c.posting || content.trim().is_empty() {
                    return Task::none();
                }
                c.posting = true;
                c.error = None;
                let params = NotePublish {
                    identity,
                    content,
                    reply_to,
                };
                // Proof of work: on a connection of its own.
                Task::perform(
                    alone(self.socket.clone(), "note.publish", params),
                    move |r| msg(FeedMsg::Posted(identity, target, r)),
                )
            }
            FeedMsg::Posted(identity, target, r) => {
                if !for_active(self, identity) {
                    return Task::none();
                }
                let Some(c) = self.composer(target) else {
                    return Task::none();
                };
                c.posting = false;
                match r {
                    Ok(_) => {
                        c.content = text_editor::Content::new();
                        let thread = match &self.screen {
                            Screen::Home(h) => match &h.feed.view {
                                View::Thread(th) if target == Target::Reply => Some(th.id.clone()),
                                _ => None,
                            },
                            _ => None,
                        };
                        let feed = self.load_feed();
                        let thread = thread.map_or(Task::none(), |id| self.load_thread(id));
                        Task::batch([feed, thread])
                    }
                    Err(Fail::Locked) => self.follow_vault(VaultState::Locked),
                    // The text stays where it was written.
                    Err(e) => {
                        c.error = Some(e.to_string());
                        Task::none()
                    }
                }
            }
            FeedMsg::Like(id, like) => {
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                let Some((identity, _)) = active(home) else {
                    return Task::none();
                };
                if !home.feed.busy.insert(id.clone()) {
                    return Task::none();
                }
                let params = ReactionSet {
                    identity,
                    target: id.clone(),
                    like,
                };
                Task::perform(
                    alone(self.socket.clone(), "reaction.set", params),
                    move |r| msg(FeedMsg::Liked(identity, id.clone(), like, r)),
                )
            }
            FeedMsg::Liked(identity, id, like, r) => {
                if !for_active(self, identity) {
                    return Task::none();
                }
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                home.feed.busy.remove(&id);
                match r {
                    Ok(_) => {
                        for n in notes_mut(&mut home.feed).filter(|n| n.id == id) {
                            n.liked_by_me = like;
                        }
                        self.load_feed()
                    }
                    Err(Fail::Locked) => self.follow_vault(VaultState::Locked),
                    Err(e) => {
                        home.feed.error = Some(e.to_string());
                        Task::none()
                    }
                }
            }
            FeedMsg::AskDelete(id) => {
                if let Screen::Home(home) = &mut self.screen {
                    home.feed.confirm = id;
                }
                Task::none()
            }
            FeedMsg::Delete(id) => {
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                let Some((identity, _)) = active(home) else {
                    return Task::none();
                };
                if home.feed.confirm.as_deref() != Some(id.as_str())
                    || !home.feed.busy.insert(id.clone())
                {
                    return Task::none();
                }
                let params = EventRef {
                    identity,
                    id: id.clone(),
                };
                Task::perform(
                    alone(self.socket.clone(), "event.delete", params),
                    move |r| msg(FeedMsg::Deleted(identity, id.clone(), r)),
                )
            }
            FeedMsg::Deleted(identity, id, r) => {
                if !for_active(self, identity) {
                    return Task::none();
                }
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                home.feed.busy.remove(&id);
                match r {
                    Ok(_) => {
                        home.feed.confirm = None;
                        if let Notes::Loaded(list) = &mut home.feed.notes {
                            list.retain(|n| n.id != id);
                        }
                        if let View::Thread(th) = &mut home.feed.view {
                            th.notes.retain(|(_, n)| n.id != id);
                        }
                        self.load_feed()
                    }
                    Err(Fail::Locked) => self.follow_vault(VaultState::Locked),
                    Err(e) => {
                        home.feed.error = Some(e.to_string());
                        Task::none()
                    }
                }
            }
            FeedMsg::OpenThread(id, reply) => {
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                if home.feed.posting() {
                    return Task::none();
                }
                home.feed.view = View::Thread(Thread {
                    id: id.clone(),
                    notes: Vec::new(),
                    more: false,
                    loading: true,
                    error: None,
                    reply_to: id.clone(),
                    reply: Compose::default(),
                });
                let load = self.load_thread(id);
                if reply {
                    Task::batch([load, iced::widget::operation::focus(REPLY_ID)])
                } else {
                    load
                }
            }
            FeedMsg::ThreadLoaded(identity, id, r) => {
                if !for_active(self, identity) {
                    return Task::none();
                }
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                let me = identity_npub(home);
                let View::Thread(th) = &mut home.feed.view else {
                    return Task::none();
                };
                if th.id != id {
                    return Task::none();
                }
                th.loading = false;
                match r {
                    Ok(v) => {
                        th.more = v.more;
                        let list = v.notes.into_iter().map(|n| note_view(n, &me)).collect();
                        th.notes = depths(&v.root, list);
                        th.error = None;
                    }
                    Err(Fail::Locked) => return self.follow_vault(VaultState::Locked),
                    Err(e) => th.error = Some(e.to_string()),
                }
                Task::none()
            }
            FeedMsg::ReplyTo(id) => {
                if let Screen::Home(home) = &mut self.screen
                    && let View::Thread(th) = &mut home.feed.view
                {
                    th.reply_to = id;
                }
                iced::widget::operation::focus(REPLY_ID)
            }
            FeedMsg::OpenProfile(contact) => {
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                if home.feed.posting() {
                    return Task::none();
                }
                let Some(contact) = dm::contact(&contact) else {
                    return Task::none();
                };
                let mine = home.identities.iter().any(|i| i.npub == contact);
                home.feed.view = View::Profile(Profile {
                    contact: contact.clone(),
                    who: None,
                    about: None,
                    followed: false,
                    muted: false,
                    mine,
                    loading: true,
                    busy: false,
                    error: None,
                });
                if home.feed.find.trim() == contact {
                    home.feed.find.clear();
                }
                self.load_profile(contact)
            }
            FeedMsg::ProfileLoaded(identity, contact, r) => {
                if !for_active(self, identity) {
                    return Task::none();
                }
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                let own: Vec<String> = home.identities.iter().map(|i| i.npub.clone()).collect();
                let View::Profile(p) = &mut home.feed.view else {
                    return Task::none();
                };
                if p.contact != contact {
                    return Task::none();
                }
                p.loading = false;
                match r {
                    Ok((info, followed, muted)) => {
                        p.mine = own.contains(&info.author.npub);
                        p.about = info
                            .about
                            .map(|a| text::block(&a, NOTE_CHARS, NOTE_LINES))
                            .filter(|a| !a.is_empty());
                        p.who = Some(dm::Who::from(info.author));
                        p.followed = followed;
                        p.muted = muted;
                    }
                    Err(Fail::Gone(e)) => return self.lost(e),
                    Err(Fail::Locked) => return self.follow_vault(VaultState::Locked),
                    Err(e) => p.error = Some(e.to_string()),
                }
                Task::none()
            }
            FeedMsg::Follow(on) | FeedMsg::Mute(on) => {
                let method = match (&m_kind(&m), on) {
                    (Kind::Follow, true) => "follow.add",
                    (Kind::Follow, false) => "follow.remove",
                    (Kind::Mute, true) => "mute.add",
                    (Kind::Mute, false) => "mute.remove",
                };
                let (Screen::Home(home), Some(conn)) = (&mut self.screen, &self.conn) else {
                    return Task::none();
                };
                let Some((identity, _)) = active(home) else {
                    return Task::none();
                };
                let View::Profile(p) = &mut home.feed.view else {
                    return Task::none();
                };
                if p.busy || p.mine || p.who.is_none() {
                    return Task::none();
                }
                p.busy = true;
                p.error = None;
                let contact = p.contact.clone();
                let params = Contact {
                    identity,
                    contact: contact.clone(),
                };
                let done = move |r: Result<serde::de::IgnoredAny, Fail>| {
                    msg(FeedMsg::ProfileSaved(
                        identity,
                        contact.clone(),
                        r.map(|_| ()),
                    ))
                };
                Task::perform(call(conn, method, params), done)
            }
            FeedMsg::ProfileSaved(identity, contact, r) => {
                if !for_active(self, identity) {
                    return Task::none();
                }
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                let View::Profile(p) = &mut home.feed.view else {
                    return Task::none();
                };
                if p.contact != contact {
                    return Task::none();
                }
                p.busy = false;
                match r {
                    Ok(()) => Task::batch([self.load_profile(contact), self.load_feed()]),
                    Err(Fail::Gone(e)) => self.lost(e),
                    Err(Fail::Locked) => self.follow_vault(VaultState::Locked),
                    Err(e) => {
                        p.error = Some(e.to_string());
                        Task::none()
                    }
                }
            }
            FeedMsg::FindInput(s) => {
                if let Screen::Home(home) = &mut self.screen {
                    if s.chars().count() > FIND_CHARS {
                        home.feed.error = Some("That's too long for an npub or nprofile.".into());
                    } else {
                        home.feed.find = s;
                        home.feed.error = None;
                    }
                }
                Task::none()
            }
            FeedMsg::Back => {
                if let Screen::Home(home) = &mut self.screen
                    && !home.feed.posting()
                {
                    home.feed.view = View::Feed;
                }
                Task::none()
            }
        }
    }

    fn composer(&mut self, target: Target) -> Option<&mut Compose> {
        let Screen::Home(home) = &mut self.screen else {
            return None;
        };
        match (target, &mut home.feed.view) {
            (Target::Note, _) => Some(&mut home.feed.compose),
            (Target::Reply, View::Thread(th)) => Some(&mut th.reply),
            (Target::Reply, _) => None,
        }
    }
}

enum Kind {
    Follow,
    Mute,
}

fn m_kind(m: &FeedMsg) -> Kind {
    if matches!(m, FeedMsg::Mute(_)) {
        Kind::Mute
    } else {
        Kind::Follow
    }
}

fn identity_npub(home: &Home) -> String {
    home.identities
        .get(home.active)
        .map(|i| i.npub.clone())
        .unwrap_or_default()
}

fn notes_mut(f: &mut Feed) -> impl Iterator<Item = &mut NoteView> {
    let list = match &mut f.notes {
        Notes::Loaded(l) => l.iter_mut(),
        _ => Default::default(),
    };
    let thread = match &mut f.view {
        View::Thread(th) => th.notes.iter_mut().map(|(_, n)| n).collect::<Vec<_>>(),
        _ => Vec::new(),
    };
    list.chain(thread)
}

pub const REPLY_ID: &str = "reply";

// ---- view ----

pub fn view<'a>(home: &'a Home, accent: Color) -> Element<'a, Message> {
    let Some(me) = home.identities.get(home.active) else {
        return label(
            "Create an identity first: open the identity switcher, then Manage identities.",
        )
        .color(t::QUIET)
        .into();
    };
    let f = &home.feed;
    let content: Element<'_, Message> = match &f.view {
        View::Feed => feed_view(f, me, accent),
        View::Thread(th) => thread_view(f, th, me, accent),
        View::Profile(p) => profile_view(f, p, accent),
    };
    scrollable(
        container(container(content).max_width(t::COLUMN))
            .padding([t::S3, t::S4])
            .width(Length::Fill),
    )
    .height(Length::Fill)
    .into()
}

fn composer<'a>(
    c: &'a Compose,
    target: Target,
    placeholder: String,
    accent: Color,
    id: &'static str,
) -> Element<'a, Message> {
    let can = !c.posting && !c.content.text().trim().is_empty();
    let post = can.then_some(msg(FeedMsg::Post(target)));
    let binding_post = post.clone();
    let editor = text_editor(&c.content)
        .id(id)
        .placeholder(placeholder)
        .on_action(move |a| msg(FeedMsg::Edit(target, EditAction(a))))
        .key_binding(move |kp| {
            if kp.modifiers.command() && matches!(kp.key.as_ref(), Key::Named(Named::Enter)) {
                binding_post.clone().map(text_editor::Binding::Custom)
            } else {
                text_editor::Binding::from_key_press(kp)
            }
        })
        .min_height(72.0)
        .max_height(240.0)
        .padding(t::S2)
        .size(t::BODY)
        .style(t::editor(accent));
    let mut col = column![editor].spacing(t::S1);
    if let Some(e) = &c.error {
        col = col.push(label(e.clone()).size(t::META).color(t::FAILED));
    }
    col.push(
        row![
            label(if c.posting {
                "Posting: proof of work…"
            } else {
                "Ctrl+Enter posts"
            })
            .size(t::META)
            .color(t::QUIET),
            Space::new().width(Length::Fill),
            button(label(if target == Target::Note {
                "Post"
            } else {
                "Reply"
            }))
            .padding([t::S1, t::S3])
            .style(t::primary(accent))
            .on_press_maybe(post),
        ]
        .align_y(Alignment::Center),
    )
    .into()
}

fn feed_view<'a>(f: &'a Feed, me: &'a Ident, accent: Color) -> Element<'a, Message> {
    let find = contact(&f.find);
    let mut col = Column::new().spacing(t::S3).push(composer(
        &f.compose,
        Target::Note,
        format!("Write a note as {}", me.label),
        accent,
        "compose",
    ));
    col = col.push(
        row![
            text_input("Find someone: npub or nprofile", &f.find)
                .id(FIND_ID)
                .on_input(|s| msg(FeedMsg::FindInput(s)))
                .on_submit_maybe(find.clone().map(|c| msg(FeedMsg::OpenProfile(c))))
                .padding(t::S2)
                .size(t::META)
                .style(t::input(accent)),
            button(label("Open").size(t::META))
                .padding([t::S1, t::S3])
                .style(t::rail_item(false, accent))
                .on_press_maybe(find.map(|c| msg(FeedMsg::OpenProfile(c)))),
        ]
        .spacing(t::S2)
        .align_y(Alignment::Center),
    );
    if let Some(e) = &f.error {
        col = col.push(label(e.clone()).size(t::META).color(t::FAILED));
    }
    col = col.push(rule::horizontal(1).style(line_rule));
    let body: Element<'_, Message> = match &f.notes {
        Notes::Loading => label("Loading the feed…").color(t::QUIET).into(),
        Notes::Failed(e) => label(e.clone()).color(t::FAILED).into(),
        Notes::Loaded(notes) if notes.is_empty() => label(
            "Nothing here yet. Notes from the people this identity follows appear here: \
             paste someone's npub or nprofile into Find to follow them.",
        )
        .color(t::QUIET)
        .line_height(t::LEADING)
        .into(),
        // shortcut: renders one page of FEED_LIMIT notes; paging and a windowed list come with
        // the 100,000-note measurement.
        Notes::Loaded(notes) => Column::with_children(notes.iter().map(|n| note(f, n, 0, accent)))
            .spacing(t::S4)
            .into(),
    };
    col.push(body).into()
}

fn thread_view<'a>(
    f: &'a Feed,
    th: &'a Thread,
    me: &'a Ident,
    accent: Color,
) -> Element<'a, Message> {
    let mut col = Column::new().spacing(t::S3).push(back(f));
    if let Some(e) = &f.error {
        col = col.push(label(e.clone()).size(t::META).color(t::FAILED));
    }
    if th.loading && th.notes.is_empty() {
        col = col.push(label("Fetching the thread…").color(t::QUIET));
    }
    if let Some(e) = &th.error {
        col = col.push(label(e.clone()).size(t::META).color(t::FAILED));
    }
    for (depth, n) in &th.notes {
        col = col.push(note(f, n, *depth, accent));
    }
    if th.more {
        col = col.push(
            label("Later replies aren't shown yet.")
                .size(t::META)
                .color(t::QUIET),
        );
    }
    if th.loading && !th.notes.is_empty() {
        col = col.push(label("Fetching replies…").size(t::META).color(t::QUIET));
    }
    col = col.push(rule::horizontal(1).style(line_rule));
    // Whom the reply answers: identicon, name and fingerprint in their own row, never a
    // name inside an app sentence.
    if let Some((_, n)) = th.notes.iter().find(|(_, n)| n.id == th.reply_to) {
        let mut to = row![
            label("Replying to").size(t::META).color(t::QUIET),
            identicon(&n.npub, 16.0, None)
        ]
        .spacing(t::S2)
        .align_y(Alignment::Center);
        if let Some(who) = &n.name {
            to = to.push(name(label(who).size(t::META).font(t::SANS_BOLD)));
        }
        col = col.push(
            to.push(
                label(&n.fingerprint)
                    .font(t::MONO)
                    .size(t::META)
                    .color(t::QUIET),
            ),
        );
    }
    let placeholder = format!("Reply as {}", me.label);
    col.push(composer(
        &th.reply,
        Target::Reply,
        placeholder,
        accent,
        REPLY_ID,
    ))
    .into()
}

fn profile_view<'a>(f: &'a Feed, p: &'a Profile, accent: Color) -> Element<'a, Message> {
    let mut col = Column::new().spacing(t::S3).push(back(f));
    if p.loading && p.who.is_none() {
        col = col.push(label("Loading the profile…").color(t::QUIET));
    }
    if let Some(w) = &p.who {
        let mut head = row![identicon(&w.npub, 40.0, None)]
            .spacing(t::S3)
            .align_y(Alignment::Center);
        let mut names = Column::new().spacing(2);
        names = names.push(name(
            label(w.name.as_deref().unwrap_or("No name"))
                .font(t::SANS_BOLD)
                .size(t::TITLE),
        ));
        names = names.push(
            label(&w.fingerprint)
                .font(t::MONO)
                .size(t::META)
                .color(t::QUIET),
        );
        head = head.push(names);
        col = col.push(head);
        col = col.push(
            label(&w.npub)
                .font(t::MONO)
                .size(t::META)
                .color(t::QUIET)
                .wrapping(iced::widget::text::Wrapping::Glyph),
        );
        if let Some(a) = &p.about {
            col = col.push(user(
                label(a)
                    .line_height(t::LEADING)
                    .wrapping(iced::widget::text::Wrapping::WordOrGlyph),
            ));
        }
        if p.mine {
            col = col.push(
                label("This is one of your identities.")
                    .size(t::META)
                    .color(t::QUIET),
            );
        } else {
            let act = |text: &'static str, m: FeedMsg, filled: bool| {
                button(label(text))
                    .padding([t::S1, t::S3])
                    .style(move |th, st| {
                        if filled {
                            t::primary(accent)(th, st)
                        } else {
                            t::rail_item(false, accent)(th, st)
                        }
                    })
                    .on_press_maybe((!p.busy).then_some(msg(m)))
            };
            col = col.push(
                row![
                    if p.followed {
                        act("Unfollow", FeedMsg::Follow(false), false)
                    } else {
                        act("Follow", FeedMsg::Follow(true), true)
                    },
                    if p.muted {
                        act("Unmute", FeedMsg::Mute(false), false)
                    } else {
                        act("Mute", FeedMsg::Mute(true), false)
                    },
                ]
                .spacing(t::S2),
            );
        }
        col = col.push(
            label("Their notes appear in your feed once you follow them.")
                .size(t::META)
                .color(t::QUIET),
        );
    }
    if let Some(e) = &p.error {
        col = col.push(label(e.clone()).size(t::META).color(t::FAILED));
    }
    col.into()
}

fn back<'a>(f: &Feed) -> Element<'a, Message> {
    button(label("← Back").size(t::META))
        .padding([t::S1, t::S2])
        .style(t::rail_item(false, t::QUIET))
        .on_press_maybe((!f.posting()).then_some(msg(FeedMsg::Back)))
        .into()
}

fn note<'a>(f: &'a Feed, n: &'a NoteView, depth: usize, accent: Color) -> Element<'a, Message> {
    let author = button({
        let mut head = row![identicon(&n.npub, 20.0, None)]
            .spacing(t::S2)
            .align_y(Alignment::Center);
        if let Some(who) = &n.name {
            head = head.push(name(label(who).font(t::SANS_BOLD)));
        }
        head.push(
            label(&n.fingerprint)
                .font(t::MONO)
                .size(t::META)
                .color(t::QUIET),
        )
    })
    .padding(0)
    .style(|_, _| button::Style::default())
    .on_press(msg(FeedMsg::OpenProfile(n.npub.clone())));
    let head = row![
        author,
        label(ago(n.created_at)).size(t::META).color(t::QUIET)
    ]
    .spacing(t::S2)
    .align_y(Alignment::Center);

    let busy = f.busy.contains(&n.id);
    let action = |text: String, m: Option<FeedMsg>| {
        button(label(text).size(t::META))
            .padding([2.0, t::S2])
            .style(t::rail_item(false, accent))
            .on_press_maybe(m.map(msg))
    };
    let like = if n.liked_by_me { "Unlike" } else { "Like" };
    let mut actions = row![
        action(
            if busy { "…".into() } else { like.into() },
            (!busy).then(|| FeedMsg::Like(n.id.clone(), !n.liked_by_me)),
        ),
        action("Reply".into(), Some(reply_msg(f, n))),
    ]
    .spacing(t::S1)
    .align_y(Alignment::Center);
    if matches!(f.view, View::Feed) {
        actions = actions.push(action(
            "Thread".into(),
            Some(FeedMsg::OpenThread(n.id.clone(), false)),
        ));
    }
    if n.mine {
        actions = actions.push(action(
            "Delete".into(),
            (!busy).then(|| FeedMsg::AskDelete(Some(n.id.clone()))),
        ));
    }

    let mut col = column![
        head,
        user(
            label(&n.content)
                .size(t::BODY)
                .line_height(t::LEADING)
                .wrapping(iced::widget::text::Wrapping::WordOrGlyph)
        ),
    ]
    .spacing(t::S1);
    let mut meta = row![].spacing(t::S3);
    for c in [
        counts("like", "likes", n.likes_followed, n.likes_total),
        counts("reply", "replies", n.replies_followed, n.replies_total),
    ]
    .into_iter()
    .flatten()
    {
        meta = meta.push(label(c).size(t::META).color(t::QUIET));
    }
    if n.mine {
        let (state, color) = match n.delivery {
            Some(d) => dm::delivery(Some(d)),
            None => (
                "Not queued: this identity has no write relays".into(),
                t::FAILED,
            ),
        };
        meta = meta.push(label(state).size(t::META).color(color));
    }
    col = col.push(meta).push(actions);
    if f.confirm.as_deref() == Some(n.id.as_str()) {
        col = col.push(
            container(
                column![
                    label(
                        "Ask relays to delete this note? Relays that honour deletion requests \
                         drop it; copies others already saved may stay."
                    )
                    .size(t::META)
                    .line_height(t::LEADING),
                    row![
                        button(label("Delete note"))
                            .padding([t::S1, t::S3])
                            .style(t::primary(t::FAILED))
                            .on_press_maybe((!busy).then(|| msg(FeedMsg::Delete(n.id.clone())))),
                        button(label("Keep"))
                            .padding([t::S1, t::S3])
                            .style(t::rail_item(false, accent))
                            .on_press(msg(FeedMsg::AskDelete(None))),
                    ]
                    .spacing(t::S2),
                ]
                .spacing(t::S2),
            )
            .padding(t::S2)
            .style(t::raised),
        );
    }
    row![
        Space::new().width(t::S4 * depth as f32),
        col.width(Length::Fill)
    ]
    .into()
}

fn reply_msg(f: &Feed, n: &NoteView) -> FeedMsg {
    match &f.view {
        View::Thread(_) => FeedMsg::ReplyTo(n.id.clone()),
        _ => FeedMsg::OpenThread(n.id.clone(), true),
    }
}
