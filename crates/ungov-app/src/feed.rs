//! Home and Discover tabs: the feed or one relay's recent notes, writing notes and replies,
//! likes, deletion, threads and profiles (guide 11.1, 12.2). Each tab is a [`Pane`] with its
//! own list, thread and profile, so Back returns to where they were opened. Outside text is sanitised once, when it arrives.

use std::collections::HashSet;

use iced::keyboard::{Key, key::Named};
use iced::widget::{
    Column, Space, button, column, container, operation, row, rule, scrollable, sensor,
    text as label, text_editor, text_input,
};
use iced::{Alignment, Color, Element, Length, Task};
use ungov_ipc::{
    Author, AuthorPage, Contact, Delivery, EventRef, FeedPage, IdentityRef, KeyRef, NotePublish,
    Page, PicturePublish, ProfileInfo, Published, ReactionSet, RelayInfo, ThreadView,
    UploadPurpose,
};

use crate::media::{self, Place};
use crate::theme as t;
use crate::{
    App, Fail, Home, Ident, Message, NAME_CHARS, NOTE_CHARS, NOTE_LINES, Screen, VaultState, ago,
    alone, call, dm, identicon, line_rule, name, text, user,
};

pub const FIND_ID: &str = "find";
/// A picture post's title.
const TITLE_CHARS: usize = 200;
/// The daemon's limit on a note, in bytes (`social::MAX_NOTE`).
pub const MAX_NOTE: usize = 16 * 1024;
/// An nprofile with a handful of onion relay hints fits easily.
pub const FIND_CHARS: usize = 1000;
const FEED_LIMIT: u32 = 50;
/// Home holds at most this many notes (six pages): past it, "Show older notes" moves the
/// window on instead of growing the list (guide 12.1, a bounded list).
pub const WINDOW: usize = 300;
/// Older notes start loading this far before the end of the list comes into view.
const AHEAD: f32 = 800.0;
pub const SCROLL_ID: &str = "feed-scroll";
/// Deeper replies are drawn at this depth.
const MAX_DEPTH: usize = 6;

/// Which tab a feed belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Pane {
    #[default]
    Home,
    Discover,
}

#[derive(Default)]
pub struct Feed {
    pub pane: Pane,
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
    /// Discover: the relay being browsed, its next page, and reads in flight.
    pub relay: Option<String>,
    pub next: Option<String>,
    pub reading: bool,
    pub older: bool,
    /// Home shows an older window, not the newest notes: refreshes leave it alone.
    pub older_window: bool,
    /// Unique to this feed: a page asked for by a feed since reset is dropped.
    pub epoch: FeedEpoch,
    /// A note posted while an older window is shown: where it went, until "Go to it" or ×.
    pub posted: Option<Posted>,
    /// The open profile was reached from Following: Back returns there.
    pub from_following: bool,
}

/// The confirmation over Home's list. App words only, never the note's text: user text must
/// never sit in something styled as app chrome.
#[derive(Debug, Clone)]
pub struct Posted {
    pub words: String,
    pub failed: bool,
    /// Slides and fades in (200 ms); closing is instant.
    pub shown: iced::animation::Animation<bool>,
}

impl Posted {
    fn new(words: String, failed: bool, now: std::time::Instant) -> Self {
        let shown = iced::animation::Animation::new(false)
            .quick()
            .easing(iced::animation::Easing::EaseOut)
            .go(true, now);
        Posted {
            words,
            failed,
            shown,
        }
    }
}

/// What the confirmation says, from the identity's relays: only what can be backed.
pub fn posted_words(relays: &Result<Vec<RelayInfo>, Fail>) -> (String, bool) {
    match relays {
        Ok(list) => match list.iter().filter(|r| r.write).count() {
            0 => (
                "Your note wasn't queued: this identity has no write relays.".into(),
                true,
            ),
            1 => ("Your note is queued for 1 relay.".into(), false),
            n => (format!("Your note is queued for {n} relays."), false),
        },
        Err(_) => ("Your note is saved.".into(), false),
    }
}

/// Every feed gets its own number, so a reply for an earlier one (an identity switched away
/// and back) never lands in this one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeedEpoch(pub u64);

impl Default for FeedEpoch {
    fn default() -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        FeedEpoch(NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
    }
}

/// What a Home page answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Load {
    /// What is shown, read again from the top (`data.changed`, the tick, a post).
    Refresh,
    /// The next page, appended.
    More,
    /// A new window, replacing the list; `true`: back to the newest notes.
    Window(bool),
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
    Following(Following),
}

/// Who the active identity follows and mutes, sanitised. Local lists: never published (P-4).
#[derive(Default)]
pub struct Following {
    pub follows: Vec<crate::dm::Who>,
    pub mutes: Vec<crate::dm::Who>,
    pub loading: bool,
    pub error: Option<String>,
    /// Fresh for every load: an answer to an earlier one (read before a mute) is dropped.
    pub asked: FeedEpoch,
}

#[derive(Default)]
pub struct Compose {
    pub content: text_editor::Content,
    pub posting: bool,
    pub error: Option<String>,
    /// Images for a new note (not replies).
    pub picks: media::Picks,
    /// Post the images as a picture post (`kind:20`) with this title and content warning.
    pub picture: bool,
    pub title: String,
    pub warning: String,
}

/// NIP-92 attachments on a note; NIP-68 allows more, ours stop at the group limit.
pub const MAX_IMAGES: usize = 4;
/// The daemon's limits on a picture post's title and content warning, in bytes.
const TITLE_BYTES: usize = 200;
const WARNING_BYTES: usize = 200;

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
    pub banner: Option<Box<media::Attach>>,
    pub followed: bool,
    pub muted: bool,
    /// One of the vault's own identities: no follow or mute buttons.
    pub mine: bool,
    pub loading: bool,
    pub busy: bool,
    pub error: Option<String>,
    /// What this device holds by them, newest first.
    pub notes: Vec<NoteView>,
    pub next: Option<String>,
    pub older: bool,
    /// Asking relays for what this device doesn't have (`profile.fetch`), and whether that
    /// failed.
    pub fetching: bool,
    pub fetch_failed: bool,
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
    /// A picture post's (`kind:20`) title.
    pub title: Option<String>,
    /// A picture post: its images come first.
    pub picture_post: bool,
    pub media: Vec<media::Attach>,
    /// The author's profile picture, beside the identicon.
    pub picture: Option<media::Attach>,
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
    Loaded(i64, FeedEpoch, Load, Result<Page, Fail>),
    Edit(Target, EditAction),
    Picks(media::PickMsg),
    PictureMode(bool),
    Title(text::Hidden),
    Warning(text::Hidden),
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
    /// identity, profile contact: `profile.fetch` is done; `true` if a relay answered (or
    /// nothing had to be asked).
    ProfileFetched(i64, String, Result<bool, Fail>),
    Follow(bool),
    Mute(bool),
    ProfileSaved(i64, String, Result<(), Fail>),
    FindInput(String),
    /// Home: open the Following and Muted list.
    OpenFollowing,
    /// identity, which load (`Following::asked`).
    FollowingLoaded(i64, FeedEpoch, Result<(Vec<Author>, Vec<Author>), Fail>),
    Back,
    /// Discover: choose a relay (nothing is read yet).
    Browse(String),
    /// Discover: read the chosen relay over Tor.
    Refresh,
    /// The next page: of the relay in Discover, or of the open profile's notes.
    Older,
    /// Home: the window after this one (past `WINDOW` notes), or back to the newest.
    NextWindow,
    Newest,
    /// A note posted in an older window: the identity's relays, for what the confirmation says.
    PostedState(i64, FeedEpoch, Result<Vec<RelayInfo>, Fail>),
    /// The confirmation's "Go to it" (the newest notes) and ×.
    GoToPost,
    ClosePosted,
    /// identity, relay, whether it is a next page.
    RelayLoaded(i64, String, bool, Result<Page, Fail>),
    /// identity, profile contact, whether it is a next page.
    AuthorLoaded(i64, String, bool, Result<Page, Fail>),
}

impl Feed {
    pub fn discover() -> Self {
        Feed {
            pane: Pane::Discover,
            ..Feed::default()
        }
    }

    /// A note or reply is with the daemon. Until it returns, its box, its thread and the
    /// identity stay put, so the result lands where it was written (as for DMs).
    pub fn posting(&self) -> bool {
        self.compose.posting || matches!(&self.view, View::Thread(th) if th.reply.posting)
    }
}

fn msg(pane: Pane, m: FeedMsg) -> Message {
    match pane {
        Pane::Home => Message::Feed(m),
        Pane::Discover => Message::Discover(m),
    }
}

impl Home {
    pub fn pane(&self, p: Pane) -> &Feed {
        match p {
            Pane::Home => &self.feed,
            Pane::Discover => &self.discover,
        }
    }

    pub fn pane_mut(&mut self, p: Pane) -> &mut Feed {
        match p {
            Pane::Home => &mut self.feed,
            Pane::Discover => &mut self.discover,
        }
    }

    /// A note or reply is with the daemon in either pane.
    pub fn posting(&self) -> bool {
        self.feed.posting() || self.discover.posting()
    }
}

pub fn note_view(n: ungov_ipc::Note, me: &str) -> NoteView {
    let mut content = text::block(&n.content, NOTE_CHARS, NOTE_LINES);
    if n.truncated && !content.ends_with('…') {
        content.push('…');
    }
    let media = n
        .media
        .iter()
        .map(|m| media::Attach::public(&n.id, m, n.content_warning.as_deref()))
        .collect();
    let picture = n
        .author
        .picture
        .as_deref()
        .map(|p| media::Attach::profile(&n.author.npub, false, p));
    NoteView {
        mine: n.author.npub == me,
        title: n
            .title
            .as_deref()
            .map(|s| text::line(s, TITLE_CHARS))
            .filter(|s| !s.is_empty()),
        picture_post: n.kind == 20,
        media,
        picture,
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

/// Words to post, or (a new note) images; a picture post needs its title.
fn postable(c: &Compose, target: Target) -> bool {
    let words = !c.content.text().trim().is_empty();
    match target {
        Target::Reply => words,
        Target::Note if c.picture => !c.picks.is_empty() && !c.title.trim().is_empty(),
        Target::Note => words || !c.picks.is_empty(),
    }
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

/// One page of Home from `cursor`.
fn home_page(
    conn: &crate::Conn,
    identity: i64,
    epoch: FeedEpoch,
    cursor: Option<String>,
    limit: u32,
    load: Load,
) -> Task<Message> {
    let params = FeedPage {
        identity,
        url: None,
        cursor,
        limit: Some(limit),
    };
    Task::perform(call(conn, "feed.page", params), move |r| {
        msg(Pane::Home, FeedMsg::Loaded(identity, epoch, load, r))
    })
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
        let f = &mut home.feed;
        // An older window is not refreshed: it must not jump under the reader. One Home
        // request at a time, so replies never cross.
        if f.loading || f.older || f.older_window {
            return Task::none();
        }
        f.loading = true;
        // Everything shown, from the top: new notes, late ones sync filled in between, and
        // gone ones all come right, and the list stays within the window.
        let shown = match &f.notes {
            Notes::Loaded(l) => l.len(),
            _ => 0,
        };
        let limit = shown.clamp(FEED_LIMIT as usize, WINDOW) as u32;
        home_page(conn, id, f.epoch, None, limit, Load::Refresh)
    }

    fn load_thread(&mut self, pane: Pane, id: String) -> Task<Message> {
        let Screen::Home(home) = &mut self.screen else {
            return Task::none();
        };
        let Some((identity, _)) = active(home) else {
            return Task::none();
        };
        if let View::Thread(th) = &mut home.pane_mut(pane).view {
            th.loading = true;
        }
        // May fetch missing notes over Tor: on a connection of its own.
        let params = EventRef {
            identity,
            id: id.clone(),
        };
        Task::perform(alone(self.socket.clone(), "thread.get", params), move |r| {
            msg(pane, FeedMsg::ThreadLoaded(identity, id.clone(), r))
        })
    }

    /// What relays have of an opened profile (guide 10.5), on a connection of its own: it
    /// waits for Tor.
    fn fetch_profile(&mut self, pane: Pane, contact: String) -> Task<Message> {
        let Screen::Home(home) = &self.screen else {
            return Task::none();
        };
        let Some((identity, _)) = active(home) else {
            return Task::none();
        };
        let params = Contact {
            identity,
            contact: contact.clone(),
        };
        let done = move |r: Result<bool, Fail>| {
            msg(pane, FeedMsg::ProfileFetched(identity, contact.clone(), r))
        };
        Task::perform(alone(self.socket.clone(), "profile.fetch", params), done)
    }

    fn load_profile(&mut self, pane: Pane, contact: String) -> Task<Message> {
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
        let params = AuthorPage {
            identity,
            pubkey: contact.clone(),
            cursor: None,
            limit: Some(FEED_LIMIT),
        };
        let c = contact.clone();
        let notes = Task::perform(call(conn, "feed.author", params), move |r| {
            msg(pane, FeedMsg::AuthorLoaded(identity, c.clone(), false, r))
        });
        let info = Task::perform(
            async move {
                let p = profile.await?;
                let has = |list: &[Author]| list.iter().any(|a| a.npub == p.author.npub);
                let followed = has(&follows.await?);
                let muted = has(&mutes.await?);
                Ok((p, followed, muted))
            },
            move |r| msg(pane, FeedMsg::ProfileLoaded(identity, contact.clone(), r)),
        );
        Task::batch([info, notes])
    }

    fn load_following(&mut self, pane: Pane) -> Task<Message> {
        let (Screen::Home(home), Some(conn)) = (&mut self.screen, &self.conn) else {
            return Task::none();
        };
        let Some((identity, _)) = active(home) else {
            return Task::none();
        };
        let View::Following(fl) = &home.pane(pane).view else {
            return Task::none();
        };
        let asked = fl.asked;
        let (follows, mutes) = (
            call::<_, Vec<Author>>(conn, "follow.list", IdentityRef { identity }),
            call::<_, Vec<Author>>(conn, "mute.list", IdentityRef { identity }),
        );
        Task::perform(
            async move { Ok((follows.await?, mutes.await?)) },
            move |r| msg(pane, FeedMsg::FollowingLoaded(identity, asked, r)),
        )
    }

    /// Discover: read `url` over Tor (on a connection of its own), then show its notes. Only
    /// ever after a click: polling never reads a relay.
    fn read_relay(&mut self, url: String) -> Task<Message> {
        let Screen::Home(home) = &mut self.screen else {
            return Task::none();
        };
        let Some((identity, _)) = active(home) else {
            return Task::none();
        };
        let f = &mut home.discover;
        if f.reading {
            return Task::none();
        }
        f.reading = true;
        f.error = None;
        let params = FeedPage {
            identity,
            url: Some(url.clone()),
            cursor: None,
            limit: Some(FEED_LIMIT),
        };
        Task::perform(alone(self.socket.clone(), "feed.relay", params), move |r| {
            msg(
                Pane::Discover,
                FeedMsg::RelayLoaded(identity, url.clone(), false, r),
            )
        })
    }

    pub(crate) fn feed_update(&mut self, pane: Pane, m: FeedMsg) -> Task<Message> {
        // Replies for an identity that is no longer active are dropped.
        let for_active = |app: &mut App, identity: i64| app.home_for(identity).is_some();
        match m {
            FeedMsg::Loaded(identity, epoch, load, r) => {
                if !for_active(self, identity) {
                    return Task::none();
                }
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                let me = identity_npub(home);
                let f = &mut home.feed;
                if epoch != f.epoch {
                    return Task::none();
                }
                if load == Load::Refresh {
                    f.loading = false;
                    // A window moved meanwhile: this first page is not what is shown.
                    if f.older_window {
                        return Task::none();
                    }
                } else {
                    f.older = false;
                }
                let page = match r {
                    Ok(page) => page,
                    Err(Fail::Gone(e)) => return self.lost(e),
                    Err(Fail::Locked) => return self.follow_vault(VaultState::Locked),
                    Err(e) if matches!(f.notes, Notes::Loaded(_)) => {
                        f.error = Some(e.to_string());
                        return Task::none();
                    }
                    Err(e) => {
                        f.notes = Notes::Failed(e.to_string());
                        return Task::none();
                    }
                };
                f.error = None;
                let notes: Vec<NoteView> =
                    page.notes.into_iter().map(|n| note_view(n, &me)).collect();
                match load {
                    Load::Refresh => {
                        #[cfg(feature = "dev")]
                        if !notes.is_empty() {
                            crate::frames::feed_ready();
                        }
                        f.notes = Notes::Loaded(notes);
                        f.next = page.next;
                    }
                    Load::More => {
                        // Only onto the list it continues.
                        if let Notes::Loaded(list) = &mut f.notes {
                            append(list, notes.into_iter());
                            f.next = page.next;
                        }
                    }
                    Load::Window(newest) => {
                        f.notes = Notes::Loaded(notes);
                        f.next = page.next;
                        f.older_window = !newest;
                        if newest {
                            f.posted = None;
                        }
                        return operation::snap_to(SCROLL_ID, scrollable::RelativeOffset::START);
                    }
                }
                Task::none()
            }
            FeedMsg::Picks(m) => {
                if let Some(c) = self.composer(pane, Target::Note).filter(|c| !c.posting) {
                    c.picks.update(m, MAX_IMAGES);
                    if c.picks.is_empty() {
                        c.picture = false;
                    }
                }
                Task::none()
            }
            FeedMsg::PictureMode(on) => {
                if let Some(c) = self.composer(pane, Target::Note).filter(|c| !c.posting) {
                    c.picture = on && !c.picks.is_empty();
                }
                Task::none()
            }
            FeedMsg::Title(text::Hidden(v)) => {
                if let Some(c) = self.composer(pane, Target::Note).filter(|c| !c.posting) {
                    c.title = text::cap_bytes(&v, TITLE_BYTES);
                }
                Task::none()
            }
            FeedMsg::Warning(text::Hidden(v)) => {
                if let Some(c) = self.composer(pane, Target::Note).filter(|c| !c.posting) {
                    c.warning = text::cap_bytes(&v, WARNING_BYTES);
                }
                Task::none()
            }
            FeedMsg::Edit(target, EditAction(a)) => {
                if let Some(c) = self.composer(pane, target) {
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
                let reply_to = match (&home.pane_mut(pane).view, target) {
                    (View::Thread(th), Target::Reply) => Some(th.reply_to.clone()),
                    (_, Target::Reply) => return Task::none(),
                    (_, Target::Note) => None,
                };
                let socket = self.socket.clone();
                let Some(c) = self.composer(pane, target) else {
                    return Task::none();
                };
                let content = c.content.text();
                if c.posting || !postable(c, target) {
                    return Task::none();
                }
                c.posting = true;
                c.error = None;
                let picks = match target {
                    Target::Note => c.picks.items.clone(),
                    Target::Reply => Vec::new(),
                };
                let done = move |r| msg(pane, FeedMsg::Posted(identity, target, r));
                if picks.is_empty() {
                    let params = NotePublish {
                        identity,
                        content,
                        reply_to,
                        attachments: Vec::new(),
                    };
                    // Proof of work: on a connection of its own.
                    return Task::perform(alone(socket, "note.publish", params), done);
                }
                if c.picture {
                    let title = c.title.trim().to_owned();
                    let content_warning =
                        Some(c.warning.trim().to_owned()).filter(|w| !w.is_empty());
                    return Task::perform(
                        media::uploaded_then(socket, identity, picks, UploadPurpose::Post, {
                            move |cl, images| {
                                Ok(cl.call(
                                    "picture.publish",
                                    &PicturePublish {
                                        identity,
                                        title,
                                        content,
                                        images,
                                        content_warning,
                                    },
                                )?)
                            }
                        }),
                        done,
                    );
                }
                Task::perform(
                    media::uploaded_then(socket, identity, picks, UploadPurpose::Post, {
                        move |cl, attachments| {
                            Ok(cl.call(
                                "note.publish",
                                &NotePublish {
                                    identity,
                                    content,
                                    reply_to,
                                    attachments,
                                },
                            )?)
                        }
                    }),
                    done,
                )
            }
            FeedMsg::Posted(identity, target, r) => {
                if !for_active(self, identity) {
                    return Task::none();
                }
                let Some(c) = self.composer(pane, target) else {
                    return Task::none();
                };
                c.posting = false;
                match r {
                    Ok(_) => {
                        c.content = text_editor::Content::new();
                        c.picks = media::Picks::default();
                        c.picture = false;
                        c.title.clear();
                        c.warning.clear();
                        // In an older window the note lands out of sight: say where it went.
                        if let (Screen::Home(h), Some(conn), Target::Note, Pane::Home) =
                            (&self.screen, &self.conn, target, pane)
                            && h.feed.older_window
                        {
                            let epoch = h.feed.epoch;
                            return Task::perform(
                                call(conn, "relay.list", IdentityRef { identity }),
                                move |r| msg(pane, FeedMsg::PostedState(identity, epoch, r)),
                            );
                        }
                        let thread = match &self.screen {
                            Screen::Home(h) => match &h.pane(pane).view {
                                View::Thread(th) if target == Target::Reply => Some(th.id.clone()),
                                _ => None,
                            },
                            _ => None,
                        };
                        let feed = self.load_feed();
                        let thread = thread.map_or(Task::none(), |id| self.load_thread(pane, id));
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
                if !home.pane_mut(pane).busy.insert(id.clone()) {
                    return Task::none();
                }
                let params = ReactionSet {
                    identity,
                    target: id.clone(),
                    like,
                };
                Task::perform(
                    alone(self.socket.clone(), "reaction.set", params),
                    move |r| msg(pane, FeedMsg::Liked(identity, id.clone(), like, r)),
                )
            }
            FeedMsg::Liked(identity, id, like, r) => {
                if !for_active(self, identity) {
                    return Task::none();
                }
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                home.pane_mut(pane).busy.remove(&id);
                match r {
                    Ok(_) => {
                        for n in notes_mut(home.pane_mut(pane)).filter(|n| n.id == id) {
                            n.liked_by_me = like;
                        }
                        self.load_feed()
                    }
                    Err(Fail::Locked) => self.follow_vault(VaultState::Locked),
                    Err(e) => {
                        home.pane_mut(pane).error = Some(e.to_string());
                        Task::none()
                    }
                }
            }
            FeedMsg::AskDelete(id) => {
                if let Screen::Home(home) = &mut self.screen {
                    home.pane_mut(pane).confirm = id;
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
                if home.pane_mut(pane).confirm.as_deref() != Some(id.as_str())
                    || !home.pane_mut(pane).busy.insert(id.clone())
                {
                    return Task::none();
                }
                let params = EventRef {
                    identity,
                    id: id.clone(),
                };
                Task::perform(
                    alone(self.socket.clone(), "event.delete", params),
                    move |r| msg(pane, FeedMsg::Deleted(identity, id.clone(), r)),
                )
            }
            FeedMsg::Deleted(identity, id, r) => {
                if !for_active(self, identity) {
                    return Task::none();
                }
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                home.pane_mut(pane).busy.remove(&id);
                match r {
                    Ok(_) => {
                        home.pane_mut(pane).confirm = None;
                        if let Notes::Loaded(list) = &mut home.pane_mut(pane).notes {
                            list.retain(|n| n.id != id);
                        }
                        match &mut home.pane_mut(pane).view {
                            View::Thread(th) => th.notes.retain(|(_, n)| n.id != id),
                            View::Profile(p) => p.notes.retain(|n| n.id != id),
                            View::Feed | View::Following(_) => {}
                        }
                        self.load_feed()
                    }
                    Err(Fail::Locked) => self.follow_vault(VaultState::Locked),
                    Err(e) => {
                        home.pane_mut(pane).error = Some(e.to_string());
                        Task::none()
                    }
                }
            }
            FeedMsg::OpenThread(id, reply) => {
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                if home.pane_mut(pane).posting() {
                    return Task::none();
                }
                home.pane_mut(pane).view = View::Thread(Thread {
                    id: id.clone(),
                    notes: Vec::new(),
                    more: false,
                    loading: true,
                    error: None,
                    reply_to: id.clone(),
                    reply: Compose::default(),
                });
                let load = self.load_thread(pane, id);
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
                let View::Thread(th) = &mut home.pane_mut(pane).view else {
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
                    && let View::Thread(th) = &mut home.pane_mut(pane).view
                {
                    th.reply_to = id;
                }
                iced::widget::operation::focus(REPLY_ID)
            }
            FeedMsg::OpenProfile(contact) => {
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                if home.pane_mut(pane).posting() {
                    return Task::none();
                }
                let Some(contact) = dm::contact(&contact) else {
                    return Task::none();
                };
                let mine = home.identities.iter().any(|i| i.npub == contact);
                let f = home.pane_mut(pane);
                f.from_following = match f.view {
                    View::Following(_) => true,
                    View::Profile(_) => f.from_following,
                    _ => false,
                };
                home.pane_mut(pane).view = View::Profile(Profile {
                    contact: contact.clone(),
                    who: None,
                    about: None,
                    banner: None,
                    followed: false,
                    muted: false,
                    mine,
                    loading: true,
                    busy: false,
                    error: None,
                    notes: Vec::new(),
                    next: None,
                    older: false,
                    fetching: !mine,
                    fetch_failed: false,
                });
                if home.pane_mut(pane).find.trim() == contact {
                    home.pane_mut(pane).find.clear();
                }
                let local = self.load_profile(pane, contact.clone());
                if mine {
                    return local;
                }
                Task::batch([local, self.fetch_profile(pane, contact)])
            }
            FeedMsg::ProfileFetched(identity, contact, r) => {
                if !for_active(self, identity) {
                    return Task::none();
                }
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                let View::Profile(p) = &mut home.pane_mut(pane).view else {
                    return Task::none();
                };
                if p.contact != contact {
                    return Task::none();
                }
                let was_fetching = std::mem::take(&mut p.fetching);
                match r {
                    // Read again: the name, about and notes the relays had. Any answer counts,
                    // also one from before a reopen (the reopen's own fetch was not needed).
                    Ok(true) => {
                        p.fetch_failed = false;
                        self.load_profile(pane, contact)
                    }
                    Err(Fail::Gone(e)) => self.lost(e),
                    Err(Fail::Locked) => self.follow_vault(VaultState::Locked),
                    // Nobody answered: said, never shown as an empty profile.
                    Ok(false) | Err(_) => {
                        p.fetch_failed |= was_fetching;
                        Task::none()
                    }
                }
            }
            FeedMsg::ProfileLoaded(identity, contact, r) => {
                if !for_active(self, identity) {
                    return Task::none();
                }
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                let own: Vec<String> = home.identities.iter().map(|i| i.npub.clone()).collect();
                let View::Profile(p) = &mut home.pane_mut(pane).view else {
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
                        p.banner = info
                            .banner
                            .as_deref()
                            .map(|b| Box::new(media::Attach::profile(&info.author.npub, true, b)));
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
                let View::Profile(p) = &mut home.pane_mut(pane).view else {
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
                    msg(
                        pane,
                        FeedMsg::ProfileSaved(identity, contact.clone(), r.map(|_| ())),
                    )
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
                let View::Profile(p) = &mut home.pane_mut(pane).view else {
                    return Task::none();
                };
                if p.contact != contact {
                    return Task::none();
                }
                p.busy = false;
                match r {
                    Ok(()) => Task::batch([self.load_profile(pane, contact), self.load_feed()]),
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
                        home.pane_mut(pane).error =
                            Some("That's too long for an npub or nprofile.".into());
                    } else {
                        home.pane_mut(pane).find = s;
                        home.pane_mut(pane).error = None;
                    }
                }
                Task::none()
            }
            FeedMsg::Browse(url) => {
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                let f = &mut home.discover;
                if pane != Pane::Discover || f.reading || f.posting() {
                    return Task::none();
                }
                // Choosing only selects: the pick list also changes on Ctrl+wheel, so reading
                // waits for the Read button.
                if f.relay.as_deref() != Some(url.as_str()) {
                    f.relay = Some(url);
                    f.notes = Notes::Loading;
                    f.next = None;
                    f.older = false;
                    f.error = None;
                }
                Task::none()
            }
            FeedMsg::Refresh => {
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                match home.discover.relay.clone() {
                    Some(url) if pane == Pane::Discover => self.read_relay(url),
                    _ => Task::none(),
                }
            }
            FeedMsg::Older => {
                let (Screen::Home(home), Some(conn)) = (&mut self.screen, &self.conn) else {
                    return Task::none();
                };
                let Some((identity, _)) = active(home) else {
                    return Task::none();
                };
                let f = home.pane_mut(pane);
                if let View::Profile(p) = &mut f.view {
                    let Some(cursor) = p.next.clone().filter(|_| !p.older) else {
                        return Task::none();
                    };
                    p.older = true;
                    let contact = p.contact.clone();
                    let params = AuthorPage {
                        identity,
                        pubkey: contact.clone(),
                        cursor: Some(cursor),
                        limit: Some(FEED_LIMIT),
                    };
                    return Task::perform(call(conn, "feed.author", params), move |r| {
                        msg(
                            pane,
                            FeedMsg::AuthorLoaded(identity, contact.clone(), true, r),
                        )
                    });
                }
                if pane == Pane::Home {
                    let full = matches!(&f.notes, Notes::Loaded(l) if l.len() >= WINDOW);
                    let busy = f.older || f.loading;
                    let Some(cursor) = f.next.clone().filter(|_| !busy && !full) else {
                        return Task::none();
                    };
                    f.older = true;
                    return home_page(
                        conn,
                        identity,
                        f.epoch,
                        Some(cursor),
                        FEED_LIMIT,
                        Load::More,
                    );
                }
                if pane != Pane::Discover || f.older {
                    return Task::none();
                }
                let (Some(url), Some(cursor)) = (f.relay.clone(), f.next.clone()) else {
                    return Task::none();
                };
                f.older = true;
                // With a cursor the daemon reads only what is stored: no relay read.
                let params = FeedPage {
                    identity,
                    url: Some(url.clone()),
                    cursor: Some(cursor),
                    limit: Some(FEED_LIMIT),
                };
                Task::perform(call(conn, "feed.relay", params), move |r| {
                    msg(pane, FeedMsg::RelayLoaded(identity, url.clone(), true, r))
                })
            }
            FeedMsg::PostedState(identity, epoch, r) => {
                if !for_active(self, identity) {
                    return Task::none();
                }
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                if r.as_ref().is_err_and(|e| matches!(e, Fail::Gone(_))) {
                    return self.lost(r.err().map(|e| e.to_string()).unwrap_or_default());
                }
                let f = &mut home.feed;
                // Only the feed it was posted in, and only while that note is still out of sight.
                if epoch != f.epoch || !f.older_window {
                    return Task::none();
                }
                let (words, failed) = posted_words(&r);
                let now = std::time::Instant::now();
                home.now = now;
                home.feed.posted = Some(Posted::new(words, failed, now));
                Task::none()
            }
            FeedMsg::ClosePosted => {
                if let Screen::Home(home) = &mut self.screen {
                    home.feed.posted = None;
                }
                Task::none()
            }
            // Closes when the newest notes have arrived (`Load::Window(true)`), not before: a
            // load that fails leaves it, and its button, where they were.
            FeedMsg::GoToPost => self.feed_update(Pane::Home, FeedMsg::Newest),
            FeedMsg::NextWindow | FeedMsg::Newest => {
                let (Screen::Home(home), Some(conn)) = (&mut self.screen, &self.conn) else {
                    return Task::none();
                };
                let Some((identity, _)) = active(home) else {
                    return Task::none();
                };
                let f = &mut home.feed;
                if pane != Pane::Home || f.older || f.loading {
                    return Task::none();
                }
                let (cursor, newest) = match m {
                    FeedMsg::NextWindow => match f.next.clone() {
                        Some(c) => (Some(c), false),
                        None => return Task::none(),
                    },
                    _ => (None, true),
                };
                f.older = true;
                home_page(
                    conn,
                    identity,
                    f.epoch,
                    cursor,
                    FEED_LIMIT,
                    Load::Window(newest),
                )
            }
            FeedMsg::RelayLoaded(identity, url, more, r) => {
                if !for_active(self, identity) {
                    return Task::none();
                }
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                let me = identity_npub(home);
                let f = &mut home.discover;
                // An answer for a relay no longer browsed is dropped.
                if f.relay.as_deref() != Some(url.as_str()) {
                    return Task::none();
                }
                if more {
                    f.older = false;
                } else {
                    f.reading = false;
                }
                match r {
                    Ok(page) => {
                        let new = page.notes.into_iter().map(|n| note_view(n, &me));
                        match (&mut f.notes, more) {
                            (Notes::Loaded(list), true) => append(list, new),
                            (notes, _) => *notes = Notes::Loaded(new.collect()),
                        }
                        f.next = page.next;
                    }
                    Err(Fail::Gone(e)) => return self.lost(e),
                    Err(Fail::Locked) => return self.follow_vault(VaultState::Locked),
                    Err(e) if matches!(f.notes, Notes::Loading) => {
                        f.notes = Notes::Failed(e.to_string());
                    }
                    Err(e) => f.error = Some(e.to_string()),
                }
                Task::none()
            }
            FeedMsg::AuthorLoaded(identity, contact, more, r) => {
                if !for_active(self, identity) {
                    return Task::none();
                }
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                let me = identity_npub(home);
                let View::Profile(p) = &mut home.pane_mut(pane).view else {
                    return Task::none();
                };
                if p.contact != contact {
                    return Task::none();
                }
                if more {
                    p.older = false;
                }
                match r {
                    Ok(page) => {
                        let new = page.notes.into_iter().map(|n| note_view(n, &me));
                        if more {
                            append(&mut p.notes, new);
                        } else {
                            p.notes = new.collect();
                        }
                        p.next = page.next;
                    }
                    Err(Fail::Gone(e)) => return self.lost(e),
                    Err(Fail::Locked) => return self.follow_vault(VaultState::Locked),
                    Err(e) => p.error = Some(e.to_string()),
                }
                Task::none()
            }
            FeedMsg::OpenFollowing => {
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                let f = home.pane_mut(pane);
                if pane != Pane::Home || f.posting() {
                    return Task::none();
                }
                f.view = View::Following(Following {
                    loading: true,
                    ..Following::default()
                });
                f.from_following = false;
                self.load_following(pane)
            }
            FeedMsg::FollowingLoaded(identity, asked, r) => {
                if !for_active(self, identity) {
                    return Task::none();
                }
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                let View::Following(fl) = &mut home.pane_mut(pane).view else {
                    return Task::none();
                };
                if fl.asked != asked {
                    return Task::none();
                }
                fl.loading = false;
                match r {
                    Ok((follows, mutes)) => {
                        fl.follows = follows.into_iter().map(dm::Who::from).collect();
                        fl.mutes = mutes.into_iter().map(dm::Who::from).collect();
                        fl.error = None;
                    }
                    Err(Fail::Gone(e)) => return self.lost(e),
                    Err(Fail::Locked) => return self.follow_vault(VaultState::Locked),
                    Err(e) => fl.error = Some(e.to_string()),
                }
                Task::none()
            }
            FeedMsg::Back => {
                let Screen::Home(home) = &mut self.screen else {
                    return Task::none();
                };
                let f = home.pane_mut(pane);
                if f.posting() {
                    return Task::none();
                }
                // Back to Following, read again: a follow or mute may have changed there.
                if std::mem::take(&mut f.from_following) && matches!(f.view, View::Profile(_)) {
                    f.view = View::Following(Following {
                        loading: true,
                        ..Following::default()
                    });
                    return self.load_following(pane);
                }
                f.view = View::Feed;
                Task::none()
            }
        }
    }

    fn composer(&mut self, pane: Pane, target: Target) -> Option<&mut Compose> {
        let Screen::Home(home) = &mut self.screen else {
            return None;
        };
        let f = home.pane_mut(pane);
        match (target, &mut f.view) {
            (Target::Note, _) => Some(&mut f.compose),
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
    let open = match &mut f.view {
        View::Thread(th) => th.notes.iter_mut().map(|(_, n)| n).collect::<Vec<_>>(),
        View::Profile(p) => p.notes.iter_mut().collect(),
        View::Feed | View::Following(_) => Vec::new(),
    };
    list.chain(open)
}

/// A next page, minus notes already shown (new ones may have shifted the cursor's window).
pub fn append(list: &mut Vec<NoteView>, page: impl Iterator<Item = NoteView>) {
    let seen: HashSet<String> = list.iter().map(|n| n.id.clone()).collect();
    list.extend(page.filter(|n| !seen.contains(&n.id)));
}

pub const REPLY_ID: &str = "reply";

// ---- view ----

pub fn view<'a>(home: &'a Home, pane: Pane, accent: Color) -> Element<'a, Message> {
    let Some(me) = home.identities.get(home.active) else {
        return label(
            "Create an identity first: open the identity switcher, then Manage identities.",
        )
        .color(t::QUIET)
        .into();
    };
    let f = home.pane(pane);
    let content: Element<'_, Message> = match (&f.view, pane) {
        (View::Feed, Pane::Home) => feed_view(f, &home.media, me, accent),
        (View::Feed, Pane::Discover) => discover_view(home, f, accent),
        (View::Thread(th), _) => thread_view(f, &home.media, th, me, accent),
        (View::Profile(p), _) => profile_view(f, &home.media, p, accent),
        (View::Following(fl), _) => following_view(f, fl, accent),
    };
    let list = scrollable(
        container(container(content).max_width(t::COLUMN))
            .padding([t::S3, t::S4])
            .width(Length::Fill),
    )
    .id(SCROLL_ID)
    .height(Length::Fill);
    match (&f.posted, pane, &f.view) {
        (Some(p), Pane::Home, View::Feed) => {
            let busy = f.older || f.loading;
            iced::widget::stack![list, posted_banner(p, busy, home.now, accent)].into()
        }
        _ => list.into(),
    }
}

/// The confirmation, over the top of the list: the list under it doesn't move.
fn posted_banner<'a>(
    p: &Posted,
    busy: bool,
    now: std::time::Instant,
    accent: Color,
) -> Element<'a, Message> {
    let alpha: f32 = p.shown.interpolate(0.0, 1.0, now);
    let drop: f32 = p.shown.interpolate(-12.0, 0.0, now);
    let tone = if p.failed { t::FAILED } else { accent };
    let fade = move |c: Color| Color {
        a: c.a * alpha,
        ..c
    };
    let body = row![
        label(p.words.clone())
            .size(t::META)
            .color(fade(if p.failed { t::FAILED } else { t::TEXT }))
            .width(Length::Fill),
        button(label("Go to it").size(t::META).color(fade(t::TEXT)))
            .padding([t::S1, t::S3])
            .style(t::rail_item(false, tone))
            .on_press_maybe((!busy).then_some(msg(Pane::Home, FeedMsg::GoToPost))),
        button(label("×").size(t::META).color(fade(t::QUIET)))
            .padding([t::S1, t::S2])
            .style(t::rail_item(false, tone))
            .on_press(msg(Pane::Home, FeedMsg::ClosePosted)),
    ]
    .spacing(t::S2)
    .align_y(Alignment::Center);
    let card = container(body)
        .padding([t::S2, t::S3])
        .max_width(480)
        .style(move |_: &iced::Theme| container::Style {
            background: Some(fade(t::RAISED).into()),
            border: iced::Border {
                color: fade(tone),
                width: 1.0,
                radius: t::RADIUS.into(),
            },
            ..container::Style::default()
        });
    // Opaque: a click on its words must never reach a Like or the composer under it.
    container(iced::widget::opaque(card))
        .width(Length::Fill)
        .center_x(Length::Fill)
        .padding(iced::Padding {
            top: (t::S3 + drop).max(0.0),
            ..iced::Padding::ZERO
        })
        .into()
}

fn composer<'a>(
    pane: Pane,
    c: &'a Compose,
    target: Target,
    placeholder: String,
    accent: Color,
    id: &'static str,
) -> Element<'a, Message> {
    let can = !c.posting && postable(c, target);
    let post = can.then_some(msg(pane, FeedMsg::Post(target)));
    let binding_post = post.clone();
    let editor = text_editor(&c.content)
        .id(id)
        .placeholder(placeholder)
        .on_action(move |a| msg(pane, FeedMsg::Edit(target, EditAction(a))))
        .key_binding(move |kp| {
            if kp.modifiers.command() && matches!(kp.key.as_ref(), Key::Named(Named::Enter)) {
                binding_post.clone().map(text_editor::Binding::Custom)
            } else {
                text_editor::Binding::from_key_press(kp)
            }
        })
        .min_height(72.0)
        .max_height(240.0)
        .wrapping(iced::widget::text::Wrapping::WordOrGlyph)
        .padding(t::S2)
        .size(t::BODY)
        .style(t::editor(accent));
    let mut col = column![editor].spacing(t::S1);
    if target == Target::Note {
        col = col.push(media::picks_view(
            &c.picks,
            MAX_IMAGES,
            media::Words::Alt,
            c.posting,
            move |m| msg(pane, FeedMsg::Picks(m)),
            accent,
        ));
        if !c.picks.is_empty() {
            col = col.push(
                iced::widget::checkbox(c.picture)
                    .label("Picture post: images first, with a title")
                    .size(16)
                    .text_size(t::META)
                    .style(t::check(accent))
                    .on_toggle_maybe(
                        (!c.posting).then_some(move |on| msg(pane, FeedMsg::PictureMode(on))),
                    ),
            );
        }
        if c.picture {
            let field = |hint: &'static str, v: &'a String, f: fn(text::Hidden) -> FeedMsg| {
                let mut i = text_input(hint, v)
                    .padding(t::S1)
                    .size(t::META)
                    .style(t::input(accent));
                if !c.posting {
                    i = i.on_input(move |s| msg(pane, f(text::Hidden(s))));
                }
                i
            };
            col = col
                .push(field("Title (required)", &c.title, FeedMsg::Title))
                .push(field(
                    "Content warning (optional): shown instead, images load only on a click",
                    &c.warning,
                    FeedMsg::Warning,
                ));
        }
    }
    if let Some(e) = &c.error {
        col = col.push(label(e.clone()).size(t::META).color(t::FAILED));
    }
    col.push(
        row![
            label(if c.posting && !c.picks.is_empty() {
                "Posting: uploading over Tor, then proof of work…"
            } else if c.posting {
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

fn feed_view<'a>(
    f: &'a Feed,
    m: &'a media::Media,
    me: &'a Ident,
    accent: Color,
) -> Element<'a, Message> {
    let find = contact(&f.find);
    let pane = f.pane;
    let mut col = Column::new().spacing(t::S3).push(composer(
        pane,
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
                .on_input(move |s| msg(pane, FeedMsg::FindInput(s)))
                .on_submit_maybe(find.clone().map(|c| msg(pane, FeedMsg::OpenProfile(c))))
                .padding(t::S2)
                .size(t::META)
                .style(t::input(accent)),
            button(label("Open").size(t::META))
                .padding([t::S1, t::S3])
                .style(t::rail_item(false, accent))
                .on_press_maybe(find.map(|c| msg(pane, FeedMsg::OpenProfile(c)))),
            button(label("Following").size(t::META))
                .padding([t::S1, t::S3])
                .style(t::rail_item(false, accent))
                .on_press_maybe((!f.posting()).then_some(msg(pane, FeedMsg::OpenFollowing))),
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
        Notes::Loaded(notes) => Column::with_children(
            notes
                .iter()
                .map(|n| note(f, m, Place::Followed, n, 0, accent)),
        )
        .spacing(t::S4)
        .into(),
    };
    if f.older_window {
        col = col.push(
            row![
                label("Showing older notes.").size(t::META).color(t::QUIET),
                button(label("Back to newest").size(t::META))
                    .padding([t::S1, t::S3])
                    .style(t::rail_item(false, accent))
                    .on_press_maybe((!f.older).then_some(msg(pane, FeedMsg::Newest))),
            ]
            .spacing(t::S2)
            .align_y(Alignment::Center),
        );
    }
    col.push(body).push(home_footer(f, accent)).into()
}

/// The end of Home's list: older notes load by themselves as it comes near (the button is
/// there too); past `WINDOW` notes, "Show older notes" moves the window on.
fn home_footer<'a>(f: &Feed, accent: Color) -> Element<'a, Message> {
    let Notes::Loaded(list) = &f.notes else {
        return Space::new().into();
    };
    if f.next.is_none() {
        return Space::new().into();
    }
    let pane = f.pane;
    if list.len() >= WINDOW {
        return button(
            label(if f.older {
                "Loading…"
            } else {
                "Show older notes"
            })
            .size(t::META),
        )
        .padding([t::S1, t::S3])
        .style(t::rail_item(false, accent))
        .on_press_maybe((!f.older).then_some(msg(pane, FeedMsg::NextWindow)))
        .into();
    }
    // Keyed by the length and cursor: after each page it fires again while the end stays in
    // view (a page of notes already shown still moves the cursor).
    sensor(older(pane, true, f.older, accent))
        .key((list.len(), f.next.clone()))
        .anticipate(AHEAD)
        .on_show(move |_| msg(pane, FeedMsg::Older))
        .into()
}

fn thread_view<'a>(
    f: &'a Feed,
    m: &'a media::Media,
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
        // A thread holds replies from anyone: their images wait for a click, ours do not.
        let at = if n.mine {
            place(f.pane)
        } else {
            Place::Stranger
        };
        col = col.push(note(f, m, at, n, *depth, accent));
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
        f.pane,
        &th.reply,
        Target::Reply,
        placeholder,
        accent,
        REPLY_ID,
    ))
    .into()
}

fn profile_view<'a>(
    f: &'a Feed,
    m: &'a media::Media,
    p: &'a Profile,
    accent: Color,
) -> Element<'a, Message> {
    let pane = f.pane;
    let mut col = Column::new().spacing(t::S3).push(back(f));
    if p.loading && p.who.is_none() {
        col = col.push(label("Loading the profile…").color(t::QUIET));
    }
    if let Some(w) = &p.who {
        // Their own and followed profiles load like the home feed; strangers' wait for a click.
        let at = if p.followed || p.mine {
            place(pane)
        } else {
            Place::Stranger
        };
        if let Some(b) = &p.banner {
            col = col.push(media::card(m, b, at, accent));
        }
        let mut head = row![identicon(&w.npub, 40.0, None)]
            .spacing(t::S3)
            .align_y(Alignment::Center);
        if let Some(pic) = &w.picture {
            head = head.push(media::avatar(m, pic, 40.0, at));
        }
        let mut names = Column::new().spacing(2);
        names = names.push(match &w.name {
            Some(n) => name(label(n).font(t::SANS_BOLD).size(t::TITLE)),
            // App words in the quiet colour, never in the name's style.
            None if p.fetching => label("Looking for their name…")
                .size(t::TITLE)
                .color(t::QUIET)
                .into(),
            None => name(label("No name").font(t::SANS_BOLD).size(t::TITLE)),
        });
        names = names.push(
            label(&w.fingerprint)
                .font(t::MONO)
                .size(t::META)
                .color(t::QUIET),
        );
        head = head.push(names);
        col = col.push(head);
        if let Some(load) = w
            .picture
            .as_ref()
            .and_then(|pic| media::load_button(m, pic, "Load profile picture", accent))
        {
            col = col.push(load);
        }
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
                    .on_press_maybe((!p.busy).then_some(msg(pane, m)))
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
                    write(&p.contact, accent),
                ]
                .spacing(t::S2),
            );
            col = col.push(
                label("Their notes appear in your feed once you follow them.")
                    .size(t::META)
                    .color(t::QUIET),
            );
        }
    }
    if let Some(e) = &p.error {
        col = col.push(label(e.clone()).size(t::META).color(t::FAILED));
    }
    if p.fetching {
        col = col.push(label("Looking on relays…").size(t::META).color(t::QUIET));
    } else if p.fetch_failed {
        col = col.push(
            label("Couldn't reach relays for more.")
                .size(t::META)
                .color(t::QUIET),
        );
    }
    if p.who.is_some() {
        col = col
            .push(rule::horizontal(1).style(line_rule))
            .push(label("Notes on this device").font(t::SANS_BOLD));
        if p.notes.is_empty() && !p.loading {
            col = col.push(
                label(if p.mine {
                    "Nothing written as this identity yet."
                } else {
                    "None yet. Following them, or browsing a relay they post to in Discover, \
                     brings their notes here."
                })
                .size(t::META)
                .color(t::QUIET)
                .line_height(t::LEADING),
            );
        }
        let at = if p.followed || p.mine {
            place(pane)
        } else {
            Place::Stranger
        };
        for n in &p.notes {
            col = col.push(note(f, m, at, n, 0, accent));
        }
        col = col.push(older(pane, p.next.is_some(), p.older, accent));
    }
    col.into()
}

/// "Older notes", while there are any.
fn older<'a>(pane: Pane, more: bool, loading: bool, accent: Color) -> Element<'a, Message> {
    if !more {
        return Space::new().into();
    }
    button(label(if loading { "Loading…" } else { "Older notes" }).size(t::META))
        .padding([t::S1, t::S3])
        .style(t::rail_item(false, accent))
        .on_press_maybe((!loading).then_some(msg(pane, FeedMsg::Older)))
        .into()
}

/// Discover: pick one of the identity's relays and read its recent notes.
fn discover_view<'a>(home: &'a Home, f: &'a Feed, accent: Color) -> Element<'a, Message> {
    let m = &home.media;
    let pane = f.pane;
    let urls: Vec<String> = home.relays.list.iter().map(|r| r.url.clone()).collect();
    let mut col = Column::new().spacing(t::S3);
    if home.relays.loaded && urls.is_empty() {
        return col
            .push(
                label("Add a relay on Relays first; Discover reads one of this identity's relays.")
                    .color(t::QUIET)
                    .line_height(t::LEADING),
            )
            .into();
    }
    let can_pick = !f.reading && !f.posting();
    col = col.push(
        row![
            label("Browse a relay").font(t::SANS_BOLD),
            iced::widget::pick_list(urls, f.relay.clone(), move |u| {
                msg(pane, FeedMsg::Browse(u))
            })
            .placeholder("Choose a relay")
            .font(t::MONO)
            .text_size(t::META)
            .padding(t::S2)
            .width(Length::Fill),
            button(label("Read").size(t::META))
                .padding([t::S1, t::S3])
                .style(t::rail_item(false, accent))
                .on_press_maybe(
                    (can_pick && f.relay.is_some()).then_some(msg(pane, FeedMsg::Refresh))
                ),
        ]
        .spacing(t::S3)
        .align_y(Alignment::Center),
    );
    col = col.push(
        label(
            "Recent notes from anyone on this relay, newest first; strangers show only with \
             proof of work. Reading it uses a separate circuit and doesn't tell the relay who \
             you are.",
        )
        .size(t::META)
        .color(t::QUIET)
        .line_height(t::LEADING),
    );
    if f.reading {
        col = col.push(
            label("Reading the relay over Tor…")
                .size(t::META)
                .color(t::QUEUED),
        );
    }
    if let Some(e) = &f.error {
        col = col.push(label(e.clone()).size(t::META).color(t::FAILED));
    }
    col = col.push(rule::horizontal(1).style(line_rule));
    if f.relay.is_none() {
        return col
            .push(
                label("Choose a relay, then Read, to see what's being posted there.")
                    .color(t::QUIET),
            )
            .into();
    }
    let body: Element<'_, Message> = match &f.notes {
        Notes::Loading if !f.reading => label("Press Read to fetch this relay's recent notes.")
            .color(t::QUIET)
            .into(),
        Notes::Loading => Space::new().into(),
        Notes::Failed(e) => label(e.clone()).color(t::FAILED).into(),
        Notes::Loaded(notes) if notes.is_empty() => label(
            "Nothing from this relay yet. It may be unreachable or quiet; try Read again later.",
        )
        .color(t::QUIET)
        .line_height(t::LEADING)
        .into(),
        Notes::Loaded(notes) => Column::with_children(
            notes
                .iter()
                .map(|n| note(f, m, Place::Stranger, n, 0, accent)),
        )
        .spacing(t::S4)
        .into(),
    };
    col.push(body)
        .push(older(pane, f.next.is_some(), f.older, accent))
        .into()
}

// shortcut: every follow and mute in one column, unpaged (the daemon sends the whole list);
// page it like the feed if lists grow to thousands.
fn following_view<'a>(f: &'a Feed, fl: &'a Following, accent: Color) -> Element<'a, Message> {
    let pane = f.pane;
    let mut col = Column::new()
        .spacing(t::S3)
        .push(back(f))
        .push(
            label("Following and muted")
                .size(t::TITLE)
                .font(t::SANS_BOLD),
        )
        .push(
            label(
                "Who you follow and mute stays on this device. ungov never publishes it, so \
                 there is no followers list either.",
            )
            .size(t::META)
            .color(t::QUIET)
            .line_height(t::LEADING),
        );
    if let Some(e) = &fl.error {
        return col
            .push(label(e.clone()).size(t::META).color(t::FAILED))
            .into();
    }
    if fl.loading {
        return col.push(label("Loading…").color(t::QUIET)).into();
    }
    let sections = [
        (
            "Following",
            &fl.follows,
            "Nobody yet. Paste someone's npub or nprofile into Find to follow them.",
        ),
        ("Muted", &fl.mutes, "Nobody is muted."),
    ];
    for (title, list, empty) in sections {
        let mut part = Column::new()
            .spacing(t::S1)
            .push(label(format!("{title} ({})", list.len())).font(t::SANS_BOLD));
        if list.is_empty() {
            part = part.push(label(empty).size(t::META).color(t::QUIET));
        }
        for w in list {
            part = part.push(person(pane, w, title == "Following", accent));
        }
        col = col.push(part);
    }
    col.into()
}

/// One person: identicon, name and fingerprint; opens their profile (Follow and Mute live there).
/// `write_to`: with a Message button (Following; not offered for someone muted).
fn person<'a>(pane: Pane, w: &'a dm::Who, write_to: bool, accent: Color) -> Element<'a, Message> {
    let open = button(
        row![
            identicon(&w.npub, 28.0, None),
            column![
                name(label(w.name.as_deref().unwrap_or("No name")).font(t::SANS_BOLD)),
                label(&w.fingerprint)
                    .font(t::MONO)
                    .size(t::META)
                    .color(t::QUIET)
                    .wrapping(iced::widget::text::Wrapping::None),
            ]
            .spacing(2),
        ]
        .spacing(t::S2)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding(t::S2)
    .style(t::rail_item(false, accent))
    .on_press(msg(pane, FeedMsg::OpenProfile(w.npub.clone())));
    let mut r = row![open].spacing(t::S2);
    if write_to {
        r = r.push(write(&w.npub, accent));
    }
    r.spacing(t::S2).align_y(Alignment::Center).into()
}

/// "Message": the Messages tab, on a conversation with `contact`, as the active identity.
fn write<'a>(contact: &str, accent: Color) -> Element<'a, Message> {
    button(label("Message").size(t::META))
        .padding([t::S1, t::S3])
        .style(t::rail_item(false, accent))
        .on_press(Message::Write(contact.to_owned()))
        .into()
}

fn back<'a>(f: &Feed) -> Element<'a, Message> {
    let pane = f.pane;
    button(label("← Back").size(t::META))
        .padding([t::S1, t::S2])
        .style(t::rail_item(false, t::QUIET))
        .on_press_maybe((!f.posting()).then_some(msg(pane, FeedMsg::Back)))
        .into()
}

/// Discover shows strangers: images there always wait for a click (the daemon also refuses
/// to load a stranger's image without one).
fn place(pane: Pane) -> Place {
    match pane {
        Pane::Home => Place::Followed,
        Pane::Discover => Place::Stranger,
    }
}

/// `at`: whether images here may load without a click (followed) or not (strangers).
fn note<'a>(
    f: &'a Feed,
    m: &'a media::Media,
    at: Place,
    n: &'a NoteView,
    depth: usize,
    accent: Color,
) -> Element<'a, Message> {
    let pane = f.pane;
    let author = button({
        let mut head = row![identicon(&n.npub, 20.0, None)]
            .spacing(t::S2)
            .align_y(Alignment::Center);
        if let Some(p) = &n.picture {
            head = head.push(media::avatar(m, p, 20.0, at));
        }
        if let Some(who) = &n.name {
            head = head.push(name(label(who).font(t::SANS_BOLD)));
        }
        head.push(
            label(&n.fingerprint)
                .font(t::MONO)
                .size(t::META)
                .color(t::QUIET)
                .wrapping(iced::widget::text::Wrapping::None),
        )
    })
    .padding(0)
    .style(|_, _| button::Style {
        text_color: t::TEXT,
        ..button::Style::default()
    })
    .on_press(msg(pane, FeedMsg::OpenProfile(n.npub.clone())));
    let head = row![
        author,
        label(ago(n.created_at))
            .size(t::META)
            .color(t::QUIET)
            .wrapping(iced::widget::text::Wrapping::None)
    ]
    .spacing(t::S2)
    .align_y(Alignment::Center);

    let busy = f.busy.contains(&n.id);
    let action = |text: String, m: Option<FeedMsg>| {
        button(label(text).size(t::META))
            .padding([2.0, t::S2])
            .style(t::rail_item(false, accent))
            .on_press_maybe(m.map(|m| msg(pane, m)))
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

    let mut col = column![head].spacing(t::S1);
    if let Some(title) = &n.title {
        col = col.push(user(
            label(title)
                .size(t::BODY)
                .font(t::SANS_BOLD)
                .wrapping(iced::widget::text::Wrapping::WordOrGlyph)
                .width(Length::Fill),
        ));
    }
    let images = (!n.media.is_empty()).then(|| {
        Column::with_children(n.media.iter().map(|a| media::card(m, a, at, accent))).spacing(t::S2)
    });
    let content = (!n.content.is_empty()).then(|| {
        user(
            // Fill: the default alignment follows the text's direction (right-to-left on the right).
            label(&n.content)
                .size(t::BODY)
                .line_height(t::LEADING)
                .wrapping(iced::widget::text::Wrapping::WordOrGlyph)
                .width(Length::Fill),
        )
    });
    // A picture post leads with its images; a note with its words.
    let (first, second) = if n.picture_post {
        (images.map(Element::from), content)
    } else {
        (content, images.map(Element::from))
    };
    for part in [first, second].into_iter().flatten() {
        col = col.push(part);
    }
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
                            .on_press_maybe(
                                (!busy).then(|| msg(pane, FeedMsg::Delete(n.id.clone())))
                            ),
                        button(label("Keep"))
                            .padding([t::S1, t::S3])
                            .style(t::rail_item(false, accent))
                            .on_press(msg(pane, FeedMsg::AskDelete(None))),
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

#[cfg(test)]
mod compose_tests {
    use super::*;

    #[test]
    fn what_can_be_posted() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("a.png");
        std::fs::write(&f, b"x").unwrap();
        let mut c = Compose::default();
        assert!(!postable(&c, Target::Note));
        c.picks
            .update(media::PickMsg::Path(f.to_str().unwrap().into()), MAX_IMAGES);
        c.picks.update(media::PickMsg::Add, MAX_IMAGES);
        // Images alone make a note; replies need words.
        assert!(postable(&c, Target::Note));
        assert!(!postable(&c, Target::Reply));
        // A picture post needs its title.
        c.picture = true;
        assert!(!postable(&c, Target::Note));
        c.title = "Dusk".into();
        assert!(postable(&c, Target::Note));
    }
}
