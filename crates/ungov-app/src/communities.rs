//! Communities tab (guide 11.4, 12.2; phase 7): public client-moderated communities (NIP-72 +
//! NIP-22 + NIP-56). Communities are public, never private; moderation is strictly a local
//! client-side view and never deletes stored posts. Every outside string is sanitised once on
//! arrival (`text.rs`) and clipped to its own box.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};

use iced::keyboard::{Key, key::Named};
use iced::widget::{
    Column, Space, button, column, container, row, rule, scrollable, text as label, text_editor,
    text_input,
};
use iced::{Alignment, Border, Color, Element, Length, Task};
use ungov_ipc::{
    Communities as CommunityList, CommunityApprove, CommunityCreate, CommunityCreated,
    CommunityDetail, CommunityDiscover, CommunityInfo, CommunityModeratorSet, CommunityPage,
    CommunityPost, CommunityPostPublish, CommunityPosts, CommunityRef, CommunityReport,
    CommunityThread, CommunityThreadRef, CommunityViewSet, CommunityVote, Delivery, EventRef,
    IdentityRef, ModerationView, Published, ReportReason, UploadPurpose, VaultState, Vote,
};

use crate::dm::{self, Draft, Who};
use crate::feed::{EditAction, MAX_NOTE};
use crate::media::{self, Place};
use crate::theme as t;
use crate::{
    App, Fail, Home, Ident, Message, NAME_CHARS, NOTE_CHARS, NOTE_LINES, REASON_CHARS, Screen, ago,
    alone, call, identicon, line_rule, name, text, user,
};

pub const OPEN_ID: &str = "community-open";
pub const POST_COMPOSE_ID: &str = "community-post-compose";
pub const REPLY_COMPOSE_ID: &str = "community-reply-compose";
pub const MOD_INPUT_ID: &str = "community-mod-input";
pub const REPORT_NOTE_ID: &str = "community-report-note";

const PAGE_LIMIT: u32 = 50;
/// Largest single `community.posts` page the core returns (`social::MAX_PAGE`).
const MAX_REFRESH_POSTS: usize = 100;
/// Bounded post window in memory (guide 12.1).
pub const WINDOW: usize = 300;
/// Deeper replies draw at this indentation depth with a numeric depth badge so narrow windows stay usable.
const MAX_INDENT_DEPTH: u32 = 6;
const DESC_CHARS: usize = 1024;
const DESC_LINES: usize = 12;
const RELAY_CHARS: usize = 256;
const OPEN_CHARS: usize = 1500;
const REPORT_NOTE_CHARS: usize = 1024;
const CREATE_LIST_CHARS: usize = 4096;

/// Honest notices shown consistently across the tab (guide 11.4).
pub const PUBLIC_NOTICE: &str = "Communities are public. Everyone on these relays can read posts, replies, votes and moderation actions.";
pub const MODERATION_NOTICE: &str =
    "Moderation only filters your view on this device; no post is ever deleted.";

/// Globally monotonic epoch so switching identities, locking/unlocking, or selecting another
/// community never lets an earlier response collide with a fresh state (matches `FeedEpoch`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommEpoch(pub u64);

impl CommEpoch {
    pub fn next() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        CommEpoch(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}

impl Default for CommEpoch {
    fn default() -> Self {
        Self::next()
    }
}

#[derive(Default)]
pub struct Communities {
    pub list: Vec<Summary>,
    pub list_more: bool,
    pub loaded: bool,
    pub loading: bool,
    pub discovering: bool,
    pub error: Option<String>,
    pub notice: Option<String>,
    /// Paste `naddr1…` or `34550:<hex>:<d>` to open directly.
    pub open_input: String,
    /// Currently open community coordinate (`"34550:<hex>:<d>"`), or `naddr1…` until `detail` lands.
    pub selected: Option<String>,
    pub detail: Option<Detail>,
    pub detail_loading: bool,
    pub posts: Vec<Post>,
    pub next: Option<String>,
    pub posts_loading: bool,
    pub older_loading: bool,
    pub fetching: bool,
    pub join_busy: bool,
    pub view_busy: bool,
    pub confirm_leave: bool,
    pub copied_naddr: bool,
    pub compose: Compose,
    /// Posts with a vote, approval, report or deletion in flight.
    pub busy_posts: HashSet<String>,
    pub report_form: Option<ReportForm>,
    pub confirm_delete: Option<String>,
    pub pane: Pane,
    /// Tab-wide monotonic epoch (unique per `Communities` instance; guards list/discover/create).
    pub tab_epoch: CommEpoch,
    /// Selected-community monotonic epoch (bumped on every community switch).
    pub epoch: CommEpoch,
}

#[derive(Default)]
pub enum Pane {
    #[default]
    Empty,
    Posts,
    Thread(ThreadPane),
    Moderators(ModsPane),
    Create(CreateForm),
}

/// Sanitised community summary for the sidebar and header.
#[derive(Clone)]
pub struct Summary {
    pub id: String,
    pub naddr: String,
    pub d: String,
    pub owner: Who,
    pub name: String,
    pub description: String,
    pub relays: Vec<String>,
    pub moderator_count: u32,
    pub view: ModerationView,
    pub joined: bool,
}

impl Summary {
    pub fn from(c: CommunityInfo) -> Self {
        let d = text::line(&c.d, NAME_CHARS);
        let name = text::line(&c.name, NAME_CHARS);
        let name = if name.is_empty() { d.clone() } else { name };
        Summary {
            id: c.id,
            naddr: c.naddr,
            d,
            owner: Who::from(c.owner),
            name,
            description: text::block(&c.description, DESC_CHARS, DESC_LINES),
            relays: c
                .relays
                .into_iter()
                .map(|r| text::line(&r, RELAY_CHARS))
                .filter(|r| !r.is_empty())
                .collect(),
            moderator_count: c.moderator_count,
            view: c.view,
            joined: c.joined,
        }
    }
}

/// Sanitised community detail with moderator lists.
pub struct Detail {
    pub info: Summary,
    pub definition_moderators: Vec<Who>,
    pub trusted_moderators: Vec<Who>,
}

impl Detail {
    pub fn from(d: CommunityDetail) -> Self {
        Detail {
            info: Summary::from(d.info),
            definition_moderators: d.definition_moderators.into_iter().map(Who::from).collect(),
            trusted_moderators: d.trusted_moderators.into_iter().map(Who::from).collect(),
        }
    }
}

/// Sanitised community post or nested reply.
#[derive(Clone)]
pub struct Post {
    pub id: String,
    pub author: Who,
    pub created_at: u64,
    pub content: String,
    pub truncated: bool,
    pub depth: u32,
    pub score_followed: i64,
    pub score_total_unverified: i64,
    pub upvotes_total_unverified: u32,
    pub downvotes_total_unverified: u32,
    pub my_vote: Vote,
    pub replies_total_unverified: u32,
    pub approved: bool,
    pub reported: bool,
    pub delivery: Option<Delivery>,
    pub media: Vec<media::Attach>,
}

impl Post {
    pub fn from(p: CommunityPost) -> Self {
        let media = p
            .media
            .iter()
            .map(|m| media::Attach::public(&p.id, m, p.content_warning.as_deref()))
            .collect();
        Post {
            media,
            id: p.id,
            author: Who::from(p.author),
            created_at: p.created_at,
            content: text::block(&p.content, NOTE_CHARS, NOTE_LINES),
            truncated: p.truncated,
            depth: p.depth,
            score_followed: p.score_followed,
            score_total_unverified: p.score_total_unverified,
            upvotes_total_unverified: p.upvotes_total_unverified,
            downvotes_total_unverified: p.downvotes_total_unverified,
            my_vote: p.my_vote,
            replies_total_unverified: p.replies_total_unverified,
            approved: p.approved,
            reported: p.reported,
            delivery: p.delivery,
        }
    }
}

#[derive(Default)]
pub struct Compose {
    pub content: text_editor::Content,
    pub sending: bool,
    pub error: Option<String>,
    /// Images for a new post (not replies).
    pub picks: media::Picks,
}

pub struct ThreadPane {
    pub post_id: String,
    pub root: String,
    pub posts: Vec<Post>,
    pub more: bool,
    pub loading: bool,
    pub error: Option<String>,
    /// Post or reply the reply box answers.
    pub reply_to: String,
    pub reply: Compose,
}

#[derive(Default)]
pub struct ModsPane {
    pub input: String,
    pub busy: bool,
    pub error: Option<String>,
}

#[derive(Default)]
pub struct CreateForm {
    pub d: String,
    pub name: String,
    pub description: Draft,
    pub moderators: String,
    pub relays: String,
    pub busy: bool,
    pub error: Option<String>,
}

pub struct ReportForm {
    pub post_id: String,
    pub reason: ReportReason,
    pub note: Draft,
    pub busy: bool,
    pub error: Option<String>,
}

/// Partition definition vs local trusted moderators for the Moderators pane.
pub struct ModSplit<'a> {
    /// `(who, from_definition)`: `true` if declared by the community owner, `false` if added locally.
    pub trusted: Vec<(&'a Who, bool)>,
    /// Definition moderators locally removed by this identity.
    pub removed: Vec<&'a Who>,
}

pub fn split_moderators<'a>(def: &'a [Who], trusted: &'a [Who]) -> ModSplit<'a> {
    let def_set: HashSet<&str> = def.iter().map(|w| w.npub.as_str()).collect();
    let trusted_set: HashSet<&str> = trusted.iter().map(|w| w.npub.as_str()).collect();
    let out_trusted = trusted
        .iter()
        .map(|w| (w, def_set.contains(w.npub.as_str())))
        .collect();
    let out_removed = def
        .iter()
        .filter(|w| !trusted_set.contains(w.npub.as_str()))
        .collect();
    ModSplit {
        trusted: out_trusted,
        removed: out_removed,
    }
}

/// Clicking an active vote withdraws it (`Vote::None`); clicking another direction switches to it.
pub fn toggle_vote(current: Vote, clicked: Vote) -> Vote {
    if current == clicked {
        Vote::None
    } else {
        clicked
    }
}

impl Communities {
    /// Reset all per-community state when switching to `target` (shared by `Select`, `OpenSubmit`,
    /// and `Created`), allocating a fresh globally monotonic epoch so stale replies are dropped.
    fn reset_selected(&mut self, target: String) -> CommEpoch {
        self.epoch = CommEpoch::next();
        self.selected = Some(target);
        self.detail = None;
        self.detail_loading = false;
        self.posts.clear();
        self.next = None;
        self.posts_loading = false;
        self.older_loading = false;
        self.fetching = false;
        self.confirm_leave = false;
        self.copied_naddr = false;
        self.report_form = None;
        self.confirm_delete = None;
        self.compose = Compose::default();
        self.error = None;
        self.notice = None;
        self.pane = Pane::Posts;
        self.epoch
    }

    fn report_busy(&self) -> bool {
        self.report_form.as_ref().is_some_and(|r| r.busy)
    }

    /// Any write in flight: blocks identity switching and identity deletion.
    pub fn busy(&self) -> bool {
        self.join_busy
            || self.view_busy
            || self.compose.sending
            || !self.busy_posts.is_empty()
            || self.report_busy()
            || match &self.pane {
                Pane::Thread(th) => th.reply.sending,
                Pane::Moderators(m) => m.busy,
                Pane::Create(c) => c.busy,
                Pane::Empty | Pane::Posts => false,
            }
    }

    /// Esc: close an open inline confirmation/report box first, else unwind sub-panes back to Posts.
    pub fn back(&mut self) {
        if self.busy() {
            return;
        }
        if self.confirm_leave {
            self.confirm_leave = false;
            return;
        }
        if self.confirm_delete.take().is_some() {
            return;
        }
        if self.report_form.take().is_some() {
            return;
        }
        match self.pane {
            Pane::Thread(_) | Pane::Moderators(_) | Pane::Create(_) => {
                self.pane = if self.selected.is_some() {
                    Pane::Posts
                } else {
                    Pane::Empty
                };
            }
            Pane::Empty | Pane::Posts => {}
        }
    }
}

#[derive(Debug, Clone)]
pub enum CommunityMsg {
    Picks(media::PickMsg),
    ListLoaded(i64, CommEpoch, Result<CommunityList, Fail>),
    Discover,
    Discovered(i64, CommEpoch, Result<bool, Fail>),
    OpenInput(Draft),
    OpenSubmit,
    Select(String),
    DetailLoaded(i64, CommEpoch, Result<CommunityDetail, Fail>),
    PostsLoaded(i64, CommEpoch, Result<CommunityPage, Fail>),
    LoadOlder,
    OlderLoaded(i64, CommEpoch, Result<CommunityPage, Fail>),
    Fetch,
    Fetched(i64, CommEpoch, Result<bool, Fail>),
    CopyNaddr,
    Join,
    AskLeave(bool),
    Leave,
    JoinedOrLeft(i64, CommEpoch, bool, Result<(), Fail>),
    SetView(ModerationView),
    ViewSet(i64, CommEpoch, Result<(), Fail>),
    ComposeAction(EditAction),
    PostSubmit,
    Posted(i64, CommEpoch, Result<Published, Fail>),
    Vote(String, Vote),
    Voted(i64, CommEpoch, String, Result<Published, Fail>),
    Approve(String),
    Approved(i64, CommEpoch, String, Result<Published, Fail>),
    OpenReport(String),
    ReportReason(ReportReason),
    ReportNote(Draft),
    ReportCancel,
    ReportSubmit,
    Reported(i64, CommEpoch, String, Result<Published, Fail>),
    AskDelete(Option<String>),
    DeleteConfirm(String),
    Deleted(i64, CommEpoch, String, Result<Published, Fail>),
    OpenThread(String),
    ThreadLoaded(i64, CommEpoch, String, Result<CommunityThread, Fail>),
    ReplyTarget(String),
    ReplyAction(EditAction),
    ReplySubmit,
    Replied(i64, CommEpoch, String, Result<Published, Fail>),
    OpenMods,
    ModInput(Draft),
    ModSet(Draft, Option<bool>),
    ModSaved(i64, CommEpoch, Result<(), Fail>),
    OpenCreate,
    CreateD(Draft),
    CreateName(Draft),
    CreateDesc(Draft),
    CreateMods(Draft),
    CreateRelays(Draft),
    CreateSubmit,
    Created(i64, CommEpoch, Result<CommunityCreated, Fail>),
    Back,
}

fn cm(m: CommunityMsg) -> Message {
    Message::Communities(m)
}

fn view_label(v: ModerationView) -> &'static str {
    match v {
        ModerationView::AllExceptHidden => "All except hidden",
        ModerationView::ApprovedOnly => "Approved only",
        ModerationView::Everything => "Everything",
    }
}

fn reason_label(r: ReportReason) -> &'static str {
    match r {
        ReportReason::Spam => "Spam",
        ReportReason::Illegal => "Illegal",
        ReportReason::Malware => "Malware",
        ReportReason::Nudity => "Nudity",
        ReportReason::Profanity => "Profanity",
        ReportReason::Impersonation => "Impersonation",
        ReportReason::Other => "Other",
    }
}

const ALL_REASONS: [ReportReason; 7] = [
    ReportReason::Spam,
    ReportReason::Illegal,
    ReportReason::Malware,
    ReportReason::Nudity,
    ReportReason::Profanity,
    ReportReason::Impersonation,
    ReportReason::Other,
];

fn err_line(e: &Fail) -> String {
    text::line(&e.to_string(), REASON_CHARS)
}

/// Apply one `text_editor::Action` while capping total UTF-8 byte length at `MAX_NOTE`.
fn apply_edit(content: &mut text_editor::Content, action: text_editor::Action) {
    let is_edit = action.is_edit();
    if is_edit {
        let before = content.text();
        content.perform(action);
        if content.text().len() > MAX_NOTE {
            *content = text_editor::Content::with_text(&before);
        }
    } else {
        content.perform(action);
    }
}

fn parse_lines(raw: &str) -> Vec<String> {
    raw.split(|c: char| c.is_whitespace() || c == ',')
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn fail_of(m: &CommunityMsg) -> Option<&Fail> {
    match m {
        CommunityMsg::ListLoaded(_, _, Err(e))
        | CommunityMsg::Discovered(_, _, Err(e))
        | CommunityMsg::DetailLoaded(_, _, Err(e))
        | CommunityMsg::PostsLoaded(_, _, Err(e))
        | CommunityMsg::OlderLoaded(_, _, Err(e))
        | CommunityMsg::Fetched(_, _, Err(e))
        | CommunityMsg::JoinedOrLeft(_, _, _, Err(e))
        | CommunityMsg::ViewSet(_, _, Err(e))
        | CommunityMsg::Posted(_, _, Err(e))
        | CommunityMsg::Voted(_, _, _, Err(e))
        | CommunityMsg::Approved(_, _, _, Err(e))
        | CommunityMsg::Reported(_, _, _, Err(e))
        | CommunityMsg::Deleted(_, _, _, Err(e))
        | CommunityMsg::ThreadLoaded(_, _, _, Err(e))
        | CommunityMsg::Replied(_, _, _, Err(e))
        | CommunityMsg::ModSaved(_, _, Err(e))
        | CommunityMsg::Created(_, _, Err(e)) => Some(e),
        _ => None,
    }
}

fn answer_for(m: &CommunityMsg) -> Option<i64> {
    match *m {
        CommunityMsg::ListLoaded(i, _, _)
        | CommunityMsg::Discovered(i, _, _)
        | CommunityMsg::DetailLoaded(i, _, _)
        | CommunityMsg::PostsLoaded(i, _, _)
        | CommunityMsg::OlderLoaded(i, _, _)
        | CommunityMsg::Fetched(i, _, _)
        | CommunityMsg::JoinedOrLeft(i, _, _, _)
        | CommunityMsg::ViewSet(i, _, _)
        | CommunityMsg::Posted(i, _, _)
        | CommunityMsg::Voted(i, _, _, _)
        | CommunityMsg::Approved(i, _, _, _)
        | CommunityMsg::Reported(i, _, _, _)
        | CommunityMsg::Deleted(i, _, _, _)
        | CommunityMsg::ThreadLoaded(i, _, _, _)
        | CommunityMsg::Replied(i, _, _, _)
        | CommunityMsg::ModSaved(i, _, _)
        | CommunityMsg::Created(i, _, _) => Some(i),
        _ => None,
    }
}

impl App {
    fn comm_home(&mut self) -> Option<(&mut Home, i64)> {
        match &mut self.screen {
            Screen::Home(home) => {
                let id = home.identities.get(home.active).map(|i| i.id)?;
                Some((home, id))
            }
            _ => None,
        }
    }

    /// Cheap local refresh of the community list, selected detail, shown posts window, and open
    /// thread.
    pub(crate) fn communities_refresh(&mut self) -> Task<Message> {
        let Some(conn) = self.conn.clone() else {
            return Task::none();
        };
        let Some((home, identity)) = self.comm_home() else {
            return Task::none();
        };
        let c = &mut home.communities;
        let tab_epoch = c.tab_epoch;
        let mut tasks = Vec::new();
        if !c.loading {
            c.loading = true;
            tasks.push(Task::perform(
                call(&conn, "community.list", IdentityRef { identity }),
                move |r| cm(CommunityMsg::ListLoaded(identity, tab_epoch, r)),
            ));
        }
        if let Some(selected) = c.selected.clone() {
            let epoch = c.epoch;
            if !c.detail_loading {
                c.detail_loading = true;
                let params = CommunityRef {
                    identity,
                    community: selected.clone(),
                };
                tasks.push(Task::perform(
                    call(&conn, "community.get", params),
                    move |r| cm(CommunityMsg::DetailLoaded(identity, epoch, r)),
                ));
            }
            // Refresh the visible window while within one core page (`<= MAX_REFRESH_POSTS`) so
            // paging past 100 items is never silently truncated back to 100 by `data.changed`.
            if !c.posts_loading && !c.older_loading && c.posts.len() <= MAX_REFRESH_POSTS {
                c.posts_loading = true;
                let limit = c.posts.len().clamp(PAGE_LIMIT as usize, MAX_REFRESH_POSTS) as u32;
                let params = CommunityPosts {
                    identity,
                    community: selected.clone(),
                    cursor: None,
                    limit: Some(limit),
                };
                tasks.push(Task::perform(
                    call(&conn, "community.posts", params),
                    move |r| cm(CommunityMsg::PostsLoaded(identity, epoch, r)),
                ));
            }
            if let Pane::Thread(th) = &mut c.pane
                && !th.loading
            {
                th.loading = true;
                let post_id = th.post_id.clone();
                let params = CommunityThreadRef {
                    identity,
                    community: selected,
                    post_id: post_id.clone(),
                };
                tasks.push(Task::perform(
                    call(&conn, "community.thread", params),
                    move |r| {
                        cm(CommunityMsg::ThreadLoaded(
                            identity,
                            epoch,
                            post_id.clone(),
                            r,
                        ))
                    },
                ));
            }
        }
        Task::batch(tasks)
    }

    pub(crate) fn communities_update(&mut self, msg: CommunityMsg) -> Task<Message> {
        if let Some(id) = answer_for(&msg) {
            if self.home_for(id).is_none() {
                return Task::none();
            }
            if let Some(e) = fail_of(&msg) {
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
        let Some((home, identity)) = self.comm_home() else {
            return Task::none();
        };
        let c = &mut home.communities;

        match msg {
            CommunityMsg::ListLoaded(_, tab_epoch, res) => {
                if tab_epoch != c.tab_epoch {
                    return Task::none();
                }
                c.loading = false;
                match res {
                    Ok(list) => {
                        c.loaded = true;
                        c.list_more = list.more;
                        c.list = list.communities.into_iter().map(Summary::from).collect();
                        c.error = None;
                    }
                    Err(e) => c.error = Some(err_line(&e)),
                }
                Task::none()
            }
            CommunityMsg::Discover => {
                if c.discovering {
                    return Task::none();
                }
                c.discovering = true;
                c.error = None;
                c.notice = None;
                let tab_epoch = c.tab_epoch;
                let params = CommunityDiscover {
                    identity,
                    relay: None,
                };
                Task::perform(alone(socket, "community.discover", params), move |r| {
                    cm(CommunityMsg::Discovered(identity, tab_epoch, r))
                })
            }
            CommunityMsg::Discovered(_, tab_epoch, res) => {
                if tab_epoch != c.tab_epoch {
                    return Task::none();
                }
                c.discovering = false;
                match res {
                    Ok(true) => {
                        c.notice =
                            Some("Updated discovered communities from your read relays.".into());
                        self.communities_refresh()
                    }
                    Ok(false) => {
                        c.notice = Some("No read relay answered the discovery request.".into());
                        Task::none()
                    }
                    Err(e) => {
                        c.error = Some(err_line(&e));
                        Task::none()
                    }
                }
            }
            CommunityMsg::OpenInput(Draft(s)) => {
                c.open_input = s.chars().take(OPEN_CHARS).collect();
                c.error = None;
                Task::none()
            }
            CommunityMsg::OpenSubmit => {
                let target = c.open_input.trim().to_owned();
                if target.is_empty() || c.busy() {
                    return Task::none();
                }
                if target.chars().any(char::is_whitespace)
                    || (!target.starts_with("naddr1") && !target.starts_with("34550:"))
                {
                    c.error =
                        Some("Enter a community naddr1… or 34550:<hex>:<d> coordinate.".into());
                    return Task::none();
                }
                c.open_input.clear();
                let epoch = c.reset_selected(target.clone());
                c.fetching = true;
                // Fetch on Oneshot using the pasted naddr/coord (honours naddr hints per P-7),
                // and read whatever is already local immediately.
                let fetch_params = CommunityRef {
                    identity,
                    community: target,
                };
                let fetch =
                    Task::perform(alone(socket, "community.fetch", fetch_params), move |r| {
                        cm(CommunityMsg::Fetched(identity, epoch, r))
                    });
                Task::batch([self.communities_refresh(), fetch])
            }
            CommunityMsg::Select(coord) => {
                if c.busy() {
                    return Task::none();
                }
                c.reset_selected(coord);
                self.communities_refresh()
            }
            CommunityMsg::DetailLoaded(_, epoch, res) => {
                if epoch != c.epoch {
                    return Task::none();
                }
                c.detail_loading = false;
                match res {
                    Ok(d) => {
                        // Canonicalise selected coordinate once detail resolves an `naddr1…`.
                        c.selected = Some(d.info.id.clone());
                        c.detail = Some(Detail::from(d));
                        c.error = None;
                    }
                    Err(e) => {
                        if c.detail.is_none() {
                            c.selected = None;
                            c.pane = Pane::Empty;
                        }
                        c.error = Some(err_line(&e));
                    }
                }
                Task::none()
            }
            CommunityMsg::PostsLoaded(_, epoch, res) => {
                if epoch != c.epoch {
                    return Task::none();
                }
                c.posts_loading = false;
                match res {
                    Ok(page) => {
                        c.posts = page.posts.into_iter().map(Post::from).collect();
                        c.next = page.next;
                        c.error = None;
                    }
                    Err(e) => c.error = Some(err_line(&e)),
                }
                Task::none()
            }
            CommunityMsg::LoadOlder => {
                let (Some(selected), Some(cursor)) = (c.selected.clone(), c.next.clone()) else {
                    return Task::none();
                };
                if c.older_loading || c.posts.len() >= WINDOW {
                    return Task::none();
                }
                c.older_loading = true;
                let epoch = c.epoch;
                let remaining = (WINDOW - c.posts.len()).min(PAGE_LIMIT as usize) as u32;
                let params = CommunityPosts {
                    identity,
                    community: selected,
                    cursor: Some(cursor),
                    limit: Some(remaining),
                };
                Task::perform(call(&conn, "community.posts", params), move |r| {
                    cm(CommunityMsg::OlderLoaded(identity, epoch, r))
                })
            }
            CommunityMsg::OlderLoaded(_, epoch, res) => {
                if epoch != c.epoch {
                    return Task::none();
                }
                c.older_loading = false;
                match res {
                    Ok(page) => {
                        let seen: HashSet<String> = c.posts.iter().map(|p| p.id.clone()).collect();
                        for p in page.posts {
                            if c.posts.len() >= WINDOW {
                                break;
                            }
                            if !seen.contains(&p.id) {
                                c.posts.push(Post::from(p));
                            }
                        }
                        c.next = if c.posts.len() >= WINDOW {
                            None
                        } else {
                            page.next
                        };
                    }
                    Err(e) => c.error = Some(err_line(&e)),
                }
                Task::none()
            }
            CommunityMsg::Fetch => {
                let Some(target) = c
                    .detail
                    .as_ref()
                    .map(|d| d.info.naddr.clone())
                    .filter(|s| !s.is_empty())
                    .or_else(|| c.selected.clone())
                else {
                    return Task::none();
                };
                if c.fetching {
                    return Task::none();
                }
                c.fetching = true;
                c.notice = None;
                c.error = None;
                let epoch = c.epoch;
                let params = CommunityRef {
                    identity,
                    community: target,
                };
                Task::perform(alone(socket, "community.fetch", params), move |r| {
                    cm(CommunityMsg::Fetched(identity, epoch, r))
                })
            }
            CommunityMsg::Fetched(_, epoch, res) => {
                if epoch != c.epoch {
                    return Task::none();
                }
                c.fetching = false;
                match res {
                    Ok(true) => {
                        c.notice = Some("Fetched latest posts and moderation signals.".into());
                        self.communities_refresh()
                    }
                    Ok(false) => {
                        c.notice = Some("No relay answered the fetch request.".into());
                        Task::none()
                    }
                    Err(e) => {
                        c.error = Some(err_line(&e));
                        Task::none()
                    }
                }
            }
            CommunityMsg::CopyNaddr => {
                if let Some(naddr) = c
                    .detail
                    .as_ref()
                    .map(|d| d.info.naddr.clone())
                    .filter(|s| !s.is_empty())
                {
                    c.copied_naddr = true;
                    return iced::clipboard::write(naddr);
                }
                Task::none()
            }
            CommunityMsg::Join => {
                let Some(selected) = c.selected.clone() else {
                    return Task::none();
                };
                if c.join_busy {
                    return Task::none();
                }
                c.join_busy = true;
                c.error = None;
                let epoch = c.epoch;
                let params = CommunityRef {
                    identity,
                    community: selected,
                };
                Task::perform(call(&conn, "community.join", params), move |r| {
                    cm(CommunityMsg::JoinedOrLeft(identity, epoch, true, r))
                })
            }
            CommunityMsg::AskLeave(ask) => {
                c.confirm_leave = ask;
                Task::none()
            }
            CommunityMsg::Leave => {
                let Some(selected) = c.selected.clone() else {
                    return Task::none();
                };
                if c.join_busy {
                    return Task::none();
                }
                c.join_busy = true;
                c.confirm_leave = false;
                c.error = None;
                let epoch = c.epoch;
                let params = CommunityRef {
                    identity,
                    community: selected,
                };
                Task::perform(call(&conn, "community.leave", params), move |r| {
                    cm(CommunityMsg::JoinedOrLeft(
                        identity,
                        epoch,
                        false,
                        r.map(|_: bool| ()),
                    ))
                })
            }
            CommunityMsg::JoinedOrLeft(_, epoch, joined, res) => {
                if epoch != c.epoch {
                    return Task::none();
                }
                c.join_busy = false;
                match res {
                    Ok(()) => {
                        c.notice = Some(if joined {
                            "Joined community. Your Feed connections will now follow it.".into()
                        } else {
                            "Left community. Stored posts remain on this device.".into()
                        });
                        self.communities_refresh()
                    }
                    Err(e) => {
                        c.error = Some(err_line(&e));
                        Task::none()
                    }
                }
            }
            CommunityMsg::SetView(view) => {
                let Some(selected) = c.selected.clone() else {
                    return Task::none();
                };
                if c.view_busy {
                    return Task::none();
                }
                c.view_busy = true;
                c.error = None;
                let epoch = c.epoch;
                let params = CommunityViewSet {
                    identity,
                    community: selected,
                    view,
                };
                Task::perform(call(&conn, "community.view_set", params), move |r| {
                    cm(CommunityMsg::ViewSet(identity, epoch, r))
                })
            }
            CommunityMsg::ViewSet(_, epoch, res) => {
                if epoch != c.epoch {
                    return Task::none();
                }
                c.view_busy = false;
                match res {
                    Ok(()) => {
                        // Force first-page reload under the new moderation view.
                        c.posts_loading = false;
                        c.posts.clear();
                        c.next = None;
                        self.communities_refresh()
                    }
                    Err(e) => {
                        c.error = Some(err_line(&e));
                        Task::none()
                    }
                }
            }
            CommunityMsg::Picks(m) => {
                if !c.compose.sending {
                    c.compose.picks.update(m, crate::feed::MAX_IMAGES);
                }
                Task::none()
            }
            CommunityMsg::ComposeAction(EditAction(action)) => {
                if !c.compose.sending {
                    apply_edit(&mut c.compose.content, action);
                    c.compose.error = None;
                }
                Task::none()
            }
            CommunityMsg::PostSubmit => {
                let Some(selected) = c.selected.clone() else {
                    return Task::none();
                };
                let text = c.compose.content.text();
                if c.compose.sending || (text.trim().is_empty() && c.compose.picks.is_empty()) {
                    return Task::none();
                }
                c.compose.sending = true;
                c.compose.error = None;
                let epoch = c.epoch;
                let picks = c.compose.picks.items.clone();
                let done = move |r| cm(CommunityMsg::Posted(identity, epoch, r));
                if picks.is_empty() {
                    let params = CommunityPostPublish {
                        identity,
                        community: selected,
                        content: text,
                        reply_to: None,
                        attachments: Vec::new(),
                    };
                    return Task::perform(alone(socket, "community.post", params), done);
                }
                Task::perform(
                    media::uploaded_then(socket, identity, picks, UploadPurpose::Post, {
                        move |cl, attachments| {
                            Ok(cl.call(
                                "community.post",
                                &CommunityPostPublish {
                                    identity,
                                    community: selected,
                                    content: text,
                                    reply_to: None,
                                    attachments,
                                },
                            )?)
                        }
                    }),
                    done,
                )
            }
            CommunityMsg::Posted(_, epoch, res) => {
                if epoch != c.epoch {
                    return Task::none();
                }
                c.compose.sending = false;
                match res {
                    Ok(_) => {
                        c.compose.content = text_editor::Content::new();
                        c.compose.picks = media::Picks::default();
                        c.compose.error = None;
                        c.posts_loading = false;
                        self.communities_refresh()
                    }
                    Err(e) => {
                        c.compose.error = Some(err_line(&e));
                        Task::none()
                    }
                }
            }
            CommunityMsg::Vote(target, vote) => {
                if c.busy_posts.contains(&target) {
                    return Task::none();
                }
                c.busy_posts.insert(target.clone());
                c.error = None;
                let epoch = c.epoch;
                let params = CommunityVote {
                    identity,
                    target: target.clone(),
                    vote,
                };
                Task::perform(alone(socket, "community.vote", params), move |r| {
                    cm(CommunityMsg::Voted(identity, epoch, target.clone(), r))
                })
            }
            CommunityMsg::Voted(_, epoch, target, res) => {
                c.busy_posts.remove(&target);
                if epoch != c.epoch {
                    return Task::none();
                }
                match res {
                    Ok(_) => self.communities_refresh(),
                    Err(e) => {
                        c.error = Some(err_line(&e));
                        Task::none()
                    }
                }
            }
            CommunityMsg::Approve(post_id) => {
                let Some(selected) = c.selected.clone() else {
                    return Task::none();
                };
                if c.busy_posts.contains(&post_id) {
                    return Task::none();
                }
                c.busy_posts.insert(post_id.clone());
                c.error = None;
                let epoch = c.epoch;
                let params = CommunityApprove {
                    identity,
                    community: selected,
                    post_id: post_id.clone(),
                };
                Task::perform(alone(socket, "community.approve", params), move |r| {
                    cm(CommunityMsg::Approved(identity, epoch, post_id.clone(), r))
                })
            }
            CommunityMsg::Approved(_, epoch, post_id, res) => {
                c.busy_posts.remove(&post_id);
                if epoch != c.epoch {
                    return Task::none();
                }
                match res {
                    Ok(_) => {
                        c.notice = Some("Published approval (kind 4550).".into());
                        self.communities_refresh()
                    }
                    Err(e) => {
                        c.error = Some(err_line(&e));
                        Task::none()
                    }
                }
            }
            CommunityMsg::OpenReport(post_id) => {
                if c.report_busy() {
                    return Task::none();
                }
                c.confirm_delete = None;
                c.report_form = Some(ReportForm {
                    post_id,
                    reason: ReportReason::Spam,
                    note: Draft::default(),
                    busy: false,
                    error: None,
                });
                Task::none()
            }
            CommunityMsg::ReportReason(r) => {
                if let Some(f) = &mut c.report_form
                    && !f.busy
                {
                    f.reason = r;
                }
                Task::none()
            }
            CommunityMsg::ReportNote(Draft(s)) => {
                if let Some(f) = &mut c.report_form
                    && !f.busy
                {
                    f.note = Draft(s.chars().take(REPORT_NOTE_CHARS).collect());
                    f.error = None;
                }
                Task::none()
            }
            CommunityMsg::ReportCancel => {
                if !c.report_busy() {
                    c.report_form = None;
                }
                Task::none()
            }
            CommunityMsg::ReportSubmit => {
                let Some(selected) = c.selected.clone() else {
                    return Task::none();
                };
                let Some(f) = &mut c.report_form else {
                    return Task::none();
                };
                if f.busy {
                    return Task::none();
                }
                f.busy = true;
                f.error = None;
                let post_id = f.post_id.clone();
                let reason = f.reason;
                let note = (!f.note.0.trim().is_empty()).then(|| f.note.0.clone());
                let epoch = c.epoch;
                let params = CommunityReport {
                    identity,
                    community: selected,
                    post_id: post_id.clone(),
                    reason: Some(reason),
                    note,
                };
                Task::perform(alone(socket, "community.report", params), move |r| {
                    cm(CommunityMsg::Reported(identity, epoch, post_id.clone(), r))
                })
            }
            CommunityMsg::Reported(_, epoch, post_id, res) => {
                if epoch != c.epoch {
                    return Task::none();
                }
                match res {
                    Ok(_) => {
                        if c.report_form.as_ref().is_some_and(|f| f.post_id == post_id) {
                            c.report_form = None;
                        }
                        c.notice = Some(
                            "Published report (kind 1984). Trusted-moderator reports filter views locally.".into(),
                        );
                        self.communities_refresh()
                    }
                    Err(e) => {
                        if let Some(f) = &mut c.report_form
                            && f.post_id == post_id
                        {
                            f.busy = false;
                            f.error = Some(err_line(&e));
                        }
                        Task::none()
                    }
                }
            }
            CommunityMsg::AskDelete(target) => {
                if c.report_busy() {
                    return Task::none();
                }
                c.report_form = None;
                c.confirm_delete = target;
                Task::none()
            }
            CommunityMsg::DeleteConfirm(post_id) => {
                if c.busy_posts.contains(&post_id) || c.report_busy() {
                    return Task::none();
                }
                c.confirm_delete = None;
                c.busy_posts.insert(post_id.clone());
                c.error = None;
                let epoch = c.epoch;
                let params = EventRef {
                    identity,
                    id: post_id.clone(),
                };
                Task::perform(alone(socket, "event.delete", params), move |r| {
                    cm(CommunityMsg::Deleted(identity, epoch, post_id.clone(), r))
                })
            }
            CommunityMsg::Deleted(_, epoch, post_id, res) => {
                c.busy_posts.remove(&post_id);
                if epoch != c.epoch {
                    return Task::none();
                }
                match res {
                    Ok(_) => {
                        c.notice = Some(
                            "Deletion request published. Relays and other readers may still keep copies.".into(),
                        );
                        self.communities_refresh()
                    }
                    Err(e) => {
                        c.error = Some(err_line(&e));
                        Task::none()
                    }
                }
            }
            CommunityMsg::OpenThread(post_id) => {
                if c.report_busy() {
                    return Task::none();
                }
                let Some(selected) = c.selected.clone() else {
                    return Task::none();
                };
                c.report_form = None;
                c.confirm_delete = None;
                c.confirm_leave = false;
                let epoch = c.epoch;
                c.pane = Pane::Thread(ThreadPane {
                    post_id: post_id.clone(),
                    root: post_id.clone(),
                    posts: Vec::new(),
                    more: false,
                    loading: true,
                    error: None,
                    reply_to: post_id.clone(),
                    reply: Compose::default(),
                });
                let params = CommunityThreadRef {
                    identity,
                    community: selected,
                    post_id: post_id.clone(),
                };
                Task::perform(call(&conn, "community.thread", params), move |r| {
                    cm(CommunityMsg::ThreadLoaded(
                        identity,
                        epoch,
                        post_id.clone(),
                        r,
                    ))
                })
            }
            CommunityMsg::ThreadLoaded(_, epoch, post_id, res) => {
                if epoch != c.epoch {
                    return Task::none();
                }
                if let Pane::Thread(th) = &mut c.pane
                    && th.post_id == post_id
                {
                    th.loading = false;
                    match res {
                        Ok(t) => {
                            th.root = t.root;
                            th.posts = t.posts.into_iter().map(Post::from).collect();
                            th.more = t.more;
                            th.error = None;
                        }
                        Err(e) => th.error = Some(err_line(&e)),
                    }
                }
                Task::none()
            }
            CommunityMsg::ReplyTarget(target) => {
                if let Pane::Thread(th) = &mut c.pane
                    && !th.reply.sending
                {
                    th.reply_to = target;
                }
                Task::none()
            }
            CommunityMsg::ReplyAction(EditAction(action)) => {
                if let Pane::Thread(th) = &mut c.pane
                    && !th.reply.sending
                {
                    apply_edit(&mut th.reply.content, action);
                    th.reply.error = None;
                }
                Task::none()
            }
            CommunityMsg::ReplySubmit => {
                let Some(selected) = c.selected.clone() else {
                    return Task::none();
                };
                let Pane::Thread(th) = &mut c.pane else {
                    return Task::none();
                };
                let text = th.reply.content.text();
                if th.reply.sending || text.trim().is_empty() {
                    return Task::none();
                }
                th.reply.sending = true;
                th.reply.error = None;
                let post_id = th.post_id.clone();
                let reply_to = th.reply_to.clone();
                let epoch = c.epoch;
                let params = CommunityPostPublish {
                    identity,
                    community: selected,
                    content: text,
                    reply_to: Some(reply_to),
                    attachments: Vec::new(),
                };
                Task::perform(alone(socket, "community.post", params), move |r| {
                    cm(CommunityMsg::Replied(identity, epoch, post_id.clone(), r))
                })
            }
            CommunityMsg::Replied(_, epoch, post_id, res) => {
                if epoch != c.epoch {
                    return Task::none();
                }
                if let Pane::Thread(th) = &mut c.pane
                    && th.post_id == post_id
                {
                    th.reply.sending = false;
                    match res {
                        Ok(_) => {
                            th.reply.content = text_editor::Content::new();
                            th.reply.error = None;
                            return self.communities_refresh();
                        }
                        Err(e) => th.reply.error = Some(err_line(&e)),
                    }
                }
                Task::none()
            }
            CommunityMsg::OpenMods => {
                if c.selected.is_some() && !c.busy() {
                    c.confirm_leave = false;
                    c.report_form = None;
                    c.confirm_delete = None;
                    c.pane = Pane::Moderators(ModsPane::default());
                    return self.communities_refresh();
                }
                Task::none()
            }
            CommunityMsg::ModInput(Draft(s)) => {
                if let Pane::Moderators(m) = &mut c.pane
                    && !m.busy
                {
                    m.input = s.chars().take(OPEN_CHARS).collect();
                    m.error = None;
                }
                Task::none()
            }
            CommunityMsg::ModSet(Draft(raw), trust) => {
                let Some(selected) = c.selected.clone() else {
                    return Task::none();
                };
                // INV-3: refuse raw 64-char hex so a pasted secret key can never be accepted.
                let Some(moderator) = dm::contact(&raw) else {
                    if let Pane::Moderators(m) = &mut c.pane {
                        m.error = Some("Enter an npub1… or nprofile1… key (never raw hex).".into());
                    }
                    return Task::none();
                };
                let Pane::Moderators(m) = &mut c.pane else {
                    return Task::none();
                };
                if m.busy {
                    return Task::none();
                }
                m.busy = true;
                m.error = None;
                let epoch = c.epoch;
                let params = CommunityModeratorSet {
                    identity,
                    community: selected,
                    moderator,
                    trust,
                };
                Task::perform(call(&conn, "community.moderator_set", params), move |r| {
                    cm(CommunityMsg::ModSaved(identity, epoch, r))
                })
            }
            CommunityMsg::ModSaved(_, epoch, res) => {
                if epoch != c.epoch {
                    return Task::none();
                }
                if let Pane::Moderators(m) = &mut c.pane {
                    m.busy = false;
                    match res {
                        Ok(()) => {
                            m.input.clear();
                            m.error = None;
                            // Reset posts so the new trusted-moderator set re-filters immediately.
                            c.posts_loading = false;
                            c.posts.clear();
                            c.next = None;
                            return self.communities_refresh();
                        }
                        Err(e) => m.error = Some(err_line(&e)),
                    }
                }
                Task::none()
            }
            CommunityMsg::OpenCreate => {
                if !c.busy() {
                    c.confirm_leave = false;
                    c.report_form = None;
                    c.confirm_delete = None;
                    c.pane = Pane::Create(CreateForm::default());
                }
                Task::none()
            }
            CommunityMsg::CreateD(Draft(s)) => {
                if let Pane::Create(f) = &mut c.pane
                    && !f.busy
                {
                    f.d = s.chars().take(NAME_CHARS).collect();
                    f.error = None;
                }
                Task::none()
            }
            CommunityMsg::CreateName(Draft(s)) => {
                if let Pane::Create(f) = &mut c.pane
                    && !f.busy
                {
                    f.name = s.chars().take(NAME_CHARS).collect();
                    f.error = None;
                }
                Task::none()
            }
            CommunityMsg::CreateDesc(Draft(s)) => {
                if let Pane::Create(f) = &mut c.pane
                    && !f.busy
                {
                    f.description = Draft(s.chars().take(DESC_CHARS).collect());
                    f.error = None;
                }
                Task::none()
            }
            CommunityMsg::CreateMods(Draft(s)) => {
                if let Pane::Create(f) = &mut c.pane
                    && !f.busy
                {
                    f.moderators = s.chars().take(CREATE_LIST_CHARS).collect();
                    f.error = None;
                }
                Task::none()
            }
            CommunityMsg::CreateRelays(Draft(s)) => {
                if let Pane::Create(f) = &mut c.pane
                    && !f.busy
                {
                    f.relays = s.chars().take(CREATE_LIST_CHARS).collect();
                    f.error = None;
                }
                Task::none()
            }
            CommunityMsg::CreateSubmit => {
                let tab_epoch = c.tab_epoch;
                let Pane::Create(f) = &mut c.pane else {
                    return Task::none();
                };
                if f.busy || f.d.trim().is_empty() || f.name.trim().is_empty() {
                    return Task::none();
                }
                // INV-3: every moderator entry must be npub1… or nprofile1… so an accidentally
                // pasted raw hex secret key is never published in a public kind-34550 tag.
                let mut moderators = Vec::new();
                for token in parse_lines(&f.moderators) {
                    let Some(contact) = dm::contact(&token) else {
                        f.error = Some(
                            "Every moderator must be an npub1… or nprofile1… key (raw hex is not accepted)."
                                .into(),
                        );
                        return Task::none();
                    };
                    moderators.push(contact);
                }
                f.busy = true;
                f.error = None;
                let description =
                    (!f.description.0.trim().is_empty()).then(|| f.description.0.trim().to_owned());
                let params = CommunityCreate {
                    identity,
                    d: f.d.trim().to_owned(),
                    name: f.name.trim().to_owned(),
                    description,
                    moderators,
                    relays: parse_lines(&f.relays),
                };
                Task::perform(alone(socket, "community.create", params), move |r| {
                    cm(CommunityMsg::Created(identity, tab_epoch, r))
                })
            }
            CommunityMsg::Created(_, tab_epoch, res) => {
                if tab_epoch != c.tab_epoch {
                    return Task::none();
                }
                match res {
                    Ok(created) => {
                        c.reset_selected(created.id);
                        c.notice = Some("Public community created and joined.".into());
                        self.communities_refresh()
                    }
                    Err(e) => {
                        if let Pane::Create(f) = &mut c.pane {
                            f.busy = false;
                            f.error = Some(err_line(&e));
                        }
                        Task::none()
                    }
                }
            }
            CommunityMsg::Back => {
                c.back();
                Task::none()
            }
        }
    }
}

// ---- views ----

pub fn view<'a>(
    c: &'a Communities,
    md: &'a media::Media,
    me: &'a Ident,
    accent: Color,
) -> Element<'a, Message> {
    let banner = container(
        row![
            identicon(&me.npub, 20.0, Some(accent)),
            label("Acting as").size(t::META).color(t::QUIET),
            name(label(&me.label).size(t::META).font(t::SANS_BOLD)),
            label(&me.fingerprint)
                .font(t::MONO)
                .size(t::META)
                .color(t::QUIET)
                .wrapping(iced::widget::text::Wrapping::None),
            Space::new().width(Length::Fill),
            label("Public communities").size(t::META).color(t::QUIET),
        ]
        .spacing(t::S2)
        .align_y(Alignment::Center),
    )
    .padding([t::S2, t::S3])
    .width(Length::Fill)
    .style(t::raised);

    let main_row = row![
        sidebar(c, accent),
        rule::vertical(1).style(line_rule),
        main_pane(c, md, me, accent),
    ]
    .height(Length::Fill);

    column![banner, rule::horizontal(1).style(line_rule), main_row]
        .height(Length::Fill)
        .into()
}

fn sidebar<'a>(c: &'a Communities, accent: Color) -> Element<'a, Message> {
    let busy = c.busy();
    let mut side = Column::new().spacing(t::S2).padding([t::S3, t::S3]);

    // Open by naddr or coordinate.
    let can_open = !busy && !c.open_input.trim().is_empty();
    side = side.push(
        row![
            text_input("Paste naddr1… or 34550:…", &c.open_input)
                .id(OPEN_ID)
                .on_input(|s| cm(CommunityMsg::OpenInput(Draft(s))))
                .on_submit_maybe(can_open.then_some(cm(CommunityMsg::OpenSubmit)))
                .padding(t::S1)
                .size(t::META)
                .style(t::input(accent)),
            button(label("Open").size(t::META))
                .padding([t::S1, t::S2])
                .style(t::rail_item(false, accent))
                .on_press_maybe(can_open.then_some(cm(CommunityMsg::OpenSubmit))),
        ]
        .spacing(t::S1)
        .align_y(Alignment::Center),
    );

    // Discover & Create actions.
    side = side.push(
        row![
            button(
                label(if c.discovering {
                    "Discovering…"
                } else {
                    "Discover"
                })
                .size(t::META),
            )
            .padding([t::S1, t::S2])
            .style(t::rail_item(false, accent))
            .on_press_maybe((!c.discovering).then_some(cm(CommunityMsg::Discover))),
            Space::new().width(Length::Fill),
            button(label("New community").size(t::META))
                .padding([t::S1, t::S2])
                .style(t::primary(accent))
                .on_press_maybe((!busy).then_some(cm(CommunityMsg::OpenCreate))),
        ]
        .align_y(Alignment::Center),
    );

    if let Some(n) = &c.notice {
        side = side.push(label(n.as_str()).size(t::META).line_height(t::LEADING));
    }
    if let Some(e) = &c.error {
        side = side.push(label(e.as_str()).size(t::META).color(t::FAILED));
    }

    let joined: Vec<&Summary> = c.list.iter().filter(|x| x.joined).collect();
    let discovered: Vec<&Summary> = c.list.iter().filter(|x| !x.joined).collect();

    side = side.push(label("Joined").font(t::SANS_BOLD).size(t::META));
    if c.loaded && joined.is_empty() {
        side = side.push(meta(
            "No joined communities yet. Click Discover, paste an naddr, or create one.",
        ));
    }
    for x in joined {
        side = side.push(sidebar_item(x, c.selected.as_deref(), busy, accent));
    }

    if !discovered.is_empty() {
        side = side.push(Space::new().height(t::S2));
        side = side.push(label("Discovered").font(t::SANS_BOLD).size(t::META));
        for x in discovered {
            side = side.push(sidebar_item(x, c.selected.as_deref(), busy, accent));
        }
    }
    if c.list_more {
        side = side.push(meta("More communities exist on this device."));
    }

    scrollable(side)
        .width(Length::Fixed(t::LIST))
        .height(Length::Fill)
        .into()
}

fn sidebar_item<'a>(
    x: &'a Summary,
    selected: Option<&str>,
    busy: bool,
    accent: Color,
) -> Element<'a, Message> {
    let active = selected == Some(x.id.as_str());
    let mods = if x.moderator_count == 1 {
        "1 mod".to_owned()
    } else {
        format!("{} mods", x.moderator_count)
    };
    let sub = if x.joined {
        format!("{mods} · {}", view_label(x.view))
    } else {
        format!("{mods} · Not joined")
    };
    button(
        row![
            mark(&x.id, 24.0),
            column![name(label(&x.name).font(t::SANS_BOLD)), meta(sub),].spacing(2),
        ]
        .spacing(t::S2)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding(t::S2)
    .style(t::rail_item(active, accent))
    .on_press_maybe((!busy).then(|| cm(CommunityMsg::Select(x.id.clone()))))
    .into()
}

fn main_pane<'a>(
    c: &'a Communities,
    md: &'a media::Media,
    me: &'a Ident,
    accent: Color,
) -> Element<'a, Message> {
    let inner: Element<'a, Message> = match &c.pane {
        Pane::Empty => column![
            label("Public communities")
                .font(t::SANS_BOLD)
                .size(t::TITLE),
            label(PUBLIC_NOTICE).color(t::QUIET).line_height(t::LEADING),
            label(MODERATION_NOTICE)
                .size(t::META)
                .color(t::QUIET)
                .line_height(t::LEADING),
            meta("Pick a community on the left, click Discover, paste an naddr1…, or create a new one."),
        ]
        .spacing(t::S2)
        .into(),
        Pane::Posts => posts_view(c, md, me, accent),
        Pane::Thread(th) => thread_view(c, md, th, me, accent),
        Pane::Moderators(m) => mods_view(c, m, accent),
        Pane::Create(f) => create_view(f, me, accent),
    };
    scrollable(
        container(container(inner).max_width(t::COLUMN))
            .padding([t::S3, t::S4])
            .width(Length::Fill),
    )
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn posts_view<'a>(
    c: &'a Communities,
    md: &'a media::Media,
    me: &'a Ident,
    accent: Color,
) -> Element<'a, Message> {
    let mut col = Column::new().spacing(t::S3);

    // Header
    if let Some(d) = &c.detail {
        let info = &d.info;
        let mut head = Column::new().spacing(t::S2);
        head = head.push(
            row![
                mark(&info.id, 28.0),
                container(label("Public").size(t::META).color(t::QUIET))
                    .padding([2, 8])
                    .style(t::raised),
                user(
                    label(&info.name)
                        .font(t::SANS_BOLD)
                        .size(t::TITLE)
                        .wrapping(iced::widget::text::Wrapping::WordOrGlyph)
                ),
            ]
            .spacing(t::S2)
            .align_y(Alignment::Center),
        );
        head = head.push(user(
            label(format!("#{}", info.d))
                .font(t::MONO)
                .size(t::META)
                .color(t::QUIET)
                .wrapping(iced::widget::text::Wrapping::WordOrGlyph),
        ));
        if !info.description.is_empty() {
            head = head.push(user(
                label(&info.description)
                    .size(t::BODY)
                    .line_height(t::LEADING)
                    .wrapping(iced::widget::text::Wrapping::WordOrGlyph),
            ));
        }
        head = head.push(
            row![
                label("Owner:").size(t::META).color(t::QUIET),
                person(&info.owner, 18.0),
            ]
            .spacing(t::S2)
            .align_y(Alignment::Center),
        );
        if !info.relays.is_empty() {
            head = head.push(
                column![
                    label("Preferred relays:").size(t::META).color(t::QUIET),
                    user(
                        label(info.relays.join(", "))
                            .font(t::MONO)
                            .size(t::META)
                            .color(t::QUIET)
                            .wrapping(iced::widget::text::Wrapping::WordOrGlyph)
                    ),
                ]
                .spacing(2),
            );
        }

        // Header action buttons
        let mut actions = row![
            button(
                label(if c.copied_naddr {
                    "Copied naddr"
                } else {
                    "Copy naddr"
                })
                .size(t::META),
            )
            .padding([t::S1, t::S2])
            .style(t::rail_item(false, accent))
            .on_press_maybe((!info.naddr.is_empty()).then_some(cm(CommunityMsg::CopyNaddr))),
            button(label(format!("Moderators ({})", d.trusted_moderators.len())).size(t::META))
                .padding([t::S1, t::S2])
                .style(t::rail_item(false, accent))
                .on_press_maybe((!c.busy()).then_some(cm(CommunityMsg::OpenMods))),
            button(label(if c.fetching { "Fetching…" } else { "Fetch" }).size(t::META),)
                .padding([t::S1, t::S2])
                .style(t::rail_item(false, accent))
                .on_press_maybe((!c.fetching).then_some(cm(CommunityMsg::Fetch))),
        ]
        .spacing(t::S2)
        .align_y(Alignment::Center);

        if info.joined {
            actions = actions.push(
                button(label("Leave").size(t::META))
                    .padding([t::S1, t::S2])
                    .style(t::rail_item(false, accent))
                    .on_press_maybe((!c.join_busy).then_some(cm(CommunityMsg::AskLeave(true)))),
            );
        } else {
            actions = actions.push(
                button(label(if c.join_busy { "Joining…" } else { "Join" }).size(t::META))
                    .padding([t::S1, t::S2])
                    .style(t::primary(accent))
                    .on_press_maybe((!c.join_busy).then_some(cm(CommunityMsg::Join))),
            );
        }
        head = head.push(actions);

        if c.confirm_leave {
            head = head.push(
                container(
                    column![
                        row![
                            mark(&info.id, 20.0),
                            name(label(&info.name).size(t::META).font(t::SANS_BOLD)),
                        ]
                        .spacing(t::S2)
                        .align_y(Alignment::Center),
                        label("Leave this community? You stop syncing new posts for it. Posts already stored on this device are not deleted.")
                            .size(t::META)
                            .line_height(t::LEADING),
                        row![
                            button(label("Leave").size(t::META))
                                .padding([t::S1, t::S3])
                                .style(t::primary(t::FAILED))
                                .on_press_maybe((!c.join_busy).then_some(cm(CommunityMsg::Leave))),
                            button(label("Stay").size(t::META))
                                .padding([t::S1, t::S3])
                                .style(t::rail_item(false, accent))
                                .on_press(cm(CommunityMsg::AskLeave(false))),
                        ]
                        .spacing(t::S2),
                    ]
                    .spacing(t::S2),
                )
                .padding(t::S2)
                .style(t::raised),
            );
        }

        // Moderation view selector (guide 11.4)
        let view_row = row![
            label("View:").size(t::META).color(t::QUIET),
            view_btn(
                ModerationView::AllExceptHidden,
                info.view,
                c.view_busy,
                accent
            ),
            view_btn(ModerationView::ApprovedOnly, info.view, c.view_busy, accent),
            view_btn(ModerationView::Everything, info.view, c.view_busy, accent),
        ]
        .spacing(t::S1)
        .align_y(Alignment::Center);
        head = head.push(view_row);
        head = head.push(meta(MODERATION_NOTICE));

        col = col.push(head);
        col = col.push(rule::horizontal(1).style(line_rule));
        // Compose box only shown once the community itself loaded.
        col = col.push(compose_box(
            &c.compose,
            BoxWords {
                id: POST_COMPOSE_ID,
                placeholder: format!("Write a public post as {}", me.label),
                submit: "Post publicly",
            },
            accent,
            |a| cm(CommunityMsg::ComposeAction(EditAction(a))),
            cm(CommunityMsg::PostSubmit),
            Some(|m| cm(CommunityMsg::Picks(m))),
        ));
        col = col.push(rule::horizontal(1).style(line_rule));
    } else if c.detail_loading || c.fetching {
        col = col.push(meta("Loading community…"));
    }

    if c.posts_loading && c.posts.is_empty() {
        col = col.push(meta("Loading posts…"));
    } else if c.posts.is_empty() {
        col = col.push(meta(
            "No posts match this view yet. Try Fetch, switch views, or publish the first post.",
        ));
    } else {
        for p in &c.posts {
            col = col.push(post_card(c, md, p, me, accent, false, None));
        }
    }

    if c.posts.len() >= WINDOW {
        col = col.push(meta(
            "Showing the top 300 ranked posts to keep this view responsive.",
        ));
    } else if c.next.is_some() {
        col = col.push(
            button(
                label(if c.older_loading {
                    "Loading more posts…"
                } else {
                    "Load more posts"
                })
                .size(t::META),
            )
            .padding([t::S2, t::S3])
            .style(t::rail_item(false, accent))
            .on_press_maybe((!c.older_loading).then_some(cm(CommunityMsg::LoadOlder))),
        );
    }

    col.into()
}

fn view_btn<'a>(
    which: ModerationView,
    active: ModerationView,
    busy: bool,
    accent: Color,
) -> Element<'a, Message> {
    let on = which == active;
    button(label(view_label(which)).size(t::META))
        .padding([t::S1, t::S2])
        .style(t::rail_item(on, accent))
        .on_press_maybe((!busy && !on).then_some(cm(CommunityMsg::SetView(which))))
        .into()
}

/// A compose box's words: its widget id, placeholder and button.
struct BoxWords {
    id: &'static str,
    placeholder: String,
    submit: &'static str,
}

fn compose_box<'a>(
    c: &'a Compose,
    words: BoxWords,
    accent: Color,
    on_action: impl Fn(text_editor::Action) -> Message + 'a,
    on_submit: Message,
    picks: Option<fn(media::PickMsg) -> Message>,
) -> Element<'a, Message> {
    let can = !c.sending
        && (!c.content.text().trim().is_empty() || (picks.is_some() && !c.picks.is_empty()));
    let submit = can.then_some(on_submit);
    let binding_submit = submit.clone();
    let editor = text_editor(&c.content)
        .id(words.id)
        .placeholder(words.placeholder)
        .on_action(on_action)
        .key_binding(move |kp| {
            if kp.modifiers.command() && matches!(kp.key.as_ref(), Key::Named(Named::Enter)) {
                binding_submit.clone().map(text_editor::Binding::Custom)
            } else {
                text_editor::Binding::from_key_press(kp)
            }
        })
        .min_height(68.0)
        .max_height(220.0)
        .wrapping(iced::widget::text::Wrapping::WordOrGlyph)
        .padding(t::S2)
        .size(t::BODY)
        .style(t::editor(accent));
    let mut col = column![editor].spacing(t::S1);
    if let Some(wrap) = picks {
        col = col.push(media::picks_view(
            &c.picks,
            crate::feed::MAX_IMAGES,
            media::Words::Alt,
            c.sending,
            wrap,
            accent,
        ));
    }
    if let Some(e) = &c.error {
        col = col.push(label(e.as_str()).size(t::META).color(t::FAILED));
    }
    col.push(
        row![
            label(if c.sending && !c.picks.is_empty() {
                "Publishing: uploading over Tor, then proof of work…"
            } else if c.sending {
                "Publishing: proof of work…"
            } else {
                PUBLIC_NOTICE
            })
            .size(t::META)
            .color(t::QUIET)
            // The notice wraps in the space left over; the button keeps its own width and its
            // words on one line.
            .width(Length::Fill),
            button(
                label(words.submit)
                    .size(t::META)
                    .wrapping(iced::widget::text::Wrapping::None)
            )
            .padding([t::S1, t::S3])
            .style(t::primary(accent))
            .on_press_maybe(submit),
        ]
        .spacing(t::S2)
        .align_y(Alignment::Center),
    )
    .into()
}

fn post_card<'a>(
    c: &'a Communities,
    md: &'a media::Media,
    p: &'a Post,
    me: &'a Ident,
    accent: Color,
    in_thread: bool,
    reply_target: Option<&str>,
) -> Element<'a, Message> {
    let busy = c.busy_posts.contains(&p.id);
    let report_busy = c.report_busy();
    let is_own = p.author.npub == me.npub;

    let mut header = row![
        person(&p.author, 22.0),
        label(ago(p.created_at)).size(t::META).color(t::QUIET),
    ]
    .spacing(t::S2)
    .align_y(Alignment::Center);

    if p.depth > MAX_INDENT_DEPTH {
        header = header.push(
            label(format!("depth {}", p.depth))
                .size(t::META)
                .color(t::QUIET),
        );
    }
    if p.approved {
        header = header.push(label("Approved").size(t::META).color(t::SENT));
    }
    if p.reported {
        header = header.push(label("Reported").size(t::META).color(t::FAILED));
    }
    if is_own && p.delivery.is_some() {
        let (txt, col) = dm::delivery(p.delivery);
        header = header.push(label(txt).size(t::META).color(col));
    }

    let mut body = Column::new().spacing(t::S2).push(header);
    body = body.push(user(
        label(&p.content)
            .size(t::BODY)
            .line_height(t::LEADING)
            .wrapping(iced::widget::text::Wrapping::WordOrGlyph),
    ));
    if p.truncated {
        body = body.push(meta("Post text was truncated to 16 KiB."));
    }
    // A joined community counts as followed for auto-fetch; one only browsed does not.
    let at = if c.detail.as_ref().is_some_and(|d| d.info.joined) {
        Place::Followed
    } else {
        Place::Stranger
    };
    for a in &p.media {
        body = body.push(media::card(md, a, at, accent));
    }

    // Votes & actions row
    let up_next = toggle_vote(p.my_vote, Vote::Up);
    let down_next = toggle_vote(p.my_vote, Vote::Down);
    let score_text = format!(
        "followed {:+} · total {:+} unverified ({}↑ {}↓)",
        p.score_followed,
        p.score_total_unverified,
        p.upvotes_total_unverified,
        p.downvotes_total_unverified
    );
    let mut actions = row![
        button(label("+").size(t::META))
            .padding([2, 8])
            .style(t::rail_item(p.my_vote == Vote::Up, accent))
            .on_press_maybe((!busy).then(|| cm(CommunityMsg::Vote(p.id.clone(), up_next)))),
        button(label("-").size(t::META))
            .padding([2, 8])
            .style(t::rail_item(p.my_vote == Vote::Down, accent))
            .on_press_maybe((!busy).then(|| cm(CommunityMsg::Vote(p.id.clone(), down_next)))),
        label(score_text).size(t::META).color(t::QUIET),
    ]
    .spacing(t::S1)
    .align_y(Alignment::Center);

    let mut tools = row![].spacing(t::S1).align_y(Alignment::Center);
    if in_thread {
        let replying_here = reply_target == Some(p.id.as_str());
        tools = tools.push(
            button(label(if replying_here { "Replying" } else { "Reply" }).size(t::META))
                .padding([2, 8])
                .style(t::rail_item(replying_here, accent))
                .on_press(cm(CommunityMsg::ReplyTarget(p.id.clone()))),
        );
    } else {
        let replies_txt = if p.replies_total_unverified == 1 {
            "1 reply".to_owned()
        } else {
            format!("{} replies", p.replies_total_unverified)
        };
        tools = tools.push(
            button(label(replies_txt).size(t::META))
                .padding([2, 8])
                .style(t::rail_item(false, accent))
                .on_press_maybe((!report_busy).then(|| cm(CommunityMsg::OpenThread(p.id.clone())))),
        );
    }
    tools = tools.push(
        button(label("Approve").size(t::META))
            .padding([2, 8])
            .style(t::rail_item(false, accent))
            .on_press_maybe((!busy).then(|| cm(CommunityMsg::Approve(p.id.clone())))),
    );
    tools = tools.push(
        button(label("Report").size(t::META))
            .padding([2, 8])
            .style(t::rail_item(false, accent))
            .on_press_maybe(
                (!busy && !report_busy).then(|| cm(CommunityMsg::OpenReport(p.id.clone()))),
            ),
    );
    if is_own {
        tools = tools.push(
            button(label("Delete").size(t::META))
                .padding([2, 8])
                .style(t::rail_item(false, accent))
                .on_press_maybe(
                    (!busy && !report_busy)
                        .then(|| cm(CommunityMsg::AskDelete(Some(p.id.clone())))),
                ),
        );
    }

    actions = actions.push(Space::new().width(Length::Fill));
    body = body.push(actions).push(tools);

    // Inline report box for this post
    if let Some(rf) = &c.report_form
        && rf.post_id == p.id
    {
        let mut reason_row = row![label("Reason:").size(t::META).color(t::QUIET)]
            .spacing(t::S1)
            .align_y(Alignment::Center);
        for r in ALL_REASONS {
            reason_row = reason_row.push(
                button(label(reason_label(r)).size(t::META))
                    .padding([2, 6])
                    .style(t::rail_item(rf.reason == r, accent))
                    .on_press_maybe((!rf.busy).then_some(cm(CommunityMsg::ReportReason(r)))),
            );
        }
        let mut rcol = column![
            label("Publish a public NIP-56 report (kind 1984). Readers who trust you as a moderator will hide this post in 'All except hidden'.")
                .size(t::META)
                .color(t::QUIET)
                .line_height(t::LEADING),
            reason_row,
            text_input("Optional note (public)", &rf.note.0)
                .id(REPORT_NOTE_ID)
                .on_input(|s| cm(CommunityMsg::ReportNote(Draft(s))))
                .padding(t::S1)
                .size(t::META)
                .style(t::input(accent)),
        ]
        .spacing(t::S1);
        if let Some(e) = &rf.error {
            rcol = rcol.push(label(e.as_str()).size(t::META).color(t::FAILED));
        }
        rcol = rcol.push(
            row![
                button(
                    label(if rf.busy {
                        "Publishing…"
                    } else {
                        "Publish report"
                    })
                    .size(t::META)
                )
                .padding([t::S1, t::S2])
                .style(t::primary(t::FAILED))
                .on_press_maybe((!rf.busy).then_some(cm(CommunityMsg::ReportSubmit))),
                button(label("Cancel").size(t::META))
                    .padding([t::S1, t::S2])
                    .style(t::rail_item(false, accent))
                    .on_press_maybe((!rf.busy).then_some(cm(CommunityMsg::ReportCancel))),
            ]
            .spacing(t::S2),
        );
        body = body.push(container(rcol).padding(t::S2).style(t::raised));
    }

    // Inline delete confirmation for own post
    if c.confirm_delete.as_deref() == Some(p.id.as_str()) {
        body = body.push(
            container(
                column![
                    label("Delete your post? A deletion request is sent to relays, but relays and other readers may still keep copies.")
                        .size(t::META)
                        .line_height(t::LEADING),
                    row![
                        button(label("Delete").size(t::META))
                            .padding([t::S1, t::S2])
                            .style(t::primary(t::FAILED))
                            .on_press_maybe(
                                (!busy).then(|| cm(CommunityMsg::DeleteConfirm(p.id.clone())))
                            ),
                        button(label("Cancel").size(t::META))
                            .padding([t::S1, t::S2])
                            .style(t::rail_item(false, accent))
                            .on_press(cm(CommunityMsg::AskDelete(None))),
                    ]
                    .spacing(t::S2),
                ]
                .spacing(t::S1),
            )
            .padding(t::S2)
            .style(t::raised),
        );
    }

    let card = container(body)
        .padding(t::S3)
        .width(Length::Fill)
        .style(t::raised);

    let indent = p.depth.min(MAX_INDENT_DEPTH) as f32 * t::S3;
    if indent > 0.0 {
        row![Space::new().width(indent), card].into()
    } else {
        card.into()
    }
}

fn thread_view<'a>(
    c: &'a Communities,
    md: &'a media::Media,
    th: &'a ThreadPane,
    me: &'a Ident,
    accent: Color,
) -> Element<'a, Message> {
    let mut col = Column::new().spacing(t::S3).push(
        row![
            button(label("Back to posts").size(t::META))
                .padding([t::S1, t::S2])
                .style(t::rail_item(false, accent))
                .on_press_maybe((!c.busy()).then_some(cm(CommunityMsg::Back))),
            Space::new().width(Length::Fill),
            button(label(if c.fetching { "Fetching…" } else { "Fetch" }).size(t::META))
                .padding([t::S1, t::S2])
                .style(t::rail_item(false, accent))
                .on_press_maybe((!c.fetching).then_some(cm(CommunityMsg::Fetch))),
        ]
        .align_y(Alignment::Center),
    );
    if th.loading && th.posts.is_empty() {
        col = col.push(meta("Loading thread…"));
    }
    if let Some(e) = &th.error {
        col = col.push(label(e.as_str()).size(t::META).color(t::FAILED));
    }
    for p in &th.posts {
        col = col.push(post_card(c, md, p, me, accent, true, Some(&th.reply_to)));
    }
    if th.more {
        col = col.push(meta("Later replies aren't shown to keep this view fast."));
    }
    col = col.push(rule::horizontal(1).style(line_rule));

    // Reply target shown on its own row: identicon, name and fingerprint, never inside an app sentence.
    if let Some(target) = th.posts.iter().find(|p| p.id == th.reply_to) {
        col = col.push(
            row![
                label("Replying to").size(t::META).color(t::QUIET),
                person(&target.author, 18.0),
            ]
            .spacing(t::S2)
            .align_y(Alignment::Center),
        );
    }

    col = col.push(compose_box(
        &th.reply,
        BoxWords {
            id: REPLY_COMPOSE_ID,
            placeholder: format!("Write a public reply as {}", me.label),
            submit: "Reply publicly",
        },
        accent,
        |a| cm(CommunityMsg::ReplyAction(EditAction(a))),
        cm(CommunityMsg::ReplySubmit),
        None,
    ));

    col.into()
}

fn mods_view<'a>(c: &'a Communities, m: &'a ModsPane, accent: Color) -> Element<'a, Message> {
    let mut col = Column::new().spacing(t::S3).push(
        row![
            button(label("Back to posts").size(t::META))
                .padding([t::S1, t::S2])
                .style(t::rail_item(false, accent))
                .on_press_maybe((!m.busy).then_some(cm(CommunityMsg::Back))),
            label("Trusted moderators")
                .font(t::SANS_BOLD)
                .size(t::TITLE),
        ]
        .spacing(t::S2)
        .align_y(Alignment::Center),
    );
    col = col.push(meta(
        "Trusted moderators decide which posts are hidden in 'All except hidden' and shown in 'Approved only'. Changes are local to this identity and never delete stored posts.",
    ));

    if let Some(d) = &c.detail {
        let split = split_moderators(&d.definition_moderators, &d.trusted_moderators);
        col = col.push(
            label("Effective trusted moderators")
                .font(t::SANS_BOLD)
                .size(t::META),
        );
        if split.trusted.is_empty() {
            col = col.push(meta("No trusted moderators active for this community."));
        }
        for (w, from_def) in split.trusted {
            let npub = w.npub.clone();
            let (btn_txt, trust_val) = if from_def {
                ("Remove locally", Some(false))
            } else {
                ("Remove", None)
            };
            col = col.push(
                container(
                    row![
                        person(w, 20.0),
                        label(if from_def {
                            "From community"
                        } else {
                            "Added locally"
                        })
                        .size(t::META)
                        .color(t::QUIET),
                        Space::new().width(Length::Fill),
                        button(label(btn_txt).size(t::META))
                            .padding([t::S1, t::S2])
                            .style(t::rail_item(false, accent))
                            .on_press_maybe(
                                (!m.busy).then(|| cm(CommunityMsg::ModSet(Draft(npub), trust_val)))
                            ),
                    ]
                    .spacing(t::S2)
                    .align_y(Alignment::Center),
                )
                .padding(t::S2)
                .style(t::raised),
            );
        }

        if !split.removed.is_empty() {
            col = col.push(
                label("Removed from community defaults")
                    .font(t::SANS_BOLD)
                    .size(t::META),
            );
            for w in split.removed {
                let npub = w.npub.clone();
                col = col.push(
                    container(
                        row![
                            person(w, 20.0),
                            Space::new().width(Length::Fill),
                            button(label("Restore").size(t::META))
                                .padding([t::S1, t::S2])
                                .style(t::rail_item(false, accent))
                                .on_press_maybe(
                                    (!m.busy).then(|| cm(CommunityMsg::ModSet(Draft(npub), None)))
                                ),
                        ]
                        .spacing(t::S2)
                        .align_y(Alignment::Center),
                    )
                    .padding(t::S2)
                    .style(t::raised),
                );
            }
        }
    } else {
        col = col.push(meta("Loading moderators…"));
    }

    col = col.push(rule::horizontal(1).style(line_rule));
    col = col.push(
        label("Add local trusted moderator")
            .font(t::SANS_BOLD)
            .size(t::META),
    );
    let valid_mod = dm::contact(&m.input);
    let add_msg = (!m.busy)
        .then_some(valid_mod)
        .flatten()
        .map(|k| cm(CommunityMsg::ModSet(Draft(k), Some(true))));
    col = col.push(
        row![
            text_input("npub1… or nprofile1…", &m.input)
                .id(MOD_INPUT_ID)
                .on_input(|s| cm(CommunityMsg::ModInput(Draft(s))))
                .on_submit_maybe(add_msg.clone())
                .padding(t::S2)
                .size(t::BODY)
                .style(t::input(accent)),
            button(label("Add").size(t::META))
                .padding([t::S2, t::S3])
                .style(t::primary(accent))
                .on_press_maybe(add_msg),
        ]
        .spacing(t::S2)
        .align_y(Alignment::Center),
    );
    if let Some(e) = &m.error {
        col = col.push(label(e.as_str()).size(t::META).color(t::FAILED));
    }

    col.into()
}

fn create_view<'a>(f: &'a CreateForm, me: &'a Ident, accent: Color) -> Element<'a, Message> {
    let can = !f.busy && !f.d.trim().is_empty() && !f.name.trim().is_empty();
    let mut col = Column::new().spacing(t::S2).push(
        row![
            button(label("Back").size(t::META))
                .padding([t::S1, t::S2])
                .style(t::rail_item(false, accent))
                .on_press_maybe((!f.busy).then_some(cm(CommunityMsg::Back))),
            label("Create a public community")
                .font(t::SANS_BOLD)
                .size(t::TITLE),
        ]
        .spacing(t::S2)
        .align_y(Alignment::Center),
    );

    col = col.push(
        container(
            column![
                label(PUBLIC_NOTICE).size(t::META).line_height(t::LEADING),
                row![
                    label("Creating as").size(t::META).color(t::QUIET),
                    identicon(&me.npub, 18.0, Some(accent)),
                    name(label(&me.label).size(t::META).font(t::SANS_BOLD)),
                    label(&me.fingerprint)
                        .font(t::MONO)
                        .size(t::META)
                        .color(t::QUIET)
                        .wrapping(iced::widget::text::Wrapping::None),
                ]
                .spacing(t::S2)
                .align_y(Alignment::Center),
            ]
            .spacing(t::S1),
        )
        .padding(t::S2)
        .style(t::raised),
    );

    col = col.push(label("Identifier (d tag)").size(t::META).color(t::QUIET));
    col = col.push(
        text_input("e.g. rust-tor (no spaces or ':')", &f.d)
            .on_input(|s| cm(CommunityMsg::CreateD(Draft(s))))
            .padding(t::S2)
            .size(t::BODY)
            .style(t::input(accent)),
    );

    col = col.push(label("Name").size(t::META).color(t::QUIET));
    col = col.push(
        text_input("Community display name", &f.name)
            .on_input(|s| cm(CommunityMsg::CreateName(Draft(s))))
            .padding(t::S2)
            .size(t::BODY)
            .style(t::input(accent)),
    );

    col = col.push(
        label("Description (optional)")
            .size(t::META)
            .color(t::QUIET),
    );
    col = col.push(
        text_input("What this public community is about", &f.description.0)
            .on_input(|s| cm(CommunityMsg::CreateDesc(Draft(s))))
            .padding(t::S2)
            .size(t::BODY)
            .style(t::input(accent)),
    );

    col = col.push(
        label("Additional moderators (optional, comma- or space-separated npub1… or nprofile1…; you are always included)")
            .size(t::META)
            .color(t::QUIET),
    );
    col = col.push(
        text_input("npub1…", &f.moderators)
            .on_input(|s| cm(CommunityMsg::CreateMods(Draft(s))))
            .padding(t::S2)
            .size(t::META)
            .style(t::input(accent)),
    );

    col = col.push(
        label("Preferred onion relays (optional, comma- or space-separated ws://….onion; clearnet refused)")
            .size(t::META)
            .color(t::QUIET),
    );
    col = col.push(
        text_input("ws://….onion", &f.relays)
            .on_input(|s| cm(CommunityMsg::CreateRelays(Draft(s))))
            .padding(t::S2)
            .size(t::META)
            .style(t::input(accent)),
    );

    if let Some(e) = &f.error {
        col = col.push(label(e.as_str()).size(t::META).color(t::FAILED));
    }

    col = col.push(
        button(
            label(if f.busy {
                "Creating: proof of work…"
            } else {
                "Create public community"
            })
            .size(t::BODY),
        )
        .padding([t::S2, t::S3])
        .style(t::primary(accent))
        .on_press_maybe(can.then_some(cm(CommunityMsg::CreateSubmit))),
    );

    col.into()
}

/// Round community mark seeded with `"community:{id}"` so a community named like a person
/// cannot pass for a person's square identicon (matches `groups::mark`).
fn mark<'a>(id: &str, size: f32) -> Element<'a, Message> {
    let icon = crate::identicon::of(&format!("community:{id}"));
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
        .style(move |_| iced::widget::container::Style {
            background: Some(t::GROUND.into()),
            border: Border {
                color: t::LINE,
                width: 1.0,
                radius: (size / 2.0).into(),
            },
            ..iced::widget::container::Style::default()
        })
        .into()
}

fn person<'a>(w: &'a Who, size: f32) -> Element<'a, Message> {
    let mut r = row![identicon(&w.npub, size, None)]
        .spacing(t::S1)
        .align_y(Alignment::Center);
    if let Some(who) = &w.name {
        r = r.push(name(label(who).size(t::META).font(t::SANS_BOLD)));
    }
    r.push(
        label(&w.fingerprint)
            .font(t::MONO)
            .size(t::META)
            .color(t::QUIET)
            .wrapping(iced::widget::text::Wrapping::None),
    )
    .into()
}

fn meta<'a>(words: impl iced::widget::text::IntoFragment<'a>) -> Element<'a, Message> {
    label(words)
        .size(t::META)
        .color(t::QUIET)
        .line_height(t::LEADING)
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ungov_ipc::Author;

    fn author(npub: &str, name: Option<&str>, fp: &str) -> Author {
        Author {
            npub: npub.into(),
            name: name.map(Into::into),
            fingerprint: fp.into(),
            picture: None,
        }
    }

    #[test]
    fn untrusted_community_and_post_text_is_sanitised() {
        let info = CommunityInfo {
            id: "34550:aa:rust".into(),
            naddr: "naddr1x".into(),
            d: "rust\u{202E}bad".into(),
            owner: author("npub1a", Some("Alice\u{202E}fake\nline"), "dead beef"),
            name: "Rust\u{202E}txt\nsecond".into(),
            description: format!("hello\u{202E}world\n\n\n\n{}", "a".repeat(2000)),
            relays: vec!["ws://x.onion\n\u{202E}".into()],
            moderator_count: 1,
            view: ModerationView::AllExceptHidden,
            joined: true,
            updated_at: 10,
        };
        let s = Summary::from(info);
        assert!(!s.name.contains('\u{202E}'));
        assert!(!s.name.contains('\n'));
        assert!(!s.d.contains('\u{202E}'));
        assert!(!s.description.contains('\u{202E}'));
        assert!(s.description.chars().count() <= DESC_CHARS + 1);
        assert!(!s.owner.name.as_deref().unwrap().contains('\u{202E}'));
        assert!(!s.relays[0].contains('\u{202E}'));

        let post = Post::from(CommunityPost {
            id: "00".repeat(32),
            community: "34550:aa:rust".into(),
            author: author("npub1b", Some("Bob\u{202E}"), "1234 abcd"),
            created_at: 20,
            content: format!("safe \u{202E}txt.exe\n{}", "line\n".repeat(100)),
            truncated: false,
            parent_id: None,
            depth: 0,
            score_followed: 1,
            score_total_unverified: 2,
            upvotes_total_unverified: 2,
            downvotes_total_unverified: 0,
            my_vote: Vote::Up,
            replies_total_unverified: 0,
            approved: true,
            reported: false,
            delivery: None,
            media: Vec::new(),
            content_warning: Some("x\u{202E}y".into()),
        });
        assert!(!post.content.contains('\u{202E}'));
        assert!(post.content.lines().count() <= NOTE_LINES);
        assert!(!post.author.name.as_deref().unwrap().contains('\u{202E}'));
    }

    #[test]
    fn moderator_split_partitions_default_added_and_removed() {
        let a = Who::from(author("npub1a", Some("Alice"), "aaaa 1111"));
        let b = Who::from(author("npub1b", Some("Bob"), "bbbb 2222"));
        let c = Who::from(author("npub1c", Some("Carol"), "cccc 3333"));
        let def = vec![a.clone(), b.clone()];
        let trusted = vec![a.clone(), c.clone()];
        let split = split_moderators(&def, &trusted);
        assert_eq!(split.trusted.len(), 2);
        assert_eq!(split.trusted[0].0.npub, "npub1a");
        assert!(split.trusted[0].1, "Alice is from community definition");
        assert_eq!(split.trusted[1].0.npub, "npub1c");
        assert!(!split.trusted[1].1, "Carol was added locally");
        assert_eq!(split.removed.len(), 1);
        assert_eq!(split.removed[0].npub, "npub1b");
    }

    #[test]
    fn vote_toggle_and_back_navigation_work() {
        assert_eq!(toggle_vote(Vote::None, Vote::Up), Vote::Up);
        assert_eq!(toggle_vote(Vote::Up, Vote::Up), Vote::None);
        assert_eq!(toggle_vote(Vote::Up, Vote::Down), Vote::Down);
        assert_eq!(toggle_vote(Vote::Down, Vote::Down), Vote::None);

        let mut c = Communities {
            selected: Some("34550:aa:rust".into()),
            confirm_leave: true,
            pane: Pane::Moderators(ModsPane::default()),
            ..Communities::default()
        };
        c.back();
        assert!(!c.confirm_leave, "first Esc closes leave confirmation");
        assert!(matches!(c.pane, Pane::Moderators(_)));
        c.back();
        assert!(matches!(c.pane, Pane::Posts), "second Esc returns to Posts");

        // Busy state blocks back() and reports busy().
        c.compose.sending = true;
        assert!(c.busy());
        c.pane = Pane::Create(CreateForm::default());
        c.back();
        assert!(matches!(c.pane, Pane::Create(_)));
    }

    #[test]
    fn typed_inputs_hide_text_in_debug_and_epochs_are_globally_monotonic() {
        for msg in [
            CommunityMsg::OpenInput(Draft("secret-open".into())),
            CommunityMsg::ReportNote(Draft("secret-report".into())),
            CommunityMsg::ModInput(Draft("secret-mod".into())),
            CommunityMsg::ModSet(Draft("secret-modset".into()), Some(true)),
            CommunityMsg::CreateD(Draft("secret-d".into())),
            CommunityMsg::CreateName(Draft("secret-name".into())),
            CommunityMsg::CreateDesc(Draft("secret-desc".into())),
            CommunityMsg::CreateMods(Draft("secret-mods".into())),
            CommunityMsg::CreateRelays(Draft("secret-relays".into())),
        ] {
            let dbg = format!("{msg:?}");
            assert!(!dbg.contains("secret-"), "leaked in Debug: {dbg}");
        }

        // Globally monotonic epochs never collide across Default::default() (identity switch).
        let mut a = Communities::default();
        let e1 = a.reset_selected("34550:aa:c1".into());
        let mut b = Communities::default();
        let e2 = b.reset_selected("34550:aa:c2".into());
        assert_ne!(a.tab_epoch, b.tab_epoch);
        assert_ne!(e1, e2);

        // INV-3: dm::contact refuses raw 64-char hex keys so secret keys cannot be pasted.
        assert!(dm::contact(&"a".repeat(64)).is_none());
        assert!(dm::contact("npub1example").is_some());
    }
}
