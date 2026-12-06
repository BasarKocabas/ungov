//! Group chats (guide 11.3) through MDK: one encrypted MLS account database per identity, and
//! the identity's key package (kind 30443, Marmot `transports/nostr.md` "KeyPackage
//! publication"). MDK does the MLS; this module only keys its storage and frames its output.

use std::collections::HashMap;
use std::fs::DirBuilder;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use cgka_engine::account_identity_proof::{
    AccountIdentityProofRequest, AccountIdentityProofSigner,
};
use cgka_engine::feature_registry::FeatureRegistry;
use cgka_engine::key_package::{KeyPackageRequirements, key_package_metadata};
use cgka_engine::{Engine, EngineBuilder};
use cgka_traits::SystemWallClock;
use cgka_traits::app_components::{
    AppComponentData, EncryptedMediaPolicyV2, GROUP_BLOSSOM_IMAGE_COMPONENT_ID,
    GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID, GroupBlossomImageV1, NOSTR_ROUTING_COMPONENT_ID,
    NostrRoutingV1, decode_encrypted_media_policy_v2, decode_group_blossom_image_v1,
    decode_nostr_routing_v1, default_group_components, encode_encrypted_media_policy_v2,
    encode_group_blossom_image_v1, encode_nostr_routing_v1,
};
use cgka_traits::app_event::MarmotAppEvent;
use cgka_traits::engine::{KeyPackage, OutboundWelcome, SendResult};
use cgka_traits::engine_state::PendingStateRef;
use cgka_traits::group::ProtocolProfile;
use cgka_traits::ingest::PeeledMessage;
use cgka_traits::peeler::InboxSealer;
use cgka_traits::transport::{TransportEnvelope, TransportMessage};
use cgka_traits::types::{GroupId, MemberId, MessageId};
use hkdf::Hkdf;
use nostr::event::{Event, EventBuilder, FinalizeEvent, FinalizeUnsignedEvent, Kind, Tag};
use nostr::key::{Keys, PublicKey};
use nostr::types::Timestamp;
use secrecy::{ExposeSecret, SecretBox};
use sha2::Sha256;
use storage_sqlite::{SqlCipherKey, SqliteAccountStorage};
use transport_nostr_peeler::{
    KIND_MARMOT_WELCOME_RUMOR, NostrInboxSealer, NostrMlsPeeler, sealed_welcome_event_len,
};

use ungov_proto::media::{
    MARMOT_LOCATOR_BLOSSOM_V1, MAX_BLOSSOM_SERVERS, MAX_NOTE_ATTACHMENTS, MarmotImetaV2,
};
use ungov_proto::policy::Preset;
use ungov_proto::{OnionHttpBase, OnionUrl};

use crate::Error;
use crate::store::{GroupMessage, GroupRow, Store};
use crate::sync::isolation::Class;
use crate::sync::outbox::Draft;
use crate::sync::outbox::uniform_ms;

pub const KIND_KEY_PACKAGE: Kind = Kind::Custom(30443);
pub const KIND_GROUP_EVENT: Kind = Kind::Custom(445);

/// A published key package is replaced this long before it expires.
pub const KEY_PACKAGE_RENEW_SECS: u64 = 7 * 24 * 3600;

pub type MlsEngine = Engine<SqliteAccountStorage>;

/// The features our engines advertise and every group we create requires: SelfRemove
/// (proposal type `0x000a`, Marmot `foundation/registries.md`), without which a member cannot
/// leave (`protocol-core/member-departure.md`), as MDK's own app registers it.
fn feature_registry() -> FeatureRegistry {
    use cgka_traits::capabilities::{Capability, CapabilityRequirement, Feature, RequirementLevel};
    let mut registry = FeatureRegistry::new();
    registry.register(
        Feature("self-remove"),
        CapabilityRequirement {
            requires: Capability::Proposal(0x000a),
            level: RequirementLevel::Required,
            description: "Marmot SelfRemove group departure",
        },
    );
    registry
}

/// The open MLS engines of an unlocked vault, opened on first use.
pub struct Mls {
    dir: PathBuf,
    /// The vault's `mls.db` sub-key; each identity's database key is derived from it.
    root: SecretBox<[u8; 32]>,
    engines: HashMap<i64, MlsEngine>,
}

impl Mls {
    pub fn new(dir: PathBuf, root: SecretBox<[u8; 32]>) -> Self {
        Self {
            dir,
            root,
            engines: HashMap::new(),
        }
    }

    /// Identity ids are never reused (`identity_retired`), so a file never outlives its owner
    /// into a new identity, and its name says nothing the main database does not.
    fn path(&self, identity: i64) -> PathBuf {
        self.dir.join(format!("{identity}.db"))
    }

    fn key(&self, identity: i64) -> SqlCipherKey {
        let hk = Hkdf::<Sha256>::new(None, self.root.expose_secret());
        let mut okm = zeroize::Zeroizing::new([0u8; 32]);
        hk.expand(format!("identity {identity}").as_bytes(), okm.as_mut())
            .expect("32 bytes is a valid HKDF-SHA256 length");
        SqlCipherKey::raw(*okm)
    }

    pub fn engine(&mut self, identity: i64, keys: &Keys) -> Result<&mut MlsEngine, Error> {
        if !self.engines.contains_key(&identity) {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&self.dir)?;
            let storage =
                SqliteAccountStorage::open_encrypted(self.path(identity), &self.key(identity))
                    .map_err(|e| Error::Mls(e.to_string()))?;
            let mut engine = EngineBuilder::new(storage)
                .identity(keys.public_key().to_bytes().to_vec())
                .account_identity_proof_signer(Arc::new(ProofSigner(keys.clone())))
                .feature_registry(feature_registry())
                // MDK's defaults (profile, admin policy, lifecycle) plus Nostr routing,
                // encrypted media v2 (0x800b), group Blossom image (0x8002), and history rule.
                .supported_app_components(default_group_components().into_iter().chain([
                    NOSTR_ROUTING_COMPONENT_ID,
                    GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
                    GROUP_BLOSSOM_IMAGE_COMPONENT_ID,
                    HISTORY_COMPONENT_ID,
                ]))
                .peeler(Box::new(NostrMlsPeeler::default()))
                .build()
                .map_err(|e| Error::Mls(e.to_string()))?;
            // A reopened account's groups stay closed until hydrated: without this every
            // send after a restart failed with `unknown group` (manual Tor run, 2026-11-29).
            // A group that fails to hydrate is quarantined by MDK; the rest still open.
            engine
                .hydrate_all_stored_groups()
                .map_err(|e| Error::Mls(e.to_string()))?;
            self.engines.insert(identity, engine);
        }
        Ok(self.engines.get_mut(&identity).expect("inserted above"))
    }

    /// Delete the MLS state of identities that no longer exist: a crash or an error between
    /// `identity_delete` and [`Mls::remove`] must not leave a deleted identity's groups behind.
    pub fn sweep(&mut self, keep: &[i64]) -> Result<(), Error> {
        let entries = match std::fs::read_dir(&self.dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            entries => entries?,
        };
        for entry in entries {
            let name = entry?.file_name();
            let id = name
                .to_str()
                .and_then(|n| n.split('.').next()?.parse::<i64>().ok());
            if let Some(id) = id.filter(|id| !keep.contains(id)) {
                self.remove(id)?;
            }
        }
        Ok(())
    }

    /// Close and delete an identity's MLS state (identity.delete).
    pub fn remove(&mut self, identity: i64) -> Result<(), Error> {
        self.engines.remove(&identity);
        let path = self.path(identity);
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let mut p = path.clone().into_os_string();
            p.push(suffix);
            remove_if_exists(Path::new(&p))?;
        }
        Ok(())
    }
}

fn remove_if_exists(path: &Path) -> Result<(), Error> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

/// Signs MDK's account-identity proof (an unpublished Nostr event) with the identity key.
struct ProofSigner(Keys);

impl AccountIdentityProofSigner for ProofSigner {
    fn sign_account_identity_proof(
        &self,
        request: &AccountIdentityProofRequest,
    ) -> Result<[u8; 64], String> {
        let event = request
            .proof_event()?
            .finalize(&self.0)
            .map_err(|e| e.to_string())?;
        Ok(event.sig.to_bytes())
    }
}

/// Most relays a group we create routes through: every member keeps a circuit to each.
pub const MAX_GROUP_RELAYS: usize = 5;
/// Marmot's default chat message kind (inner app event, `foundation/application-messages.md`).
pub const KIND_CHAT: u16 = 9;
/// Inner application data (NIP-78), used for the channel directory (guide 11.3).
pub const KIND_APP_DATA: u16 = 30078;

/// The `marmot.transport.nostr.routing.v1` component of a new group, and the group as sync
/// will see it: a fresh random `nostr_group_id` (never derived from anything, spec "Required
/// group state") and the first [`MAX_GROUP_RELAYS`] of `relays`.
pub fn routing_component(
    group_id: Vec<u8>,
    relays: &[OnionUrl],
) -> Result<(AppComponentData, GroupRow), Error> {
    let mut id = [0u8; 32];
    getrandom::fill(&mut id).map_err(|_| Error::Random)?;
    let relays = &relays[..relays.len().min(MAX_GROUP_RELAYS)];
    let routing = NostrRoutingV1::new(id, relays.iter().map(|u| u.to_string()).collect())
        .map_err(Error::Mls)?;
    let component = AppComponentData {
        component_id: NOSTR_ROUTING_COMPONENT_ID,
        data: encode_nostr_routing_v1(&routing).map_err(Error::Mls)?,
    };
    Ok((
        component,
        GroupRow {
            group_id,
            nostr_group_id: id,
            relays: relays.to_vec(),
        },
    ))
}

/// Candidates older than this are stale (`foundation/key-packages.md`, "Selection").
pub const FRESH_SECS: u64 = 30 * 24 * 3600;
/// Most key packages one commit adds for one account (same section).
pub const MAX_PER_ACCOUNT: usize = 20;
/// Longest `Lifetime` a candidate may carry: 84 days and an hour (same section).
const MAX_LIFETIME_SECS: u64 = 7_261_200;

/// The key packages to add `peer` with, from their stored kind 30443 events (one per slot):
/// valid for `req`, bound to `peer`, current, advertising [`HISTORY_COMPONENT_ID`];
/// non-last-resort first, then newest, then lower
/// KeyPackageRef (`transports/nostr.md`); every fresh one up to [`MAX_PER_ACCOUNT`], else the
/// single best stale one.
// shortcut: kind 5 slot deletions are not fetched; a deleted slot's last package may be picked
// and its Welcome go unread. Fetch them with the packages once multi-device matters.
pub fn select(
    events: &[Event],
    peer: &PublicKey,
    req: &KeyPackageRequirements,
    now: u64,
) -> Vec<KeyPackage> {
    let mut valid: Vec<(bool, u64, String, KeyPackage)> = events
        .iter()
        .filter_map(|ev| {
            if ev.pubkey != *peer || ev.kind != KIND_KEY_PACKAGE {
                return None;
            }
            let bytes = BASE64.decode(&ev.content).ok()?;
            let kp =
                KeyPackage::with_source_event_id(bytes, MessageId::new(ev.id.to_bytes().to_vec()))
                    .with_protocol_profile(ProtocolProfile::Current);
            let meta = key_package_metadata(&kp).ok()?;
            let i = ev
                .tags
                .iter()
                .find(|t| t.kind() == "i")
                .and_then(|t| t.content());
            let ok = meta.credential_identity_hex == peer.to_hex()
                && i == Some(meta.key_package_ref_hex.as_str())
                && meta.not_before <= now
                && now <= meta.not_after
                && meta.not_after - meta.not_before <= MAX_LIFETIME_SECS
                // Only members whose app knows the history rule (MDK cannot require an
                // app-owned component of members, so we do).
                && meta.app_components.contains(&HISTORY_COMPONENT_ID)
                && req.validate(&kp).is_ok();
            ok.then(|| {
                (
                    meta.last_resort,
                    ev.created_at.as_secs(),
                    meta.key_package_ref_hex,
                    kp,
                )
            })
        })
        .collect();
    valid.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)).then(a.2.cmp(&b.2)));
    let fresh: Vec<KeyPackage> = valid
        .iter()
        .filter(|v| v.1 + FRESH_SECS >= now)
        .take(MAX_PER_ACCOUNT)
        .map(|v| v.3.clone())
        .collect();
    if fresh.is_empty() {
        valid.into_iter().take(1).map(|v| v.3).collect()
    } else {
        fresh
    }
}

/// Inbox relays (kind 10050, at most [`crate::dm::MAX_INBOXES`]) of each member being added.
pub type Inboxes = HashMap<PublicKey, Vec<OnionUrl>>;

/// The key packages to add `peers` with ([`select`]) and their inbox relays, for creating a
/// group or inviting to one. Fails if any of them lacks either.
pub fn members(
    store: &Store,
    peers: &[PublicKey],
    req: &KeyPackageRequirements,
    now: u64,
) -> Result<(Vec<KeyPackage>, Inboxes), Error> {
    let (mut kps, mut inboxes) = (Vec::new(), Inboxes::new());
    for peer in peers {
        // Checked again here, just before MDK: the vault may have gained this identity while
        // the lookup ran without a lock (INV-6).
        if store.identity_by_pubkey(peer)?.is_some() {
            return Err(Error::LinksIdentities);
        }
        let stored = store.events_by(peer, KIND_KEY_PACKAGE, 100)?;
        let chosen = select(&stored, peer, req, now);
        if chosen.is_empty() {
            return Err(Error::Invalid("a contact has no usable key package"));
        }
        let mut inbox = store.inbox_relays(peer)?;
        inbox.truncate(crate::dm::MAX_INBOXES);
        if inbox.is_empty() {
            return Err(Error::Invalid(
                "a contact has no inbox relays and cannot be invited yet",
            ));
        }
        inboxes.insert(*peer, inbox);
        kps.extend(chosen);
    }
    Ok((kps, inboxes))
}

/// Queue a kind 445 for every relay of a group on its identity's Groups sessions, each copy
/// with its own delay, as invites do.
pub fn queue_event(
    store: &mut Store,
    identity: i64,
    relays: &[OnionUrl],
    event: &Event,
    preset: Preset,
) -> Result<(), Error> {
    let now = crate::sync::engine::now_ms();
    for url in relays {
        let relay = store.relay_row(url)?;
        let at = now + uniform_ms(preset.private_delay(), &mut crate::sync::outbox::os_rng);
        store.outbox_add(identity, Class::Groups.as_str(), relay.id, event, at)?;
    }
    Ok(())
}

/// Queue what MDK asks to publish for `group`. A commit (with any welcomes) waits in
/// `mls_pending` until a relay accepts it (publish-before-apply); messages and proposals are
/// only sent. Welcomes MDK regenerates go to the inboxes we hold for their recipients.
pub fn publish(
    store: &mut Store,
    identity: i64,
    keys: &Keys,
    group: &GroupRow,
    msg: &TransportMessage,
    staged: Option<(PendingStateRef, &[OutboundWelcome])>,
    preset: Preset,
) -> Result<(), Error> {
    let event = Event::from_json(&msg.payload)
        .map_err(|_| Error::Mls("a group event is not a Nostr event".into()))?;
    if let Some((pending, welcomes)) = staged {
        let mut inboxes = Inboxes::new();
        for w in welcomes {
            if let Ok(to) = PublicKey::from_slice(w.recipient.as_slice()) {
                let mut inbox = store.inbox_relays(&to)?;
                inbox.truncate(crate::dm::MAX_INBOXES);
                inboxes.insert(to, inbox);
            }
        }
        let welcomes = addressed(keys, welcomes, &inboxes)?;
        store.mls_pending_add(
            identity,
            pending.as_u64(),
            &group.group_id,
            &event.id,
            &welcomes,
        )?;
    }
    queue_event(store, identity, &group.relays, &event, preset)
}

/// Queue one result of `send` or `advance_convergence`: commits staged, messages and proposals
/// sent; nothing for a send MDK keeps queued. Yields the transport id of an application message.
pub fn publish_result(
    store: &mut Store,
    identity: i64,
    keys: &Keys,
    group: &GroupRow,
    result: &SendResult,
    preset: Preset,
) -> Result<Option<MessageId>, Error> {
    match result {
        SendResult::GroupEvolution {
            msg,
            welcomes,
            pending,
        } => publish(
            store,
            identity,
            keys,
            group,
            msg,
            Some((*pending, welcomes)),
            preset,
        )
        .map(|()| None),
        SendResult::ApplicationMessage { msg, .. } => {
            publish(store, identity, keys, group, msg, None, preset)?;
            Ok(Some(msg.id.clone()))
        }
        SendResult::Proposal { msg } => {
            publish(store, identity, keys, group, msg, None, preset).map(|()| None)
        }
        _ => Ok(None),
    }
}

/// The group a kind 445 from MDK belongs to, by its transport group id (the `h` tag).
pub fn group_of<'a>(groups: &'a [GroupRow], msg: &TransportMessage) -> Option<&'a GroupRow> {
    match &msg.envelope {
        TransportEnvelope::GroupMessage { transport_group_id } => groups
            .iter()
            .find(|g| g.nostr_group_id.as_slice() == transport_group_id.as_slice()),
        TransportEnvelope::Welcome { .. } => None,
    }
}

/// The group's `h` and relays as its routing component says now (onion URLs only, P-7, at
/// most [`MAX_GROUP_RELAYS`]).
pub fn routing(engine: &MlsEngine, gid: &GroupId) -> Result<GroupRow, Error> {
    use cgka_traits::engine::CgkaEngine;
    let bytes = engine
        .app_component(gid, NOSTR_ROUTING_COMPONENT_ID)
        .map_err(|e| Error::Mls(e.to_string()))?
        .ok_or_else(|| Error::Mls("the group has no Nostr routing".into()))?;
    let routing = decode_nostr_routing_v1(&bytes).map_err(Error::Mls)?;
    let mut relays = Vec::new();
    for u in &routing.relays {
        if let Ok(url) = u.trim_end_matches('/').parse()
            && !relays.contains(&url)
        {
            relays.push(url);
            if relays.len() == MAX_GROUP_RELAYS {
                break;
            }
        }
    }
    Ok(GroupRow {
        group_id: gid.as_slice().to_vec(),
        nostr_group_id: routing.nostr_group_id,
        relays,
    })
}

/// ungov's history rule (owner, 2026-11-30), an app-owned component (MDK: ids from
/// `0xf000` are the host's). One byte: [`HistoryRule::Delete`] 1, [`HistoryRule::Keep`] 2.
/// MDK refuses an app-owned id as a required component, so it is an optional one in group
/// state, and [`select`] adds only members whose key packages advertise it.
pub const HISTORY_COMPONENT_ID: u16 = 0xf001;

/// What a member's device does with the group's messages once it leaves or is removed.
/// Chosen by the creator, with no default, and fixed for the group's life: a later change
/// in group state is ignored (and reported), so nobody can switch it before a removal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryRule {
    /// The member's app deletes the group's messages (ours and MDK's) from the device.
    Delete,
    /// The member keeps the messages it had, read-only ([`crate::Core::group_past_list`]).
    Keep,
}

impl HistoryRule {
    pub fn as_str(self) -> &'static str {
        match self {
            HistoryRule::Delete => "delete",
            HistoryRule::Keep => "keep",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "delete" => Some(HistoryRule::Delete),
            "keep" => Some(HistoryRule::Keep),
            _ => None,
        }
    }

    fn byte(self) -> u8 {
        match self {
            HistoryRule::Delete => 1,
            HistoryRule::Keep => 2,
        }
    }
}

pub fn history_component(rule: HistoryRule) -> AppComponentData {
    AppComponentData {
        component_id: HISTORY_COMPONENT_ID,
        data: vec![rule.byte()],
    }
}

/// The rule the group's state carries now. `None`: none, or not one we know (a group made
/// before the rule existed, or by another client); such a group is treated as
/// [`HistoryRule::Keep`], which deletes nothing.
pub fn history(engine: &MlsEngine, gid: &GroupId) -> Result<Option<HistoryRule>, Error> {
    use cgka_traits::engine::CgkaEngine;
    let bytes = engine
        .app_component(gid, HISTORY_COMPONENT_ID)
        .map_err(|e| Error::Mls(e.to_string()))?;
    Ok(match bytes.as_deref() {
        Some([1]) => Some(HistoryRule::Delete),
        Some([2]) => Some(HistoryRule::Keep),
        _ => None,
    })
}

/// Decoded `marmot.group.encrypted-media.v2` (`0x800b`) policy filtered to onion endpoints (INV-1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupMediaPolicy {
    pub blossom_v1_allowed: bool,
    pub endpoints: Vec<OnionHttpBase>,
}

/// Encode `marmot.group.encrypted-media.v2` (`0x800b`) with ordered, deduplicated onion Blossom
/// server endpoints (up to [`MAX_BLOSSOM_SERVERS`]). Requires at least one server.
pub fn media_policy_component(servers: &[OnionHttpBase]) -> Result<AppComponentData, Error> {
    let mut urls = Vec::new();
    for srv in servers {
        let w = srv.to_whatwg_string();
        if !urls.contains(&w) {
            urls.push(w);
            if urls.len() >= MAX_BLOSSOM_SERVERS {
                break;
            }
        }
    }
    if urls.is_empty() {
        return Err(Error::Invalid(
            "at least one onion Blossom server is required for group media",
        ));
    }
    let policy = EncryptedMediaPolicyV2::blossom_default(urls).map_err(Error::Mls)?;
    let data = encode_encrypted_media_policy_v2(&policy).map_err(Error::Mls)?;
    Ok(AppComponentData {
        component_id: GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID,
        data,
    })
}

/// Read and decode a group's `0x800b` encrypted-media policy, filtering endpoints strictly to
/// valid onion `OnionHttpBase` values (INV-1). Returns `Ok(None)` if `0x800b` is absent.
pub fn media_policy(engine: &MlsEngine, gid: &GroupId) -> Result<Option<GroupMediaPolicy>, Error> {
    use cgka_traits::engine::CgkaEngine;
    let Some(bytes) = engine
        .app_component(gid, GROUP_ENCRYPTED_MEDIA_V2_COMPONENT_ID)
        .map_err(|e| Error::Mls(e.to_string()))?
    else {
        return Ok(None);
    };
    decode_media_policy(&bytes).map(Some)
}

/// Decode `0x800b` component bytes into a [`GroupMediaPolicy`] (part of [`media_policy`]).
pub fn decode_media_policy(bytes: &[u8]) -> Result<GroupMediaPolicy, Error> {
    let policy = decode_encrypted_media_policy_v2(bytes).map_err(Error::Mls)?;
    let blossom_v1_allowed = policy
        .allowed_locator_kinds
        .iter()
        .any(|k| k == MARMOT_LOCATOR_BLOSSOM_V1);
    let mut endpoints = Vec::new();
    if blossom_v1_allowed {
        for ep in &policy.default_blob_endpoints {
            if ep.locator_kind != MARMOT_LOCATOR_BLOSSOM_V1 {
                continue;
            }
            if let Ok(base) = ep.base_url.parse::<OnionHttpBase>()
                && !endpoints.contains(&base)
            {
                endpoints.push(base);
                if endpoints.len() >= MAX_BLOSSOM_SERVERS {
                    break;
                }
            }
        }
    }
    Ok(GroupMediaPolicy {
        blossom_v1_allowed,
        endpoints,
    })
}

/// Encode `marmot.group.blossom.image.v1` (`0x8002`) — pass `GroupBlossomImageV1::default()` to clear.
pub fn avatar_component(img: &GroupBlossomImageV1) -> Result<AppComponentData, Error> {
    let data = encode_group_blossom_image_v1(img).map_err(Error::Mls)?;
    Ok(AppComponentData {
        component_id: GROUP_BLOSSOM_IMAGE_COMPONENT_ID,
        data,
    })
}

/// Read and decode a group's `0x8002` encrypted avatar state (`None` if absent or cleared).
pub fn avatar(engine: &MlsEngine, gid: &GroupId) -> Result<Option<GroupBlossomImageV1>, Error> {
    use cgka_traits::engine::CgkaEngine;
    let Some(bytes) = engine
        .app_component(gid, GROUP_BLOSSOM_IMAGE_COMPONENT_ID)
        .map_err(|e| Error::Mls(e.to_string()))?
    else {
        return Ok(None);
    };
    decode_avatar(&bytes)
}

/// Decode `0x8002` component bytes (part of [`avatar`]); `None` if cleared.
pub fn decode_avatar(bytes: &[u8]) -> Result<Option<GroupBlossomImageV1>, Error> {
    let img = decode_group_blossom_image_v1(bytes).map_err(Error::Mls)?;
    Ok(img.is_present().then_some(img))
}

/// Parse valid Marmot `encrypted-media-v2` `imeta` tags from an inner `kind:9` message.
/// Validation is attachment-local: malformed `imeta` tags are skipped without dropping
/// the message or sibling valid attachments, capped at [`MAX_NOTE_ATTACHMENTS`].
pub fn parse_marmot_imeta_tags(tags: &[Vec<String>]) -> Vec<MarmotImetaV2> {
    let mut out = Vec::new();
    for tag in tags {
        if tag.first().map(String::as_str) != Some("imeta") {
            continue;
        }
        if let Ok(parsed) = MarmotImetaV2::parse(tag) {
            out.push(parsed);
            if out.len() >= MAX_NOTE_ATTACHMENTS {
                break;
            }
        }
    }
    out
}

/// Most tags kept of a received group message.
pub const MAX_TAGS: usize = 32;
/// Most bytes of tag values kept of a received group message (sized for up to 4
/// `encrypted-media-v2` `imeta` tags with multiple onion locators and filenames).
pub const MAX_TAG_BYTES: usize = 8192;

/// A decrypted application message as stored: MDK's inner app event (Marmot
/// `foundation/application-messages.md`). `None` if it does not decode or its kind is out of
/// range; the content is cut to [`crate::dm::MAX_TEXT`] bytes.
pub fn message(
    group_id: &GroupId,
    message_id: &MessageId,
    sender: &MemberId,
    epoch: u64,
    payload: &[u8],
) -> Option<GroupMessage> {
    let event = MarmotAppEvent::decode(payload).ok()?;
    let mut content = event.content;
    if content.len() > crate::dm::MAX_TEXT {
        let mut end = crate::dm::MAX_TEXT;
        while !content.is_char_boundary(end) {
            end -= 1;
        }
        content.truncate(end);
    }
    // Tags are kept while they fit: at most MAX_TAGS, MAX_TAG_BYTES in all.
    let mut left = MAX_TAG_BYTES;
    let tags: Vec<Vec<String>> = event
        .tags
        .into_iter()
        .take(MAX_TAGS)
        .take_while(|t| {
            let n: usize = t.iter().map(String::len).sum();
            let fits = n <= left;
            left = left.saturating_sub(n);
            fits
        })
        .collect();
    let kind = u16::try_from(event.kind).ok()?;
    let channel = match kind {
        // Only the channel directory is app data we read, and only a valid one is kept (so an
        // admin's broken directory cannot hide the valid one before it); the rest is dropped.
        KIND_APP_DATA => {
            let d = tag_value(&tags, "d")?;
            let valid = d == crate::channels::DIRECTORY_D
                && crate::channels::Directory::decode(&content).is_some();
            valid.then(|| d.to_owned())?
        }
        _ => tag_value(&tags, "channel").unwrap_or_default().to_owned(),
    };
    Some(GroupMessage {
        group_id: group_id.as_slice().to_vec(),
        message_id: message_id.as_slice().to_vec(),
        sender: sender.as_slice().to_vec(),
        epoch,
        kind,
        tags,
        content,
        created_at: event.created_at,
        channel,
        media: Vec::new(),
    })
}

/// Largest `ms` tag: milliseconds within the message's second.
pub const MAX_MS: u16 = 999;

/// A chat message's `ms` tag: its order within its second, set by the sender inside the
/// ciphertext (0 when absent or not a number up to [`MAX_MS`]). Orders only messages of the
/// same second, so a member can do nothing with it beyond what its date already allows.
pub fn ms_of(tags: &[Vec<String>]) -> u16 {
    tag_value(tags, "ms")
        .filter(|v| (1..=3).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|v| v.parse().ok())
        .filter(|ms| *ms <= MAX_MS)
        .unwrap_or(0)
}

/// The value of the first tag named `name`.
pub fn tag_value<'a>(tags: &'a [Vec<String>], name: &str) -> Option<&'a str> {
    tags.iter()
        .find(|t| t.first().is_some_and(|n| n == name))
        .and_then(|t| t.get(1))
        .map(String::as_str)
}

/// Seal an unsealed MDK [`OutboundWelcome`] into the kind-444 rumor, NIP-59 seal, and unmined
/// [`placeholder`] wrap; the real gift wrap is mined later outside the daemon's lock
/// ([`WelcomePending::mine`]).
pub fn seal_welcome(keys: &Keys, welcome: &OutboundWelcome) -> Result<(Event, PublicKey), Error> {
    let metadata = welcome
        .metadata
        .as_ref()
        .ok_or_else(|| Error::Mls("welcome without metadata".into()))?;
    if !welcome.payload.aad.is_empty()
        || welcome.payload.ciphertext.is_empty()
        || metadata.relays.is_empty()
    {
        return Err(Error::Mls(
            "welcome without bytes or relays, or with AAD".into(),
        ));
    }
    let to = PublicKey::from_slice(welcome.recipient.as_slice())
        .map_err(|_| Error::Mls("welcome recipient is not a public key".into()))?;
    let now = crate::sync::engine::now_ms() / 1000;
    let e = crate::vault::hex(metadata.key_package_event_id.as_slice());
    let relays = metadata.relays.iter().map(|r| r.as_str());
    let mut rumor = EventBuilder::new(
        Kind::Custom(KIND_MARMOT_WELCOME_RUMOR),
        BASE64.encode(&welcome.payload.ciphertext),
    )
    .tags([Tag::custom("e", [e]), Tag::custom("relays", relays)])
    .custom_created_at(Timestamp::from_secs(now))
    .finalize_unsigned(keys.public_key());
    rumor.ensure_id();
    let seal = crate::dm::seal(keys, &rumor, &to)?;
    Ok((placeholder(&seal, &to)?, to))
}

/// Open a received gift-wrapped Welcome for `keys` through MDK's Nostr inbox sealer.
pub async fn unseal_welcome(keys: &Keys, msg: &TransportMessage) -> Result<PeeledMessage, Error> {
    NostrInboxSealer::new(Arc::new(keys.clone()), Arc::new(SystemWallClock))
        .unseal(msg)
        .await
        .map_err(|e| Error::Mls(e.to_string()))
}

/// Each welcome [`placeholder`] (as JSON) with its recipient's inbox relays: what
/// [`queue_welcomes`] releases, kept as is while an invite's commit waits for its relay's OK.
pub fn addressed(
    keys: &Keys,
    welcomes: &[OutboundWelcome],
    inboxes: &Inboxes,
) -> Result<Vec<(String, Vec<String>)>, Error> {
    welcomes
        .iter()
        .map(|w| {
            let (wrap, to) = seal_welcome(keys, w)?;
            let urls = inboxes.get(&to).into_iter().flatten();
            Ok((wrap.as_json(), urls.map(|u| u.to_string()).collect()))
        })
        .collect()
}

/// Room for the `nonce` tag mining adds to a wrap (a u128 and the target, quoted).
const NONCE_ROOM: usize = 128;

/// Refuse if any welcome's gift wrap would be larger than `max` bytes (what relays accept,
/// [`ungov_proto::MAX_BIG_EVENT`]). A welcome carries the group's ratchet tree, so it grows
/// with the group (about 1 KB per member); [`sealed_welcome_event_len`] computes the wrap's
/// serialized size directly from the unsealed welcome. Run before an invite's commit is published.
pub fn welcomes_fit(welcomes: &[OutboundWelcome], max: usize) -> Result<(), Error> {
    const TOO_LARGE: Error =
        Error::Invalid("the group is too large for a welcome to reach new members");
    for w in welcomes {
        let Some(metadata) = &w.metadata else {
            return Err(Error::Mls("welcome without metadata".into()));
        };
        if !w.payload.aad.is_empty()
            || w.payload.ciphertext.is_empty()
            || metadata.relays.is_empty()
        {
            return Err(Error::Mls(
                "welcome without bytes or relays, or with AAD".into(),
            ));
        }
        if sealed_welcome_event_len(w) + NONCE_ROOM > max {
            return Err(TOO_LARGE);
        }
    }
    Ok(())
}

/// Release welcomes for sending: each waits in `group_welcome` until it is mined outside the
/// daemon's lock ([`WelcomePending`]), then goes to its recipient's inbox relays on Oneshot.
pub fn queue_welcomes(
    store: &mut Store,
    identity: i64,
    welcomes: &[(String, Vec<String>)],
) -> Result<(), Error> {
    for (placeholder, urls) in welcomes {
        if !urls.is_empty() {
            store.group_welcome_add(identity, placeholder, urls)?;
        }
    }
    Ok(())
}

/// The unmined wrap [`seal_welcome`] produces in place of a welcome gift wrap: kind 1059 with
/// the recipient's `p` tag, a NIP-70 `-` tag so no relay takes it, and the seal itself as
/// content, signed by a throwaway key. It only ever waits in our encrypted store;
/// [`WelcomePending::mine`] wraps the seal properly.
fn placeholder(seal: &Event, to: &PublicKey) -> Result<Event, Error> {
    EventBuilder::new(Kind::GiftWrap, seal.as_json())
        .tags([Tag::public_key(*to), Tag::protected()])
        .custom_created_at(seal.created_at)
        .finalize(&Keys::generate())
        .map_err(|_| Error::Sign)
}

/// The seal and recipient inside a placeholder; `None` if it is not one of ours.
/// Public only for the fuzz targets in `fuzz/`.
#[doc(hidden)]
pub fn unplaceholder(raw: &str) -> Option<(Event, PublicKey)> {
    let p = Event::from_json(raw).ok()?;
    let to = p.tags.public_keys().next()?;
    let protected = p.tags.iter().any(|t| t.as_slice() == ["-"]);
    if p.kind != Kind::GiftWrap || !protected || p.verify().is_err() {
        return None;
    }
    let seal = Event::from_json(&p.content).ok()?;
    (seal.kind == Kind::Seal && seal.verify().is_ok()).then_some((seal, to))
}

/// A released welcome, read under the lock ([`crate::Core::welcome_next`]).
pub struct WelcomePending {
    pub(crate) row: i64,
    pub(crate) identity: i64,
    seal: Event,
    to: PublicKey,
    pub(crate) urls: Vec<String>,
    pow_bits: u8,
}

/// A welcome gift wrap with its PoW, ready for [`crate::Core::welcome_finish`].
pub struct WelcomeMined {
    pub(crate) row: i64,
    pub(crate) identity: i64,
    pub(crate) wrap: Event,
    pub(crate) urls: Vec<String>,
}

impl WelcomePending {
    /// The released welcome in row `row`; `None` if the row is not a placeholder of ours.
    pub(crate) fn new(
        row: i64,
        identity: i64,
        raw: &str,
        urls: Vec<String>,
        pow_bits: u8,
    ) -> Option<Self> {
        let (seal, to) = unplaceholder(raw)?;
        Some(Self {
            row,
            identity,
            seal,
            to,
            urls,
            pow_bits,
        })
    }

    /// Its `group_welcome` row, for [`crate::Core::welcome_drop`].
    pub fn row(&self) -> i64 {
        self.row
    }

    /// Gift-wrap the seal with PoW (guide 11.2 steps 3-4). Blocking and slow; needs no lock.
    pub fn mine(self) -> Result<WelcomeMined, Error> {
        let now = crate::sync::engine::now_ms() / 1000;
        let wrap = crate::dm::gift_wrap(
            &self.seal,
            &self.to,
            self.pow_bits,
            now,
            &mut crate::sync::outbox::os_rng,
        )?;
        Ok(WelcomeMined {
            row: self.row,
            identity: self.identity,
            wrap,
            urls: self.urls,
        })
    }
}

/// Queue a mined welcome for its recipient's inbox relays on Oneshot, each copy with its own
/// delay, as DMs are (guide 11.2 step 6). Nothing if the row is gone (identity deleted).
pub fn finish_welcome(
    store: &mut Store,
    mined: &WelcomeMined,
    preset: Preset,
    now_ms: u64,
    rng: &mut dyn FnMut() -> u64,
) -> Result<(), Error> {
    // All copies or none: the row goes with them.
    store.atomically(|store| {
        if !store.group_welcome_remove(mined.row)? {
            return Ok(());
        }
        for url in &mined.urls {
            let url: OnionUrl = url.parse().map_err(|_| Error::BadDatabase)?;
            let relay = store.relay_row(&url)?;
            let at = now_ms + uniform_ms(preset.private_delay(), rng);
            store.outbox_add(
                mined.identity,
                Class::Oneshot.as_str(),
                relay.id,
                &mined.wrap,
                at,
            )?;
        }
        Ok(())
    })
}

/// The `d` slot of the identity's key package: the one it already published, else 32 fresh
/// random bytes. Never derived from identity material (spec: "Devices and publication slots").
pub fn slot_of(published: Option<&Event>) -> Result<String, Error> {
    if let Some(d) = published.and_then(|e| e.tags.identifier()) {
        return Ok(d.to_string());
    }
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|_| Error::Random)?;
    Ok(crate::vault::hex(&b))
}

/// The key package `published` carries, if this engine can still join with it and it is
/// neither near expiry nor behind the capabilities a new one would advertise.
pub fn still_good(engine: &MlsEngine, published: &Event, now: u64) -> Result<bool, Error> {
    let Ok(bytes) = BASE64.decode(&published.content) else {
        return Ok(false);
    };
    let owned = engine
        .durably_owned_key_packages()
        .map_err(|e| Error::Mls(e.to_string()))?;
    let Some(kp) = owned.into_iter().find(|kp| kp.bytes() == bytes) else {
        return Ok(false);
    };
    let meta = key_package_metadata(&kp).map_err(|e| Error::Mls(e.to_string()))?;
    Ok(meta.not_after > now + KEY_PACKAGE_RENEW_SECS
        && engine
            .key_package_advertises_current_capabilities(&kp)
            .map_err(|e| Error::Mls(e.to_string()))?)
}

/// A replaced key package's private key material is kept this long after its replacement is
/// published, for welcomes already on the way. The spec's bound is 24 hours
/// (`foundation/key-packages.md`, "Selection"); the daemon checks every 6 to 7 hours, so 16
/// keeps every deletion inside it while the vault is unlocked.
pub const RETIRE_GRACE_SECS: u64 = 16 * 3600;

/// Delete the private material of every owned key package but the one `published` carries,
/// once that one is a day old, and of any past its `not_after` (same section: a replaced
/// last-resort package's `init_key` must go within 24 hours of the replacement).
// shortcut: the day counts from the replacement's `created_at`, not from a relay's OK; a
// replacement no relay took for a day leaves the old package published but unusable. Count
// from the outbox's first `sent` row if that ever matters.
pub async fn retire(engine: &mut MlsEngine, published: &Event, now: u64) -> Result<(), Error> {
    use cgka_traits::engine::CgkaEngine;
    let current = BASE64.decode(&published.content).unwrap_or_default();
    let grace_over = published.created_at.as_secs() + RETIRE_GRACE_SECS <= now;
    let owned = engine
        .durably_owned_key_packages()
        .map_err(|e| Error::Mls(e.to_string()))?;
    for kp in owned {
        let expired = key_package_metadata(&kp).is_ok_and(|m| m.not_after < now);
        if expired || (grace_over && kp.bytes() != current) {
            engine
                .delete_key_package(&kp)
                .await
                .map_err(|e| Error::Mls(e.to_string()))?;
        }
    }
    Ok(())
}

/// The kind 30443 draft for `kp` in slot `d`. No `client` tag (P-3; the spec makes it optional).
pub fn key_package_draft(kp: &KeyPackage, d: &str) -> Result<Draft, Error> {
    let meta = key_package_metadata(kp).map_err(|e| Error::Mls(e.to_string()))?;
    let ids = |name: &str, ids: &[u16]| {
        let mut values = vec![name.to_string()];
        values.extend(ids.iter().map(|id| format!("{id:#06x}")));
        Tag::parse(values).map_err(|_| Error::Invalid("key package tag"))
    };
    Ok(Draft {
        kind: KIND_KEY_PACKAGE,
        content: BASE64.encode(kp.bytes()),
        tags: vec![
            Tag::identifier(d),
            Tag::parse(["mls_protocol_version", "1.0"]).map_err(|_| Error::Invalid("tag"))?,
            Tag::parse(["i", meta.key_package_ref_hex.as_str()])
                .map_err(|_| Error::Invalid("tag"))?,
            ids("mls_ciphersuite", &[meta.ciphersuite])?,
            ids("mls_extensions", &meta.mls_extensions)?,
            ids("mls_proposals", &meta.mls_proposals)?,
            ids("app_components", &meta.app_components)?,
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use cgka_traits::engine::{CgkaEngine, CreateGroupRequest, SendResult};

    const POW: u8 = 8;

    fn mls(dir: &Path) -> Mls {
        Mls::new(dir.to_path_buf(), SecretBox::new(Box::new([3; 32])))
    }

    #[test]
    fn message_channel() {
        let gid = GroupId::new(vec![1; 32]);
        let mid = MessageId::new(vec![2; 32]);
        let sender = MemberId::new(vec![3; 32]);
        let parse = |kind: u64, tags: Vec<Vec<String>>| {
            let content = if kind == 30078 {
                r#"{"v":1,"channels":[]}"#
            } else {
                "c"
            };
            let ev = MarmotAppEvent::new("03".repeat(32), 5, kind, tags, content);
            message(&gid, &mid, &sender, 1, &ev.encode().unwrap()).map(|m| m.channel)
        };
        let tag = |n: &str, v: &str| vec![vec![n.to_string(), v.to_string()]];
        assert_eq!(parse(9, Vec::new()).as_deref(), Some(""), "default channel");
        assert_eq!(parse(9, tag("channel", "ab")).as_deref(), Some("ab"));
        assert_eq!(
            parse(30078, tag("d", crate::channels::DIRECTORY_D)).as_deref(),
            Some(crate::channels::DIRECTORY_D)
        );
        assert_eq!(parse(30078, tag("d", "other")), None, "other app data");
        assert_eq!(parse(30078, Vec::new()), None, "no d tag");
        let broken = MarmotAppEvent::new(
            "03".repeat(32),
            5,
            30078,
            tag("d", crate::channels::DIRECTORY_D),
            "{}",
        );
        assert!(
            message(&gid, &mid, &sender, 1, &broken.encode().unwrap()).is_none(),
            "invalid directory"
        );
    }

    #[tokio::test]
    async fn welcomes_are_gift_wrapped_with_pow_and_join() {
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b) = (mls(&dir.path().join("a")), mls(&dir.path().join("b")));
        let (ka, kb) = (Keys::generate(), Keys::generate());
        let kp_event = MessageId::new(vec![9; 32]);
        let kp = b.engine(2, &kb).unwrap().fresh_key_package().await.unwrap();
        let kp = KeyPackage::with_source_event_id(kp.bytes().to_vec(), kp_event.clone())
            .with_protocol_profile(ProtocolProfile::Current);
        let relay: OnionUrl = format!(
            "ws://{}",
            ungov_proto::OnionV3Addr::from_public_key([5; 32])
        )
        .parse()
        .unwrap();
        let (group, created) = a
            .engine(1, &ka)
            .unwrap()
            .create_group(CreateGroupRequest {
                name: "g".into(),
                description: String::new(),
                members: vec![kp],
                required_features: vec![],
                app_components: vec![routing_component(vec![], &[relay]).unwrap().0],
                initial_admins: vec![],
            })
            .await
            .unwrap();
        let SendResult::FoundingGroupCreated { mut welcomes } = created else {
            panic!("expected a founding group, got {created:?}");
        };
        let welcome = welcomes.remove(0);
        // The unmined placeholder: no relay takes it (NIP-70) and it is never sent as is.
        let (placeholder, _) = seal_welcome(&ka, &welcome).unwrap();
        assert_eq!(placeholder.kind, Kind::GiftWrap);
        assert!(placeholder.tags.iter().any(|t| t.as_slice() == ["-"]));
        assert!(unplaceholder(&placeholder.as_json()).is_some());
        let pending = WelcomePending::new(7, 1, &placeholder.as_json(), vec![], POW).unwrap();
        let wrap = pending.mine().unwrap().wrap;
        assert_eq!(wrap.kind, Kind::GiftWrap);
        assert!(ungov_proto::pow::meets(&wrap, POW));
        assert!(!wrap.tags.iter().any(|t| t.as_slice() == ["-"]));
        assert_ne!(wrap.pubkey, placeholder.pubkey);
        assert_eq!(
            wrap.tags.public_keys().collect::<Vec<_>>(),
            [kb.public_key()]
        );
        // A mined wrap, or anything else, is not taken for a placeholder.
        assert!(unplaceholder(&wrap.as_json()).is_none());
        // It fits a relay's limit, not one smaller than itself.
        let size = wrap.as_json().len();
        assert!(welcomes_fit(std::slice::from_ref(&welcome), ungov_proto::MAX_BIG_EVENT).is_ok());
        assert!(matches!(
            welcomes_fit(std::slice::from_ref(&welcome), size),
            Err(Error::Invalid(_))
        ));
        let welcome = transport_nostr_peeler::NostrTransportEvent::from_nostr_event(&wrap)
            .unwrap()
            .to_transport_message()
            .unwrap();
        let unsealed = unseal_welcome(&kb, &welcome).await.unwrap();
        let joined = b
            .engine(2, &kb)
            .unwrap()
            .join_welcome(welcome, unsealed)
            .await
            .unwrap();
        assert_eq!(joined, group);
    }

    #[tokio::test]
    async fn select_keeps_valid_fresh_packages_bound_to_their_author() {
        let dir = tempfile::tempdir().unwrap();
        let mut m = mls(dir.path());
        let (ka, kb, kc) = (Keys::generate(), Keys::generate(), Keys::generate());
        let mut fresh =
            async |id: i64, k: &Keys| m.engine(id, k).unwrap().fresh_key_package().await.unwrap();
        let (b1, b2, c) = (
            fresh(2, &kb).await,
            fresh(2, &kb).await,
            fresh(3, &kc).await,
        );
        let now = crate::sync::engine::now_ms() / 1000;
        let ev = |k: &Keys, kp: &KeyPackage, at: u64| {
            let d = key_package_draft(kp, &slot_of(None).unwrap()).unwrap();
            EventBuilder::new(d.kind, d.content)
                .tags(d.tags)
                .custom_created_at(Timestamp::from_secs(at))
                .finalize(k)
                .unwrap()
        };
        let relay: OnionUrl = format!(
            "ws://{}",
            ungov_proto::OnionV3Addr::from_public_key([5; 32])
        )
        .parse()
        .unwrap();
        let req = m
            .engine(1, &ka)
            .unwrap()
            .create_key_package_requirements(&CreateGroupRequest {
                name: String::new(),
                description: String::new(),
                members: vec![],
                required_features: vec![],
                app_components: vec![routing_component(vec![], &[relay]).unwrap().0],
                initial_admins: vec![],
            })
            .unwrap();
        let stale = now - FRESH_SECS - 60;
        let bytes =
            |kps: Vec<KeyPackage>| kps.iter().map(|k| k.bytes().to_vec()).collect::<Vec<_>>();
        // Carol's package under Bob's key is not Bob's; the stale one waits while a fresh one exists.
        let events = [ev(&kb, &b1, now), ev(&kb, &c, now), ev(&kb, &b2, stale)];
        let pk = kb.public_key();
        assert_eq!(
            bytes(select(&events, &pk, &req, now)),
            [b1.bytes().to_vec()]
        );
        assert_eq!(
            bytes(select(&events[2..], &pk, &req, now)),
            [b2.bytes().to_vec()]
        );
        assert!(select(&events, &kc.public_key(), &req, now).is_empty());
    }

    #[tokio::test]
    async fn a_replaced_package_is_retired_after_the_grace() {
        let dir = tempfile::tempdir().unwrap();
        let mut m = mls(dir.path());
        let k = Keys::generate();
        let e = m.engine(1, &k).unwrap();
        let (_old, new) = (
            e.fresh_key_package().await.unwrap(),
            e.fresh_key_package().await.unwrap(),
        );
        let now = crate::sync::engine::now_ms() / 1000;
        let published = |at: u64| {
            let d = key_package_draft(&new, &slot_of(None).unwrap()).unwrap();
            EventBuilder::new(d.kind, d.content)
                .custom_created_at(Timestamp::from_secs(at))
                .finalize(&k)
                .unwrap()
        };
        let owned = |e: &MlsEngine| e.durably_owned_key_packages().unwrap().len();
        retire(e, &published(now - 60), now).await.unwrap();
        assert_eq!(owned(e), 2, "kept for welcomes on the way");
        retire(e, &published(now - RETIRE_GRACE_SECS), now)
            .await
            .unwrap();
        assert_eq!(e.durably_owned_key_packages().unwrap(), [new]);
    }

    #[test]
    fn marmot_media_type_canonicalization_matches_mdk() {
        for sample in [
            "image/jpeg",
            "image/jpg",
            "  IMAGE/JPG ; quality=90",
            "\t\r\nimage/PNG\x0c",
            "\x0bimage/png",
            "application/octet-stream",
            "image/webp;foo=bar",
            "image/",
            "/png",
            "image/png/extra",
            "image/p ng",
            "",
        ] {
            let ours = ungov_proto::media::canonicalize_marmot_media_type(sample).ok();
            let theirs = cgka_traits::app_components::canonicalize_marmot_media_type(sample).ok();
            assert_eq!(ours, theirs, "mismatch on {sample:?}");
        }
    }
}
