//! Group chats (guide 11.3) through MDK: one encrypted MLS account database per identity, and
//! the identity's key package (kind 30443, Marmot `transports/nostr.md` "KeyPackage
//! publication"). MDK does the MLS; this module only keys its storage and frames its output.

use std::collections::HashMap;
use std::fs::DirBuilder;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use cgka_engine::account_identity_proof::{
    AccountIdentityProofRequest, AccountIdentityProofSigner,
};
use cgka_engine::feature_registry::FeatureRegistry;
use cgka_engine::key_package::key_package_metadata;
use cgka_engine::{Engine, EngineBuilder};
use cgka_traits::GroupRecoveryMessage;
use cgka_traits::app_components::{
    AppComponentData, NOSTR_ROUTING_COMPONENT_ID, NostrRoutingV1, default_group_components,
    encode_nostr_routing_v1,
};
use cgka_traits::engine::{KeyPackage, WelcomeMetadata};
use cgka_traits::error::PeelerError;
use cgka_traits::group_context::GroupContextSnapshot;
use cgka_traits::ingest::PeeledMessage;
use cgka_traits::peeler::{GroupMessageMetadata, PreparedGroupMessage, TransportPeeler};
use cgka_traits::transport::{EncryptedPayload, TransportMessage};
use cgka_traits::types::MemberId;
use hkdf::Hkdf;
use nostr::event::{Event, EventBuilder, FinalizeEvent, FinalizeUnsignedEvent, Kind, Tag};
use nostr::key::{Keys, PublicKey};
use nostr::types::Timestamp;
use secrecy::{ExposeSecret, SecretBox};
use sha2::Sha256;
use storage_sqlite::{SqlCipherKey, SqliteAccountStorage};
use transport_nostr_peeler::{KIND_MARMOT_WELCOME_RUMOR, NostrMlsPeeler, NostrTransportEvent};

use ungov_proto::OnionUrl;

use crate::Error;
use crate::sync::outbox::Draft;

pub const KIND_KEY_PACKAGE: Kind = Kind::Custom(30443);

/// A published key package is replaced this long before it expires.
pub const KEY_PACKAGE_RENEW_SECS: u64 = 7 * 24 * 3600;

pub type MlsEngine = Engine<SqliteAccountStorage>;

/// The open MLS engines of an unlocked vault, opened on first use.
pub struct Mls {
    dir: PathBuf,
    /// The vault's `mls.db` sub-key; each identity's database key is derived from it.
    root: SecretBox<[u8; 32]>,
    /// PoW on welcome gift wraps (`Policy::wrap_pow_bits`).
    pow_bits: u8,
    engines: HashMap<i64, MlsEngine>,
}

impl Mls {
    pub fn new(dir: PathBuf, root: SecretBox<[u8; 32]>, pow_bits: u8) -> Self {
        Self {
            dir,
            root,
            pow_bits,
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
            let engine = EngineBuilder::new(storage)
                .identity(keys.public_key().to_bytes().to_vec())
                .account_identity_proof_signer(Arc::new(ProofSigner(keys.clone())))
                .feature_registry(FeatureRegistry::new())
                // MDK's defaults (profile, admin policy, lifecycle) plus Nostr routing.
                .supported_app_components(
                    default_group_components()
                        .into_iter()
                        .chain([NOSTR_ROUTING_COMPONENT_ID]),
                )
                .peeler(Box::new(Peeler::new(keys.clone(), self.pow_bits)))
                .build()
                .map_err(|e| Error::Mls(e.to_string()))?;
            self.engines.insert(identity, engine);
        }
        Ok(self.engines.get_mut(&identity).expect("inserted above"))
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

/// The `marmot.transport.nostr.routing.v1` component of a new group: a fresh random
/// `nostr_group_id` (never derived from anything, spec "Required group state") and `relays`.
pub fn routing_component(relays: &[OnionUrl]) -> Result<AppComponentData, Error> {
    let mut id = [0u8; 32];
    getrandom::fill(&mut id).map_err(|_| Error::Random)?;
    let relays = relays.iter().take(MAX_GROUP_RELAYS).map(|u| u.to_string());
    let routing = NostrRoutingV1::new(id, relays.collect()).map_err(Error::Mls)?;
    Ok(AppComponentData {
        component_id: NOSTR_ROUTING_COMPONENT_ID,
        data: encode_nostr_routing_v1(&routing).map_err(Error::Mls)?,
    })
}

/// MDK's Nostr peeler, except that welcome gift wraps go through [`crate::dm::wrap`]: MDK's
/// wrap is signed by a one-time key it hides, so it cannot carry the PoW our relays require on
/// kind 1059. The kind 444 rumor is the spec's ("Welcome delivery"), as MDK builds it.
pub struct Peeler {
    inner: NostrMlsPeeler,
    keys: Keys,
    pow_bits: u8,
}

impl Peeler {
    pub fn new(keys: Keys, pow_bits: u8) -> Self {
        Self {
            inner: NostrMlsPeeler::default().with_welcome_signer(keys.clone()),
            keys,
            pow_bits,
        }
    }
}

fn wrap_failed(e: impl std::fmt::Display) -> PeelerError {
    PeelerError::WrapFailed(e.to_string())
}

#[async_trait]
impl TransportPeeler for Peeler {
    fn prepare_group_message<'a>(
        &self,
        msg: &'a TransportMessage,
    ) -> Result<PreparedGroupMessage<'a>, PeelerError> {
        self.inner.prepare_group_message(msg)
    }

    async fn peel_group_message(
        &self,
        msg: &PreparedGroupMessage<'_>,
        ctx: &GroupContextSnapshot,
    ) -> Result<PeeledMessage, PeelerError> {
        self.inner.peel_group_message(msg, ctx).await
    }

    async fn peel_welcome(&self, msg: &TransportMessage) -> Result<PeeledMessage, PeelerError> {
        self.inner.peel_welcome(msg).await
    }

    // shortcut: recovery wraps carry no PoW, so our relays refuse them; MDK group recovery is
    // not used yet. Route it through `dm::wrap` like welcomes if it ever is.
    async fn wrap_group_recovery(
        &self,
        message: &GroupRecoveryMessage,
        recipient: &MemberId,
    ) -> Result<TransportMessage, PeelerError> {
        self.inner.wrap_group_recovery(message, recipient).await
    }

    async fn wrap_group_message(
        &self,
        payload: &EncryptedPayload,
        ctx: &GroupContextSnapshot,
    ) -> Result<TransportMessage, PeelerError> {
        self.inner.wrap_group_message(payload, ctx).await
    }

    async fn wrap_group_message_with_metadata(
        &self,
        payload: &EncryptedPayload,
        ctx: &GroupContextSnapshot,
        metadata: &GroupMessageMetadata,
    ) -> Result<TransportMessage, PeelerError> {
        self.inner
            .wrap_group_message_with_metadata(payload, ctx, metadata)
            .await
    }

    async fn wrap_welcome(
        &self,
        payload: &EncryptedPayload,
        recipient: &MemberId,
    ) -> Result<TransportMessage, PeelerError> {
        self.inner.wrap_welcome(payload, recipient).await
    }

    async fn wrap_welcome_with_metadata(
        &self,
        payload: &EncryptedPayload,
        recipient: &MemberId,
        metadata: &WelcomeMetadata,
    ) -> Result<TransportMessage, PeelerError> {
        if !payload.aad.is_empty() || payload.ciphertext.is_empty() || metadata.relays.is_empty() {
            return Err(wrap_failed("welcome without bytes or relays, or with AAD"));
        }
        let to = PublicKey::from_slice(recipient.as_slice()).map_err(wrap_failed)?;
        let now = crate::sync::engine::now_ms() / 1000;
        let e = crate::vault::hex(metadata.key_package_event_id.as_slice());
        let relays = metadata.relays.iter().map(|r| r.as_str());
        let mut rumor = EventBuilder::new(
            Kind::Custom(KIND_MARMOT_WELCOME_RUMOR),
            BASE64.encode(&payload.ciphertext),
        )
        .tags([Tag::custom("e", [e]), Tag::custom("relays", relays)])
        .custom_created_at(Timestamp::from_secs(now))
        .finalize_unsigned(self.keys.public_key());
        rumor.ensure_id();
        let wrap = crate::dm::wrap(
            &self.keys,
            &rumor,
            &to,
            self.pow_bits,
            now,
            &mut crate::sync::outbox::os_rng,
        )
        .map_err(wrap_failed)?;
        NostrTransportEvent::from_nostr_event(&wrap)
            .and_then(|ev| ev.to_transport_message())
            .map_err(wrap_failed)
    }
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
    use cgka_traits::group::ProtocolProfile;
    use cgka_traits::types::MessageId;

    const POW: u8 = 8;

    fn mls(dir: &Path) -> Mls {
        Mls::new(dir.to_path_buf(), SecretBox::new(Box::new([3; 32])), POW)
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
                app_components: vec![routing_component(&[relay]).unwrap()],
                initial_admins: vec![],
            })
            .await
            .unwrap();
        let SendResult::FoundingGroupCreated { mut welcomes } = created else {
            panic!("expected a founding group, got {created:?}");
        };
        let welcome = welcomes.remove(0);
        let wrap = Event::from_json(&welcome.payload).unwrap();
        assert_eq!(wrap.kind, Kind::GiftWrap);
        assert!(ungov_proto::pow::meets(&wrap, POW));
        assert_eq!(
            wrap.tags.public_keys().collect::<Vec<_>>(),
            [kb.public_key()]
        );
        let joined = b
            .engine(2, &kb)
            .unwrap()
            .join_welcome(welcome)
            .await
            .unwrap();
        assert_eq!(joined, group);
    }
}
