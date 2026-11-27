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
use cgka_engine::key_package::key_package_metadata;
use cgka_engine::{Engine, EngineBuilder};
use cgka_traits::engine::KeyPackage;
use hkdf::Hkdf;
use nostr::event::{Event, FinalizeEvent, Kind, Tag};
use nostr::key::Keys;
use secrecy::{ExposeSecret, SecretBox};
use sha2::Sha256;
use storage_sqlite::{SqlCipherKey, SqliteAccountStorage};
use transport_nostr_peeler::NostrMlsPeeler;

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
            let engine = EngineBuilder::new(storage)
                .identity(keys.public_key().to_bytes().to_vec())
                .account_identity_proof_signer(Arc::new(ProofSigner(keys.clone())))
                .feature_registry(FeatureRegistry::new())
                .peeler(Box::new(NostrMlsPeeler::default()))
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
