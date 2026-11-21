//! Client logic: vault, store, ingest, sync, features.
//!
//! [`Core`] starts locked: no database is open and no key is in memory. Unlocking opens
//! `main.db` with a key derived from the vault; locking drops both (guide 10.2).

pub mod ingest;
pub mod store;
pub mod sync;
pub mod vault;

use std::fs::{self, DirBuilder};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};

use nostr::nips::nip19::ToBech32;
use nostr::nips::nip49::{EncryptedSecretKey, KeySecurity};
use secrecy::{ExposeSecret, SecretString};

pub use ingest::Rejected;
pub use store::{Identity, Store};
pub use sync::engine::SharedStore;
use ungov_transport::Transport;

/// scrypt cost for NIP-49 exports: 2^18 (256 MiB), above NIP-49's suggested minimum of 16.
const EXPORT_LOG_N: u8 = 18;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
    #[error("database: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("wrong passphrase")]
    WrongPassphrase,
    #[error("vault file: {0}")]
    BadVault(&'static str),
    #[error("a vault already exists")]
    VaultExists,
    #[error("no vault yet")]
    NoVault,
    #[error("database does not open with the vault's key")]
    BadDatabase,
    #[error("main.db exists without a vault; move it away to start over")]
    OrphanDatabase,
    #[error("SQLite was built without SQLCipher")]
    NoEncryption,
    #[error("key derivation failed")]
    Kdf,
    #[error("no system randomness")]
    Random,
    #[error("locked")]
    Locked,
    #[error("no such identity")]
    NoSuchIdentity,
    #[error("key export failed")]
    Export,
    #[error("signing failed")]
    Sign,
    #[error("that would link two of this vault's identities")]
    LinksIdentities,
    #[error("event not stored: {0}")]
    NotStored(String),
    #[error("rejected: {0}")]
    Rejected(#[from] Rejected),
}

pub struct Core {
    dir: PathBuf,
    session: Option<Session>,
}

/// Exists only while unlocked: the open database and, once started, the sync engine.
struct Session {
    store: SharedStore,
    engine: Option<sync::Engine>,
}

impl Core {
    /// Use `dir` for the vault and databases, creating it with mode 0700.
    pub fn new(dir: impl Into<PathBuf>) -> Result<Self, Error> {
        let dir = dir.into();
        DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        Ok(Self { dir, session: None })
    }

    fn vault_path(&self) -> PathBuf {
        self.dir.join("vault.json")
    }

    pub fn has_vault(&self) -> bool {
        self.vault_path().exists()
    }

    pub fn is_locked(&self) -> bool {
        self.session.is_none()
    }

    /// First run: create the vault with `params` (see [`vault::tuned`]) and unlock.
    pub fn create(&mut self, pass: &SecretString, params: vault::KdfParams) -> Result<(), Error> {
        // A database without its vault can never be opened again; don't pair it with a new key.
        if self.dir.join("main.db").exists() {
            return Err(Error::OrphanDatabase);
        }
        let key = vault::create(&self.vault_path(), pass, params)?;
        self.open(&key)
    }

    pub fn unlock(&mut self, pass: &SecretString) -> Result<(), Error> {
        if !self.has_vault() {
            return Err(Error::NoVault);
        }
        let key = vault::unlock(&self.vault_path(), pass)?;
        self.open(&key)
    }

    fn open(&mut self, key: &vault::DataKey) -> Result<(), Error> {
        let store = Store::open(&self.dir.join("main.db"), &key.subkey(vault::MAIN_DB_LABEL))?;
        self.session = Some(Session {
            store: Arc::new(Mutex::new(store)),
            engine: None,
        });
        Ok(())
    }

    /// Start relay sync over `transport`. Only possible while unlocked, so a locked core never
    /// touches the network. Must run inside a Tokio runtime.
    pub fn start_sync(
        &mut self,
        transport: Arc<dyn Transport>,
        cfg: sync::EngineConfig,
    ) -> Result<(), Error> {
        let session = self.session.as_mut().ok_or(Error::Locked)?;
        if session.engine.is_none() {
            session.engine = Some(sync::Engine::start(session.store.clone(), transport, cfg)?);
        }
        Ok(())
    }

    /// Stop sync, then close the database. When this returns no connection is open and no
    /// handle to the store is left; keys are zeroised as their owners drop.
    pub async fn lock(&mut self) {
        let Some(session) = self.session.take() else {
            return;
        };
        if let Some(engine) = session.engine {
            engine.shutdown().await;
        }
        debug_assert_eq!(
            Arc::strong_count(&session.store),
            1,
            "a task still holds the store"
        );
    }

    pub fn change_passphrase(&self, old: &SecretString, new: &SecretString) -> Result<(), Error> {
        vault::change_passphrase(&self.vault_path(), old, new)
    }

    pub fn store(&self) -> Result<MutexGuard<'_, Store>, Error> {
        let session = self.session.as_ref().ok_or(Error::Locked)?;
        Ok(sync::engine::lock(&session.store))
    }

    /// NIP-49 `ncryptsec` of an identity, encrypted with the vault passphrase, which is
    /// checked again first (guide 10.2).
    pub fn export_identity(&self, id: i64, pass: &SecretString) -> Result<String, Error> {
        let secret = self.store()?.identity_secret(id)?;
        vault::unlock(&self.vault_path(), pass)?;
        let encrypted = EncryptedSecretKey::new(
            &secret,
            pass.expose_secret(),
            EXPORT_LOG_N,
            KeySecurity::Medium,
        )
        .map_err(|_| Error::Export)?;
        encrypted.to_bech32().map_err(|_| Error::Export)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn locked_until_unlocked() {
        let dir = tempfile::tempdir().unwrap();
        let mut core = Core::new(dir.path().join("ungov")).unwrap();
        let pass = SecretString::from("pw");
        assert!(core.is_locked());
        assert!(matches!(core.store(), Err(Error::Locked)));
        assert!(matches!(core.unlock(&pass), Err(Error::NoVault)));
        fs::write(dir.path().join("ungov/main.db"), b"").unwrap();
        assert!(matches!(
            core.create(&pass, vault::FLOOR),
            Err(Error::OrphanDatabase)
        ));
        assert!(!core.has_vault());
        fs::remove_file(dir.path().join("ungov/main.db")).unwrap();

        core.create(&pass, vault::FLOOR).unwrap();
        let id = core.store().unwrap().identity_create(None, 1).unwrap();
        core.lock().await;
        assert!(matches!(core.store(), Err(Error::Locked)));
        assert!(matches!(
            core.export_identity(id.id, &pass),
            Err(Error::Locked)
        ));

        assert!(matches!(
            core.unlock(&SecretString::from("nope")),
            Err(Error::WrongPassphrase)
        ));
        assert!(core.is_locked());
        core.unlock(&pass).unwrap();
        assert_eq!(core.store().unwrap().identity_list().unwrap(), vec![id]);
        let mode = fs::metadata(dir.path().join("ungov"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    #[test]
    fn export_round_trips_and_needs_the_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        let mut core = Core::new(dir.path()).unwrap();
        let pass = SecretString::from("pw");
        core.create(&pass, vault::FLOOR).unwrap();
        let id = core.store().unwrap().identity_create(None, 1).unwrap();
        assert!(matches!(
            core.export_identity(id.id, &SecretString::from("nope")),
            Err(Error::WrongPassphrase)
        ));
        let out = core.export_identity(id.id, &pass).unwrap();
        assert!(out.starts_with("ncryptsec1"));
        let back = <EncryptedSecretKey as nostr::nips::nip19::FromBech32>::from_bech32(&out)
            .unwrap()
            .decrypt("pw")
            .unwrap();
        assert_eq!(nostr::key::Keys::new(back).public_key(), id.pubkey);
    }

    /// Phase 3 acceptance: no plaintext note text or secret key in any database file.
    #[test]
    fn database_files_hold_no_plaintext() {
        use nostr::event::{EventBuilder, FinalizeEvent};
        use nostr::nips::nip19::ToBech32;

        let dir = tempfile::tempdir().unwrap();
        let mut core = Core::new(dir.path()).unwrap();
        core.create(&SecretString::from("pw"), vault::FLOOR)
            .unwrap();
        let mut store = core.store().unwrap();
        let id = store.identity_create(Some("label-canary"), 1).unwrap();
        let secret = store.identity_secret(id.id).unwrap();
        let keys = nostr::key::Keys::new(secret.clone());
        let text = "canary note text that must never be on disk in the clear";
        let note = EventBuilder::new(nostr::event::Kind::TextNote, text)
            .finalize(&keys)
            .unwrap();
        let now = note.created_at.as_secs();
        assert!(matches!(
            ingest::ingest(&mut store, &note.as_json(), None, now),
            Ok(ingest::Ingested::Stored(_))
        ));
        // Checkpoint half the data into main.db and leave the rest in the WAL.
        store
            .conn
            .execute_batch("PRAGMA wal_checkpoint(PASSIVE);")
            .unwrap();
        let later = EventBuilder::new(nostr::event::Kind::TextNote, format!("{text} again"))
            .finalize(&keys)
            .unwrap();
        ingest::ingest(&mut store, &later.as_json(), None, now).unwrap();

        let needles: Vec<Vec<u8>> = vec![
            text.as_bytes().to_vec(),
            b"label-canary".to_vec(),
            secret.as_secret_bytes().to_vec(),
            secret.to_secret_hex().into_bytes(),
            secret.to_bech32().unwrap().into_bytes(),
        ];
        let mut files = 0;
        for entry in fs::read_dir(dir.path()).unwrap() {
            let path = entry.unwrap().path();
            let bytes = fs::read(&path).unwrap();
            files += 1;
            for n in &needles {
                assert!(
                    !bytes.windows(n.len()).any(|w| w == n.as_slice()),
                    "{path:?} leaks"
                );
            }
        }
        assert!(files >= 3, "expected vault.json, main.db and its WAL");
        drop(store);
        drop(core);
    }
}
