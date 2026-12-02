//! Passphrase vault (guide 10.2): a random data key wrapped with an Argon2id-derived key.
//!
//! `vault.json` holds the KDF parameters and salt in the clear and the data key encrypted with
//! XChaCha20-Poly1305. The header is the AEAD associated data, so editing it is detected.

use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox, SecretString};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::Error;

/// Argon2id floor (guide 10.2): 64 MiB, 3 passes, 1 lane. Unlock refuses anything weaker.
pub const FLOOR: KdfParams = KdfParams {
    m_kib: 64 * 1024,
    t: 3,
    p: 1,
};
const MAX_M_KIB: u32 = 1024 * 1024;
const MAX_T: u32 = 64;
const MAX_P: u32 = 16;
const TARGET: Duration = Duration::from_secs(1);
const VERSION: u32 = 1;

pub const MAIN_DB_LABEL: &[u8] = b"ungov main.db v1";
pub const MLS_DB_LABEL: &[u8] = b"ungov mls.db v1";
pub const MEDIA_DB_LABEL: &[u8] = b"ungov/media-cache/v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl KdfParams {
    /// At least the floor, at most what [`tune`] can choose.
    fn in_bounds(self) -> bool {
        (FLOOR.m_kib..=MAX_M_KIB).contains(&self.m_kib)
            && (FLOOR.t..=MAX_T).contains(&self.t)
            && (FLOOR.p..=MAX_P).contains(&self.p)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    version: u32,
    kdf: String,
    #[serde(flatten)]
    params: KdfParams,
    salt: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultFile {
    header: Header,
    nonce: String,
    wrapped: String,
}

/// The 32-byte data key. Only sub-keys derived from it leave this module.
pub struct DataKey(SecretBox<[u8; 32]>);

impl DataKey {
    /// HKDF-SHA256 sub-key for one purpose (`MAIN_DB_LABEL`, `MLS_DB_LABEL`).
    pub fn subkey(&self, label: &[u8]) -> SecretBox<[u8; 32]> {
        let hk = Hkdf::<Sha256>::new(None, self.0.expose_secret());
        SecretBox::init_with_mut(|okm: &mut [u8; 32]| {
            hk.expand(label, okm)
                .expect("32 bytes is a valid HKDF-SHA256 length")
        })
    }
}

/// Create a new vault at `path` with a fresh data key. Refuses to overwrite one.
pub fn create(path: &Path, pass: &SecretString, params: KdfParams) -> Result<DataKey, Error> {
    if path.exists() {
        return Err(Error::VaultExists);
    }
    if !params.in_bounds() {
        return Err(Error::BadVault("KDF parameters outside the allowed range"));
    }
    let mut key = DataKey(SecretBox::default());
    getrandom::fill(key.0.expose_secret_mut()).map_err(|_| Error::Random)?;
    write(path, pass, params, &key, true)?;
    Ok(key)
}

/// Unwrap the data key. A wrong passphrase is `Error::WrongPassphrase`.
pub fn unlock(path: &Path, pass: &SecretString) -> Result<DataKey, Error> {
    let file: VaultFile = serde_json::from_slice(&fs::read(path)?)
        .map_err(|_| Error::BadVault("not a vault file"))?;
    let h = &file.header;
    if h.version != VERSION || h.kdf != "argon2id" {
        return Err(Error::BadVault("unknown version or KDF"));
    }
    // Before any KDF run: too weak, or large enough to exhaust memory or hang.
    if !h.params.in_bounds() {
        return Err(Error::BadVault("KDF parameters outside the allowed range"));
    }
    let salt = unhex(&h.salt).ok_or(Error::BadVault("bad salt"))?;
    let nonce: [u8; 24] = unhex(&file.nonce)
        .and_then(|n| n.try_into().ok())
        .ok_or(Error::BadVault("bad nonce"))?;
    let wrapped = unhex(&file.wrapped).ok_or(Error::BadVault("bad wrapped key"))?;
    let aad = serde_json::to_vec(h).expect("header serializes");

    let kek = derive(pass, &salt, h.params)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&kek[..]).expect("32-byte key");
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: &wrapped,
                    aad: &aad,
                },
            )
            .map_err(|_| Error::WrongPassphrase)?,
    );
    if plain.len() != 32 {
        return Err(Error::BadVault("bad key length"));
    }
    Ok(DataKey(SecretBox::init_with_mut(|k: &mut [u8; 32]| {
        k.copy_from_slice(&plain)
    })))
}

/// Re-wrap the same data key under a new passphrase, keeping the KDF parameters.
pub fn change_passphrase(path: &Path, old: &SecretString, new: &SecretString) -> Result<(), Error> {
    let key = unlock(path, old)?;
    let file: VaultFile = serde_json::from_slice(&fs::read(path)?)
        .map_err(|_| Error::BadVault("not a vault file"))?;
    write(path, new, file.header.params, &key, false)
}

fn write(
    path: &Path,
    pass: &SecretString,
    params: KdfParams,
    key: &DataKey,
    new: bool,
) -> Result<(), Error> {
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    getrandom::fill(&mut salt).map_err(|_| Error::Random)?;
    getrandom::fill(&mut nonce).map_err(|_| Error::Random)?;
    let header = Header {
        version: VERSION,
        kdf: "argon2id".into(),
        params,
        salt: hex(&salt),
    };
    let aad = serde_json::to_vec(&header).expect("header serializes");
    let kek = derive(pass, &salt, params)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&kek[..]).expect("32-byte key");
    let wrapped = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: key.0.expose_secret(),
                aad: &aad,
            },
        )
        .map_err(|_| Error::BadVault("encryption failed"))?;
    let file = VaultFile {
        header,
        nonce: hex(&nonce),
        wrapped: hex(&wrapped),
    };
    write_atomic(
        path,
        &serde_json::to_vec_pretty(&file).expect("vault serializes"),
        new,
    )
}

/// Write via a fresh 0600 temp file, fsync, publish, fsync the directory: a crash leaves the
/// old vault or the new one, never neither. A new vault is published with a hard link, which
/// fails instead of replacing a vault created meanwhile; a changed one replaces by rename.
// shortcut: concurrent writers share the temp name; the daemon's single-instance lock (task 3) serialises them.
fn write_atomic(path: &Path, bytes: &[u8], new: bool) -> Result<(), Error> {
    let tmp = path.with_extension("json.tmp");
    match fs::remove_file(&tmp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    if new {
        let linked = fs::hard_link(&tmp, path);
        fs::remove_file(&tmp)?;
        linked.map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => Error::VaultExists,
            _ => e.into(),
        })?;
    } else {
        fs::rename(&tmp, path)?;
    }
    if let Some(dir) = path.parent() {
        fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

fn derive(pass: &SecretString, salt: &[u8], p: KdfParams) -> Result<Zeroizing<[u8; 32]>, Error> {
    let params = Params::new(p.m_kib, p.t, p.p, Some(32)).map_err(|_| Error::Kdf)?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(pass.expose_secret().as_bytes(), salt, &mut out[..])
        .map_err(|_| Error::Kdf)?;
    Ok(out)
}

/// Parameters that take about one second here: start at the floor, double memory while one
/// run is under half the target (up to 1 GiB), then scale passes to the target.
pub fn tune(mut measure: impl FnMut(KdfParams) -> Duration) -> KdfParams {
    let mut p = FLOOR;
    let mut took = measure(p);
    while took < TARGET / 2 && p.m_kib < MAX_M_KIB {
        p.m_kib *= 2;
        took = measure(p);
    }
    let scale = TARGET.as_secs_f64() / took.as_secs_f64().max(1e-3);
    p.t = ((p.t as f64 * scale).round() as u32).clamp(FLOOR.t, MAX_T);
    p
}

/// [`tune`] against the real KDF on this machine.
pub fn tuned() -> Result<KdfParams, Error> {
    let pass = SecretString::from("tuning");
    let mut failed = false;
    let p = tune(|p| {
        let start = Instant::now();
        failed |= derive(&pass, &[0; 16], p).is_err();
        start.elapsed()
    });
    if failed { Err(Error::Kdf) } else { Ok(p) }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    hex_into(&mut s, bytes);
    s
}

/// Appends lowercase hex without temporaries, so a pre-sized secret buffer never reallocates.
pub(crate) fn hex_into(out: &mut String, bytes: &[u8]) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for b in bytes {
        out.push(DIGITS[usize::from(b >> 4)] as char);
        out.push(DIGITS[usize::from(b & 0xf)] as char);
    }
}

pub(crate) fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pass(s: &str) -> SecretString {
        SecretString::from(s)
    }

    #[test]
    fn create_unlock_change() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.json");
        let key = create(&path, &pass("correct horse"), FLOOR).unwrap();
        let sub = key.subkey(MAIN_DB_LABEL);

        let weak = KdfParams {
            m_kib: 8,
            t: 1,
            p: 1,
        };
        let other = dir.path().join("other.json");
        assert!(matches!(
            create(&other, &pass("x"), weak),
            Err(Error::BadVault(_))
        ));
        assert!(!other.exists());
        assert!(matches!(
            create(&path, &pass("x"), FLOOR),
            Err(Error::VaultExists)
        ));
        assert!(matches!(
            unlock(&path, &pass("wrong")),
            Err(Error::WrongPassphrase)
        ));
        let again = unlock(&path, &pass("correct horse")).unwrap();
        assert_eq!(
            again.subkey(MAIN_DB_LABEL).expose_secret(),
            sub.expose_secret()
        );
        assert_ne!(
            again.subkey(MLS_DB_LABEL).expose_secret(),
            sub.expose_secret()
        );

        change_passphrase(&path, &pass("correct horse"), &pass("battery staple")).unwrap();
        assert!(matches!(
            unlock(&path, &pass("correct horse")),
            Err(Error::WrongPassphrase)
        ));
        let changed = unlock(&path, &pass("battery staple")).unwrap();
        assert_eq!(
            changed.subkey(MAIN_DB_LABEL).expose_secret(),
            sub.expose_secret()
        );
    }

    #[test]
    fn edited_or_weak_header_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.json");
        let strong = KdfParams { t: 4, ..FLOOR };
        create(&path, &pass("pw"), strong).unwrap();
        let text = fs::read_to_string(&path).unwrap();

        // Same passphrase, parameters edited to other valid values: the AEAD check fails.
        fs::write(&path, text.replace("\"t\": 4", "\"t\": 3")).unwrap();
        assert!(matches!(
            unlock(&path, &pass("pw")),
            Err(Error::WrongPassphrase)
        ));
        // Below the floor: refused before any KDF run.
        fs::write(&path, text.replace("\"t\": 4", "\"t\": 1")).unwrap();
        assert!(matches!(
            unlock(&path, &pass("pw")),
            Err(Error::BadVault(_))
        ));
        fs::write(&path, text.replace("\"t\": 4", "\"t\": 4000000000")).unwrap();
        assert!(matches!(
            unlock(&path, &pass("pw")),
            Err(Error::BadVault(_))
        ));
        fs::write(&path, "{}").unwrap();
        assert!(matches!(
            unlock(&path, &pass("pw")),
            Err(Error::BadVault(_))
        ));
    }

    #[test]
    fn tune_grows_memory_then_passes() {
        // Fake KDF: 100 ms per 64 MiB per 3 passes.
        let cost = |p: KdfParams| {
            Duration::from_millis(100 * u64::from(p.m_kib / FLOOR.m_kib) * u64::from(p.t) / 3)
        };
        let p = tune(cost);
        assert_eq!(p.m_kib, 512 * 1024); // 800 ms at 512 MiB stops the doubling
        assert_eq!(p.t, 4); // 3 × 1000/800 rounded
        // A very slow machine stays at the floor.
        assert_eq!(tune(|_| Duration::from_secs(5)), FLOOR);
        // A very fast one stops at 1 GiB and raises passes.
        let fast = tune(|_| Duration::from_millis(10));
        assert_eq!((fast.m_kib, fast.t), (MAX_M_KIB, 64));
    }

    #[test]
    fn hex_round_trip() {
        assert_eq!(hex(&[0, 0xab, 0xff]), "00abff");
        assert_eq!(unhex("00abff"), Some(vec![0, 0xab, 0xff]));
        assert_eq!(unhex("abc"), None);
        assert_eq!(unhex("zz"), None);
    }

    /// Measurement, not a check: `cargo test --release -p ungov-core tuned -- --ignored --nocapture`.
    #[test]
    #[ignore = "takes several seconds; prints this machine's tuned parameters"]
    fn tuned_on_this_machine() {
        let p = tuned().unwrap();
        let start = Instant::now();
        derive(&SecretString::from("x"), &[0; 16], p).unwrap();
        println!("tuned: {p:?}, one derivation {:?}", start.elapsed());
    }
}
