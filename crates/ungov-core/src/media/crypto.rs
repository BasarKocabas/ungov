//! Encrypted media cryptography (`docs/MEDIA_DESIGN.md` §6–§7):
//! - Marmot `encrypted-media-v2` (HKDF-SHA256 Expand-only + ChaCha20-Poly1305)
//! - Marmot `marmot.group.blossom.image.v1` (`0x8002`, ChaCha20-Poly1305 + fresh upload key)
//! - NIP-17 `kind:15` DM files (AES-256-GCM with empty AAD)
//!
//! Pure wrappers over audited RustCrypto crates (`hkdf`, `sha2`, `chacha20poly1305`,
//! `aes-gcm`, `getrandom`, `zeroize`). Zero custom cryptography (INV-5).

use std::fmt;

use aes_gcm::aead::Payload as AesPayload;
use aes_gcm::{Aes256Gcm, Nonce as AesNonce};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce as ChaChaNonce};
use hkdf::Hkdf;
use nostr::key::Keys;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const MARMOT_V2_DOMAIN: &[u8] = b"encrypted-media-v2";
const MARMOT_GROUP_IMAGE_V1_DOMAIN: &[u8] = b"marmot-group-image-v1";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MediaCryptoError {
    #[error("media exporter secret must be 32 bytes")]
    InvalidSecretLength,
    #[error("invalid key material")]
    InvalidKey,
    #[error("invalid nonce")]
    InvalidNonce,
    #[error("OS randomness unavailable")]
    Random,
    #[error("media encryption failed")]
    Encrypt,
    #[error("media decryption failed (bad key, nonce, AAD, or tampered ciphertext)")]
    Decrypt,
    #[error("decrypted plaintext SHA-256 does not match metadata")]
    PlaintextHashMismatch,
}

/// Encode bytes as lowercase hexadecimal ASCII.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decode exactly `N` bytes from lowercase hexadecimal ASCII (`2 * N` chars).
pub fn hex_decode_fixed<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    let bytes = s.as_bytes();
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// Compute raw 32-byte SHA-256 digest.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&Sha256::digest(data));
    out
}

// --- Marmot `encrypted-media-v2` ---

/// Exact Marmot `encrypted-media-v2` AAD (`docs/specs/marmot/features/encrypted-media.md`):
/// `"encrypted-media-v2" || 0x00 || plaintext_sha256_bytes(32) || 0x00 || canonical_mime || 0x00 || filename`
pub fn marmot_v2_aad(plaintext_sha256: &[u8; 32], canonical_mime: &str, filename: &str) -> Vec<u8> {
    let mut aad =
        Vec::with_capacity(MARMOT_V2_DOMAIN.len() + 3 + 32 + canonical_mime.len() + filename.len());
    aad.extend_from_slice(MARMOT_V2_DOMAIN);
    aad.push(0x00);
    aad.extend_from_slice(plaintext_sha256);
    aad.push(0x00);
    aad.extend_from_slice(canonical_mime.as_bytes());
    aad.push(0x00);
    aad.extend_from_slice(filename.as_bytes());
    aad
}

/// Derive the 32-byte per-file key for Marmot `encrypted-media-v2`:
/// `HKDF-SHA256-Expand(prk = media_secret, info = aad || 0x00 || "key", L = 32)`
///
/// Uses **HKDF-Expand only** (no Extract step) per `docs/specs/marmot/features/encrypted-media.md`.
pub fn derive_marmot_v2_file_key(
    media_secret: &[u8],
    plaintext_sha256: &[u8; 32],
    canonical_mime: &str,
    filename: &str,
) -> Result<Zeroizing<[u8; 32]>, MediaCryptoError> {
    if media_secret.len() != 32 {
        return Err(MediaCryptoError::InvalidSecretLength);
    }
    let hk = Hkdf::<Sha256>::from_prk(media_secret)
        .map_err(|_| MediaCryptoError::InvalidSecretLength)?;
    let aad = marmot_v2_aad(plaintext_sha256, canonical_mime, filename);
    let mut info = Vec::with_capacity(aad.len() + 4);
    info.extend_from_slice(&aad);
    info.push(0x00);
    info.extend_from_slice(b"key");
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut key[..])
        .map_err(|_| MediaCryptoError::InvalidKey)?;
    Ok(key)
}

/// Encrypted Marmot `encrypted-media-v2` blob ready for Blossom upload.
pub struct EncryptedMarmotMedia {
    pub ciphertext: Vec<u8>,
    pub ciphertext_sha256: String,
    pub plaintext_sha256: String,
    pub nonce_hex: String,
    pub file_key: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for EncryptedMarmotMedia {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedMarmotMedia")
            .field("ciphertext_len", &self.ciphertext.len())
            .field("ciphertext_sha256", &self.ciphertext_sha256)
            .field("plaintext_sha256", &self.plaintext_sha256)
            .field("nonce_hex", &self.nonce_hex)
            .field("file_key", &"[redacted]")
            .finish()
    }
}

/// Encrypt plaintext with Marmot `encrypted-media-v2` (HKDF-Expand file key + ChaCha20-Poly1305
/// with a fresh CSPRNG 12-byte nonce).
pub fn encrypt_marmot_v2(
    media_secret: &[u8],
    plaintext: &[u8],
    plaintext_sha256: &[u8; 32],
    canonical_mime: &str,
    filename: &str,
) -> Result<EncryptedMarmotMedia, MediaCryptoError> {
    let file_key =
        derive_marmot_v2_file_key(media_secret, plaintext_sha256, canonical_mime, filename)?;
    let aad = marmot_v2_aad(plaintext_sha256, canonical_mime, filename);
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut nonce).map_err(|_| MediaCryptoError::Random)?;
    let cipher = ChaCha20Poly1305::new_from_slice(&file_key[..])
        .map_err(|_| MediaCryptoError::InvalidKey)?;
    let ciphertext = cipher
        .encrypt(
            &ChaChaNonce::from(nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| MediaCryptoError::Encrypt)?;
    let ct_hash = sha256_bytes(&ciphertext);
    Ok(EncryptedMarmotMedia {
        ciphertext,
        ciphertext_sha256: hex_encode(&ct_hash),
        plaintext_sha256: hex_encode(plaintext_sha256),
        nonce_hex: hex_encode(&nonce),
        file_key,
    })
}

/// Decrypt and verify a Marmot `encrypted-media-v2` ciphertext blob.
pub fn decrypt_marmot_v2(
    file_key: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    expected_plaintext_sha256: &[u8; 32],
    canonical_mime: &str,
    filename: &str,
) -> Result<Vec<u8>, MediaCryptoError> {
    let aad = marmot_v2_aad(expected_plaintext_sha256, canonical_mime, filename);
    let cipher = ChaCha20Poly1305::new_from_slice(&file_key[..])
        .map_err(|_| MediaCryptoError::InvalidKey)?;
    let plaintext = cipher
        .decrypt(
            &ChaChaNonce::from(*nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| MediaCryptoError::Decrypt)?;
    if sha256_bytes(&plaintext) != *expected_plaintext_sha256 {
        return Err(MediaCryptoError::PlaintextHashMismatch);
    }
    Ok(plaintext)
}

// --- Marmot `marmot.group.blossom.image.v1` (`0x8002`) ---

/// Exact `0x8002` group avatar AAD (`docs/specs/marmot/app-components/group-blossom-image-v1.md`):
/// `"marmot-group-image-v1" || 0x00 || canonical_mime`
pub fn marmot_group_image_v1_aad(canonical_mime: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(MARMOT_GROUP_IMAGE_V1_DOMAIN.len() + 1 + canonical_mime.len());
    aad.extend_from_slice(MARMOT_GROUP_IMAGE_V1_DOMAIN);
    aad.push(0x00);
    aad.extend_from_slice(canonical_mime.as_bytes());
    aad
}

/// Encrypted group avatar ready for Blossom upload and `0x8002` component commit.
pub struct EncryptedGroupAvatar {
    pub ciphertext: Vec<u8>,
    pub image_hash: [u8; 32],
    pub image_hash_hex: String,
    pub image_key: Zeroizing<[u8; 32]>,
    pub image_nonce: [u8; 12],
    pub upload_keys: Keys,
    pub upload_secret: Zeroizing<[u8; 32]>,
    pub canonical_mime: String,
}

impl fmt::Debug for EncryptedGroupAvatar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedGroupAvatar")
            .field("ciphertext_len", &self.ciphertext.len())
            .field("image_hash_hex", &self.image_hash_hex)
            .field("canonical_mime", &self.canonical_mime)
            .field("image_key", &"[redacted]")
            .field("upload_secret", &"[redacted]")
            .finish()
    }
}

/// Encrypt a sanitized group avatar per `marmot.group.blossom.image.v1` (`0x8002`):
/// fresh random `image_key`, `image_nonce`, and `image_upload_key`.
pub fn encrypt_group_avatar_v1(
    plaintext: &[u8],
    canonical_mime: &str,
) -> Result<EncryptedGroupAvatar, MediaCryptoError> {
    let mut image_key = Zeroizing::new([0u8; 32]);
    let mut image_nonce = [0u8; 12];
    getrandom::fill(&mut image_key[..]).map_err(|_| MediaCryptoError::Random)?;
    getrandom::fill(&mut image_nonce).map_err(|_| MediaCryptoError::Random)?;
    let upload_keys = Keys::generate();
    let upload_secret = Zeroizing::new(upload_keys.secret_key().to_secret_bytes());

    let aad = marmot_group_image_v1_aad(canonical_mime);
    let cipher = ChaCha20Poly1305::new_from_slice(&image_key[..])
        .map_err(|_| MediaCryptoError::InvalidKey)?;
    let ciphertext = cipher
        .encrypt(
            &ChaChaNonce::from(image_nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| MediaCryptoError::Encrypt)?;
    let image_hash = sha256_bytes(&ciphertext);
    Ok(EncryptedGroupAvatar {
        ciphertext,
        image_hash,
        image_hash_hex: hex_encode(&image_hash),
        image_key,
        image_nonce,
        upload_keys,
        upload_secret,
        canonical_mime: canonical_mime.to_owned(),
    })
}

/// Decrypt a `0x8002` group avatar blob.
pub fn decrypt_group_avatar_v1(
    image_key: &[u8; 32],
    image_nonce: &[u8; 12],
    ciphertext: &[u8],
    canonical_mime: &str,
) -> Result<Vec<u8>, MediaCryptoError> {
    let aad = marmot_group_image_v1_aad(canonical_mime);
    let cipher = ChaCha20Poly1305::new_from_slice(&image_key[..])
        .map_err(|_| MediaCryptoError::InvalidKey)?;
    cipher
        .decrypt(
            &ChaChaNonce::from(*image_nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| MediaCryptoError::Decrypt)
}

// --- NIP-17 `kind:15` DM File (`aes-gcm`) ---

/// Encrypted NIP-17 `kind:15` DM file ready for Blossom upload.
pub struct EncryptedDmFile {
    pub ciphertext: Vec<u8>,
    pub ciphertext_sha256: String,
    pub plaintext_sha256: String,
    pub key: Zeroizing<[u8; 32]>,
    pub nonce: [u8; 12],
    pub key_hex: Zeroizing<String>,
    pub nonce_hex: Zeroizing<String>,
}

impl fmt::Debug for EncryptedDmFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedDmFile")
            .field("ciphertext_len", &self.ciphertext.len())
            .field("ciphertext_sha256", &self.ciphertext_sha256)
            .field("plaintext_sha256", &self.plaintext_sha256)
            .field("key", &"[redacted]")
            .field("nonce", &"[redacted]")
            .finish()
    }
}

/// Encrypt a sanitized DM image with AES-256-GCM and empty AAD per NIP-17 `kind:15`.
///
/// Generates a fresh random 32-byte key and 12-byte nonce per upload; never reused.
pub fn encrypt_dm_file_aes_gcm(plaintext: &[u8]) -> Result<EncryptedDmFile, MediaCryptoError> {
    let mut key = Zeroizing::new([0u8; 32]);
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut key[..]).map_err(|_| MediaCryptoError::Random)?;
    getrandom::fill(&mut nonce).map_err(|_| MediaCryptoError::Random)?;

    let cipher = Aes256Gcm::new_from_slice(&key[..]).map_err(|_| MediaCryptoError::InvalidKey)?;
    let ciphertext = cipher
        .encrypt(
            &AesNonce::from(nonce),
            AesPayload {
                msg: plaintext,
                aad: &[],
            },
        )
        .map_err(|_| MediaCryptoError::Encrypt)?;

    let ct_hash = sha256_bytes(&ciphertext);
    let pt_hash = sha256_bytes(plaintext);
    let key_hex = Zeroizing::new(hex_encode(&key[..]));
    let nonce_hex = Zeroizing::new(hex_encode(&nonce));
    Ok(EncryptedDmFile {
        ciphertext,
        ciphertext_sha256: hex_encode(&ct_hash),
        plaintext_sha256: hex_encode(&pt_hash),
        key,
        nonce,
        key_hex,
        nonce_hex,
    })
}

/// Decrypt and verify a NIP-17 `kind:15` AES-256-GCM DM file (empty AAD + `ox` check).
pub fn decrypt_dm_file_aes_gcm(
    key: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    expected_plaintext_sha256: &[u8; 32],
) -> Result<Vec<u8>, MediaCryptoError> {
    let cipher = Aes256Gcm::new_from_slice(&key[..]).map_err(|_| MediaCryptoError::InvalidKey)?;
    let plaintext = cipher
        .decrypt(
            &AesNonce::from(*nonce),
            AesPayload {
                msg: ciphertext,
                aad: &[],
            },
        )
        .map_err(|_| MediaCryptoError::Decrypt)?;
    if sha256_bytes(&plaintext) != *expected_plaintext_sha256 {
        return Err(MediaCryptoError::PlaintextHashMismatch);
    }
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marmot_v2_hkdf_expand_only_matches_spec_and_differs_from_extract() {
        let media_secret = [0x42u8; 32];
        let pt_hash = sha256_bytes(b"hello marmot");
        let mime = "image/jpeg";
        let filename = "photo.jpg";

        let derived = derive_marmot_v2_file_key(&media_secret, &pt_hash, mime, filename).unwrap();

        // Exact RFC 5869 Expand-only: T(1) = HMAC-SHA256(PRK, info || 0x01)
        let aad = marmot_v2_aad(&pt_hash, mime, filename);
        let mut info = aad.clone();
        info.push(0x00);
        info.extend_from_slice(b"key");
        let mut expected = [0u8; 32];
        // Manual HMAC-SHA256(media_secret, info || 0x01) using Sha256
        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5cu8; 64];
        for i in 0..32 {
            ipad[i] ^= media_secret[i];
            opad[i] ^= media_secret[i];
        }
        let mut inner = Sha256::new();
        inner.update(ipad);
        inner.update(&info);
        inner.update([0x01]);
        let inner_hash = inner.finalize();
        let mut outer = Sha256::new();
        outer.update(opad);
        outer.update(inner_hash);
        expected.copy_from_slice(&outer.finalize());

        assert_eq!(*derived, expected);

        // Must NOT match HKDF-Extract-then-Expand!
        let hk_extracted = Hkdf::<Sha256>::new(None, &media_secret);
        let mut extracted_key = [0u8; 32];
        hk_extracted.expand(&info, &mut extracted_key).unwrap();
        assert_ne!(*derived, extracted_key);

        // Rejects non-32-byte secrets.
        assert_eq!(
            derive_marmot_v2_file_key(&[0u8; 31], &pt_hash, mime, filename).unwrap_err(),
            MediaCryptoError::InvalidSecretLength
        );
    }

    #[test]
    fn marmot_v2_encrypt_decrypt_round_trip_and_tamper_checks() {
        let secret = [0x11u8; 32];
        let pt = b"fake jpeg payload bytes for marmot v2";
        let pt_hash = sha256_bytes(pt);
        let mime = "image/jpeg";
        let filename = "pic.jpg";

        let enc1 = encrypt_marmot_v2(&secret, pt, &pt_hash, mime, filename).unwrap();
        let enc2 = encrypt_marmot_v2(&secret, pt, &pt_hash, mime, filename).unwrap();
        assert_ne!(
            enc1.nonce_hex, enc2.nonce_hex,
            "fresh random nonce required"
        );
        assert_ne!(enc1.ciphertext, enc2.ciphertext);
        assert_ne!(enc1.ciphertext, pt);
        assert_eq!(enc1.ciphertext.len(), pt.len() + 16);

        let nonce = hex_decode_fixed::<12>(&enc1.nonce_hex).unwrap();
        let dec = decrypt_marmot_v2(
            &enc1.file_key,
            &nonce,
            &enc1.ciphertext,
            &pt_hash,
            mime,
            filename,
        )
        .unwrap();
        assert_eq!(dec, pt);

        // Redacted Debug.
        let dbg = format!("{enc1:?}");
        assert!(dbg.contains("[redacted]"));
        assert!(!dbg.contains(&hex_encode(&enc1.file_key[..])));

        // Flip ciphertext bit -> Decrypt error.
        let mut flipped = enc1.ciphertext.clone();
        flipped[0] ^= 0x01;
        assert_eq!(
            decrypt_marmot_v2(&enc1.file_key, &nonce, &flipped, &pt_hash, mime, filename)
                .unwrap_err(),
            MediaCryptoError::Decrypt
        );

        // Flip AAD mime -> Decrypt error.
        assert_eq!(
            decrypt_marmot_v2(
                &enc1.file_key,
                &nonce,
                &enc1.ciphertext,
                &pt_hash,
                "image/png",
                filename
            )
            .unwrap_err(),
            MediaCryptoError::Decrypt
        );

        // Flip AAD filename -> Decrypt error.
        assert_eq!(
            decrypt_marmot_v2(
                &enc1.file_key,
                &nonce,
                &enc1.ciphertext,
                &pt_hash,
                mime,
                "other.jpg"
            )
            .unwrap_err(),
            MediaCryptoError::Decrypt
        );

        // Wrong plaintext_sha256 -> Decrypt error (bound in AAD).
        let wrong_hash = [0x99u8; 32];
        assert_eq!(
            decrypt_marmot_v2(
                &enc1.file_key,
                &nonce,
                &enc1.ciphertext,
                &wrong_hash,
                mime,
                filename
            )
            .unwrap_err(),
            MediaCryptoError::Decrypt
        );

        // Wrong key -> Decrypt error.
        let wrong_key = [0x22u8; 32];
        assert_eq!(
            decrypt_marmot_v2(
                &wrong_key,
                &nonce,
                &enc1.ciphertext,
                &pt_hash,
                mime,
                filename
            )
            .unwrap_err(),
            MediaCryptoError::Decrypt
        );
    }

    #[test]
    fn group_avatar_v1_round_trip_and_aad_binding() {
        let pt = b"fake png avatar bytes";
        let enc = encrypt_group_avatar_v1(pt, "image/png").unwrap();
        assert_eq!(enc.ciphertext.len(), pt.len() + 16);
        assert_eq!(sha256_bytes(&enc.ciphertext), enc.image_hash);

        let dec = decrypt_group_avatar_v1(
            &enc.image_key,
            &enc.image_nonce,
            &enc.ciphertext,
            "image/png",
        )
        .unwrap();
        assert_eq!(dec, pt);

        // Wrong MIME fails AAD verification.
        assert_eq!(
            decrypt_group_avatar_v1(
                &enc.image_key,
                &enc.image_nonce,
                &enc.ciphertext,
                "image/jpeg"
            )
            .unwrap_err(),
            MediaCryptoError::Decrypt
        );

        // Tampered ciphertext fails.
        let mut tampered = enc.ciphertext.clone();
        tampered[3] ^= 0x80;
        assert_eq!(
            decrypt_group_avatar_v1(&enc.image_key, &enc.image_nonce, &tampered, "image/png")
                .unwrap_err(),
            MediaCryptoError::Decrypt
        );
    }

    #[test]
    fn dm_aes_gcm_round_trip_and_tamper_checks() {
        let pt = b"secret dm image bytes";
        let pt_hash = sha256_bytes(pt);
        let enc1 = encrypt_dm_file_aes_gcm(pt).unwrap();
        let enc2 = encrypt_dm_file_aes_gcm(pt).unwrap();
        assert_ne!(*enc1.key, *enc2.key);
        assert_ne!(enc1.nonce, enc2.nonce);
        assert_eq!(enc1.plaintext_sha256, hex_encode(&pt_hash));
        assert_eq!(
            enc1.ciphertext_sha256,
            hex_encode(&sha256_bytes(&enc1.ciphertext))
        );

        let dbg = format!("{enc1:?}");
        assert!(!dbg.contains(&*enc1.key_hex));
        assert!(!dbg.contains(&*enc1.nonce_hex));

        let dec =
            decrypt_dm_file_aes_gcm(&enc1.key, &enc1.nonce, &enc1.ciphertext, &pt_hash).unwrap();
        assert_eq!(dec, pt);

        // Tampered ciphertext -> Decrypt error.
        let mut tampered = enc1.ciphertext.clone();
        tampered[0] ^= 0x04;
        assert_eq!(
            decrypt_dm_file_aes_gcm(&enc1.key, &enc1.nonce, &tampered, &pt_hash).unwrap_err(),
            MediaCryptoError::Decrypt
        );

        // Wrong expected plaintext hash (`ox`) -> PlaintextHashMismatch.
        let wrong_ox = [0xabu8; 32];
        assert_eq!(
            decrypt_dm_file_aes_gcm(&enc1.key, &enc1.nonce, &enc1.ciphertext, &wrong_ox)
                .unwrap_err(),
            MediaCryptoError::PlaintextHashMismatch
        );
    }
}
