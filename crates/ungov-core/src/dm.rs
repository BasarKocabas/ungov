//! Direct messages (guide 11.2): NIP-44 v2 payloads, NIP-59 seals and gift wraps, NIP-17
//! chat messages. All cryptography is the `nostr` crate's (R-3); this module only frames it
//! (base64 and the version byte) and composes the layers.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use nostr::key::{PublicKey, SecretKey};
use nostr::nips::nip44::v2::{self, ConversationKey};

/// The only NIP-44 version (`0x02`).
const VERSION: u8 = 2;
/// Largest plaintext we encrypt: the 2-byte-prefix range, which every NIP-44 implementation
/// reads (the spec lets implementations set their own maximum). Larger payloads from others,
/// using the extended 6-byte prefix, still decrypt.
pub const MAX_PLAINTEXT: usize = 65_535;
/// Largest base64 payload we try to decrypt: more than any relay accepts (256 KiB events).
const MAX_PAYLOAD: usize = 262_144;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Nip44Error {
    #[error("unsupported encryption version")]
    Version,
    #[error("invalid payload")]
    Payload,
    #[error("plaintext empty or too long")]
    Length,
    #[error("invalid key")]
    Key,
    #[error("no system randomness")]
    Random,
}

/// Shared key of a sender and receiver (NIP-44 `get_conversation_key`).
pub fn conversation_key(sk: &SecretKey, pk: &PublicKey) -> Result<ConversationKey, Nip44Error> {
    ConversationKey::derive(sk, pk).map_err(|_| Nip44Error::Key)
}

/// Encrypt `plaintext` from `sk` to `pk` with a fresh random nonce.
pub fn encrypt(sk: &SecretKey, pk: &PublicKey, plaintext: &[u8]) -> Result<String, Nip44Error> {
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|_| Nip44Error::Random)?;
    encrypt_with(&conversation_key(sk, pk)?, plaintext, nonce)
}

pub fn decrypt(sk: &SecretKey, pk: &PublicKey, payload: &str) -> Result<Vec<u8>, Nip44Error> {
    decrypt_with(&conversation_key(sk, pk)?, payload)
}

/// The one encryption path; `encrypt` and the test vectors both use it.
fn encrypt_with(
    key: &ConversationKey,
    plaintext: &[u8],
    nonce: [u8; 32],
) -> Result<String, Nip44Error> {
    if plaintext.is_empty() || plaintext.len() > MAX_PLAINTEXT {
        return Err(Nip44Error::Length);
    }
    let bytes =
        v2::encrypt_to_bytes_with_nonce(key, plaintext, nonce).map_err(|_| Nip44Error::Payload)?;
    Ok(STANDARD.encode(bytes))
}

/// NIP-44 decryption steps 1-2 (version and base64), then the library's v2 decryption, which
/// checks the MAC before anything else.
fn decrypt_with(key: &ConversationKey, payload: &str) -> Result<Vec<u8>, Nip44Error> {
    // `#` marks a non-base64 future encoding.
    if payload.is_empty() || payload.starts_with('#') {
        return Err(Nip44Error::Version);
    }
    if payload.len() > MAX_PAYLOAD {
        return Err(Nip44Error::Payload);
    }
    let bytes = STANDARD.decode(payload).map_err(|_| Nip44Error::Payload)?;
    match bytes.first() {
        Some(&VERSION) => v2::decrypt_to_bytes(key, &bytes).map_err(|_| Nip44Error::Payload),
        Some(_) => Err(Nip44Error::Version),
        None => Err(Nip44Error::Payload),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::vault::{hex, unhex};

    const VECTORS: &str = include_str!("../../../docs/specs/nips/nip44.vectors.json");
    /// The checksum `docs/specs/nips/44.md` publishes for the vectors file.
    const VECTORS_SHA256: &str = "269ed0f69e4c192512cc779e78c555090cebc7c785b609e338a62afc3ce25040";

    fn s(v: &Value, k: &str) -> String {
        v[k].as_str().unwrap().to_owned()
    }
    fn sk(v: &Value, k: &str) -> SecretKey {
        SecretKey::from_hex(&s(v, k)).unwrap()
    }
    fn ck(v: &Value) -> ConversationKey {
        ConversationKey::new(
            unhex(&s(v, "conversation_key"))
                .unwrap()
                .try_into()
                .unwrap(),
        )
    }
    fn nonce(v: &Value) -> [u8; 32] {
        unhex(&s(v, "nonce")).unwrap().try_into().unwrap()
    }
    fn sha(b: &[u8]) -> String {
        hex(&Sha256::digest(b))
    }

    /// Phase 4 acceptance: the official NIP-44 vectors pass through our wrappers.
    #[test]
    fn nip44_official_vectors() {
        assert_eq!(
            sha(VECTORS.as_bytes()),
            VECTORS_SHA256,
            "vendored file is the official one"
        );
        let all: Value = serde_json::from_str(VECTORS).unwrap();
        let (valid, invalid) = (&all["v2"]["valid"], &all["v2"]["invalid"]);

        for v in valid["get_conversation_key"].as_array().unwrap() {
            let pk = PublicKey::from_hex(&s(v, "pub2")).unwrap();
            let got = conversation_key(&sk(v, "sec1"), &pk).unwrap();
            assert_eq!(hex(got.as_bytes()), s(v, "conversation_key"));
        }
        for v in valid["encrypt_decrypt"].as_array().unwrap() {
            let (sec1, sec2) = (sk(v, "sec1"), sk(v, "sec2"));
            let pubkey = |k: &SecretKey| nostr::key::Keys::new(k.clone()).public_key();
            let (pub1, pub2) = (pubkey(&sec1), pubkey(&sec2));
            let key = conversation_key(&sec1, &pub2).unwrap();
            assert_eq!(hex(key.as_bytes()), s(v, "conversation_key"));
            let payload = encrypt_with(&key, s(v, "plaintext").as_bytes(), nonce(v)).unwrap();
            assert_eq!(payload, s(v, "payload"));
            let back = decrypt(&sec2, &pub1, &payload).unwrap();
            assert_eq!(String::from_utf8(back).unwrap(), s(v, "plaintext"));
        }
        for v in valid["encrypt_decrypt_long_msg"].as_array().unwrap() {
            let n = v["repeat"].as_u64().unwrap() as usize;
            let plaintext = s(v, "pattern").repeat(n);
            assert_eq!(sha(plaintext.as_bytes()), s(v, "plaintext_sha256"));
            let payload = encrypt_with(&ck(v), plaintext.as_bytes(), nonce(v)).unwrap();
            assert_eq!(sha(payload.as_bytes()), s(v, "payload_sha256"));
            assert_eq!(
                decrypt_with(&ck(v), &payload).unwrap(),
                plaintext.as_bytes()
            );
        }
        for v in invalid["get_conversation_key"].as_array().unwrap() {
            let bad = SecretKey::from_hex(&s(v, "sec1"))
                .ok()
                .zip(PublicKey::from_hex(&s(v, "pub2")).ok())
                .map(|(sk, pk)| conversation_key(&sk, &pk));
            assert!(!matches!(bad, Some(Ok(_))), "{}", s(v, "note"));
        }
        for v in invalid["decrypt"].as_array().unwrap() {
            assert!(
                decrypt_with(&ck(v), &s(v, "payload")).is_err(),
                "{}",
                s(v, "note")
            );
        }
        // The official file predates the extended prefix: these lengths now fail by our own
        // limit (MAX_PLAINTEXT), not by the protocol's. 0 is invalid everywhere.
        let key = ConversationKey::new([1; 32]);
        for n in invalid["encrypt_msg_lengths"].as_array().unwrap() {
            let n = n.as_u64().unwrap() as usize;
            assert_eq!(
                encrypt_with(&key, &vec![b'a'; n], [1; 32]),
                Err(Nip44Error::Length),
                "{n}"
            );
        }
    }

    /// The extended-prefix rows of `44.md` (lengths ≥ 65536): we never encrypt them, but must
    /// read them. Payloads come from the library's encryption; our decryption reads them.
    #[test]
    fn nip44_extended_prefix_rows() {
        let key = ConversationKey::new(
            unhex("c41c775356fd92eadc63ff5a0dc1da211b268cbea22316767095b2871ea1412d")
                .unwrap()
                .try_into()
                .unwrap(),
        );
        let mut nonce = [0u8; 32];
        nonce[31] = 1;
        for (len, plain_sha, payload_sha) in [
            (
                65535,
                "6e1bebca6a8229364a162a72ef064826c4cd7457bf54f190ef782bd9deff3e42",
                "6d8c2810d1e870fbaa1f0a0937126cca837a15f9260e27060c331d70a3c0bc84",
            ),
            (
                65536,
                "bf718b6f653bebc184e1479f1935b8da974d701b893afcf49e701f3e2f9f9c5a",
                "b7b4edb36ba92e267d322d56d9aebc22e7fa96ff52e3c12adc07f07a43cbc616",
            ),
            (
                65537,
                "008ffc88d3c96a9f307524eb361e47c5222a887fc45fa0c1fb8d429c5c23b430",
                "eeb7c7c5373894ea2c1547cfd3ccb15d5a0b2d619da852e5c79df792dcc9e435",
            ),
        ] {
            let plain = vec![b'a'; len];
            assert_eq!(sha(&plain), plain_sha);
            let payload =
                STANDARD.encode(v2::encrypt_to_bytes_with_nonce(&key, &plain, nonce).unwrap());
            assert_eq!(sha(payload.as_bytes()), payload_sha, "{len}");
            assert_eq!(decrypt_with(&key, &payload).unwrap(), plain, "{len}");
            assert_eq!(
                encrypt_with(&key, &plain, nonce).is_ok(),
                len <= MAX_PLAINTEXT
            );
        }
    }

    #[test]
    fn random_nonce_round_trip() {
        let (a, b) = (nostr::key::Keys::generate(), nostr::key::Keys::generate());
        let p1 = encrypt(a.secret_key(), &b.public_key(), b"hi").unwrap();
        let p2 = encrypt(a.secret_key(), &b.public_key(), b"hi").unwrap();
        assert_ne!(p1, p2, "fresh nonce each time");
        assert_eq!(
            decrypt(b.secret_key(), &a.public_key(), &p1).unwrap(),
            b"hi"
        );
        assert_eq!(
            decrypt(b.secret_key(), &a.public_key(), "#x"),
            Err(Nip44Error::Version)
        );
        assert_eq!(
            decrypt(b.secret_key(), &a.public_key(), "AQ=="),
            Err(Nip44Error::Version)
        );
    }
}
