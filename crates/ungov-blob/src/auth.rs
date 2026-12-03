//! Blossom BUD-11 (`kind:24242`) HTTP Authorization parser and validator
//! (`docs/specs/blossom/11.md`, `docs/MEDIA_DESIGN.md` §3.3 & §4.2).
//!
//! Pure function over headers and parameters so it can be unit-tested and fuzzed.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use nostr::event::{Event, EventId};
use nostr::key::PublicKey;
use serde::Deserialize;
use serde_json::value::RawValue;
use ungov_proto::media::{KIND_BLOSSOM_AUTH, is_sha256_hex};
use ungov_proto::{OnionV3Addr, pow};

/// Allowed clock skew ahead of server time for BUD-11 `created_at`.
pub const MAX_CREATED_FUTURE_SECS: u64 = 60;
/// Maximum age of a BUD-11 token's `created_at` before server time.
pub const MAX_CREATED_PAST_SECS: u64 = 600;
/// Maximum lifetime ahead of server time for BUD-11 `expiration`.
pub const MAX_EXPIRATION_FUTURE_SECS: u64 = 600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verb {
    Get,
    Upload,
    Delete,
}

impl Verb {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "get",
            Self::Upload => "upload",
            Self::Delete => "delete",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAuth {
    pub event_id: EventId,
    pub pubkey: PublicKey,
    pub verb: Verb,
    pub expiration: u64,
    /// Single `x` hash when required/present (always `Some` for `Upload` and `Delete`).
    pub hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    Missing,
    TooLarge,
    Malformed(&'static str),
    InvalidSignature,
    WrongKind,
    TimeWindow(&'static str),
    WrongVerb,
    ServerMismatch,
    HashRequirement(&'static str),
    InsufficientPow { required: u8 },
}

impl AuthError {
    pub fn reason(&self) -> String {
        match self {
            Self::Missing => "authorization required".into(),
            Self::TooLarge => "authorization header too large".into(),
            Self::Malformed(m) => format!("malformed authorization: {m}"),
            Self::InvalidSignature => "invalid event id or signature".into(),
            Self::WrongKind => "authorization event must be kind 24242".into(),
            Self::TimeWindow(m) => format!("authorization time invalid: {m}"),
            Self::WrongVerb => "authorization verb does not match endpoint".into(),
            Self::ServerMismatch => "authorization server tag does not match this server".into(),
            Self::HashRequirement(m) => format!("authorization hash invalid: {m}"),
            Self::InsufficientPow { required } => {
                format!("authorization requires at least {required} bits of PoW")
            }
        }
    }
}

/// Exact seven NIP-01 fields, each once (INV-5).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct EventShape<'a> {
    #[serde(borrow)]
    id: &'a RawValue,
    #[serde(borrow)]
    pubkey: &'a RawValue,
    #[serde(borrow)]
    created_at: &'a RawValue,
    #[serde(borrow)]
    kind: &'a RawValue,
    #[serde(borrow)]
    tags: &'a RawValue,
    #[serde(borrow)]
    content: &'a RawValue,
    #[serde(borrow)]
    sig: &'a RawValue,
}

pub struct AuthPolicy<'a> {
    pub server_onion: &'a OnionV3Addr,
    pub verb: Verb,
    /// When `Some`, the token's `x` tag (if required or present) must equal this 64-hex hash.
    pub expected_hash: Option<&'a str>,
    pub upload_min_pow: u8,
    pub max_header_bytes: usize,
    pub max_tags: usize,
    pub now: u64,
}

/// Verify an HTTP `Authorization` header value (`Nostr <base64url>`) against BUD-11 and `policy`.
pub fn verify_header(
    header: Option<&str>,
    policy: &AuthPolicy<'_>,
) -> Result<VerifiedAuth, AuthError> {
    let header = header.ok_or(AuthError::Missing)?;
    if header.len() > policy.max_header_bytes {
        return Err(AuthError::TooLarge);
    }
    let token = header
        .strip_prefix("Nostr ")
        .ok_or(AuthError::Malformed("expected `Nostr <base64url>`"))?
        .trim();
    if token.is_empty() {
        return Err(AuthError::Malformed("empty token"));
    }
    let json_bytes = URL_SAFE_NO_PAD
        .decode(token.as_bytes())
        .map_err(|_| AuthError::Malformed("invalid base64url"))?;
    let raw =
        std::str::from_utf8(&json_bytes).map_err(|_| AuthError::Malformed("not valid UTF-8"))?;
    verify_event_json(raw, policy)
}

/// Verify raw BUD-11 event JSON against `policy` (INV-5: exact shape, ID, Schnorr signature).
pub fn verify_event_json(raw: &str, policy: &AuthPolicy<'_>) -> Result<VerifiedAuth, AuthError> {
    serde_json::from_str::<EventShape>(raw)
        .map_err(|_| AuthError::Malformed("unexpected event JSON shape"))?;
    let event: Event =
        serde_json::from_str(raw).map_err(|_| AuthError::Malformed("invalid Nostr event"))?;

    if event.tags.len() > policy.max_tags {
        return Err(AuthError::Malformed("too many tags"));
    }
    if event.kind.as_u16() != KIND_BLOSSOM_AUTH {
        return Err(AuthError::WrongKind);
    }
    // The ID is checked first, so `created_at` and the ID's leading zero bits (PoW) are the
    // values it commits to. Those cheap checks then run before the costly Schnorr check, and no
    // tag value is trusted until the signature holds (INV-5).
    event
        .verify_id()
        .then_some(())
        .ok_or(AuthError::InvalidSignature)?;

    let created = event.created_at.as_secs();
    if created > policy.now.saturating_add(MAX_CREATED_FUTURE_SECS) {
        return Err(AuthError::TimeWindow("created_at in the future"));
    }
    if created < policy.now.saturating_sub(MAX_CREATED_PAST_SECS) {
        return Err(AuthError::TimeWindow("created_at too old"));
    }
    if policy.verb == Verb::Upload
        && policy.upload_min_pow > 0
        && !pow::meets(&event, policy.upload_min_pow)
    {
        return Err(AuthError::InsufficientPow {
            required: policy.upload_min_pow,
        });
    }

    event
        .verify_signature()
        .then_some(())
        .ok_or(AuthError::InvalidSignature)?;

    let mut verb_match = false;
    let mut verb_count = 0usize;
    let mut expiration: Option<u64> = None;
    let mut servers: Vec<&str> = Vec::new();
    let mut hashes: Vec<&str> = Vec::new();

    for tag in event.tags.iter() {
        let s = tag.as_slice();
        let Some(name) = s.first().map(String::as_str) else {
            continue;
        };
        let val = s.get(1).map(String::as_str);
        match name {
            "t" => {
                let val = val.ok_or(AuthError::Malformed("empty `t` tag"))?;
                verb_count += 1;
                if val == policy.verb.as_str() {
                    verb_match = true;
                }
            }
            "expiration" => {
                let val = val.ok_or(AuthError::Malformed("empty `expiration` tag"))?;
                if expiration.is_some() {
                    return Err(AuthError::TimeWindow("duplicate expiration tag"));
                }
                if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(AuthError::TimeWindow("invalid expiration value"));
                }
                expiration = Some(
                    val.parse()
                        .map_err(|_| AuthError::TimeWindow("invalid expiration value"))?,
                );
            }
            "server" => {
                let val = val.ok_or(AuthError::Malformed("empty `server` tag"))?;
                servers.push(val);
            }
            "x" => {
                let val = val.ok_or(AuthError::Malformed("empty `x` tag"))?;
                hashes.push(val);
            }
            _ => {}
        }
    }

    if verb_count != 1 || !verb_match {
        return Err(AuthError::WrongVerb);
    }

    let exp = expiration.ok_or(AuthError::TimeWindow("missing expiration tag"))?;
    if exp <= policy.now {
        return Err(AuthError::TimeWindow("token expired"));
    }
    if exp > policy.now.saturating_add(MAX_EXPIRATION_FUTURE_SECS) {
        return Err(AuthError::TimeWindow("expiration too far in the future"));
    }

    if !servers.is_empty() {
        let my_host = policy.server_onion.to_string();
        if !servers.iter().any(|&s| s == my_host) {
            return Err(AuthError::ServerMismatch);
        }
    }

    let hash = match policy.verb {
        Verb::Upload | Verb::Delete => {
            if hashes.len() != 1 {
                return Err(AuthError::HashRequirement(
                    "upload/delete requires exactly one `x` tag",
                ));
            }
            let h = hashes[0];
            if !is_sha256_hex(h) {
                return Err(AuthError::HashRequirement(
                    "`x` must be 64-char lowercase hex",
                ));
            }
            if let Some(expected) = policy.expected_hash
                && h != expected
            {
                return Err(AuthError::HashRequirement("`x` does not match target hash"));
            }
            Some(h.to_owned())
        }
        Verb::Get => {
            if hashes.is_empty() {
                None
            } else {
                if !hashes.iter().all(|h| is_sha256_hex(h)) {
                    return Err(AuthError::HashRequirement(
                        "`x` must be 64-char lowercase hex",
                    ));
                }
                if let Some(expected) = policy.expected_hash {
                    if !hashes.contains(&expected) {
                        return Err(AuthError::HashRequirement("`x` does not match target hash"));
                    }
                    Some(expected.to_owned())
                } else {
                    Some(hashes[0].to_owned())
                }
            }
        }
    };

    Ok(VerifiedAuth {
        event_id: event.id,
        pubkey: event.pubkey,
        verb: policy.verb,
        expiration: exp,
        hash,
    })
}

/// Helper to build a signed BUD-11 `Authorization` header value (`Nostr <base64url>`).
pub fn build_auth_header(
    keys: &nostr::key::Keys,
    verb: Verb,
    server: &OnionV3Addr,
    sha256_hex: Option<&str>,
    pow_bits: u8,
    now: u64,
) -> String {
    use nostr::event::{EventBuilder, FinalizeUnsignedEvent, Kind, SignEvent, Tag};
    use nostr::types::Timestamp;

    let content = match verb {
        Verb::Upload => "Upload blob",
        Verb::Delete => "Delete blob",
        Verb::Get => "Get blob",
    };
    let mut tags = vec![
        Tag::parse(["t", verb.as_str()]).unwrap(),
        Tag::parse(["expiration", &(now + 120).to_string()]).unwrap(),
        Tag::parse(["server", &server.to_string()]).unwrap(),
    ];
    if let Some(h) = sha256_hex {
        tags.push(Tag::parse(["x", h]).unwrap());
    }
    let unsigned = EventBuilder::new(Kind::Custom(KIND_BLOSSOM_AUTH), content)
        .tags(tags)
        .custom_created_at(Timestamp::from_secs(now.saturating_sub(10)))
        .finalize_unsigned(keys.public_key());
    let mined = pow::mine(unsigned, pow_bits);
    let event = keys.sign_event(mined).expect("signing succeeds");
    let encoded = URL_SAFE_NO_PAD.encode(event.as_json().as_bytes());
    format!("Nostr {encoded}")
}

#[cfg(test)]
mod tests {
    use nostr::key::Keys;

    use super::*;

    const H: &str = "b1674191a88ec5cdd733e4240a81803105dc412d6c6708d53ab94fc248f4f553";
    const H2: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn onion(b: u8) -> OnionV3Addr {
        OnionV3Addr::from_public_key([b; 32])
    }

    #[test]
    fn valid_upload_token_with_pow_passes() {
        let keys = Keys::generate();
        let srv = onion(7);
        let now = 1_800_000_000;
        let hdr = build_auth_header(&keys, Verb::Upload, &srv, Some(H), 8, now);
        let pol = AuthPolicy {
            server_onion: &srv,
            verb: Verb::Upload,
            expected_hash: Some(H),
            upload_min_pow: 8,
            max_header_bytes: 8192,
            max_tags: 16,
            now,
        };
        let got = verify_header(Some(&hdr), &pol).unwrap();
        assert_eq!(got.pubkey, keys.public_key());
        assert_eq!(got.hash.as_deref(), Some(H));
    }

    #[test]
    fn id_first_then_cheap_checks_then_signature() {
        let keys = Keys::generate();
        let srv = onion(7);
        let now = 1_800_000_000;
        let pol = |pow, t| AuthPolicy {
            server_onion: &srv,
            verb: Verb::Upload,
            expected_hash: Some(H),
            upload_min_pow: pow,
            max_header_bytes: 8192,
            max_tags: 16,
            now: t,
        };
        let decode = |hdr: &str| {
            let raw = URL_SAFE_NO_PAD
                .decode(hdr.strip_prefix("Nostr ").unwrap())
                .unwrap();
            serde_json::from_slice::<serde_json::Value>(&raw).unwrap()
        };
        let encode = |v: &serde_json::Value| {
            format!("Nostr {}", URL_SAFE_NO_PAD.encode(v.to_string().as_bytes()))
        };
        // A correct ID with someone else's signature.
        let mut forged = decode(&build_auth_header(
            &keys,
            Verb::Upload,
            &srv,
            Some(H),
            4,
            now,
        ));
        let other = decode(&build_auth_header(
            &keys,
            Verb::Upload,
            &srv,
            Some(H2),
            0,
            now,
        ));
        forged["sig"] = other["sig"].clone();
        let forged = encode(&forged);
        assert_eq!(
            verify_header(Some(&forged), &pol(4, now)),
            Err(AuthError::InvalidSignature)
        );
        // Stale or under-mined: refused before the Schnorr check is reached.
        assert_eq!(
            verify_header(Some(&forged), &pol(4, now + 10_000)),
            Err(AuthError::TimeWindow("created_at too old"))
        );
        assert_eq!(
            verify_header(Some(&forged), &pol(16, now)),
            Err(AuthError::InsufficientPow { required: 16 })
        );
        // A tampered `created_at` breaks the ID, which is checked before any of that.
        let mut tampered = decode(&build_auth_header(
            &keys,
            Verb::Upload,
            &srv,
            Some(H),
            0,
            now,
        ));
        tampered["created_at"] = serde_json::json!(now - 100_000);
        assert_eq!(
            verify_header(Some(&encode(&tampered)), &pol(0, now)),
            Err(AuthError::InvalidSignature)
        );
    }

    #[test]
    fn rejects_wrong_server_wrong_verb_low_pow_expired_and_multi_x() {
        let keys = Keys::generate();
        let srv = onion(7);
        let other = onion(9);
        let now = 1_800_000_000;
        let hdr = build_auth_header(&keys, Verb::Upload, &other, Some(H), 8, now);

        let base_pol = |verb, pow, t| AuthPolicy {
            server_onion: &srv,
            verb,
            expected_hash: Some(H),
            upload_min_pow: pow,
            max_header_bytes: 8192,
            max_tags: 16,
            now: t,
        };
        assert_eq!(
            verify_header(Some(&hdr), &base_pol(Verb::Upload, 8, now)),
            Err(AuthError::ServerMismatch)
        );

        let ok_hdr = build_auth_header(&keys, Verb::Upload, &srv, Some(H), 4, now);
        assert_eq!(
            verify_header(Some(&ok_hdr), &base_pol(Verb::Delete, 0, now)),
            Err(AuthError::WrongVerb)
        );
        assert_eq!(
            verify_header(Some(&ok_hdr), &base_pol(Verb::Upload, 12, now)),
            Err(AuthError::InsufficientPow { required: 12 })
        );
        assert_eq!(
            verify_header(Some(&ok_hdr), &base_pol(Verb::Upload, 4, now + 200)),
            Err(AuthError::TimeWindow("token expired"))
        );

        // Multiple x tags refused on delete/upload.
        use nostr::event::{EventBuilder, FinalizeEvent, Kind, Tag};
        use nostr::types::Timestamp;
        let multi = EventBuilder::new(Kind::Custom(KIND_BLOSSOM_AUTH), "Delete")
            .tags([
                Tag::parse(["t", "delete"]).unwrap(),
                Tag::parse(["expiration", &(now + 60).to_string()]).unwrap(),
                Tag::parse(["x", H]).unwrap(),
                Tag::parse(["x", H2]).unwrap(),
            ])
            .custom_created_at(Timestamp::from_secs(now))
            .finalize(&keys)
            .unwrap();
        let hdr = format!(
            "Nostr {}",
            URL_SAFE_NO_PAD.encode(multi.as_json().as_bytes())
        );
        assert!(matches!(
            verify_header(Some(&hdr), &base_pol(Verb::Delete, 0, now)),
            Err(AuthError::HashRequirement(_))
        ));
    }
}
