//! Circuit isolation keys per (identity, class, relay) (guide section 7 rule 1).

use hkdf::Hkdf;
use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox};
use sha2::Sha256;
use ungov_transport::IsolationKey;

use crate::Error;

/// Connection classes of guide section 7.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Class {
    Identity,
    Feed,
    Oneshot,
    Groups,
}

impl Class {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::Feed => "feed",
            Self::Oneshot => "oneshot",
            Self::Groups => "groups",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [Self::Identity, Self::Feed, Self::Oneshot, Self::Groups]
            .into_iter()
            .find(|c| c.as_str() == s)
    }
}

/// Derives isolation keys from a secret drawn at engine start, so keys are not stable
/// across restarts.
pub struct Isolation(SecretBox<[u8; 32]>);

impl Isolation {
    pub fn new() -> Result<Self, Error> {
        let mut secret = SecretBox::<[u8; 32]>::default();
        getrandom::fill(secret.expose_secret_mut()).map_err(|_| Error::Random)?;
        Ok(Self(secret))
    }

    /// The key for a long-lived connection. Oneshot connections use [`Self::oneshot`].
    pub fn key(&self, identity: i64, class: Class, relay: &str) -> IsolationKey {
        debug_assert_ne!(class, Class::Oneshot, "oneshot keys are never derived");
        let info = format!(
            "ungov isolation v1\0{identity}\0{}\0{relay}",
            class.as_str()
        );
        let mut out = [0u8; 32];
        Hkdf::<Sha256>::new(None, self.0.expose_secret())
            .expand(info.as_bytes(), &mut out)
            .expect("32 bytes is a valid HKDF-SHA256 length");
        IsolationKey::from_bytes(out)
    }

    /// A fresh random key: every Oneshot task gets its own circuits.
    pub fn oneshot() -> Result<IsolationKey, Error> {
        let mut out = [0u8; 32];
        getrandom::fill(&mut out).map_err(|_| Error::Random)?;
        Ok(IsolationKey::from_bytes(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_separate_identity_class_and_relay() {
        let iso = Isolation::new().unwrap();
        let k = |id, class, relay| iso.key(id, class, relay);
        let base = k(1, Class::Feed, "ws://a.onion");
        assert!(base == k(1, Class::Feed, "ws://a.onion"));
        assert!(base != k(2, Class::Feed, "ws://a.onion"));
        assert!(base != k(1, Class::Identity, "ws://a.onion"));
        assert!(base != k(1, Class::Feed, "ws://b.onion"));
        // A new engine start gives new keys.
        assert!(
            base != Isolation::new()
                .unwrap()
                .key(1, Class::Feed, "ws://a.onion")
        );
        assert!(Isolation::oneshot().unwrap() != Isolation::oneshot().unwrap());
        assert_eq!(Class::parse("oneshot"), Some(Class::Oneshot));
        assert_eq!(Class::parse("x"), None);
    }
}
