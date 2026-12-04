//! Onion URL parsers (MEDIA_DESIGN §13 item 8): `OnionHttpBase`, `OnionBlobUrl`, `OnionUrl`
//! and `OnionV3Addr` must never panic, accepted values must re-parse to themselves from their
//! canonical form, and derived values (base, Host header, blob URL) must stay onion-only.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ungov_proto::{OnionBlobUrl, OnionHttpBase, OnionUrl, OnionV3Addr};

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };

    if let Ok(base) = s.parse::<OnionHttpBase>() {
        assert_eq!(
            base.to_string().parse::<OnionHttpBase>().as_ref(),
            Ok(&base)
        );
        assert_eq!(
            base.to_whatwg_string().parse::<OnionHttpBase>().as_ref(),
            Ok(&base)
        );
        assert!(base.host_header().contains(".onion"));
        assert_ne!(base.port(), 0);
    }

    if let Ok(url) = s.parse::<OnionBlobUrl>() {
        let again: OnionBlobUrl = url.to_string().parse().expect("canonical blob URL parses");
        assert_eq!(again, url);
        let path = url.path();
        assert!(path.starts_with('/') && (2..=256).contains(&path.len()));
        assert!(!path.contains(['?', '#', '\\']));
        let base = url.base();
        assert_eq!(base.addr(), url.addr());
        assert_eq!(base.port(), url.port());
        if let Some(sha) = url.extracted_sha256() {
            assert!(sha.len() == 64 && sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
            assert!(path.contains(sha));
        }
    }

    if let Ok(relay) = s.parse::<OnionUrl>() {
        assert_eq!(relay.to_string().parse::<OnionUrl>().as_ref(), Ok(&relay));
    }

    if let Ok(addr) = s.parse::<OnionV3Addr>() {
        assert_eq!(addr.to_string().parse::<OnionV3Addr>().as_ref(), Ok(&addr));
    }
});
