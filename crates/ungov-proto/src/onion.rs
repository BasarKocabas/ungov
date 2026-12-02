//! Validated v3 onion addresses and relay URLs (guide P-1).
//!
//! `ws://<56 base32 chars>.onion[:port][/path]` is the only relay address form
//! accepted anywhere. Both types can only be built by parsing, so holding one
//! proves the address is onion-only (INV-1).

use std::fmt;
use std::str::FromStr;

use sha3::{Digest, Sha3_256};

const B32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
const ADDR_LEN: usize = 56;
const VERSION: u8 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnionUrlError {
    /// Not `ws://`. `wss://` is rejected too: TLS adds nothing over an onion circuit.
    Scheme,
    /// User info (`user:pass@`) in the URL.
    Credentials,
    /// Host is not exactly `<56 base32 chars>.onion` (IP addresses, hostnames, subdomains).
    Host,
    Version,
    Checksum,
    Port,
    /// Path has a query, a fragment, or a character outside printable ASCII.
    Path,
}

impl fmt::Display for OnionUrlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Scheme => "relay URL must start with ws://",
            Self::Credentials => "relay URL must not contain credentials",
            Self::Host => "relay host must be a 56-character v3 .onion address",
            Self::Version => "onion address has the wrong version byte",
            Self::Checksum => "onion address checksum does not match",
            Self::Port => "invalid port",
            Self::Path => "invalid path",
        })
    }
}

impl std::error::Error for OnionUrlError {}

/// A v3 onion address: the service's 32-byte ed25519 public key.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct OnionV3Addr([u8; 32]);

impl OnionV3Addr {
    /// Every 32-byte key has a well-formed address, so this cannot produce a
    /// non-onion address. Whether a service exists there is another matter.
    pub const fn from_public_key(key: [u8; 32]) -> Self {
        Self(key)
    }

    pub fn public_key(&self) -> &[u8; 32] {
        &self.0
    }

    // Tor rend-spec-v3: checksum = SHA3-256(".onion checksum" | pubkey | version)[..2]
    fn checksum(key: &[u8; 32]) -> [u8; 2] {
        let hash = Sha3_256::new()
            .chain_update(b".onion checksum")
            .chain_update(key)
            .chain_update([VERSION])
            .finalize();
        [hash[0], hash[1]]
    }
}

/// Parses the 56-character label, with or without the `.onion` suffix, any case.
impl FromStr for OnionV3Addr {
    type Err = OnionUrlError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let label = match s.len().checked_sub(6) {
            Some(n) if s.is_char_boundary(n) && s[n..].eq_ignore_ascii_case(".onion") => &s[..n],
            _ => s,
        };
        if label.len() != ADDR_LEN {
            return Err(OnionUrlError::Host);
        }
        // 56 chars * 5 bits = 280 bits = 35 bytes: key(32) | checksum(2) | version(1)
        let mut raw = [0u8; 35];
        let (mut acc, mut bits, mut out) = (0u32, 0, 0);
        for c in label.bytes() {
            let v = B32
                .iter()
                .position(|&b| b == c.to_ascii_lowercase())
                .ok_or(OnionUrlError::Host)?;
            acc = (acc << 5) | v as u32;
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                raw[out] = (acc >> bits) as u8;
                out += 1;
            }
        }
        if raw[34] != VERSION {
            return Err(OnionUrlError::Version);
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&raw[..32]);
        if raw[32..34] != Self::checksum(&key) {
            return Err(OnionUrlError::Checksum);
        }
        Ok(Self(key))
    }
}

/// Lowercase `<56 chars>.onion`.
impl fmt::Display for OnionV3Addr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut raw = [0u8; 35];
        raw[..32].copy_from_slice(&self.0);
        raw[32..34].copy_from_slice(&Self::checksum(&self.0));
        raw[34] = VERSION;
        let mut s = String::with_capacity(ADDR_LEN + 6);
        for chunk in raw.chunks(5) {
            let n = chunk.iter().fold(0u64, |n, &b| (n << 8) | u64::from(b));
            for i in (0..8).rev() {
                s.push(B32[((n >> (i * 5)) & 31) as usize] as char);
            }
        }
        s.push_str(".onion");
        f.write_str(&s)
    }
}

impl fmt::Debug for OnionV3Addr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OnionV3Addr({self})")
    }
}

/// A relay URL. Displays in normalised form: lowercase host, port omitted when 80,
/// no trailing bare `/`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OnionUrl {
    addr: OnionV3Addr,
    port: u16,
    path: String,
}

impl OnionUrl {
    pub fn addr(&self) -> &OnionV3Addr {
        &self.addr
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Empty, or starts with `/`.
    pub fn path(&self) -> &str {
        &self.path
    }
}

fn parse_authority(authority: &str) -> Result<(OnionV3Addr, u16), OnionUrlError> {
    if authority.contains('@') {
        return Err(OnionUrlError::Credentials);
    }
    let (host, port) = match authority.split_once(':') {
        None => (authority, 80),
        Some((host, port)) => {
            // u16::from_str alone would accept "+80"
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return Err(OnionUrlError::Port);
            }
            match port.parse() {
                Ok(0) | Err(_) => return Err(OnionUrlError::Port),
                Ok(p) => (host, p),
            }
        }
    };
    // Require the suffix here: a bare 56-char label is not a URL host.
    if host.len() != ADDR_LEN + 6 {
        return Err(OnionUrlError::Host);
    }
    let addr = host.parse()?;
    Ok((addr, port))
}

impl FromStr for OnionUrl {
    type Err = OnionUrlError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let rest = match s.get(..5) {
            Some(scheme) if scheme.eq_ignore_ascii_case("ws://") => &s[5..],
            _ => return Err(OnionUrlError::Scheme),
        };
        let (authority, path) = match rest.find('/') {
            Some(i) => rest.split_at(i),
            None => (rest, ""),
        };
        let (addr, port) = parse_authority(authority)?;
        if !path
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'?' && b != b'#')
        {
            return Err(OnionUrlError::Path);
        }
        let path = if path == "/" { "" } else { path };
        Ok(Self {
            addr,
            port,
            path: path.to_owned(),
        })
    }
}

impl fmt::Display for OnionUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ws://{}", self.addr)?;
        if self.port != 80 {
            write!(f, ":{}", self.port)?;
        }
        f.write_str(&self.path)
    }
}

/// Canonical onion HTTP server root for Blossom blob servers (`docs/MEDIA_DESIGN.md` §3.2):
/// `http://<56 base32 chars>.onion[:port]` (accepts an optional trailing `/`).
/// `https://`, clearnet hosts, credentials, queries, fragments, and non-root paths are rejected.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OnionHttpBase {
    addr: OnionV3Addr,
    port: u16,
}

impl OnionHttpBase {
    /// Construct directly from a validated [`OnionV3Addr`] and port (port 0 rejected).
    pub fn from_parts(addr: OnionV3Addr, port: u16) -> Result<Self, OnionUrlError> {
        if port == 0 {
            return Err(OnionUrlError::Port);
        }
        Ok(Self { addr, port })
    }

    pub fn addr(&self) -> &OnionV3Addr {
        &self.addr
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Host header value (`<onion>` or `<onion>:<port>` when `port != 80`).
    pub fn host_header(&self) -> String {
        if self.port == 80 {
            self.addr.to_string()
        } else {
            format!("{}:{}", self.addr, self.port)
        }
    }

    /// WHATWG-canonical URL string with trailing `/` (`http://<onion>/` or
    /// `http://<onion>:<port>/`), as required by MDK `EncryptedMediaPolicyV2` (`0x800b`).
    pub fn to_whatwg_string(&self) -> String {
        format!("{self}/")
    }

    /// Construct a validated [`OnionBlobUrl`] at `/<sha256>[.<ext>]`.
    pub fn blob_url(
        &self,
        sha256_hex: &str,
        ext: Option<&str>,
    ) -> Result<OnionBlobUrl, OnionUrlError> {
        if !crate::media::is_sha256_hex(sha256_hex) {
            return Err(OnionUrlError::Path);
        }
        let path = match ext {
            None | Some("") => format!("/{sha256_hex}"),
            Some(e) => {
                let e = e.strip_prefix('.').unwrap_or(e);
                if e.is_empty()
                    || e.len() > 10
                    || !e
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                {
                    return Err(OnionUrlError::Path);
                }
                format!("/{sha256_hex}.{e}")
            }
        };
        Ok(OnionBlobUrl {
            addr: self.addr,
            port: self.port,
            path,
        })
    }
}

impl FromStr for OnionHttpBase {
    type Err = OnionUrlError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let rest = match s.get(..7) {
            Some(scheme) if scheme.eq_ignore_ascii_case("http://") => &s[7..],
            _ => return Err(OnionUrlError::Scheme),
        };
        let (authority, path) = match rest.find('/') {
            Some(i) => rest.split_at(i),
            None => (rest, ""),
        };
        let (addr, port) = parse_authority(authority)?;
        if !path.is_empty() && path != "/" {
            return Err(OnionUrlError::Path);
        }
        Ok(Self { addr, port })
    }
}

impl fmt::Display for OnionHttpBase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "http://{}", self.addr)?;
        if self.port != 80 {
            write!(f, ":{}", self.port)?;
        }
        Ok(())
    }
}

const MAX_BLOB_PATH_LEN: usize = 256;

/// Validated onion HTTP blob URL (`http://<56 base32 chars>.onion[:port]/<path>`).
///
/// Rejects `https://`, clearnet hosts, credentials, queries, fragments, backslashes,
/// `.` / `..` traversal segments, and paths longer than 256 bytes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OnionBlobUrl {
    addr: OnionV3Addr,
    port: u16,
    path: String,
}

impl OnionBlobUrl {
    pub fn addr(&self) -> &OnionV3Addr {
        &self.addr
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Always starts with `/` and has length `2..=256`.
    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn base(&self) -> OnionHttpBase {
        OnionHttpBase {
            addr: self.addr,
            port: self.port,
        }
    }

    /// Extract the last 64-character lowercase hex SHA-256 segment from the path (BUD-03).
    /// On the final segment, permits no extension or an optional lowercase ASCII alphanumeric
    /// extension `\.[a-z0-9]{1,10}` (including `.jpg`, `.jpeg`, `.png`, `.webp`, `.bin`).
    pub fn extracted_sha256(&self) -> Option<&str> {
        let mut segments = self.path.split('/').filter(|s| !s.is_empty()).rev();
        if let Some(last) = segments.next() {
            let stem = match last.split_once('.') {
                None => last,
                Some((stem, ext))
                    if !ext.is_empty()
                        && ext.len() <= 10
                        && ext
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) =>
                {
                    stem
                }
                Some(_) => return None,
            };
            if crate::media::is_sha256_hex(stem) {
                return Some(stem);
            }
        }
        segments.find(|seg| crate::media::is_sha256_hex(seg))
    }
}

impl FromStr for OnionBlobUrl {
    type Err = OnionUrlError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let rest = match s.get(..7) {
            Some(scheme) if scheme.eq_ignore_ascii_case("http://") => &s[7..],
            _ => return Err(OnionUrlError::Scheme),
        };
        let (authority, path) = match rest.find('/') {
            Some(i) => rest.split_at(i),
            None => return Err(OnionUrlError::Path),
        };
        let (addr, port) = parse_authority(authority)?;
        if path.len() < 2
            || path.len() > MAX_BLOB_PATH_LEN
            || !path
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'?' && b != b'#' && b != b'\\')
            || path.split('/').any(|seg| seg == "." || seg == "..")
        {
            return Err(OnionUrlError::Path);
        }
        Ok(Self {
            addr,
            port,
            path: path.to_owned(),
        })
    }
}

impl fmt::Display for OnionBlobUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "http://{}", self.addr)?;
        if self.port != 80 {
            write!(f, ":{}", self.port)?;
        }
        f.write_str(&self.path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use OnionUrlError as E;

    // Two long-published real services, so the checksum is tested against Tor's, not ours.
    const DDG: &str = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad";
    const TORPROJECT: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid";

    fn url(s: &str) -> Result<OnionUrl, E> {
        s.parse()
    }

    #[test]
    fn accepts_real_addresses_and_round_trips() {
        for a in [DDG, TORPROJECT] {
            let addr: OnionV3Addr = a.parse().unwrap();
            assert_eq!(addr.to_string(), format!("{a}.onion"));
            assert_eq!(
                url(&format!("ws://{a}.onion")).unwrap().to_string(),
                format!("ws://{a}.onion")
            );
        }
    }

    #[test]
    fn normalises() {
        let upper = format!("WS://{}.ONION:80/", DDG.to_uppercase());
        let u = url(&upper).unwrap();
        assert_eq!(u.to_string(), format!("ws://{DDG}.onion"));
        assert_eq!(u, url(&format!("ws://{DDG}.onion")).unwrap());

        let u = url(&format!("ws://{DDG}.onion:8080/relay/v1")).unwrap();
        assert_eq!((u.port(), u.path()), (8080, "/relay/v1"));
        assert_eq!(u.to_string(), format!("ws://{DDG}.onion:8080/relay/v1"));
    }

    #[test]
    fn rejects_bad_checksum_version_and_length() {
        // Flip one bit of the public key: first char d(3) -> c(2).
        assert_eq!(url(&format!("ws://c{}.onion", &DDG[1..])), Err(E::Checksum));
        // Last char carries the low version bits: d(3) -> e(4).
        assert_eq!(url(&format!("ws://{}e.onion", &DDG[..55])), Err(E::Version));
        assert_eq!(url(&format!("ws://{}.onion", &DDG[..55])), Err(E::Host));
        assert_eq!(url(&format!("ws://{DDG}a.onion")), Err(E::Host));
        // v2 address (16 chars)
        assert_eq!(url("ws://3g2upl4pq6kufc4m.onion"), Err(E::Host));
        // '1' is not in the base32 alphabet
        assert_eq!(url(&format!("ws://1{}.onion", &DDG[1..])), Err(E::Host));
    }

    #[test]
    fn rejects_everything_that_is_not_a_plain_onion_ws_url() {
        let o = format!("{DDG}.onion");
        for (input, want) in [
            (format!("wss://{o}"), E::Scheme),
            (format!("http://{o}"), E::Scheme),
            (o.clone(), E::Scheme),
            (String::new(), E::Scheme),
            ("ws://127.0.0.1".into(), E::Host),
            ("ws://127.0.0.1:7777".into(), E::Host),
            ("ws://[::1]".into(), E::Port), // rejected at the first colon
            ("ws://relay.example.com".into(), E::Host),
            ("ws://example.onion".into(), E::Host),
            (format!("ws://{DDG}"), E::Host),
            (format!("ws://{DDG}.onion.example.com"), E::Host),
            (format!("ws://www.{o}"), E::Host),
            (format!("ws://{o}."), E::Host),
            (format!("ws://user:pw@{o}"), E::Credentials),
            (format!("ws://user@{o}"), E::Credentials),
            (format!("ws://{o}@evil.example.com"), E::Credentials),
            (format!("ws://{o}:0"), E::Port),
            (format!("ws://{o}:"), E::Port),
            (format!("ws://{o}:+80"), E::Port),
            (format!("ws://{o}:65536"), E::Port),
            (format!("ws://{o}/a?b=c"), E::Path),
            (format!("ws://{o}/a#b"), E::Path),
            (format!("ws://{o}/a b"), E::Path),
            (format!("ws://{o}/é"), E::Path),
            (format!("ws://é{}.onion", &DDG[2..]), E::Host),
        ] {
            assert_eq!(url(&input), Err(want), "{input}");
        }
    }

    #[test]
    fn onion_http_base_parses_normalizes_and_rejects_bad_inputs() {
        let o = format!("{DDG}.onion");
        let b: OnionHttpBase = format!("HTTP://{}.ONION:80/", DDG.to_uppercase())
            .parse()
            .unwrap();
        assert_eq!(b.to_string(), format!("http://{o}"));
        assert_eq!(b.to_whatwg_string(), format!("http://{o}/"));
        assert_eq!(b.host_header(), o);

        let b2: OnionHttpBase = format!("http://{o}:8080").parse().unwrap();
        assert_eq!(b2.to_string(), format!("http://{o}:8080"));
        assert_eq!(b2.to_whatwg_string(), format!("http://{o}:8080/"));
        assert_eq!(b2.host_header(), format!("{o}:8080"));

        for (bad, want) in [
            (format!("https://{o}"), E::Scheme),
            (format!("ws://{o}"), E::Scheme),
            ("http://example.com".into(), E::Host),
            ("http://127.0.0.1:8080".into(), E::Host),
            (format!("http://user:pw@{o}"), E::Credentials),
            (format!("http://{o}/upload"), E::Path),
            (format!("http://{o}/?a=1"), E::Path),
            (format!("http://{o}/#x"), E::Path),
            (format!("http://{o}:0"), E::Port),
        ] {
            assert_eq!(bad.parse::<OnionHttpBase>(), Err(want), "{bad}");
        }
    }

    #[test]
    fn onion_blob_url_parses_extracts_sha256_and_rejects_traversal() {
        let o = format!("{DDG}.onion");
        let h = "b1674191a88ec5cdd733e4240a81803105dc412d6c6708d53ab94fc248f4f553";
        for path in [
            format!("/{h}"),
            format!("/{h}.jpg"),
            format!("/{h}.png"),
            format!("/{h}.webp"),
            format!("/{h}.bin"),
            format!("/blobs/{h}.bin"),
        ] {
            let u: OnionBlobUrl = format!("http://{o}{path}").parse().unwrap();
            assert_eq!(u.extracted_sha256(), Some(h), "{path}");
            assert_eq!(u.base().to_string(), format!("http://{o}"));
        }

        // Uppercase hash or bad extension returns None.
        let upper: OnionBlobUrl = format!("http://{o}/{}.jpg", h.to_uppercase())
            .parse()
            .unwrap();
        assert_eq!(upper.extracted_sha256(), None);
        let bad_ext: OnionBlobUrl = format!("http://{o}/{h}.JPG").parse().unwrap();
        assert_eq!(bad_ext.extracted_sha256(), None);

        // `OnionHttpBase::blob_url` builds validated URLs.
        let base: OnionHttpBase = format!("http://{o}").parse().unwrap();
        assert_eq!(
            base.blob_url(h, Some("bin")).unwrap().to_string(),
            format!("http://{o}/{h}.bin")
        );
        assert_eq!(
            base.blob_url(h, None).unwrap().to_string(),
            format!("http://{o}/{h}")
        );
        assert!(base.blob_url("not-a-hash", None).is_err());

        for (bad, want) in [
            (format!("https://{o}/{h}.jpg"), E::Scheme),
            (format!("http://{o}"), E::Path),
            (format!("http://{o}/"), E::Path),
            (format!("http://{o}/../{h}"), E::Path),
            (format!("http://{o}/./{h}"), E::Path),
            (format!("http://{o}/{h}?x=1"), E::Path),
            (format!("http://{o}/{h}#frag"), E::Path),
            (format!("http://{o}/\\{h}"), E::Path),
            (format!("http://{o}/{}", "a".repeat(260)), E::Path),
        ] {
            assert_eq!(bad.parse::<OnionBlobUrl>(), Err(want), "{bad}");
        }
    }
}
