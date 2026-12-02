//! Blob server settings (`docs/MEDIA_DESIGN.md` §4.4).

use std::path::PathBuf;

use nostr::key::PublicKey;
use serde::{Deserialize, Serialize};
use ungov_proto::OnionV3Addr;
use ungov_proto::media::MAX_BLOB_BYTES;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub listen: Listen,
    pub storage: Storage,
    pub server: Server,
    pub limits: Limits,
    pub pow: Pow,
    pub rate: Rate,
    pub retention: Retention,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Listen {
    pub unix_socket: PathBuf,
    pub admin_socket: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Storage {
    /// Directory containing `blob.db`, `blobs/`, and `tmp/`.
    pub dir: PathBuf,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Server {
    /// This server's v3 onion address (`<56 chars>.onion`), used for BUD-11 `server`
    /// tag checks and Blob Descriptor `url` fields.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub onion: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub max_blob_bytes: usize,
    pub max_total_bytes: u64,
    pub max_connections: usize,
    pub header_timeout_secs: u64,
    pub transfer_timeout_secs: u64,
    pub max_auth_header_bytes: usize,
    pub max_auth_tags: usize,
    pub require_upload_auth: bool,
    pub require_get_auth: bool,
    pub allowed_mime_types: Vec<String>,
    pub allowed_upload_pubkeys: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Pow {
    pub upload_min_bits: u8,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Rate {
    pub uploads_per_key_per_hour: u32,
    pub upload_bytes_per_conn_per_min: u64,
    pub upload_bytes_per_server_per_hour: u64,
    pub download_bytes_per_conn_per_min: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Retention {
    /// 0 = keep until quota or delete.
    pub days: u64,
}

impl Default for Listen {
    fn default() -> Self {
        Self {
            unix_socket: PathBuf::from("/run/ungov-blob/blob.sock"),
            admin_socket: PathBuf::from("/run/ungov-blob-admin/admin.sock"),
        }
    }
}

impl Default for Storage {
    fn default() -> Self {
        Self {
            dir: PathBuf::from("/var/lib/ungov-blob"),
        }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_blob_bytes: MAX_BLOB_BYTES,
            max_total_bytes: 10 * 1024 * 1024 * 1024,
            max_connections: 128,
            header_timeout_secs: 15,
            transfer_timeout_secs: 120,
            max_auth_header_bytes: 8192,
            max_auth_tags: 16,
            require_upload_auth: true,
            require_get_auth: false,
            allowed_mime_types: vec![
                "image/jpeg".into(),
                "image/png".into(),
                "image/webp".into(),
                "application/octet-stream".into(),
            ],
            allowed_upload_pubkeys: Vec::new(),
        }
    }
}

impl Default for Pow {
    fn default() -> Self {
        Self {
            upload_min_bits: 16,
        }
    }
}

impl Default for Rate {
    fn default() -> Self {
        Self {
            uploads_per_key_per_hour: 60,
            upload_bytes_per_conn_per_min: 16 * 1024 * 1024,
            upload_bytes_per_server_per_hour: 1024 * 1024 * 1024,
            download_bytes_per_conn_per_min: 32 * 1024 * 1024,
        }
    }
}

impl Default for Retention {
    fn default() -> Self {
        Self { days: 90 }
    }
}

impl Server {
    /// Parsed v3 onion address when `server.onion` is valid.
    pub fn onion_addr(&self) -> Option<OnionV3Addr> {
        let raw = self.onion.as_deref()?;
        // Require the `.onion` suffix explicitly.
        if !raw
            .len()
            .checked_sub(6)
            .is_some_and(|n| raw.is_char_boundary(n) && raw[n..].eq_ignore_ascii_case(".onion"))
        {
            return None;
        }
        raw.parse().ok()
    }
}

impl Config {
    /// Validate invariants on loaded or runtime-modified config.
    pub fn validate(&self) -> Result<(), String> {
        if self.pow.upload_min_bits > 24 {
            return Err("pow.upload_min_bits must be 0..=24".into());
        }
        if self.limits.max_blob_bytes == 0 || self.limits.max_blob_bytes > 64 * 1024 * 1024 {
            return Err("limits.max_blob_bytes must be 1..=67108864".into());
        }
        if self.limits.max_connections == 0 {
            return Err("limits.max_connections must be >= 1".into());
        }
        if self.limits.max_auth_header_bytes < 512 || self.limits.max_auth_header_bytes > 12_288 {
            return Err("limits.max_auth_header_bytes must be 512..=12288".into());
        }
        for mime in &self.limits.allowed_mime_types {
            let canon = ungov_proto::media::canonicalize_marmot_media_type(mime)
                .map_err(|_| format!("invalid MIME type in limits.allowed_mime_types: {mime:?}"))?;
            if canon != mime.to_ascii_lowercase() {
                return Err(format!(
                    "non-canonical MIME type in limits.allowed_mime_types: {mime:?}"
                ));
            }
        }
        for pk in &self.limits.allowed_upload_pubkeys {
            PublicKey::parse(pk)
                .map_err(|_| format!("invalid pubkey in limits.allowed_upload_pubkeys: {pk}"))?;
        }
        if self.server.onion.is_some() && self.server.onion_addr().is_none() {
            return Err("server.onion must be a valid v3 .onion address".into());
        }
        Ok(())
    }

    pub fn mime_allowed(&self, mime: &str) -> bool {
        let base = mime.split(';').next().unwrap_or("").trim();
        self.limits
            .allowed_mime_types
            .iter()
            .any(|m| m.eq_ignore_ascii_case(base))
    }

    pub fn uploader_allowed(&self, pubkey: &PublicKey) -> bool {
        if self.limits.allowed_upload_pubkeys.is_empty() {
            return true;
        }
        self.limits
            .allowed_upload_pubkeys
            .iter()
            .filter_map(|s| PublicKey::parse(s).ok())
            .any(|allowed| allowed == *pubkey)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_file_matches_defaults() {
        let raw = include_str!("../blob.example.toml");
        let parsed: Config = toml::from_str(raw).expect("valid example toml");
        assert_eq!(parsed, Config::default());
        parsed.validate().unwrap();
    }

    #[test]
    fn rejects_invalid_pow_and_onion() {
        let mut cfg = Config::default();
        cfg.pow.upload_min_bits = 25;
        assert!(cfg.validate().is_err());

        let mut cfg = Config::default();
        cfg.server.onion = Some("example.com".into());
        assert!(cfg.validate().is_err());

        cfg.server.onion =
            Some("duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion".into());
        assert!(cfg.validate().is_ok());

        cfg.limits.allowed_mime_types = vec!["image/png\r\nX-Bad: 1".into()];
        assert!(cfg.validate().is_err());

        let mut cfg = Config::default();
        cfg.limits.max_auth_header_bytes = 20_000;
        assert!(cfg.validate().is_err());
    }
}
