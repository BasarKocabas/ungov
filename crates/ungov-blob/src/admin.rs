//! Operator protocol for `blobctl` (`docs/MEDIA_DESIGN.md` §4.4): one JSON request per line,
//! JSON replies, served on a separate 0600 Unix socket.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use nostr::key::PublicKey;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use ungov_proto::media::is_sha256_hex;

use crate::config::Config;
use crate::server::BlobServer;

/// Hard line cap for local admin JSON requests (INV-5).
const MAX_ADMIN_LINE: usize = 64 * 1024;

/// Serve admin requests until the peer closes the stream.
pub async fn serve<S>(server: Arc<BlobServer>, stream: S) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (r, mut w) = tokio::io::split(stream);
    let mut reader = BufReader::new(r);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = (&mut reader)
            .take(MAX_ADMIN_LINE as u64 + 1)
            .read_until(b'\n', &mut buf)
            .await?;
        if n == 0 {
            break;
        }
        if buf.len() > MAX_ADMIN_LINE {
            write_line(&mut w, &json!({"error": "request line too long"})).await?;
            break;
        }
        let Ok(line) = std::str::from_utf8(&buf) else {
            write_line(&mut w, &json!({"error": "not valid UTF-8"})).await?;
            continue;
        };
        if line.trim().is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(e) => {
                write_line(&mut w, &json!({"error": format!("bad request: {e}")})).await?;
                continue;
            }
        };
        let reply = handle(&server, &req)
            .await
            .unwrap_or_else(|e| json!({"error": e}));
        write_line(&mut w, &reply).await?;
    }
    Ok(())
}

async fn write_line<W: AsyncWrite + Unpin>(w: &mut W, v: &Value) -> std::io::Result<()> {
    w.write_all(format!("{v}\n").as_bytes()).await
}

fn arg<'a>(req: &'a Value, name: &str) -> Result<&'a str, String> {
    req[name]
        .as_str()
        .ok_or_else(|| format!("missing string field `{name}`"))
}

async fn handle(server: &Arc<BlobServer>, req: &Value) -> Result<Value, String> {
    let err = |e: crate::store::StoreError| e.to_string();
    match req["cmd"].as_str().unwrap_or_default() {
        "stats" => {
            let st = server.store().stats().await.map_err(err)?;
            let cfg = server.config();
            let s = &server.stats;
            Ok(json!({
                "blobs_total": st.blobs_total,
                "stored_bytes": st.stored_bytes,
                "inflight_bytes": server.quota().inflight_bytes(),
                "quota_bytes": cfg.limits.max_total_bytes,
                "connections": s.connections.load(Ordering::Relaxed),
                "uploads_ok": s.uploads_ok.load(Ordering::Relaxed),
                "uploads_rejected": s.uploads_rejected.load(Ordering::Relaxed),
                "downloads_ok": s.downloads_ok.load(Ordering::Relaxed),
                "deletes_ok": s.deletes_ok.load(Ordering::Relaxed),
                "banned_keys": st.banned_keys,
                "banned_hashes": st.banned_hashes,
            }))
        }
        "ban-key" => {
            let pk = PublicKey::parse(arg(req, "pubkey")?).map_err(|e| e.to_string())?;
            let reason = req["reason"].as_str().unwrap_or_default().to_string();
            let deleted = server.store().ban_key(pk, reason).await.map_err(err)?;
            Ok(json!({"ok": true, "deleted_blobs": deleted}))
        }
        "unban-key" => {
            let pk = PublicKey::parse(arg(req, "pubkey")?).map_err(|e| e.to_string())?;
            Ok(json!({"ok": server.store().unban_key(pk).await.map_err(err)?}))
        }
        "ban-hash" => {
            let sha = arg(req, "sha256")?;
            if !is_sha256_hex(sha) {
                return Err("sha256 must be 64 lowercase hex characters".into());
            }
            let reason = req["reason"].as_str().unwrap_or_default().to_string();
            let deleted = server
                .store()
                .ban_hash(sha.to_owned(), reason)
                .await
                .map_err(err)?;
            Ok(json!({"ok": true, "deleted_existing": deleted}))
        }
        "unban-hash" => {
            let sha = arg(req, "sha256")?;
            if !is_sha256_hex(sha) {
                return Err("sha256 must be 64 lowercase hex characters".into());
            }
            Ok(json!({"ok": server.store().unban_hash(sha.to_owned()).await.map_err(err)?}))
        }
        "delete-blob" => {
            let sha = arg(req, "sha256")?;
            if !is_sha256_hex(sha) {
                return Err("sha256 must be 64 lowercase hex characters".into());
            }
            Ok(json!({"ok": server.store().admin_delete_blob(sha.to_owned()).await.map_err(err)?}))
        }
        "set" => {
            let cfg = set(&server.config(), arg(req, "key")?, req["value"].clone())?;
            server.set_config(cfg);
            Ok(json!({"ok": true}))
        }
        other => Err(format!("unknown command `{other}`")),
    }
}

/// Return `cfg` with dotted `key` set to `value`, passing full [`Config::validate`].
pub fn set(cfg: &Config, key: &str, value: Value) -> Result<Config, String> {
    if key.starts_with("listen.")
        || key.starts_with("storage.")
        || key.starts_with("server.")
        || key == "limits.max_connections"
    {
        return Err(format!("`{key}` can only be changed in the config file"));
    }
    let mut root = serde_json::to_value(cfg).map_err(|e| e.to_string())?;
    let mut slot = &mut root;
    for part in key.split('.') {
        let obj = slot
            .as_object_mut()
            .ok_or_else(|| format!("`{key}`: not a section"))?;
        slot = obj
            .get_mut(part)
            .ok_or_else(|| format!("`{key}`: unknown key `{part}`"))?;
    }
    *slot = value;
    let next: Config = serde_json::from_value(root).map_err(|e| format!("`{key}`: {e}"))?;
    next.validate()?;
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_validates_and_rejects_immutable_or_invalid_values() {
        let cfg = Config::default();
        let c = set(&cfg, "pow.upload_min_bits", json!(20)).unwrap();
        assert_eq!(c.pow.upload_min_bits, 20);
        let c = set(&cfg, "retention.days", json!(30)).unwrap();
        assert_eq!(c.retention.days, 30);
        let c = set(&cfg, "limits.max_blob_bytes", json!(4_194_304)).unwrap();
        assert_eq!(c.limits.max_blob_bytes, 4_194_304);

        assert!(set(&cfg, "pow.upload_min_bits", json!(25)).is_err());
        assert!(set(&cfg, "limits.max_blob_bytez", json!(100)).is_err());
        assert!(set(&cfg, "storage.dir", json!("/tmp/x")).is_err());
        assert!(set(&cfg, "listen.unix_socket", json!("/tmp/s")).is_err());
        assert!(set(&cfg, "server.onion", json!("x")).is_err());
        assert!(set(&cfg, "limits.max_connections", json!(64)).is_err());
    }
}
