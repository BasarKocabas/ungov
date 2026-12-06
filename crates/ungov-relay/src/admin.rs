//! Operator protocol for `relayctl` (guide 9.8): one JSON request per line, JSON replies.
//! Served on a separate 0600 Unix socket; everything here affects this relay only.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use nostr::event::{Event, EventId};
use nostr::key::PublicKey;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

use crate::config::Config;
use crate::relay::Relay;
use crate::store::{self, Inserted};

/// Longest request line (without its newline) under the default limits: an `import` of the
/// largest event (2 MiB content, which JSON may escape to twice that) with room to spare.
/// Longer lines close the connection (INV-5).
pub const MAX_ADMIN_LINE: usize = 6 * 1024 * 1024;

/// Longest request line under `cfg`: [`MAX_ADMIN_LINE`], or more if an operator raised an event
/// limit past it, so that `relayctl import` can always bring back what `export` wrote.
pub fn line_cap(cfg: &Config) -> usize {
    let largest = cfg
        .limits
        .kind
        .values()
        .filter_map(|k| k.max_event_bytes)
        .chain([cfg.limits.max_message_bytes, cfg.limits.max_event_bytes])
        .max()
        .unwrap_or(0);
    MAX_ADMIN_LINE.max(largest.saturating_add(64 * 1024))
}

/// Serve admin requests until the peer closes the stream.
pub async fn serve<S>(relay: Arc<Relay>, stream: S) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (r, mut w) = tokio::io::split(stream);
    let mut reader = BufReader::new(r);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let cap = line_cap(&relay.config());
        // The cap counts the line's content. Reading one byte past it is enough: those bytes
        // end in the newline (content exactly at the cap) or the line is too long.
        let n = (&mut reader)
            .take(cap as u64 + 1)
            .read_until(b'\n', &mut buf)
            .await?;
        if n == 0 {
            break;
        }
        if buf.last() == Some(&b'\n') {
            buf.pop();
        }
        if buf.len() > cap {
            write_line(&mut w, &json!({"error": "request line too long"})).await?;
            break;
        }
        let Ok(line) = std::str::from_utf8(&buf) else {
            write_line(&mut w, &json!({"error": "not valid UTF-8"})).await?;
            break;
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
        if req["cmd"] == "export" {
            export(&relay, &mut w).await?;
        } else {
            let reply = handle(&relay, &req)
                .await
                .unwrap_or_else(|e| json!({"error": e}));
            write_line(&mut w, &reply).await?;
        }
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

async fn handle(relay: &Arc<Relay>, req: &Value) -> Result<Value, String> {
    let err = |e: crate::relay::RelayError| e.to_string();
    match req["cmd"].as_str().unwrap_or_default() {
        "stats" => {
            let events = relay.read(store::count).await.map_err(err)?;
            let path = relay.config().storage.path.clone();
            let size = |p: std::path::PathBuf| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
            let db_bytes = size(path.clone()) + size(path.with_extension("db-wal"));
            let s = &relay.stats;
            Ok(json!({
                "events_stored_total": events,
                "db_bytes": db_bytes,
                "connections": s.connections.load(Ordering::Relaxed),
                "events_received": s.events_received.load(Ordering::Relaxed),
                "events_accepted": s.events_stored.load(Ordering::Relaxed),
                "events_rejected": s.events_rejected.load(Ordering::Relaxed),
                "reqs": s.reqs.load(Ordering::Relaxed),
                "negentropy_items": s.negentropy_items.load(Ordering::Relaxed),
                "live_subscriptions": relay.live.len(),
                "writer_queue": relay.writer_queue(),
                "pow_extra_bits": relay.pow_load.extra.load(Ordering::Relaxed),
                "pow_window_events": relay.pow_load.last_window.load(Ordering::Relaxed),
            }))
        }
        "ban-key" => {
            let pk = PublicKey::parse(arg(req, "pubkey")?).map_err(|e| e.to_string())?;
            let note = req["note"].as_str().unwrap_or_default().to_string();
            relay.ban_key(pk, note).await.map_err(err)?;
            Ok(json!({"ok": true}))
        }
        "unban-key" => {
            let pk = PublicKey::parse(arg(req, "pubkey")?).map_err(|e| e.to_string())?;
            Ok(json!({"ok": relay.unban_key(pk).await.map_err(err)?}))
        }
        "delete-event" => {
            let id = EventId::parse(arg(req, "id")?).map_err(|e| e.to_string())?;
            Ok(json!({"ok": relay.delete_event(id).await.map_err(err)?}))
        }
        "set" => {
            let cfg = set(&relay.config(), arg(req, "key")?, req["value"].clone())?;
            relay.set_config(cfg);
            Ok(json!({"ok": true}))
        }
        "import" => {
            let event: Event =
                serde_json::from_value(req["event"].clone()).map_err(|e| e.to_string())?;
            let r = relay.import(event).await?;
            Ok(json!({"ok": r == Inserted::Stored, "result": format!("{r:?}")}))
        }
        other => Err(format!("unknown command `{other}`")),
    }
}

/// Return `cfg` with the dotted `key` set to `value`. The result goes through the
/// same validation as the config file, so typos and wrong types are refused.
pub fn set(cfg: &Config, key: &str, value: Value) -> Result<Config, String> {
    if key.starts_with("listen.") || key.starts_with("storage.") {
        return Err(format!("`{key}` can only be changed in the config file"));
    }
    let mut root = serde_json::to_value(cfg).map_err(|e| e.to_string())?;
    let mut parts = key.split('.').peekable();
    let mut slot = &mut root;
    while let Some(part) = parts.next() {
        let obj = slot
            .as_object_mut()
            .ok_or_else(|| format!("`{key}`: not a section"))?;
        slot = if parts.peek().is_some() {
            // Creating a missing table allows new per-kind entries such as `pow.kind.1111`.
            obj.entry(part).or_insert_with(|| json!({}))
        } else {
            obj.entry(part).or_insert(Value::Null)
        };
    }
    *slot = value;
    serde_json::from_value(root).map_err(|e| format!("`{key}`: {e}"))
}

async fn export<W: AsyncWrite + Unpin>(relay: &Arc<Relay>, w: &mut W) -> std::io::Result<()> {
    let (tx, mut rx) = mpsc::channel::<String>(1024);
    let job = relay.read(move |c| store::export(c, |raw| drop(tx.blocking_send(raw.to_string()))));
    let pump = async {
        while let Some(raw) = rx.recv().await {
            w.write_all(raw.as_bytes()).await?;
            w.write_all(b"\n").await?;
        }
        Ok::<_, std::io::Error>(())
    };
    let (done, written) = tokio::join!(job, pump);
    written?;
    let end = match done {
        Ok(()) => json!({"done": true}),
        Err(e) => json!({"error": e.to_string()}),
    };
    write_line(w, &end).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_validates_and_creates_kind_entries() {
        let cfg = Config::default();
        let c = set(&cfg, "limits.max_limit", json!(50)).unwrap();
        assert_eq!(c.limits.max_limit, 50);
        let c = set(&cfg, "pow.kind.1111", json!(10)).unwrap();
        assert_eq!(c.min_pow(1111), 10);
        let c = set(&cfg, "policy.allowed_kinds", json!([1])).unwrap();
        assert_eq!(c.policy.allowed_kinds, vec![1]);
        assert!(set(&cfg, "limits.max_limt", json!(1)).is_err(), "typo");
        assert!(
            set(&cfg, "limits.max_limit", json!("lots")).is_err(),
            "wrong type"
        );
        assert!(set(&cfg, "storage.path", json!("/tmp/x")).is_err());
    }
}
