//! On-demand reads (guide 10.5 "On demand"): opening a thread or browsing a relay. Each relay
//! gets a Oneshot connection with a fresh isolation key, retired afterwards, so what a user
//! looks at is not tied to any of their identities' connections.

use std::sync::Arc;
use std::time::Duration;

use futures_util::future::join_all;
use nostr::event::Event;
use nostr::filter::{Filter, MatchEventOptions};
use ungov_transport::Transport;

use crate::store::RelayRow;
use crate::sync::conn::RelayConn;
use crate::sync::engine::{SharedStore, ingest_all};
use crate::sync::isolation::Isolation;

/// Longest an on-demand read may take on one relay; relays are read in parallel.
pub const FETCH_WAIT: Duration = Duration::from_secs(45);

/// Fetch `filters` from every relay in `relays` at once and ingest what arrives. Returns how
/// many relays answered; relays that fail or are too slow are skipped.
pub async fn oneshot(
    store: &SharedStore,
    transport: &Arc<dyn Transport>,
    relays: &[RelayRow],
    filters: &[Filter],
) -> usize {
    let one = async |relay: &RelayRow| -> usize {
        let Ok(key) = Isolation::oneshot() else {
            return 0;
        };
        let read = async {
            let mut conn = RelayConn::open(transport.as_ref(), &relay.url, &key)
                .await
                .ok()?;
            let got = conn.fetch(filters).await;
            conn.close().await;
            got.ok()
        };
        // Timed out per relay, so the key is always retired.
        let got = tokio::time::timeout(FETCH_WAIT, read).await.ok().flatten();
        transport.retire(&key).await;
        got.map_or(0, |raws| {
            ingest_all(store, relay, asked(filters, raws));
            1
        })
    };
    join_all(relays.iter().map(one)).await.into_iter().sum()
}

/// What a relay sent, minus anything no filter asked for and anything past a filter's `limit`
/// (the newest are kept): a relay picked from a hint must not be able to fill the store.
/// Public only for the fuzz targets in `fuzz/`.
#[doc(hidden)]
pub fn asked(filters: &[Filter], raws: Vec<String>) -> Vec<String> {
    let mut per: Vec<Vec<(u64, String)>> = vec![Vec::new(); filters.len()];
    for raw in raws {
        let Ok(e) = Event::from_json(&raw) else {
            continue;
        };
        let matching = |f: &Filter| f.match_event(&e, MatchEventOptions::new());
        if let Some(i) = filters.iter().position(matching) {
            per[i].push((e.created_at.as_secs(), raw));
        }
    }
    per.into_iter()
        .zip(filters)
        .flat_map(|(mut got, f)| {
            if let Some(n) = f.limit {
                got.sort_by_key(|a| std::cmp::Reverse(a.0));
                got.truncate(n);
            }
            got.into_iter().map(|(_, raw)| raw)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use nostr::event::{EventBuilder, FinalizeEvent, Kind};
    use nostr::key::Keys;

    use super::*;

    #[test]
    fn only_requested_events_are_kept() {
        let (b, other) = (Keys::generate(), Keys::generate());
        let want = [Filter::new().author(b.public_key()).kind(Kind::InboxRelays)];
        let ev = |k: &Keys, kind| EventBuilder::new(kind, "").finalize(k).unwrap().as_json();
        let one = |raw: String| asked(&want, vec![raw]).len() == 1;
        assert!(one(ev(&b, Kind::InboxRelays)));
        assert!(!one(ev(&other, Kind::InboxRelays)));
        assert!(!one(ev(&b, Kind::TextNote)));
        assert!(!one("not json".into()));
    }

    #[test]
    fn a_filter_limit_holds_whatever_the_relay_sends() {
        let b = Keys::generate();
        let want = [
            Filter::new()
                .author(b.public_key())
                .kind(Kind::Metadata)
                .limit(1),
            Filter::new()
                .author(b.public_key())
                .kind(Kind::TextNote)
                .limit(2),
        ];
        let at = |kind, t: u64| {
            EventBuilder::new(kind, format!("{t}"))
                .custom_created_at(nostr::types::Timestamp::from_secs(t))
                .finalize(&b)
                .unwrap()
                .as_json()
        };
        let sent: Vec<String> = (1..=5)
            .map(|t| at(Kind::TextNote, t))
            .chain((1..=3).map(|t| at(Kind::Metadata, t)))
            .collect();
        let kept: Vec<Event> = asked(&want, sent)
            .iter()
            .map(|r| Event::from_json(r).unwrap())
            .collect();
        let of = |k: Kind| -> Vec<u64> {
            kept.iter()
                .filter(|e| e.kind == k)
                .map(|e| e.created_at.as_secs())
                .collect()
        };
        assert_eq!(of(Kind::Metadata), [3], "the newest profile");
        assert_eq!(of(Kind::TextNote), [5, 4], "the two newest notes");
    }
}
