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

/// Fetch `filters` from every relay in `relays` at once and ingest what arrives. Returns the
/// number of new events; relays that fail or are too slow are skipped.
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
            let raws = raws.into_iter().filter(|r| asked(filters, r)).collect();
            ingest_all(store, relay, raws)
        })
    };
    join_all(relays.iter().map(one)).await.into_iter().sum()
}

/// Whether `raw` matches one of the request's filters: a relay picked from a hint must not be
/// able to fill the store with events nobody asked for.
fn asked(filters: &[Filter], raw: &str) -> bool {
    Event::from_json(raw).is_ok_and(|e| {
        filters
            .iter()
            .any(|f| f.match_event(&e, MatchEventOptions::new()))
    })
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
        assert!(asked(&want, &ev(&b, Kind::InboxRelays)));
        assert!(!asked(&want, &ev(&other, Kind::InboxRelays)));
        assert!(!asked(&want, &ev(&b, Kind::TextNote)));
        assert!(!asked(&want, "not json"));
    }
}
