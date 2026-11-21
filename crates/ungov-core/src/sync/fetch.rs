//! On-demand reads (guide 10.5 "On demand"): opening a thread or browsing a relay. Each relay
//! gets a Oneshot connection with a fresh isolation key, retired afterwards, so what a user
//! looks at is not tied to any of their identities' connections.

use std::sync::Arc;
use std::time::Duration;

use futures_util::future::join_all;
use nostr::filter::Filter;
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
        got.map_or(0, |raws| ingest_all(store, relay, raws))
    };
    join_all(relays.iter().map(one)).await.into_iter().sum()
}
