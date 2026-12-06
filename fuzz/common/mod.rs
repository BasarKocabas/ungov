//! Shared by the targets that build signed events from fuzzer-chosen fields, so the checks
//! after the signature are reached (as `blossom_http` mode 2 does).
#![allow(dead_code)]

use nostr::event::{
    Event, EventBuilder, FinalizeEvent, FinalizeUnsignedEvent, Kind, Tag, UnsignedEvent,
};
use nostr::key::{Keys, PublicKey, SecretKey};
use nostr::types::Timestamp;

/// A fixed clock: the harnesses pass it as "now".
pub const NOW: u64 = 1_800_000_000;

/// Fixed keys `n` (1-based), so seeds and crashes reproduce.
pub fn keys(n: u8) -> Keys {
    let mut sk = [0u8; 32];
    sk[31] = n.max(1);
    Keys::new(SecretKey::from_slice(&sk).unwrap())
}

/// Event fields from bytes: two bytes of kind (big-endian), one byte of age in minutes, then
/// UTF-8 (lossy) text whose first line is the content and every later line one tag with its
/// fields separated by tabs. `\n` inside content is written as `\\n`.
pub struct Fields {
    pub kind: u16,
    pub created_at: u64,
    pub content: String,
    pub tags: Vec<Vec<String>>,
}

impl Fields {
    pub fn parse(data: &[u8]) -> Option<Self> {
        if data.len() < 3 {
            return None;
        }
        let kind = u16::from_be_bytes([data[0], data[1]]);
        // Some ahead of now, most behind it.
        let created_at = NOW + 600 - u64::from(data[2]) * 60;
        let text = String::from_utf8_lossy(&data[3..]);
        let mut lines = text.split('\n');
        let content = lines.next().unwrap_or("").replace("\\n", "\n");
        let tags = lines
            .take(64)
            .map(|l| l.split('\t').map(str::to_owned).collect())
            .collect();
        Some(Self {
            kind,
            created_at,
            content,
            tags,
        })
    }

    fn builder(&self) -> Option<EventBuilder> {
        let tags: Vec<Tag> = self
            .tags
            .iter()
            .filter_map(|t| Tag::parse(t.clone()).ok())
            .collect();
        Some(
            EventBuilder::new(Kind::from_u16(self.kind), self.content.clone())
                .tags(tags)
                .custom_created_at(Timestamp::from_secs(self.created_at)),
        )
    }

    pub fn sign(&self, keys: &Keys) -> Option<Event> {
        self.builder()?.finalize(keys).ok()
    }

    pub fn unsigned(&self, author: PublicKey) -> Option<UnsignedEvent> {
        let mut u = self.builder()?.finalize_unsigned(author);
        u.ensure_id();
        Some(u)
    }
}

/// Split `data` at `0xff` bytes into at most `max` parts (several messages in one input).
pub fn parts(data: &[u8], max: usize) -> impl Iterator<Item = &[u8]> {
    data.split(|&b| b == 0xff).take(max)
}
