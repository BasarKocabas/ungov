//! Channels of a group (guide 11.3 "Channels"). One MLS group is one workspace; a chat message
//! names its channel in a `channel` tag (none: the default channel, which every workspace has
//! and which other Marmot clients write to). The channel directory is an inner kind 30078 with
//! `d` tag [`DIRECTORY_D`]; the newest one from a current group admin wins. A private channel
//! is a separate MLS group: its entry carries only that group's MLS group id (never its `h`
//! tag, relays or members; owner, 2026-11-28), so the workspace sees a name and a lock.

use serde::{Deserialize, Serialize};

/// The `d` tag of the channel directory.
pub const DIRECTORY_D: &str = "ungov/channels";
/// Most channels in a directory (besides the default channel).
pub const MAX_CHANNELS: usize = 50;
/// Most bytes in a channel name.
pub const MAX_NAME: usize = 64;
/// Most bytes in a private channel's MLS group id.
pub const MAX_GROUP_ID: usize = 64;
/// Channel ids: 16 random bytes as lowercase hex.
pub const ID_LEN: usize = 32;
const VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Channel {
    /// [`ID_LEN`] lowercase hex characters.
    pub id: String,
    pub name: String,
    /// A private channel: the MLS group id of its own group.
    pub private_group: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Directory {
    pub channels: Vec<Channel>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    v: u32,
    channels: Vec<WireChannel>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireChannel {
    id: String,
    name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    group: Option<String>,
}

/// A fresh channel id.
pub fn new_id() -> Result<String, crate::Error> {
    let mut b = [0u8; ID_LEN / 2];
    getrandom::fill(&mut b).map_err(|_| crate::Error::Random)?;
    Ok(crate::vault::hex(&b))
}

/// Whether `name` may name a channel: 1 to [`MAX_NAME`] bytes, no control characters, not
/// only whitespace.
pub fn name_ok(name: &str) -> bool {
    !name.trim().is_empty() && name.len() <= MAX_NAME && !name.chars().any(char::is_control)
}

fn id_ok(id: &str) -> bool {
    id.len() == ID_LEN && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || !s.len().is_multiple_of(2) || s.len() > MAX_GROUP_ID * 2 {
        return None;
    }
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| Some(digit(p[0])? << 4 | digit(p[1])?))
        .collect()
}

impl Directory {
    /// The channel with this id.
    pub fn get(&self, id: &str) -> Option<&Channel> {
        self.channels.iter().find(|c| c.id == id)
    }

    /// Whether every limit holds: at most [`MAX_CHANNELS`], unique well-formed ids, valid
    /// names, private group ids of 1 to [`MAX_GROUP_ID`] bytes.
    pub fn valid(&self) -> bool {
        let mut ids = std::collections::HashSet::new();
        self.channels.len() <= MAX_CHANNELS
            && self.channels.iter().all(|c| {
                id_ok(&c.id)
                    && ids.insert(c.id.as_str())
                    && name_ok(&c.name)
                    && c.private_group
                        .as_ref()
                        .is_none_or(|g| !g.is_empty() && g.len() <= MAX_GROUP_ID)
            })
    }

    /// The directory event's content; `None` if a limit is broken or it would not fit a
    /// message whole.
    pub fn encode(&self) -> Option<String> {
        if !self.valid() {
            return None;
        }
        let wire = Wire {
            v: VERSION,
            channels: self
                .channels
                .iter()
                .map(|c| WireChannel {
                    id: c.id.clone(),
                    name: c.name.clone(),
                    group: c.private_group.as_deref().map(crate::vault::hex),
                })
                .collect(),
        };
        let s = serde_json::to_string(&wire).ok()?;
        (s.len() <= crate::dm::MAX_TEXT).then_some(s)
    }

    /// A received directory; `None` (ignored as a whole) if anything in it is off.
    pub fn decode(content: &str) -> Option<Self> {
        if content.len() > crate::dm::MAX_TEXT {
            return None;
        }
        let wire: Wire = serde_json::from_str(content).ok()?;
        if wire.v != VERSION || wire.channels.len() > MAX_CHANNELS {
            return None;
        }
        let channels = wire
            .channels
            .into_iter()
            .map(|c| {
                Some(Channel {
                    private_group: match c.group {
                        Some(g) => Some(unhex(&g)?),
                        None => None,
                    },
                    id: c.id,
                    name: c.name,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        let dir = Self { channels };
        dir.valid().then_some(dir)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ch(n: u8, name: &str) -> Channel {
        Channel {
            id: format!("{n:032x}"),
            name: name.into(),
            private_group: None,
        }
    }

    #[test]
    fn round_trip() {
        let d = Directory {
            channels: vec![
                ch(1, "design"),
                Channel {
                    private_group: Some(vec![0xab; 32]),
                    ..ch(2, "board ✓")
                },
            ],
        };
        let s = d.encode().unwrap();
        assert_eq!(Directory::decode(&s), Some(d));
        assert_eq!(
            Directory::decode(r#"{"v":1,"channels":[]}"#),
            Some(Directory::default())
        );
        assert_eq!(new_id().unwrap().len(), ID_LEN);
        assert!(id_ok(&new_id().unwrap()));
    }

    #[test]
    fn limits() {
        let full = Directory {
            channels: (0..MAX_CHANNELS as u8)
                .map(|n| ch(n, &"n".repeat(MAX_NAME)))
                .collect(),
        };
        let biggest = Directory {
            channels: full
                .channels
                .iter()
                .map(|c| Channel {
                    private_group: Some(vec![1; MAX_GROUP_ID]),
                    ..c.clone()
                })
                .collect(),
        };
        assert!(
            biggest.encode().is_some(),
            "the largest directory fits a message"
        );
        let mut over = full.clone();
        over.channels.push(ch(200, "one more"));
        assert_eq!(over.encode(), None, "too many");
        for bad in [
            ch(1, ""),
            ch(1, "   "),
            ch(1, &"n".repeat(MAX_NAME + 1)),
            ch(1, "line\nbreak"),
            Channel {
                id: "ABCD".repeat(8),
                ..ch(1, "upper")
            },
            Channel {
                id: "ab".into(),
                ..ch(1, "short")
            },
            Channel {
                private_group: Some(Vec::new()),
                ..ch(1, "empty group")
            },
            Channel {
                private_group: Some(vec![1; MAX_GROUP_ID + 1]),
                ..ch(1, "long group")
            },
        ] {
            let d = Directory {
                channels: vec![bad.clone()],
            };
            assert_eq!(d.encode(), None, "{bad:?}");
        }
        let twice = Directory {
            channels: vec![ch(1, "a"), ch(1, "b")],
        };
        assert_eq!(twice.encode(), None, "duplicate id");

        let id = format!("{:032x}", 1);
        for content in [
            r#"{"v":2,"channels":[]}"#.to_string(),
            r#"{"channels":[]}"#.to_string(),
            r#"{"v":1,"channels":[],"extra":1}"#.to_string(),
            format!(r#"{{"v":1,"channels":[{{"id":"{id}","name":"x","group":"xyz"}}]}}"#),
            format!(r#"{{"v":1,"channels":[{{"id":"{id}","name":"x","group":"abc"}}]}}"#),
            format!(r#"{{"v":1,"channels":[{{"id":"{id}","name":"x\u0007"}}]}}"#),
            "not json".into(),
        ] {
            assert_eq!(Directory::decode(&content), None, "{content}");
        }
    }
}
