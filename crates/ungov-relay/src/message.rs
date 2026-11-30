//! Client-message parser (guide 9.2, 9.3 steps 1–2). Pure, so it can be fuzzed.

use nostr::event::Event;
use nostr::filter::Filter;
use serde::Deserialize;
use serde_json::value::RawValue;

#[derive(Debug)]
pub enum ClientMessage<'a> {
    /// `raw` is the event object exactly as received (for size limits and the rejected cache).
    Event {
        raw: &'a str,
        event: Box<Event>,
    },
    Req {
        sub: String,
        filters: Vec<Filter>,
    },
    Close(String),
    Count(String),
    /// NIP-42: a signed kind 22242 event (checked by the session).
    Auth(Box<Event>),
    /// NIP-77: `msg` is the decoded negentropy message.
    NegOpen {
        sub: String,
        filter: Box<Filter>,
        msg: Vec<u8>,
    },
    NegMsg {
        sub: String,
        msg: Vec<u8>,
    },
    NegClose(String),
}

#[derive(Debug, PartialEq, Eq)]
pub enum ParseError {
    /// Reply `["NOTICE", reason]`.
    Notice(String),
    /// Reply `["CLOSED", sub, reason]`.
    Closed { sub: String, reason: String },
    /// Reply `["NEG-ERR", sub, reason]`.
    NegErr { sub: String, reason: String },
}

pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(DIGITS[usize::from(b >> 4)] as char);
        s.push(DIGITS[usize::from(b & 0xf)] as char);
    }
    s
}

/// Lowercase or uppercase hex to bytes.
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Exactly the seven NIP-01 fields, each once (guide 9.3 step 2). `nostr`'s own
/// parser ignores unknown fields, so this runs first.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct Shape<'a> {
    #[serde(borrow)]
    id: &'a RawValue,
    #[serde(borrow)]
    pubkey: &'a RawValue,
    #[serde(borrow)]
    created_at: &'a RawValue,
    #[serde(borrow)]
    kind: &'a RawValue,
    #[serde(borrow)]
    tags: &'a RawValue,
    #[serde(borrow)]
    content: &'a RawValue,
    #[serde(borrow)]
    sig: &'a RawValue,
}

fn notice(s: impl Into<String>) -> ParseError {
    ParseError::Notice(s.into())
}

fn event(raw: &str) -> Result<Event, ParseError> {
    serde_json::from_str::<Shape>(raw).map_err(|e| notice(format!("invalid: event shape: {e}")))?;
    serde_json::from_str(raw).map_err(|e| notice(format!("invalid: event: {e}")))
}

/// Largest message other than `EVENT`: what every message could be before events grew to
/// 2 MiB, so a `REQ` or `NEG-OPEN` cannot carry eight times more filter values.
pub const MAX_CONTROL_BYTES: usize = 262_144;

/// Parse one text frame. `max_bytes` is `max_message_bytes` (step 1); messages other than
/// `EVENT` stop at [`MAX_CONTROL_BYTES`].
pub fn parse(text: &str, max_bytes: usize) -> Result<ClientMessage<'_>, ParseError> {
    if text.len() > max_bytes {
        return Err(notice("invalid: message too large"));
    }
    if text.len() > MAX_CONTROL_BYTES.min(max_bytes) {
        let head = text
            .trim_start()
            .strip_prefix('[')
            .unwrap_or("")
            .trim_start();
        if !head.starts_with("\"EVENT\"") {
            return Err(notice("invalid: message too large"));
        }
    }
    let parts: Vec<&RawValue> =
        serde_json::from_str(text).map_err(|_| notice("invalid: message is not a JSON array"))?;
    let kind: &str = parts
        .first()
        .and_then(|p| serde_json::from_str(p.get()).ok())
        .ok_or_else(|| notice("invalid: missing message type"))?;
    let string = |i: usize| -> Result<String, ParseError> {
        serde_json::from_str(parts[i].get())
            .map_err(|_| notice("invalid: subscription id must be a string"))
    };
    match (kind, parts.len()) {
        ("EVENT", 2) => {
            let raw = parts[1].get();
            Ok(ClientMessage::Event {
                raw,
                event: Box::new(event(raw)?),
            })
        }
        ("AUTH", 2) => Ok(ClientMessage::Auth(Box::new(event(parts[1].get())?))),
        ("REQ", n) if n >= 2 => {
            let sub = string(1)?;
            let mut filters = Vec::with_capacity(n - 2);
            for p in &parts[2..] {
                let f: Filter = serde_json::from_str(p.get()).map_err(|e| ParseError::Closed {
                    sub: sub.clone(),
                    reason: format!("invalid: filter: {e}"),
                })?;
                filters.push(f);
            }
            Ok(ClientMessage::Req { sub, filters })
        }
        ("CLOSE", 2) => Ok(ClientMessage::Close(string(1)?)),
        ("NEG-OPEN", 4) | ("NEG-MSG", 3) => {
            let sub = string(1)?;
            let neg_err = |reason: String| ParseError::NegErr {
                sub: sub.clone(),
                reason,
            };
            let hex: String = serde_json::from_str(parts[parts.len() - 1].get())
                .map_err(|_| neg_err("invalid: message must be a hex string".into()))?;
            let msg = unhex(&hex).ok_or_else(|| neg_err("invalid: message is not hex".into()))?;
            if kind == "NEG-MSG" {
                return Ok(ClientMessage::NegMsg { sub, msg });
            }
            let filter: Filter = serde_json::from_str(parts[2].get())
                .map_err(|e| neg_err(format!("invalid: filter: {e}")))?;
            Ok(ClientMessage::NegOpen {
                sub,
                filter: Box::new(filter),
                msg,
            })
        }
        ("NEG-CLOSE", 2) => Ok(ClientMessage::NegClose(string(1)?)),
        ("COUNT", n) if n >= 2 => Ok(ClientMessage::Count(string(1)?)),
        _ => Err(notice(format!("invalid: unsupported message {kind}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EVENT: &str = r#"{"id":"4376c65d2f232afbe9b882a35baa4f6fe8667c4e684749af565f981833ed6a65","pubkey":"6e468422dfb74a5738702a8823b9b28168abab8655faacb6853cd0ee15deee93","created_at":1673347337,"kind":1,"tags":[],"content":"x","sig":"908a15e46fb4d8675bab026fc230a0e3542bfade63da02d542fb78b2a8513fcd0092619a2c8c1221e581946e0191f2af505dfdf8657a414dbca329186f009262"}"#;

    fn is_notice(r: Result<ClientMessage<'_>, ParseError>) -> bool {
        matches!(r, Err(ParseError::Notice(m)) if m.starts_with("invalid:"))
    }

    #[test]
    fn event_shape_must_be_exact() {
        assert!(matches!(
            parse(&format!(r#"["EVENT",{EVENT}]"#), 1 << 20),
            Ok(ClientMessage::Event { .. })
        ));
        let extra = EVENT.replacen('{', r#"{"x":1,"#, 1);
        assert!(is_notice(parse(&format!(r#"["EVENT",{extra}]"#), 1 << 20)));
        let dup = EVENT.replacen('{', r#"{"kind":1,"#, 1);
        assert!(is_notice(parse(&format!(r#"["EVENT",{dup}]"#), 1 << 20)));
        let missing = EVENT.replacen(r#""content":"x","#, "", 1);
        assert!(is_notice(parse(
            &format!(r#"["EVENT",{missing}]"#),
            1 << 20
        )));
    }

    #[test]
    fn framing_errors() {
        assert!(is_notice(parse("x".repeat(11).as_str(), 10)));
        assert!(is_notice(parse("{}", 100)));
        assert!(is_notice(parse("[]", 100)));
        assert!(is_notice(parse("[1]", 100)));
        assert!(is_notice(parse(r#"["AUTH",{}]"#, 100)));
        assert!(matches!(
            parse(&format!(r#"["AUTH",{EVENT}]"#), 1 << 20),
            Ok(ClientMessage::Auth(_))
        ));
        assert!(is_notice(parse(r#"["REQ",1,{}]"#, 100)));
        assert_eq!(
            parse(r#"["REQ","s",{"kinds":"x"}]"#, 100).unwrap_err(),
            ParseError::Closed {
                sub: "s".into(),
                reason: parse_reason(r#"{"kinds":"x"}"#)
            }
        );
        assert!(matches!(parse(r#"["CLOSE","s"]"#, 100), Ok(ClientMessage::Close(s)) if s == "s"));
        assert!(matches!(
            parse(r#"["NEG-OPEN","n",{"kinds":[1]},"61ff"]"#, 100),
            Ok(ClientMessage::NegOpen { sub, msg, .. }) if sub == "n" && msg == [0x61, 0xff]
        ));
        assert!(matches!(
            parse(r#"["NEG-MSG","n","6"]"#, 100),
            Err(ParseError::NegErr { sub, .. }) if sub == "n"
        ));
        assert!(matches!(
            parse(r#"["NEG-OPEN","n",{"kinds":"x"},"61"]"#, 100),
            Err(ParseError::NegErr { .. })
        ));
        assert!(
            matches!(parse(r#"["NEG-CLOSE","n"]"#, 100), Ok(ClientMessage::NegClose(s)) if s == "n")
        );
    }

    fn parse_reason(filter: &str) -> String {
        format!(
            "invalid: filter: {}",
            serde_json::from_str::<Filter>(filter).unwrap_err()
        )
    }
}
