//! Client-message parser (guide 9.2, 9.3 steps 1–2): must never panic on any input.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ungov_relay::message::parse;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse(text, 262_144);
    }
});
