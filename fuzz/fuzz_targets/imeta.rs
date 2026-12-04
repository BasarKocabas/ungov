//! `imeta` parsers (MEDIA_DESIGN §13 item 8): NIP-92/68 public `imeta`, Marmot
//! `encrypted-media-v2` `imeta` and NIP-17 `kind:15` attachment tags must never panic, and
//! every accepted value must survive a serialise/parse round trip unchanged.
//!
//! Input framing: first line is the `kind:15` content (the URL); each further line is one tag,
//! its fields separated by `\t`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ungov_proto::media::{
    DmFileAttachment, MarmotImetaV2, PublicImeta, canonicalize_marmot_media_type, parse_dim,
    parse_positive_dim, sanitize_filename,
};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let mut lines = text.split('\n');
    let content = lines.next().unwrap_or("");
    let tags: Vec<Vec<String>> = lines
        .map(|l| l.split('\t').map(str::to_owned).collect())
        .collect();

    for tag in &tags {
        if let Ok(p) = PublicImeta::parse(tag) {
            let again = PublicImeta::parse(&p.to_tag().as_slice().to_vec())
                .expect("serialised public imeta parses");
            assert_eq!(again, p);
        }
        if let Ok(m) = MarmotImetaV2::parse(tag) {
            let again = MarmotImetaV2::parse(&m.to_tag().as_slice().to_vec())
                .expect("serialised marmot imeta parses");
            assert!(again == m, "marmot imeta round trip changed the value");
            let _ = m.onion_blossom_locators();
        }
        for field in tag {
            let _ = parse_dim(field);
            let _ = parse_positive_dim(field);
            if let Ok(mime) = canonicalize_marmot_media_type(field) {
                let name = sanitize_filename(content, &mime);
                assert!((1..=255).contains(&name.len()));
                assert!(!name.contains(['/', '\\']) && !name.chars().any(char::is_control));
            }
        }
    }

    if let Ok(dm) = DmFileAttachment::parse(content, &tags) {
        let out: Vec<Vec<String>> = dm.to_tags().iter().map(|t| t.as_slice().to_vec()).collect();
        let again = DmFileAttachment::parse(&dm.url.to_string(), &out)
            .expect("serialised kind:15 attachment parses");
        assert!(again == dm, "kind:15 round trip changed the value");
    }
});
