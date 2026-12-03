//! The one sanitiser for every string that came from outside the app: names, notes, DMs, relay
//! text and errors (guide 12.1). iced draws text as text, so there is no markup to escape; this
//! removes what could reorder, hide or overflow it.

use unicode_normalization::char::is_combining_mark;
use unicode_segmentation::UnicodeSegmentation;

/// Most code points kept in one grapheme cluster. Stacked marks ("Zalgo", Thai, Arabic)
/// overflow into neighbouring lines; 10 keeps a family emoji (7) and a tag flag (8).
const MAX_CLUSTER: usize = 10;
/// Most combining marks stacked in a row: enough for Vietnamese, Thai, Devanagari and Tibetan;
/// more rise into the line above and could cover a fingerprint.
const MAX_MARKS: usize = 4;
/// At most this many blank lines in a row.
const MAX_BLANK: usize = 2;

const ELLIPSIS: char = '…';

/// Multi-line text: notes and messages.
pub fn block(s: &str, max_chars: usize, max_lines: usize) -> String {
    let clean = clean(s, false);
    let mut out = String::with_capacity(clean.len().min(max_chars * 4));
    let mut lines = 1;
    let mut blank = 0;
    let mut full = false;
    let mut cut = false;
    for c in clean.chars() {
        if c != '\n' {
            if full {
                cut = true;
                break;
            }
        } else if out.is_empty() || full || out.ends_with('\n') && blank >= MAX_BLANK {
            continue;
        } else if lines == max_lines {
            // Cut only if something other than line breaks follows.
            full = true;
            continue;
        } else {
            blank = if out.ends_with('\n') { blank + 1 } else { 0 };
            lines += 1;
        }
        out.push(c);
    }
    let trimmed = out.trim_end_matches('\n').len();
    out.truncate(trimmed);
    if cut {
        out.push(ELLIPSIS);
    }
    limit(out, max_chars)
}

/// One line: names, labels, relay text and errors. Line breaks become spaces.
pub fn line(s: &str, max_chars: usize) -> String {
    limit(clean(s, true).trim().to_owned(), max_chars)
}

fn clean(s: &str, one_line: bool) -> String {
    let mut out: String = s
        .chars()
        .filter_map(|c| match c {
            '\t' => Some(' '),
            '\n' | '\u{2028}' | '\u{2029}' => Some(if one_line { ' ' } else { '\n' }),
            c if hidden(c) => None,
            c => Some(c),
        })
        .collect();
    // Cutting a cluster can join it with the next one, so cap until nothing changes.
    loop {
        let next = cap_clusters(&out);
        if next == out {
            return out;
        }
        out = next;
    }
}

fn cap_clusters(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    // Counted across clusters too: the shaper stacks marks over a cluster break it skips.
    let mut marks = 0;
    for g in s.graphemes(true) {
        // Tag characters only spell out a flag after U+1F3F4; anywhere else they hide text.
        let flag = g.starts_with('\u{1F3F4}');
        g.chars()
            .filter(|&c| flag || !('\u{E0000}'..='\u{E007F}').contains(&c))
            .filter(|&c| {
                if is_combining_mark(c) {
                    marks += 1;
                    marks <= MAX_MARKS
                } else {
                    // Invisible characters between marks do not reset the count.
                    if !default_ignorable(c) {
                        marks = 0;
                    }
                    true
                }
            })
            .take(MAX_CLUSTER)
            .for_each(|c| out.push(c));
    }
    out
}

/// Unicode's Default_Ignorable_Code_Point (DerivedCoreProperties 16.0): invisible, and skipped
/// by the shaper when it attaches marks.
fn default_ignorable(c: char) -> bool {
    matches!(c,
        '\u{00AD}' | '\u{034F}' | '\u{061C}' | '\u{115F}' | '\u{1160}' | '\u{17B4}' | '\u{17B5}'
        | '\u{180B}'..='\u{180F}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{206F}' | '\u{3164}' | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}'
        | '\u{FFA0}' | '\u{FFF0}'..='\u{FFF8}' | '\u{1BCA0}'..='\u{1BCA3}'
        | '\u{1D173}'..='\u{1D17A}' | '\u{E0000}'..='\u{E0FFF}')
}

/// Characters that are never shown: controls (C0 except `\n`, DEL, C1), the bidi controls,
/// the BOM, and invisible format characters that can hide or fake text (zero-width space, word
/// joiner and friends, soft hyphen, interlinear annotation, Hangul fillers, musical format
/// controls, unassigned ignorables). ZWJ and ZWNJ stay: emoji and several scripts need them.
fn hidden(c: char) -> bool {
    matches!(c,
        '\0'..='\u{1F}' | '\u{7F}'..='\u{9F}'
        | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        | '\u{200E}' | '\u{200F}' | '\u{061C}' | '\u{FEFF}'
        | '\u{00AD}' | '\u{180E}' | '\u{200B}' | '\u{2060}'..='\u{2064}'
        | '\u{2065}'..='\u{206F}' | '\u{FFF0}'..='\u{FFFB}' | '\u{1D173}'..='\u{1D17A}'
        | '\u{1BCA0}'..='\u{1BCA3}'
        | '\u{E0080}'..='\u{E00FF}' | '\u{E01F0}'..='\u{E0FFF}'
        | '\u{115F}' | '\u{1160}' | '\u{3164}' | '\u{FFA0}')
}

/// At most `max` chars, the last one an ellipsis when cut.
fn limit(mut s: String, max: usize) -> String {
    if let Some((i, _)) = s.char_indices().nth(max) {
        let keep = s[..i]
            .char_indices()
            .nth(max.saturating_sub(1))
            .map_or(0, |(j, _)| j);
        s.truncate(keep);
        if max > 0 {
            s.push(ELLIPSIS);
        }
    }
    s
}

/// Text the user typed or chose (alt text, a title, a file path, a server address) on its way
/// through a message. `Debug` never shows it (R-10; iced's debug tooling prints messages).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Hidden(pub String);

impl std::fmt::Debug for Hidden {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Hidden({} bytes)", self.0.len())
    }
}

impl From<&str> for Hidden {
    fn from(s: &str) -> Self {
        Hidden(s.to_owned())
    }
}

/// At most `max` bytes, cut at a character boundary: the daemon's limits count bytes.
pub fn cap_bytes(s: &str, max: usize) -> String {
    s[..s.floor_char_boundary(max)].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn shown_ok(s: &str) -> bool {
        !s.chars()
            .any(|c| c != '\n' && hidden(c) || matches!(c, '\t' | '\u{2028}' | '\u{2029}'))
    }

    #[test]
    fn markup_stays_text() {
        let s = "<b>bold</b> **x** [link](http://a) &amp; <script>";
        assert_eq!(block(s, 1000, 10), s);
        assert_eq!(line(s, 1000), s);
    }

    #[test]
    fn hidden_characters_are_removed() {
        for c in [
            '\0', '\u{7}', '\r', '\u{1B}', '\u{7F}', '\u{85}', '\u{9F}', '\u{202A}', '\u{202B}',
            '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
            '\u{200E}', '\u{200F}', '\u{061C}', '\u{FEFF}',
        ] {
            let s = format!("a{c}b");
            assert_eq!(block(&s, 100, 10), "ab", "{:?}", c);
            assert_eq!(line(&s, 100), "ab", "{:?}", c);
        }
        // The classic spoof: an override that makes "exe.txt" read as "txt.exe".
        assert_eq!(line("photo\u{202E}txt.exe", 100), "phototxt.exe");
    }

    #[test]
    fn line_breaks() {
        assert_eq!(line("a\nb\u{2028}c\u{2029}d\te", 100), "a b c d e");
        assert_eq!(block("a\u{2028}b\u{2029}c\r\nd", 100, 10), "a\nb\nc\nd");
        assert_eq!(block("a\n\n\n\n\n\nb", 100, 10), "a\n\n\nb");
        assert_eq!(block("\n\n\na\n\n", 100, 10), "a");
        assert_eq!(block("a\n\n\n", 100, 1), "a");
        assert_eq!(block("a\nb", 100, 1), "a…");
    }

    #[test]
    fn long_input_is_cut() {
        let s = "x".repeat(100_000);
        let out = block(&s, 5000, 50);
        assert_eq!(out.chars().count(), 5000);
        assert!(out.ends_with(ELLIPSIS));

        let s = "a\n".repeat(10_000);
        let out = block(&s, 100_000, 20);
        assert_eq!(out.lines().count(), 20);
        assert!(out.ends_with(ELLIPSIS));

        assert_eq!(line(&"é".repeat(70), 64).chars().count(), 64);
        assert_eq!(line("abc", 0), "");
        assert_eq!(line("abc", 3), "abc");
        assert_eq!(line("abcd", 3), "ab…");
    }

    #[test]
    fn mixed_scripts_and_emoji_are_kept() {
        let s = "שלום hello مرحبا 👩‍👩‍👧 🏳️‍🌈";
        assert_eq!(line(s, 100), s);
    }

    fn max_cluster(s: &str) -> usize {
        s.graphemes(true)
            .map(|g| g.chars().count())
            .max()
            .unwrap_or(0)
    }

    fn max_marks(s: &str) -> usize {
        let (mut run, mut max) = (0, 0);
        for c in s.chars() {
            if is_combining_mark(c) {
                run += 1;
                max = max.max(run);
            } else if !default_ignorable(c) {
                run = 0;
            }
        }
        max
    }

    #[test]
    fn stacked_marks_are_capped_in_every_script() {
        let zalgo = format!("a{}b", "\u{0301}".repeat(50));
        assert_eq!(
            line(&zalgo, 100),
            format!("a{}b", "\u{0301}".repeat(MAX_MARKS))
        );
        assert_eq!(line("e\u{0301}", 10), "e\u{0301}");
        // Real text with stacked marks is kept: Vietnamese ệ, a Tibetan stack, Devanagari.
        for real in [
            "Vi\u{0065}\u{0323}\u{0302}t",
            "\u{0F66}\u{0F92}\u{0FB2}\u{0F7C}\u{0F7E}",
            "क़ीं",
        ] {
            assert_eq!(line(real, 100), real);
        }
        // Separators between the marks do not reset the cap.
        for sep in [
            "\u{200D}",
            "\u{200B}",
            "\u{FE0F}",
            "\u{2060}",
            "\u{2065}",
            "\u{1D173}",
            "\u{FFF0}",
            "\u{E0080}",
            "\u{E0FFF}",
            "\u{1BCA0}",
        ] {
            let s = format!("a{}", format!("\u{0301}\u{0301}\u{0301}{sep}").repeat(1000));
            let b = block(&s, 100_000, 10);
            assert!(max_cluster(&b) <= MAX_CLUSTER, "{sep:?}");
            assert!(max_marks(&b) <= MAX_MARKS, "{sep:?}");
        }
        // Thai, Arabic, Hebrew and Cyrillic enclosing marks.
        for m in ["\u{0E31}", "\u{064B}", "\u{0591}", "\u{0489}"] {
            let s = format!("x{}", m.repeat(500));
            let l = line(&s, 1000);
            assert!(
                max_cluster(&l) <= MAX_CLUSTER && max_marks(&l) <= MAX_MARKS,
                "{m:?}"
            );
        }
    }

    #[test]
    fn invisible_text_is_removed() {
        assert_eq!(line("alice\u{200B}", 100), "alice");
        assert_eq!(line("\u{3164}\u{115F}\u{00AD}", 100), "");
        // ASCII smuggled in tag characters is dropped; a tag-sequence flag is kept.
        assert_eq!(line("hi\u{E0069}\u{E0067}\u{E006E}", 100), "hi");
        let scotland = "\u{1F3F4}\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}";
        assert_eq!(line(scotland, 100), scotland);
    }

    proptest! {
        #[test]
        fn bounds_hold_and_it_is_idempotent(
            s in "\\PC*|[\\x00-\\x{2070}\n]{0,400}|[a\n\\x{0300}-\\x{036F}\\x{200B}-\\x{200D}\\x{2065}\\x{1D173}-\\x{1D17A}\\x{FFF0}\\x{E0080}\\x{0E31}\\x{0E34}-\\x{0E3A}\\x{FE0F}\\x{E0020}-\\x{E007F}\\x{1F3F4}\\x{1F469}]{0,300}",
            chars in 0usize..300,
            lines in 1usize..20,
        ) {
            let b = block(&s, chars, lines);
            prop_assert!(shown_ok(&b));
            prop_assert!(max_cluster(&b) <= MAX_CLUSTER && max_marks(&b) <= MAX_MARKS);
            prop_assert!(b.chars().count() <= chars);
            prop_assert!(b.split('\n').count() <= lines);
            prop_assert_eq!(block(&b, chars, lines), b.clone());

            let l = line(&s, chars);
            prop_assert!(shown_ok(&l) && !l.contains('\n'));
            prop_assert!(max_cluster(&l) <= MAX_CLUSTER && max_marks(&l) <= MAX_MARKS);
            prop_assert!(l.chars().count() <= chars);
            prop_assert_eq!(line(&l, chars), l.clone());
        }
    }
}
