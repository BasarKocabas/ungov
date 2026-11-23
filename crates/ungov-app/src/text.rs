//! The one sanitiser for every string that came from outside the app: names, notes, DMs, relay
//! text and errors (guide 12.1). iced draws text as text, so there is no markup to escape; this
//! removes what could reorder, hide or overflow it.
#![allow(
    dead_code,
    reason = "the screens that call it arrive in the next commit"
)]

/// Longest run of combining marks kept on one base character ("Zalgo" text stacks marks
/// over neighbouring lines).
const MAX_MARKS: usize = 3;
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
    let mut out = String::with_capacity(s.len());
    let mut marks = 0;
    for c in s.chars() {
        let c = match c {
            '\t' => ' ',
            '\n' | '\u{2028}' | '\u{2029}' => {
                if one_line {
                    ' '
                } else {
                    '\n'
                }
            }
            c if hidden(c) => continue,
            c => c,
        };
        if combining(c) {
            marks += 1;
            if marks > MAX_MARKS {
                continue;
            }
        } else {
            marks = 0;
        }
        out.push(c);
    }
    out
}

/// Characters that are never shown: controls (C0 except `\n`, DEL, C1), the bidi embedding,
/// override and isolate controls and marks, and the BOM.
fn hidden(c: char) -> bool {
    matches!(c,
        '\0'..='\u{1F}' | '\u{7F}'..='\u{9F}'
        | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        | '\u{200E}' | '\u{200F}' | '\u{061C}' | '\u{FEFF}')
}

/// The combining-mark blocks used for stacking.
fn combining(c: char) -> bool {
    matches!(c,
        '\u{0300}'..='\u{036F}' | '\u{1AB0}'..='\u{1AFF}' | '\u{1DC0}'..='\u{1DFF}'
        | '\u{20D0}'..='\u{20FF}' | '\u{FE20}'..='\u{FE2F}')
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

    #[test]
    fn combining_marks_are_capped() {
        let zalgo = format!("a{}b", "\u{0301}".repeat(50));
        assert_eq!(
            line(&zalgo, 100),
            format!("a{}b", "\u{0301}".repeat(MAX_MARKS))
        );
        assert_eq!(line("e\u{0301}", 10), "e\u{0301}");
    }

    proptest! {
        #[test]
        fn bounds_hold_and_it_is_idempotent(s in "\\PC*|[\\x00-\\x{2070}\n]{0,400}", chars in 0usize..300, lines in 1usize..20) {
            let b = block(&s, chars, lines);
            prop_assert!(shown_ok(&b));
            prop_assert!(b.chars().count() <= chars);
            prop_assert!(b.split('\n').count() <= lines);
            prop_assert_eq!(block(&b, chars, lines), b.clone());

            let l = line(&s, chars);
            prop_assert!(shown_ok(&l) && !l.contains('\n'));
            prop_assert!(l.chars().count() <= chars);
            prop_assert_eq!(line(&l, chars), l.clone());
        }
    }
}
