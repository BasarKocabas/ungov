//! Atkinson is bundled and is the default; characters it lacks fall back to the system's fonts
//! (owner decision 2026-11-23). Keys and fingerprints never fall back: the self-test checks that
//! the bundled faces cover their whole alphabet, and `install` drops any system face that uses
//! our family names, so a doctored copy cannot draw them.

use iced::advanced::graphics::text::cosmic_text::fontdb::{Family, Query, Source};
use iced::advanced::graphics::text::font_system;

pub const SANS: &str = "Atkinson Hyperlegible Next";
pub const MONO: &str = "Atkinson Hyperlegible Mono";

const BUNDLED: [&[u8]; 4] = [
    include_bytes!("../assets/fonts/AtkinsonHyperlegibleNext-Regular.ttf"),
    include_bytes!("../assets/fonts/AtkinsonHyperlegibleNext-SemiBold.ttf"),
    include_bytes!("../assets/fonts/AtkinsonHyperlegibleMono-Regular.ttf"),
    include_bytes!("../assets/fonts/AtkinsonHyperlegibleMono-SemiBold.ttf"),
];

/// Fingerprints (hex, grouped by spaces) and bech32 keys with their prefixes (`npub1…`).
const KEY_CHARS: &str = " 0123456789abcdefghijklmnopqrstuvwxyz";

/// Loads the bundled fonts into iced's font system and removes system faces named like them.
/// Call before the app starts drawing.
pub fn install() -> Result<(), String> {
    let mut fs = font_system()
        .write()
        .map_err(|_| "font system lock poisoned")?;
    for f in BUNDLED {
        fs.load_font(f.into());
    }
    let db = fs.raw().db_mut();
    let impostors: Vec<_> = db
        .faces()
        .filter(|f| !matches!(f.source, Source::Binary(_)))
        .filter(|f| f.families.iter().any(|(n, _)| n == SANS || n == MONO))
        .map(|f| f.id)
        .collect();
    for id in impostors {
        db.remove_face(id);
    }

    // shortcut: only faces named "…Emoji…" are checked (loading every system face to look is
    // slow); a non-emoji COLR v1 font still draws blank; check all faces if one turns up.
    let raw = fs.raw();
    let emoji: Vec<_> = raw
        .db()
        .faces()
        .filter(|f| !matches!(f.source, Source::Binary(_)))
        .filter(|f| f.families.iter().any(|(n, _)| n.contains("Emoji")))
        .map(|f| (f.id, f.weight))
        .collect();
    for (id, weight) in emoji {
        let blank = raw.get_font(id, weight).is_some_and(|font| {
            let f = font.as_swash();
            let table = |t: &[u8; 4]| f.table(u32::from_be_bytes(*t));
            undrawable(
                table(b"COLR"),
                table(b"CBDT").is_some() || table(b"sbix").is_some(),
            )
        });
        if blank {
            raw.db_mut().remove_face(id);
        }
    }
    Ok(())
}

/// A colour font only in COLR v1 (no v0 layers, no bitmaps) draws nothing: swash, which iced
/// renders with, reads COLR v0 only. Fedora's Noto Color Emoji is such a font; dropping it lets
/// emoji fall back to a monochrome emoji font instead of vanishing.
fn undrawable(colr: Option<&[u8]>, bitmaps: bool) -> bool {
    match colr {
        Some([v0, v1, n0, n1, ..]) => {
            u16::from_be_bytes([*v0, *v1]) >= 1 && u16::from_be_bytes([*n0, *n1]) == 0 && !bitmaps
        }
        _ => false,
    }
}

/// Hidden `--font-self-test`: after `install`, our names resolve to the bundled faces and
/// those cover every character of a key or fingerprint.
pub fn self_test() -> Result<(), String> {
    install()?;
    let mut fs = font_system()
        .write()
        .map_err(|_| "font system lock poisoned")?;
    let raw = fs.raw();
    for name in [SANS, MONO] {
        let families = [Family::Name(name)];
        let id = raw
            .db()
            .query(&Query {
                families: &families,
                ..Query::default()
            })
            .ok_or(format!("{name} missing"))?;
        let face = raw.db().face(id).ok_or("face vanished")?;
        if !matches!(face.source, Source::Binary(_)) {
            return Err(format!("{name} resolves to a system font"));
        }
        let weight = face.weight;
        let font = raw.get_font(id, weight).ok_or("font unreadable")?;
        let charmap = font.as_swash().charmap();
        if let Some(c) = KEY_CHARS.chars().find(|&c| charmap.map(c) == 0) {
            return Err(format!("{name} lacks {c:?}"));
        }
    }
    println!("bundled fonts win and cover keys");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::undrawable;

    #[test]
    fn colr_v1_only_fonts_are_undrawable() {
        assert!(undrawable(Some(&[0, 1, 0, 0, 9]), false));
        assert!(!undrawable(Some(&[0, 1, 0, 3]), false), "v0 layers present");
        assert!(!undrawable(Some(&[0, 1, 0, 0]), true), "bitmaps present");
        assert!(!undrawable(Some(&[0, 0, 0, 5]), false), "COLR v0");
        assert!(!undrawable(None, false), "outline font");
        assert!(!undrawable(Some(&[0, 1]), false), "truncated table");
    }
}
