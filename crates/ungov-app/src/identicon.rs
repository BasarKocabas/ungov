//! A 5×5 mirrored identicon drawn from the whole key (guide 11.1). A visual aid only: the
//! fingerprint shown beside it is the check, so a non-cryptographic hash is enough.

use iced::Color;

pub struct Identicon {
    /// Row-major; columns 3 and 4 mirror 1 and 0.
    pub cells: [[bool; 5]; 5],
    pub color: Color,
}

/// FNV-1a 64. `std`'s `DefaultHasher` is not stable across Rust releases, and an identicon
/// must not change when the app is updated.
fn fnv1a(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

pub fn of(npub: &str) -> Identicon {
    let h = fnv1a(npub.as_bytes());
    let mut cells = [[false; 5]; 5];
    for (row, line) in cells.iter_mut().enumerate() {
        for col in 0..3 {
            let on = h >> (row * 3 + col) & 1 == 1;
            line[col] = on;
            line[4 - col] = on;
        }
    }
    // Muted tones (saturation 0.35), unlike the saturated hues of the user's own identities.
    let hue = (h >> 15) as f32 % 360.0;
    Identicon {
        cells,
        color: hsl(hue, 0.35, 0.62),
    }
}

fn hsl(h: f32, s: f32, l: f32) -> Color {
    let c = (1.0 - (2.0 * l - 1.0).abs()) * s;
    let x = c * (1.0 - ((h / 60.0) % 2.0 - 1.0).abs());
    let (r, g, b) = match (h / 60.0) as u32 {
        0 => (c, x, 0.0),
        1 => (x, c, 0.0),
        2 => (0.0, c, x),
        3 => (0.0, x, c),
        4 => (x, 0.0, c),
        _ => (c, 0.0, x),
    };
    let m = l - c / 2.0;
    Color::from_rgb(r + m, g + m, b + m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_and_mirrored() {
        // Published FNV-1a 64 vectors: a change here changes every identicon users know.
        assert_eq!(fnv1a(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv1a(b"a"), 0xaf63_dc4c_8601_ec8c);
        let a = of("npub1qqqq");
        let b = of("npub1qqqq");
        assert_eq!(a.cells, b.cells);
        assert_eq!(a.color, b.color);
        for row in a.cells {
            assert_eq!(row[0], row[4]);
            assert_eq!(row[1], row[3]);
        }
        assert_ne!(of("npub1qqqq").cells, of("npub1qqqr").cells);
    }
}
