//! Design tokens (dark theme). One bold element: the active identity's hue frames the window;
//! everything else stays quiet.

use iced::widget::{button, checkbox, container, text_editor, text_input};
use iced::{Background, Border, Color, Font, Theme, color, font};

pub const GROUND: Color = color!(0x1c2026);
pub const RAISED: Color = color!(0x252a31);
/// Recessed: an image not loaded yet, and the box a loaded one sits in.
pub const WELL: Color = color!(0x161a1f);
pub const LINE: Color = color!(0x343b44);
pub const TEXT: Color = color!(0xe4e7eb);
pub const QUIET: Color = color!(0x8e98a4);

pub const QUEUED: Color = color!(0xd9a441);
pub const SENT: Color = color!(0x57b887);
pub const FAILED: Color = color!(0xeb7178);

/// Identity hues; see [`hues`].
pub const HUES: [Color; 8] = [
    color!(0x6ea8fe), // blue
    color!(0xe2be4f), // gold
    color!(0xf27fb2), // rose
    color!(0x3cc6b4), // teal
    color!(0xb095fa), // violet
    color!(0xf2935c), // orange
    color!(0x9bcb5a), // lime
    color!(0x5cc4ee), // sky
];

/// One hue per identity, `ids` ascending. Each takes the hue its id points at, or the next one
/// not yet taken, so deleting an identity never recolours the others unless two clashed. Eight
/// identities never share one; a ninth must.
pub fn hues(ids: &[i64]) -> Vec<Color> {
    let n = HUES.len();
    let mut taken = [false; HUES.len()];
    ids.iter()
        .map(|&id| {
            let want = (id - 1).rem_euclid(n as i64) as usize;
            let i = (0..n)
                .map(|k| (want + k) % n)
                .find(|&i| !taken[i])
                .unwrap_or(want);
            taken[i] = true;
            HUES[i]
        })
        .collect()
}

// Type scale (px) and line height.
pub const META: f32 = 13.0;
pub const BODY: f32 = 15.0;
pub const TITLE: f32 = 24.0;
pub const LEADING: f32 = 1.45;

// Spacing and sizes (px).
pub const S1: f32 = 4.0;
pub const S2: f32 = 8.0;
pub const S3: f32 = 16.0;
pub const S4: f32 = 24.0;
pub const BAND: f32 = 4.0;
pub const RAIL: f32 = 220.0;
pub const COLUMN: f32 = 640.0;
/// Wide content such as the relay table.
pub const WIDE: f32 = 960.0;
/// The conversation list beside a chat.
pub const LIST: f32 = 280.0;
pub const RADIUS: f32 = 6.0;
/// Widest a name is drawn; the rest is clipped (the fingerprint beside it identifies).
pub const NAME_WIDTH: f32 = 180.0;

pub const SANS: Font = Font::with_name(crate::fonts::SANS);
pub const SANS_BOLD: Font = Font {
    weight: font::Weight::Semibold,
    ..SANS
};
pub const MONO: Font = Font::with_name(crate::fonts::MONO);

pub fn theme() -> Theme {
    Theme::custom(
        "ungov dark",
        iced::theme::Palette {
            background: GROUND,
            text: TEXT,
            primary: HUES[0],
            success: SENT,
            warning: QUEUED,
            danger: FAILED,
        },
    )
}

pub fn raised(_: &Theme) -> container::Style {
    container::Style {
        background: Some(RAISED.into()),
        text_color: Some(TEXT),
        ..container::Style::default()
    }
}

pub fn fill(c: Color) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(c.into()),
        ..container::Style::default()
    }
}

/// A rail entry: the active one gets the identity hue as a left edge and a raised tint.
pub fn rail_item(active: bool, accent: Color) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
        button::Style {
            background: (active || hovered).then_some(Background::Color(LINE)),
            text_color: if active { TEXT } else { QUIET },
            border: Border {
                color: if active { accent } else { Color::TRANSPARENT },
                width: if active { 1.0 } else { 0.0 },
                radius: RADIUS.into(),
            },
            ..button::Style::default()
        }
    }
}

/// The main action: filled with the identity hue, dark text on it.
pub fn primary(accent: Color) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| button::Style {
        background: Some(Background::Color(match status {
            button::Status::Disabled => LINE,
            button::Status::Hovered | button::Status::Pressed => mix(accent, TEXT, 0.2),
            button::Status::Active => accent,
        })),
        text_color: if status == button::Status::Disabled {
            QUIET
        } else {
            GROUND
        },
        border: Border {
            radius: RADIUS.into(),
            ..Border::default()
        },
        ..button::Style::default()
    }
}

/// Inputs show focus with the identity hue, never only by colour of text.
pub fn input(accent: Color) -> impl Fn(&Theme, text_input::Status) -> text_input::Style {
    move |_, status| text_input::Style {
        background: Background::Color(RAISED),
        border: Border {
            color: match status {
                text_input::Status::Focused { .. } => accent,
                _ => LINE,
            },
            width: if matches!(status, text_input::Status::Focused { .. }) {
                2.0
            } else {
                1.0
            },
            radius: RADIUS.into(),
        },
        icon: QUIET,
        placeholder: QUIET,
        value: TEXT,
        selection: Color { a: 0.35, ..accent },
    }
}

/// Multi-line inputs: like `input`.
pub fn editor(accent: Color) -> impl Fn(&Theme, text_editor::Status) -> text_editor::Style {
    move |_, status| {
        let focused = matches!(status, text_editor::Status::Focused { .. });
        text_editor::Style {
            background: Background::Color(RAISED),
            border: Border {
                color: if focused { accent } else { LINE },
                width: if focused { 2.0 } else { 1.0 },
                radius: RADIUS.into(),
            },
            placeholder: QUIET,
            value: TEXT,
            selection: Color { a: 0.35, ..accent },
        }
    }
}

/// Ticked boxes take the identity hue; unticked ones are an outline.
pub fn check(accent: Color) -> impl Fn(&Theme, checkbox::Status) -> checkbox::Style {
    move |_, status| {
        let (checked, disabled) = match status {
            checkbox::Status::Active { is_checked } | checkbox::Status::Hovered { is_checked } => {
                (is_checked, false)
            }
            checkbox::Status::Disabled { is_checked } => (is_checked, true),
        };
        let edge = if disabled { LINE } else { accent };
        checkbox::Style {
            background: Background::Color(if checked { edge } else { RAISED }),
            icon_color: GROUND,
            border: Border {
                color: if checked { edge } else { QUIET },
                width: 1.0,
                radius: 3.0.into(),
            },
            text_color: Some(if disabled { QUIET } else { TEXT }),
        }
    }
}

fn mix(a: Color, b: Color, t: f32) -> Color {
    Color::from_rgb(
        a.r + (b.r - a.r) * t,
        a.g + (b.g - a.g) * t,
        a.b + (b.b - a.b) * t,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn luminance(c: Color) -> f32 {
        let f = |v: f32| {
            if v <= 0.04045 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * f(c.r) + 0.7152 * f(c.g) + 0.0722 * f(c.b)
    }

    fn contrast(a: Color, b: Color) -> f32 {
        let (x, y) = (luminance(a), luminance(b));
        (x.max(y) + 0.05) / (x.min(y) + 0.05)
    }

    #[test]
    fn hues_stay_with_their_identity() {
        assert_eq!(hues(&[1, 2, 3]), [HUES[0], HUES[1], HUES[2]]);
        // Deleting identity 1 leaves 2 and 3 as they were.
        assert_eq!(hues(&[2, 3]), [HUES[1], HUES[2]]);
        // 9 points at 1's hue: free once 1 is gone, the next free one while 1 is there.
        assert_eq!(hues(&[2, 9]), [HUES[1], HUES[0]]);
        assert_eq!(hues(&[1, 2, 9]), [HUES[0], HUES[1], HUES[2]]);
        // Eight identities with gaps never share a hue.
        let eight = hues(&[3, 4, 11, 12, 19, 20, 27, 28]);
        for (i, a) in eight.iter().enumerate() {
            assert!(!eight[i + 1..].contains(a), "{eight:?}");
        }
    }

    #[test]
    fn text_colours_meet_wcag_aa_on_every_surface() {
        let mut fg = vec![TEXT, QUIET, QUEUED, SENT, FAILED];
        fg.extend(HUES);
        for c in fg {
            for bg in [GROUND, RAISED, WELL] {
                assert!(
                    contrast(c, bg) >= 4.5,
                    "{c:?} on {bg:?}: {}",
                    contrast(c, bg)
                );
            }
        }
        // Dark text on an identity-filled button, and on the destructive one.
        for h in HUES.into_iter().chain([FAILED]) {
            assert!(contrast(GROUND, h) >= 4.5, "{h:?}");
        }
    }
}
