//! Visual language for projseal: one dark palette plus the handful of widget
//! styles every screen reuses.

use iced::widget::{button, container, text_input};
use iced::{Border, Color, Shadow, Theme};

pub fn bg() -> Color {
    Color::from_rgb(0.043, 0.055, 0.075)
}
pub fn bg_soft() -> Color {
    Color::from_rgb(0.059, 0.071, 0.094)
}
pub fn surface() -> Color {
    Color::from_rgb(0.078, 0.094, 0.118)
}
pub fn surface_alt() -> Color {
    Color::from_rgb(0.106, 0.125, 0.153)
}
pub fn surface_high() -> Color {
    Color::from_rgb(0.137, 0.161, 0.196)
}
pub fn border() -> Color {
    Color::from_rgb(0.157, 0.184, 0.224)
}
pub fn text() -> Color {
    Color::from_rgb(0.910, 0.933, 0.953)
}
pub fn text_dim() -> Color {
    Color::from_rgb(0.596, 0.647, 0.706)
}
pub fn text_faint() -> Color {
    Color::from_rgb(0.408, 0.459, 0.518)
}
pub fn accent() -> Color {
    Color::from_rgb(0.298, 0.847, 0.631)
}
pub fn accent_deep() -> Color {
    Color::from_rgb(0.180, 0.620, 0.470)
}
pub fn danger() -> Color {
    Color::from_rgb(0.937, 0.365, 0.353)
}
pub fn warn() -> Color {
    Color::from_rgb(0.949, 0.725, 0.310)
}
pub fn info() -> Color {
    Color::from_rgb(0.451, 0.678, 0.949)
}

pub fn with_alpha(color: Color, alpha: f32) -> Color {
    Color { a: alpha, ..color }
}

/// Tone for a strength score: 0-1 danger, 2 warn, 3-4 accent.
pub fn strength_color(score: u8) -> Color {
    match score {
        0 | 1 => danger(),
        2 => warn(),
        _ => accent(),
    }
}

fn rounded(radius: f32) -> Border {
    Border {
        radius: radius.into(),
        width: 1.0,
        color: border(),
    }
}

/// Root background for every screen.
pub fn page(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(bg().into()),
        ..container::Style::default()
    }
}

/// Dimmed backdrop used behind modal dialogs.
pub fn backdrop(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(with_alpha(Color::BLACK, 0.62).into()),
        ..container::Style::default()
    }
}

/// Standard raised card.
pub fn card(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(surface().into()),
        border: rounded(14.0),
        ..container::Style::default()
    }
}

/// Slightly lighter card, used for emphasis (stats, hero blocks).
pub fn card_high(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(surface_alt().into()),
        border: Border {
            radius: 14.0.into(),
            width: 1.0,
            color: with_alpha(accent(), 0.18),
        },
        ..container::Style::default()
    }
}

/// Quieter nested surface (list rows, log console, inputs).
pub fn inset(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(surface_alt().into()),
        border: rounded(10.0),
        ..container::Style::default()
    }
}

/// Row highlight for list entries.
pub fn row(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(bg_soft().into()),
        border: rounded(8.0),
        ..container::Style::default()
    }
}

/// A pill/badge whose tint follows `color`.
pub fn pill(color: Color) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(with_alpha(color, 0.14).into()),
        border: Border {
            radius: 999.0.into(),
            width: 1.0,
            color: with_alpha(color, 0.45),
        },
        text_color: Some(color),
        ..container::Style::default()
    }
}

/// Segmented-control wrapper.
pub fn segmented(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(bg_soft().into()),
        border: rounded(10.0),
        ..container::Style::default()
    }
}

fn base_button(bg: Color, fg: Color, border_color: Color, radius: f32) -> button::Style {
    // Start from the built-in style so new fields added by iced keep a sane
    // default, then override only what this design system controls.
    let mut style = button::primary(&Theme::Dark, button::Status::Active);
    style.background = Some(bg.into());
    style.text_color = fg;
    style.border = Border {
        radius: radius.into(),
        width: 1.0,
        color: border_color,
    };
    style.shadow = Shadow::default();
    style
}

/// Primary (accent) action.
pub fn primary(_theme: &Theme, status: button::Status) -> button::Style {
    match status {
        button::Status::Hovered => {
            base_button(Color::from_rgb(0.357, 0.910, 0.702), bg(), accent(), 8.0)
        }
        button::Status::Pressed => base_button(accent_deep(), bg(), accent_deep(), 8.0),
        button::Status::Disabled => {
            base_button(with_alpha(surface_alt(), 0.6), text_faint(), border(), 8.0)
        }
        button::Status::Active => base_button(accent(), bg(), accent(), 8.0),
    }
}

/// Destructive action.
pub fn destructive(_theme: &Theme, status: button::Status) -> button::Style {
    match status {
        button::Status::Hovered => base_button(with_alpha(danger(), 0.24), danger(), danger(), 8.0),
        button::Status::Pressed => base_button(with_alpha(danger(), 0.34), danger(), danger(), 8.0),
        button::Status::Disabled => {
            base_button(with_alpha(surface_alt(), 0.6), text_faint(), border(), 8.0)
        }
        button::Status::Active => base_button(
            with_alpha(danger(), 0.14),
            danger(),
            with_alpha(danger(), 0.5),
            8.0,
        ),
    }
}

/// Neutral secondary action.
pub fn ghost(_theme: &Theme, status: button::Status) -> button::Style {
    match status {
        button::Status::Hovered => base_button(surface_alt(), text(), border(), 8.0),
        button::Status::Pressed => base_button(with_alpha(surface_alt(), 0.8), text_dim(), border(), 8.0),
        button::Status::Disabled => base_button(surface(), text_faint(), border(), 8.0),
        button::Status::Active => base_button(surface(), text_dim(), border(), 8.0),
    }
}

/// Quiet link-like button for compact actions.
pub fn subtle(_theme: &Theme, status: button::Status) -> button::Style {
    match status {
        button::Status::Hovered => base_button(with_alpha(surface_alt(), 0.7), text(), border(), 8.0),
        button::Status::Pressed => base_button(surface_alt(), text_dim(), border(), 8.0),
        button::Status::Disabled => {
            base_button(with_alpha(bg(), 0.0), text_faint(), with_alpha(bg(), 0.0), 8.0)
        }
        button::Status::Active => {
            base_button(with_alpha(bg(), 0.0), text_dim(), with_alpha(bg(), 0.0), 8.0)
        }
    }
}

/// Tab / segmented-control button, highlighted when selected.
pub fn tab(selected: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme, status| {
        let active_bg = with_alpha(accent(), 0.14);
        let base = if selected {
            base_button(active_bg, accent(), with_alpha(accent(), 0.45), 8.0)
        } else {
            base_button(with_alpha(bg(), 0.0), text_dim(), with_alpha(bg(), 0.0), 8.0)
        };
        match status {
            button::Status::Hovered if !selected => base_button(surface_alt(), text(), border(), 8.0),
            _ => base,
        }
    }
}

/// Text input styling.
pub fn input(_theme: &Theme, status: text_input::Status) -> text_input::Style {
    let focused = matches!(status, text_input::Status::Focused { .. });
    text_input::Style {
        background: surface_alt().into(),
        border: Border {
            radius: 8.0.into(),
            width: 1.0,
            color: if focused { accent() } else { border() },
        },
        icon: text_dim(),
        placeholder: text_faint(),
        value: text(),
        selection: with_alpha(accent(), 0.35),
    }
}
