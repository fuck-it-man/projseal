//! Small reusable UI pieces: cards, pills, empty states, the activity bar.

use iced::widget::{button, column, container, row, text, Row, Space};
use iced::{Alignment, Border, Color, Element, Font, Length};

use super::theme;
use crate::app::{format_bytes, App, Message};

/// Which top-level section the persistent bar is highlighting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Nav {
    Projects,
    Settings,
}

/// The one header every unlocked screen shares.
pub fn app_bar(app: &App, nav: Nav) -> Element<'static, Message> {
    let mut right: Vec<Element<'static, Message>> = Vec::new();

    if app.open_plaintext() > 0 {
        right.push(pill(
            format!("{} plaintext open", app.open_plaintext()),
            theme::warn(),
        ));
    }

    right.push(
        button(text("Projects").size(12))
            .on_press(Message::BackToDashboard)
            .padding([7, 12])
            .style(theme::tab(nav == Nav::Projects))
            .into(),
    );
    right.push(
        button(text("Settings").size(12))
            .on_press(Message::OpenSettings)
            .padding([7, 12])
            .style(theme::tab(nav == Nav::Settings))
            .into(),
    );
    right.push(
        button(text("Lock vault").size(12))
            .on_press_maybe((!app.is_busy()).then_some(Message::LockVault))
            .padding([7, 12])
            .style(theme::ghost)
            .into(),
    );

    row![
        wordmark(17.0),
        spacer(),
        row(right).spacing(6).align_y(Alignment::Center),
    ]
    .align_y(Alignment::Center)
    .into()
}

/// An indeterminate activity bar: a lit window sweeping left to right.
/// Driven by the app tick, so it only animates while something is in flight.
pub fn activity(tick: usize) -> Row<'static, Message> {
    const SEGMENTS: usize = 48;
    let head = tick % SEGMENTS;
    let mut segments: Vec<Element<'static, Message>> = Vec::with_capacity(SEGMENTS);

    for index in 0..SEGMENTS {
        let distance = (index + SEGMENTS - head) % SEGMENTS;
        let color = match distance {
            0 => theme::accent(),
            1 => theme::with_alpha(theme::accent(), 0.6),
            2 => theme::with_alpha(theme::accent(), 0.3),
            _ => theme::border(),
        };
        segments.push(
            container(Space::new())
                .width(Length::FillPortion(1))
                .height(Length::Fixed(3.0))
                .style(move |_| container::Style {
                    background: Some(color.into()),
                    border: Border {
                        radius: 2.0.into(),
                        ..Border::default()
                    },
                    ..container::Style::default()
                })
                .into(),
        );
    }

    row(segments)
        .spacing(3)
        .width(Length::Fill)
        .height(Length::Fixed(3.0))
}

pub fn spacer() -> Element<'static, Message> {
    Space::new().width(Length::Fill).into()
}

pub fn vspace(height: f32) -> Element<'static, Message> {
    Space::new().height(Length::Fixed(height)).into()
}

pub fn pill(label: impl Into<String>, color: Color) -> Element<'static, Message> {
    container(text(label.into()).size(11).color(color))
        .padding([3, 9])
        .style(theme::pill(color))
        .into()
}

pub fn section_label(label: &str) -> Element<'static, Message> {
    text(label.to_uppercase())
        .size(10)
        .color(theme::text_faint())
        .into()
}

pub fn muted(value: impl Into<String>) -> Element<'static, Message> {
    text(value.into()).size(12).color(theme::text_dim()).into()
}

pub fn body(value: impl Into<String>) -> Element<'static, Message> {
    text(value.into()).size(13).color(theme::text_dim()).into()
}

pub fn mono(value: impl Into<String>) -> Element<'static, Message> {
    text(value.into())
        .size(12)
        .font(Font::MONOSPACE)
        .color(theme::text())
        .into()
}

pub fn title(value: impl Into<String>, size: f32) -> Element<'static, Message> {
    text(value.into()).size(size).color(theme::text()).into()
}

pub fn card<'a>(content: impl Into<Element<'a, Message>>) -> Element<'a, Message> {
    container(content)
        .padding(18)
        .width(Length::Fill)
        .style(theme::card)
        .into()
}

pub fn inset<'a>(content: impl Into<Element<'a, Message>>) -> Element<'a, Message> {
    container(content)
        .padding(12)
        .width(Length::Fill)
        .style(theme::inset)
        .into()
}

/// Inline error / notice banner. Always fills the width it is given.
pub fn banner(message: impl Into<String>, tone: Color) -> Element<'static, Message> {
    container(
        row![
            text("●").size(9).color(tone),
            text(message.into()).size(12).color(tone),
        ]
        .spacing(10)
        .align_y(Alignment::Start),
    )
    .padding([10, 12])
    .width(Length::Fill)
    .style(move |_| container::Style {
        background: Some(theme::with_alpha(tone, 0.10).into()),
        border: Border {
            radius: 8.0.into(),
            width: 1.0,
            color: theme::with_alpha(tone, 0.35),
        },
        ..container::Style::default()
    })
    .into()
}

pub fn empty_state(
    title: &str,
    body: &str,
    action: Option<(&str, Message)>,
) -> Element<'static, Message> {
    let mut content = column![
        text(title.to_string()).size(16).color(theme::text()),
        text(body.to_string())
            .size(12)
            .color(theme::text_dim())
            .align_x(Alignment::Center),
    ]
    .spacing(8)
    .align_x(Alignment::Center);

    if let Some((label, message)) = action {
        content = content.push(
            button(text(label.to_string()).size(13))
                .on_press(message)
                .padding(10)
                .style(theme::primary),
        );
    }

    container(content)
        .padding(34)
        .width(Length::Fill)
        .center_x(Length::Fill)
        .style(theme::card)
        .into()
}

/// A stat tile: big number, small caption.
pub fn stat_tile(value: impl Into<String>, label: &str) -> Element<'static, Message> {
    container(
        column![
            text(value.into()).size(22).color(theme::text()),
            text(label.to_string()).size(11).color(theme::text_faint()),
        ]
        .spacing(2),
    )
    .padding([12, 16])
    .width(Length::Fill)
    .style(theme::inset)
    .into()
}

pub fn key_value(key: &str, value: impl Into<String>) -> Element<'static, Message> {
    row![
        text(key.to_string())
            .size(12)
            .color(theme::text_dim())
            .width(Length::Fixed(160.0)),
        text(value.into()).size(12).color(theme::text()),
    ]
    .spacing(12)
    .into()
}

/// Simple key/value row that also renders the value in monospace for paths.
pub fn key_value_mono(key: &str, value: impl Into<String>) -> Element<'static, Message> {
    row![
        text(key.to_string())
            .size(12)
            .color(theme::text_dim())
            .width(Length::Fixed(160.0)),
        text(value.into())
            .size(11)
            .font(Font::MONOSPACE)
            .color(theme::text()),
    ]
    .spacing(12)
    .into()
}

/// The projseal wordmark.
pub fn wordmark(size: f32) -> Element<'static, Message> {
    row![
        container(text("◆").size(size * 0.62).color(theme::accent()))
            .padding([0, 4]),
        text("projseal".to_string()).size(size).color(theme::text()),
    ]
    .align_y(Alignment::Center)
    .into()
}

pub fn progress_dots(step: usize, total: usize) -> Element<'static, Message> {
    let mut dots = row![].spacing(6);
    for index in 0..total {
        let color = if index <= step {
            theme::accent()
        } else {
            theme::border()
        };
        dots = dots.push(
            container(Space::new())
                .width(Length::Fixed(if index == step { 22.0 } else { 8.0 }))
                .height(Length::Fixed(4.0))
                .style(move |_| container::Style {
                    background: Some(color.into()),
                    border: Border {
                        radius: 2.0.into(),
                        ..Border::default()
                    },
                    ..container::Style::default()
                }),
        );
    }
    dots.into()
}

/// Four-segment password strength meter.
pub fn strength_meter(score: u8) -> Row<'static, Message> {
    let color = theme::strength_color(score);
    let mut segments: Vec<Element<'static, Message>> = Vec::with_capacity(4);
    for index in 0..4u8 {
        let filled = index < score.max(if score > 0 { 1 } else { 0 });
        let segment_color = if filled { color } else { theme::border() };
        segments.push(
            container(Space::new())
                .width(Length::FillPortion(1))
                .height(Length::Fixed(4.0))
                .style(move |_| container::Style {
                    background: Some(segment_color.into()),
                    border: Border {
                        radius: 2.0.into(),
                        ..Border::default()
                    },
                    ..container::Style::default()
                })
                .into(),
        );
    }
    row(segments).spacing(6).width(Length::Fill)
}

/// Small checklist used under password fields.
pub fn checklist_rows(checks: &[(&'static str, bool)]) -> Element<'static, Message> {
    let mut entries: Vec<Element<'static, Message>> = Vec::with_capacity(checks.len());
    for (label, done) in checks {
        let color = if *done { theme::accent() } else { theme::text_faint() };
        entries.push(
            row![
                text(if *done { "✓" } else { "·" }).size(12).color(color),
                text(label.to_string()).size(11).color(color),
            ]
            .spacing(5)
            .align_y(Alignment::Center)
            .into(),
        );
    }
    row(entries).spacing(14).wrap().into()
}

/// Human summary for a byte count, used in the footer.
pub fn bytes_summary(bytes: u64) -> String {
    format_bytes(bytes)
}
