use iced::widget::{button, column, container, row, text, text_input};
use iced::{Alignment, Element, Length};

use super::{theme, widgets};
use crate::app::{App, Message, APP_VERSION};

pub fn view(app: &App) -> Element<'_, Message> {
    let subtitle = if app.registered_count == 0 {
        "Your vault is on this machine.".to_string()
    } else if app.registered_count == 1 {
        "1 project in this vault.".to_string()
    } else {
        format!("{} projects in this vault.", app.registered_count)
    };

    let kdf = app.kdf();
    let mut card = column![
        widgets::wordmark(30.0),
        widgets::vspace(2.0),
        text(subtitle).size(13).color(theme::text_dim()),
        widgets::vspace(14.0),
        text_input("Master password", &app.password)
            .id(app.password_input.clone())
            .secure(true)
            .on_input(|value| Message::PasswordChanged(value))
            .on_submit(Message::UnlockSubmitted)
            .padding(12)
            .style(theme::input)
            .width(Length::Fixed(360.0)),
        button(text("Unlock vault").size(13))
            .on_press_maybe((!app.is_busy()).then_some(Message::UnlockSubmitted))
            .padding([10, 18])
            .width(Length::Fixed(360.0))
            .style(theme::primary),
        widgets::vspace(4.0),
        widgets::muted(format!(
            "Argon2id · {} MiB · derived fresh each unlock, never stored",
            kdf.memory_mib()
        )),
        widgets::muted("Forgotten passwords cannot be recovered — that is the point."),
    ]
    .spacing(10)
    .align_x(Alignment::Center);

    if app.is_busy() {
        card = card.push(widgets::activity(app.tick).width(Length::Fixed(360.0)));
        if let Some(label) = app.busy_label() {
            card = card.push(widgets::muted(label));
        }
    }

    if let Some(error) = &app.error {
        card = card.push(widgets::banner(error.clone(), theme::danger()));
    }

    if let Some(notice) = &app.notice {
        card = card.push(widgets::banner(notice.clone(), theme::accent()));
    }

    let card = container(card)
        .padding(30)
        .width(Length::Fixed(440.0))
        .style(theme::card);

    let footer = row![
        widgets::muted(format!("projseal {APP_VERSION}")),
        widgets::spacer(),
        widgets::muted(format!(
            "Argon2id · {} · everything stays local",
            app.cipher().label()
        )),
    ]
    .width(Length::Fixed(440.0));

    container(
        column![
            container(card).center_x(Length::Fill),
            widgets::vspace(18.0),
            container(footer).width(Length::Fixed(440.0)),
        ]
        .align_x(Alignment::Center),
    )
    .padding(30)
    .width(Length::Fill)
    .height(Length::Fill)
    .center_x(Length::Fill)
    .center_y(Length::Fill)
    .style(theme::page)
    .into()
}
