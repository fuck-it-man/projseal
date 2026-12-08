use iced::widget::{button, checkbox, column, container, row, text, text_input};
use iced::{Alignment, Element, Length};

use super::{theme, widgets};
use crate::app::{App, Dialog, Message};

pub fn view(app: &App, dialog: Dialog) -> Element<'_, Message> {
    let card = match dialog {
        Dialog::Seal { encrypt, reuse } => seal(app, encrypt, reuse),
        Dialog::RemoveProject { index } => remove_project(app, index),
        Dialog::ChangePassword => change_password(app),
        Dialog::DeleteVault => delete_vault(app),
    };

    container(
        container(card)
            .padding(24)
            .width(Length::Fixed(560.0))
            .style(theme::card),
    )
    .width(Length::Fill)
    .height(Length::Fill)
    .center_x(Length::Fill)
    .center_y(Length::Fill)
    .style(theme::backdrop)
    .into()
}

fn footer(cancel: &'static str, confirm: &'static str, style: fn(&iced::Theme, button::Status) -> button::Style) -> Element<'static, Message> {
    row![
        widgets::spacer(),
        button(text(cancel).size(12))
            .on_press(Message::CancelDialog)
            .padding([9, 16])
            .style(theme::ghost),
        button(text(confirm).size(12))
            .on_press(Message::DialogSubmit)
            .padding([9, 16])
            .style(style),
    ]
    .spacing(10)
    .align_y(Alignment::Center)
    .into()
}

fn seal(app: &App, encrypt: usize, reuse: usize) -> Element<'_, Message> {
    let title = if encrypt + reuse == 1 {
        "Seal 1 file?".to_string()
    } else {
        format!("Seal {} files?", encrypt + reuse)
    };

    let mut detail = column![].spacing(6);
    if encrypt > 0 {
        detail = detail.push(widgets::key_value(
            "Encrypted now",
            format!("{encrypt} file(s) — plaintext shredded immediately"),
        ));
    }
    if reuse > 0 {
        detail = detail.push(widgets::key_value(
            "Already sealed",
            format!("{reuse} file(s) — identical bytes, only the plaintext is shredded"),
        ));
    }
    if let Some(project) = app.detail_project_name() {
        detail = detail.push(widgets::key_value("Project", project));
    }

    let mut content = column![
        text(title).size(18).color(theme::text()),
        widgets::body(
            "Sealed files can only be reopened with your master password. projseal writes the encrypted blob first and deletes the plaintext only after the write is durable."
        ),
        container(detail).padding(12).style(theme::inset),
        widgets::banner(
            "If you lose your master password these files are gone. There is no recovery key.",
            theme::warn(),
        ),
    ]
    .spacing(14);

    if let Some(error) = &app.error {
        content = content.push(widgets::banner(error.clone(), theme::danger()));
    }

    content.push(footer("Cancel", "Seal & shred", theme::destructive)).into()
}

fn remove_project(app: &App, index: usize) -> Element<'_, Message> {
    let name = app
        .projects
        .get(index)
        .map(|project| project.name())
        .unwrap_or_else(|| "this project".to_string());

    let mut details = column![
        widgets::key_value("Sealed files stay", "yes, untouched in the project folder"),
        widgets::key_value("Plaintext", "untouched, wherever it is now"),
    ]
    .spacing(6);
    if let Some(project) = app.projects.get(index) {
        details = details.push(widgets::key_value(
            "Currently sealed",
            format!("{} file(s)", project.sealed_count()),
        ));
    }

    column![
        text(format!("Remove {name}?")).size(18).color(theme::text()),
        widgets::body(
            "The project is only removed from projseal's list. If it is unlocked right now, its plaintext is shredded first."
        ),
        container(details).padding(12).style(theme::inset),
        footer("Cancel", "Remove project", theme::destructive),
    ]
    .spacing(14)
    .into()
}

fn change_password(app: &App) -> Element<'_, Message> {
    let strength = &app.dialog_strength;
    let color = theme::strength_color(strength.score);

    let mut content = column![
        text("Change master password").size(18).color(theme::text()),
        widgets::body(
            "Your sealed files are not re-encrypted. projseal unwraps the vault key with the current password and wraps it again with the new one."
        ),
        text_input("Current master password", &app.dialog_current)
            .secure(!app.show_password)
            .on_input(Message::DialogCurrentPassword)
            .padding(10)
            .style(theme::input),
        text_input("New master password", &app.dialog_new)
            .secure(!app.show_password)
            .on_input(Message::DialogNewPassword)
            .padding(10)
            .style(theme::input),
        text_input("Repeat new master password", &app.dialog_confirm)
            .secure(!app.show_password)
            .on_input(Message::DialogConfirmPassword)
            .padding(10)
            .style(theme::input),
        row![
            widgets::strength_meter(strength.score).width(Length::Fixed(220.0)),
            text(strength.label.to_string()).size(11).color(color),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
        widgets::checklist_rows(&strength.checks),
        button(text(if app.show_password { "Hide passwords" } else { "Show passwords" }).size(11))
            .on_press(Message::TogglePasswordVisible)
            .padding([5, 10])
            .style(theme::subtle),
    ]
    .spacing(10);

    if let Some(error) = &app.dialog_error {
        content = content.push(widgets::banner(error.clone(), theme::danger()));
    }

    content
        .push(footer("Cancel", "Change password", theme::primary))
        .into()
}

fn delete_vault(app: &App) -> Element<'_, Message> {
    let sealed: usize = app.total_sealed();
    let mut content = column![
        text("Delete this vault?").size(18).color(theme::danger()),
        widgets::body(
            "This removes the vault configuration and the project registry from this machine. It cannot be undone."
        ),
        container(
            column![
                widgets::key_value("Projects forgotten", format!("{}", app.projects.len())),
                widgets::key_value("Sealed blobs on disk", format!("{sealed} file(s)")),
                widgets::key_value("Master password", "will no longer unlock anything"),
            ]
            .spacing(6),
        )
        .padding(12)
        .style(theme::inset),
        checkbox(app.delete_blobs)
            .label(if sealed == 0 {
                "Also delete projseal's folders inside the projects".to_string()
            } else {
                format!("Also delete the {sealed} sealed blob(s) from the projects")
            })
            .on_toggle(Message::ToggleDeleteBlobs),
        widgets::banner(
            "Keep the blobs and they become unreadable forever: the key that opens them only exists in this vault.",
            theme::warn(),
        ),
        text_input("Master password", &app.dialog_current)
            .secure(!app.show_password)
            .on_input(Message::DialogCurrentPassword)
            .on_submit(Message::DialogSubmit)
            .padding(10)
            .style(theme::input),
    ]
    .spacing(12);

    if let Some(error) = &app.dialog_error {
        content = content.push(widgets::banner(error.clone(), theme::danger()));
    }

    content
        .push(footer("Cancel", "Delete vault", theme::destructive))
        .into()
}
