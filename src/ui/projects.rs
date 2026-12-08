use iced::widget::{button, column, container, row, scrollable, text, text_input};
use iced::{Alignment, Element, Length};

use super::{theme, widgets};
use crate::app::{format_bytes, App, Message, ProjectItem, ProjectStatus};

pub fn view(app: &App) -> Element<'_, Message> {
    let headline = row![
        column![
            text("Projects").size(22).color(theme::text()),
            widgets::muted(
                "Each project keeps its own sealed blobs in its own folder. Nothing leaves this machine."
            ),
        ]
        .spacing(3)
        .width(Length::Fill),
        text_input("Search projects", &app.search)
            .on_input(Message::SearchChanged)
            .padding(9)
            .width(Length::Fixed(240.0))
            .style(theme::input),
        button(text("+ Add project").size(13))
            .on_press(Message::BrowseProject)
            .padding([9, 14])
            .style(theme::primary),
    ]
    .spacing(10)
    .align_y(Alignment::Center);

    let stats = row![
        widgets::stat_tile(format!("{}", app.projects.len()), "projects"),
        widgets::stat_tile(format!("{}", app.total_sealed()), "sealed files"),
        widgets::stat_tile(format_bytes(app.total_sealed_bytes()), "protected data"),
        widgets::stat_tile(
            format!("{}", app.open_plaintext()),
            "plaintext open right now"
        ),
    ]
    .spacing(10);

    let mut page = column![
        widgets::app_bar(app, widgets::Nav::Projects),
        headline,
        stats
    ]
    .spacing(18);

    if let Some(error) = &app.error {
        page = page.push(widgets::banner(error.clone(), theme::danger()));
    }
    if let Some(notice) = &app.notice {
        page = page.push(widgets::banner(notice.clone(), theme::accent()));
    }

    if app.is_busy() {
        page = page.push(widgets::activity(app.tick));
        if let Some(label) = app.busy_label() {
            page = page.push(widgets::muted(label));
        }
    }

    let filtered = app.filtered_projects();

    let body: Element<'_, Message> = if app.projects.is_empty() {
        widgets::empty_state(
            "No projects yet",
            "Add a folder and projseal lists every secret inside it — .env files, keys, keystores, credentials — before anything is sealed.",
            Some(("Choose a folder…", Message::BrowseProject)),
        )
    } else if filtered.is_empty() {
        widgets::empty_state(
            "Nothing matches that search",
            "Try a different project name or path.",
            None,
        )
    } else {
        let mut list = column![].spacing(10);
        for (position, project) in filtered {
            list = list.push(project_card(position, project));
        }
        scrollable(list).height(Length::Fill).into()
    };

    page = page.push(body);
    page = page.push(widgets::muted(format!(
        "Vault: {}",
        app.vault_path.to_string_lossy()
    )));

    container(page)
        .padding(26)
        .width(Length::Fill)
        .height(Length::Fill)
        .style(theme::page)
        .into()
}

fn project_card(position: usize, project: &ProjectItem) -> Element<'_, Message> {
    let status = match project.status() {
        ProjectStatus::Unlocked => widgets::pill("Unlocked — plaintext on disk", theme::warn()),
        ProjectStatus::Sealed => widgets::pill("Sealed", theme::accent()),
        ProjectStatus::Empty => widgets::pill("Nothing sealed", theme::info()),
    };

    let identity = column![
        row![text(project.name()).size(16).color(theme::text()), status]
            .spacing(10)
            .align_y(Alignment::Center),
        widgets::muted(project.index.root.to_string_lossy()),
    ]
    .spacing(5)
    .width(Length::Fill);

    let stats = column![
        text(format!("{} sealed", project.sealed_count()))
            .size(12)
            .color(theme::text()),
        widgets::muted(format_bytes(project.sealed_bytes())),
    ]
    .spacing(2)
    .width(Length::Fixed(94.0));

    let actions = row![
        button(text("Open").size(12))
            .on_press(Message::OpenProject(position))
            .padding([8, 16])
            .style(theme::primary),
        button(text("Remove").size(12))
            .on_press(Message::RequestRemoveProject(position))
            .padding([8, 12])
            .style(theme::ghost),
    ]
    .spacing(8);

    container(
        row![identity, stats, actions]
            .spacing(16)
            .align_y(Alignment::Center),
    )
    .padding(16)
    .width(Length::Fill)
    .style(theme::card)
    .into()
}
