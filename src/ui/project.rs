use iced::widget::{button, checkbox, column, container, row, scrollable, text, text_input};
use iced::{Alignment, Element, Font, Length};

use super::{theme, widgets};
use crate::app::{format_bytes, App, DetailState, Message, ProjectStatus, Tab};
use crate::scanner::walk::CandidateState;
use crate::vault::index::BuildMode;

pub fn view(app: &App, index: usize) -> Element<'_, Message> {
    let Some(project) = app.projects.get(index) else {
        return widgets::empty_state(
            "This project is gone",
            "It is no longer registered. Go back and add the folder again.",
            Some(("Back to projects", Message::BackToDashboard)),
        );
    };
    let Some(detail) = app.detail.as_ref() else {
        return widgets::empty_state(
            "Nothing open",
            "Pick a project from the dashboard.",
            Some(("Back to projects", Message::BackToDashboard)),
        );
    };

    let (label, color) = match project.status() {
        ProjectStatus::Sealed => ("Sealed", theme::accent()),
        ProjectStatus::Unlocked => ("Unlocked — plaintext on disk", theme::warn()),
        ProjectStatus::Empty => ("Nothing sealed", theme::info()),
    };

    let header = row![
        column![
            row![
                text(project.name()).size(20).color(theme::text()),
                widgets::pill(label, color),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
            text(project.index.root.to_string_lossy().to_string())
                .size(11)
                .color(theme::text_faint()),
        ]
        .spacing(3)
        .width(Length::Fill),
        button(text("Lock & shred").size(12))
            .on_press_maybe((project.unlocked && !app.is_busy()).then_some(Message::LockProject))
            .padding([8, 14])
            .style(theme::destructive),
    ]
    .spacing(12)
    .align_y(Alignment::Center);

    let mut tabs = row![].spacing(2);
    let pending = detail.pending_count();
    for (label, tab, badge) in [
        ("Files", Tab::Files, Some(pending)),
        ("Patterns", Tab::Patterns, None),
        ("Build", Tab::Build, None),
    ] {
        let label = match badge {
            Some(0) | None => label.to_string(),
            Some(count) => format!("{label} · {count}"),
        };
        tabs = tabs.push(
            button(text(label).size(12))
                .on_press(Message::SelectTab(tab))
                .padding([8, 14])
                .style(theme::tab(detail.tab == tab)),
        );
    }
    let tabs = container(tabs).padding(3).style(theme::segmented);

    let mut page = column![
        widgets::app_bar(app, widgets::Nav::Projects),
        header,
        tabs
    ]
    .spacing(16);

    if app.is_busy() {
        page = page.push(widgets::activity(app.tick));
        if let Some(label) = app.busy_label() {
            page = page.push(widgets::muted(label));
        }
    }
    if let Some(notice) = &app.notice {
        page = page.push(widgets::banner(notice.clone(), theme::accent()));
    }
    if let Some(error) = &app.error {
        page = page.push(widgets::banner(error.clone(), theme::danger()));
    }

    let body = match detail.tab {
        Tab::Files => files_tab(app, index, detail),
        Tab::Patterns => patterns_tab(detail),
        Tab::Build => build_tab(app, index, detail),
    };

    container(page.push(body))
        .padding(26)
        .width(Length::Fill)
        .height(Length::Fill)
        .style(theme::page)
        .into()
}

fn files_tab<'a>(app: &'a App, index: usize, detail: &'a DetailState) -> Element<'a, Message> {
    let project = &app.projects[index];
    let (selected_encrypt, selected_reuse) = detail.selected_counts();
    let pending = detail.pending_count();

    let toolbar = row![
        button(text("Scan project").size(12))
            .on_press_maybe((!app.is_busy()).then_some(Message::Scan))
            .padding([8, 14])
            .style(theme::primary),
        widgets::muted(
            "A scan only looks. Nothing is encrypted or deleted until you confirm."
        ),
        widgets::spacer(),
        widgets::pill(
            format!(
                "{} sealed · {}",
                project.sealed_count(),
                format_bytes(project.sealed_bytes())
            ),
            theme::accent(),
        ),
    ]
    .spacing(12)
    .align_y(Alignment::Center);

    let mut page = column![toolbar].spacing(12);

    // ---------------------------------------------------------- on-disk files
    if detail.candidates.is_empty() {
        // The single most important message in the app: what is on disk now,
        // stated in terms of the sealed inventory so the two can never disagree.
        let body = if project.sealed_count() == 0 {
            "projseal found nothing matching its allowlist in this folder. If a secret lives under an unusual name, add a glob or regex in the Patterns tab."
                .to_string()
        } else {
            format!(
                "Nothing readable is left on disk. All {} sealed file(s) in this project stay encrypted, and only a build or an explicit unlock brings them back.",
                project.sealed_count()
            )
        };
        page = page.push(widgets::empty_state(
            "No unprotected secrets on disk",
            &body,
            Some(("Scan again", Message::Scan)),
        ));
    } else {
        let new = detail.new_count();
        let changed = detail.changed_count();
        let identical = detail.identical_count();

        let mut badges: Vec<Element<'a, Message>> = Vec::new();
        if new > 0 {
            badges.push(widgets::pill(format!("{new} new"), theme::info()));
        }
        if changed > 0 {
            badges.push(widgets::pill(format!("{changed} changed"), theme::warn()));
        }
        if identical > 0 {
            badges.push(widgets::pill(
                format!("{identical} identical to sealed"),
                theme::accent(),
            ));
        }

        let mut list = column![].spacing(5);
        for (position, candidate) in detail.candidates.iter().enumerate() {
            let checked = detail.selected.get(position).copied().unwrap_or(false);
            let (state_label, state_color) = match candidate.state {
                CandidateState::New => ("new", theme::info()),
                CandidateState::Changed => ("changed", theme::warn()),
                CandidateState::Sealed => ("already sealed", theme::accent()),
            };
            list = list.push(
                container(
                    row![
                        checkbox(checked).on_toggle(move |_| Message::ToggleCandidate(position)),
                        text(candidate.rel.to_string_lossy().to_string())
                            .size(12)
                            .font(Font::MONOSPACE)
                            .color(theme::text())
                            .width(Length::Fill),
                        widgets::pill(state_label, state_color),
                        text(format_bytes(candidate.size))
                            .size(11)
                            .color(theme::text_faint())
                            .width(Length::Fixed(70.0)),
                    ]
                    .spacing(10)
                    .align_y(Alignment::Center),
                )
                .padding([6, 10])
                .width(Length::Fill)
                .style(theme::row),
            );
        }

        let mut card = column![
            row![
                text(format!("Found on disk — {} file(s)", detail.candidates.len()))
                    .size(14)
                    .color(theme::text()),
                widgets::spacer(),
                row(badges).spacing(6),
            ]
            .align_y(Alignment::Center),
            row![
                button(text("Select all").size(11))
                    .on_press(Message::SelectAll(true))
                    .padding([5, 9])
                    .style(theme::subtle),
                button(text("Select none").size(11))
                    .on_press(Message::SelectAll(false))
                    .padding([5, 9])
                    .style(theme::subtle),
                widgets::spacer(),
                widgets::muted(format!(
                    "{selected_encrypt} to encrypt · {selected_reuse} to shred only"
                )),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            scrollable(list).height(Length::Fixed(210.0)),
        ]
        .spacing(9);

        if pending == 0 {
            card = card.push(widgets::banner(
                "These files are byte-identical to what is already sealed. Sealing only shreds the readable copy — no encryption, no waiting.",
                theme::accent(),
            ));
        } else {
            card = card.push(widgets::banner(
                "Sealing encrypts each selected file with your vault key and shreds the plaintext immediately. Without your master password they cannot be recovered.",
                theme::warn(),
            ));
        }

        let seal_label = match (selected_encrypt, selected_reuse) {
            (0, 0) => "Seal selected".to_string(),
            (encrypt, 0) => format!("Seal & shred {encrypt} file(s)"),
            (0, reuse) => format!("Shred {reuse} identical copy(ies)"),
            (encrypt, reuse) => format!("Seal {encrypt} + shred {reuse} identical"),
        };

        let mut actions = row![widgets::spacer()];
        if project.unlocked {
            actions = actions.push(
                button(text("Lock & shred now").size(12))
                    .on_press_maybe((!app.is_busy()).then_some(Message::LockProject))
                    .padding([8, 14])
                    .style(theme::destructive),
            );
        }
        actions = actions.push(
            button(text(seal_label).size(12))
                .on_press_maybe(
                    ((selected_encrypt + selected_reuse) > 0 && !app.is_busy())
                        .then_some(Message::RequestSeal),
                )
                .padding([8, 16])
                .style(theme::primary),
        );
        card = card.push(actions);

        page = page.push(widgets::card(card));
    }

    // ------------------------------------------------------------- inventory
    let mut sealed: Vec<(String, String, u64, String)> = project
        .index
        .files
        .values()
        .map(|entry| {
            (
                entry.rel_path.to_string_lossy().into_owned(),
                entry.cipher.label().to_string(),
                entry.size,
                entry.content_hash.chars().take(10).collect(),
            )
        })
        .collect();
    sealed.sort_by(|a, b| a.0.cmp(&b.0));

    let inventory = if sealed.is_empty() {
        widgets::card(
            column![
                row![
                    text("Sealed files").size(14).color(theme::text()),
                    widgets::spacer(),
                    widgets::pill("0", theme::text_faint()),
                ]
                .align_y(Alignment::Center),
                widgets::muted(
                    "Nothing is sealed in this project yet. Scan it, review the list, then confirm what should be encrypted."
                ),
            ]
            .spacing(9),
        )
    } else {
        let mut rows = column![].spacing(4);
        for (rel, cipher, size, hash) in &sealed {
            rows = rows.push(
                row![
                    text(rel.clone())
                        .size(12)
                        .font(Font::MONOSPACE)
                        .color(theme::text())
                        .width(Length::Fill),
                    text(cipher.clone()).size(10).color(theme::text_faint()),
                    text(if hash.is_empty() {
                        "legacy".to_string()
                    } else {
                        hash.clone()
                    })
                    .size(10)
                    .font(Font::MONOSPACE)
                    .color(theme::text_faint()),
                    text(format_bytes(*size))
                        .size(11)
                        .color(theme::text_faint())
                        .width(Length::Fixed(64.0)),
                ]
                .spacing(12),
            );
        }

        widgets::card(
            column![
                row![
                    text("Sealed files").size(14).color(theme::text()),
                    widgets::spacer(),
                    widgets::pill(format!("{}", sealed.len()), theme::accent()),
                ]
                .align_y(Alignment::Center),
                scrollable(rows).height(Length::Fixed(220.0)),
                widgets::muted(
                    "One blob per secret in this project's .projseal folder. Nothing is duplicated outside your own folders."
                ),
            ]
            .spacing(10),
        )
    };

    page.push(inventory).into()
}

fn patterns_tab(detail: &DetailState) -> Element<'_, Message> {
    let mut content = column![
        widgets::section_label("Project-specific patterns"),
        text("Extra sensitivity patterns").size(14).color(theme::text()),
        widgets::muted(
            "The built-in allowlist already covers .env files, key material, keystores and common credential names. Add project-specific matches here, comma separated."
        ),
        text_input("Extra globs, e.g. secrets/*, *.vault", &detail.globs_input)
            .on_input(Message::GlobsChanged)
            .padding(10)
            .style(theme::input),
        text_input("Extra regexes, e.g. .*_prod\\.ya?ml$", &detail.regexes_input)
            .on_input(Message::RegexesChanged)
            .padding(10)
            .style(theme::input),
    ]
    .spacing(11);

    if let Some(status) = &detail.patterns_status {
        let tone = if status.starts_with("Invalid") {
            theme::danger()
        } else {
            theme::accent()
        };
        content = content.push(widgets::banner(status.clone(), tone));
    }

    content = content.push(
        row![
            button(text("Save patterns").size(12))
                .on_press(Message::SavePatterns)
                .padding([8, 14])
                .style(theme::primary),
            widgets::muted("Patterns are validated before they are saved."),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    );

    widgets::card(content)
}

fn build_tab<'a>(app: &'a App, index: usize, detail: &'a DetailState) -> Element<'a, Message> {
    let project = &app.projects[index];
    let is_auto = detail.build_mode == BuildMode::Auto;

    let mut mode_row = row![].spacing(2);
    for (label, mode) in [("Auto", BuildMode::Auto), ("Manual", BuildMode::Manual)] {
        mode_row = mode_row.push(
            button(text(label).size(12))
                .on_press(Message::BuildModeChanged(mode))
                .padding([8, 16])
                .style(theme::tab(detail.build_mode == mode)),
        );
    }

    // Three-step explainer: the whole point of the feature in one glance.
    let steps = row![
        flow_step("01", "Decrypt", "Sealed files come back into place."),
        flow_step("02", "Build", "Your command runs with secrets available."),
        flow_step("03", "Shred", "Plaintext is wiped on exit, always."),
    ]
    .spacing(10);

    let intro = column![
        row![
            text("Run a build with secrets in place").size(14).color(theme::text()),
            widgets::spacer(),
            container(mode_row).padding(3).style(theme::segmented),
        ]
        .align_y(Alignment::Center)
        .spacing(10),
        widgets::muted(if is_auto {
            "Auto mode decrypts the sealed files, runs your command and streams the output here. The moment the process exits — success, failure, panic or cancel — everything is re-sealed and shredded."
        } else {
            "Manual mode decrypts the project and leaves it readable while you work in your own terminal. Press Lock & shred (or close the app) and projseal re-seals everything, skipping files that did not change."
        }),
        steps,
        widgets::muted(format!(
            "{} sealed file(s) available · sealed with {}",
            project.sealed_count(),
            app.cipher().label()
        )),
    ]
    .spacing(10);

    let mut preset_buttons: Vec<Element<'_, Message>> = Vec::new();
    for (label, command) in &detail.presets {
        preset_buttons.push(
            button(text(label.clone()).size(11))
                .on_press(Message::UseBuildPreset(command.clone()))
                .padding([5, 10])
                .style(theme::tab(detail.command_input == *command))
                .into(),
        );
    }

    let mut content = column![
        intro,
        widgets::section_label("Build command"),
        text_input("e.g. cargo build", &detail.command_input)
            .on_input(Message::BuildCommandChanged)
            .padding(10)
            .style(theme::input)
            .font(Font::MONOSPACE),
    ]
    .spacing(11);

    if !preset_buttons.is_empty() {
        content = content.push(row(preset_buttons).spacing(6).wrap());
    }

    let actions = if is_auto {
        row![
            button(text("Run build").size(12))
                .on_press_maybe(
                    (!app.is_busy() && !project.unlocked && project.sealed_count() > 0)
                        .then_some(Message::RunBuild)
                )
                .padding([8, 16])
                .style(theme::primary),
            button(text("Lock & shred").size(12))
                .on_press_maybe(project.unlocked.then_some(Message::LockProject))
                .padding([8, 12])
                .style(theme::destructive),
            widgets::muted(if project.sealed_count() == 0 {
                "Seal a file first, then a build has something to unlock."
            } else {
                "Output streams into the console below."
            }),
        ]
        .spacing(12)
        .align_y(Alignment::Center)
    } else {
        row![
            button(text("Unlock (decrypt)").size(12))
                .on_press_maybe(
                    (!project.unlocked && !app.is_busy() && project.sealed_count() > 0)
                        .then_some(Message::UnlockProject)
                )
                .padding([8, 16])
                .style(theme::primary),
            button(text("Lock & shred").size(12))
                .on_press_maybe(
                    (project.unlocked && !app.is_busy()).then_some(Message::LockProject)
                )
                .padding([8, 12])
                .style(theme::destructive),
            widgets::muted(if project.unlocked {
                "Plaintext is on disk right now. Lock when you are done."
            } else {
                "Build in your own terminal between unlock and lock."
            }),
        ]
        .spacing(12)
        .align_y(Alignment::Center)
    };
    content = content.push(actions);

    if let Some(status) = &detail.build_status {
        content = content.push(widgets::muted(status.clone()));
    }
    if let Some(status) = &detail.manual_status {
        content = content.push(widgets::banner(status.clone(), theme::info()));
    }

    let card = widgets::card(content);

    if detail.build_log.is_empty() {
        return card;
    }

    let mut log = column![].spacing(1);
    for line in &detail.build_log {
        let color = if line.starts_with("error") || line.contains("error[") {
            theme::danger()
        } else if line.starts_with("warning") {
            theme::warn()
        } else {
            theme::text_dim()
        };
        log = log.push(
            text(line.clone())
                .size(11)
                .font(Font::MONOSPACE)
                .color(color),
        );
    }

    column![
        card,
        widgets::card(
            column![
                row![
                    widgets::section_label("Build output"),
                    widgets::spacer(),
                    widgets::muted(format!("{} lines", detail.build_log.len())),
                ]
                .align_y(Alignment::Center),
                container(scrollable(log).height(Length::Fixed(260.0)))
                    .padding(10)
                    .width(Length::Fill)
                    .style(|_| container::Style {
                        background: Some(theme::bg().into()),
                        border: iced::Border {
                            radius: 8.0.into(),
                            width: 1.0,
                            color: theme::border(),
                        },
                        ..container::Style::default()
                    }),
            ]
            .spacing(8),
        ),
    ]
    .spacing(14)
    .into()
}

fn flow_step(number: &'static str, title: &'static str, body: &'static str) -> Element<'static, Message> {
    container(
        row![
            container(text(number.to_string()).size(10).color(theme::accent()))
                .width(Length::Fixed(20.0)),
            column![
                text(title.to_string()).size(12).color(theme::text()),
                text(body.to_string()).size(11).color(theme::text_faint()),
            ]
            .spacing(2),
        ]
        .spacing(6),
    )
    .padding([9, 11])
    .width(Length::Fill)
    .style(theme::inset)
    .into()
}
