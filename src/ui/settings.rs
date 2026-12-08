//! Settings: vault facts, cryptography choices and the destructive actions.

use iced::widget::{button, column, container, row, scrollable, text};
use iced::{Alignment, Element, Length};

use super::{theme, widgets};
use crate::app::{format_bytes, App, Message, SettingsTab, APP_NAME, APP_VERSION};
use crate::crypto::algo::Algorithm;
use crate::crypto::kdf::PRESETS;
use crate::vault::index::PROJSEAL_DIR;

pub fn view(app: &App) -> Element<'_, Message> {
    let mut tabs = row![].spacing(2);
    for (label, tab) in [
        ("General", SettingsTab::General),
        ("Cryptography", SettingsTab::Crypto),
        ("Security", SettingsTab::Security),
    ] {
        tabs = tabs.push(
            button(text(label).size(12))
                .on_press(Message::SelectSettingsTab(tab))
                .padding([8, 14])
                .style(theme::tab(app.settings_tab == tab)),
        );
    }

    let body = match app.settings_tab {
        SettingsTab::General => general(app),
        SettingsTab::Crypto => crypto(app),
        SettingsTab::Security => security(app),
    };

    let mut page = column![
        widgets::app_bar(app, widgets::Nav::Settings),
        container(tabs).padding(3).style(theme::segmented)
    ]
    .spacing(16);
    if let Some(notice) = &app.notice {
        page = page.push(widgets::banner(notice.clone(), theme::accent()));
    }
    if let Some(error) = &app.error {
        page = page.push(widgets::banner(error.clone(), theme::danger()));
    }
    if app.is_busy() {
        page = page.push(widgets::activity(app.tick));
        if let Some(label) = app.busy_label() {
            page = page.push(widgets::muted(label));
        }
    }
    page = page.push(scrollable(body).height(Length::Fill));

    container(page)
        .padding(26)
        .width(Length::Fill)
        .height(Length::Fill)
        .style(theme::page)
        .into()
}

fn general(app: &App) -> Element<'_, Message> {
    let kdf = app.kdf();

    let vault_card = widgets::card(
        column![
            widgets::section_label("Vault"),
            widgets::key_value_mono("Configuration", app.vault_path.to_string_lossy()),
            widgets::key_value("Key derivation", "Argon2id (memory-hard, OWASP-recommended)"),
            widgets::key_value(
                "KDF parameters",
                format!(
                    "{} MiB memory · {} passes · {} lanes",
                    kdf.memory_mib(),
                    kdf.t_cost,
                    kdf.p_cost
                ),
            ),
            widgets::key_value("Default cipher", app.cipher().label()),
            widgets::key_value_mono("Blobs", format!("<project>/{PROJSEAL_DIR}/blobs")),
            widgets::muted(
                "One random data key per vault encrypts every file; your master password only wraps that key. That is why changing the password is instant and why sealing a hundred files costs one Argon2id run."
            ),
        ]
        .spacing(11),
    );

    let stats_card = widgets::card(
        column![
            widgets::section_label("What this vault protects"),
            row![
                widgets::stat_tile(format!("{}", app.projects.len()), "projects"),
                widgets::stat_tile(format!("{}", app.total_sealed()), "sealed files"),
                widgets::stat_tile(format_bytes(app.total_sealed_bytes()), "protected data"),
                widgets::stat_tile(format!("{}", app.open_plaintext()), "plaintext open now"),
            ]
            .spacing(10),
        ]
        .spacing(12),
    );

    let actions_card = widgets::card(
        column![
            widgets::section_label("Common actions"),
            row![
                button(text("Add a project").size(12))
                    .on_press(Message::BrowseProject)
                    .padding([8, 14])
                    .style(theme::primary),
                button(text("Change master password…").size(12))
                    .on_press_maybe(
                        (!app.is_busy()).then_some(Message::RequestChangePassword)
                    )
                    .padding([8, 12])
                    .style(theme::ghost),
                button(text("Open config folder").size(12))
                    .on_press(Message::OpenVaultFolder)
                    .padding([8, 12])
                    .style(theme::ghost),
                button(text("Lock vault now").size(12))
                    .on_press_maybe((!app.is_busy()).then_some(Message::LockVault))
                    .padding([8, 12])
                    .style(theme::destructive),
            ]
            .spacing(8)
            .wrap(),
        ]
        .spacing(12),
    );

    column![vault_card, stats_card, actions_card]
        .spacing(14)
        .into()
}

fn crypto(app: &App) -> Element<'_, Message> {
    let mut cipher_rows = column![].spacing(8);
    for cipher in Algorithm::ALL {
        let selected = app.cipher() == cipher;
        let speed = app.bench.as_ref().and_then(|report| {
            report
                .ciphers
                .iter()
                .find(|bench| bench.cipher == cipher)
                .map(|bench| bench.mib_per_sec)
        });
        cipher_rows = cipher_rows.push(choice_row(
            cipher.label(),
            cipher.blurb(),
            speed.map(|mib| format!("{mib:.0} MiB/s")),
            selected,
            Message::ChooseCipher(cipher),
        ));
    }

    let cipher_card = widgets::card(
        column![
            widgets::section_label("Cipher for new seals"),
            widgets::muted(
                "Each sealed file records the cipher it used, so changing this never breaks existing blobs. All four are 256-bit authenticated encryption from RustCrypto."
            ),
            cipher_rows,
        ]
        .spacing(11),
    );

    let current_kdf = app.kdf();
    let mut kdf_rows = column![].spacing(8);
    for preset in PRESETS.iter() {
        let selected = preset.params.matches(&current_kdf);
        let measured = app.bench.as_ref().and_then(|report| {
            report
                .kdf
                .iter()
                .find(|bench| bench.params.matches(&preset.params))
                .map(|bench| bench.millis)
        });
        kdf_rows = kdf_rows.push(choice_row(
            preset.label,
            preset.blurb,
            measured.map(|millis| format!("{millis:.0} ms")),
            selected,
            Message::ChooseKdf(preset.params),
        ));
    }

    let kdf_card = widgets::card(
        column![
            widgets::section_label("Key derivation"),
            widgets::muted(
                "Argon2id turns your master password into the key that wraps the vault key. Changing the profile re-wraps 32 bytes — no sealed file is touched, so it is instant and interruption-safe."
            ),
            kdf_rows,
        ]
        .spacing(11),
    );

    let mut bench_card = column![
        row![
            text("Benchmark this machine").size(14).color(theme::text()),
            widgets::spacer(),
            button(text(if app.bench.is_some() { "Re-run" } else { "Run benchmark" }).size(12))
                .on_press_maybe((!app.is_busy()).then_some(Message::RunBenchmark))
                .padding([8, 14])
                .style(theme::primary),
        ]
        .align_y(Alignment::Center)
        .spacing(10),
        widgets::muted(
            "Measures the real cost of each Argon2id profile and each cipher on this hardware, so the defaults are grounded in your machine instead of a table copied from the internet."
        ),
    ]
    .spacing(10);

    if app.is_busy() {
        bench_card = bench_card.push(widgets::activity(app.tick));
    }

    if let Some(report) = &app.bench {
        let mut rows = column![].spacing(3);
        for bench in &report.kdf {
            rows = rows.push(bench_row(
                &format!("Argon2id · {}", bench.label),
                format!("{:.0} ms per unlock", bench.millis),
            ));
        }
        for bench in &report.ciphers {
            rows = rows.push(bench_row(
                bench.cipher.label(),
                format!("{:.0} MiB/s", bench.mib_per_sec),
            ));
        }
        bench_card = bench_card
            .push(container(rows).padding(10).style(theme::inset))
            .push(
                row![
                    button(text("Apply recommended KDF").size(11))
                        .on_press(Message::ApplyBenchmarkedKdf)
                        .padding([6, 12])
                        .style(theme::subtle),
                    button(text("Use fastest cipher").size(11))
                        .on_press(Message::UseFastestCipher)
                        .padding([6, 12])
                        .style(theme::subtle),
                ]
                .spacing(8),
            );
    }

    column![cipher_card, kdf_card, widgets::card(bench_card)]
        .spacing(14)
        .into()
}

fn security(app: &App) -> Element<'_, Message> {
    let password_card = widgets::card(
        column![
            widgets::section_label("Master password"),
            text("Change your master password").size(14).color(theme::text()),
            widgets::muted(
                "You will need the current password. New passwords are checked with a live strength meter and a dictionary model before they are accepted."
            ),
            row![
                button(text("Change master password…").size(12))
                    .on_press_maybe((!app.is_busy()).then_some(Message::RequestChangePassword))
                    .padding([8, 14])
                    .style(theme::primary),
                widgets::muted(format!(
                    "Wraps the vault key again — {} sealed file(s) stay untouched.",
                    app.total_sealed()
                )),
            ]
            .spacing(12)
            .align_y(Alignment::Center),
        ]
        .spacing(11),
    );

    let session_card = widgets::card(
        column![
            widgets::section_label("Session"),
            widgets::muted(
                "Locking re-seals and shreds every decrypted file (unchanged files skip all encryption), then clears the key from memory. projseal does the same when the window closes."
            ),
            row![
                button(text("Lock vault now").size(12))
                    .on_press_maybe((!app.is_busy()).then_some(Message::LockVault))
                    .padding([8, 14])
                    .style(theme::destructive),
                widgets::muted(format!(
                    "{} plaintext file(s) open across {} project(s).",
                    app.open_plaintext(),
                    app.open_projects()
                )),
            ]
            .spacing(12)
            .align_y(Alignment::Center),
        ]
        .spacing(11),
    );

    let delete_card = widgets::card(
        column![
            widgets::section_label("Delete vault"),
            text("Delete this vault").size(14).color(theme::danger()),
            widgets::muted(
                "Removes the vault configuration and the project registry from this machine. You choose whether the sealed blobs inside the projects are deleted too. Files projseal never touched are left exactly as they are."
            ),
            widgets::banner(
                "If the vault is deleted but blobs are kept, those blobs can never be decrypted again.",
                theme::warn(),
            ),
            row![button(text("Delete vault…").size(12))
                .on_press_maybe((!app.is_busy()).then_some(Message::RequestDeleteVault))
                .padding([8, 14])
                .style(theme::destructive),],
        ]
        .spacing(11),
    );

    let about_card = widgets::card(
        column![
            widgets::section_label("About"),
            widgets::key_value("Application", format!("{APP_NAME} {APP_VERSION}")),
            widgets::muted(
                "Scan-then-confirm by design: projseal never deletes a file you have not explicitly confirmed, never touches paths outside a project folder, and never reports a file it cannot prove lives inside that folder."
            ),
        ]
        .spacing(10),
    );

    column![password_card, session_card, delete_card, about_card]
        .spacing(14)
        .into()
}

/// One selectable option row with a right-aligned measurement.
fn choice_row(
    label: &str,
    blurb: &str,
    measurement: Option<String>,
    selected: bool,
    message: Message,
) -> Element<'static, Message> {
    container(
        row![
            column![
                text(label.to_string()).size(13).color(theme::text()),
                text(blurb.to_string()).size(11).color(theme::text_dim()),
            ]
            .spacing(3)
            .width(Length::Fill),
            text(measurement.unwrap_or_else(|| "—".to_string()))
                .size(11)
                .color(theme::text_faint())
                .width(Length::Fixed(84.0)),
            button(text(if selected { "Selected" } else { "Use" }).size(11))
                .on_press_maybe((!selected).then_some(message))
                .padding([6, 12])
                .style(if selected { theme::ghost } else { theme::primary }),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    )
    .padding([10, 12])
    .width(Length::Fill)
    .style(move |_| container::Style {
        background: Some(if selected {
            theme::with_alpha(theme::accent(), 0.08)
        } else {
            theme::surface_alt()
        }
        .into()),
        border: iced::Border {
            radius: 8.0.into(),
            width: 1.0,
            color: if selected {
                theme::with_alpha(theme::accent(), 0.4)
            } else {
                theme::border()
            },
        },
        ..container::Style::default()
    })
    .into()
}

fn bench_row(label: &str, value: String) -> Element<'static, Message> {
    row![
        text(label.to_string())
            .size(11)
            .color(theme::text_dim())
            .width(Length::Fill),
        text(value).size(11).color(theme::text_faint()),
    ]
    .spacing(12)
    .into()
}
