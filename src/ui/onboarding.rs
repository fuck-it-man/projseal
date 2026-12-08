use iced::widget::{button, column, container, row, text, text_input};
use iced::{Alignment, Border, Element, Length};

use super::{theme, widgets};
use crate::app::{App, Message, OnboardStep, MIN_PASSWORD_LEN};
use crate::crypto::algo::Algorithm;

const STEPS: [(&str, &str); OnboardStep::COUNT] = [
    ("Welcome", "What projseal does"),
    ("Master password", "One key for every project"),
    ("Cipher", "Pick and benchmark"),
    ("First project", "Pick a folder to protect"),
    ("Builds", "Secrets for the length of a build"),
];

pub fn view(app: &App) -> Element<'_, Message> {
    let step = app.onboard_step.index();
    let body = match app.onboard_step {
        OnboardStep::Welcome => welcome(),
        OnboardStep::Password => password_step(app),
        OnboardStep::Cipher => cipher_step(app),
        OnboardStep::FirstProject => first_project(app),
        OnboardStep::Build => build_step(app),
    };

    let rail = container(
        column![
            widgets::wordmark(22.0),
            widgets::vspace(6.0),
            text("A local vault for the secrets that live inside your projects.")
                .size(12)
                .color(theme::text_dim()),
            widgets::vspace(20.0),
            step_list(step),
        ]
        .spacing(4),
    )
    .padding(26)
    .width(Length::Fixed(300.0))
    .height(Length::Fill)
    .style(|_| container::Style {
        background: Some(theme::bg_soft().into()),
        border: Border {
            radius: 14.0.into(),
            width: 1.0,
            color: theme::border(),
        },
        ..container::Style::default()
    });

    container(
        row![
            rail,
            container(body).padding(26).width(Length::Fill).center_y(Length::Fill),
        ]
        .spacing(26)
        .align_y(Alignment::Center),
    )
    .padding(30)
    .width(Length::Fill)
    .height(Length::Fill)
    .center_y(Length::Fill)
    .style(theme::page)
    .into()
}

fn step_list(active: usize) -> Element<'static, Message> {
    let mut list = column![].spacing(10);
    for (index, (label, hint)) in STEPS.iter().enumerate() {
        let done = index < active;
        let is_active = index == active;
        let tone = if is_active {
            theme::accent()
        } else if done {
            theme::text_dim()
        } else {
            theme::text_faint()
        };
        list = list.push(
            row![
                container(text(if done { "✓" } else { "•" }.to_string()).size(11).color(tone))
                    .width(Length::Fixed(16.0)),
                column![
                    text(label.to_string()).size(12).color(tone),
                    text(hint.to_string()).size(10).color(theme::text_faint()),
                ]
                .spacing(1),
            ]
            .spacing(6)
            .align_y(Alignment::Start),
        );
    }
    list.into()
}

fn welcome() -> Element<'static, Message> {
    let steps = column![
        step_card(
            "01",
            "Scan",
            "Point projseal at a project. It finds .env files, private keys, keystores and credentials — and only lists them."
        ),
        step_card(
            "02",
            "Seal",
            "On your confirmation each file is encrypted with Argon2id + a modern AEAD cipher, then the plaintext is shredded."
        ),
        step_card(
            "03",
            "Build & shred",
            "Run your build: secrets exist on disk only for its lifetime and are wiped again whatever happens."
        ),
    ]
    .spacing(10);

    let mut content = column![
        widgets::progress_dots(0, OnboardStep::COUNT),
        widgets::vspace(10.0),
        text("Never commit a secret again.").size(30).color(theme::text()),
        text(
            "projseal keeps sensitive files encrypted in place, inside your own folders. Nothing leaves this machine."
        )
        .size(13)
        .color(theme::text_dim()),
        widgets::vspace(8.0),
        steps,
    ]
    .spacing(12)
    .align_x(Alignment::Start);

    content = content.push(
        button(text("Get started").size(14))
            .on_press(Message::OnboardNext)
            .padding([11, 20])
            .style(theme::primary),
    );

    container(content)
        .padding(0)
        .width(Length::Fixed(620.0))
        .into()
}

fn step_card(number: &'static str, title: &'static str, body: &'static str) -> Element<'static, Message> {
    container(
        row![
            container(text(number.to_string()).size(11).color(theme::accent()))
                .width(Length::Fixed(28.0)),
            column![
                text(title.to_string()).size(14).color(theme::text()),
                text(body.to_string()).size(12).color(theme::text_dim()),
            ]
            .spacing(3),
        ]
        .spacing(8),
    )
    .padding([12, 14])
    .width(Length::Fill)
    .style(theme::inset)
    .into()
}

fn password_step(app: &App) -> Element<'_, Message> {
    let strength = &app.strength;
    let color = theme::strength_color(strength.score);
    let valid = app.password.len() >= MIN_PASSWORD_LEN && app.password == app.password_confirm;

    let mut content = column![
        widgets::progress_dots(1, OnboardStep::COUNT),
        widgets::vspace(10.0),
        text("Create your master password").size(26).color(theme::text()),
        text("One password protects every project on this machine. It is never stored anywhere."),
        widgets::vspace(6.0),
        container(
            column![
                text_input("Master password", &app.password)
                    .secure(!app.show_password)
                    .on_input(Message::PasswordChanged)
                    .padding(11)
                    .style(theme::input)
                    .width(Length::Fill),
                text_input("Repeat master password", &app.password_confirm)
                    .secure(!app.show_password)
                    .on_input(Message::PasswordConfirmChanged)
                    .on_submit(Message::CreateVault)
                    .padding(11)
                    .style(theme::input)
                    .width(Length::Fill),
                row![
                    widgets::strength_meter(strength.score).width(Length::Fixed(240.0)),
                    text(strength.label.to_string()).size(11).color(color),
                    text(format!("· offline crack time {}", strength.crack_time))
                        .size(11)
                        .color(theme::text_faint()),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
                widgets::checklist_rows(&strength.checks),
            ]
            .spacing(12),
        )
        .padding(18)
        .width(Length::Fill)
        .style(theme::card),
        widgets::banner(
            "There is no recovery. If you forget this password, sealed files stay sealed forever.",
            theme::warn(),
        ),
    ]
    .spacing(12)
    .align_x(Alignment::Start);

    if let Some(warning) = &strength.warning {
        content = content.push(widgets::muted(format!("Hint: {warning}")));
    } else if let Some(suggestion) = strength.suggestions.first() {
        content = content.push(widgets::muted(format!("Hint: {suggestion}")));
    }

    if let Some(error) = &app.error {
        content = content.push(widgets::banner(error.clone(), theme::danger()));
    }

    if app.is_busy() {
        content = content.push(widgets::activity(app.tick));
        if let Some(label) = app.busy_label() {
            content = content.push(widgets::muted(label));
        }
    }

    content = content.push(
        row![
            button(text("Back").size(13))
                .on_press(Message::OnboardBack)
                .padding([10, 16])
                .style(theme::ghost),
            button(text(if app.show_password { "Hide" } else { "Show" }).size(13))
                .on_press(Message::TogglePasswordVisible)
                .padding([10, 16])
                .style(theme::ghost),
            button(text("Create vault").size(13))
                .on_press_maybe(valid.then_some(Message::CreateVault))
                .padding([10, 18])
                .style(theme::primary),
        ]
        .spacing(10),
    );

    container(content).width(Length::Fixed(620.0)).into()
}

fn cipher_step(app: &App) -> Element<'_, Message> {
    let selected = app.cipher();

    let mut ciphers: Vec<Element<'_, Message>> = Vec::with_capacity(Algorithm::ALL.len());
    for cipher in Algorithm::ALL {
        let in_use = cipher == selected;
        let tone = if in_use { theme::accent() } else { theme::border() };
        let speed = app.bench.as_ref().and_then(|report| {
            report
                .ciphers
                .iter()
                .find(|bench| bench.cipher == cipher)
                .map(|bench| bench.mib_per_sec)
        });
        let fastest = app
            .bench
            .as_ref()
            .and_then(crate::crypto::bench::BenchReport::fastest)
            == Some(cipher);

        let mut badges: Vec<Element<'_, Message>> = vec![text(cipher.label().to_string())
            .size(13)
            .color(theme::text())
            .into()];
        if fastest {
            badges.push(widgets::pill("fastest here", theme::info()));
        }
        if in_use {
            badges.push(widgets::pill("selected", theme::accent()));
        }

        ciphers.push(
            container(
                row![
                    column![
                        row(badges).spacing(6).align_y(Alignment::Center),
                        text(cipher.blurb().to_string())
                            .size(11)
                            .color(theme::text_dim()),
                    ]
                    .spacing(3)
                    .width(Length::Fill),
                    column![
                        text(match speed {
                            Some(mib) => format!("{mib:.0} MiB/s"),
                            None => "—".to_string(),
                        })
                        .size(11)
                        .color(theme::text_faint()),
                    ]
                    .width(Length::Fixed(70.0)),
                    button(text(if in_use { "In use" } else { "Use" }).size(11))
                        .on_press_maybe((!in_use).then_some(Message::ChooseCipher(cipher)))
                        .padding([5, 11])
                        .style(if in_use { theme::ghost } else { theme::subtle }),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            )
            .padding([9, 12])
            .width(Length::Fill)
            .style(move |_| container::Style {
                background: Some(if in_use {
                    theme::with_alpha(theme::accent(), 0.08)
                } else {
                    theme::surface_alt()
                }
                .into()),
                border: Border {
                    radius: 9.0.into(),
                    width: 1.0,
                    color: tone,
                },
                ..container::Style::default()
            })
            .into(),
        );
    }

    let mut bench_card = column![
        row![
            text("Which is fastest on this machine?").size(13).color(theme::text()),
            widgets::spacer(),
            button(text(if app.bench.is_some() { "Re-run" } else { "Benchmark" }).size(11))
                .on_press_maybe((!app.is_busy()).then_some(Message::RunBenchmark))
                .padding([5, 11])
                .style(theme::ghost),
        ]
        .align_y(Alignment::Center),
        widgets::muted(
            "Encrypts and decrypts real data for about a second, on your hardware. The result only decides the default — every blob records the cipher it used, so you can change this later without breaking anything."
        ),
    ]
    .spacing(8);

    if app.is_busy() {
        bench_card = bench_card.push(widgets::activity(app.tick));
    }

    if let Some(report) = &app.bench {
        let mut rows = column![].spacing(3);
        for bench in &report.kdf {
            rows = rows.push(
                row![
                    text(format!("Argon2id · {}", bench.label))
                        .size(11)
                        .color(theme::text_dim())
                        .width(Length::Fill),
                    text(format!("{:.0} ms per unlock", bench.millis))
                        .size(11)
                        .color(theme::text_faint()),
                ]
                .spacing(10),
            );
        }
        bench_card = bench_card.push(container(rows).padding(9).style(theme::inset));
        bench_card = bench_card.push(
            row![
                button(text("Use the fastest cipher").size(11))
                    .on_press(Message::UseFastestCipher)
                    .padding([5, 11])
                    .style(theme::subtle),
                button(text("Apply recommended KDF").size(11))
                    .on_press(Message::ApplyBenchmarkedKdf)
                    .padding([5, 11])
                    .style(theme::subtle),
            ]
            .spacing(8),
        );
    }

    let content = column![
        widgets::progress_dots(2, OnboardStep::COUNT),
        widgets::vspace(10.0),
        text("Choose how your secrets are sealed").size(26).color(theme::text()),
        text(
            "Every file is encrypted with a 256-bit key from RustCrypto and authenticated, so tampering is detected too. All four choices are strong; pick on speed."
        )
        .size(13)
        .color(theme::text_dim()),
        widgets::vspace(4.0),
        container(column(ciphers).spacing(7))
            .padding(14)
            .width(Length::Fill)
            .style(theme::card),
        container(bench_card)
            .padding(14)
            .width(Length::Fill)
            .style(theme::card),
        widgets::banner(
            "Changing the cipher later only affects newly sealed files. Existing blobs keep opening with the cipher they were sealed with.",
            theme::info(),
        ),
        row![
            button(text("Back").size(13))
                .on_press(Message::OnboardBack)
                .padding([10, 16])
                .style(theme::ghost),
            button(text("Continue").size(13))
                .on_press(Message::OnboardNext)
                .padding([10, 18])
                .style(theme::primary),
        ]
        .spacing(10),
    ]
    .spacing(12);

    container(content).width(Length::Fixed(620.0)).into()
}

fn first_project(app: &App) -> Element<'_, Message> {
    let mut content = column![
        widgets::progress_dots(3, OnboardStep::COUNT),
        widgets::vspace(10.0),
        text("Add your first project").size(26).color(theme::text()),
        text(
            "Choose a folder. projseal scans it and shows you exactly what it would seal — nothing is encrypted or deleted without your confirmation."
        )
        .size(13)
        .color(theme::text_dim()),
        widgets::vspace(6.0),
        container(
            column![
                widgets::section_label("What gets protected"),
                widgets::key_value("Environment files", ".env, .env.local, .env.production"),
                widgets::key_value("Keys & certificates", "*.pem, *.key, *.p12, id_rsa, id_ed25519"),
                widgets::key_value("Credentials", "credentials.json, .npmrc, .netrc, kubeconfig"),
                widgets::key_value("Anything you add", "custom globs and regexes, per project"),
            ]
            .spacing(8),
        )
        .padding(18)
        .width(Length::Fill)
        .style(theme::card),
    ]
    .spacing(12);

    if let Some(error) = &app.error {
        content = content.push(widgets::banner(error.clone(), theme::danger()));
    }
    content = content.push(
        row![
            button(text("Choose folder…").size(13))
                .on_press(Message::BrowseProject)
                .padding([10, 18])
                .style(theme::primary),
            button(text("Skip for now").size(13))
                .on_press(Message::SkipFirstProject)
                .padding([10, 16])
                .style(theme::ghost),
        ]
        .spacing(10),
    );

    container(content).width(Length::Fixed(620.0)).into()
}

fn build_step(app: &App) -> Element<'_, Message> {
    let project = app
        .detail
        .as_ref()
        .and_then(|detail| app.projects.get(detail.project))
        .map(|project| project.name());
    let mut content = column![
        widgets::progress_dots(4, OnboardStep::COUNT),
        widgets::vspace(10.0),
        text("Builds without plaintext lying around").size(26).color(theme::text()),
        text(
            "The build tab is where the vault pays off: your secrets come back just long enough for the build to use them."
        )
        .size(13)
        .color(theme::text_dim()),
        widgets::vspace(4.0),
        mode_card(
            "Auto (recommended)",
            "Press Run build. projseal decrypts the sealed files, streams your build command output, then re-seals and shreds everything the moment the process exits — success, failure, panic or cancel.",
            theme::accent(),
        ),
        mode_card(
            "Manual",
            "Decrypt the project, build in your own terminal, then press Lock & shred. projseal also locks when the window closes, so nothing is left in the clear.",
            theme::info(),
        ),
        widgets::banner(
            "The command is stored per project (cargo build, npm run build, make, …). projseal detects one for you when you add a folder.",
            theme::info(),
        ),
    ]
    .spacing(12);

    if let Some(name) = &project {
        content = content.push(widgets::muted(format!("Ready to open: {name}")));
    }

    content = content.push(
        row![
            button(text("Lock & shred").size(12))
                .on_press(Message::LockProject)
                .padding([9, 14])
                .style(theme::ghost),
            button(text("Open project").size(13))
                .on_press(Message::FinishOnboarding)
                .padding([10, 18])
                .style(theme::primary),
            button(text("Go to dashboard").size(13))
                .on_press(Message::SkipFirstProject)
                .padding([10, 16])
                .style(theme::ghost),
        ]
        .spacing(10),
    );

    container(content).width(Length::Fixed(620.0)).into()
}

fn mode_card(title: &'static str, body: &'static str, tone: iced::Color) -> Element<'static, Message> {
    container(
        column![
            row![
                text(title.to_string()).size(13).color(theme::text()),
                widgets::pill(if title.starts_with("Auto") { "one click" } else { "hands on" }, tone),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
            text(body.to_string()).size(12).color(theme::text_dim()),
        ]
        .spacing(6),
    )
    .padding([13, 15])
    .width(Length::Fill)
    .style(theme::inset)
    .into()
}
