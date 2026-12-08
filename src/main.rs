use iced::Theme;

use projseal::app::App;

fn title(_: &App) -> String {
    "projseal — sealed secrets for every project".to_string()
}

fn theme(_: &App) -> Theme {
    Theme::Dark
}

fn main() -> iced::Result {
    iced::application(App::boot, App::update, App::view)
        .title(title)
        .theme(theme)
        .subscription(App::subscription)
        .window_size((1080.0, 780.0))
        .run()
}
