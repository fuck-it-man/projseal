// Build as a GUI app: without this the exe is a console subsystem binary, so
// Windows opens an empty console window next to the app and closing that
// console kills the whole process.
#![windows_subsystem = "windows"]

use iced::window;
use iced::{Size, Theme};

use projseal::app::App;

fn title(_: &App) -> String {
    "projseal — sealed secrets for every project".to_string()
}

fn theme(_: &App) -> Theme {
    Theme::Dark
}

/// Icon drawn in the title bar's upper-left corner (and used by window
/// previews). The executable icon itself comes from `seal.ico` (256x256,
/// see `build.rs`); the title bar needs a small raster, so it is embedded
/// from `seal-32.ico` at compile time.
fn window_icon() -> Option<window::Icon> {
    const ICON: &[u8] = include_bytes!("../seal-32.ico");

    let image =
        image::ImageReader::with_format(std::io::Cursor::new(ICON), image::ImageFormat::Ico)
            .decode()
            .ok()?
            .to_rgba8();

    let (width, height) = (image.width(), image.height());
    window::icon::from_rgba(image.into_raw(), width, height).ok()
}

fn main() -> iced::Result {
    iced::application(App::boot, App::update, App::view)
        .title(title)
        .theme(theme)
        .subscription(App::subscription)
        .window(window::Settings {
            size: Size::new(1080.0, 780.0),
            icon: window_icon(),
            ..window::Settings::default()
        })
        .run()
}
