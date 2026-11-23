//! Desktop UI (phase 5): an IPC client of `ungov-cored`. Holds no keys, opens no network
//! connections (INV-2), and parses only its bundled fonts.

mod fonts;
mod text;

use std::process::ExitCode;

fn view(_: &()) -> iced::Element<'_, ()> {
    iced::widget::text("ungov").into()
}

fn main() -> ExitCode {
    let Some(runtime) = fonts::runtime_dir() else {
        eprintln!("ungov-app: XDG_RUNTIME_DIR is not set");
        return ExitCode::FAILURE;
    };
    if let Err(e) = fonts::lock_down(&runtime) {
        eprintln!("ungov-app: cannot restrict fonts: {e}");
        return ExitCode::FAILURE;
    }
    if std::env::args_os()
        .nth(1)
        .is_some_and(|a| a == "--font-self-test")
    {
        return match fonts::self_test() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("ungov-app: font self-test failed: {e}");
                ExitCode::FAILURE
            }
        };
    }
    let mut app = iced::application(|| (), |_: &mut (), _: ()| {}, view)
        .title("ungov")
        .default_font(iced::Font::with_name(fonts::SANS));
    for f in fonts::bundled() {
        app = app.font(f);
    }
    match app.run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ungov-app: {e}");
            ExitCode::FAILURE
        }
    }
}
