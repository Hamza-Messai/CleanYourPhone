use clean_your_phone_desktop::DesktopShell;
use gpui_kit::*;

fn main() {
    application()
        .with_assets(assets::Assets)
        .run(|cx| {
            init(cx);

            open_window(WindowOptions::default(), cx, |_, cx| {
                cx.new(|_| DesktopShell)
            })
            .expect("failed to open CleanYourPhone desktop window");
        });
}
