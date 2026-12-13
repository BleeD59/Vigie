//! Vigie Desktop : interface native (GPUI) du moteur d'analyse Vigie.
//!
//! Toute l'analyse se fait sur la machine de l'utilisateur ; aucun fichier
//! source n'est envoyé sur le réseau.

// Windows, version finale : pas de fenêtre de console derrière l'app.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod assets;
mod engine;
mod export;
mod headless;
mod logging;
mod model;
mod paths;
mod store;
mod theme;
mod time;
mod ui;

/// Version de l'app (`version` de `Cargo.toml`).
const VERSION: &str = env!("CARGO_PKG_VERSION");

use gpui::{
    App, AppContext, Bounds, KeyBinding, Menu, MenuItem, TitlebarOptions, WindowBounds,
    WindowOptions, actions, px, size,
};

use crate::ui::VigieApp;

actions!(vigie, [Quit]);

fn main() {
    logging::init();
    // Ligne de commande (extension VS Code) : `--analyze` ne crée aucune fenêtre.
    match headless::parse(std::env::args_os().skip(1)) {
        headless::Command::Analyze(path) => std::process::exit(headless::run_analyze(&path)),
        headless::Command::Version => {
            println!("{VERSION}");
            return;
        }
        headless::Command::Open(path) => headless::set_open(path),
        headless::Command::Window => {}
    }

    gpui_platform::application()
        .with_assets(assets::Assets)
        .run(|cx: &mut App| {
            if let Err(err) = assets::register_fonts(cx) {
                log::error!(
                    "vigie: polices embarquées non chargées ({err:#}), police système utilisée"
                );
            }

            register_app_menu(cx);
            ui::bind_input_keys(cx);
            // Une seule fenêtre : la fermer quitte l'application.
            cx.on_window_closed(|cx, _| cx.quit()).detach();

            let bounds = Bounds::centered(None, size(px(1360.), px(860.)), cx);
            let options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(980.), px(640.))),
                titlebar: Some(TitlebarOptions {
                    title: Some("Vigie".into()),
                    ..Default::default()
                }),
                ..Default::default()
            };

            // GPUI 0.3 : l'ouverture de fenêtre est asynchrone.
            let window =
                cx.open_window(options, |window, cx| cx.new(|cx| VigieApp::new(window, cx)));
            cx.spawn(async move |cx| match window.await {
                Ok(_) => cx.update(|cx| cx.activate(true)),
                Err(err) => {
                    log::error!("vigie: impossible d'ouvrir la fenêtre principale : {err:#}");
                    cx.update(|cx| cx.quit());
                }
            })
            .detach();
        });
}

fn register_app_menu(cx: &mut App) {
    cx.on_action(|_: &Quit, cx| cx.quit());
    cx.bind_keys([KeyBinding::new("cmd-q", Quit, None)]);
    cx.set_menus(vec![Menu {
        name: "Vigie".into(),
        items: vec![MenuItem::action("Quitter Vigie", Quit)],
        disabled: false,
    }]);
}
