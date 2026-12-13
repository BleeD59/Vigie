//! Ressources embarquées dans le binaire (logo, icônes, polices).
//!
//! Tout est inclus à la compilation avec `include_bytes!` : l'application
//! fonctionne hors ligne et ne dépend d'aucun fichier à côté de l'exécutable.

use std::borrow::Cow;

use anyhow::Result;
use gpui::{App, AssetSource, SharedString};

/// Source d'assets de l'application, branchée via `Application::with_assets`.
pub struct Assets;

macro_rules! embed {
    ($($path:literal),* $(,)?) => {
        &[$(($path, include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/", $path)))),*]
    };
}

/// Fichiers adressables par chemin logique (`svg().path("brand/vigie-logo-mono.svg")`).
static FILES: &[(&str, &[u8])] = embed![
    "brand/vigie-logo-mono.svg",
    "icons/arrow-right.svg",
    "icons/async.svg",
    "icons/bell.svg",
    "icons/category-dependencies.svg",
    "icons/category-devops.svg",
    "icons/category-pattern.svg",
    "icons/category-quality.svg",
    "icons/category-security.svg",
    "icons/category-tests.svg",
    "icons/weather-cloud.svg",
    "icons/weather-storm.svg",
    "icons/weather-sun.svg",
    "icons/check.svg",
    "icons/chevron-down.svg",
    "icons/chevron-left.svg",
    "icons/chevron-right.svg",
    "icons/close.svg",
    "icons/discord.svg",
    "icons/export.svg",
    "icons/flag.svg",
    "icons/folder-up.svg",
    "icons/git-branch.svg",
    "icons/github.svg",
    "icons/google.svg",
    "icons/lock.svg",
    "icons/pattern-dry.svg",
    "icons/pattern-inject.svg",
    "icons/pattern-layers.svg",
    "icons/pattern-modules.svg",
    "icons/pattern-other.svg",
    "icons/pattern-single.svg",
    "icons/pattern-state.svg",
    "icons/pattern-unlink.svg",
    "icons/pencil.svg",
    "icons/play.svg",
    "icons/plus.svg",
    "icons/refresh.svg",
    "icons/sparkles.svg",
    "icons/home.svg",
    "icons/map.svg",
    "icons/shield.svg",
    "icons/shield-check.svg",
    "icons/key.svg",
    "icons/package.svg",
    "icons/user.svg",
    "icons/cpu.svg",
    "icons/database.svg",
    "icons/sliders.svg",
    "icons/puzzle.svg",
    "icons/settings.svg",
    "icons/info.svg",
    "icons/folder.svg",
    "icons/alert-triangle.svg",
    "icons/alert-circle.svg",
    "icons/check-circle.svg",
    "icons/x-circle.svg",
    "icons/hourglass.svg",
    "icons/circle.svg",
    "icons/minus-circle.svg",
    "icons/layers.svg",
    "icons/code.svg",
    "icons/globe.svg",
    "icons/file-text.svg",
    "icons/cloud-off.svg",
    "icons/eye-off.svg",
    "icons/menu.svg",
    "icons/search.svg",
    "icons/bug.svg",
];

/// Polices de la charte Vigie (licence SIL OFL 1.1, voir `assets/fonts/OFL.md`).
static FONTS: &[(&str, &[u8])] = embed![
    "fonts/inter-400.ttf",
    "fonts/inter-500.ttf",
    "fonts/inter-600.ttf",
    "fonts/inter-700.ttf",
    "fonts/space-grotesk-600.ttf",
    "fonts/space-grotesk-700.ttf",
    "fonts/jetbrains-mono-400.ttf",
    "fonts/jetbrains-mono-500.ttf",
];

impl AssetSource for Assets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        Ok(FILES
            .iter()
            .find(|(name, _)| *name == path)
            .map(|(_, bytes)| Cow::Borrowed(*bytes)))
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        Ok(FILES
            .iter()
            .filter(|(name, _)| name.starts_with(path))
            .map(|(name, _)| SharedString::new_static(name))
            .collect())
    }
}

/// Enregistre les polices embarquées auprès du système de texte de GPUI.
pub fn register_fonts(cx: &App) -> Result<()> {
    let fonts = FONTS
        .iter()
        .map(|(_, bytes)| Cow::Borrowed(*bytes))
        .collect();
    cx.text_system().add_fonts(fonts)
}
