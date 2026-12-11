//! Onglet « Plugins » des réglages : outils externes optionnels (SAST, IaC,
//! secrets, DAST) installés par l'utilisateur, leur état et leur licence.
//! Vigie ne les embarque pas ; ils s'activent dans `plugins.toml` ou avec
//! `vigie scan --plugins` (voir docs/PLUGINS.md).

use gpui::{AnyElement, div, prelude::*};
use vigie_engine::plugins::{self, PluginsConfig};

use super::app::VigieApp;
use super::settings::{row, section};
use crate::theme::Theme;

impl VigieApp {
    pub(super) fn render_plugins_section(
        &self,
        theme: Theme,
        _cx: &mut Context<Self>,
    ) -> AnyElement {
        let (cfg, error) = PluginsConfig::load_user();
        let config_path = vigie_engine::paths::config_dir()
            .map(|d| d.join(plugins::CONFIG_FILE).display().to_string())
            .unwrap_or_else(|| "(indéterminé)".into());
        let mut block = section("Plugins externes", theme).child(row(
            "Configuration",
            &match &error {
                Some(e) => format!("{config_path} — {e}"),
                None => format!(
                    "{config_path}. Les plugins ne sont jamais activés depuis le projet analysé."
                ),
            },
            theme,
            div(),
        ));
        for tool in plugins::TOOLS.iter().chain(plugins::dast::TOOLS) {
            let enabled = cfg.enabled.iter().any(|e| e == tool.id);
            let state = match plugins::resolve(tool, cfg.tool(tool.id), None) {
                Ok(bin) => format!("installé : {}", bin.display()),
                Err(e) => e,
            };
            block = block.child(row(
                &format!(
                    "{} — {}{}",
                    tool.id,
                    tool.purpose,
                    if enabled { " (activé)" } else { "" }
                ),
                &format!(
                    "{state} · licence {} · options vérifiées pour la version {}",
                    tool.license, tool.verified_version
                ),
                theme,
                div(),
            ));
        }
        block
            .child(row(
                "Tests dynamiques",
                &if cfg.dast_allowed_targets.is_empty() {
                    "Cibles autorisées : machine locale uniquement.".to_owned()
                } else {
                    format!(
                        "Cibles autorisées : machine locale et {}.",
                        cfg.dast_allowed_targets.join(", ")
                    )
                },
                theme,
                div(),
            ))
            .into_any_element()
    }
}
