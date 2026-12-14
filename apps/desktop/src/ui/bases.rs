//! Onglet « Bases & mises à jour » des réglages : version et date de chaque
//! base, mise à jour signée (réseau : sur clic, ou automatique au lancement
//! puis toutes les heures si le réglage est actif), retour arrière et
//! import d'un bundle air-gap.

use gpui::{AnyElement, PathPromptOptions, div, prelude::*};
use vigie_engine::kb::{self, BaseState, Bases};
use vigie_engine::util::date;
use vigie_update::store::Store;
use vigie_update::{UpdateOutcome, github};

use super::app::VigieApp;
use super::components::{Button, ButtonVariant, IconName};
use super::settings::{row, section};
use crate::theme::Theme;

impl VigieApp {
    fn run_bases_task(
        &mut self,
        busy_message: &'static str,
        task: impl FnOnce(Store) -> Result<String, String> + Send + 'static,
        cx: &mut Context<Self>,
    ) {
        if self.settings.busy {
            return;
        }
        self.settings.busy = true;
        self.settings.message = Some((busy_message.into(), false));
        cx.notify();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { Store::user().and_then(task) })
                .await;
            this.update(cx, |app, cx| {
                app.settings.busy = false;
                app.network_activity = None;
                // Bases changées : nouvelle vérification de la signature.
                app.verify_bases(cx);
                app.settings.message = Some(match result {
                    Ok(text) => {
                        log::info!("bases : {text}");
                        (text.into(), false)
                    }
                    Err(e) => {
                        log::warn!("bases : {e}");
                        (e.into(), true)
                    }
                });
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    pub(super) fn update_bases(&mut self, cx: &mut Context<Self>) {
        if !self.settings.busy {
            self.network_activity = Some("Mise à jour des bases".into());
        }
        self.run_bases_task(
            "Mise à jour des bases…",
            |store| {
                let token_file = vigie_engine::paths::data_dir().map(|d| d.join("github-token"));
                let client = github::Client::new(github::token(token_file.as_deref()));
                match vigie_update::update_bases(&store, &client) {
                    Ok(UpdateOutcome::UpToDate(id)) => Ok(format!("Bases déjà à jour ({id}).")),
                    Ok(UpdateOutcome::Installed(m)) => Ok(format!(
                        "Bases {} installées et vérifiées (signature, SHA-256).",
                        m.version
                    )),
                    Err(e) => Err(format!("Mise à jour impossible, bases inchangées : {e}")),
                }
            },
            cx,
        );
    }

    fn rollback_bases(&mut self, cx: &mut Context<Self>) {
        self.run_bases_task(
            "Retour à la version précédente…",
            |store| {
                store
                    .rollback()
                    .map(|id| format!("Bases revenues à la version {id}."))
            },
            cx,
        );
    }

    fn import_bundle(&mut self, cx: &mut Context<Self>) {
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Importer".into()),
        });
        cx.spawn(async move |this, cx| {
            let Ok(Ok(Some(paths))) = receiver.await else {
                return;
            };
            let Some(path) = paths.into_iter().next() else {
                return;
            };
            this.update(cx, |app, cx| {
                app.run_bases_task(
                    "Import du bundle…",
                    move |store| {
                        vigie_update::bundle::import(&store, &path)
                            .map(|id| format!("Bases {id} importées et vérifiées."))
                            .map_err(|e| format!("Import refusé : {e}"))
                    },
                    cx,
                );
            })
            .ok();
        })
        .detach();
    }

    pub(super) fn render_bases_section(&self, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        let freshness = vigie_engine::config::DEFAULT_FRESHNESS_DAYS;
        let state =
            Bases::installed().state(kb::OSV_BASE, kb::OSV_FILE, freshness, date::unix_now());
        let osv_detail = match &state {
            BaseState::Present { ecosystems, .. } => format!(
                "{} · écosystèmes : {}",
                state.describe(freshness),
                ecosystems.join(", ")
            ),
            BaseState::Missing { .. } => state.describe(freshness),
        };
        let versions = Store::user().map(|s| s.versions()).unwrap_or_default();
        let versions_detail = if versions.is_empty() {
            "Aucune version installée.".to_owned()
        } else {
            versions
                .iter()
                .map(|v| {
                    format!(
                        "{}{} ({})",
                        if v.active { "● " } else { "" },
                        v.id,
                        date::date_label(v.created)
                    )
                })
                .collect::<Vec<_>>()
                .join(" · ")
        };
        let busy = self.settings.busy;
        let button = |id: &'static str, label: &'static str| {
            Button::new(id, label, theme).variant(ButtonVariant::Ghost)
        };
        section("Bases & mises à jour", theme)
            .child(row(
                "Base OSV (vulnérabilités des dépendances)",
                &osv_detail,
                theme,
                div().opacity(if busy { 0.6 } else { 1. }).child(
                    Button::new("bases-update", "Mettre à jour les bases", theme)
                        .variant(ButtonVariant::Primary)
                        .icon(IconName::Refresh)
                        .on_click(cx.listener(|app, _, _, cx| app.update_bases(cx))),
                ),
            ))
            .child(row(
                "Versions installées",
                &versions_detail,
                theme,
                button("bases-rollback", "Version précédente")
                    .on_click(cx.listener(|app, _, _, cx| app.rollback_bases(cx))),
            ))
            .child(row(
                "Machine isolée (air-gap)",
                "Importe un bundle produit par `vigie bundle export` sur une machine connectée. \
                 Il est vérifié (signature de Vigie, SHA-256) avant installation.",
                theme,
                button("bases-import", "Importer un bundle…")
                    .on_click(cx.listener(|app, _, _, cx| app.import_bundle(cx))),
            ))
            .child(row(
                "Réseau et confidentialité",
                "Le réseau n'est utilisé que par ces boutons et par la mise à jour automatique \
                 (Paramètres → Analyse) : releases publiques de BleeD59/Vigie. Un jeton GitHub \
                 facultatif (VIGIE_GITHUB_TOKEN ou fichier github-token du dossier de données) \
                 évite la limite de débit. Toute mise à jour non signée est refusée.",
                theme,
                div(),
            ))
            .into_any_element()
    }
}
