//! Onglet « Paramètres » d'un projet : fichiers ignorés, règles désactivées
//! et seuils. Deux modes, selon `engine::settings` :
//!
//! - **sans `vigie.toml`** (par défaut) : les réglages sont gardés dans
//!   l'app, sur cette machine, et rien n'est écrit dans le projet. La page les
//!   montre en pastilles retirables ;
//! - **avec `vigie.toml`** : le fichier fait foi. Il est affiché tel
//!   quel avec une note sur les lignes importantes, se modifie dans l'onglet
//!   Code ou avec les pastilles « + », qui l'écrivent.

use gpui::{
    AnyElement, Entity, Focusable, FontWeight, Hsla, SharedString, Subscription, div, prelude::*,
    px,
};
use serde_json::{Map, Value};
use vigie_engine::config::CONFIG_FILE;

use super::app::VigieApp;
use super::components::{Button, ButtonVariant, Icon, IconName, TextInput, TextInputEvent};
use super::home::surface;
use crate::engine::settings::{self, Source};
use crate::store;
use crate::theme::{Theme, fonts, metrics};

mod view;

mod widgets;
pub(in crate::ui) use widgets::*;

const MAX_WIDTH: gpui::Pixels = px(900.);
const GUTTER_W: gpui::Pixels = px(44.);
/// Règles proposées au plus sous le champ « Désactiver la règle ».
const SUGGESTIONS: usize = 8;

/// Seuils réglables : clé du fichier, libellé, valeur par défaut.
const THRESHOLDS: &[(&str, &str, &str)] = &[
    ("maxFileLines", "lignes max par fichier", "500"),
    (
        "maxFunctionLines",
        "lignes max par fonction",
        "auto selon le langage",
    ),
    (
        "maxComplexity",
        "complexité max d'une fonction",
        "auto selon le langage",
    ),
    (
        "maxParams",
        "paramètres max par fonction",
        "auto selon le langage",
    ),
    (
        "maxNesting",
        "niveaux d'imbrication max",
        "auto selon le langage",
    ),
    (
        "maxMethods",
        "méthodes max par classe",
        "auto selon le langage",
    ),
    (
        "maxLineLength",
        "caractères max par ligne",
        "auto selon le langage",
    ),
];

/// Réglages vides : point de départ des réglages gardés dans l'app.
const TEMPLATE: &str =
    "{\n  \"ignore\": [],\n  \"rules\": {\n    \"disable\": []\n  },\n  \"thresholds\": {}\n}\n";

/// Réglage en cours d'ajout avec une pastille « + ».
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Adding {
    Ignore,
    Rule,
    /// `None` : seuil pas encore choisi.
    Threshold(Option<&'static str>),
}

/// Réglage à retirer (pastille ×).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Removing {
    Ignore(String),
    Rule(String),
    Threshold(&'static str),
}

/// État de l'onglet, commun à tous les projets.
#[derive(Default)]
pub(super) struct SettingsTab {
    adding: Option<Adding>,
    input: Option<Entity<TextInput>>,
    error: Option<SharedString>,
    /// Réglages modifiés depuis la dernière analyse.
    changed: bool,
    /// Identifiants des règles connues (autocomplétion), lus à la demande.
    known_rules: Vec<String>,
    _subscriptions: Vec<Subscription>,
}

impl VigieApp {
    fn settings_source(&self) -> Option<(std::path::PathBuf, Source)> {
        let path = self.project()?.path.clone();
        let source = settings::source(&path);
        Some((path, source))
    }

    /// Enregistre `text` là d'où viennent les réglages : le fichier s'il
    /// existe, sinon la base de l'app.
    fn write_settings(&mut self, text: &str, cx: &mut Context<Self>) -> bool {
        let Some((path, source)) = self.settings_source() else {
            return false;
        };
        match source {
            Source::File(_) => {
                let toml = match settings::json_to_toml(text) {
                    Ok(toml) => toml,
                    Err(err) => {
                        self.settings_tab.error =
                            Some(format!("Réglages invalides : {err}").into());
                        return false;
                    }
                };
                if let Err(err) = std::fs::write(path.join(CONFIG_FILE), toml) {
                    self.settings_tab.error =
                        Some(format!("Impossible d'écrire {CONFIG_FILE} : {err}").into());
                    return false;
                }
            }
            Source::Local(_) => store::save_project_settings(&path, Some(text)),
        }
        self.settings_tab.changed = true;
        cx.notify();
        true
    }

    fn start_adding(&mut self, adding: Adding, window: &mut gpui::Window, cx: &mut Context<Self>) {
        let placeholder = match adding {
            Adding::Ignore => "dossier, chemin ou motif : dist, src/legacy, *.min.js",
            Adding::Rule => "identifiant de la règle, ex. console-log",
            Adding::Threshold(Some(_)) => "nombre, ex. 800",
            Adding::Threshold(None) => "",
        };
        let tab = &mut self.settings_tab;
        tab.adding = Some(adding);
        tab.error = None;
        if adding == Adding::Rule && tab.known_rules.is_empty() {
            tab.known_rules = crate::engine::rules::known_rule_ids();
        }
        if matches!(adding, Adding::Threshold(None)) {
            tab.input = None;
            tab._subscriptions.clear();
        } else {
            let input = cx.new(|cx| TextInput::new(placeholder, cx));
            tab._subscriptions = vec![
                cx.subscribe(&input, |app, _, event, cx| match event {
                    TextInputEvent::Submit => app.apply_setting(cx),
                }),
                // Chaque frappe met à jour les propositions de règles.
                cx.observe(&input, |_, _, cx| cx.notify()),
            ];
            let handle = input.focus_handle(cx);
            window.focus(&handle, cx);
            tab.input = Some(input);
        }
        cx.notify();
    }

    fn cancel_adding(&mut self, cx: &mut Context<Self>) {
        let changed = self.settings_tab.changed;
        let known_rules = std::mem::take(&mut self.settings_tab.known_rules);
        self.settings_tab = SettingsTab {
            changed,
            known_rules,
            ..SettingsTab::default()
        };
        cx.notify();
    }

    /// Ajoute le réglage saisi.
    fn apply_setting(&mut self, cx: &mut Context<Self>) {
        let Some(adding) = self.settings_tab.adding else {
            return;
        };
        let typed = self.typed(cx);
        let value = if adding == Adding::Rule {
            // Une règle connue seulement : l'identifiant exact, sinon la
            // première proposition.
            match self.rule_suggestions(&typed).into_iter().next() {
                Some(id) => id,
                None => {
                    self.settings_tab.error = Some(if typed.is_empty() {
                        "Tape le nom d'une règle et choisis-la dans la liste.".into()
                    } else {
                        format!("Aucune règle ne correspond à « {typed} ».").into()
                    });
                    cx.notify();
                    return;
                }
            }
        } else {
            typed
        };
        self.add_value(adding, value, cx);
    }

    /// Texte saisi dans le champ du réglage en cours d'ajout.
    fn typed(&self, cx: &Context<Self>) -> String {
        self.settings_tab
            .input
            .as_ref()
            .map(|input| input.read(cx).text().trim().to_owned())
            .unwrap_or_default()
    }

    /// Règles proposées pour `query`, hors celles déjà désactivées.
    fn rule_suggestions(&self, query: &str) -> Vec<String> {
        let text = self
            .settings_source()
            .and_then(|(_, source)| source.text().map(str::to_owned));
        let disabled: Vec<String> = match text.map(|t| serde_json::from_str::<Value>(&t)) {
            Some(Ok(value)) => value["rules"]["disable"]
                .as_array()
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|item| item.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default(),
            // JSON invalide : l'erreur est déjà affichée sous l'éditeur.
            Some(Err(_)) | None => Vec::new(),
        };
        suggest_rules(&self.settings_tab.known_rules, query, &disabled)
            .into_iter()
            .map(str::to_owned)
            .collect()
    }

    fn add_value(&mut self, adding: Adding, value: String, cx: &mut Context<Self>) {
        let Some((_, source)) = self.settings_source() else {
            return;
        };
        let current = source.text().unwrap_or(TEMPLATE).to_owned();
        match add_setting(&current, adding, &value) {
            Ok(updated) => {
                if self.write_settings(&updated, cx) {
                    self.cancel_adding(cx);
                }
            }
            Err(message) => {
                self.settings_tab.error = Some(message.into());
                cx.notify();
            }
        }
    }

    fn remove_setting(&mut self, removing: Removing, cx: &mut Context<Self>) {
        let Some((_, source)) = self.settings_source() else {
            return;
        };
        let Some(current) = source.text().map(str::to_owned) else {
            return;
        };
        match remove_setting(&current, &removing) {
            Ok(updated) => {
                self.write_settings(&updated, cx);
            }
            Err(message) => {
                self.settings_tab.error = Some(message.into());
                cx.notify();
            }
        }
    }

    fn rerun_with_settings(&mut self, cx: &mut Context<Self>) {
        self.settings_tab.changed = false;
        self.start_analysis(cx);
    }

    pub(super) fn render_project_settings(
        &self,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let Some((_, source)) = self.settings_source() else {
            return div().into_any_element();
        };
        let body = match &source {
            Source::Local(text) => self.local_settings(text.as_deref(), theme, cx),
            Source::File(text) => self.file_settings(text, theme, cx),
        };
        let rerun = self.settings_tab.changed.then(|| {
            div()
                .flex()
                .items_center()
                .gap(metrics::SPACE_3)
                .px(metrics::SPACE_4)
                .py(metrics::SPACE_3)
                .rounded(metrics::RADIUS_LG)
                .bg(theme.accent_soft)
                .border_1()
                .border_color(theme.vigie_border)
                .child(
                    div()
                        .flex_1()
                        .child("Réglages modifiés : relance l'analyse pour mettre la note à jour."),
                )
                .child(
                    Button::new("settings-rerun", "Réanalyser", theme)
                        .variant(ButtonVariant::Primary)
                        .on_click(cx.listener(|app, _, _, cx| app.rerun_with_settings(cx))),
                )
        });

        div()
            .max_w(MAX_WIDTH)
            .flex()
            .flex_col()
            .gap(metrics::SPACE_4)
            .children(rerun)
            .child(self.automation_section(theme, cx))
            .child(body)
            .child(self.add_bar(theme, cx))
            .children(self.settings_tab.error.clone().map(|err| {
                div()
                    .text_size(metrics::TEXT_SM)
                    .text_color(theme.danger)
                    .child(err)
            }))
            .child(self.remove_project_section(theme, cx))
            .into_any_element()
    }
}

impl VigieApp {
    /// Propositions sous le champ « Désactiver la règle » : identifiant et
    /// titre ; un clic la désactive.
    fn rule_list(&self, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        let typed = self.typed(cx);
        if typed.is_empty() {
            return div()
                .text_size(metrics::TEXT_SM)
                .text_color(theme.ink_muted)
                .child(format!(
                    "Tape un mot de l'identifiant ou du titre (console, secret, todo…) : {} règles disponibles.",
                    self.settings_tab.known_rules.len()
                ))
                .into_any_element();
        }
        let suggestions = self.rule_suggestions(&typed);
        if suggestions.is_empty() {
            return div()
                .text_size(metrics::TEXT_SM)
                .text_color(theme.ink_muted)
                .child(format!("Aucune règle ne correspond à « {typed} »."))
                .into_any_element();
        }
        surface(theme)
            .overflow_hidden()
            .flex()
            .flex_col()
            .children(suggestions.into_iter().enumerate().map(|(ix, id)| {
                let title = crate::model::rule_title(&id);
                let pick = id.clone();
                div()
                    .id(("settings-rule-suggestion", ix))
                    .flex()
                    .items_center()
                    .gap(metrics::SPACE_3)
                    .px(metrics::SPACE_3)
                    .py(metrics::SPACE_2)
                    .when(ix > 0, |this| {
                        this.border_t_1().border_color(theme.border_soft)
                    })
                    .when(ix == 0, |this| this.bg(theme.bg_hover))
                    .cursor_pointer()
                    .hover(|style| style.bg(theme.bg_active))
                    .on_click(cx.listener(move |app, _, _, cx| {
                        app.add_value(Adding::Rule, pick.clone(), cx)
                    }))
                    .child(
                        div()
                            .flex_none()
                            .font_family(fonts::MONO)
                            .text_size(metrics::TEXT_SM)
                            .child(id),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_size(metrics::TEXT_SM)
                            .text_color(theme.ink_muted)
                            .child(title),
                    )
                    .when(ix == 0, |this| {
                        this.child(
                            div()
                                .flex_none()
                                .text_size(metrics::TEXT_XS)
                                .text_color(theme.ink_soft)
                                .child("Entrée"),
                        )
                    })
            }))
            .into_any_element()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Span {
    Key,
    Str,
    Num,
    Punct,
}

#[cfg(test)]
mod tests;
