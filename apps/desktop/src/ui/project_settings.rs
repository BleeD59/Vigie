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
enum Adding {
    Ignore,
    Rule,
    /// `None` : seuil pas encore choisi.
    Threshold(Option<&'static str>),
}

/// Réglage à retirer (pastille ×).
#[derive(Clone, Debug, PartialEq, Eq)]
enum Removing {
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
            .child(body)
            .child(self.add_bar(theme, cx))
            .children(self.settings_tab.error.clone().map(|err| {
                div()
                    .text_size(metrics::TEXT_SM)
                    .text_color(theme.danger)
                    .child(err)
            }))
            .into_any_element()
    }

    /// Réglages gardés dans l'app : trois listes de pastilles retirables.
    fn local_settings(
        &self,
        text: Option<&str>,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let value: Value = text
            .and_then(|text| serde_json::from_str(text).ok())
            .unwrap_or(Value::Null);
        let strings = |list: &Value| -> Vec<String> {
            list.as_array()
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default()
        };
        let ignored = strings(&value["ignore"]);
        let disabled = strings(&value["rules"]["disable"]);
        let thresholds: Vec<(&'static str, &'static str, String)> = THRESHOLDS
            .iter()
            .filter_map(|&(key, label, _)| {
                value["thresholds"][key]
                    .as_u64()
                    .map(|n| (key, label, n.to_string()))
            })
            .collect();

        let section = |title: &'static str, empty: &'static str, chips: Vec<AnyElement>| {
            div()
                .flex()
                .flex_col()
                .gap(metrics::SPACE_2)
                .px(metrics::SPACE_4)
                .py(metrics::SPACE_3)
                .border_t_1()
                .border_color(theme.border_soft)
                .child(div().font_weight(FontWeight::MEDIUM).child(title))
                .child(if chips.is_empty() {
                    div()
                        .text_size(metrics::TEXT_SM)
                        .text_color(theme.ink_muted)
                        .child(empty)
                } else {
                    div()
                        .flex()
                        .flex_wrap()
                        .gap(metrics::SPACE_2)
                        .children(chips)
                })
        };

        let ignored_chips = ignored
            .into_iter()
            .enumerate()
            .map(|(ix, item)| {
                chip(
                    ("settings-ignore", ix),
                    item.clone(),
                    Removing::Ignore(item),
                    true,
                    theme,
                    cx,
                )
            })
            .collect();
        let rule_chips = disabled
            .into_iter()
            .enumerate()
            .map(|(ix, item)| {
                chip(
                    ("settings-rule", ix),
                    item.clone(),
                    Removing::Rule(item),
                    true,
                    theme,
                    cx,
                )
            })
            .collect();
        let threshold_chips = thresholds
            .into_iter()
            .enumerate()
            .map(|(ix, (key, label, n))| {
                chip(
                    ("settings-threshold", ix),
                    format!("{label} : {n}"),
                    Removing::Threshold(key),
                    false,
                    theme,
                    cx,
                )
            })
            .collect();

        surface(theme)
            .overflow_hidden()
            .flex()
            .flex_col()
            .child(
                div()
                    .px(metrics::SPACE_4)
                    .py(metrics::SPACE_3)
                    .flex()
                    .flex_col()
                    .gap(px(2.))
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child("Réglages de ce projet"),
                    )
                    .child(
                        div()
                            .text_size(metrics::TEXT_SM)
                            .text_color(theme.ink_muted)
                            .child("Gardés dans l'app, sur cette machine. Rien n'est écrit dans le projet."),
                    ),
            )
            .child(section(
                "Fichiers et dossiers ignorés",
                "Aucun : tout le projet est analysé.",
                ignored_chips,
            ))
            .child(section(
                "Règles désactivées",
                "Aucune : toutes les règles sont actives.",
                rule_chips,
            ))
            .child(section(
                "Seuils modifiés",
                "Aucun : valeurs recommandées pour chaque langage.",
                threshold_chips,
            ))
            .into_any_element()
    }

    /// `vigie.toml` présent : le fichier tel quel, qui fait foi.
    fn file_settings(&self, text: &str, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        let parsed = serde_json::from_str::<Value>(text);
        surface(theme)
            .overflow_hidden()
            .flex()
            .flex_col()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(metrics::SPACE_3)
                    .px(metrics::SPACE_4)
                    .py(metrics::SPACE_3)
                    .bg(theme.bg_hover)
                    .border_b_1()
                    .border_color(theme.border_soft)
                    .child(
                        div()
                            .font_family(fonts::MONO)
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(CONFIG_FILE),
                    )
                    .child(
                        div()
                            .flex_1()
                            .text_size(metrics::TEXT_SM)
                            .child(match &parsed {
                                Ok(_) => div()
                                    .text_color(theme.success)
                                    .child("✓ fait foi pour l'app, la CI et l'équipe"),
                                Err(_) => div().text_color(theme.danger).child("JSON invalide"),
                            }),
                    )
                    .child(
                        Button::new("settings-open", "Ouvrir dans l'éditeur", theme)
                            .variant(ButtonVariant::Ghost)
                            .on_click(cx.listener(|app, _, window, cx| {
                                app.open_in_ide(CONFIG_FILE, None, window, cx);
                                cx.notify();
                            })),
                    ),
            )
            .when_some(parsed.err(), |this, err| {
                this.child(
                    div()
                        .px(metrics::SPACE_4)
                        .py(metrics::SPACE_2)
                        .text_size(metrics::TEXT_SM)
                        .text_color(theme.danger)
                        .child(format!(
                            "Ligne {} : {err}. Tant que le fichier est invalide, Vigie utilise \
                                les réglages recommandés.",
                            err.line()
                        )),
                )
            })
            .child(file_view(text, theme))
            .into_any_element()
    }

    /// « Ajouter : + ignorer un dossier · + désactiver une règle · + changer un
    /// seuil », ou le champ du réglage en cours d'ajout.
    fn add_bar(&self, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        let cancel = Button::new("settings-cancel", "Annuler", theme)
            .variant(ButtonVariant::Ghost)
            .on_click(cx.listener(|app, _, _, cx| app.cancel_adding(cx)));
        match self.settings_tab.adding {
            None => div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap(metrics::SPACE_2)
                .child(div().text_color(theme.ink_muted).child("Ajouter :"))
                .child(pill(
                    "settings-add-ignore",
                    "+ ignorer un dossier",
                    Adding::Ignore,
                    theme,
                    cx,
                ))
                .child(pill(
                    "settings-add-rule",
                    "+ désactiver une règle",
                    Adding::Rule,
                    theme,
                    cx,
                ))
                .child(pill(
                    "settings-add-threshold",
                    "+ changer un seuil",
                    Adding::Threshold(None),
                    theme,
                    cx,
                ))
                .into_any_element(),
            Some(Adding::Threshold(None)) => {
                let mut row = div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(metrics::SPACE_2)
                    .child(div().text_color(theme.ink_muted).child("Quel seuil ?"));
                for &(key, label, _) in THRESHOLDS {
                    row = row.child(pill(
                        SharedString::from(format!("settings-threshold-{key}")),
                        label,
                        Adding::Threshold(Some(key)),
                        theme,
                        cx,
                    ));
                }
                row.child(cancel).into_any_element()
            }
            Some(adding) => {
                let label = match adding {
                    Adding::Ignore => "Ignorer :".to_owned(),
                    Adding::Rule => "Désactiver la règle :".to_owned(),
                    Adding::Threshold(Some(key)) => format!(
                        "{} :",
                        THRESHOLDS.iter().find(|t| t.0 == key).map_or(key, |t| t.1)
                    ),
                    Adding::Threshold(None) => String::new(),
                };
                let row = div()
                    .flex()
                    .items_center()
                    .gap(metrics::SPACE_2)
                    .child(div().flex_none().text_color(theme.ink_muted).child(label))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .children(self.settings_tab.input.clone()),
                    )
                    .child(
                        Button::new("settings-apply", "Ajouter", theme)
                            .variant(ButtonVariant::Primary)
                            .on_click(cx.listener(|app, _, _, cx| app.apply_setting(cx))),
                    )
                    .child(cancel);
                if adding != Adding::Rule {
                    return row.into_any_element();
                }
                div()
                    .flex()
                    .flex_col()
                    .gap(metrics::SPACE_2)
                    .child(row)
                    .child(self.rule_list(theme, cx))
                    .into_any_element()
            }
        }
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

/// Règles proposées pour `query` : l'identifiant exact d'abord, puis ceux qui
/// commencent par la saisie, puis ceux qui la contiennent (identifiant ou
/// titre). Sans les règles de `exclude`, au plus [`SUGGESTIONS`].
fn suggest_rules<'a>(known: &'a [String], query: &str, exclude: &[String]) -> Vec<&'a str> {
    let query = query.trim().to_lowercase();
    if query.is_empty() {
        return Vec::new();
    }
    let mut ranked: Vec<(u8, &str)> = known
        .iter()
        .filter(|id| !exclude.contains(id))
        .filter_map(|id| {
            let lower = id.to_lowercase();
            let rank = if lower == query {
                0
            } else if lower.starts_with(&query) {
                1
            } else if lower.contains(&query) {
                2
            } else if crate::model::rule_title(id).to_lowercase().contains(&query) {
                3
            } else {
                return None;
            };
            Some((rank, id.as_str()))
        })
        .collect();
    ranked.sort();
    ranked
        .into_iter()
        .take(SUGGESTIONS)
        .map(|(_, id)| id)
        .collect()
}

/// Pastille d'un réglage, avec × pour le retirer.
fn chip(
    id: impl Into<gpui::ElementId>,
    label: String,
    removing: Removing,
    mono: bool,
    theme: Theme,
    cx: &mut Context<VigieApp>,
) -> AnyElement {
    div()
        .flex()
        .items_center()
        .gap(metrics::SPACE_2)
        .pl(metrics::SPACE_3)
        .pr(metrics::SPACE_1)
        .py(px(3.))
        .rounded_full()
        .bg(theme.bg_hover)
        .border_1()
        .border_color(theme.border_soft)
        .text_size(metrics::TEXT_SM)
        .child(
            div()
                .when(mono, |this| this.font_family(fonts::MONO))
                .child(label),
        )
        .child(
            div()
                .id(id)
                .size(px(18.))
                .rounded_full()
                .flex()
                .items_center()
                .justify_center()
                .cursor_pointer()
                .hover(|style| style.bg(theme.border_soft))
                .on_click(
                    cx.listener(move |app, _, _, cx| app.remove_setting(removing.clone(), cx)),
                )
                .child(Icon::new(IconName::Close, theme.ink_muted).size(px(10.))),
        )
        .into_any_element()
}

fn pill(
    id: impl Into<gpui::ElementId>,
    label: &'static str,
    adding: Adding,
    theme: Theme,
    cx: &mut Context<VigieApp>,
) -> impl IntoElement {
    div()
        .id(id)
        .px(metrics::SPACE_3)
        .py(px(5.))
        .rounded_full()
        .border_1()
        .border_dashed()
        .border_color(theme.border)
        .bg(theme.bg_surface)
        .text_size(metrics::TEXT_SM)
        .text_color(theme.ink_muted)
        .cursor_pointer()
        .hover(|style| style.bg(theme.bg_hover).text_color(theme.ink))
        .on_click(cx.listener(move |app, _, window, cx| app.start_adding(adding, window, cx)))
        .child(label)
}

/// Le fichier, numéroté et coloré, avec une note au bout des lignes connues.
fn file_view(text: &str, theme: Theme) -> impl IntoElement {
    div()
        .py(metrics::SPACE_3)
        .flex()
        .flex_col()
        .font_family(fonts::MONO)
        .text_size(metrics::TEXT_BASE)
        .children(text.lines().enumerate().map(|(ix, line)| {
            div()
                .flex()
                .items_center()
                .min_h(px(24.))
                .child(
                    div()
                        .w(GUTTER_W)
                        .flex_none()
                        .pr(metrics::SPACE_3)
                        .flex()
                        .justify_end()
                        .text_color(theme.ink_soft.opacity(0.7))
                        .child((ix + 1).to_string()),
                )
                .child(
                    div()
                        .flex()
                        .whitespace_nowrap()
                        .children(json_spans(line).into_iter().map(|(span, kind)| {
                            div()
                                .text_color(span_color(kind, theme))
                                .child(span.to_owned())
                        })),
                )
                .children(line_note(line).map(|note| {
                    div()
                        .ml(metrics::SPACE_5)
                        .font_family(fonts::SANS)
                        .text_size(metrics::TEXT_SM)
                        .text_color(theme.ink_soft)
                        .child(note)
                }))
        }))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Span {
    Key,
    Str,
    Num,
    Punct,
}

fn span_color(kind: Span, theme: Theme) -> Hsla {
    match kind {
        Span::Key => theme.accent_text,
        Span::Str => theme.success,
        Span::Num => theme.warning,
        Span::Punct => theme.ink_muted,
    }
}

/// Découpe une ligne JSON en morceaux colorés (clé, chaîne, nombre, reste).
fn json_spans(line: &str) -> Vec<(&str, Span)> {
    let bytes = line.as_bytes();
    let mut spans = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b.is_ascii_digit() || b == b'-' {
            if start < i {
                spans.push((&line[start..i], Span::Punct));
            }
            let begin = i;
            let kind = if b == b'"' {
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    i += if bytes[i] == b'\\' { 2 } else { 1 };
                }
                i = (i + 1).min(bytes.len());
                // Une chaîne suivie de « : » est une clé.
                if line[i..].trim_start().starts_with(':') {
                    Span::Key
                } else {
                    Span::Str
                }
            } else {
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                    i += 1;
                }
                Span::Num
            };
            spans.push((&line[begin..i], kind));
            start = i;
        } else {
            i += 1;
        }
    }
    if start < line.len() {
        spans.push((&line[start..], Span::Punct));
    }
    spans
}

/// Note affichée au bout d'une ligne qui porte un réglage connu.
fn line_note(line: &str) -> Option<String> {
    let key = line.trim_start().strip_prefix('"')?.split('"').next()?;
    match key {
        "ignore" => Some("← fichiers et dossiers non analysés".to_owned()),
        "disable" => Some("← règles désactivées".to_owned()),
        "rules" | "thresholds" => None,
        _ => THRESHOLDS
            .iter()
            .find(|t| t.0 == key)
            .map(|&(_, label, default)| format!("← {label} ({default} par défaut)")),
    }
}

/// Ajoute un réglage au JSON du fichier ; rend le nouveau contenu.
fn add_setting(text: &str, adding: Adding, value: &str) -> Result<String, String> {
    if value.is_empty() {
        return Err("Écris une valeur avant d'ajouter.".to_owned());
    }
    let mut root: Value = serde_json::from_str(text).map_err(|err| {
        format!(
            "Le fichier est invalide (ligne {}) : corrige-le d'abord dans l'éditeur.",
            err.line()
        )
    })?;
    let object = root
        .as_object_mut()
        .ok_or("Le fichier doit contenir un objet JSON { … }.")?;
    match adding {
        Adding::Ignore => push_unique(object, &["ignore"], value)?,
        Adding::Rule => push_unique(object, &["rules", "disable"], value)?,
        Adding::Threshold(Some(key)) => {
            let number: u64 = value
                .parse()
                .map_err(|_| "Le seuil doit être un nombre entier, ex. 800.".to_owned())?;
            let thresholds = object
                .entry("thresholds")
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
                .ok_or("« thresholds » doit être un objet { … }.")?;
            thresholds.insert(key.to_owned(), Value::from(number));
        }
        Adding::Threshold(None) => return Err("Choisis d'abord un seuil.".to_owned()),
    }
    let mut out = serde_json::to_string_pretty(&root).map_err(|err| err.to_string())?;
    out.push('\n');
    Ok(out)
}

/// Retire un réglage du JSON ; rend le nouveau contenu.
fn remove_setting(text: &str, removing: &Removing) -> Result<String, String> {
    let mut root: Value = serde_json::from_str(text)
        .map_err(|err| format!("Les réglages sont invalides (ligne {}).", err.line()))?;
    let drop_from = |list: Option<&mut Value>, value: &str| {
        if let Some(items) = list.and_then(Value::as_array_mut) {
            items.retain(|item| item.as_str() != Some(value));
        }
    };
    match removing {
        Removing::Ignore(value) => drop_from(root.get_mut("ignore"), value),
        Removing::Rule(value) => drop_from(
            root.get_mut("rules")
                .and_then(|rules| rules.get_mut("disable")),
            value,
        ),
        Removing::Threshold(key) => {
            if let Some(thresholds) = root.get_mut("thresholds").and_then(Value::as_object_mut) {
                thresholds.remove(*key);
            }
        }
    }
    let mut out = serde_json::to_string_pretty(&root).map_err(|err| err.to_string())?;
    out.push('\n');
    Ok(out)
}

/// Ajoute `value` au tableau `path` (créé au besoin), sans doublon.
fn push_unique(object: &mut Map<String, Value>, path: &[&str], value: &str) -> Result<(), String> {
    let (last, parents) = path.split_last().ok_or("chemin vide")?;
    let mut current = object;
    for key in parents {
        current = current
            .entry(*key)
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()
            .ok_or(format!("« {key} » doit être un objet {{ … }}."))?;
    }
    let list = current
        .entry(*last)
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
        .ok_or(format!("« {last} » doit être une liste [ … ]."))?;
    if list.iter().any(|item| item.as_str() == Some(value)) {
        return Err(format!("« {value} » y est déjà."));
    }
    list.push(Value::from(value));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adds_ignore_rule_and_threshold_to_the_template() {
        let text = add_setting(TEMPLATE, Adding::Ignore, "src/legacy/**").unwrap();
        let text = add_setting(&text, Adding::Rule, "console-log").unwrap();
        let text = add_setting(&text, Adding::Threshold(Some("maxFileLines")), "800").unwrap();
        let value: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["ignore"][0], "src/legacy/**");
        assert_eq!(value["rules"]["disable"][0], "console-log");
        assert_eq!(value["thresholds"]["maxFileLines"], 800);
        // Le moteur relit bien le fichier écrit.
        let config: vigie_engine::config::Config = serde_json::from_str(&text).unwrap();
        assert_eq!(config.thresholds.max_file_lines, 800);
        assert_eq!(config.rules.disable, vec!["console-log"]);
    }

    #[test]
    fn refuses_duplicates_bad_numbers_and_invalid_files() {
        let text = add_setting(TEMPLATE, Adding::Rule, "todo-comment").unwrap();
        assert!(add_setting(&text, Adding::Rule, "todo-comment").is_err());
        assert!(add_setting(TEMPLATE, Adding::Threshold(Some("maxParams")), "beaucoup").is_err());
        assert!(add_setting("{ oups", Adding::Ignore, "dist/").is_err());
        assert!(add_setting(TEMPLATE, Adding::Ignore, "").is_err());
    }

    #[test]
    fn suggests_known_rules_best_match_first() {
        let known: Vec<String> = [
            "console-log",
            "todo-comment",
            "leaked-secret",
            "hardcoded-secret",
        ]
        .map(String::from)
        .to_vec();
        assert_eq!(suggest_rules(&known, "console-log", &[]), ["console-log"]);
        assert_eq!(
            suggest_rules(&known, "secret", &[]),
            ["hardcoded-secret", "leaked-secret"]
        );
        assert_eq!(
            suggest_rules(&known, "le", &[]),
            ["leaked-secret", "console-log"]
        );
        // Déjà désactivée : plus proposée.
        assert!(suggest_rules(&known, "todo", &["todo-comment".into()]).is_empty());
        assert!(suggest_rules(&known, "", &[]).is_empty());
        assert!(suggest_rules(&known, "zzz", &[]).is_empty());
    }

    #[test]
    fn removes_settings() {
        let text = add_setting(TEMPLATE, Adding::Ignore, "dist").unwrap();
        let text = add_setting(&text, Adding::Rule, "console-log").unwrap();
        let text = add_setting(&text, Adding::Threshold(Some("maxParams")), "6").unwrap();
        let text = remove_setting(&text, &Removing::Ignore("dist".into())).unwrap();
        let text = remove_setting(&text, &Removing::Rule("console-log".into())).unwrap();
        let text = remove_setting(&text, &Removing::Threshold("maxParams")).unwrap();
        let config: vigie_engine::config::Config = serde_json::from_str(&text).unwrap();
        assert!(config.ignore.is_empty());
        assert!(config.rules.disable.is_empty());
        assert_eq!(config.thresholds.max_params, 0);
    }

    #[test]
    fn colors_keys_strings_and_numbers() {
        let spans = json_spans(r#"  "maxFileLines": 800,"#);
        assert!(spans.contains(&(r#""maxFileLines""#, Span::Key)));
        assert!(spans.contains(&("800", Span::Num)));
        let spans = json_spans(r#"  "ignore": ["dist/"],"#);
        assert!(spans.contains(&(r#""dist/""#, Span::Str)));
    }

    #[test]
    fn notes_known_settings() {
        assert_eq!(
            line_note(r#"    "maxFileLines": 800,"#).as_deref(),
            Some("← lignes max par fichier (500 par défaut)")
        );
        assert!(line_note(r#"  "ignore": [],"#).is_some());
        assert!(line_note("{").is_none());
    }
}
