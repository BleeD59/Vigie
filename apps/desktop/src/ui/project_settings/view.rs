//! Vue des réglages du projet.

use super::*;

impl VigieApp {
    /// Réglages gardés dans l'app : trois listes de pastilles retirables.
    pub(in crate::ui) fn local_settings(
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
    pub(in crate::ui) fn file_settings(
        &self,
        text: &str,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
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
    pub(in crate::ui) fn add_bar(&self, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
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
