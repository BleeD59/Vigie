//! Vue de l'éditeur de règles personnelles.

use super::*;

impl VigieApp {
    /// Liste « Mes règles » (dans la surface de l'écran Règles).
    pub(in crate::ui) fn render_custom_rule_list(
        &self,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> Vec<AnyElement> {
        if self.custom_rules.is_empty() {
            return vec![
                div()
                    .px(metrics::SPACE_4)
                    .py(metrics::SPACE_5)
                    .border_t_1()
                    .border_color(theme.border_soft)
                    .flex()
                    .flex_col()
                    .gap(metrics::SPACE_1)
                    .child(
                        div()
                            .font_weight(FontWeight::MEDIUM)
                            .child("Aucune règle personnelle."),
                    )
                    .child(
                        div()
                            .text_size(metrics::TEXT_SM)
                            .text_color(theme.ink_muted)
                            .child(
                                "« Nouvelle règle » pour en écrire une : elle s'applique à \
                                vos analyses, sur cette machine.",
                            ),
                    )
                    .into_any_element(),
            ];
        }
        let official: HashSet<&str> = self
            .rules
            .iter()
            .flat_map(|catalog| catalog.rules.iter().map(|r| r.id.as_ref()))
            .collect();
        self.custom_rules
            .iter()
            .map(|rule| custom_rule_row(rule, official.contains(rule.id.as_str()), theme, cx))
            .collect()
    }

    /// Page de la règle, à la place de la liste des règles.
    pub(in crate::ui) fn render_rule_editor(
        &self,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let editor = self.rule_editor.as_ref()?;
        let editing = editor.editing;
        let can_save = editor.check.can_save();

        let (title, id, badge, note): (String, Option<String>, Option<&str>, &str) = match &editor
            .kind
        {
            PageKind::New => (
                "Nouvelle règle".to_owned(),
                None,
                None,
                "Langage .herald · gardée sur cette machine · appliquée dès la prochaine analyse",
            ),
            PageKind::Custom { id } => (
                rule_title(id),
                Some(id.clone()),
                Some("Personnelle"),
                "Gardée sur cette machine · appliquée à vos analyses",
            ),
            PageKind::Official {
                id,
                editable,
                overridden,
            } => (
                rule_title(id),
                Some(id.clone()),
                Some(if *overridden {
                    "Version modifiée par vous"
                } else {
                    "Officielle"
                }),
                if !editable {
                    "Règle écrite en Rust dans le moteur : pas de source .herald à modifier"
                } else if *overridden {
                    "Votre version remplace la version officielle dans vos analyses, sur cette machine"
                } else {
                    "« Modifier » crée votre version, qui remplacera l'officielle dans vos analyses"
                },
            ),
        };

        let buttons = div().flex().flex_none().gap(metrics::SPACE_2).map(|this| {
            if editing {
                this.child(
                    Button::new("rule-page-cancel", "Annuler", theme)
                        .on_click(cx.listener(|app, _, _, cx| app.cancel_rule_edit(cx))),
                )
                .child(
                    div().when(!can_save, |this| this.opacity(0.5)).child(
                        Button::new("rule-page-save", "Enregistrer", theme)
                            .variant(ButtonVariant::Primary)
                            .icon(IconName::Check)
                            .on_click(cx.listener(|app, _, _, cx| app.save_rule_editor(cx))),
                    ),
                )
            } else {
                let editable = !matches!(
                    editor.kind,
                    PageKind::Official {
                        editable: false,
                        ..
                    }
                );
                this.when(matches!(editor.kind, PageKind::Custom { .. }), |this| {
                    this.child(
                        Button::new("rule-page-delete", "Supprimer", theme)
                            .variant(ButtonVariant::Ghost)
                            .on_click(cx.listener(|app, _, _, cx| app.delete_rule_editor(cx))),
                    )
                })
                .when(
                    matches!(
                        editor.kind,
                        PageKind::Official {
                            overridden: true,
                            ..
                        }
                    ),
                    |this| {
                        this.child(
                            Button::new(
                                "rule-page-revert",
                                "Revenir à la version officielle",
                                theme,
                            )
                            .variant(ButtonVariant::Ghost)
                            .on_click(cx.listener(|app, _, _, cx| app.revert_to_official(cx))),
                        )
                    },
                )
                .when(editable, |this| {
                    this.child(
                        Button::new("rule-page-edit", "Modifier", theme)
                            .variant(ButtonVariant::Primary)
                            .icon(IconName::Pencil)
                            .on_click(cx.listener(|app, _, window, cx| app.edit_rule(window, cx))),
                    )
                })
            }
        });

        let header = div()
            .flex()
            .flex_col()
            .gap(metrics::SPACE_3)
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(metrics::SPACE_1)
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(metrics::SPACE_2)
                            .child(
                                div()
                                    .text_size(metrics::TEXT_XL)
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(title),
                            )
                            .children(badge.map(|badge| {
                                div()
                                    .px(metrics::SPACE_2)
                                    .rounded_full()
                                    .bg(theme.bg_active)
                                    .text_size(metrics::TEXT_XS)
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme.ink_muted)
                                    .child(badge)
                            })),
                    )
                    .children(id.map(|id| {
                        div()
                            .font_family(fonts::MONO)
                            .text_size(metrics::TEXT_SM)
                            .text_color(theme.ink_soft)
                            .child(id)
                    }))
                    .child(
                        div()
                            .text_size(metrics::TEXT_SM)
                            .text_color(theme.ink_muted)
                            .child(note),
                    ),
            )
            .child(buttons);

        let close = div()
            .id("rule-page-close")
            .flex_none()
            .size(px(28.))
            .rounded(metrics::RADIUS)
            .flex()
            .items_center()
            .justify_center()
            .cursor_pointer()
            .hover(|style| style.bg(theme.bg_hover))
            .on_click(cx.listener(|app, _, _, cx| {
                if app
                    .rule_editor
                    .as_ref()
                    .is_some_and(|editor| editor.editing)
                {
                    app.cancel_rule_edit(cx);
                }
                app.close_rule_editor(cx)
            }))
            .child(Icon::new(IconName::Close, theme.ink_muted).size(metrics::ICON_SM));

        let main: AnyElement = if editing {
            div()
                .w_full()
                .h(EDITOR_HEIGHT)
                .rounded(metrics::RADIUS_LG)
                .overflow_hidden()
                .border_1()
                .border_color(theme.border)
                .child(editor.source.clone())
                .into_any_element()
        } else {
            preview(&editor.kind, &editor.original, theme).into_any_element()
        };

        Some(
            div()
                .flex()
                .flex_col()
                .gap(metrics::SPACE_5)
                .child(
                    div()
                        .flex()
                        .items_start()
                        .gap(metrics::SPACE_3)
                        .child(div().flex_1().min_w_0().child(header))
                        .child(close),
                )
                .child(main)
                .child(check_panel(&editor.check, theme))
                .into_any_element(),
        )
    }
}

impl VigieApp {
    /// Panneau latéral par-dessus la liste des règles : la page de la règle
    /// ouverte (aperçu, ou édition). Un clic à côté le ferme, sauf pendant une
    /// modification (pour ne rien perdre).
    pub(in crate::ui) fn render_rule_drawer(
        &self,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let page = self.render_rule_editor(theme, cx)?;
        let editing = self
            .rule_editor
            .as_ref()
            .is_some_and(|editor| editor.editing);
        Some(
            div()
                .absolute()
                .inset_0()
                .child(
                    div()
                        .id("rule-drawer-backdrop")
                        .absolute()
                        .inset_0()
                        .bg(theme.ink.opacity(0.08))
                        .when(!editing, |this| {
                            this.on_click(cx.listener(|app, _, _, cx| app.close_rule_editor(cx)))
                        }),
                )
                .child(
                    div()
                        .id("rule-drawer")
                        .absolute()
                        .top_0()
                        .right_0()
                        .bottom_0()
                        .w(DRAWER_WIDTH)
                        .bg(theme.bg_surface)
                        .border_l_1()
                        .border_color(theme.border)
                        .shadow_lg()
                        .overflow_y_scroll()
                        // Les clics dans le panneau ne ferment pas le panneau.
                        .on_click(|_, _, cx| cx.stop_propagation())
                        .px(metrics::SPACE_6)
                        .py(metrics::SPACE_5)
                        .child(page),
                )
                .into_any_element(),
        )
    }
}
