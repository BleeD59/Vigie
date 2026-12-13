//! Éléments de l'éditeur de règles : aperçu, liste, vérification.

use super::*;

/// Aperçu : pourquoi, comment corriger (règles officielles), puis la source.
pub(in crate::ui) fn preview(kind: &PageKind, source: &str, theme: Theme) -> impl IntoElement {
    let text = match kind {
        PageKind::Official { id, .. } | PageKind::Custom { id } => rule_text(id),
        PageKind::New => None,
    };
    let paragraph = |content: String| {
        div()
            .w(PREVIEW_WIDTH)
            .text_size(metrics::TEXT_BASE)
            .child(content)
    };
    let lines = source
        .lines()
        .map(|line| {
            div()
                .whitespace_nowrap()
                .child(SharedString::from(line.replace('\t', "    ")))
        })
        .collect::<Vec<_>>();
    div()
        .w(PREVIEW_WIDTH)
        .flex_none()
        .flex()
        .flex_col()
        .gap(metrics::SPACE_4)
        .children(text.map(|text| {
            div()
                .flex()
                .flex_col()
                .gap(metrics::SPACE_2)
                .child(caption("Pourquoi", theme))
                .child(paragraph(text.why.to_string()))
                .child(div().h(metrics::SPACE_1))
                .child(caption("Comment corriger", theme))
                .child(paragraph(text.fix.to_string()))
        }))
        .child(caption("Source", theme))
        .child(
            div()
                .id("rule-page-source")
                .w(PREVIEW_WIDTH)
                .overflow_x_scroll()
                .rounded(metrics::RADIUS)
                .bg(theme.code_bg)
                .border_1()
                .border_color(theme.border_soft)
                .px(metrics::SPACE_3)
                .py(metrics::SPACE_2)
                .font_family(fonts::MONO)
                .text_size(metrics::TEXT_SM)
                .line_height(metrics::SPACE_5)
                .text_color(theme.code_text)
                .children(lines),
        )
}

/// Une règle personnelle dans « Mes règles » : un clic ouvre sa page.
/// `replaces_official` : votre version d'une règle officielle.
pub(in crate::ui) fn custom_rule_row(
    rule: &CustomRule,
    replaces_official: bool,
    theme: Theme,
    cx: &mut Context<VigieApp>,
) -> AnyElement {
    let meta = vigie_engine::dsl::parse_meta(&rule.source).ok();
    let severity = meta.as_ref().map_or(crate::model::Severity::Info, |m| {
        crate::model::Severity::from_engine(&m.severity)
    });
    let message = meta.as_ref().map(|m| m.message.clone()).unwrap_or_default();
    let category = meta
        .as_ref()
        .and_then(|m| crate::model::Category::from_engine(&m.category))
        .map_or("—", |c| c.label());
    let enabled = rule.enabled;
    let open = rule.id.clone();
    let toggle_id = rule.id.clone();

    div()
        .id(SharedString::from(format!("custom-rule-{}", rule.id)))
        .flex()
        .items_center()
        .gap(metrics::SPACE_3)
        .px(metrics::SPACE_4)
        .py(metrics::SPACE_3)
        .border_t_1()
        .border_color(theme.border_soft)
        .cursor_pointer()
        .hover(|style| style.bg(theme.bg_hover))
        .on_click(cx.listener(move |app, _, window, cx| app.open_rule_page(&open, window, cx)))
        .child(
            div()
                .w(px(88.))
                .flex_none()
                .child(SeverityLabel::new(severity, theme)),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(metrics::SPACE_1)
                .when(!enabled, |this| this.opacity(0.6))
                .child(
                    div()
                        .font_family(fonts::MONO)
                        .text_size(metrics::TEXT_SM)
                        .font_weight(FontWeight::MEDIUM)
                        .child(rule.id.clone()),
                )
                .child(
                    div()
                        .truncate()
                        .text_size(metrics::TEXT_SM)
                        .text_color(theme.ink_muted)
                        .child(message),
                ),
        )
        .child(
            div()
                .flex_none()
                .text_size(metrics::TEXT_SM)
                .text_color(theme.ink_soft)
                .child(if replaces_official {
                    "Remplace l'officielle"
                } else {
                    "Personnelle"
                }),
        )
        .child(
            div()
                .w(px(96.))
                .flex_none()
                .flex()
                .justify_end()
                .text_size(metrics::TEXT_SM)
                .text_color(theme.ink_muted)
                .child(category),
        )
        .child(crate::ui::rules::rule_switch(
            SharedString::from(format!("custom-rule-switch-{}", rule.id)),
            enabled,
            theme,
            cx.listener(move |app, _, _, cx| {
                cx.stop_propagation();
                app.set_custom_rule_enabled(toggle_id.clone(), !enabled, cx);
            }),
        ))
        .into_any_element()
}

/// Panneau de droite : la règle se lit-elle, et ses tests passent-ils ?
pub(in crate::ui) fn check_panel(check: &RuleCheck, theme: Theme) -> impl IntoElement {
    let status: AnyElement = match &check.summary {
        Ok(summary) => div()
            .flex()
            .flex_col()
            .gap(metrics::SPACE_1)
            .p(metrics::SPACE_3)
            .rounded(metrics::RADIUS)
            .bg(theme.success_bg)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(metrics::SPACE_2)
                    .text_color(theme.success)
                    .font_weight(FontWeight::MEDIUM)
                    .child(Icon::new(IconName::Check, theme.success).size(metrics::ICON_SM))
                    .child("La règle se lit"),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(metrics::SPACE_2)
                    .text_size(metrics::TEXT_SM)
                    .child(SeverityLabel::new(summary.severity, theme))
                    .child(
                        div()
                            .text_color(theme.ink_muted)
                            .child(summary.category.map_or("catégorie inconnue", |c| c.label())),
                    ),
            )
            .child(
                div()
                    .w(CHECK_TEXT_WIDTH)
                    .text_size(metrics::TEXT_SM)
                    .text_color(theme.ink_muted)
                    .child(summary.message.clone()),
            )
            .into_any_element(),
        Err(message) => div()
            .flex()
            .flex_col()
            .gap(metrics::SPACE_1)
            .p(metrics::SPACE_3)
            .rounded(metrics::RADIUS)
            .bg(theme.code_line_critical)
            .child(
                div()
                    .text_color(theme.danger)
                    .font_weight(FontWeight::MEDIUM)
                    .child("À corriger avant d'enregistrer"),
            )
            .child(
                div()
                    .w(CHECK_TEXT_WIDTH)
                    .text_size(metrics::TEXT_SM)
                    .child(message.clone()),
            )
            .into_any_element(),
    };

    let total = check.tests.len();
    let failed = check.failed_tests();
    let tests_title = match (total, failed) {
        (0, _) => "Aucun test".to_owned(),
        (_, 0) => format!(
            "{total} test{} sur {total} {}",
            plural(total),
            verb(total, "passe", "passent")
        ),
        _ => format!(
            "{failed} test{} sur {total} {}",
            plural(failed),
            verb(failed, "échoue", "échouent")
        ),
    };

    div().w(CHECK_PANEL_WIDTH).flex_none().child(
        surface(theme)
            .flex()
            .flex_col()
            .gap(metrics::SPACE_3)
            .p(metrics::SPACE_4)
            .child(caption("Vérification", theme))
            .child(status)
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(caption("Tests", theme))
                    .child(
                        div()
                            .text_size(metrics::TEXT_SM)
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(if failed > 0 {
                                theme.danger
                            } else if total > 0 {
                                theme.success
                            } else {
                                theme.ink_muted
                            })
                            .child(tests_title),
                    ),
            )
            .when(total == 0, |this| {
                this.child(
                    div()
                        .w(CHECK_TEXT_WIDTH)
                        .text_size(metrics::TEXT_SM)
                        .text_color(theme.ink_muted)
                        .child(
                            "Ajoutez un bloc tests : « => fail » pour du code à relever, \
                                « => pass » pour du code à laisser passer.",
                        ),
                )
            })
            .children(check.tests.iter().map(|test| {
                let (icon, color) = if test.passed {
                    (IconName::Check, theme.success)
                } else {
                    (IconName::Close, theme.danger)
                };
                div()
                    .flex()
                    .items_start()
                    .gap(metrics::SPACE_2)
                    .child(
                        div()
                            .mt(px(2.))
                            .child(Icon::new(icon, color).size(metrics::ICON_SM)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .child(
                                div()
                                    .truncate()
                                    .font_family(fonts::MONO)
                                    .text_size(metrics::TEXT_XS)
                                    .child(test.code.clone()),
                            )
                            .child(
                                div()
                                    .text_size(metrics::TEXT_XS)
                                    .text_color(if test.passed {
                                        theme.ink_soft
                                    } else {
                                        theme.danger
                                    })
                                    .child(format!(
                                        "{} · {}",
                                        test.target,
                                        match (test.expect_flag, test.passed) {
                                            (true, true) => "relevé, comme attendu",
                                            (false, true) => "laissé passer, comme attendu",
                                            (true, false) => "devait être relevé",
                                            (false, false) => "relevé à tort",
                                        }
                                    )),
                            ),
                    )
            })),
    )
}

pub(in crate::ui) fn caption(text: &str, theme: Theme) -> impl IntoElement {
    div()
        .text_size(metrics::TEXT_XS)
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(theme.ink_soft)
        .child(text.to_uppercase())
}

pub(in crate::ui) fn plural(n: usize) -> &'static str {
    if n > 1 { "s" } else { "" }
}

pub(in crate::ui) fn verb(n: usize, singular: &'static str, plural: &'static str) -> &'static str {
    if n > 1 { plural } else { singular }
}
