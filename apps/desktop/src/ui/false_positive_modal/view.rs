//! Vue de la modale « Faux positif ».

use super::*;

/// En-tête : titre, règle signalée, fermeture.
pub(in crate::ui) fn modal_header(
    modal: &FalsePositiveModal,
    theme: Theme,
    cx: &mut Context<VigieApp>,
) -> impl IntoElement + use<> {
    div()
        .flex()
        .items_start()
        .gap(metrics::SPACE_3)
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(2.))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(metrics::SPACE_2)
                        .child(Icon::new(IconName::Flag, theme.ink_muted).size(metrics::ICON_SM))
                        .child(
                            div()
                                .text_size(metrics::TEXT_LG)
                                .font_weight(FontWeight::SEMIBOLD)
                                .child("Signaler un faux positif"),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(metrics::SPACE_2)
                        .text_size(metrics::TEXT_SM)
                        .child(SeverityLabel::new(modal.severity, theme))
                        .child(
                            div()
                                .font_weight(FontWeight::MEDIUM)
                                .child(modal.title.clone()),
                        )
                        .child(
                            div()
                                .font_family(fonts::MONO)
                                .text_size(metrics::TEXT_XS)
                                .text_color(theme.ink_soft)
                                .child(modal.rule.clone()),
                        ),
                ),
        )
        .child(
            div()
                .id("false-positive-close")
                .p(metrics::SPACE_1)
                .rounded(metrics::RADIUS)
                .cursor_pointer()
                .hover(move |style| style.bg(theme.bg_hover))
                .on_click(cx.listener(|app, _, _, cx| app.close_false_positive(cx)))
                .child(Icon::new(IconName::Close, theme.ink_soft).size(metrics::ICON_SM)),
        )
}

/// Navigation entre les endroits relevés par la règle.
pub(in crate::ui) fn stepper(
    modal: &FalsePositiveModal,
    theme: Theme,
    cx: &mut Context<VigieApp>,
) -> Option<impl IntoElement + use<>> {
    let count = modal.occurrences.len();
    (count > 1).then(|| {
        let arrow = |id: &'static str, icon: IconName, delta: isize, enabled: bool| {
            div()
                .id(id)
                .p(px(2.))
                .rounded(metrics::RADIUS)
                .when(enabled, |this| {
                    this.cursor_pointer()
                        .hover(move |style| style.bg(theme.bg_hover))
                        .on_click(cx.listener(move |app, _, _, cx| app.step_occurrence(delta, cx)))
                })
                .when(!enabled, |this| this.opacity(0.35))
                .child(Icon::new(icon, theme.ink_muted).size(metrics::ICON_SM))
        };
        div()
            .flex()
            .items_center()
            .gap(metrics::SPACE_1)
            .text_size(metrics::TEXT_SM)
            .text_color(theme.ink_muted)
            .child(arrow(
                "false-positive-prev",
                IconName::ChevronLeft,
                -1,
                modal.current > 0,
            ))
            .child(format!("{} sur {count}", modal.current + 1))
            .child(arrow(
                "false-positive-next",
                IconName::ChevronRight,
                1,
                modal.current + 1 < count,
            ))
    })
}

/// Consentement explicite avant de joindre le code au signalement.
pub(in crate::ui) fn consent_box(
    modal: &FalsePositiveModal,
    theme: Theme,
    cx: &mut Context<VigieApp>,
) -> Option<impl IntoElement + use<>> {
    modal.excerpt.is_some().then(|| {
        let checked = modal.consent;
        div()
            .id("false-positive-consent")
            .flex()
            .items_start()
            .gap(metrics::SPACE_3)
            .p(metrics::SPACE_3)
            .rounded(metrics::RADIUS)
            .border_1()
            .border_color(theme.accent)
            .bg(theme.accent_soft)
            .cursor_pointer()
            .on_click(cx.listener(|app, _, _, cx| app.toggle_excerpt_consent(cx)))
            .child(
                div()
                    .mt(px(1.))
                    .flex_none()
                    .size(px(18.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .rounded(px(4.))
                    .border_1()
                    .map(|this| {
                        if checked {
                            this.bg(theme.accent)
                                .border_color(theme.accent)
                                .child(Icon::new(IconName::Check, theme.on_accent).size(px(12.)))
                        } else {
                            this.bg(theme.bg_surface).border_color(theme.accent_text)
                        }
                    }),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(2.))
                    .child(
                        div()
                            .text_size(metrics::TEXT_BASE)
                            .font_weight(FontWeight::MEDIUM)
                            .child("Joindre cet extrait de code au signalement enregistré."),
                    )
                    .child(
                        div()
                            .text_size(metrics::TEXT_SM)
                            .text_color(theme.ink_muted)
                            .child("Il sert uniquement à corriger la règle,"),
                    )
                    .child(
                        div()
                            .text_size(metrics::TEXT_SM)
                            .text_color(theme.ink_muted)
                            .child("puis il est définitivement supprimé."),
                    ),
            )
    })
}

/// Lignes de code autour de l'endroit relevé (ou la raison de leur absence).
pub(in crate::ui) fn excerpt_code(
    modal: &FalsePositiveModal,
    occurrence: &Occurrence,
    theme: Theme,
) -> AnyElement {
    match &modal.excerpt {
        Some(excerpt) => div()
            .id("false-positive-excerpt")
            .overflow_x_scroll()
            .py(metrics::SPACE_2)
            .rounded(metrics::RADIUS)
            .bg(theme.code_bg)
            .border_1()
            .border_color(theme.border_soft)
            .font_family(fonts::MONO)
            .text_size(metrics::TEXT_SM)
            .line_height(metrics::SPACE_5)
            .children(excerpt.lines.iter().map(|(number, text)| {
                let target = *number == excerpt.target;
                div()
                    .flex()
                    .whitespace_nowrap()
                    .when(target, |this| this.bg(theme.code_line_warning))
                    .child(
                        div()
                            .w(px(44.))
                            .flex_none()
                            .pr(metrics::SPACE_3)
                            .flex()
                            .justify_end()
                            .text_color(if target {
                                theme.warning
                            } else {
                                theme.code_line_number
                            })
                            .child(number.to_string()),
                    )
                    .child(
                        div()
                            .pr(metrics::SPACE_3)
                            .text_color(theme.code_text)
                            .child(text.clone()),
                    )
            }))
            .into_any_element(),
        None => div()
            .text_size(metrics::TEXT_SM)
            .text_color(theme.ink_muted)
            .child(if occurrence.line.is_none() {
                "Pas d'extrait : ce problème porte sur tout le fichier."
            } else {
                "Le fichier n'a pas pu être lu."
            })
            .into_any_element(),
    }
}

/// Bloc « Extrait de code » : emplacement, navigation, code, consentement.
pub(in crate::ui) fn excerpt_block(
    modal: &FalsePositiveModal,
    occurrence: &Occurrence,
    theme: Theme,
    cx: &mut Context<VigieApp>,
) -> impl IntoElement + use<> {
    let location: SharedString = match occurrence.line {
        Some(line) => format!("{}:{line}", occurrence.file).into(),
        None => occurrence.file.clone(),
    };
    div()
        .flex()
        .flex_col()
        .gap(metrics::SPACE_2)
        .child(
            div()
                .flex()
                .items_center()
                .gap(metrics::SPACE_3)
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(px(2.))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(metrics::SPACE_2)
                                .child(caption("Extrait de code", theme))
                                // Badge : l'extrait part avec le signalement.
                                .when(modal.consent && modal.excerpt.is_some(), |this| {
                                    this.child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(px(3.))
                                            .px(metrics::SPACE_2)
                                            .py(px(1.))
                                            .rounded_full()
                                            .bg(theme.accent)
                                            .text_size(metrics::TEXT_XS)
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(theme.on_accent)
                                            .child(
                                                Icon::new(IconName::Check, theme.on_accent)
                                                    .size(px(10.)),
                                            )
                                            .child("Inclus"),
                                    )
                                }),
                        )
                        .child(
                            div()
                                .truncate()
                                .font_family(fonts::MONO)
                                .text_size(metrics::TEXT_SM)
                                .text_color(theme.ink_muted)
                                .child(location),
                        ),
                )
                .children(stepper(modal, theme, cx)),
        )
        .child(excerpt_code(modal, occurrence, theme))
        .children(consent_box(modal, theme, cx))
}

/// Bloc « Commentaire ».
pub(in crate::ui) fn comment_block(
    modal: &FalsePositiveModal,
    theme: Theme,
) -> impl IntoElement + use<> {
    div()
        .flex()
        .flex_col()
        .gap(metrics::SPACE_2)
        .child(caption("Commentaire", theme))
        .child(
            div()
                .text_size(metrics::TEXT_SM)
                .text_color(theme.ink_muted)
                .child("Pourquoi ce n'est pas un problème ici ?"),
        )
        .child(
            div()
                .h(COMMENT_HEIGHT)
                .p(metrics::SPACE_2)
                .rounded(metrics::RADIUS)
                .border_1()
                .border_color(theme.border)
                .bg(theme.bg_surface)
                .overflow_hidden()
                .child(modal.comment.clone()),
        )
}

/// Erreur d'enregistrement éventuelle et boutons.
pub(in crate::ui) fn actions(
    modal: &FalsePositiveModal,
    theme: Theme,
    cx: &mut Context<VigieApp>,
) -> impl IntoElement + use<> {
    let sending = matches!(modal.state, SendState::Sending);
    let error = match &modal.state {
        SendState::Failed(message) => Some(
            div()
                .text_size(metrics::TEXT_SM)
                .font_weight(FontWeight::MEDIUM)
                .text_color(theme.danger)
                .child(message.clone()),
        ),
        _ => None,
    };
    let footer = div()
        .flex()
        .items_center()
        .justify_end()
        .gap(metrics::SPACE_2)
        .child(
            Button::new("false-positive-cancel", "Annuler", theme)
                .variant(ButtonVariant::Ghost)
                .on_click(cx.listener(|app, _, _, cx| app.close_false_positive(cx))),
        )
        .child(
            div().when(sending, |this| this.opacity(0.6)).child(
                Button::new(
                    "false-positive-send",
                    match modal.state {
                        SendState::Sending => "Enregistrement…",
                        SendState::Failed(_) => "Réessayer",
                        _ => "Enregistrer le signalement",
                    },
                    theme,
                )
                .variant(ButtonVariant::Primary)
                .icon(IconName::Flag)
                .on_click(cx.listener(|app, _, _, cx| app.send_false_positive(cx))),
            ),
        );
    div()
        .flex()
        .flex_col()
        .gap(metrics::SPACE_2)
        .children(error)
        .child(footer)
}

/// Signalement parti : remerciement et « Fermer ».
pub(in crate::ui) fn sent_notice(
    with_excerpt: bool,
    theme: Theme,
    cx: &mut Context<VigieApp>,
) -> impl IntoElement {
    div()
        .flex()
        .flex_col()
        .gap(metrics::SPACE_4)
        .child(
            div()
                .flex()
                .items_start()
                .gap(metrics::SPACE_3)
                .p(metrics::SPACE_4)
                .rounded(metrics::RADIUS)
                .bg(theme.success_bg)
                .child(Icon::new(IconName::Check, theme.success).size(metrics::ICON_SM))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(2.))
                        .child(
                            div()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(theme.success)
                                .child("Signalement enregistré dans le journal local (false-positives.jsonl)."),
                        )
                        .child(
                            div()
                                .text_size(metrics::TEXT_SM)
                                .text_color(theme.ink_muted)
                                .child("Nous le relisons pour corriger la règle."),
                        )
                        .when(with_excerpt, |this| {
                            this.child(
                                div()
                                    .text_size(metrics::TEXT_SM)
                                    .text_color(theme.ink_muted)
                                    .child("L'extrait de code sera supprimé une fois traité."),
                            )
                        }),
                ),
        )
        .child(
            div().flex().justify_end().child(
                Button::new("false-positive-done", "Fermer", theme)
                    .variant(ButtonVariant::Primary)
                    .on_click(cx.listener(|app, _, _, cx| app.close_false_positive(cx))),
            ),
        )
}

pub(in crate::ui) fn caption(text: &str, theme: Theme) -> impl IntoElement {
    div()
        .text_size(metrics::TEXT_XS)
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(theme.ink_soft)
        .child(text.to_uppercase())
}
