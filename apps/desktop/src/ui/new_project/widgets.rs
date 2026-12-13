//! Éléments de la modale « Nouveau projet ».

use super::*;

pub(in crate::ui) fn choices(theme: Theme, cx: &mut Context<VigieApp>) -> impl IntoElement {
    div()
        .flex()
        .flex_col()
        .gap(metrics::SPACE_2)
        .child(
            div()
                .text_color(theme.ink_muted)
                .child("Quel type de projet voulez-vous analyser ?"),
        )
        .children(Kind::ALL.into_iter().map(|kind| {
            div()
                .id(kind.id())
                .flex()
                .items_center()
                .gap(metrics::SPACE_3)
                .p(metrics::SPACE_3)
                .rounded(metrics::RADIUS_LG)
                .border_1()
                .border_color(theme.border)
                .cursor_pointer()
                .hover(move |style| style.bg(theme.bg_hover).border_color(theme.accent))
                .on_click(cx.listener(move |app, _, window, cx| app.choose_kind(kind, window, cx)))
                .child(
                    div()
                        .flex_none()
                        .size(OPTION_ICON_BOX)
                        .flex()
                        .items_center()
                        .justify_center()
                        .rounded(metrics::RADIUS)
                        .bg(theme.bg_active)
                        .child(Icon::new(kind.icon(), theme.accent_text)),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .child(div().font_weight(FontWeight::SEMIBOLD).child(kind.title()))
                        .child(
                            div()
                                .text_size(metrics::TEXT_SM)
                                .text_color(theme.ink_muted)
                                .child(kind.description()),
                        ),
                )
        }))
        .child(
            div()
                .pt(metrics::SPACE_1)
                .text_size(metrics::TEXT_SM)
                .text_color(theme.ink_soft)
                .child(
                    "Astuce : vous pouvez aussi déposer un dossier n'importe où dans la fenêtre.",
                ),
        )
}

pub(in crate::ui) fn git_form(
    modal: &NewProjectModal,
    theme: Theme,
    cx: &mut Context<VigieApp>,
) -> impl IntoElement {
    let submit = if modal.busy {
        "Clonage…"
    } else {
        "Cloner et ajouter"
    };
    let progress = modal.busy.then(|| {
        let current = modal
            .progress
            .lock()
            .map_or_else(|poisoned| poisoned.into_inner().clone(), |p| p.clone());
        let mut label = format!("{} · {} %", current.step, current.percent);
        if !current.detail.is_empty() {
            label.push_str(&format!(" · {}", current.detail));
        }
        div()
            .flex()
            .flex_col()
            .gap(metrics::SPACE_1)
            .child(ProgressBar::new(f32::from(current.percent) / 100., theme))
            .child(
                div()
                    .text_size(metrics::TEXT_SM)
                    .text_color(theme.ink_muted)
                    .child(label),
            )
    });
    div()
        .flex()
        .flex_col()
        .gap(metrics::SPACE_3)
        .child(div().text_color(theme.ink_muted).child(
            "Le dépôt est copié sur cette machine, puis analysé en local. \
             Seuls les dépôts publics sont pris en charge pour l'instant.",
        ))
        .child(
            div()
                .flex()
                .flex_col()
                .gap(metrics::SPACE_2)
                .child(
                    div()
                        .text_size(metrics::TEXT_SM)
                        .font_weight(FontWeight::MEDIUM)
                        .child("Adresse du dépôt"),
                )
                .child(modal.url_input.clone())
                .children(progress)
                .children(modal.error.clone().map(|error| {
                    div()
                        .text_size(metrics::TEXT_SM)
                        .text_color(theme.danger)
                        .child(error)
                }))
                .children(
                    modal
                        .clone_error
                        .as_ref()
                        .map(|error| clone_error_help(error, theme)),
                ),
        )
        .child(
            div()
                .flex()
                .justify_end()
                .gap(metrics::SPACE_2)
                .child(
                    Button::new("new-project-back", "Retour", theme)
                        .variant(ButtonVariant::Ghost)
                        .on_click(
                            cx.listener(|app, _, window, cx| app.back_to_choices(window, cx)),
                        ),
                )
                .child(
                    Button::new("new-project-clone", submit, theme)
                        .variant(ButtonVariant::Primary)
                        .on_click(cx.listener(|app, _, _, cx| app.clone_repository(cx))),
                ),
        )
}

/// Explication d'un clonage raté et, pour un dépôt privé, les étapes à suivre.
pub(in crate::ui) fn clone_error_help(
    error: &CloneError,
    theme: Theme,
) -> impl IntoElement + use<> {
    let steps = error.help_steps();
    let command = error.command.clone();
    div()
        .flex()
        .flex_col()
        .gap(metrics::SPACE_2)
        .text_size(metrics::TEXT_SM)
        .child(div().text_color(theme.danger).child(error.message.clone()))
        .children(error.detail.clone().map(|detail| {
            div()
                .font_family(crate::theme::fonts::MONO)
                .text_color(theme.ink_muted)
                .child(format!("Git : {detail}"))
        }))
        .when(!steps.is_empty(), |this| {
            this.child(
                div()
                    .flex()
                    .flex_col()
                    .gap(metrics::SPACE_1)
                    .p(metrics::SPACE_3)
                    .rounded(metrics::RADIUS)
                    .bg(theme.bg_hover)
                    .child(
                        div()
                            .font_weight(FontWeight::MEDIUM)
                            .child("Pour cloner un dépôt privé"),
                    )
                    .children(steps.into_iter().enumerate().map(|(ix, step)| {
                        div()
                            .flex()
                            .gap(metrics::SPACE_2)
                            .text_color(theme.ink_muted)
                            .child(div().flex_none().child(format!("{}.", ix + 1)))
                            .child(div().flex_1().min_w_0().child(step))
                    }))
                    .children(command.map(|command| {
                        let copied = command.clone();
                        div()
                            .flex()
                            .items_center()
                            .gap(metrics::SPACE_2)
                            .mt(metrics::SPACE_1)
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .px(metrics::SPACE_2)
                                    .py(metrics::SPACE_1)
                                    .rounded(metrics::RADIUS)
                                    .bg(theme.bg_surface)
                                    .border_1()
                                    .border_color(theme.border_soft)
                                    .font_family(crate::theme::fonts::MONO)
                                    .text_color(theme.ink)
                                    .child(command),
                            )
                            .child(
                                Button::new("copy-clone-command", "Copier", theme)
                                    .variant(ButtonVariant::Default)
                                    .on_click(move |_, _, cx| {
                                        cx.write_to_clipboard(ClipboardItem::new_string(
                                            copied.clone(),
                                        ));
                                    }),
                            )
                    }))
                    .child(
                        div()
                            .mt(metrics::SPACE_1)
                            .text_color(theme.ink_muted)
                            .child(
                                "Ou clonez-le vous-même puis ajoutez-le avec « Dossier local ».",
                            ),
                    ),
            )
        })
}
