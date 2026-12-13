//! Vue de la modale de correction d'une dépendance.

use super::*;

/// Barre de chargement indéterminée (un segment doré qui va et vient) et
/// temps écoulé : la commande ne dit pas où elle en est.
pub(in crate::ui) fn loading_bar(elapsed_secs: u64, theme: Theme) -> impl IntoElement {
    let elapsed = if elapsed_secs < 60 {
        format!("{elapsed_secs} s")
    } else {
        format!("{} min {:02} s", elapsed_secs / 60, elapsed_secs % 60)
    };
    div()
        .flex()
        .flex_col()
        .gap(metrics::SPACE_2)
        .child(
            div()
                .flex()
                .justify_between()
                .text_size(metrics::TEXT_SM)
                .child(
                    div()
                        .font_weight(FontWeight::MEDIUM)
                        .child("Correction en cours…"),
                )
                .child(div().text_color(theme.ink_muted).child(elapsed)),
        )
        .child(
            div()
                .relative()
                .w_full()
                .h(px(6.))
                .rounded_full()
                .overflow_hidden()
                .bg(theme.track)
                .child(
                    div()
                        .absolute()
                        .top_0()
                        .h_full()
                        .w(gpui::relative(SEGMENT))
                        .rounded_full()
                        .bg(theme.accent)
                        .with_animation(
                            "dependency-fix-progress",
                            Animation::new(Duration::from_millis(1400)).repeat(),
                            |segment, delta| {
                                // Aller puis retour, du bord gauche au bord droit.
                                let t = if delta < 0.5 {
                                    delta * 2.
                                } else {
                                    (1. - delta) * 2.
                                };
                                segment.left(gpui::relative(t * (1. - SEGMENT)))
                            },
                        ),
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

/// Un avis OSV dans la modale : gravité, identifiant, résumé, lien.
pub(in crate::ui) fn advisory_item(ix: usize, advisory: &Advisory, theme: Theme) -> AnyElement {
    let url = advisory.url.clone();
    let cvss = advisory
        .cvss
        .map(|score| format!("CVSS {score:.1}").replace('.', ","));
    let published = cve::published_label(advisory.published_unix, cve::unix_now());
    div()
        .flex()
        .flex_col()
        .gap(px(2.))
        .p(metrics::SPACE_3)
        .rounded(metrics::RADIUS)
        .bg(theme.bg_page)
        .child(
            div()
                .flex()
                .items_center()
                .gap(metrics::SPACE_3)
                .text_size(metrics::TEXT_SM)
                .text_color(theme.ink_muted)
                .child(SeverityLabel::new(advisory.severity, theme))
                .child(div().font_family(fonts::MONO).child(advisory.id.clone()))
                .children(cvss)
                .child(div().flex_1())
                .child(format!("publiée {published}"))
                .child(
                    Button::new(("dependency-modal-advisory", ix), "Voir l'avis", theme)
                        .variant(ButtonVariant::Ghost)
                        .on_click(move |_, _, cx| cx.open_url(&url)),
                ),
        )
        .child(
            div()
                .text_size(metrics::TEXT_SM)
                .child(advisory.summary.clone()),
        )
        .into_any_element()
}

/// Vulnérabilités connues et version corrigée, ou absence de vulnérabilité.
pub(in crate::ui) fn modal_status(modal: &DependencyModal, vulnerable: bool) -> String {
    if vulnerable {
        format!(
            "{} · {}",
            count_label(
                modal.advisories.len() as u32,
                "vulnérabilité connue",
                "vulnérabilités connues"
            ),
            match &modal.fix {
                Some(fix) => format!("corrigées en {fix}"),
                None => "pas encore de version corrigée".to_owned(),
            }
        )
    } else {
        "Aucune vulnérabilité connue. La commande met le paquet à jour.".to_owned()
    }
}

/// En-tête : paquet, version, écosystème, fermeture.
pub(in crate::ui) fn modal_header(
    modal: &DependencyModal,
    theme: Theme,
    cx: &mut Context<VigieApp>,
) -> impl IntoElement + use<> {
    let dep = &modal.dep;
    let version = if dep.resolved {
        dep.version.clone()
    } else {
        format!("≥ {}", dep.version)
    };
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
                        .text_size(metrics::TEXT_LG)
                        .font_weight(FontWeight::SEMIBOLD)
                        .font_family(fonts::MONO)
                        .child(format!("{} {version}", dep.name)),
                )
                .child(
                    div()
                        .text_size(metrics::TEXT_SM)
                        .text_color(theme.ink_muted)
                        .child(format!(
                            "{} · {} · {}",
                            dep.ecosystem,
                            if dep.direct { "directe" } else { "transitive" },
                            dep.source
                        )),
                ),
        )
        .child(
            div()
                .id("dependency-modal-close")
                .p(metrics::SPACE_1)
                .rounded(metrics::RADIUS)
                .cursor_pointer()
                .hover(move |style| style.bg(theme.bg_hover))
                .on_click(cx.listener(|app, _, _, cx| app.close_dependency_modal(cx)))
                .child(Icon::new(IconName::Close, theme.ink_soft).size(metrics::ICON_SM)),
        )
}

/// Avis de sécurité du paquet (les premiers, puis le nombre restant).
pub(in crate::ui) fn advisory_list(
    modal: &DependencyModal,
    theme: Theme,
) -> impl IntoElement + use<> {
    div()
        .flex()
        .flex_col()
        .gap(metrics::SPACE_2)
        .children(
            modal
                .advisories
                .iter()
                .take(SHOWN_ADVISORIES)
                .enumerate()
                .map(|(ix, advisory)| advisory_item(ix, advisory, theme)),
        )
        .when(modal.advisories.len() > SHOWN_ADVISORIES, |this| {
            this.child(
                div()
                    .text_size(metrics::TEXT_SM)
                    .text_color(theme.ink_muted)
                    .child(format!(
                        "et {}",
                        count_label(
                            (modal.advisories.len() - SHOWN_ADVISORIES) as u32,
                            "autre avis",
                            "autres avis"
                        )
                    )),
            )
        })
}

/// Commande de correction, copiable, ou outil inconnu.
pub(in crate::ui) fn command_block(
    modal: &DependencyModal,
    theme: Theme,
    cx: &mut Context<VigieApp>,
) -> impl IntoElement + use<> {
    let dep = &modal.dep;
    match &modal.command {
        Some(command) => div()
            .flex()
            .flex_col()
            .gap(metrics::SPACE_2)
            .child(caption("Commande", theme))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(metrics::SPACE_2)
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .px(metrics::SPACE_3)
                            .py(metrics::SPACE_2)
                            .rounded(metrics::RADIUS)
                            .border_1()
                            .border_color(theme.border)
                            .bg(theme.code_bg)
                            .font_family(fonts::MONO)
                            .text_size(metrics::TEXT_SM)
                            .text_color(theme.code_text)
                            .child(command.command.clone()),
                    )
                    .child(
                        Button::new(
                            "dependency-modal-copy",
                            if modal.copied { "Copiée" } else { "Copier" },
                            theme,
                        )
                        .variant(ButtonVariant::Ghost)
                        .on_click(cx.listener(|app, _, _, cx| app.copy_modal_command(cx))),
                    ),
            )
            .children(command.note.clone().map(|note| {
                div()
                    .text_size(metrics::TEXT_SM)
                    .text_color(theme.ink_muted)
                    .child(note)
            }))
            .child(
                div()
                    .text_size(metrics::TEXT_SM)
                    .text_color(theme.ink_soft)
                    .child(format!(
                        "« Corriger » l'exécute dans {}, avec votre shell.",
                        modal.root.display()
                    )),
            ),
        None => div()
            .text_size(metrics::TEXT_SM)
            .text_color(theme.ink_muted)
            .child(format!(
                "Vigie ne connaît pas encore l'outil de l'écosystème {}.",
                dep.ecosystem
            )),
    }
}

/// Sortie de la commande en cours ou terminée.
pub(in crate::ui) fn command_output(
    modal: &DependencyModal,
    theme: Theme,
) -> Option<impl IntoElement + use<>> {
    modal.run.as_ref().map(|_| {
        let text = modal
            .output
            .lock()
            .map_or_else(|poisoned| poisoned.into_inner().clone(), |t| t.clone());
        div()
            .id("dependency-modal-output")
            .max_h(OUTPUT_MAX_H)
            .overflow_y_scroll()
            .p(metrics::SPACE_3)
            .rounded(metrics::RADIUS)
            .bg(theme.code_bg)
            .border_1()
            .border_color(theme.border_soft)
            .font_family(fonts::MONO)
            .text_size(metrics::TEXT_XS)
            .text_color(theme.code_text)
            .children(
                text.lines()
                    .map(|line| div().child(line.to_owned()))
                    .collect::<Vec<_>>(),
            )
    })
}

/// Couleur et message du résultat de la commande.
pub(in crate::ui) fn run_result(
    modal: &DependencyModal,
    theme: Theme,
) -> Option<(gpui::Hsla, String)> {
    match &modal.run {
        Some(RunState::Done(true)) => Some((
            theme.success,
            "Correction appliquée. Relancez l'analyse pour relire les versions installées."
                .to_owned(),
        )),
        Some(RunState::Done(false)) => Some((
            theme.danger,
            "La commande a échoué. Lisez la sortie ci-dessus, puis réessayez ou corrigez à la \
                 main."
                .to_owned(),
        )),
        Some(RunState::Failed(message)) => Some((theme.danger, message.to_string())),
        _ => None,
    }
}

/// Boutons : fermer, corriger ou relancer l'analyse.
pub(in crate::ui) fn modal_footer(
    modal: &DependencyModal,
    theme: Theme,
    cx: &mut Context<VigieApp>,
) -> impl IntoElement + use<> {
    let running = matches!(modal.run, Some(RunState::Running));
    let vulnerable = !modal.advisories.is_empty();
    let has_command = modal.command.is_some();
    let succeeded = matches!(modal.run, Some(RunState::Done(true)));
    let action_label = match (&modal.run, vulnerable) {
        (Some(RunState::Running), _) => "Correction en cours…",
        (Some(RunState::Done(false) | RunState::Failed(_)), _) => "Réessayer",
        (_, true) => "Corriger",
        (_, false) => "Mettre à jour",
    };
    div()
        .flex()
        .items_center()
        .justify_end()
        .gap(metrics::SPACE_2)
        .child(
            Button::new("dependency-modal-cancel", "Fermer", theme)
                .variant(ButtonVariant::Ghost)
                .on_click(cx.listener(|app, _, _, cx| app.close_dependency_modal(cx))),
        )
        .child(if succeeded {
            Button::new("dependency-modal-rerun", "Relancer l'analyse", theme)
                .variant(ButtonVariant::Primary)
                .icon(IconName::Refresh)
                .on_click(cx.listener(|app, _, _, cx| app.rerun_after_fix(cx)))
                .into_any_element()
        } else if has_command {
            div()
                .when(running, |this| this.opacity(0.6))
                .child(
                    Button::new("dependency-modal-run", action_label, theme)
                        .variant(ButtonVariant::Primary)
                        .icon(IconName::Play)
                        .on_click(cx.listener(|app, _, _, cx| app.run_modal_command(cx))),
                )
                .into_any_element()
        } else {
            div().into_any_element()
        })
}
