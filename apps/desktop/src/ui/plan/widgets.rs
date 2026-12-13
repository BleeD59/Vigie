//! Éléments du plan de correction : lignes, détail, panneau de note.

use super::*;

mod rows;
pub(in crate::ui) use rows::*;

/// Bandeau du Plan filtré : la catégorie, et « Tout afficher » pour retirer le filtre.
pub(in crate::ui) fn filter_notice(
    category: Category,
    empty: bool,
    theme: Theme,
    cx: &mut Context<VigieApp>,
) -> impl IntoElement {
    div()
        .flex()
        .items_center()
        .gap(metrics::SPACE_3)
        .px(metrics::SPACE_4)
        .py(metrics::SPACE_2)
        .rounded(metrics::RADIUS_LG)
        .border_1()
        .border_color(theme.border)
        .bg(theme.bg_surface)
        .text_size(metrics::TEXT_SM)
        .child(
            div()
                .flex_1()
                .min_w_0()
                .text_color(if empty {
                    theme.success
                } else {
                    theme.ink_muted
                })
                .child(if empty {
                    format!("Aucun problème dans la catégorie {}.", category.label())
                } else {
                    format!("Seulement la catégorie {}.", category.label())
                }),
        )
        .child(
            Button::new("plan-filter-clear", "Tout afficher", theme)
                .variant(ButtonVariant::Ghost)
                .on_click(cx.listener(|app, _, _, cx| {
                    app.category_filter = None;
                    cx.notify();
                })),
        )
}

pub(in crate::ui) fn caption(text: &str, theme: Theme) -> impl IntoElement {
    div()
        .px(metrics::SPACE_4)
        .pt(metrics::SPACE_4)
        .pb(metrics::SPACE_2)
        .text_size(metrics::TEXT_XS)
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(theme.ink_soft)
        .child(text.to_uppercase())
}

/// Bouton icône qui réduit ou rouvre le panneau de la note.
pub(in crate::ui) fn panel_toggle(
    id: &'static str,
    icon: IconName,
    theme: Theme,
    cx: &mut Context<VigieApp>,
) -> impl IntoElement {
    div()
        .id(id)
        .flex()
        .items_center()
        .justify_center()
        .size(metrics::CONTROL_H)
        .rounded(metrics::RADIUS)
        .cursor_pointer()
        .hover(|style| style.bg(theme.bg_hover))
        .on_click(cx.listener(|app, _, _, cx| app.toggle_score_panel(cx)))
        .child(Icon::new(icon, theme.ink_muted))
}

/// Panneau réduit : la note et le score dans une bande, un clic le rouvre.
pub(in crate::ui) fn collapsed_aside(
    report: &AnalysisReport,
    theme: Theme,
    cx: &mut Context<VigieApp>,
) -> AnyElement {
    let grade = Grade::from_score(report.projected_score());
    div()
        .id("score-panel-collapsed")
        .w(COLLAPSED_WIDTH)
        .flex_none()
        .h_full()
        .flex()
        .flex_col()
        .items_center()
        .gap(metrics::SPACE_3)
        .py(metrics::SPACE_5)
        .bg(theme.bg_surface)
        .border_l_1()
        .border_color(theme.border)
        .cursor_pointer()
        .hover(|style| style.bg(theme.bg_hover))
        .on_click(cx.listener(|app, _, _, cx| app.toggle_score_panel(cx)))
        .child(Icon::new(IconName::ChevronLeft, theme.ink_muted))
        .child(
            div()
                .font_family(fonts::DISPLAY)
                .font_weight(FontWeight::BOLD)
                .text_size(COLLAPSED_GRADE)
                .text_color(grade_color(grade, &theme))
                .child(grade.label()),
        )
        .child(
            div()
                .text_size(metrics::TEXT_XS)
                .text_color(theme.ink_soft)
                .child(report.projected_score().to_string()),
        )
        .into_any_element()
}

/// Phrase du panneau de la note : l'évolution, puis le palier suivant et la
/// correction qui suffit à l'atteindre, ou l'effet des corrections cochées.
pub(in crate::ui) fn score_sentence(
    delta: Option<i16>,
    next: Option<(&str, u8)>,
    enough: Option<(&str, usize)>,
    estimated: Option<(&str, u8)>,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    match delta {
        Some(0) => parts.push("Stable.".to_owned()),
        Some(d) if d > 0 => parts.push(format!(
            "+{d} point{} depuis l'analyse précédente.",
            if d > 1 { "s" } else { "" }
        )),
        Some(d) => parts.push(format!(
            "−{} point{} depuis l'analyse précédente.",
            d.unsigned_abs(),
            if d.unsigned_abs() > 1 { "s" } else { "" }
        )),
        None => {}
    }
    if let Some((grade, score)) = estimated {
        parts.push(format!("Avec les corrections cochées : {grade}, {score}."));
    } else {
        match (next, enough) {
            (Some((grade, n)), Some((rule, count))) => parts.push(format!(
                "Encore {n} point{} pour {grade} : corriger « {rule} » ({count}) suffit.",
                if n > 1 { "s" } else { "" }
            )),
            (Some((grade, n)), None) => parts.push(format!(
                "Encore {n} point{} pour {grade}.",
                if n > 1 { "s" } else { "" }
            )),
            (None, _) => parts.push("La meilleure note est atteinte.".to_owned()),
        }
    }
    parts.join(" ")
}

/// Panneau de la note, minimal : la lettre en très grand, la note sur 100,
/// une phrase, puis la relance et les exports en bas.
pub(in crate::ui) fn score_aside(
    report: &AnalysisReport,
    order: &[usize],
    rerun: AnyElement,
    theme: Theme,
) -> impl IntoElement {
    let score = report.summary.score;
    let projected = report.projected_score();
    let current = Grade::from_score(score);
    let next = report.next_grade();
    // La première correction du plan qui, seule, atteint le palier suivant.
    let enough = next.and_then(|next| {
        order
            .iter()
            .copied()
            .filter(|&gi| !report.is_group_resolved(gi))
            .find(|&gi| report.base_gain(gi) >= f32::from(next.points_needed))
            .map(|gi| {
                let group = &report.groups()[gi];
                (group.title.to_string(), group.occurrences.len())
            })
    });
    let estimated_label = Grade::from_score(projected).label();
    let sentence = score_sentence(
        report.summary.delta(),
        next.map(|n| (n.grade.label(), n.points_needed)),
        enough.as_ref().map(|(t, n)| (t.as_str(), *n)),
        (projected > score).then_some((estimated_label, projected)),
    );

    div()
        .w(ASIDE_WIDTH)
        .flex_none()
        .h_full()
        .flex()
        .flex_col()
        .px(metrics::SPACE_6)
        .py(metrics::SPACE_6)
        .bg(theme.bg_surface)
        .border_l_1()
        .border_color(theme.border)
        .child(
            div()
                .flex_1()
                .flex()
                .flex_col()
                .items_center()
                .justify_center()
                .gap(metrics::SPACE_3)
                .child(
                    div()
                        .font_family(fonts::DISPLAY)
                        .font_weight(FontWeight::BOLD)
                        .text_size(BIG_GRADE)
                        .line_height(BIG_GRADE)
                        .text_color(grade_color(current, &theme))
                        .child(current.label()),
                )
                .child(
                    div()
                        .text_size(metrics::TEXT_LG)
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(format!("{score} sur 100")),
                )
                .child(
                    div()
                        .max_w(px(240.))
                        .text_center()
                        .text_size(metrics::TEXT_SM)
                        .line_height(px(21.))
                        .text_color(theme.ink_muted)
                        .child(sentence),
                ),
        )
        .child(rerun)
}
