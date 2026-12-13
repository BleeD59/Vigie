//! Éléments communs des pages d'accueil.

use super::*;

/// Note du projet à gauche, détail par catégorie à droite, dans une seule surface.
pub(in crate::ui) fn score_panel(report: &AnalysisReport, theme: Theme) -> impl IntoElement {
    let summary = &report.summary;
    let grade = summary.grade();

    let score = div()
        .w(SCORE_COLUMN_WIDTH)
        .flex_none()
        .flex()
        .flex_col()
        .gap(metrics::SPACE_2)
        .p(metrics::SPACE_5)
        .border_r_1()
        .border_color(theme.border_soft)
        .child(
            div()
                .flex()
                .items_end()
                .gap(metrics::SPACE_3)
                .child(
                    div()
                        .font_family(fonts::DISPLAY)
                        .font_weight(FontWeight::BOLD)
                        .text_size(metrics::TEXT_SCORE)
                        .line_height(metrics::TEXT_SCORE)
                        .text_color(grade_color(grade, &theme))
                        .child(grade.label()),
                )
                .child(
                    div()
                        .pb(metrics::SPACE_1)
                        .flex()
                        .gap(metrics::SPACE_2)
                        .child(format!("{} / 100", summary.score))
                        .children(summary.delta().filter(|delta| *delta != 0).map(|delta| {
                            div()
                                .text_color(if delta >= 0 {
                                    theme.success
                                } else {
                                    theme.danger
                                })
                                .child(format!("{delta:+}"))
                        })),
                ),
        )
        .child(ProgressBar::new(
            f32::from(report.projected_score()) / 100.,
            theme,
        ))
        .child(
            div()
                .text_size(metrics::TEXT_SM)
                .text_color(theme.ink_muted)
                .child(match report.next_grade() {
                    Some(next) => format!("{} pts avant {}", next.points_needed, next.grade),
                    None => "Note maximale".to_owned(),
                }),
        );

    let categories = div()
        .flex_1()
        .flex()
        .flex_col()
        .justify_center()
        .gap(metrics::SPACE_3)
        .px(metrics::SPACE_6)
        .py(metrics::SPACE_4)
        .children(report.categories.iter().map(|category| {
            div()
                .flex()
                .items_center()
                .gap(metrics::SPACE_4)
                .child(
                    div()
                        .w(LABEL_WIDTH)
                        .flex_none()
                        .flex()
                        .items_center()
                        .gap(metrics::SPACE_1)
                        .child(category.category.label()),
                )
                .child(div().flex_1().child(ProgressBar::new(
                    if category.applicable {
                        f32::from(category.score) / 100.
                    } else {
                        0.
                    },
                    theme,
                )))
                .child(div().w(metrics::SPACE_8).flex().justify_end().child(
                    if category.applicable {
                        GradeText::new(Some(category.grade()), theme).into_any_element()
                    } else {
                        // Rien à examiner (ni Dockerfile/CI, ni tests) : hors de la note.
                        div()
                            .text_size(metrics::TEXT_SM)
                            .text_color(theme.ink_soft)
                            .child("N/A")
                            .into_any_element()
                    },
                ))
        }));

    surface(theme).flex().child(score).child(categories)
}

/// Ligne discrète en bas de la vue d'ensemble : ajouter un autre projet.
pub(in crate::ui) fn drop_hint(theme: Theme, cx: &mut Context<VigieApp>) -> impl IntoElement {
    div()
        .flex()
        .justify_center()
        .gap(metrics::SPACE_1)
        .pt(metrics::SPACE_2)
        .text_size(metrics::TEXT_SM)
        .text_color(theme.ink_soft)
        .child("Déposez un autre dossier dans la fenêtre pour l'analyser, ou")
        .child(
            div()
                .id("hint-new-project")
                .text_color(theme.accent_text)
                .cursor_pointer()
                .hover(|style| style.underline())
                .on_click(cx.listener(|app, _, window, cx| app.open_new_project(window, cx)))
                .child("ajoutez un projet"),
        )
}

/// Titre d'écran avec sa ligne de métadonnées.
pub(in crate::ui) fn page_title(
    title: impl Into<SharedString>,
    meta: impl Into<SharedString>,
    theme: Theme,
) -> impl IntoElement {
    div()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(metrics::SPACE_1)
        .child(
            div()
                .text_size(metrics::TEXT_XL)
                .font_weight(FontWeight::SEMIBOLD)
                .child(title.into()),
        )
        .child(
            div()
                .truncate()
                .text_size(metrics::TEXT_SM)
                .text_color(theme.ink_muted)
                .child(meta.into()),
        )
}

/// En-tête d'une surface : titre, précision discrète, puis actions ajoutées par l'appelant.
pub(in crate::ui) fn section_header(
    title: impl Into<SharedString>,
    detail: impl Into<SharedString>,
    theme: Theme,
) -> Div {
    div()
        .flex()
        .items_center()
        .gap(metrics::SPACE_3)
        .px(metrics::SPACE_4)
        .py(metrics::SPACE_3)
        .child(
            div()
                .text_size(metrics::TEXT_MD)
                .font_weight(FontWeight::SEMIBOLD)
                .child(title.into()),
        )
        .child(
            div()
                .flex_1()
                .text_size(metrics::TEXT_SM)
                .text_color(theme.ink_soft)
                .child(detail.into()),
        )
}

/// Ligne de liste pleine largeur, séparée de la précédente par un filet.
pub(in crate::ui) fn list_row(theme: Theme) -> Div {
    div()
        .flex()
        .gap(metrics::SPACE_3)
        .px(metrics::SPACE_4)
        .py(metrics::SPACE_3)
        .border_t_1()
        .border_color(theme.border_soft)
}

/// Points gagnés en corrigeant un problème, alignés à droite.
pub(in crate::ui) fn points(points: f32, theme: Theme) -> impl IntoElement {
    div()
        .w(POINTS_WIDTH)
        .flex_none()
        .flex()
        .justify_end()
        .text_size(metrics::TEXT_SM)
        .font_weight(FontWeight::MEDIUM)
        .text_color(theme.accent_text)
        .child(format_points(points))
}

/// Surface de travail : fond blanc, bordure, rayon. Jamais imbriquée.
pub(in crate::ui) fn surface(theme: Theme) -> Div {
    div()
        .rounded(metrics::RADIUS_LG)
        .overflow_hidden()
        .bg(theme.bg_surface)
        .border_1()
        .border_color(theme.border)
}

/// « 1 problème », « 3 problèmes » (singulier jusqu'à 1, comme en français).
pub(in crate::ui) fn count_label(count: u32, singular: &str, plural: &str) -> String {
    format!(
        "{} {}",
        thousands(count),
        if count <= 1 { singular } else { plural }
    )
}

/// Nombre avec ses milliers séparés à la française : « 19 357 ».
pub(in crate::ui) fn thousands(n: u32) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (ix, c) in digits.chars().enumerate() {
        if ix > 0 && (digits.len() - ix).is_multiple_of(3) {
            out.push('\u{202F}');
        }
        out.push(c);
    }
    out
}
