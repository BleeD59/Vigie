//! Éléments de l'onglet Général : axes, tendances, tuiles.

use super::*;

/// Icône de chaque catégorie (chemin d'asset).
pub(in crate::ui) fn category_icon(category: Category) -> &'static str {
    match category {
        Category::Security => "icons/category-security.svg",
        Category::Quality => "icons/category-quality.svg",
        Category::Git => "icons/git-branch.svg",
        Category::Devops => "icons/category-devops.svg",
        Category::Pattern => "icons/category-pattern.svg",
        Category::Dependencies => "icons/category-dependencies.svg",
        Category::Tests => "icons/category-tests.svg",
    }
}

/// Note d'un axe : la moyenne de ses catégories examinées (aucune : `None`).
pub(in crate::ui) fn axis_score_of(categories: &[CategoryScore], axis: &Axis) -> Option<u8> {
    let scores: Vec<u32> = categories
        .iter()
        .filter(|s| s.applicable && axis.categories.contains(&s.category))
        .map(|s| u32::from(s.score))
        .collect();
    (!scores.is_empty())
        .then(|| (scores.iter().sum::<u32>() as f32 / scores.len() as f32).round() as u8)
}

/// Problèmes ouverts de l'axe, et parmi eux les critiques.
pub(in crate::ui) fn axis_counts(report: &AnalysisReport, axis: &Axis) -> (u32, u32) {
    axis.categories
        .iter()
        .map(|&c| open_counts(report, c))
        .fold((0, 0), |(o, c), (a, b)| (o + a, c + b))
}

/// Règle la plus fréquente parmi les problèmes ouverts de l'axe.
pub(in crate::ui) fn top_rule(report: &AnalysisReport, axis: &Axis) -> Option<(String, u32)> {
    let mut counts: Vec<(&str, u32)> = Vec::new();
    for (ix, issue) in report.issues.iter().enumerate() {
        if !axis.categories.contains(&issue.category) || issue.review || report.is_resolved(ix) {
            continue;
        }
        match counts.iter_mut().find(|(t, _)| *t == issue.title.as_ref()) {
            Some(entry) => entry.1 += 1,
            None => counts.push((issue.title.as_ref(), 1)),
        }
    }
    counts
        .into_iter()
        .max_by_key(|&(_, n)| n)
        .map(|(t, n)| (t.to_owned(), n))
}

/// Ligne de faits d'une carte : (texte, alarme). L'axe Architecture détaille
/// ses catégories ; Dépendances ajoute les alertes CVE.
pub(in crate::ui) fn axis_line(
    report: &AnalysisReport,
    axis: &Axis,
    alerts: u32,
) -> Vec<(String, bool)> {
    if axis.categories.len() > 1 {
        let mut examined: Vec<String> = Vec::new();
        let mut idle: Vec<&str> = Vec::new();
        for &category in axis.categories {
            match category_score(report, category).filter(|s| s.applicable) {
                Some(s) => examined.push(format!("{} {}", category.label(), s.score)),
                None => idle.push(category.label()),
            }
        }
        let mut out: Vec<(String, bool)> = examined.into_iter().map(|t| (t, false)).collect();
        if !idle.is_empty() {
            let names = match idle.as_slice() {
                [one] => (*one).to_owned(),
                [rest @ .., last] => format!("{} et {last}", rest.join(", ")),
                [] => String::new(),
            };
            out.push((format!("{names} : rien à examiner"), false));
        }
        return out;
    }
    let category = axis.categories[0];
    let (open, critical) = axis_counts(report, axis);
    let mut out: Vec<(String, bool)> = Vec::new();
    if category_score(report, category).is_none_or(|s| !s.applicable) && open == 0 {
        out.push(("Rien à examiner".to_owned(), false));
    } else if open == 0 {
        out.push(("Aucun problème".to_owned(), false));
    } else {
        out.push((count_label(open, "problème", "problèmes"), false));
        if critical > 0 {
            out.push((count_label(critical, "critique", "critiques"), true));
        }
    }
    if category == Category::Dependencies {
        if alerts > 0 {
            out.push((count_label(alerts, "alerte CVE", "alertes CVE"), false));
        }
    } else if let Some((rule, n)) = top_rule(report, axis).filter(|&(_, n)| n > 1) {
        out.push((format!("{rule} ×{}", thousands(n)), false));
    }
    out
}

/// Annonce du héraut : la note et son évolution, puis ce qui reste critique
/// (ou le palier suivant).
pub(in crate::ui) fn announcement(
    name: &str,
    score: u8,
    previous: Option<u8>,
    critical: &[(&str, u32)],
    next: Option<(&str, u8)>,
) -> (String, String) {
    let grade = Grade::from_score(score).label();
    let delta = previous.map(|p| i32::from(score) - i32::from(p));
    let points = |d: i32| {
        if d > 0 {
            format!("+{}", count_label(d as u32, "point", "points"))
        } else {
            format!("−{}", count_label(d.unsigned_abs(), "point", "points"))
        }
    };
    let headline = match (previous, delta) {
        (None, _) => format!("{name} obtient {grade} à sa première analyse."),
        (Some(p), Some(0)) if Grade::from_score(p).label() == grade => {
            format!("{name} reste à {grade}, note stable.")
        }
        (Some(p), Some(d)) if Grade::from_score(p).label() == grade => {
            format!(
                "{name} reste à {grade}, {} depuis l'analyse précédente.",
                points(d)
            )
        }
        (Some(_), Some(d)) if d > 0 => {
            format!(
                "{name} passe à {grade}, {} depuis l'analyse précédente.",
                points(d)
            )
        }
        (Some(_), Some(d)) => {
            format!(
                "{name} descend à {grade}, {} depuis l'analyse précédente.",
                points(d)
            )
        }
        _ => String::new(),
    };
    let total: u32 = critical.iter().map(|(_, n)| n).sum();
    let detail = if total > 0 {
        let places: Vec<String> = critical.iter().map(|(a, _)| a.to_lowercase()).collect();
        let places = match places.as_slice() {
            [one] => one.clone(),
            [rest @ .., last] => format!("{} et {last}", rest.join(", ")),
            [] => String::new(),
        };
        format!(
            "{} {}, en {places}.",
            count_label(total, "problème critique", "problèmes critiques"),
            if total > 1 { "restent" } else { "reste" }
        )
    } else {
        match next {
            Some((g, n)) => format!(
                "Aucun problème critique. Encore {} pour atteindre {g}.",
                count_label(u32::from(n), "point", "points")
            ),
            None => "Aucun problème critique : la meilleure note est atteinte.".to_owned(),
        }
    };
    (headline, detail)
}

/// Courbe d'un axe : les notes des dernières analyses, à l'échelle de leur
/// écart (une note stable reste une ligne droite).
pub(in crate::ui) fn trend_line(scores: Vec<u8>, color: Hsla) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |bounds, _, window, _| {
            if scores.is_empty() {
                return;
            }
            let low = f32::from(*scores.iter().min().unwrap_or(&0)) - 4.;
            let high = f32::from(*scores.iter().max().unwrap_or(&100)) + 2.;
            let range = (high - low).max(1.);
            let step = if scores.len() > 1 {
                (bounds.size.width - px(4.)) / (scores.len() - 1) as f32
            } else {
                px(0.)
            };
            let at = |ix: usize, score: u8| {
                point(
                    bounds.left() + px(2.) + step * ix as f32,
                    bounds.bottom()
                        - px(2.)
                        - (bounds.size.height - px(4.)) * ((f32::from(score) - low) / range),
                )
            };
            let mut path = PathBuilder::stroke(px(2.5));
            if scores.len() == 1 {
                path.move_to(at(0, scores[0]));
                path.line_to(point(bounds.right() - px(2.), at(0, scores[0]).y));
            } else {
                for (ix, &score) in scores.iter().enumerate() {
                    if ix == 0 {
                        path.move_to(at(ix, score));
                    } else {
                        path.line_to(at(ix, score));
                    }
                }
            }
            if let Ok(path) = path.build() {
                window.paint_path(path, color);
            }
        },
    )
    .size_full()
}

/// Bascule sur l'onglet qui détaille la catégorie (le Plan filtré si elle n'a
/// pas d'onglet à elle).
pub(in crate::ui) fn open_category(
    app: &mut VigieApp,
    category: Category,
    window: &mut gpui::Window,
    cx: &mut Context<VigieApp>,
) {
    match category {
        Category::Pattern => app.set_workspace_view(WorkspaceView::Patterns, window, cx),
        Category::Dependencies => app.set_workspace_view(WorkspaceView::Dependencies, window, cx),
        Category::Git => app.set_workspace_view(WorkspaceView::Versioning, window, cx),
        _ => {
            app.set_workspace_view(WorkspaceView::List, window, cx);
            app.category_filter = Some(category);
        }
    }
    cx.notify();
}

pub(in crate::ui) fn category_score(
    report: &AnalysisReport,
    category: Category,
) -> Option<&CategoryScore> {
    report
        .categories
        .iter()
        .find(|score| score.category == category)
}

/// Problèmes encore ouverts de la catégorie, et parmi eux les critiques.
pub(in crate::ui) fn open_counts(report: &AnalysisReport, category: Category) -> (u32, u32) {
    report
        .issues
        .iter()
        .enumerate()
        .filter(|(ix, issue)| {
            issue.category == category && !issue.review && !report.is_resolved(*ix)
        })
        .fold((0, 0), |(open, critical), (_, issue)| {
            (
                open + 1,
                critical + u32::from(issue.severity == Severity::Critical),
            )
        })
}

/// Couleur de la note ; grise pour une catégorie sans rien à examiner.
pub(in crate::ui) fn tone(score: Option<&CategoryScore>, theme: Theme) -> Hsla {
    match score {
        Some(score) if score.applicable => grade_color(score.grade(), &theme),
        _ => theme.ink_soft,
    }
}

/// Couleur d'un dossier : vert s'il est propre, rouge s'il a des critiques ou
/// beaucoup de problèmes par fichier, ambre sinon (plus soutenu au-delà de 1,5).
pub(in crate::ui) fn tile_color(folder: &Folder, theme: Theme) -> Hsla {
    let density = folder.density();
    if folder.issues == 0 {
        theme.success.opacity(0.13)
    } else if folder.critical > 0 || density > 3. {
        theme.danger.opacity(0.14)
    } else if density > 1.5 {
        theme.accent.opacity(0.30)
    } else {
        theme.accent.opacity(0.14)
    }
}

/// Un dossier de la carte, placé en fractions du conteneur.
pub(in crate::ui) fn folder_tile(
    ix: usize,
    folder: &Folder,
    rect: Rect,
    theme: Theme,
    cx: &mut Context<VigieApp>,
) -> AnyElement {
    let small = rect.w * rect.h < SMALL_TILE;
    let meta = format!(
        "{} · {}",
        count_label(folder.files as u32, "fichier", "fichiers"),
        if folder.issues == 0 {
            "propre".to_owned()
        } else {
            count_label(folder.issues as u32, "problème", "problèmes")
        }
    );
    let open = folder.first.clone();

    let tile = div()
        .id(SharedString::from(format!("code-map-{ix}")))
        .size_full()
        .flex()
        .flex_col()
        .gap(px(2.))
        .p(if small {
            metrics::SPACE_2
        } else {
            metrics::SPACE_3
        })
        .rounded(metrics::RADIUS_LG)
        .overflow_hidden()
        .bg(tile_color(folder, theme))
        .child(
            div()
                .w_full()
                .truncate()
                .font_family(fonts::MONO)
                .font_weight(FontWeight::MEDIUM)
                .text_size(if small {
                    metrics::TEXT_XS
                } else {
                    metrics::TEXT_SM
                })
                .child(folder.name.clone()),
        )
        .when(!small, |this| {
            this.child(
                div()
                    .w_full()
                    .truncate()
                    .text_size(metrics::TEXT_XS)
                    .text_color(theme.ink_muted)
                    .child(meta),
            )
            .when(folder.critical > 0, |this| {
                this.child(
                    div()
                        .text_size(metrics::TEXT_XS)
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme.danger)
                        .child(count_label(folder.critical as u32, "critique", "critiques")),
                )
            })
            .children(folder.top.clone().map(|top| {
                div()
                    .w_full()
                    .truncate()
                    .text_size(metrics::TEXT_XS)
                    .text_color(theme.ink_soft)
                    .child(top)
            }))
        })
        .when_some(open, |this, (file, line)| {
            this.cursor_pointer()
                .hover(|style| style.opacity(0.85))
                .on_click(
                    cx.listener(move |app, _, window, cx| app.open_in_ide(&file, line, window, cx)),
                )
        });

    div()
        .absolute()
        .left(relative(rect.x))
        .top(relative(rect.y))
        .w(relative(rect.w))
        .h(relative(rect.h))
        .p(TILE_GAP)
        .child(tile)
        .into_any_element()
}

/// Légende de la carte.
pub(in crate::ui) fn legend(theme: Theme) -> Div {
    let swatch = |color: Hsla, label: &'static str| {
        div()
            .flex()
            .items_center()
            .gap(metrics::SPACE_1)
            .child(div().size(px(10.)).rounded(px(3.)).bg(color))
            .child(label)
    };
    div()
        .flex()
        .flex_wrap()
        .items_center()
        .gap(metrics::SPACE_4)
        .text_size(metrics::TEXT_XS)
        .text_color(theme.ink_muted)
        .child("Taille : nombre de fichiers")
        .child("Couleur : problèmes par fichier")
        .child(swatch(theme.success.opacity(0.13), "propre"))
        .child(swatch(theme.accent.opacity(0.14), "peu"))
        .child(swatch(theme.accent.opacity(0.30), "beaucoup"))
        .child(swatch(
            theme.danger.opacity(0.14),
            "critique ou très chargé",
        ))
        .child("Un clic ouvre le problème le plus grave du dossier.")
}
