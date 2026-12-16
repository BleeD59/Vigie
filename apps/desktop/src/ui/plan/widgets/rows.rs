//! Lignes du plan de correction et leur détail.

use super::*;

/// Une correction : case à cocher, règle, emplacement, « Ouvrir », points.
pub(in crate::ui) fn plan_row(
    gi: usize,
    open: bool,
    report: &AnalysisReport,
    theme: Theme,
    cx: &mut Context<VigieApp>,
) -> AnyElement {
    let group = &report.groups()[gi];
    let resolved = report.is_group_resolved(gi);
    let count = group.occurrences.len();
    let first = &report.issues[group.occurrences[0]];
    let files: std::collections::HashSet<&str> = group
        .occurrences
        .iter()
        .map(|&ix| report.issues[ix].file.as_ref())
        .collect();
    let location = match files.len() {
        0 | 1 => first.location().to_string(),
        n => format!("{} et {} autres fichiers", first.location(), n - 1),
    };
    let severity = format!(
        "{}{}",
        if group.review {
            crate::engine::local_rules::review_label(&group.rule)
        } else {
            group.severity.label().to_owned()
        },
        if count > 1 {
            format!(" ×{count}")
        } else {
            String::new()
        }
    );
    let severity_tone = if group.review {
        theme.ink_muted
    } else {
        severity_color(group.severity, &theme)
    };

    div()
        .id(("plan-row", gi))
        .flex()
        .items_center()
        .gap(metrics::SPACE_3)
        .px(metrics::SPACE_4)
        .py(metrics::SPACE_3)
        .border_t_1()
        .border_color(theme.border_soft)
        .when(resolved, |this| this.bg(theme.success_bg))
        .child(
            div()
                .id(("plan-check", gi))
                .flex_none()
                .size(CHECK_SIZE)
                .flex()
                .items_center()
                .justify_center()
                .rounded(px(4.))
                .border_1()
                .cursor_pointer()
                .map(|this| {
                    if resolved {
                        this.bg(theme.success)
                            .border_color(theme.success)
                            .child(Icon::new(IconName::Check, theme.bg_surface).size(px(12.)))
                    } else {
                        this.bg(theme.bg_surface)
                            .border_color(theme.ink_soft)
                            .hover(|style| style.border_color(theme.ink))
                    }
                })
                .on_click(cx.listener(move |app, _, _, cx| app.toggle_group_resolved(gi, cx))),
        )
        .child(
            div()
                .id(("plan-toggle", gi))
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(2.))
                .cursor_pointer()
                .on_click(cx.listener(move |app, _, _, cx| app.toggle_plan_group(gi, cx)))
                .child(
                    div()
                        .flex()
                        .items_baseline()
                        .gap(metrics::SPACE_2)
                        .child(
                            Icon::new(
                                if open {
                                    IconName::ChevronDown
                                } else {
                                    IconName::ChevronRight
                                },
                                theme.ink_soft,
                            )
                            .size(metrics::ICON_SM),
                        )
                        .child(
                            div()
                                .min_w_0()
                                .truncate()
                                .font_weight(FontWeight::MEDIUM)
                                .when(resolved, |this| {
                                    this.text_color(theme.ink_soft).line_through()
                                })
                                .child(group.title.clone()),
                        )
                        .child(
                            div()
                                .flex_none()
                                .text_size(metrics::TEXT_XS)
                                .text_color(severity_tone)
                                .child(severity),
                        ),
                )
                .child(
                    div()
                        .truncate()
                        .font_family(fonts::MONO)
                        .text_size(metrics::TEXT_SM)
                        .text_color(theme.ink_soft)
                        .child(location),
                ),
        )
        .map(|this| {
            if resolved {
                this.child(
                    div()
                        .flex_none()
                        .text_size(metrics::TEXT_SM)
                        .text_color(theme.success)
                        .child("Corrigé, à confirmer"),
                )
            } else {
                this.child(row_actions(gi, theme, cx))
            }
        })
        .child(
            div()
                .w(GAIN_WIDTH)
                .flex_none()
                .flex()
                .justify_end()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(if resolved {
                    theme.success
                } else {
                    theme.accent_text
                })
                .child(short_points(report.base_gain(gi))),
        )
        .into_any_element()
}

/// Correction dépliée, centrée sur le projet : pourquoi, comment corriger,
/// puis chaque endroit trouvé avec sa ligne de code et « Ouvrir ».
pub(in crate::ui) fn plan_detail(
    gi: usize,
    report: &AnalysisReport,
    root: &std::path::Path,
    copied: bool,
    theme: Theme,
    cx: &mut Context<VigieApp>,
) -> AnyElement {
    let group = &report.groups()[gi];
    let first = &report.issues[group.occurrences[0]];
    let text = crate::model::rule_text(&first.rule);
    let why = text
        .as_ref()
        .map(|t| t.why.to_owned())
        .or_else(|| first.explanation.as_ref().map(|e| e.to_string()));
    let fix = text
        .as_ref()
        .map(|t| t.fix.to_owned())
        .or_else(|| first.fix.as_ref().map(|f| f.to_string()));
    let files: std::collections::BTreeSet<&str> = group
        .occurrences
        .iter()
        .map(|&ix| report.issues[ix].file.as_ref())
        .collect();
    let count = group.occurrences.len();

    // Lignes des fichiers, lues une fois chacun.
    let mut sources: std::collections::HashMap<&str, Option<String>> = Default::default();
    let mut places = Vec::new();
    for (n, &ix) in group.occurrences.iter().take(SHOWN_PLACES).enumerate() {
        let issue = &report.issues[ix];
        let file: &str = issue.file.as_ref();
        let snippet = issue.line.and_then(|line| {
            let text = sources
                .entry(file)
                .or_insert_with(|| std::fs::read_to_string(root.join(file)).ok());
            text.as_deref()?
                .lines()
                .nth(line.saturating_sub(1) as usize)
                .map(|l| l.trim().chars().take(SNIPPET_CHARS).collect::<String>())
        });
        let target = (issue.file != GIT_PSEUDO_FILE).then(|| (issue.file.to_string(), issue.line));
        places.push(
            div()
                .flex()
                .flex_col()
                .gap(metrics::SPACE_1)
                .py(metrics::SPACE_2)
                .border_t_1()
                .border_color(theme.border_soft)
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(metrics::SPACE_3)
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .font_family(fonts::MONO)
                                .text_size(metrics::TEXT_SM)
                                .font_weight(FontWeight::MEDIUM)
                                .child(issue.location()),
                        )
                        .children(target.map(|(file, line)| {
                            Button::new(("plan-place-open", gi * 10_000 + n), "Ouvrir", theme)
                                .variant(ButtonVariant::Ghost)
                                .on_click(cx.listener(move |app, _, window, cx| {
                                    app.open_in_ide(&file, line, window, cx)
                                }))
                        })),
                )
                .children(snippet.filter(|s| !s.is_empty()).map(|snippet| {
                    div()
                        .px(metrics::SPACE_3)
                        .py(px(5.))
                        .rounded(metrics::RADIUS)
                        .bg(theme.danger.opacity(0.06))
                        .border_1()
                        .border_color(theme.danger.opacity(0.18))
                        .font_family(fonts::MONO)
                        .text_size(metrics::TEXT_SM)
                        .truncate()
                        .child(snippet)
                })),
        );
    }
    let hidden = count.saturating_sub(SHOWN_PLACES);

    let paragraph = |label: &'static str, text: String| {
        div()
            .flex()
            .flex_col()
            .gap(px(2.))
            .child(
                div()
                    .text_size(metrics::TEXT_XS)
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(theme.ink_soft)
                    .child(label),
            )
            .child(div().text_size(metrics::TEXT_SM).child(text))
    };

    div()
        .flex()
        .flex_col()
        .gap(metrics::SPACE_3)
        .pl(px(48.))
        .pr(metrics::SPACE_4)
        .pt(metrics::SPACE_1)
        .pb(metrics::SPACE_4)
        .bg(theme.bg_hover)
        .border_t_1()
        .border_color(theme.border_soft)
        .when(why.is_some() || fix.is_some(), |this| {
            this.child(
                div()
                    .flex()
                    .gap(metrics::SPACE_5)
                    .pt(metrics::SPACE_2)
                    .children(why.map(|why| div().flex_1().child(paragraph("POURQUOI", why))))
                    .children(
                        fix.map(|fix| div().flex_1().child(paragraph("COMMENT CORRIGER", fix))),
                    ),
            )
        })
        .child(
            div()
                .flex()
                .flex_col()
                .child(
                    div()
                        .pb(metrics::SPACE_1)
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(format!(
                            "Trouvée {} dans ce projet · {}",
                            count_label(count as u32, "fois", "fois"),
                            count_label(files.len() as u32, "fichier", "fichiers")
                        )),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(metrics::SPACE_3)
                        .pb(metrics::SPACE_2)
                        .child(
                            Button::new(("plan-group-prompt", gi), "Prompt IA", theme)
                                .icon(IconName::Sparkles)
                                .variant(ButtonVariant::Ghost)
                                .tooltip(
                                    "Copie un prompt qui demande à une IA de vérifier puis \
                                     corriger cette correction à chaque endroit (secrets masqués).",
                                )
                                .on_click(cx.listener(move |app, _, _, cx| {
                                    app.copy_fix_prompt(Some(gi), cx)
                                })),
                        )
                        .when(copied, |this| {
                            this.child(
                                div()
                                    .text_size(metrics::TEXT_XS)
                                    .text_color(theme.ink_muted)
                                    .child("Copié dans le presse-papiers."),
                            )
                        }),
                )
                .children(places)
                .when(hidden > 0, |this| {
                    this.child(
                        div()
                            .pt(metrics::SPACE_2)
                            .text_size(metrics::TEXT_SM)
                            .text_color(theme.ink_muted)
                            .child(format!(
                                "+ {}.",
                                count_label(hidden as u32, "autre endroit", "autres endroits")
                            )),
                    )
                }),
        )
        .into_any_element()
}

/// « Faux positif » (ouvre la modale de signalement) et « Ouvrir ».
pub(in crate::ui) fn row_actions(
    gi: usize,
    theme: Theme,
    cx: &mut Context<VigieApp>,
) -> AnyElement {
    div()
        .flex()
        .items_center()
        .gap(metrics::SPACE_2)
        .child(
            div()
                .id(("plan-false-positive", gi))
                .flex()
                .items_center()
                .gap(metrics::SPACE_2)
                .h(metrics::CONTROL_H)
                .px(metrics::SPACE_3)
                .rounded(metrics::RADIUS)
                .border_1()
                .border_color(theme.border)
                .bg(theme.bg_surface)
                .text_size(metrics::TEXT_SM)
                .font_weight(FontWeight::MEDIUM)
                .text_color(theme.ink_muted)
                .cursor_pointer()
                .hover(|style| style.bg(theme.bg_hover))
                .on_click(
                    cx.listener(move |app, _, window, cx| app.open_false_positive(gi, window, cx)),
                )
                .child(Icon::new(IconName::Flag, theme.ink_muted).size(metrics::ICON_SM))
                .child("Faux positif"),
        )
        .child(
            Button::new(("plan-open", gi), "Ouvrir", theme)
                .icon(IconName::ArrowRight)
                .on_click(
                    cx.listener(move |app, _, window, cx| app.open_group_in_code(gi, window, cx)),
                ),
        )
        .into_any_element()
}
