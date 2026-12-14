//! Vue d'ensemble : colonnes et cartes d'état.

use super::*;

impl VigieApp {
    /// Une colonne : titre, nombre, sous-titre, puis ses cartes.
    pub(in crate::ui) fn status_column(
        &self,
        projects: &[usize],
        title: &'static str,
        subtitle: &'static str,
        tone: Hsla,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> Div {
        div()
            .flex_1()
            .min_w_0()
            .flex()
            .flex_col()
            .gap(metrics::SPACE_3)
            .p(metrics::SPACE_3)
            .rounded(metrics::RADIUS_LG)
            .border_1()
            .border_color(tone.opacity(0.22))
            .bg(tone.opacity(0.05))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(2.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(metrics::SPACE_2)
                            .child(div().size(metrics::DOT).rounded_full().bg(tone))
                            .child(
                                div()
                                    .text_size(metrics::TEXT_MD)
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(title),
                            )
                            .child(
                                div()
                                    .text_size(metrics::TEXT_SM)
                                    .text_color(theme.ink_muted)
                                    .child(projects.len().to_string()),
                            ),
                    )
                    .child(
                        div()
                            .text_size(metrics::TEXT_XS)
                            .text_color(theme.ink_muted)
                            .child(subtitle),
                    ),
            )
            .when(projects.is_empty(), |this| {
                this.child(
                    div()
                        .py(metrics::SPACE_3)
                        .text_size(metrics::TEXT_SM)
                        .text_color(theme.ink_soft)
                        .child("Aucun projet ici."),
                )
            })
            .children(
                projects
                    .iter()
                    .map(|&ix| self.status_card(ix, &self.projects[ix], theme, cx)),
            )
    }

    /// Carte d'un projet dans sa colonne.
    pub(in crate::ui) fn status_card(
        &self,
        ix: usize,
        project: &Project,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let analyzing = self.is_analyzing(&project.path);
        let alerts = self
            .alerts
            .iter()
            .filter(|alert| alert.project_path == project.path)
            .count();

        let mut card = surface(theme)
            .id(("project-card", ix))
            .flex()
            .flex_col()
            .gap(metrics::SPACE_2)
            .px(metrics::SPACE_4)
            .py(metrics::SPACE_3)
            .border_color(if ix == self.selected_project {
                theme.accent
            } else {
                theme.border
            })
            .cursor_pointer()
            .hover(|style| style.border_color(theme.ink_soft))
            .on_click(cx.listener(move |app, _, _, cx| app.open_project(ix, cx)));

        let name = div()
            .flex_1()
            .min_w_0()
            .truncate()
            .text_size(metrics::TEXT_MD)
            .font_weight(FontWeight::SEMIBOLD)
            .child(project.name.clone());

        if let Some(run) = self.run_snapshot(&project.path) {
            card = card
                .child(div().flex().child(name))
                .child(running_body(&run, theme));
        } else if let Some(report) = &project.report {
            let grade = report.summary.grade();
            let critical = open_critical(report);
            let history: Vec<u8> = self
                .score_history
                .get(&project.path)
                .map(|entries| {
                    entries
                        .iter()
                        .take(SPARK_POINTS)
                        .rev()
                        .map(|e| e.score)
                        .collect()
                })
                .unwrap_or_default();
            let mut facts: Vec<String> = Vec::new();
            if critical > 0 {
                facts.push(count_label(critical, "critique", "critiques"));
            }
            facts.push(count_label(
                report.issues.len() as u32,
                "problème",
                "problèmes",
            ));
            if alerts > 0 {
                facts.push(format!("{alerts} CVE"));
            }
            card = card
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(metrics::SPACE_2)
                        .child(name)
                        .child(
                            div()
                                .flex_none()
                                .font_family(fonts::DISPLAY)
                                .font_weight(FontWeight::BOLD)
                                .text_size(GRADE_SIZE)
                                .line_height(GRADE_SIZE)
                                .text_color(grade_color(grade, &theme))
                                .child(grade.label()),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(metrics::SPACE_2)
                        .child(
                            div()
                                .flex()
                                .items_baseline()
                                .gap(metrics::SPACE_2)
                                .text_size(metrics::TEXT_SM)
                                .text_color(theme.ink_muted)
                                .child(format!("{} / 100", report.summary.score))
                                .children(report.summary.delta().filter(|d| *d != 0).map(|d| {
                                    div()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(if d > 0 {
                                            theme.success
                                        } else {
                                            theme.danger
                                        })
                                        .child(format!("{d:+}"))
                                })),
                        )
                        .when(history.len() > 1, |this| {
                            this.child(sparkline(history, theme))
                        }),
                )
                .child(
                    div()
                        .truncate()
                        .text_size(metrics::TEXT_XS)
                        .text_color(if critical > 0 || alerts > 0 {
                            theme.danger
                        } else {
                            theme.ink_muted
                        })
                        .child(facts.join(" · ")),
                )
                .child(
                    div()
                        .text_size(metrics::TEXT_XS)
                        .text_color(theme.ink_soft)
                        .child(format!("analysé {}", report.summary.analyzed_at)),
                );
        } else {
            card = card.child(div().flex().child(name)).child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(metrics::SPACE_2)
                    .child(
                        div()
                            .text_size(metrics::TEXT_SM)
                            .text_color(theme.ink_muted)
                            .child(if analyzing {
                                "Analyse en cours…"
                            } else {
                                "Pas encore analysé"
                            }),
                    )
                    .when(!analyzing && !self.is_queued(&project.path), |this| {
                        this.child(
                            Button::new(("card-analyze", ix), "Lancer l'analyse", theme)
                                .variant(ButtonVariant::Primary)
                                .icon(IconName::Play)
                                .on_click(cx.listener(move |app, _, _, cx| {
                                    cx.stop_propagation();
                                    app.analyze_project_at(ix, false, cx);
                                })),
                        )
                    }),
            );
        }

        if self.is_queued(&project.path) {
            card = card.child(
                div()
                    .text_size(metrics::TEXT_XS)
                    .text_color(theme.accent_text)
                    .child("En attente d'audit…"),
            );
        }
        if analyzing {
            // Bordure dorée qui « respire » pendant l'analyse.
            let accent = theme.accent;
            card.with_animation(
                ("project-card-pulse", ix),
                Animation::new(Duration::from_millis(1_600))
                    .repeat()
                    .with_easing(pulsating_between(0.25, 1.)),
                move |card, delta| card.border_color(accent.opacity(delta)),
            )
            .into_any_element()
        } else {
            card.into_any_element()
        }
    }
}
