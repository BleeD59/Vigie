//! Vue de l'analyse en cours.

use super::*;

impl VigieApp {
    /// Carte d'analyse en haut de la page du projet sélectionné.
    pub(in crate::ui) fn render_analysis_card(
        &self,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> Option<gpui::AnyElement> {
        let run = self.analysis_run.as_ref()?;
        if self
            .project()
            .is_none_or(|project| project.path != run.path)
        {
            return None;
        }

        let card = surface(theme)
            .flex()
            .items_center()
            .gap(metrics::SPACE_4)
            .px(metrics::SPACE_4)
            .py(metrics::SPACE_3);

        if let Some(message) = &run.failure {
            return Some(
                card.child(Icon::new(IconName::Close, theme.danger))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(format!("L'analyse n'a pas abouti : {message}")),
                    )
                    .child(close_button(theme, cx))
                    .into_any_element(),
            );
        }

        if let Some(outcome) = &run.outcome {
            let color = grade_tone(outcome.score, &theme);
            let plural = |n: usize| if n > 1 { "s" } else { "" };
            let mut detail = format!(
                "{} / 100 · {} problème{}",
                outcome.score,
                outcome.issues,
                plural(outcome.issues)
            );
            if outcome.critical > 0 {
                detail.push_str(&format!(
                    " dont {} critique{}",
                    outcome.critical,
                    plural(outcome.critical)
                ));
            }
            return Some(
                card.child(
                    div()
                        .relative()
                        .size(GAUGE_SIZE)
                        .flex_none()
                        .child(ring(f32::from(outcome.score) / 100., color, theme.track))
                        .child(
                            div()
                                .absolute()
                                .inset_0()
                                .flex()
                                .items_center()
                                .justify_center()
                                .font_family(fonts::DISPLAY)
                                .font_weight(FontWeight::BOLD)
                                .text_size(metrics::TEXT_LG)
                                .child(outcome.grade.label()),
                        ),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(metrics::SPACE_1)
                        .child(
                            div()
                                .font_weight(FontWeight::MEDIUM)
                                .child("Analyse terminée"),
                        )
                        .child(
                            div()
                                .text_size(metrics::TEXT_SM)
                                .text_color(theme.ink_muted)
                                .child(detail),
                        ),
                )
                .child(
                    Button::new("analysis-open", "Voir les problèmes", theme)
                        .variant(ButtonVariant::Primary)
                        .on_click(cx.listener(|app, _, _, cx| {
                            app.open_analysis(cx);
                            app.dismiss_analysis(cx);
                        })),
                )
                .child(close_button(theme, cx))
                .into_any_element(),
            );
        }

        // En cours : une carte compacte, avec les chiffres réels du moteur.
        let progress = run.progress();
        let (title, facts, detail) = (progress.title, progress.facts, progress.detail);
        Some(
            card.child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap(metrics::SPACE_2)
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(metrics::SPACE_2)
                            .child(spinner(theme))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .font_weight(FontWeight::MEDIUM)
                                    .child(title),
                            )
                            .child(
                                div()
                                    .flex_none()
                                    .text_size(metrics::TEXT_SM)
                                    .text_color(theme.ink_muted)
                                    .child(facts),
                            )
                            .child(
                                div()
                                    .flex_none()
                                    .w(px(44.))
                                    .flex()
                                    .justify_end()
                                    .font_family(fonts::MONO)
                                    .text_size(metrics::TEXT_SM)
                                    .text_color(theme.ink_muted)
                                    .child(format!("{} %", run.percent)),
                            ),
                    )
                    .child(ProgressBar::new(run.percent as f32 / 100., theme))
                    .child(
                        div()
                            .truncate()
                            .font_family(fonts::MONO)
                            .text_size(metrics::TEXT_SM)
                            .text_color(theme.ink_soft)
                            .child(detail),
                    ),
            )
            .into_any_element(),
        )
    }
}
