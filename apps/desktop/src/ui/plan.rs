//! Écran « Problèmes », vue Plan : les corrections triées par points
//! rapportés, à cocher, avec la note estimée qui monte dans la colonne de droite.

use gpui::{AnyElement, FontWeight, Window, div, prelude::*, px};

use super::analysis::{rerun_button, severity_color, short_points};
use super::app::{VigieApp, WorkspaceView};
use super::components::{Button, ButtonVariant, Icon, IconName, grade_color};
use super::home::count_label;
use crate::export::Format;
use crate::model::{AnalysisReport, Category, Grade};
use crate::theme::{Theme, fonts, metrics};

mod widgets;
pub(in crate::ui) use widgets::*;

/// Endroits montrés au plus quand une correction est dépliée.
const SHOWN_PLACES: usize = 30;
/// Caractères gardés de la ligne de code d'un endroit.
const SNIPPET_CHARS: usize = 160;
/// Pseudo-fichier des relevés de l'historique Git (pas de fichier à ouvrir).
const GIT_PSEUDO_FILE: &str = "Historique Git";
/// Corrections proposées au plus dans « Gains rapides ».
const MAX_QUICK: usize = 5;
/// Largeur de fenêtre sous laquelle le panneau de la note se replie.
pub(super) const NARROW_WINDOW: gpui::Pixels = px(1200.);
const ASIDE_WIDTH: gpui::Pixels = px(320.);
/// Panneau « Votre note » réduit : une bande avec la note.
const COLLAPSED_WIDTH: gpui::Pixels = px(56.);
const COLLAPSED_GRADE: gpui::Pixels = px(26.);
/// Réglage mémorisé : panneau « Votre note » réduit.
pub(super) const SCORE_PANEL_COLLAPSED: &str = "score_panel_collapsed";
const CHECK_SIZE: gpui::Pixels = px(16.);
const GAIN_WIDTH: gpui::Pixels = px(56.);
const BIG_GRADE: gpui::Pixels = px(120.);

impl VigieApp {
    /// Ouvre le groupe `gi` dans l'onglet Code, sur sa première occurrence.
    pub(super) fn open_group_in_code(
        &mut self,
        gi: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.selected_group = Some(gi);
        self.selected_occurrence = 0;
        let target = self
            .selected_issue_index()
            .and_then(|ix| self.report()?.issues.get(ix))
            .map(|issue| (issue.file.to_string(), issue.line));
        match target {
            Some((file, line)) => self.open_in_ide(&file, line, window, cx),
            None => self.set_workspace_view(WorkspaceView::Code, window, cx),
        }
    }

    /// Déplie (ou replie) une correction du Plan sur tous ses endroits.
    fn toggle_plan_group(&mut self, gi: usize, cx: &mut Context<Self>) {
        self.plan_expanded = (self.plan_expanded != Some(gi)).then_some(gi);
        cx.notify();
    }

    pub(super) fn render_correction_plan(
        &self,
        report: &AnalysisReport,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        if self.project().is_none() {
            return div().into_any_element();
        }
        let filter = self.category_filter;
        // Filtré sur une catégorie (depuis l'onglet Général) : ses corrections
        // seulement, toujours triées par points, sans « Gains rapides ».
        let (order, quick) = match filter {
            None => report.correction_plan(MAX_QUICK),
            Some(category) => {
                let (order, _) = report.correction_plan(MAX_QUICK);
                let order: Vec<usize> = order
                    .into_iter()
                    .filter(|&gi| report.groups()[gi].category == category)
                    .collect();
                (order, 0)
            }
        };
        let current = report.summary.grade();
        let target_score = report.score_with(&order[..quick]);
        let target = Grade::from_score(target_score);

        let title = if let Some(category) = filter {
            if order.is_empty() {
                format!("{} · rien à corriger", category.label())
            } else {
                format!(
                    "{} · {}",
                    category.label(),
                    count_label(order.len() as u32, "correction", "corrections")
                )
            }
        } else if order.is_empty() {
            "Aucun problème à corriger".to_owned()
        } else if target.is_better_than(current) {
            format!(
                "Passez de {current} à {target} en {}",
                count_label(quick as u32, "correction", "corrections")
            )
        } else {
            format!(
                "Les {} qui rapportent le plus",
                count_label(quick as u32, "correction", "corrections")
            )
        };

        let expanded = self.plan_expanded;
        let root = self.project().map(|p| p.path.clone()).unwrap_or_default();
        let rows = |range: &[usize], cx: &mut Context<Self>| {
            let mut out = Vec::new();
            for &gi in range {
                let open = expanded == Some(gi);
                out.push(plan_row(gi, open, report, theme, cx));
                if open {
                    let copied = self.prompt_copied == Some(super::fix_prompt::Copied::Group(gi));
                    out.push(plan_detail(gi, report, &root, copied, theme, cx));
                }
            }
            out
        };
        let quick_rows = rows(&order[..quick], cx);
        let rest_rows = rows(&order[quick..], cx);

        let list = div()
            .flex()
            .flex_col()
            .rounded(metrics::RADIUS_LG)
            .overflow_hidden()
            .bg(theme.bg_surface)
            .border_1()
            .border_color(theme.border)
            .when(quick > 0, |this| {
                this.child(caption("Gains rapides · triés par points rapportés", theme))
            })
            .children(quick_rows)
            .when(quick > 0 && target_score > report.summary.score, |this| {
                this.child(
                    div()
                        .px(metrics::SPACE_4)
                        .py(metrics::SPACE_2)
                        .border_t_1()
                        .border_color(theme.border)
                        .bg(theme.accent_soft)
                        .text_color(theme.accent_text)
                        .font_weight(FontWeight::MEDIUM)
                        .child(format!(
                            "↑ {} font passer la note à {target} ({target_score})",
                            if quick == 1 {
                                "Cette correction".to_owned()
                            } else {
                                format!("Ces {quick} corrections")
                            }
                        )),
                )
            })
            .when(!rest_rows.is_empty(), |this| {
                this.child(caption(
                    if quick > 0 {
                        "Ensuite"
                    } else {
                        "Corrections · triées par points rapportés"
                    },
                    theme,
                ))
                .children(rest_rows)
            });

        div()
            .size_full()
            .flex()
            .child(
                div()
                    .id("plan-main")
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .overflow_y_scroll()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(metrics::SPACE_5)
                            .px(metrics::SPACE_8)
                            .py(metrics::SPACE_6)
                            // Même en-tête que les autres onglets (nom, onglets).
                            .child(self.workspace_header(theme, cx))
                            .child(
                                div()
                                    .text_size(TITLE_SIZE)
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(title),
                            )
                            .children(self.render_analysis_card(theme, cx))
                            .children(filter.map(|category| {
                                filter_notice(category, order.is_empty(), theme, cx)
                            }))
                            .when(!order.is_empty(), |this| this.child(list)),
                    ),
            )
            .into_any_element()
    }

    /// Panneau de la note, à droite de tous les onglets du projet (Plan, Revue,
    /// Code, Dépendances) : note actuelle et estimée, relance de l'analyse.
    pub(super) fn render_score_aside(
        &self,
        report: &AnalysisReport,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let Some(project) = self.project() else {
            return div().into_any_element();
        };
        // Fenêtre étroite : le panneau se replie de lui-même.
        if self.score_panel_collapsed || self.viewport_width < NARROW_WINDOW {
            return collapsed_aside(report, theme, cx);
        }
        let (order, _) = report.correction_plan(MAX_QUICK);
        // Relancer (action principale, toute la largeur), puis télécharger le
        // rapport (PDF ou Markdown).
        let actions = div()
            .flex()
            .flex_col()
            .gap(metrics::SPACE_2)
            .child(rerun_button(
                self.is_analyzing(&project.path),
                true,
                theme,
                cx,
            ))
            .child(
                div()
                    .flex()
                    .gap(metrics::SPACE_2)
                    .child(
                        div().flex_1().child(
                            Button::new("export-pdf", "Rapport PDF", theme)
                                .icon(IconName::Export)
                                .full_width()
                                .on_click(
                                    cx.listener(|app, _, _, cx| app.export_report(Format::Pdf, cx)),
                                ),
                        ),
                    )
                    .child(
                        div().flex_1().child(
                            Button::new("export-markdown", "Markdown", theme)
                                .full_width()
                                .on_click(cx.listener(|app, _, _, cx| {
                                    app.export_report(Format::Markdown, cx)
                                })),
                        ),
                    ),
            )
            .child(
                Button::new("plan-ai-prompt", "Prompt de correction pour une IA", theme)
                    .icon(IconName::Sparkles)
                    .full_width()
                    .tooltip(
                        "Copie un prompt qui demande à une IA de vérifier puis corriger les \
                         problèmes ouverts (30 au plus, les plus graves d'abord). Les secrets \
                         sont masqués ; Vigie n'envoie rien.",
                    )
                    .on_click(cx.listener(|app, _, _, cx| app.copy_fix_prompt(None, cx))),
            )
            .when(
                self.prompt_copied == Some(super::fix_prompt::Copied::Plan),
                |this| {
                    this.child(
                        div()
                            .text_size(metrics::TEXT_XS)
                            .text_color(theme.ink_muted)
                            .child("Prompt copié : collez-le dans l'IA de votre choix."),
                    )
                },
            )
            .into_any_element();
        // Bouton « Réduire » en haut à droite du panneau.
        div()
            .relative()
            .h_full()
            .flex_none()
            .child(score_aside(report, &order, actions, theme))
            .child(
                div()
                    .absolute()
                    .top(metrics::SPACE_5)
                    .right(metrics::SPACE_4)
                    .child(panel_toggle(
                        "score-panel-collapse",
                        IconName::ChevronRight,
                        theme,
                        cx,
                    )),
            )
            .into_any_element()
    }

    /// Réduit ou rouvre le panneau « Votre note » ; le choix est gardé.
    fn toggle_score_panel(&mut self, cx: &mut Context<Self>) {
        self.score_panel_collapsed = !self.score_panel_collapsed;
        crate::store::set_setting(SCORE_PANEL_COLLAPSED, self.score_panel_collapsed);
        cx.notify();
    }

    /// Demande où enregistrer le rapport du projet affiché, l'écrit, puis le
    /// montre dans le Finder (l'Explorateur sous Windows).
    pub(super) fn export_report(&mut self, format: Format, cx: &mut Context<Self>) {
        let (Some(project), Some(report)) = (self.project(), self.report()) else {
            return;
        };
        let advisories: Vec<&crate::model::Advisory> = self
            .alerts
            .iter()
            .filter(|alert| alert.project_path == project.path)
            .collect();
        let audit = self.audits.get(&project.path).cloned();
        let bytes = match crate::export::render(
            format,
            &project.name,
            report,
            &advisories,
            audit.as_deref(),
        ) {
            Ok(bytes) => bytes,
            Err(err) => {
                log::error!("[export] {err}");
                return;
            }
        };
        let name = crate::export::file_name(&project.name, report, format);
        let directory = directories::UserDirs::new()
            .and_then(|d| d.download_dir().map(std::path::Path::to_path_buf))
            .or_else(crate::paths::home_dir)
            .unwrap_or_default();
        let target = cx.prompt_for_new_path(&directory, Some(&name));
        cx.spawn(async move |_, cx| {
            let Ok(Ok(Some(path))) = target.await else {
                return;
            };
            match std::fs::write(&path, &bytes) {
                Ok(()) => {
                    cx.update(|cx| cx.reveal_path(&path));
                }
                Err(err) => log::error!("[export] écriture de {} : {err}", path.display()),
            }
        })
        .detach();
    }
}

const TITLE_SIZE: gpui::Pixels = px(22.);

#[cfg(test)]
mod tests;
