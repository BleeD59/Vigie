//! Onglet « Général » d'un projet : l'annonce du héraut, puis quatre axes en
//! grandes cartes (Sécurité, Qualité, Architecture, Dépendances), chacune avec
//! sa note, ce qui s'y passe et la courbe de ses dernières analyses. L'axe
//! Architecture regroupe Pattern, Versioning, DevOps et Tests. Un clic sur une
//! carte ouvre l'onglet de la catégorie.
//!
//! La carte du code (dossiers en treemap, aire selon le nombre de fichiers,
//! couleur selon les problèmes par fichier) est dans l'onglet Code.

use std::path::Path;

use gpui::{
    AnyElement, Div, FontWeight, Hsla, PathBuilder, Pixels, SharedString, canvas, div, point,
    prelude::*, px, relative, svg,
};

use super::app::{VigieApp, WorkspaceView};
use super::components::{
    Button, ButtonVariant, ProgressBar, grade_color, info_banner, info_banner_with,
};
use super::home::{count_label, surface, thousands};
use crate::model::code_map::{self, Folder, Rect};
use crate::model::{AnalysisReport, Category, CategoryScore, Grade, Severity};
use crate::theme::{Theme, fonts, metrics};

mod view;

mod widgets;
pub(in crate::ui) use widgets::*;

/// Hauteur de la carte et son rapport largeur sur hauteur (pour la disposition).
const MAP_H: Pixels = px(400.);
const MAP_ASPECT: f32 = 2.0;
/// Écart entre deux dossiers de la carte.
const TILE_GAP: Pixels = px(3.);
/// Aire (fraction de la carte) sous laquelle un dossier ne montre que son nom.
const SMALL_TILE: f32 = 0.035;
/// Analyses tracées au plus dans la courbe d'un axe, et sa hauteur.
const TREND_POINTS: usize = 5;
const TREND_H: Pixels = px(70.);
/// Largeur de fenêtre sous laquelle les axes passent sur une colonne.
const ONE_COLUMN: Pixels = px(1080.);

impl VigieApp {
    /// Onglet Général : l'en-tête, la carte d'analyse en cours s'il y en a une,
    /// l'annonce du héraut, puis les quatre axes.
    pub(super) fn render_general_page(
        &self,
        report: &AnalysisReport,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let Some(project) = self.project() else {
            return div().into_any_element();
        };
        let page = div()
            .id("general-view")
            .size_full()
            .overflow_y_scroll()
            .px(metrics::SPACE_8)
            .py(metrics::SPACE_6)
            .flex()
            .flex_col()
            .gap(metrics::SPACE_5)
            .child(self.workspace_header(theme, cx))
            // Seul un échec garde sa carte : la progression et le résultat
            // passent par le bandeau du héraut.
            .when(self.run_failed(), |this| {
                this.children(self.render_analysis_card(theme, cx))
            });

        let history = self.score_history.get(&project.path);
        let previous = history
            .and_then(|entries| entries.get(1))
            .map(|entry| entry.score);
        let critical: Vec<(&'static str, u32)> = AXES
            .iter()
            .map(|axis| (axis.name, axis_counts(report, axis).1))
            .filter(|&(_, n)| n > 0)
            .collect();
        let (headline, detail) = announcement(
            &project.name,
            report.summary.score,
            previous,
            &critical,
            report
                .next_grade()
                .map(|next| (next.grade.label(), next.points_needed)),
        );
        let banner = match self.run_progress() {
            Some(run) => info_banner_with(
                "Analyse en cours",
                run.title,
                format!("{} · {}", run.facts, run.detail),
                Some(ProgressBar::new(run.percent as f32 / 100., theme).into_any_element()),
                Some(
                    div()
                        .flex_none()
                        .font_family(fonts::MONO)
                        .text_size(metrics::TEXT_MD)
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(format!("{} %", run.percent))
                        .into_any_element(),
                ),
                theme,
            ),
            None => info_banner(
                "Synthèse",
                headline,
                detail,
                Some(
                    div()
                        .flex()
                        .gap(metrics::SPACE_2)
                        .child(Button::new("general-plan", "Voir le plan", theme).on_click(
                            cx.listener(|app, _, window, cx| {
                                app.set_workspace_view(WorkspaceView::List, window, cx)
                            }),
                        ))
                        .into_any_element(),
                ),
                theme,
            ),
        };

        let alerts = self
            .alerts
            .iter()
            .filter(|alert| alert.project_path == project.path)
            .count() as u32;
        let cards: Vec<AnyElement> = AXES
            .iter()
            .enumerate()
            .map(|(ix, axis)| {
                let trend: Vec<u8> = history
                    .map(|entries| {
                        entries
                            .iter()
                            .take(TREND_POINTS)
                            .rev()
                            .filter_map(|entry| axis_score_of(&entry.categories, axis))
                            .collect()
                    })
                    .unwrap_or_default();
                self.axis_card(ix, axis, report, trend, alerts, theme, cx)
            })
            .collect();
        let mut cards = cards.into_iter();
        let row = |a: Option<AnyElement>, b: Option<AnyElement>| {
            div()
                .flex_none()
                .flex()
                .gap(metrics::SPACE_4)
                .children(a)
                .children(b)
        };
        // Fenêtre étroite : une carte par ligne.
        let rows: Vec<Div> = if self.viewport_width < ONE_COLUMN {
            cards.map(|card| row(Some(card), None)).collect()
        } else {
            vec![
                row(cards.next(), cards.next()),
                row(cards.next(), cards.next()),
            ]
        };

        page.child(div().flex_none().child(banner))
            .children(rows)
            .children(self.monorepo_section(report, theme, cx))
            .into_any_element()
    }
}

/// Un axe de la page : une ou plusieurs catégories notées ensemble.
pub(crate) struct Axis {
    name: &'static str,
    categories: &'static [Category],
}

const AXES: [Axis; 4] = [
    Axis {
        name: "Sécurité",
        categories: &[Category::Security],
    },
    Axis {
        name: "Qualité",
        categories: &[Category::Quality],
    },
    Axis {
        name: "Architecture",
        categories: &[
            Category::Pattern,
            Category::Git,
            Category::Devops,
            Category::Tests,
        ],
    },
    Axis {
        name: "Dépendances",
        categories: &[Category::Dependencies],
    },
];

#[cfg(test)]
mod tests;
