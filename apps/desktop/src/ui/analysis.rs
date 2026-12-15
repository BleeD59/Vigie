//! Écran « Problèmes » : quatre vues du même rapport.
//!
//! - **Général** (`general.rs`) : les catégories, en liste, et le détail de l'une d'elles.
//! - **Plan** (`plan.rs`) : corrections triées par points, note estimée.
//! - **Patterns** (`patterns.rs`) : une boîte par pattern de conception, avec des astuces.
//! - **Code** (`ide.rs`) : l'éditeur, pour corriger, ou la carte du code.

use gpui::{AnyElement, FontWeight, Hsla, div, prelude::*, px};

use super::app::{VigieApp, WorkspaceView};
use super::components::{Button, ButtonVariant, IconName, Logo};
use super::home::{count_label, surface};
use crate::model::{Grade, Severity};
use crate::theme::{Theme, metrics};

const NOTICE_LOGO_SIZE: gpui::Pixels = px(20.);

impl VigieApp {
    pub(super) fn render_analysis(&self, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        let (Some(project), Some(report)) = (self.project(), self.report()) else {
            return div().into_any_element();
        };
        let body = match self.workspace_view {
            WorkspaceView::General => self.render_general_page(report, theme, cx),
            WorkspaceView::List => self.render_correction_plan(report, theme, cx),
            WorkspaceView::Patterns => padded(
                "patterns-view",
                div()
                    .flex()
                    .flex_col()
                    .gap(metrics::SPACE_5)
                    .child(self.workspace_header(theme, cx))
                    .children(self.render_analysis_card(theme, cx))
                    .child(self.render_patterns(report, theme, cx)),
            ),
            // Code et Dépendances : contenu avec ses marges, défilant.
            WorkspaceView::Code => padded(
                "code-view",
                div()
                    .flex()
                    .flex_col()
                    .gap(metrics::SPACE_5)
                    .child(self.workspace_header(theme, cx))
                    .children(self.render_analysis_card(theme, cx))
                    .child(self.code_switch(theme, cx))
                    .map(|this| {
                        if self.code_map_open {
                            this.child(self.code_map_card(report, theme, cx))
                        } else {
                            this.child(self.render_ide(theme, cx))
                        }
                    }),
            ),
            WorkspaceView::Dependencies => padded(
                "dependencies-view",
                div()
                    .flex()
                    .flex_col()
                    .gap(metrics::SPACE_5)
                    .child(self.workspace_header(theme, cx))
                    .child(self.render_dependencies(theme, cx)),
            ),
            WorkspaceView::Settings => padded(
                "settings-view",
                div()
                    .flex()
                    .flex_col()
                    .gap(metrics::SPACE_5)
                    .child(self.workspace_header(theme, cx))
                    .child(self.render_project_settings(theme, cx)),
            ),
            WorkspaceView::Security => padded(
                "security-view",
                div()
                    .flex()
                    .flex_col()
                    .gap(metrics::SPACE_5)
                    .child(self.workspace_header(theme, cx))
                    .child(self.render_security(theme, cx)),
            ),
            WorkspaceView::Versioning => padded(
                "versioning-view",
                div()
                    .flex()
                    .flex_col()
                    .gap(metrics::SPACE_5)
                    .child(self.workspace_header(theme, cx))
                    .children(self.render_analysis_card(theme, cx))
                    .child(self.render_versioning(report, theme, cx)),
            ),
        };
        // Note gagnée grâce aux corrections : bandeau au-dessus de la vue.
        let body = match self.celebration {
            Some(grade) => div()
                .size_full()
                .flex()
                .flex_col()
                .child(
                    div()
                        .px(metrics::SPACE_6)
                        .pt(metrics::SPACE_3)
                        .child(celebration_notice(&project.name, grade, theme, cx)),
                )
                .child(div().flex_1().min_h_0().child(body))
                .into_any_element(),
            None => body,
        };
        // Le panneau de la note reste à droite, quel que soit l'onglet.
        div()
            .size_full()
            .flex()
            .child(div().flex_1().min_w_0().h_full().child(body))
            .child(self.render_score_aside(report, theme, cx))
            .into_any_element()
    }

    /// En-tête du projet : nom et chemin, dernière analyse, puis les onglets
    /// soulignés (la note est dans le panneau de droite).
    pub(super) fn workspace_header(&self, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        let Some(project) = self.project() else {
            return div().into_any_element();
        };
        let report = project.report.as_ref();
        let now = crate::engine::cve::unix_now();
        let mut parts = vec![match report {
            // Libellé recalculé à chaque affichage (« à l'instant » vieillit).
            Some(report) if report.summary.analyzed_at_unix > 0 => format!(
                "Analysé {}",
                crate::time::relative_label(report.summary.analyzed_at_unix, now)
            ),
            Some(report) => format!("Analysé {}", report.summary.analyzed_at),
            None => "Pas encore analysé".to_owned(),
        }];
        if project.remote.is_some() {
            parts.push(refresh_label(&project.path, now));
        }
        if let Some(report) = report {
            let open = report
                .issues
                .iter()
                .enumerate()
                .filter(|(ix, issue)| !issue.review && !report.is_resolved(*ix))
                .count() as u32;
            parts.push(count_label(
                report.summary.file_count,
                "fichier",
                "fichiers",
            ));
            parts.push(count_label(open, "problème ouvert", "problèmes ouverts"));
        }
        let subline = parts.join(" · ");

        let title = div()
            .flex_1()
            .min_w_0()
            .flex()
            .flex_col()
            .gap(metrics::SPACE_1)
            .child(
                div()
                    .flex()
                    .items_baseline()
                    .gap(metrics::SPACE_3)
                    .child(
                        div()
                            .flex_none()
                            .text_size(metrics::TEXT_XL)
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(project.name.clone()),
                    )
                    .child(
                        div()
                            .min_w_0()
                            .truncate()
                            .text_size(metrics::TEXT_SM)
                            .text_color(theme.ink_muted)
                            .child(project.display_path().to_string()),
                    ),
            )
            .child(
                div()
                    .text_size(metrics::TEXT_SM)
                    .text_color(theme.ink_muted)
                    .child(subline),
            )
            .children(report.and_then(|report| {
                let summary = &report.summary;
                (summary.candidate_count > summary.file_count).then(|| {
                    div()
                        .text_size(metrics::TEXT_SM)
                        .text_color(theme.warning)
                        .child(format!(
                            "Limite atteinte : {} fichiers analysés sur {}. Réglable dans Réglages, onglet Analyse.",
                            super::home::thousands(summary.file_count),
                            super::home::thousands(summary.candidate_count),
                        ))
                })
            }));

        let top = div()
            .flex()
            .items_center()
            .gap(metrics::SPACE_4)
            .child(title);

        div()
            .flex()
            .flex_col()
            .gap(metrics::SPACE_4)
            .child(top)
            .child(
                div()
                    .border_b_1()
                    .border_color(theme.border)
                    .child(view_switch(self.workspace_view, theme, cx)),
            )
            .into_any_element()
    }

    /// Bascule de l'onglet Code : l'éditeur ou la carte du code.
    fn code_switch(&self, theme: Theme, cx: &mut Context<Self>) -> impl IntoElement {
        let option = |id: &'static str, label: &'static str, map: bool| {
            Button::new(id, label, theme)
                .variant(if self.code_map_open == map {
                    ButtonVariant::Default
                } else {
                    ButtonVariant::Ghost
                })
                .on_click(cx.listener(move |app, _, _, cx| {
                    app.code_map_open = map;
                    cx.notify();
                }))
        };
        div()
            .flex()
            .gap(metrics::SPACE_2)
            .child(option("code-editor", "Éditeur", false))
            .child(option("code-map", "Carte du code", true))
    }
}

/// Vue avec les marges de l'écran, qui défile verticalement.
fn padded(id: &'static str, content: impl IntoElement) -> AnyElement {
    div()
        .id(id)
        .size_full()
        .overflow_y_scroll()
        .px(metrics::SPACE_8)
        .py(metrics::SPACE_6)
        .child(content)
        .into_any_element()
}

/// Points rapportés, courts : « +5 », « +0,4 ».
pub(super) fn short_points(points: f32) -> String {
    if points >= 0.95 {
        format!("+{}", points.round() as i64)
    } else {
        format!("+{points:.1}").replace('.', ",")
    }
}

pub(super) fn severity_color(severity: Severity, theme: &Theme) -> Hsla {
    match severity {
        Severity::Critical => theme.danger,
        Severity::Warning => theme.warning,
        Severity::Info => theme.ink_soft,
    }
}

/// Petit titre de section en capitales (« CORRECTIF PROPOSÉ »).
pub(super) fn section_caption(text: &str, theme: Theme) -> impl IntoElement {
    div()
        .text_size(metrics::TEXT_XS)
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(theme.ink_soft)
        .child(text.to_uppercase())
}

/// « Relancer l'analyse » du projet affiché. Pendant l'analyse : inactif.
///
/// `prominent` : action principale du panneau « Votre note » (or plein, grande,
/// toute la largeur) ; sinon bouton secondaire (page du projet, où « Voir les
/// problèmes » est l'action principale).
pub(super) fn rerun_button(
    analyzing: bool,
    prominent: bool,
    theme: Theme,
    cx: &mut Context<VigieApp>,
) -> AnyElement {
    let style = |button: Button| {
        if prominent {
            button.variant(ButtonVariant::Primary).large().full_width()
        } else {
            button
        }
    };
    let dimmed = |button: Button| {
        div()
            .opacity(0.6)
            .when(prominent, |this| this.w_full())
            .child(style(button))
            .into_any_element()
    };
    if analyzing {
        return dimmed(Button::new("rerun", "Analyse en cours…", theme).icon(IconName::Refresh));
    }
    style(Button::new("rerun", "Relancer l'analyse", theme).icon(IconName::Refresh))
        .on_click(cx.listener(|app, _, _, cx| app.start_analysis(cx)))
        .into_any_element()
}

/// Note gagnée grâce aux corrections : une ligne, sans emphase.
pub(super) fn celebration_notice(
    project: &str,
    grade: Grade,
    theme: Theme,
    cx: &mut Context<VigieApp>,
) -> impl IntoElement + use<> {
    surface(theme)
        .flex()
        .items_center()
        .gap(metrics::SPACE_3)
        .px(metrics::SPACE_4)
        .py(metrics::SPACE_2)
        .child(Logo::new(NOTICE_LOGO_SIZE))
        .child(div().flex_1().child(format!(
            "Avec vos corrections, {project} passe en {grade} (estimation)."
        )))
        .child(
            Button::new("dismiss-celebration", "Fermer", theme)
                .variant(ButtonVariant::Ghost)
                .on_click(cx.listener(|app, _, _, cx| app.dismiss_celebration(cx))),
        )
}

/// Bascule Plan / Patterns / Code / Dépendances de l'écran d'analyse.
/// Onglet souligné des écrans à onglets (Problèmes, Réglages).
pub(super) fn underline_tab(
    id: &'static str,
    label: &'static str,
    active: bool,
    theme: Theme,
    on_click: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .py(metrics::SPACE_2)
        .mb(px(-1.))
        .border_b_2()
        .cursor_pointer()
        .border_color(if active {
            theme.ink
        } else {
            gpui::transparent_black()
        })
        .when(active, |this| this.font_weight(FontWeight::SEMIBOLD))
        .when(!active, |this| {
            this.text_color(theme.ink_muted)
                .hover(|style| style.text_color(theme.ink))
        })
        .on_click(on_click)
        .child(label)
}

fn view_switch(
    current: WorkspaceView,
    theme: Theme,
    cx: &mut Context<VigieApp>,
) -> impl IntoElement {
    let item = |id: &'static str, label: &'static str, view: WorkspaceView| {
        underline_tab(
            id,
            label,
            current == view,
            theme,
            cx.listener(move |app, _, window, cx| app.set_workspace_view(view, window, cx)),
        )
    };
    div()
        .flex()
        .gap(metrics::SPACE_6)
        .child(item("view-general", "Général", WorkspaceView::General))
        .child(item("view-list", "Plan", WorkspaceView::List))
        .child(item("view-security", "Sécurité", WorkspaceView::Security))
        .child(item("view-patterns", "Patterns", WorkspaceView::Patterns))
        .child(item("view-code", "Code", WorkspaceView::Code))
        .child(item(
            "view-deps",
            "Dépendances",
            WorkspaceView::Dependencies,
        ))
        .child(item(
            "view-versioning",
            "Versioning",
            WorkspaceView::Versioning,
        ))
        .child(item("view-settings", "Paramètres", WorkspaceView::Settings))
}

/// « Dépôt actualisé il y a 2 h » (date de la dernière actualisation du
/// clone, manuelle ou planifiée), ou « copie locale effacée ».
fn refresh_label(path: &std::path::Path, now: u64) -> String {
    if !path.is_dir() {
        return "copie locale effacée".to_owned();
    }
    match super::automation::last_refresh_at(path) {
        0 => "dépôt jamais actualisé".to_owned(),
        at => format!("dépôt actualisé {}", crate::time::relative_label(at, now)),
    }
}
