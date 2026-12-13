//! Tableau de bord d'un projet (« Vue d'ensemble ») : notes de sécurité et
//! de qualité, couverture de l'audit, constats par gravité, phases et
//! constats prioritaires. Tout vient de l'instantané du dernier audit
//! (`model::dashboard`) : rien n'est estimé ni simulé.

use std::path::Path;

use gpui::{AnyElement, Div, FontWeight, Hsla, SharedString, div, prelude::*, px};

use super::app::{Screen, VigieApp, WorkspaceView};
use super::components::{
    Button, ButtonVariant, Icon, IconName, Tooltip, badge, ring_gauge, semi_gauge,
};
use super::sidebar::Nav;
use crate::model::dashboard::{
    Level, PhaseRow, PhaseState, Snapshot, TopFinding, quality_label, risk_label,
};
use crate::model::rule_title;
use crate::store;
use crate::theme::{Theme, alpha, fonts, metrics};

mod widgets;
pub(in crate::ui) use widgets::*;

/// Fenêtre plus étroite : les cartes passent les unes sous les autres.
const NARROW: f32 = 1180.;

impl VigieApp {
    pub(super) fn render_dashboard(&self, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        let Some(project) = self.project() else {
            return self.render_project_page(theme, cx);
        };
        if self.report().is_none() {
            return self.render_project_page(theme, cx);
        }
        let Some(snapshot) = self.dashboards.get(&project.path) else {
            // Analyse faite par une version précédente : pas d'instantané.
            return div()
                .flex()
                .flex_col()
                .gap(metrics::SPACE_4)
                .child(page_title(theme, None))
                .child(
                    panel(theme)
                        .items_center()
                        .py(metrics::SPACE_8)
                        .child(Icon::new(IconName::Info, theme.accent).size(px(28.)))
                        .child(
                            div()
                                .text_size(metrics::TEXT_LG)
                                .font_weight(FontWeight::SEMIBOLD)
                                .child("Tableau de bord disponible après le prochain audit"),
                        )
                        .child(note(
                            "La dernière analyse de ce projet date d'une version précédente de \
                             Vigie : relancez l'audit pour afficher les notes séparées, la \
                             couverture et les phases.",
                            theme.ink_muted,
                        ))
                        .child(
                            Button::new("dashboard-launch", "Lancer un audit", theme)
                                .icon(IconName::Play)
                                .variant(ButtonVariant::Primary)
                                .large()
                                .on_click(cx.listener(|app, _, _, cx| {
                                    let ix = app.selected_project;
                                    app.analyze_project_at(ix, true, cx);
                                })),
                        ),
                )
                .into_any_element();
        };

        let narrow = f32::from(self.viewport_width) < NARROW;
        let row = |gap| div().flex().gap(gap).when(narrow, |this| this.flex_col());

        div()
            .flex()
            .flex_col()
            .gap(metrics::SPACE_5)
            .child(page_title(theme, Some(snapshot)))
            .child(
                row(metrics::SPACE_4)
                    .child(security_card(snapshot, theme).flex_1().min_w_0())
                    .child(quality_card(snapshot, theme).flex_1().min_w_0())
                    .child(coverage_card(snapshot, theme).flex_1().min_w_0()),
            )
            .child(self.severity_strip(snapshot, narrow, theme, cx))
            .child(
                row(metrics::SPACE_4)
                    .items_start()
                    .child(phases_panel(snapshot, theme).flex_1().min_w_0())
                    .child(self.priority_panel(snapshot, theme, cx).flex_1().min_w_0()),
            )
            .children((!snapshot.incomplete.is_empty()).then(|| {
                panel(theme)
                    .border_color(alpha(theme.warning, 0.5))
                    .child(card_title(
                        IconName::AlertTriangle,
                        "Contrôles non effectués ou partiels",
                        theme,
                    ))
                    .children(snapshot.incomplete.iter().map(|text| {
                        div()
                            .text_size(metrics::TEXT_SM)
                            .text_color(theme.warning)
                            .child(text.clone())
                    }))
            }))
            .into_any_element()
    }

    fn severity_strip(
        &self,
        snapshot: &Snapshot,
        narrow: bool,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let c = &snapshot.counts;
        let cells: [(&str, IconName, usize, Hsla, bool, &str); 4] = [
            (
                "Critiques",
                IconName::AlertTriangle,
                c.errors,
                theme.severity_critical,
                true,
                "Constats de sécurité de gravité « erreur »",
            ),
            (
                "Attention",
                IconName::AlertTriangle,
                c.warnings,
                theme.severity_high,
                true,
                "Constats de sécurité de gravité « avertissement »",
            ),
            (
                "Infos",
                IconName::Info,
                c.infos,
                theme.severity_low,
                true,
                "Constats de sécurité informatifs",
            ),
            (
                "Qualité",
                IconName::Code,
                c.quality,
                theme.accent,
                false,
                "Constats de qualité du code, hors sécurité",
            ),
        ];
        let mut strip = div()
            .flex()
            .rounded(metrics::RADIUS_LG)
            .bg(theme.bg_surface)
            .border_1()
            .border_color(theme.border)
            .when(narrow, |this| this.flex_wrap());
        for (i, (label, icon, count, color, security, help)) in cells.into_iter().enumerate() {
            strip = strip
                .when(i > 0, |this| {
                    this.child(div().w(px(1.)).my(metrics::SPACE_3).bg(theme.border))
                })
                .child(
                    div()
                        .id(SharedString::new_static(label))
                        .flex_1()
                        .min_w(px(150.))
                        .flex()
                        .flex_col()
                        .items_center()
                        .gap(metrics::SPACE_1)
                        .py(metrics::SPACE_3)
                        .rounded(metrics::RADIUS_LG)
                        .cursor_pointer()
                        .hover(move |s| s.bg(theme.bg_hover))
                        .tooltip(move |_, cx| {
                            Tooltip::view(format!("{help} — ouvrir la liste"), cx)
                        })
                        .on_click(cx.listener(move |app, _, window, cx| {
                            if security {
                                app.navigate(Nav::Vulnerabilities, window, cx);
                            } else {
                                app.navigate(Nav::Analysis, window, cx);
                            }
                        }))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(metrics::SPACE_2)
                                .text_size(metrics::TEXT_LG)
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(color)
                                .child(Icon::new(icon, color).size(px(22.)))
                                .child(label),
                        )
                        .child(
                            div()
                                .font_family(fonts::DISPLAY)
                                .font_weight(FontWeight::BOLD)
                                .text_size(metrics::TEXT_COUNTER)
                                .child(count.to_string()),
                        ),
                );
        }
        strip
    }

    fn priority_panel(&self, snapshot: &Snapshot, theme: Theme, cx: &mut Context<Self>) -> Div {
        let header = div()
            .flex()
            .items_center()
            .justify_between()
            .child(
                div()
                    .text_size(metrics::TEXT_XL)
                    .font_weight(FontWeight::SEMIBOLD)
                    .child("Constats prioritaires"),
            )
            .child(
                div()
                    .id("see-all-findings")
                    .flex()
                    .items_center()
                    .gap(metrics::SPACE_1)
                    .text_color(theme.accent_text)
                    .cursor_pointer()
                    .hover(|s| s.underline())
                    .on_click(cx.listener(|app, _, window, cx| {
                        app.navigate(Nav::Vulnerabilities, window, cx)
                    }))
                    .child("Voir tout")
                    .child(
                        Icon::new(IconName::ArrowRight, theme.accent_text).size(metrics::ICON_SM),
                    ),
            );
        let mut panel = panel(theme).child(header);
        if snapshot.top.is_empty() {
            panel = panel.child(
                div()
                    .flex()
                    .items_center()
                    .gap(metrics::SPACE_2)
                    .py(metrics::SPACE_4)
                    .text_color(theme.ink_muted)
                    .child(Icon::new(IconName::CheckCircle, theme.success).size(metrics::ICON))
                    .child(
                        "Aucun constat de sécurité sur le périmètre contrôlé (ce n'est pas une \
                         preuve d'absence de faille).",
                    ),
            );
        }
        for (i, finding) in snapshot.top.iter().enumerate() {
            panel = panel.child(self.finding_row(i, finding, theme, cx));
        }
        panel
    }

    fn finding_row(
        &self,
        i: usize,
        finding: &TopFinding,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let (label, color) = level_style(finding.level, &theme);
        // Sans ligne (dépendance) : le message dit quel paquet est en cause.
        let location = if finding.line == 0 {
            format!("{} — {}", finding.path, finding.message)
        } else {
            format!("{}:{}", finding.path, finding.line)
        };
        let target = (finding.rule.clone(), finding.path.clone(), finding.line);
        let message = finding.message.clone();
        div()
            .id(("priority-finding", i))
            .flex()
            .items_center()
            .gap(metrics::SPACE_3)
            .px(metrics::SPACE_2)
            .py(metrics::SPACE_2)
            .border_t_1()
            .border_color(theme.border_soft)
            .cursor_pointer()
            .hover(move |s| s.bg(theme.bg_hover))
            .tooltip(move |_, cx| Tooltip::view(message.clone(), cx))
            .on_click(cx.listener(move |app, _, window, cx| {
                app.open_finding(&target.0, &target.1, target.2, window, cx);
            }))
            .child(Icon::new(phase_icon(finding.phase), theme.ink_muted).size(px(20.)))
            .child(div().w(px(92.)).flex().child(badge(label, color)))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .truncate()
                            .font_weight(FontWeight::MEDIUM)
                            .child(rule_title(&finding.rule)),
                    )
                    .child(
                        div()
                            .truncate()
                            .font_family(fonts::MONO)
                            .text_size(metrics::TEXT_XS)
                            .text_color(theme.ink_soft)
                            .child(location),
                    ),
            )
            .child(Icon::new(IconName::ChevronRight, theme.ink_muted).size(metrics::ICON))
    }

    /// Ouvre le problème correspondant à un constat du moteur dans la liste.
    pub(super) fn open_finding(
        &mut self,
        rule: &str,
        path: &str,
        line: usize,
        window: &mut gpui::Window,
        cx: &mut Context<Self>,
    ) {
        self.screen = Screen::Analysis;
        self.set_workspace_view(WorkspaceView::List, window, cx);
        let Some(report) = self.report() else {
            return;
        };
        let found = report.groups().iter().enumerate().find_map(|(gi, group)| {
            (group.rule.as_ref() == rule).then(|| {
                let occurrence = group
                    .occurrences
                    .iter()
                    .position(|&ix| {
                        report.issues.get(ix).is_some_and(|issue| {
                            issue.file.as_ref() == path
                                && issue.line.map_or(0, |l| l as usize) == line
                        })
                    })
                    .unwrap_or(0);
                (gi, occurrence)
            })
        });
        if let Some((gi, occurrence)) = found {
            self.selected_group = Some(gi);
            self.selected_occurrence = occurrence;
            self.plan_expanded = Some(gi);
        }
        cx.notify();
    }
}

#[cfg(test)]
mod tests;
