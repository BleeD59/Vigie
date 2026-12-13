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

/// Fenêtre plus étroite : les cartes passent les unes sous les autres.
const NARROW: f32 = 1180.;

fn key(path: &Path) -> String {
    format!("dashboard:{}", path.display())
}

/// Instantané enregistré du dernier audit d'un projet.
pub(super) fn load_snapshot(path: &Path) -> Option<Snapshot> {
    let text = store::text_setting(&key(path))?;
    match serde_json::from_str(&text) {
        Ok(snapshot) => Some(snapshot),
        Err(e) => {
            log::error!(
                "[tableau de bord] instantané illisible ({}) : {e}",
                path.display()
            );
            None
        }
    }
}

pub(super) fn save_snapshot(path: &Path, snapshot: &Snapshot) {
    match serde_json::to_string(snapshot) {
        Ok(text) => store::set_text_setting(&key(path), &text),
        Err(e) => log::error!("[tableau de bord] enregistrement impossible : {e}"),
    }
}

/// Couleur d'une note selon les seuils de l'app (≥ 80, ≥ 60, ≥ 40).
fn score_color(score: u32, theme: &Theme) -> Hsla {
    match score {
        80.. => theme.success,
        60..=79 => theme.severity_medium,
        40..=59 => theme.severity_high,
        _ => theme.severity_critical,
    }
}

fn level_style(level: Level, theme: &Theme) -> (&'static str, Hsla) {
    match level {
        Level::Error => ("Critique", theme.severity_critical),
        Level::Warning => ("Attention", theme.severity_high),
        Level::Info => ("Info", theme.severity_low),
    }
}

/// Nom court d'une phase pour le tableau de bord (le libellé complet du
/// moteur reste dans l'infobulle et les rapports).
fn phase_short(number: u8) -> &'static str {
    match number {
        0 => "Cartographie du projet",
        1 => "Détection des secrets",
        2 => "Analyse des dépendances",
        3 => "Analyse du code et de l'infrastructure",
        4 => "Contrôle d'accès",
        5 => "Tests dynamiques",
        _ => "LLM & MCP",
    }
}

fn phase_icon(number: u8) -> IconName {
    match number {
        0 => IconName::Map,
        1 => IconName::Key,
        2 => IconName::Package,
        3 => IconName::Code,
        4 => IconName::User,
        5 => IconName::Globe,
        _ => IconName::Cpu,
    }
}

/// Carte de base du tableau de bord.
fn panel(theme: Theme) -> Div {
    div()
        .flex()
        .flex_col()
        .gap(metrics::SPACE_3)
        .p(metrics::SPACE_5)
        .rounded(metrics::RADIUS_LG)
        .bg(theme.bg_surface)
        .border_1()
        .border_color(theme.border)
}

fn card_title(icon: IconName, title: &str, theme: Theme) -> Div {
    div()
        .flex()
        .items_center()
        .gap(metrics::SPACE_3)
        .child(Icon::new(icon, theme.accent).size(px(22.)))
        .child(
            div()
                .text_size(metrics::TEXT_LG)
                .font_weight(FontWeight::SEMIBOLD)
                .child(title.to_owned()),
        )
}

/// Jauge demi-cercle avec la note au centre.
fn score_gauge(score: u32, color: Hsla, theme: Theme) -> Div {
    div()
        .relative()
        .w(px(200.))
        .h(px(108.))
        .child(semi_gauge(score as f32 / 100., color, theme.track, px(14.)))
        .child(
            div()
                .absolute()
                .left_0()
                .right_0()
                .bottom(px(4.))
                .flex()
                .justify_center()
                .items_baseline()
                .gap(px(4.))
                .child(
                    div()
                        .font_family(fonts::DISPLAY)
                        .font_weight(FontWeight::BOLD)
                        .text_size(metrics::TEXT_SCORE)
                        .line_height(px(44.))
                        .child(score.to_string()),
                )
                .child(
                    div()
                        .text_size(metrics::TEXT_MD)
                        .text_color(theme.ink_muted)
                        .child("/100"),
                ),
        )
}

/// Capsule d'appréciation sous une jauge (icône + texte).
fn verdict(icon: IconName, label: String, color: Hsla) -> Div {
    div()
        .flex()
        .items_center()
        .gap(metrics::SPACE_2)
        .px(metrics::SPACE_3)
        .py(px(5.))
        .rounded_full()
        .border_1()
        .border_color(alpha(color, 0.45))
        .bg(alpha(color, 0.12))
        .text_size(metrics::TEXT_MD)
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(color)
        .child(Icon::new(icon, color).size(metrics::ICON))
        .child(label)
}

fn note_left(text: impl Into<SharedString>, color: Hsla) -> Div {
    div()
        .text_size(metrics::TEXT_SM)
        .text_color(color)
        .child(text.into())
}

fn note(text: impl Into<SharedString>, color: Hsla) -> Div {
    div()
        .text_size(metrics::TEXT_SM)
        .text_color(color)
        .text_center()
        .child(text.into())
}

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

fn page_title(theme: Theme, snapshot: Option<&Snapshot>) -> impl IntoElement {
    div()
        .flex()
        .flex_col()
        .gap(px(2.))
        .child(
            div()
                .font_family(fonts::DISPLAY)
                .font_weight(FontWeight::BOLD)
                .text_size(metrics::TEXT_TITLE)
                .child("Vue d'ensemble"),
        )
        .child(
            div()
                .text_size(metrics::TEXT_MD)
                .text_color(theme.ink_muted)
                .child(match snapshot {
                    Some(s) => format!(
                        "Synthèse de l'audit de sécurité et de la qualité du projet · audit du {} · {} fichiers",
                        human_date(&s.generated_at),
                        s.files_analyzed
                    ),
                    None => "Synthèse de l'audit de sécurité et de la qualité du projet".to_owned(),
                }),
        )
}

/// « 2026-12-12T10:00:00Z » → « 12/12/2026 à 10:00 (UTC) ».
fn human_date(rfc3339: &str) -> String {
    let (day, time) = rfc3339.split_once('T').unwrap_or((rfc3339, ""));
    let parts: Vec<&str> = day.split('-').collect();
    let day = match parts.as_slice() {
        [y, m, d] => format!("{d}/{m}/{y}"),
        _ => day.to_owned(),
    };
    match time.get(..5) {
        Some(hm) => format!("{day} à {hm} (UTC)"),
        None => day,
    }
}

fn security_card(snapshot: &Snapshot, theme: Theme) -> Div {
    let s = &snapshot.security;
    let color = score_color(s.value, &theme);
    panel(theme)
        .items_center()
        .child(card_title(IconName::Shield, "Note sécurité", theme).w_full())
        .child(score_gauge(s.value, color, theme))
        .child(verdict(
            if s.value >= 80 {
                IconName::CheckCircle
            } else {
                IconName::AlertTriangle
            },
            format!("{} · {}", risk_label(s.value), s.grade),
            color,
        ))
        .when(s.partial, |this| {
            this.child(note(
                "Note partielle : des contrôles n'ont pas été effectués.",
                theme.warning,
            ))
        })
        .children(
            s.caps
                .iter()
                .map(|cap| note(format!("Note plafonnée : {cap}"), theme.severity_critical)),
        )
}

fn quality_card(snapshot: &Snapshot, theme: Theme) -> Div {
    let s = &snapshot.quality;
    let color = score_color(s.value, &theme);
    panel(theme)
        .items_center()
        .child(card_title(IconName::Code, "Note qualité", theme).w_full())
        .child(score_gauge(s.value, color, theme))
        .child(verdict(
            if s.value >= 75 {
                IconName::CheckCircle
            } else {
                IconName::Info
            },
            format!("{} · {}", quality_label(s.value), s.grade),
            color,
        ))
        .child(note(
            format!("{} constats de qualité", snapshot.counts.quality),
            theme.ink_soft,
        ))
}

fn coverage_card(snapshot: &Snapshot, theme: Theme) -> Div {
    let (run, complete, partial, not_run) = snapshot.coverage();
    let total = snapshot.phases.len().max(1);
    let legend = |icon: IconName, color: Hsla, text: String| {
        div()
            .flex()
            .items_center()
            .gap(metrics::SPACE_2)
            .text_size(metrics::TEXT_MD)
            .child(Icon::new(icon, color).size(metrics::ICON))
            .child(div().min_w_0().child(text))
    };
    let plural =
        |n: usize, one: &str, many: &str| format!("{n} {}", if n > 1 { many } else { one });
    panel(theme)
        .child(card_title(IconName::Layers, "Couverture de l'audit", theme))
        .child(note_left(
            "Phases exécutées sur les 7 phases de sécurité de Vigie.",
            theme.ink_soft,
        ))
        .child(
            div()
                .flex()
                .items_center()
                .gap(metrics::SPACE_5)
                .child(
                    div()
                        .relative()
                        .flex_none()
                        .size(px(120.))
                        .child(ring_gauge(
                            run as f32 / total as f32,
                            theme.accent,
                            theme.track,
                            px(12.),
                        ))
                        .child(
                            div()
                                .absolute()
                                .inset_0()
                                .flex()
                                .flex_col()
                                .items_center()
                                .justify_center()
                                .child(
                                    div()
                                        .flex()
                                        .items_baseline()
                                        .gap(px(2.))
                                        .child(
                                            div()
                                                .font_family(fonts::DISPLAY)
                                                .font_weight(FontWeight::BOLD)
                                                .text_size(px(34.))
                                                .child(run.to_string()),
                                        )
                                        .child(
                                            div()
                                                .text_color(theme.ink_muted)
                                                .child(format!("/{total}")),
                                        ),
                                )
                                .child(
                                    div()
                                        .text_size(metrics::TEXT_SM)
                                        .text_color(theme.ink_muted)
                                        .child("phases"),
                                ),
                        ),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(metrics::SPACE_3)
                        .child(legend(
                            IconName::CheckCircle,
                            theme.success,
                            plural(complete, "phase complète", "phases complètes"),
                        ))
                        .child(legend(
                            IconName::Hourglass,
                            theme.warning,
                            plural(partial, "phase partielle", "phases partielles"),
                        ))
                        .child(legend(
                            IconName::MinusCircle,
                            theme.severity_unknown,
                            plural(not_run, "phase non exécutée", "phases non exécutées"),
                        )),
                ),
        )
}

fn phase_status(phase: &PhaseRow, theme: &Theme) -> (IconName, Hsla) {
    match phase.state {
        PhaseState::Complete => (IconName::CheckCircle, theme.success),
        PhaseState::Partial => (IconName::AlertCircle, theme.warning),
        PhaseState::NotRun => (IconName::MinusCircle, theme.severity_unknown),
    }
}

fn phases_panel(snapshot: &Snapshot, theme: Theme) -> Div {
    let mut panel = panel(theme).child(
        div()
            .text_size(metrics::TEXT_XL)
            .font_weight(FontWeight::SEMIBOLD)
            .child("Phases de l'audit"),
    );
    for phase in &snapshot.phases {
        let (icon, color) = phase_status(phase, &theme);
        let findings = match phase.findings {
            0 if phase.state == PhaseState::NotRun => "—".to_owned(),
            0 => "aucun constat".to_owned(),
            1 => "1 constat".to_owned(),
            n => format!("{n} constats"),
        };
        let detail = match &phase.detail {
            Some(detail) => format!("{} — {detail}", phase.label),
            None => phase.label.clone(),
        };
        panel = panel.child(
            div()
                .id(("phase-row", phase.number as usize))
                .flex()
                .items_center()
                .gap(metrics::SPACE_3)
                .py(px(3.))
                .tooltip(move |_, cx| Tooltip::view(detail.clone(), cx))
                .child(Icon::new(icon, color).size(px(20.)))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_size(metrics::TEXT_MD)
                        .child(phase_short(phase.number)),
                )
                .child(
                    div()
                        .flex_none()
                        .w(px(118.))
                        .flex()
                        .justify_end()
                        .child(badge(phase.state.label(), color)),
                )
                .child(
                    div()
                        .flex_none()
                        .w(px(96.))
                        .text_right()
                        .text_size(metrics::TEXT_SM)
                        .text_color(if phase.errors > 0 {
                            theme.severity_critical
                        } else {
                            theme.ink_muted
                        })
                        .child(findings),
                ),
        );
    }
    panel.child(
        div()
            .pt(metrics::SPACE_1)
            .text_size(metrics::TEXT_XS)
            .text_color(theme.ink_soft)
            .child(
                "« Terminée » : la phase a été entièrement exécutée, quels que soient ses \
                 constats. Survolez une phase partielle pour en voir la raison.",
            ),
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn dates_are_shown_the_french_way() {
        assert_eq!(
            super::human_date("2026-12-12T10:05:00Z"),
            "12/12/2026 à 10:05 (UTC)"
        );
        assert_eq!(super::human_date("inconnue"), "inconnue");
    }
}
