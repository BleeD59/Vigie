//! Onglet « Sécurité » d'un projet : le rapport d'audit du moteur.
//!
//! - notes sécurité et qualité séparées (plafonds, note partielle) ;
//! - contrôles non effectués ou partiels, toujours en premier ;
//! - constats par phase (0 à 6) ;
//! - cartographie : frameworks, services et points d'entrée sans garde ;
//! - checklist OWASP ASVS 5.0 (niveau 2) : écarts et exigences non contrôlées ;
//! - exports HTML autonome et SARIF.

use gpui::{AnyElement, FontWeight, Hsla, div, prelude::*};
use vigie_engine::asvs::Status as AsvsStatus;
use vigie_engine::cartography::Guard;
use vigie_engine::report::{Phase, Report, ScoreCard, html, sarif};
use vigie_engine::types::CheckStatus;

use super::app::VigieApp;
use super::components::{Button, ButtonVariant, IconName};
use super::home::surface;
use crate::theme::{Theme, metrics};

mod widgets;
pub(in crate::ui) use widgets::*;

/// Lignes au plus par liste (le reste est résumé).
const LIST_LIMIT: usize = 25;

/// Partie de l'audit affichée (entrées du menu latéral) ; `All` : l'onglet
/// Sécurité complet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum SecurityFocus {
    #[default]
    All,
    /// Tous les constats de sécurité de l'audit, par phase.
    Findings,
    Cartography,
    Secrets,
    AccessControl,
    Llm,
    Asvs,
    /// Tests dynamiques : formulaire de lancement et résultats.
    Dast,
}

impl SecurityFocus {
    pub(super) fn title(self) -> &'static str {
        match self {
            Self::All => "Audit de sécurité",
            Self::Findings => "Vulnérabilités",
            Self::Cartography => "Cartographie",
            Self::Secrets => "Secrets",
            Self::AccessControl => "Contrôle d'accès",
            Self::Llm => "LLM & MCP",
            Self::Asvs => "OWASP ASVS",
            Self::Dast => "Tests dynamiques",
        }
    }

    fn phase(self) -> Option<Phase> {
        match self {
            Self::Cartography => Some(Phase::Cartography),
            Self::Secrets => Some(Phase::Secrets),
            Self::AccessControl => Some(Phase::AccessControl),
            Self::Llm => Some(Phase::Llm),
            Self::Dast => Some(Phase::Dast),
            Self::All | Self::Findings | Self::Asvs => None,
        }
    }
}

/// Constats d'une phase : gravité, emplacement et message du moteur (les
/// secrets y sont déjà masqués).
impl VigieApp {
    fn phase_findings(
        &self,
        report: &Report,
        phase: Phase,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let findings: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.phase == phase)
            .collect();
        let mut card = card(
            &format!("Constats — {} ({})", phase.label(), findings.len()),
            theme,
        );
        if findings.is_empty() {
            card = card.child(line(
                "Aucun constat sur le périmètre contrôlé. Ce n'est pas une preuve d'absence de \
                faille :              seuls les contrôles effectués sont couverts.",
                theme.ink_muted,
            ));
        }
        card.children(
            findings
                .iter()
                .take(LIST_LIMIT * 4)
                .enumerate()
                .map(|(i, f)| {
                    let color = match f.severity {
                        vigie_engine::types::Severity::Error => theme.severity_critical,
                        vigie_engine::types::Severity::Warning => theme.severity_high,
                        vigie_engine::types::Severity::Info => theme.severity_low,
                    };
                    let location = if f.line == 0 {
                        f.path.clone()
                    } else {
                        format!("{}:{}", f.path, f.line)
                    };
                    let target = (f.rule.clone(), f.path.clone(), f.line);
                    div()
                        .id(gpui::ElementId::Name(
                            format!("finding-{}-{i}", phase.label()).into(),
                        ))
                        .flex()
                        .gap(metrics::SPACE_3)
                        .items_start()
                        .px(metrics::SPACE_2)
                        .py(metrics::SPACE_2)
                        .rounded(metrics::RADIUS)
                        .cursor_pointer()
                        .hover(move |s| s.bg(theme.bg_hover))
                        .on_click(cx.listener(move |app, _, window, cx| {
                            app.open_finding(&target.0, &target.1, target.2, window, cx);
                        }))
                        .child(super::components::badge(
                            vigie_engine::report::severity_label(&f.severity),
                            color,
                        ))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .flex()
                                .flex_col()
                                .child(line(crate::model::rule_title(&f.rule), theme.ink))
                                .child(
                                    div()
                                        .font_family(crate::theme::fonts::MONO)
                                        .text_size(metrics::TEXT_XS)
                                        .text_color(theme.ink_soft)
                                        .child(location),
                                )
                                .child(line(f.message.clone(), theme.ink_muted)),
                        )
                }),
        )
        .when(findings.len() > LIST_LIMIT * 4, |this| {
            this.child(line(
                format!(
                    "… et {} autre(s) dans le rapport HTML ou SARIF.",
                    findings.len() - LIST_LIMIT * 4
                ),
                theme.ink_soft,
            ))
        })
    }
}

#[derive(Clone, Copy)]
enum AuditFormat {
    Html,
    Sarif,
}

impl VigieApp {
    pub(super) fn render_security(&self, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        let Some(project) = self.project() else {
            return div().into_any_element();
        };
        let Some(audit) = self.audits.get(&project.path).cloned() else {
            if self.security_focus == SecurityFocus::Dast {
                // Lancer les tests relance l'audit : le formulaire suffit.
                return div()
                    .flex()
                    .flex_col()
                    .gap(metrics::SPACE_4)
                    .child(
                        div()
                            .font_family(crate::theme::fonts::DISPLAY)
                            .font_weight(FontWeight::BOLD)
                            .text_size(metrics::TEXT_TITLE)
                            .child(SecurityFocus::Dast.title()),
                    )
                    .child(self.render_dast_panel(theme, cx))
                    .into_any_element();
            }
            return card("Audit de sécurité", theme)
                .child(line(
                    "Relancez l'analyse pour afficher l'audit de sécurité de ce projet \
                     (il n'est pas conservé entre deux lancements de l'application).",
                    theme.ink_muted,
                ))
                .into_any_element();
        };
        let report: &Report = &audit;
        let focus = self.security_focus;

        let exports = export_buttons(theme, cx);

        let scores = score_cards(report, theme);

        let checks = incomplete_checks(report, theme);

        let phases = phase_counts(report, theme);

        let cartography = cartography_card(report, theme);

        let asvs = asvs_card(report, theme);

        let page = div().flex().flex_col().gap(metrics::SPACE_4).when(
            focus != SecurityFocus::All,
            |this| {
                this.child(
                    div()
                        .font_family(crate::theme::fonts::DISPLAY)
                        .font_weight(FontWeight::BOLD)
                        .text_size(metrics::TEXT_TITLE)
                        .child(focus.title()),
                )
            },
        );
        let page = match focus {
            SecurityFocus::All => page
                .child(exports)
                .child(scores)
                .children(checks)
                .child(phases)
                .children(cartography)
                .children(asvs),
            SecurityFocus::Asvs => page.children(asvs).when(report.asvs.is_none(), |this| {
                this.child(line(
                    "Checklist ASVS non calculée pour cet audit.",
                    theme.ink_muted,
                ))
            }),
            SecurityFocus::Cartography | SecurityFocus::AccessControl => {
                page.children(cartography).children(
                    focus
                        .phase()
                        .map(|phase| self.phase_findings(report, phase, theme, cx)),
                )
            }
            SecurityFocus::Secrets | SecurityFocus::Llm => page.children(checks).children(
                focus
                    .phase()
                    .map(|phase| self.phase_findings(report, phase, theme, cx)),
            ),
            SecurityFocus::Dast => self.dast_page(page, report, theme, cx),
            SecurityFocus::Findings => self.findings_page(page, report, checks, theme, cx),
        };
        page.into_any_element()
    }

    /// Page « Tests dynamiques » : formulaire, dernier audit, constats.
    fn dast_page(
        &self,
        page: gpui::Div,
        report: &Report,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let dast_checks: Vec<_> = report
            .checks
            .iter()
            .filter(|c| c.id.starts_with("dast"))
            .collect();
        page.child(self.render_dast_panel(theme, cx))
                    .child(card("Dernier audit", theme).children(if dast_checks.is_empty() {
                        vec![line(
                            "Aucun test dynamique dans le dernier audit : la phase est « non exécutée ».",
                            theme.ink_muted,
                        )]
                    } else {
                        dast_checks
                            .iter()
                            .map(|c| {
                                line(
                                    format!("{} — {}", c.label, c.detail),
                                    if c.status == CheckStatus::Done {
                                        theme.success
                                    } else {
                                        theme.warning
                                    },
                                )
                            })
                            .collect()
                    }))
                    .child(self.phase_findings(report, Phase::Dast, theme, cx))
    }

    /// Page « Vulnérabilités » : constats de sécurité par phase.
    fn findings_page(
        &self,
        page: gpui::Div,
        report: &Report,
        checks: Option<gpui::Div>,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let with_findings: Vec<Phase> = Phase::SECURITY
            .into_iter()
            .filter(|&p| report.findings.iter().any(|f| f.phase == p))
            .collect();
        page.child(line(
            format!(
                "{} constat(s) de sécurité, par phase. Cliquez sur un constat pour ouvrir \
                         sa fiche (explication, correction, faux positif).",
                report
                    .findings
                    .iter()
                    .filter(|f| f.phase != Phase::Quality)
                    .count()
            ),
            theme.ink_muted,
        ))
        .children(checks)
        .when(with_findings.is_empty(), |this| {
            this.child(line(
                "Aucun constat de sécurité sur le périmètre contrôlé (ce n'est pas une \
                         preuve d'absence de faille).",
                theme.ink_muted,
            ))
        })
        .children(
            with_findings
                .into_iter()
                .map(|phase| self.phase_findings(report, phase, theme, cx)),
        )
    }

    /// Bouton « Rapport HTML » de la barre de statut.
    pub(super) fn export_audit_html(&mut self, cx: &mut Context<Self>) {
        self.export_audit(AuditFormat::Html, cx);
    }

    /// Exporte le rapport d'audit (HTML autonome ou SARIF) là où
    /// l'utilisateur le choisit, puis le montre dans le Finder.
    fn export_audit(&mut self, format: AuditFormat, cx: &mut Context<Self>) {
        let Some(project) = self.project() else {
            return;
        };
        let Some(audit) = self.audits.get(&project.path).cloned() else {
            return;
        };
        let (bytes, ext) = match format {
            AuditFormat::Html => (html::render(&audit).into_bytes(), "html"),
            AuditFormat::Sarif => match serde_json::to_vec_pretty(&sarif::render(&audit)) {
                Ok(b) => (b, "sarif"),
                Err(e) => {
                    log::error!("[audit] SARIF : {e}");
                    return;
                }
            },
        };
        let name = format!("vigie-audit-{}.{ext}", project.name);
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
                Err(err) => log::error!("[audit] écriture de {} : {err}", path.display()),
            }
        })
        .detach();
    }
}
