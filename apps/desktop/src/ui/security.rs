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

fn card(title: &str, theme: Theme) -> gpui::Div {
    surface(theme)
        .flex()
        .flex_col()
        .gap(metrics::SPACE_2)
        .p(metrics::SPACE_4)
        .child(
            div()
                .text_size(metrics::TEXT_XS)
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(theme.ink_soft)
                .child(title.to_uppercase()),
        )
}

fn line(text: impl Into<String>, color: Hsla) -> gpui::Div {
    div()
        .text_size(metrics::TEXT_SM)
        .text_color(color)
        .child(text.into())
}

fn score_card(title: &str, s: &ScoreCard, theme: Theme) -> gpui::Div {
    let color = if s.value < 40 {
        theme.danger
    } else if s.value < 70 {
        theme.warning
    } else {
        theme.success
    };
    card(title, theme)
        .flex_1()
        .child(
            div()
                .text_size(metrics::TEXT_XL)
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(color)
                .child(format!("{}/100 ({})", s.value, s.grade.label())),
        )
        .child(line(
            format!(
                "{} erreur(s) · {} avertissement(s) · {} info(s)",
                s.errors, s.warnings, s.infos
            ),
            theme.ink_muted,
        ))
        .when(s.partial, |this| {
            this.child(line(
                "Note partielle : des contrôles n'ont pas été effectués.",
                theme.warning,
            ))
        })
        .children(
            s.caps
                .iter()
                .map(|cap| line(format!("Plafond : {cap}"), theme.danger)),
        )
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

/// Exports de l'audit (HTML, SARIF).
fn export_buttons(theme: Theme, cx: &mut Context<VigieApp>) -> gpui::Div {
    div()
        .flex()
        .gap(metrics::SPACE_2)
        .child(
            Button::new("audit-export-html", "Rapport HTML", theme)
                .icon(IconName::Export)
                .variant(ButtonVariant::Primary)
                .on_click(cx.listener(|app, _, _, cx| app.export_audit(AuditFormat::Html, cx))),
        )
        .child(
            Button::new("audit-export-sarif", "SARIF", theme)
                .variant(ButtonVariant::Ghost)
                .on_click(cx.listener(|app, _, _, cx| app.export_audit(AuditFormat::Sarif, cx))),
        )
}

/// Notes de sécurité et de qualité.
fn score_cards(report: &Report, theme: Theme) -> gpui::Div {
    div()
        .flex()
        .gap(metrics::SPACE_4)
        .child(score_card("Note de sécurité", &report.security, theme))
        .child(score_card(
            "Qualité (hors sécurité)",
            &report.quality,
            theme,
        ))
}

/// Contrôles non effectués ou partiels.
fn incomplete_checks(report: &Report, theme: Theme) -> Option<gpui::Div> {
    let incomplete: Vec<_> = report.incomplete_checks().collect();
    (!incomplete.is_empty()).then(|| {
        card("Contrôles non effectués ou partiels", theme).children(incomplete.iter().map(|c| {
            let (mark, color) = if c.status == CheckStatus::Skipped {
                ("Non effectué", theme.danger)
            } else {
                ("Partiel", theme.warning)
            };
            line(format!("{mark} — {} : {}", c.label, c.detail), color)
        }))
    })
}

/// Constats par phase.
fn phase_counts(report: &Report, theme: Theme) -> gpui::Div {
    card("Constats par phase", theme).children(report.by_phase.iter().map(|p| {
        let color = if p.errors > 0 {
            theme.danger
        } else if p.warnings > 0 {
            theme.warning
        } else {
            theme.ink_muted
        };
        line(
            format!(
                "{} : {} erreur(s), {} avertissement(s), {} info(s)",
                p.label, p.errors, p.warnings, p.infos
            ),
            color,
        )
    }))
}

/// Phase 0 : frameworks, services, points d'entrée sans garde.
fn cartography_card(report: &Report, theme: Theme) -> Option<gpui::Div> {
    report.cartography.as_ref().map(|c| {
        let list = |v: &[String]| {
            if v.is_empty() {
                "aucun détecté".to_owned()
            } else {
                v.join(", ")
            }
        };
        let unguarded: Vec<_> = c.routes.iter().filter(|r| r.guard == Guard::None).collect();
        card("Phase 0 — Cartographie", theme)
            .child(line(
                format!("Frameworks : {}", list(&c.frameworks)),
                theme.ink,
            ))
            .child(line(
                format!("Services et SDK : {}", list(&c.services)),
                theme.ink,
            ))
            .child(line(
                format!("Infrastructure : {}", list(&c.infrastructure)),
                theme.ink,
            ))
            .child(line(
                format!(
                    "Points d'entrée HTTP : {} (dont {} sans garde visible)",
                    c.routes.len(),
                    unguarded.len()
                ),
                if unguarded.is_empty() {
                    theme.ink
                } else {
                    theme.warning
                },
            ))
            .children(unguarded.iter().take(LIST_LIMIT).map(|r| {
                line(
                    format!("{} {} — {}:{}", r.method, r.path, r.file, r.line),
                    theme.ink_muted,
                )
            }))
    })
}

/// Checklist OWASP ASVS : écarts et exigences non contrôlées.
fn asvs_card(report: &Report, theme: Theme) -> Option<gpui::Div> {
    report.asvs.as_ref().map(|a| {
            let shown: Vec<_> = a
                .items
                .iter()
                .filter(|i| matches!(i.status, AsvsStatus::Failed | AsvsStatus::NotChecked))
                .collect();
            card(
                &format!("Checklist OWASP ASVS {} — niveau L{}", a.version, a.level),
                theme,
            )
            .child(line(
                format!(
                    "{} écart(s) détecté(s) · {} sans écart détecté · {} contrôle(s) non \
                     effectué(s) · {} à vérifier manuellement. « Sans écart détecté » n'est pas une \
                     preuve de conformité : la vérification automatique est partielle.",
                    a.failed, a.no_issue_found, a.not_checked, a.manual
                ),
                theme.ink,
            ))
            .children(shown.iter().take(LIST_LIMIT).map(|i| {
                let color = if i.status == AsvsStatus::Failed {
                    theme.danger
                } else {
                    theme.warning
                };
                let mut text: String = i.requirement.description.chars().take(160).collect();
                if i.requirement.description.chars().count() > 160 {
                    text.push('…');
                }
                line(
                    format!("{} — {} : {}", i.requirement.id, i.status.label(), text),
                    color,
                )
            }))
            .child(line(a.attribution, theme.ink_soft))
        })
}
