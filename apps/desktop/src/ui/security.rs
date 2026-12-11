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
use vigie_engine::report::{Report, ScoreCard, html, sarif};
use vigie_engine::types::CheckStatus;

use super::app::VigieApp;
use super::components::{Button, ButtonVariant, IconName};
use super::home::surface;
use crate::theme::{Theme, metrics};

/// Lignes au plus par liste (le reste est résumé).
const LIST_LIMIT: usize = 25;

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
            return card("Audit de sécurité", theme)
                .child(line(
                    "Relancez l'analyse pour afficher l'audit de sécurité de ce projet \
                     (il n'est pas conservé entre deux lancements de l'application).",
                    theme.ink_muted,
                ))
                .into_any_element();
        };
        let report: &Report = &audit;

        let exports = div()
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
                    .on_click(
                        cx.listener(|app, _, _, cx| app.export_audit(AuditFormat::Sarif, cx)),
                    ),
            );

        let scores = div()
            .flex()
            .gap(metrics::SPACE_4)
            .child(score_card("Note de sécurité", &report.security, theme))
            .child(score_card(
                "Qualité (hors sécurité)",
                &report.quality,
                theme,
            ));

        let incomplete: Vec<_> = report.incomplete_checks().collect();
        let checks = (!incomplete.is_empty()).then(|| {
            card("Contrôles non effectués ou partiels", theme).children(incomplete.iter().map(
                |c| {
                    let (mark, color) = if c.status == CheckStatus::Skipped {
                        ("Non effectué", theme.danger)
                    } else {
                        ("Partiel", theme.warning)
                    };
                    line(format!("{mark} — {} : {}", c.label, c.detail), color)
                },
            ))
        });

        let phases = card("Constats par phase", theme).children(report.by_phase.iter().map(|p| {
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
        }));

        let cartography = report.cartography.as_ref().map(|c| {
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
        });

        let asvs = report.asvs.as_ref().map(|a| {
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
                    "{} écart(s) · {} sans écart détecté (vérification automatique partielle) · \
                     {} non contrôlée(s) · {} à vérifier manuellement",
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
        });

        div()
            .flex()
            .flex_col()
            .gap(metrics::SPACE_4)
            .child(exports)
            .child(scores)
            .children(checks)
            .child(phases)
            .children(cartography)
            .children(asvs)
            .into_any_element()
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
                    eprintln!("[audit] SARIF : {e}");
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
                    cx.update(|cx| cx.reveal_path(&path)).ok();
                }
                Err(err) => eprintln!("[audit] écriture de {} : {err}", path.display()),
            }
        })
        .detach();
    }
}
