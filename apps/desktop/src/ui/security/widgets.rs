//! Cartes de l'audit de sécurité.

use super::*;

pub(in crate::ui) fn card(title: &str, theme: Theme) -> gpui::Div {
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

pub(in crate::ui) fn line(text: impl Into<String>, color: Hsla) -> gpui::Div {
    div()
        .text_size(metrics::TEXT_SM)
        .text_color(color)
        .child(text.into())
}

pub(in crate::ui) fn score_card(title: &str, s: &ScoreCard, theme: Theme) -> gpui::Div {
    let color = if !s.evaluated {
        theme.ink_muted
    } else if s.value < 40 {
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
                .child(s.label()),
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

/// Exports de l'audit (HTML, SARIF).
pub(in crate::ui) fn export_buttons(theme: Theme, cx: &mut Context<VigieApp>) -> gpui::Div {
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
pub(in crate::ui) fn score_cards(report: &Report, theme: Theme) -> gpui::Div {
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
pub(in crate::ui) fn incomplete_checks(report: &Report, theme: Theme) -> Option<gpui::Div> {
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
pub(in crate::ui) fn phase_counts(report: &Report, theme: Theme) -> gpui::Div {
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
pub(in crate::ui) fn cartography_card(report: &Report, theme: Theme) -> Option<gpui::Div> {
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
pub(in crate::ui) fn asvs_card(report: &Report, theme: Theme) -> Option<gpui::Div> {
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
