//! Rendu Markdown (commentaire de PR, wiki, ticket).

use std::fmt::Write;

use super::{Report, ScoreCard, severity_label};
use crate::types::CheckStatus;

/// Neutralise les caractères actifs du Markdown/HTML dans un texte issu du
/// code analysé (messages, chemins).
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '>' | '|' | '#' | '!' => {
                out.push('\\');
                out.push(c);
            }
            '\n' | '\r' => out.push(' '),
            _ => out.push(c),
        }
    }
    out
}

fn score_line(name: &str, s: &ScoreCard) -> String {
    let mut line = format!(
        "| {name} | **{}/100 ({})** | {} | {} | {} |",
        s.value,
        s.grade.label(),
        s.errors,
        s.warnings,
        s.infos
    );
    if s.partial {
        line.push_str(" partielle |");
    } else {
        line.push_str(" complète |");
    }
    line
}

fn or_none(text: &str) -> String {
    if text.is_empty() {
        "aucun détecté".into()
    } else {
        escape(text)
    }
}

pub fn render(report: &Report) -> String {
    let mut md = String::new();
    head(&mut md, report);
    scores(&mut md, report);
    incomplete(&mut md, report);
    cartography(&mut md, report);
    phases(&mut md, report);
    findings(&mut md, report);
    suppressed(&mut md, report);
    footer(&mut md);
    md
}

/// Titre et contexte de l'analyse.
fn head(md: &mut String, report: &Report) {
    let _ = writeln!(md, "# Rapport Vigie — {}\n", escape(&report.target));
    let _ = writeln!(
        md,
        "Vigie {} · {} · {} fichier(s) analysé(s) · analyse hors ligne, sans IA\n",
        report.tool_version, report.generated_at, report.files_analyzed
    );
}

/// Notes, plafonds et baseline.
fn scores(md: &mut String, report: &Report) {
    let _ = writeln!(md, "## Notes\n");
    let _ = writeln!(
        md,
        "| Note | Valeur | Erreurs | Avertissements | Infos | Couverture |"
    );
    let _ = writeln!(md, "|---|---|---|---|---|---|");
    let _ = writeln!(md, "{}", score_line("Sécurité", &report.security));
    let _ = writeln!(md, "{}\n", score_line("Qualité", &report.quality));
    for cap in &report.security.caps {
        let _ = writeln!(md, "- Plafond : {cap}");
    }
    if let Some(b) = &report.baseline {
        let _ = writeln!(
            md,
            "- Baseline : {} nouveau(x), {} déjà connu(s), {} corrigé(s)",
            b.new, b.known, b.fixed
        );
    }
    md.push('\n');
}

/// Contrôles non effectués ou partiels.
fn incomplete(md: &mut String, report: &Report) {
    let incomplete: Vec<_> = report.incomplete_checks().collect();
    if !incomplete.is_empty() {
        let _ = writeln!(md, "## ⚠️ Contrôles non effectués ou partiels\n");
        for c in incomplete {
            let mark = if c.status == CheckStatus::Skipped {
                "**non effectué**"
            } else {
                "**partiel**"
            };
            let _ = writeln!(
                md,
                "- {mark} — {} : {}",
                escape(&c.label),
                escape(&c.detail)
            );
        }
        md.push('\n');
    }
}

/// Phase 0 : cartographie et points d'entrée.
fn cartography(md: &mut String, report: &Report) {
    if let Some(c) = &report.cartography {
        let _ = writeln!(md, "## Phase 0 — Cartographie\n");
        let langs: Vec<String> = c
            .languages
            .iter()
            .map(|(l, n)| format!("{l} ({n})"))
            .collect();
        let _ = writeln!(md, "- Langages : {}", or_none(&langs.join(", ")));
        let _ = writeln!(md, "- Frameworks : {}", or_none(&c.frameworks.join(", ")));
        let _ = writeln!(
            md,
            "- Services et SDK : {}",
            or_none(&c.services.join(", "))
        );
        let _ = writeln!(
            md,
            "- Infrastructure : {}",
            or_none(&c.infrastructure.join(", "))
        );
        let _ = writeln!(
            md,
            "- Points d'entrée HTTP : {} (dont {} sans garde visible)\n",
            c.routes.len(),
            c.unguarded()
        );
        if !c.routes.is_empty() {
            let _ = writeln!(md, "| Méthode | Route | Emplacement | Protection |");
            let _ = writeln!(md, "|---|---|---|---|");
            for r in c.routes.iter().take(300) {
                let _ = writeln!(
                    md,
                    "| {} | `{}` | `{}:{}` | {} |",
                    r.method,
                    r.path.replace('`', "'"),
                    r.file.replace('`', "'"),
                    r.line,
                    r.guard.label()
                );
            }
            md.push('\n');
        }
    }
}

/// Constats par phase.
fn phases(md: &mut String, report: &Report) {
    let _ = writeln!(md, "## Par phase\n");
    let _ = writeln!(md, "| Phase | Erreurs | Avertissements | Infos |");
    let _ = writeln!(md, "|---|---|---|---|");
    for p in &report.by_phase {
        let _ = writeln!(
            md,
            "| {} | {} | {} | {} |",
            p.label, p.errors, p.warnings, p.infos
        );
    }
    md.push('\n');
}

/// Tableau des constats.
fn findings(md: &mut String, report: &Report) {
    let _ = writeln!(md, "## Constats ({})\n", report.findings.len());
    if report.findings.is_empty() {
        let _ = writeln!(
            md,
            "Aucun constat sur le périmètre effectivement contrôlé.\n"
        );
    } else {
        let _ = writeln!(md, "| Gravité | Phase | Emplacement | Règle | Message |");
        let _ = writeln!(md, "|---|---|---|---|---|");
        for f in &report.findings {
            let novelty = match f.novelty {
                Some(super::Novelty::New) => " 🆕",
                _ => "",
            };
            let _ = writeln!(
                md,
                "| {}{novelty} | {} | `{}:{}` | `{}`{} | {} |",
                severity_label(&f.severity),
                f.phase.number().map_or("—".to_owned(), |n| n.to_string()),
                f.path.replace('`', "'"),
                f.line,
                f.rule,
                if f.references.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", f.references.join(", "))
                },
                escape(&f.message)
            );
        }
        md.push('\n');
    }
}

/// Exclusions de `.vigieignore` appliquées.
fn suppressed(md: &mut String, report: &Report) {
    if !report.suppressed.is_empty() {
        let _ = writeln!(
            md,
            "## Exclusions appliquées ({})\n",
            report.suppressed.len()
        );
        let _ = writeln!(md, "| Emplacement | Règle | Justification | Expire le |");
        let _ = writeln!(md, "|---|---|---|---|");
        for s in &report.suppressed {
            let _ = writeln!(
                md,
                "| `{}:{}` | `{}` | {} | {} |",
                s.finding.path.replace('`', "'"),
                s.finding.line,
                s.finding.rule,
                escape(&s.reason),
                s.expires
            );
        }
        md.push('\n');
    }
}

/// Avertissement final.
fn footer(md: &mut String) {
    let _ = writeln!(
        md,
        "---\n\nUn constat est un signal à vérifier, pas une preuve d'exploitation. \
         L'absence de constat ne vaut que pour les contrôles effectués ci-dessus."
    );
}

#[cfg(test)]
mod tests {
    use super::super::tests::build;
    use super::*;

    #[test]
    fn markdown_lists_scores_checks_and_findings() {
        let md = render(&build(None, None, None));
        assert!(md.contains("| Sécurité |"));
        assert!(md.contains("Contrôles non effectués"));
        assert!(md.contains("`supabase-table-without-rls`"));
    }

    #[test]
    fn untrusted_text_is_escaped() {
        assert_eq!(escape("<img src=x>|*"), "\\<img src=x\\>\\|\\*");
    }
}
