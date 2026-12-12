//! Export du rapport d'analyse en Markdown ou en PDF.
//!
//! Le rapport est d'abord décrit en blocs (titre, sections, paragraphes,
//! éléments de liste), puis rendu dans l'un ou l'autre format : les deux
//! fichiers disent exactement la même chose. Le PDF est écrit par
//! `vigie-pdf` (le même moteur que `vigie scan --format pdf`). Rien n'est
//! envoyé : le fichier est écrit là où l'utilisateur l'a choisi.

use vigie_engine::report::Report;
use vigie_pdf::Block;

use crate::model::{Advisory, AnalysisReport, Issue, rule_text};

/// Occurrences listées au plus par problème (le reste est résumé).
const MAX_OCCURRENCES: usize = 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Pdf,
    Markdown,
}

impl Format {
    pub fn extension(self) -> &'static str {
        match self {
            Self::Pdf => "pdf",
            Self::Markdown => "md",
        }
    }
}

/// Rapport du projet `project`, au format demandé ; `audit` (rapport du
/// moteur de la dernière analyse) ajoute la section « Audit de sécurité ».
pub fn render(
    format: Format,
    project: &str,
    report: &AnalysisReport,
    advisories: &[&Advisory],
    audit: Option<&Report>,
) -> Result<Vec<u8>, String> {
    let mut blocks = blocks(project, report, advisories);
    if let Some(audit) = audit {
        blocks.extend(audit_section(audit));
    }
    match format {
        Format::Markdown => Ok(markdown(&blocks).into_bytes()),
        Format::Pdf => vigie_pdf::render(&blocks, &format!("Rapport Vigie — {project}")),
    }
}

/// Notes de sécurité et de qualité séparées, contrôles non effectués,
/// cartographie et checklist ASVS (les constats sont déjà listés).
fn audit_section(audit: &Report) -> Vec<Block> {
    let mut blocks = vec![Block::Heading("Audit de sécurité".into())];
    let mut summary = vigie_pdf::report::summary_blocks(audit);
    // « Notes » devient un sous-titre de la section.
    for block in &mut summary {
        if let Block::Heading(text) = block {
            *block = Block::Subheading(std::mem::take(text));
        }
    }
    blocks.extend(summary);
    if !audit.suppressed.is_empty() {
        blocks.push(Block::Subheading(format!(
            "Exclusions .vigieignore appliquées ({})",
            audit.suppressed.len()
        )));
        let mut reasons: Vec<(&str, usize)> = Vec::new();
        for s in &audit.suppressed {
            match reasons.iter_mut().find(|(r, _)| *r == s.reason) {
                Some((_, n)) => *n += 1,
                None => reasons.push((s.reason.as_str(), 1)),
            }
        }
        for (reason, n) in reasons {
            blocks.push(Block::Item(format!("{reason} ({n} constat(s))")));
        }
    }
    blocks
}

/// Emplacement d'une occurrence ; sans ligne (dépendance, dépôt), le
/// message du moteur dit quel paquet ou quel avis est en cause.
fn occurrence(issue: &Issue) -> String {
    match (&issue.line, &issue.explanation) {
        (None, Some(message)) => format!("{} — {message}", issue.file),
        _ => issue.location().to_string(),
    }
}

/// `vigie-<projet>-<aaaa-mm-jj>.<ext>`.
pub fn file_name(project: &str, report: &AnalysisReport, format: Format) -> String {
    let slug: String = project
        .chars()
        .map(|c| {
            if c.is_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let slug = slug.trim_matches('-');
    let date = crate::engine::cve::date_label(report.summary.analyzed_at_unix);
    // « 12/03/2024 » → « 2024-03-12 », trié correctement dans un dossier.
    let iso: Vec<&str> = date.split('/').rev().collect();
    format!("vigie-{slug}-{}.{}", iso.join("-"), format.extension())
}

fn blocks(project: &str, report: &AnalysisReport, advisories: &[&Advisory]) -> Vec<Block> {
    let summary = &report.summary;
    let mut out = vec![
        Block::Title(format!("Rapport Vigie — {project}")),
        Block::Meta(format!(
            "Analysé le {} · {} fichiers · {} langages · {} problèmes",
            crate::engine::cve::date_label(summary.analyzed_at_unix),
            summary.file_count,
            summary.language_count,
            summary.issue_count
        )),
        Block::Meta(format!(
            "Généré par Vigie {} : analyse faite sur la machine, sans IA.",
            crate::VERSION
        )),
        Block::Heading("Note".into()),
    ];
    let delta = summary
        .delta()
        .map(|d| {
            format!(
                " ({}{d} depuis l'analyse précédente)",
                if d >= 0 { "+" } else { "" }
            )
        })
        .unwrap_or_default();
    out.push(Block::Paragraph(format!(
        "{} — {}/100{delta}",
        summary.grade(),
        summary.score
    )));

    out.push(Block::Heading("Par catégorie".into()));
    for category in &report.categories {
        let mut line = format!(
            "{} : {}/100 · {} problèmes",
            category.category.label(),
            category.score,
            category.issue_count
        );
        if !category.applicable {
            line.push_str(" · non comptée dans la note");
        }
        out.push(Block::Item(line));
    }

    out.push(Block::Heading("Problèmes".into()));
    let groups = report.group_indices(None);
    if groups.is_empty() {
        out.push(Block::Paragraph("Aucun problème relevé.".into()));
    }
    for gi in groups {
        let Some(group) = report.group(gi) else {
            continue;
        };
        let status = if group.review {
            "À revoir".to_owned()
        } else {
            group.severity.label().to_owned()
        };
        let resolved = if report.is_group_resolved(gi) {
            " · marqué comme corrigé"
        } else {
            ""
        };
        out.push(Block::Subheading(format!(
            "{} — {status} ×{}{resolved}",
            group.title,
            group.occurrences.len()
        )));
        match rule_text(&group.rule) {
            Some(text) => {
                out.push(Block::Paragraph(format!(
                    "Règle {} : {}",
                    group.rule, text.why
                )));
                out.push(Block::Paragraph(format!("Comment corriger : {}", text.fix)));
            }
            None => out.push(Block::Paragraph(format!("Règle {}.", group.rule))),
        }
        if group.review {
            out.push(Block::Paragraph(
                "Règle peu fiable sur le corpus de mesure : à vérifier, hors note.".into(),
            ));
        }
        for &ix in group.occurrences.iter().take(MAX_OCCURRENCES) {
            out.push(Block::Item(occurrence(&report.issues[ix])));
        }
        if group.occurrences.len() > MAX_OCCURRENCES {
            out.push(Block::Item(format!(
                "… et {} autres",
                group.occurrences.len() - MAX_OCCURRENCES
            )));
        }
    }

    out.push(Block::Heading("Dépendances vulnérables".into()));
    if advisories.is_empty() {
        out.push(Block::Paragraph(
            "Aucune vulnérabilité connue (base OSV) dans les dépendances.".into(),
        ));
    }
    for advisory in advisories {
        let fix = advisory.fixed_version.as_ref().map_or_else(
            || "pas encore de correctif".to_owned(),
            |v| format!("corrigé en {v}"),
        );
        let confirm = if advisory.confirmed {
            ""
        } else {
            " · version déclarée, à confirmer"
        };
        out.push(Block::Item(format!(
            "{} {} — {} ({}) : {} — {fix}{confirm}",
            advisory.package,
            advisory.installed_version,
            advisory.id,
            advisory.severity.label(),
            advisory.summary
        )));
    }
    out
}

fn markdown(blocks: &[Block]) -> String {
    let mut out = String::new();
    let mut in_list = false;
    for block in blocks {
        let is_item = matches!(block, Block::Item(_));
        if in_list && !is_item {
            out.push('\n');
        }
        in_list = is_item;
        match block {
            Block::Title(text) => out.push_str(&format!("# {text}\n\n")),
            Block::Meta(text) => out.push_str(&format!("_{text}_\n\n")),
            Block::Heading(text) => out.push_str(&format!("## {text}\n\n")),
            Block::Subheading(text) => out.push_str(&format!("### {text}\n\n")),
            Block::Paragraph(text) => out.push_str(&format!("{text}\n\n")),
            Block::Item(text) => out.push_str(&format!("- {text}\n")),
            Block::Alert(text) => out.push_str(&format!("**{text}**\n\n")),
        }
    }
    out.trim_end().to_owned() + "\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markdown_and_pdf_render_the_same_blocks() {
        let blocks = vec![
            Block::Title("Rapport Vigie — démo".into()),
            Block::Meta("Analysé le 11/11/2026".into()),
            Block::Heading("Problèmes".into()),
            Block::Subheading("Secret en dur — Critique ×2".into()),
            Block::Paragraph("Comment corriger : déplacez-le.".into()),
            Block::Item("src/config.js:12".into()),
            Block::Item("src/db.js:3".into()),
            Block::Heading("Dépendances vulnérables".into()),
            Block::Alert("Non effectué — base absente".into()),
        ];
        let md = markdown(&blocks);
        assert!(md.starts_with("# Rapport Vigie — démo\n"));
        assert!(md.contains("### Secret en dur — Critique ×2\n"));
        assert!(md.contains("- src/config.js:12\n- src/db.js:3\n\n## Dépendances"));
        assert!(md.contains("**Non effectué — base absente**"));

        let bytes = vigie_pdf::render(&blocks, "Rapport Vigie — démo").unwrap();
        assert!(bytes.starts_with(b"%PDF-"));
    }

    #[test]
    fn occurrences_without_line_carry_the_engine_message() {
        let issue = |line: Option<u32>| Issue {
            rule: "vulnerable-dependency".into(),
            title: "Dépendance vulnérable".into(),
            severity: crate::model::Severity::Critical,
            category: crate::model::Category::Dependencies,
            file: "Cargo.lock".into(),
            line,
            explanation: Some("lopdf 0.31.0 — RUSTSEC-2026-0187".into()),
            fix: None,
            references: None,
            review: false,
        };
        assert_eq!(
            occurrence(&issue(None)),
            "Cargo.lock — lopdf 0.31.0 — RUSTSEC-2026-0187"
        );
        assert_eq!(occurrence(&issue(Some(4))), "Cargo.lock:4");
    }
}
