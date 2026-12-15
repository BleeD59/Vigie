//! Blocs PDF d'un rapport d'audit du moteur (`vigie scan --format pdf` et
//! section « Sécurité » de l'export de l'app de bureau).

use crate::Block;
use std::collections::BTreeMap;
use vigie_engine::asvs::Status;
use vigie_engine::report::{Finding, Report, ScoreCard, severity_label};
use vigie_engine::types::CheckStatus;

/// Occurrences listées par règle (le détail complet reste dans le SARIF,
/// le JSON ou le Markdown).
const MAX_PER_RULE: usize = 30;

fn score(name: &str, s: &ScoreCard) -> Block {
    Block::Paragraph(format!(
        "{name} : {}{} — {} erreur(s), {} avertissement(s), {} info(s){}",
        s.label(),
        s.exclusions_note(),
        s.errors,
        s.warnings,
        s.infos,
        if s.partial {
            " — note partielle (contrôles manquants)"
        } else {
            ""
        }
    ))
}

/// Emplacement lisible ; pour un constat sans ligne (dépendance), le
/// message porte le paquet et l'avis, plus utile que le seul fichier.
pub fn location(finding: &Finding) -> String {
    if finding.line == 0 {
        format!("{} — {}", finding.path, finding.message)
    } else {
        format!("{}:{} — {}", finding.path, finding.line, finding.message)
    }
}

/// Blocs du rapport. `title` traduit un identifiant de règle (l'app de
/// bureau fournit ses libellés ; la CLI garde l'identifiant).
pub fn audit_blocks(report: &Report, title: &dyn Fn(&str) -> String) -> Vec<Block> {
    let mut blocks = vec![
        Block::Title(format!("Rapport Vigie — {}", report.target)),
        Block::Meta(format!(
            "Vigie {} · {} · {} fichier(s) analysé(s) · analyse hors ligne, sans IA",
            report.tool_version, report.generated_at, report.files_analyzed
        )),
    ];
    blocks.extend(summary_blocks(report));
    blocks.extend(finding_blocks(report, title));
    blocks.push(Block::Meta(
        "Un constat est un signal à vérifier, pas une preuve d'exploitation. L'absence de \
         constat ne vaut que pour les contrôles effectués."
            .into(),
    ));
    blocks
}

/// Notes, contrôles non effectués, cartographie, ASVS : sans les constats.
pub fn summary_blocks(report: &Report) -> Vec<Block> {
    let mut blocks = vec![
        Block::Heading("Notes".into()),
        score("Sécurité", &report.security),
        score("Qualité", &report.quality),
    ];
    for cap in &report.security.caps {
        blocks.push(Block::Alert(format!("Plafond : {cap}")));
    }
    if let Some(b) = &report.baseline {
        blocks.push(Block::Paragraph(format!(
            "Baseline : {} nouveau(x), {} déjà connu(s), {} non retrouvé(s), {} non réévalué(s)",
            b.new, b.known, b.fixed, b.not_rechecked
        )));
    }

    let incomplete: Vec<_> = report.incomplete_checks().collect();
    if !incomplete.is_empty() {
        blocks.push(Block::Heading("Contrôles non effectués ou partiels".into()));
        for c in incomplete {
            let mark = if c.status == CheckStatus::Skipped {
                "Non effectué"
            } else {
                "Partiel"
            };
            blocks.push(Block::Alert(format!("{mark} — {} : {}", c.label, c.detail)));
        }
    }

    if let Some(c) = &report.cartography {
        blocks.push(Block::Heading("Cartographie".into()));
        let langs: Vec<String> = c
            .languages
            .iter()
            .map(|(l, n)| format!("{l} ({n})"))
            .collect();
        let list = |label: &str, items: &str| {
            Block::Item(format!(
                "{label} : {}",
                if items.is_empty() { "aucun" } else { items }
            ))
        };
        blocks.push(list("Langages", &langs.join(", ")));
        blocks.push(list("Frameworks", &c.frameworks.join(", ")));
        blocks.push(list("Services et SDK", &c.services.join(", ")));
        blocks.push(list("Infrastructure", &c.infrastructure.join(", ")));
        blocks.push(Block::Item(format!(
            "Points d'entrée HTTP : {} (dont {} sans garde visible)",
            c.routes.len(),
            c.unguarded()
        )));
    }

    if let Some(a) = &report.asvs {
        blocks.push(Block::Heading(format!(
            "OWASP ASVS {} — niveau {}",
            a.version, a.level
        )));
        blocks.push(Block::Paragraph(format!(
            "{} en échec · {} sans constat · {} non vérifiée(s) (contrôle manquant) · {} à \
             vérifier manuellement",
            a.failed, a.no_issue_found, a.not_checked, a.manual
        )));
        for item in a.items.iter().filter(|i| i.status == Status::Failed) {
            blocks.push(Block::Item(format!(
                "{} — {} ({} constat(s))",
                item.requirement.id,
                item.requirement.description,
                item.evidence.len()
            )));
        }
        blocks.push(Block::Meta(a.attribution.to_owned()));
    }
    blocks
}

fn finding_blocks(report: &Report, title: &dyn Fn(&str) -> String) -> Vec<Block> {
    let mut blocks = vec![Block::Heading(format!(
        "Constats ({})",
        report.findings.len()
    ))];
    if report.findings.is_empty() {
        blocks.push(Block::Paragraph(
            "Aucun constat sur le périmètre effectivement contrôlé.".into(),
        ));
    }
    // Regroupement par règle, les plus graves d'abord.
    let mut groups: BTreeMap<(u8, &str), Vec<&Finding>> = BTreeMap::new();
    for f in &report.findings {
        let rank = match f.severity {
            vigie_engine::types::Severity::Error => 0,
            vigie_engine::types::Severity::Warning => 1,
            vigie_engine::types::Severity::Info => 2,
        };
        groups.entry((rank, f.rule.as_str())).or_default().push(f);
    }
    for ((_, rule), items) in groups {
        let first = items[0];
        blocks.push(Block::Subheading(format!(
            "{} — {} ×{}",
            title(rule),
            severity_label(&first.severity),
            items.len()
        )));
        if !first.references.is_empty() {
            blocks.push(Block::Meta(format!(
                "Règle {rule} · {}",
                first.references.join(", ")
            )));
        }
        for f in items.iter().take(MAX_PER_RULE) {
            blocks.push(Block::Item(location(f)));
        }
        if items.len() > MAX_PER_RULE {
            blocks.push(Block::Meta(format!(
                "… et {} autre(s) occurrence(s) (voir le rapport JSON, SARIF ou Markdown).",
                items.len() - MAX_PER_RULE
            )));
        }
    }
    if !report.suppressed.is_empty() {
        blocks.push(Block::Heading(format!(
            "Exclusions appliquées ({})",
            report.suppressed.len()
        )));
        for s in &report.suppressed {
            blocks.push(Block::Item(format!(
                "{}:{} {} — {} (expire le {})",
                s.finding.path, s.finding.line, s.finding.rule, s.reason, s.expires
            )));
        }
    }
    blocks
}
