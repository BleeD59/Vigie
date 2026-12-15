//! Sortie terminal : résumé et rapport lisible.

use super::*;

pub(super) const WIDTH: usize = 80;

pub(super) fn print_summary(report: &Report) {
    let card = |name: &str, c: &report::ScoreCard| {
        format!(
            "{name} {}{}{}",
            c.label(),
            c.exclusions_note(),
            if c.partial { ", partielle" } else { "" }
        )
    };
    let s = &report.security;
    let marker = if s.errors > 0 {
        "x"
    } else if report.findings.is_empty() {
        "ok"
    } else {
        "!"
    };
    println!(
        "  {marker} {} constat(s)  ({} erreurs, {} avertissements, {} infos)  {}  ·  {}",
        report.findings.len(),
        s.errors + report.quality.errors,
        s.warnings + report.quality.warnings,
        s.infos + report.quality.infos,
        card("Sécurité", s),
        card("Qualité", &report.quality)
    );
    for cap in &s.caps {
        println!("    plafond : {cap}");
    }
    if let Some(b) = &report.baseline {
        println!(
            "    baseline : {} nouveau(x), {} déjà connu(s), {} non retrouvé(s), {} non réévalué(s)",
            b.new, b.known, b.fixed, b.not_rechecked
        );
    }
    if let Some(a) = &report.asvs {
        println!(
            "    ASVS {} L{} : {} écart(s), {} sans écart détecté, {} non contrôlée(s), {} manuelle(s)",
            a.version, a.level, a.failed, a.no_issue_found, a.not_checked, a.manual
        );
    }
    if !report.suppressed.is_empty() {
        println!(
            "    {} constat(s) exclu(s) par .vigieignore (justifiés, datés)",
            report.suppressed.len()
        );
    }
}

/// Ligne de titre de section, complétée par des `=` jusqu'à `WIDTH`.
fn section(prefix: &str) -> String {
    let dashes = "=".repeat(WIDTH.saturating_sub(prefix.chars().count()));
    format!("{prefix}{dashes}\n")
}

fn finding_line(f: &report::Finding) -> String {
    let icon = match f.severity {
        Severity::Error => "x",
        Severity::Warning => "!",
        Severity::Info => "i",
    };
    let new = if f.novelty == Some(report::Novelty::New) {
        " [nouveau]"
    } else {
        ""
    };
    let location = format!("{}:{}:{}", f.path, f.line, f.column);
    format!(
        "  {icon} {location:<40}  {:<40}  {}{new}",
        f.message, f.rule
    )
}

fn print_phases(report: &Report) {
    for phase in report.by_phase.iter().map(|p| p.phase) {
        let items: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.phase == phase)
            .collect();
        if items.is_empty() {
            continue;
        }
        println!(
            "{}",
            section(&format!(
                "== {} ({}) ",
                phase.label().to_uppercase(),
                items.len()
            ))
        );
        for f in items {
            println!("{}", finding_line(f));
        }
        println!();
    }
}

fn print_incomplete(report: &Report) {
    let incomplete: Vec<_> = report.incomplete_checks().collect();
    if incomplete.is_empty() {
        return;
    }
    println!("{}", section("== CONTRÔLES NON EFFECTUÉS OU PARTIELS "));
    for check in incomplete {
        let mark = match check.status {
            CheckStatus::Skipped => "x non effectué",
            _ => "! partiel",
        };
        println!("  {mark} — {} : {}", check.label, check.detail);
    }
    println!();
}

pub(super) fn print_human(report: &Report) {
    println!();
    print_phases(report);
    print_incomplete(report);
    print_summary(report);
    println!();
}
