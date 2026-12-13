//! Construction du rapport : constats, exclusions, contrôles, résumés.

use super::*;

/// Constats retenus et constats exclus par `.vigieignore`, avec empreintes.
pub(super) fn collect_findings(
    response: &AnalyzeResponse,
    options: &Options<'_>,
) -> (Vec<Finding>, Vec<Suppressed>) {
    let mut findings = Vec::new();
    let mut suppressed = Vec::new();
    let mut seen: HashMap<(String, String, String), usize> = HashMap::new();
    for file in &response.files {
        let path = relative_path(&file.path, options.root);
        let lines: Option<Vec<String>> =
            (options.source)(&file.path).map(|t| t.lines().map(str::to_owned).collect());
        for issue in &file.issues {
            let phase = phases::phase_of(&issue.rule, issue.category);
            if !phase_selected(options.phases.as_deref(), phase) {
                continue;
            }
            let content = lines
                .as_ref()
                .and_then(|l| issue.line.checked_sub(1).and_then(|i| l.get(i)))
                .map(|l| normalized(l))
                .unwrap_or_else(|| normalized(&issue.message));
            let rank = seen
                .entry((issue.rule.clone(), path.clone(), content.clone()))
                .or_default();
            let fingerprint = fingerprint(&issue.rule, &path, &content, *rank);
            *rank += 1;
            let finding = Finding {
                path: path.clone(),
                rule: issue.rule.clone(),
                category: issue.category,
                severity: issue.severity.clone(),
                message: issue.message.clone(),
                line: issue.line,
                column: issue.column,
                phase,
                references: standards::refs(&issue.rule),
                novelty: options.baseline.map(|b| {
                    if b.contains(&fingerprint) {
                        Novelty::Known
                    } else {
                        Novelty::New
                    }
                }),
                fingerprint,
            };
            let entry = options
                .ignore
                .and_then(|i| i.find(&finding.rule, &finding.path, &finding.fingerprint));
            match entry {
                Some(entry) => suppressed.push(Suppressed {
                    reason: entry.reason.clone(),
                    expires: entry.expires.clone(),
                    finding,
                }),
                None => findings.push(finding),
            }
        }
    }
    findings.sort_by(|a, b| {
        rank(&a.severity)
            .cmp(&rank(&b.severity))
            .then(a.phase.cmp(&b.phase))
            .then(a.path.cmp(&b.path))
            .then(a.line.cmp(&b.line))
    });
    (findings, suppressed)
}

/// Phase retenue par la sélection `--phases` (la qualité suit la sélection
/// complète des 7 phases de sécurité).
pub(super) fn phase_selected(selected: Option<&[Phase]>, phase: Phase) -> bool {
    selected.is_none_or(|s| s.contains(&phase) || (phase == Phase::Quality && s.len() == 7))
}

/// Contrôles du moteur, chemins relatifs, exclusions arrivées à échéance.
pub(super) fn settled_checks(
    response: &AnalyzeResponse,
    options: &Options<'_>,
    suppressed: usize,
) -> Vec<CheckReport> {
    let mut checks = response.checks.clone();
    let Some(ignore) = options.ignore else {
        return checks;
    };
    for check in &mut checks {
        for path in &mut check.paths {
            *path = relative_path(path, options.root);
        }
        ignore.settle(check);
    }
    checks.extend(ignore.check(suppressed));
    checks
}

/// Erreurs, avertissements et infos par phase retenue.
pub(super) fn phase_summaries(
    findings: &[Finding],
    selected: Option<&[Phase]>,
) -> Vec<PhaseSummary> {
    Phase::SECURITY
        .into_iter()
        .chain([Phase::Quality])
        .filter(|p| phase_selected(selected, *p))
        .map(|phase| {
            let of = |sev: fn(&Severity) -> bool| {
                findings
                    .iter()
                    .filter(|f| f.phase == phase && sev(&f.severity))
                    .count()
            };
            PhaseSummary {
                phase,
                number: phase.number(),
                label: phase.label(),
                errors: of(|s| matches!(s, Severity::Error)),
                warnings: of(|s| matches!(s, Severity::Warning)),
                infos: of(|s| matches!(s, Severity::Info)),
            }
        })
        .collect()
}

/// Nouveaux, connus et corrigés par rapport à la baseline.
pub(super) fn baseline_summary(
    baseline: &Baseline,
    findings: &[Finding],
    suppressed: &[Suppressed],
) -> BaselineSummary {
    let current: std::collections::HashSet<&str> = findings
        .iter()
        .chain(suppressed.iter().map(|s| &s.finding))
        .map(|f| f.fingerprint.as_str())
        .collect();
    let count = |novelty| {
        findings
            .iter()
            .filter(|f| f.novelty == Some(novelty))
            .count()
    };
    BaselineSummary {
        new: count(Novelty::New),
        known: count(Novelty::Known),
        fixed: baseline
            .fingerprints
            .iter()
            .filter(|fp| !current.contains(fp.as_str()))
            .count(),
    }
}

/// Constats d'une famille (sécurité ou qualité) pour le calcul de la note.
pub(super) fn scored_issues(findings: &[Finding], quality: bool) -> Vec<Issue> {
    findings
        .iter()
        .filter(|f| (f.phase == Phase::Quality) == quality)
        .map(|f| Issue {
            rule: f.rule.clone(),
            category: f.category,
            severity: f.severity.clone(),
            message: String::new(),
            line: f.line,
            column: f.column,
        })
        .collect()
}
