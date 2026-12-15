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

/// Phases dont un contrôle n'a pas été mené à terme (`None` : toutes).
fn incomplete_phases(checks: &[CheckReport]) -> Option<Vec<Phase>> {
    let mut out = Vec::new();
    for c in checks.iter().filter(|c| c.status != CheckStatus::Done) {
        let id = c.id.as_str();
        let phase = if id.starts_with("sca-") || id.starts_with("supply-") {
            Phase::SupplyChain
        } else if id.starts_with("secrets-") {
            Phase::Secrets
        } else if id.starts_with("baas-") {
            Phase::AccessControl
        } else if id.starts_with("dast-") {
            Phase::Dast
        } else if id.starts_with("llm-") {
            Phase::Llm
        } else if id == "flow-budget" {
            Phase::Sast
        } else if id == "vigieignore" {
            continue;
        } else {
            // Budget de temps dépassé ou contrôle inconnu : rien n'est sûr.
            return None;
        };
        out.push(phase);
    }
    Some(out)
}

/// Nouveaux, connus, non retrouvés et non réévalués par rapport à la baseline.
pub(super) fn baseline_summary(
    baseline: &Baseline,
    findings: &[Finding],
    suppressed: &[Suppressed],
    options: &Options<'_>,
    checks: &[CheckReport],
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
    let incomplete = incomplete_phases(checks);
    let selected = options.phases.as_deref();
    let full_scope = selected.is_none() && incomplete.as_ref().is_some_and(Vec::is_empty);
    let rechecked = |fp: &str| match baseline.entries.get(fp) {
        Some(entry) => {
            phase_selected(selected, entry.phase)
                && incomplete
                    .as_ref()
                    .is_some_and(|phases| !phases.contains(&entry.phase))
        }
        // Baseline v1 : pas de phase connue, seule une analyse complète compare.
        None => full_scope,
    };
    let (mut fixed, mut not_rechecked) = (0, 0);
    for fp in baseline
        .fingerprints
        .iter()
        .filter(|fp| !current.contains(fp.as_str()))
    {
        if rechecked(fp) {
            fixed += 1;
        } else {
            not_rechecked += 1;
        }
    }
    BaselineSummary {
        new: count(Novelty::New),
        known: count(Novelty::Known),
        fixed,
        not_rechecked,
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
