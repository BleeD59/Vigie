//! Rapport d'audit : constats aplatis avec empreinte stable et phase, notes
//! sécurité / qualité séparées et plafonnées, exclusions `.vigieignore`,
//! baseline, puis rendus SARIF 2.1.0, HTML autonome et Markdown.
//!
//! Le JSON reste celui de Herald (`AnalyzeResponse`) enrichi d'un objet
//! `vigie` ; voir [`JsonReport`].

pub mod baseline;
pub mod html;
pub mod markdown;
pub mod phases;
pub mod sarif;
pub mod standards;
pub mod suppress;

use std::collections::HashMap;
use std::path::Path;

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::category::Category;
use crate::score::{calculate, grade_of};
use crate::secrets::SECRET_RULES;
use crate::types::{AnalyzeResponse, CheckReport, CheckStatus, Grade, Issue, Severity};

pub use baseline::Baseline;
pub use phases::Phase;
pub use suppress::IgnoreFile;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Novelty {
    /// Absent de la baseline.
    New,
    /// Déjà présent dans la baseline.
    Known,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    /// Chemin relatif à la racine analysée, séparateurs `/`.
    pub path: String,
    pub rule: String,
    pub category: Category,
    pub severity: Severity,
    pub message: String,
    pub line: usize,
    pub column: usize,
    pub phase: Phase,
    /// Références OWASP (Top 10:2025, LLM 2026, Agentic 2026).
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    pub references: &'static [&'static str],
    /// Empreinte stable (règle, chemin, contenu normalisé de la ligne,
    /// rang parmi les doublons) : ne dépend pas du numéro de ligne.
    pub fingerprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub novelty: Option<Novelty>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Suppressed {
    #[serde(flatten)]
    pub finding: Finding,
    pub reason: String,
    pub expires: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScoreCard {
    pub value: u32,
    pub grade: Grade,
    pub errors: usize,
    pub warnings: usize,
    pub infos: usize,
    /// Raisons du plafonnement de la note, le cas échéant.
    pub caps: Vec<String>,
    /// Au moins un contrôle n'a pas été effectué ou l'a été partiellement :
    /// la note ne couvre pas tout le périmètre.
    pub partial: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PhaseSummary {
    pub phase: Phase,
    pub number: Option<u8>,
    pub label: &'static str,
    pub errors: usize,
    pub warnings: usize,
    pub infos: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct BaselineSummary {
    pub new: usize,
    pub known: usize,
    /// Empreintes de la baseline qui ne sont plus relevées.
    pub fixed: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub tool: &'static str,
    pub tool_version: &'static str,
    pub target: String,
    pub generated_at: String,
    pub files_analyzed: usize,
    pub phases: Vec<Phase>,
    pub security: ScoreCard,
    pub quality: ScoreCard,
    pub by_phase: Vec<PhaseSummary>,
    pub findings: Vec<Finding>,
    pub suppressed: Vec<Suppressed>,
    pub checks: Vec<CheckReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline: Option<BaselineSummary>,
    /// Phase 0 : cartographie (langages, frameworks, points d'entrée).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cartography: Option<crate::cartography::Cartography>,
    /// Checklist OWASP ASVS (`--asvs L1|L2|L3`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asvs: Option<crate::asvs::Checklist>,
}

/// Paramètres de construction du rapport.
pub struct Options<'a> {
    /// Racine analysée (les chemins des constats y sont rendus relatifs).
    pub root: Option<&'a Path>,
    /// Libellé de la cible (affiché).
    pub target: String,
    pub generated_at: String,
    pub files_analyzed: usize,
    /// Phases retenues (`None` : toutes, qualité comprise).
    pub phases: Option<Vec<Phase>>,
    pub ignore: Option<&'a IgnoreFile>,
    pub baseline: Option<&'a Baseline>,
    /// Contenu d'un fichier par chemin de constat (pour l'empreinte).
    pub source: &'a dyn Fn(&str) -> Option<String>,
}

/// Plafonds de la note de sécurité : une seule de ces failles suffit à
/// rendre le projet non publiable, quelle que soit la densité du reste.
const CAP_CRITICAL: u32 = 39;
const CAP_HIGH: u32 = 59;

fn cap_of(issue_rule: &str, severity: &Severity) -> Option<(u32, &'static str)> {
    let error = matches!(severity, Severity::Error);
    if error && SECRET_RULES.contains(&issue_rule) {
        return Some((CAP_CRITICAL, "secret de production exposé"));
    }
    match issue_rule {
        "supabase-table-without-rls" | "supabase-table-readable-anon" => {
            Some((CAP_CRITICAL, "table Supabase lisible sans RLS"))
        }
        "firebase-rules-open" => Some((CAP_CRITICAL, "règles Firebase ouvertes à tous")),
        "supabase-service-role-public-env" => {
            Some((CAP_CRITICAL, "clé service_role exposée au client"))
        }
        "vulnerable-dependency" if error => {
            Some((CAP_HIGH, "dépendance avec vulnérabilité critique ou élevée"))
        }
        _ => None,
    }
}

/// Chemin relatif « propre » d'un constat.
pub fn relative_path(path: &str, root: Option<&Path>) -> String {
    let p = Path::new(path);
    let rel = root
        .and_then(|r| p.strip_prefix(r).ok())
        .unwrap_or(p)
        .to_string_lossy()
        .replace('\\', "/");
    let rel = rel.trim_start_matches("./").to_owned();
    if rel.is_empty() { path.to_owned() } else { rel }
}

fn normalized(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn fingerprint(rule: &str, path: &str, content: &str, rank: usize) -> String {
    let mut h = Sha256::new();
    for part in [rule, path, content, &rank.to_string()] {
        h.update(part.as_bytes());
        h.update([0]);
    }
    let digest = h.finalize();
    digest[..16].iter().map(|b| format!("{b:02x}")).collect()
}

fn card<'a>(
    issues: impl Iterator<Item = &'a Issue> + Clone,
    files: usize,
    partial: bool,
    caps: bool,
) -> ScoreCard {
    let score = calculate(issues.clone(), files);
    let mut value = score.value;
    let mut reasons = Vec::new();
    if caps {
        for issue in issues {
            if let Some((cap, why)) = cap_of(&issue.rule, &issue.severity) {
                value = value.min(cap);
                if !reasons.iter().any(|r: &String| r.starts_with(why)) {
                    reasons.push(format!("{why} (note plafonnée à {cap})"));
                }
            }
        }
    }
    ScoreCard {
        value,
        grade: grade_of(value),
        errors: score.errors,
        warnings: score.warnings,
        infos: score.infos,
        caps: reasons,
        partial,
    }
}

/// Constats retenus et constats exclus par `.vigieignore`, avec empreintes.
fn collect_findings(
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
fn phase_selected(selected: Option<&[Phase]>, phase: Phase) -> bool {
    selected.is_none_or(|s| s.contains(&phase) || (phase == Phase::Quality && s.len() == 7))
}

/// Contrôles du moteur, chemins relatifs, exclusions arrivées à échéance.
fn settled_checks(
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
fn phase_summaries(findings: &[Finding], selected: Option<&[Phase]>) -> Vec<PhaseSummary> {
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
fn baseline_summary(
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
fn scored_issues(findings: &[Finding], quality: bool) -> Vec<Issue> {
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

impl Report {
    pub fn build(response: &AnalyzeResponse, options: Options<'_>) -> Self {
        let (findings, suppressed) = collect_findings(response, &options);
        let checks = settled_checks(response, &options, suppressed.len());
        let partial = checks.iter().any(|c| c.status != CheckStatus::Done);
        let files = options.files_analyzed;
        let security = scored_issues(&findings, false);
        let quality = scored_issues(&findings, true);
        let by_phase = phase_summaries(&findings, options.phases.as_deref());
        let baseline = options
            .baseline
            .map(|b| baseline_summary(b, &findings, &suppressed));

        Report {
            tool: "Vigie",
            tool_version: env!("CARGO_PKG_VERSION"),
            target: options.target,
            generated_at: options.generated_at,
            files_analyzed: files,
            phases: options.phases.unwrap_or_else(|| Phase::SECURITY.to_vec()),
            security: card(security.iter(), files, partial, true),
            quality: card(quality.iter(), files, false, false),
            by_phase,
            findings,
            suppressed,
            checks,
            baseline,
            cartography: None,
            asvs: None,
        }
    }

    /// Ajoute la checklist ASVS du niveau demandé.
    pub fn with_asvs(mut self, level: u8) -> Self {
        self.asvs = Some(crate::asvs::evaluate(level, &self.findings, &self.checks));
        self
    }

    /// Constats qui comptent pour le seuil d'échec : tous, ou seulement les
    /// nouveaux si une baseline est fournie.
    pub fn gating(&self) -> impl Iterator<Item = &Finding> {
        self.findings
            .iter()
            .filter(|f| f.novelty != Some(Novelty::Known))
    }

    /// Retire de `response` les constats exclus par `.vigieignore` dans ce
    /// rapport, pour qu'une autre vue (app de bureau) applique les mêmes
    /// exclusions. `root` : la racine passée à [`Report::build`].
    pub fn remove_suppressed(&self, response: &mut AnalyzeResponse, root: Option<&Path>) {
        if self.suppressed.is_empty() {
            return;
        }
        type Key = (String, String, usize, usize, String);
        let mut pending: HashMap<Key, usize> = HashMap::new();
        for s in &self.suppressed {
            let f = &s.finding;
            let key = (
                f.path.clone(),
                f.rule.clone(),
                f.line,
                f.column,
                f.message.clone(),
            );
            *pending.entry(key).or_default() += 1;
        }
        let mut removed = 0;
        for file in &mut response.files {
            let path = relative_path(&file.path, root);
            file.issues.retain(|issue| {
                let key = (
                    path.clone(),
                    issue.rule.clone(),
                    issue.line,
                    issue.column,
                    issue.message.clone(),
                );
                match pending.get_mut(&key) {
                    Some(n) if *n > 0 => {
                        *n -= 1;
                        removed += 1;
                        false
                    }
                    _ => true,
                }
            });
        }
        response.total_issues = response.total_issues.saturating_sub(removed);
    }

    pub fn incomplete_checks(&self) -> impl Iterator<Item = &CheckReport> {
        self.checks.iter().filter(|c| c.status != CheckStatus::Done)
    }

    /// Réponse Herald correspondant aux constats retenus (après exclusions
    /// et filtrage par phase), pour le JSON compatible.
    pub fn herald_files(&self) -> Vec<crate::types::FileResult> {
        let mut out: Vec<crate::types::FileResult> = Vec::new();
        for f in &self.findings {
            let issue = Issue {
                rule: f.rule.clone(),
                category: f.category,
                severity: f.severity.clone(),
                message: f.message.clone(),
                line: f.line,
                column: f.column,
            };
            match out.iter_mut().find(|r| r.path == f.path) {
                Some(r) => r.issues.push(issue),
                None => out.push(crate::types::FileResult {
                    path: f.path.clone(),
                    issues: vec![issue],
                }),
            }
        }
        out
    }
}

pub fn rank(s: &Severity) -> u8 {
    match s {
        Severity::Error => 0,
        Severity::Warning => 1,
        Severity::Info => 2,
    }
}

pub fn severity_label(s: &Severity) -> &'static str {
    match s {
        Severity::Error => "Erreur",
        Severity::Warning => "Avertissement",
        Severity::Info => "Info",
    }
}

/// JSON compatible Herald (`files`, `total_issues`, `score`, `checks`)
/// enrichi de l'objet `vigie` (notes séparées, phases, empreintes,
/// exclusions, baseline).
#[derive(Serialize)]
pub struct JsonReport<'a> {
    pub files: Vec<crate::types::FileResult>,
    pub total_issues: usize,
    pub score: crate::types::Score,
    pub checks: &'a [CheckReport],
    pub vigie: &'a Report,
}

impl<'a> JsonReport<'a> {
    pub fn new(report: &'a Report) -> Self {
        let files = report.herald_files();
        let total_issues = files.iter().map(|f| f.issues.len()).sum();
        let score = calculate(
            files.iter().flat_map(|f| f.issues.iter()),
            report.files_analyzed,
        );
        Self {
            files,
            total_issues,
            score,
            checks: &report.checks,
            vigie: report,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
