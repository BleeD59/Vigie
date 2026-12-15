//! Instantané du tableau de bord d'un projet, tiré du rapport d'audit du
//! moteur (`vigie_engine::report::Report`) à la fin d'une analyse.
//!
//! Aucune valeur n'est estimée : notes, phases, compteurs et constats
//! viennent tels quels du rapport. L'instantané est enregistré localement
//! pour que le tableau de bord reste affiché après un redémarrage (le
//! rapport complet, lui, n'est pas conservé).

use serde::{Deserialize, Serialize};
use vigie_engine::report::{Finding, Phase, Report, ScoreCard};
use vigie_engine::types::{CheckStatus, Severity};

/// Constats prioritaires gardés dans l'instantané.
pub const TOP_FINDINGS: usize = 6;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Score {
    pub value: u32,
    /// Lettre de la note (A+ à F).
    pub grade: String,
    /// Des contrôles n'ont pas été effectués : la note ne couvre pas tout.
    pub partial: bool,
    /// Plafonds appliqués (une faille grave suffit à limiter la note).
    pub caps: Vec<String>,
    /// Famille analysée (faux : écartée par la sélection des phases).
    pub evaluated: bool,
}

impl Score {
    fn from_card(card: &ScoreCard) -> Self {
        Self {
            value: card.value,
            grade: card.grade.label().to_owned(),
            partial: card.partial,
            caps: card.caps.clone(),
            evaluated: card.evaluated,
        }
    }
}

/// État d'une phase de l'audit. « Terminée » ne dit rien des constats : une
/// phase terminée peut en avoir beaucoup ; « partielle » signifie qu'un de ses
/// contrôles n'a pas pu être fait entièrement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PhaseState {
    Complete,
    Partial,
    NotRun,
}

impl PhaseState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Complete => "Terminée",
            Self::Partial => "Partielle",
            Self::NotRun => "Non exécutée",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PhaseRow {
    pub number: u8,
    pub label: String,
    pub state: PhaseState,
    /// Constats de la phase (après exclusions).
    pub findings: usize,
    pub errors: usize,
    /// Raison d'un état partiel ou non exécuté.
    pub detail: Option<String>,
}

/// Gravité telle que le moteur la donne.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Level {
    Error,
    Warning,
    Info,
}

impl Level {
    fn of(severity: &Severity) -> Self {
        match severity {
            Severity::Error => Self::Error,
            Severity::Warning => Self::Warning,
            Severity::Info => Self::Info,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TopFinding {
    pub rule: String,
    pub level: Level,
    pub phase: u8,
    pub path: String,
    /// 0 : sans ligne (dépendance, dépôt).
    pub line: usize,
    /// Message du moteur (les secrets y sont déjà masqués).
    pub message: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Counts {
    /// Constats de sécurité (phases 0 à 6) par gravité.
    pub errors: usize,
    pub warnings: usize,
    pub infos: usize,
    /// Constats de qualité, hors sécurité.
    pub quality: usize,
    /// Constats exclus par `.vigieignore`.
    pub excluded: usize,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    /// Date de l'audit (RFC 3339, telle que le rapport la donne).
    pub generated_at: String,
    pub files_analyzed: usize,
    pub security: Score,
    pub quality: Score,
    pub phases: Vec<PhaseRow>,
    pub counts: Counts,
    pub top: Vec<TopFinding>,
    /// Contrôles non effectués ou partiels : « libellé : détail ».
    pub incomplete: Vec<String>,
}

/// Phase dont dépend un contrôle (identifiants de `CheckReport`) ; `None` :
/// contrôle transversal (exclusions…). `time-budget` touche toutes les phases.
fn check_phases(id: &str) -> Vec<Phase> {
    if id == "time-budget" {
        return Phase::SECURITY.to_vec();
    }
    if id.starts_with("dast") {
        vec![Phase::Dast]
    } else if id.starts_with("sca-") || id.starts_with("supply-") {
        vec![Phase::SupplyChain]
    } else if id.starts_with("secrets") {
        vec![Phase::Secrets]
    } else if id.starts_with("baas-") {
        vec![Phase::Sast]
    } else {
        Vec::new()
    }
}

fn is_security(finding: &Finding) -> bool {
    finding.phase != Phase::Quality
}

impl Snapshot {
    pub fn from_audit(report: &Report) -> Self {
        let incomplete: Vec<_> = report.incomplete_checks().collect();
        let phases = Phase::SECURITY
            .iter()
            .map(|&phase| {
                let number = phase.number().unwrap_or_default();
                let findings: Vec<&Finding> = report
                    .findings
                    .iter()
                    .filter(|f| f.phase == phase)
                    .collect();
                let blockers: Vec<String> = incomplete
                    .iter()
                    .filter(|c| check_phases(&c.id).contains(&phase))
                    .map(|c| format!("{} : {}", c.label, c.detail))
                    .collect();
                let (state, detail) = match phase {
                    Phase::Cartography if report.cartography.is_none() => (
                        PhaseState::NotRun,
                        Some("Cartographie non calculée".to_owned()),
                    ),
                    // Tests dynamiques : exécutés seulement si l'utilisateur les a
                    // lancés (écran « Tests dynamiques » ou `vigie scan --dast`).
                    Phase::Dast
                        if findings.is_empty()
                            && !report.checks.iter().any(|c| c.id.starts_with("dast")) =>
                    {
                        (
                            PhaseState::NotRun,
                            Some(
                                "Tests dynamiques non lancés : écran « Tests dynamiques » ou \
                                 vigie scan --dast-target"
                                    .to_owned(),
                            ),
                        )
                    }
                    _ if !blockers.is_empty() => (PhaseState::Partial, Some(blockers.join(" ; "))),
                    _ => (PhaseState::Complete, None),
                };
                PhaseRow {
                    number,
                    label: phase.label().to_owned(),
                    state,
                    findings: findings.len(),
                    errors: findings
                        .iter()
                        .filter(|f| matches!(f.severity, Severity::Error))
                        .count(),
                    detail,
                }
            })
            .collect();

        let mut counts = Counts {
            excluded: report.suppressed.len(),
            ..Counts::default()
        };
        for f in &report.findings {
            if !is_security(f) {
                counts.quality += 1;
                continue;
            }
            match f.severity {
                Severity::Error => counts.errors += 1,
                Severity::Warning => counts.warnings += 1,
                Severity::Info => counts.infos += 1,
            }
        }

        // Le rapport trie déjà par gravité, puis phase, chemin et ligne.
        let top = report
            .findings
            .iter()
            .filter(|f| is_security(f))
            .take(TOP_FINDINGS)
            .map(|f| TopFinding {
                rule: f.rule.clone(),
                level: Level::of(&f.severity),
                phase: f.phase.number().unwrap_or_default(),
                path: f.path.clone(),
                line: f.line,
                message: f.message.clone(),
            })
            .collect();

        Self {
            generated_at: report.generated_at.clone(),
            files_analyzed: report.files_analyzed,
            security: Score::from_card(&report.security),
            quality: Score::from_card(&report.quality),
            phases,
            counts,
            top,
            incomplete: incomplete
                .iter()
                .map(|c| {
                    let mark = if c.status == CheckStatus::Skipped {
                        "Non effectué"
                    } else {
                        "Partiel"
                    };
                    format!("{mark} — {} : {}", c.label, c.detail)
                })
                .collect(),
        }
    }

    /// Phases exécutées (terminées ou partielles), terminées, partielles et
    /// non exécutées.
    pub fn coverage(&self) -> (usize, usize, usize, usize) {
        let count = |state| self.phases.iter().filter(|p| p.state == state).count();
        let complete = count(PhaseState::Complete);
        let partial = count(PhaseState::Partial);
        (
            complete + partial,
            complete,
            partial,
            count(PhaseState::NotRun),
        )
    }
}

/// Niveau de risque affiché sous la note de sécurité, d'après les seuils de
/// couleur de l'app (≥ 80, ≥ 60, ≥ 40).
pub fn risk_label(score: u32) -> &'static str {
    match score {
        80.. => "Risque faible",
        60..=79 => "Risque modéré",
        40..=59 => "Risque élevé",
        _ => "Risque critique",
    }
}

/// Appréciation de la note de qualité.
pub fn quality_label(score: u32) -> &'static str {
    match score {
        90.. => "Très bonne",
        75..=89 => "Bonne",
        60..=74 => "Moyenne",
        _ => "À améliorer",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use vigie_engine::report::Options;
    use vigie_engine::types::{
        AnalyzeResponse, CheckReport, FileResult, Issue, Score as EngineScore,
    };

    fn response() -> AnalyzeResponse {
        let issue = |rule: &str, category, severity, line| Issue {
            rule: rule.into(),
            category,
            severity,
            message: format!("{rule} trouvé"),
            line,
            column: 1,
        };
        use vigie_engine::category::Category;
        AnalyzeResponse {
            files: vec![FileResult {
                path: "/p/src/a.js".into(),
                issues: vec![
                    issue("eval-usage", Category::Security, Severity::Error, 3),
                    issue("secret-detected", Category::Security, Severity::Warning, 2),
                    issue("long-line", Category::Quality, Severity::Warning, 1),
                ],
            }],
            total_issues: 3,
            score: EngineScore {
                value: 50,
                grade: vigie_engine::types::Grade::D,
                errors: 1,
                warnings: 2,
                infos: 0,
            },
            checks: vec![CheckReport::new(
                "sca-outdated",
                "Dépendances obsolètes",
                CheckStatus::Skipped,
                "base absente",
            )],
        }
    }

    fn report() -> Report {
        Report::build(
            &response(),
            Options {
                root: Some(Path::new("/p")),
                target: "p".into(),
                generated_at: "2026-12-12T10:00:00Z".into(),
                files_analyzed: 1,
                phases: None,
                ignore: None,
                baseline: None,
                source: &|_| None,
            },
        )
    }

    #[test]
    fn snapshot_counts_phases_and_top_findings_come_from_the_report() {
        let snap = Snapshot::from_audit(&report());
        assert_eq!(snap.phases.len(), 7);
        assert_eq!(snap.counts.errors, 1);
        assert_eq!(snap.counts.warnings, 1);
        assert_eq!(snap.counts.quality, 1);
        // Les constats de qualité ne sont jamais « prioritaires ».
        assert!(snap.top.iter().all(|t| t.rule != "long-line"));
        assert_eq!(snap.top[0].level, Level::Error);
        assert!(snap.security.partial);

        let supply = snap.phases.iter().find(|p| p.number == 2).unwrap();
        assert_eq!(supply.state, PhaseState::Partial);
        assert!(supply.detail.as_deref().unwrap().contains("base absente"));
        // Sans cartographie ni tests dynamiques : non exécutées, jamais
        // comptées comme terminées.
        let carto = snap.phases.iter().find(|p| p.number == 0).unwrap();
        assert_eq!(carto.state, PhaseState::NotRun);
        let dast = snap.phases.iter().find(|p| p.number == 5).unwrap();
        assert_eq!(dast.state, PhaseState::NotRun);
        let (run, complete, partial, not_run) = snap.coverage();
        assert_eq!((run, complete, partial, not_run), (5, 4, 1, 2));
    }

    #[test]
    fn dast_run_without_findings_counts_as_executed() {
        let mut response = response();
        response.checks.push(CheckReport::new(
            "dast-nuclei",
            "DAST nuclei (http://localhost:3000)",
            CheckStatus::Done,
            "0 constat",
        ));
        let report = Report::build(
            &response,
            Options {
                root: Some(Path::new("/p")),
                target: "p".into(),
                generated_at: "2026-12-13T10:00:00Z".into(),
                files_analyzed: 1,
                phases: None,
                ignore: None,
                baseline: None,
                source: &|_| None,
            },
        );
        let snap = Snapshot::from_audit(&report);
        let dast = snap.phases.iter().find(|p| p.number == 5).unwrap();
        assert_eq!(dast.state, PhaseState::Complete);
    }

    #[test]
    fn snapshot_survives_a_round_trip_through_json() {
        let snap = Snapshot::from_audit(&report());
        let json = serde_json::to_string(&snap).unwrap();
        assert_eq!(serde_json::from_str::<Snapshot>(&json).unwrap(), snap);
    }

    #[test]
    fn labels_follow_the_thresholds() {
        assert_eq!(risk_label(85), "Risque faible");
        assert_eq!(risk_label(59), "Risque élevé");
        assert_eq!(risk_label(10), "Risque critique");
        assert_eq!(quality_label(92), "Très bonne");
        assert_eq!(quality_label(50), "À améliorer");
    }
}
