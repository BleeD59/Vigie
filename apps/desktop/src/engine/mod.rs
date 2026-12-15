//! Analyse locale avec le moteur `vigie-engine`, sur la machine :
//! 1. copie locale (`workspace`, aucun accès réseau pour une copie présente) ;
//! 2. fichiers retenus (`collect`) ;
//! 3. règles actives (catalogue intégré au moteur, règles de l'app, règles
//!    personnelles) ;
//! 4. `vigie.toml` du projet appliqué, contexte Git lu localement ;
//! 5. `vigie_engine::analyze`, puis regroupement (7 catégories, note globale
//!    sur les catégories applicables).
//!
//! Aucun fichier n'est envoyé. Limite connue, corrigée par la base OSV locale :
//! la vérification des CVE (`cve`) interroge encore osv.dev avec les noms et
//! versions des dépendances.

pub mod collect;
pub mod cve;
pub mod fix_command;
pub mod local_rules;

pub mod monorepo;
pub mod repo;
pub mod rule_check;
pub mod rules;
pub mod run_command;
pub mod settings;
pub mod workspace;

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use gpui::SharedString;
use vigie_engine::builtins::{devops, testing::is_test_file};
use vigie_engine::category::Category as EngineCategory;
use vigie_engine::config::Config;
use vigie_engine::language::Language;
use vigie_engine::score::overall_score;
use vigie_engine::types::{AnalyzeRequest, AnalyzeResponse, FileInput, Issue as EngineIssue};

use crate::model::{
    AnalysisReport, Category, CategoryScore, Issue, PackageScore, Severity, SourceFile, Summary,
    rule_title,
};

mod scoring;
use scoring::*;

/// Fichier où le moteur range les relevés sur l'historique Git.
const GIT_PSEUDO_FILE: &str = "(git)";

/// Étape en cours, lue par l'interface pendant l'analyse.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Phase {
    #[default]
    Preparing,
    /// Chargement des règles.
    Rules,
    /// Lecture des fichiers retenus : `read` sur `total`.
    Reading {
        read: usize,
        total: usize,
    },
    Analyzing {
        files: usize,
    },
    /// Relevé des dépendances (fichiers de verrouillage).
    Dependencies,
    /// Calcul de la note et du rapport.
    Scoring,
}

impl Phase {
    pub fn label(&self) -> String {
        match self {
            Self::Preparing => "Préparation du projet…".to_owned(),
            Self::Rules => "Chargement des règles…".to_owned(),
            Self::Reading { total: 0, .. } => "Lecture des fichiers…".to_owned(),
            Self::Reading { read, total } => format!("Lecture des fichiers… {read} sur {total}"),
            Self::Analyzing { files } => format!("Analyse de {files} fichiers…"),
            Self::Dependencies => "Relevé des dépendances…".to_owned(),
            Self::Scoring => "Calcul de la note…".to_owned(),
        }
    }
}

/// Avancement partagé avec l'interface : étape, puis fichiers retenus (pour
/// l'animation qui parcourt le projet), et ce que le moteur trouve au fil de
/// l'analyse (fil d'annonces du héraut).
#[derive(Debug, Default)]
pub struct Progress {
    pub phase: Phase,
    pub files: Vec<String>,
    /// Règles téléchargées ; `Some(0)` : catalogue intégré au moteur (hors ligne).
    pub rules: Option<usize>,
    /// Fichiers dont l'analyse est terminée.
    pub done: usize,
    /// Fichiers terminés avec au moins un relevé.
    pub flagged: usize,
    /// Fichiers avec des relevés, dans l'ordre où leur analyse s'est terminée
    /// (les plus récents seulement, voir `MAX_FINDINGS`).
    pub findings: Vec<Finding>,
    /// Problèmes trouvés jusqu'ici, par catégorie : (problèmes, critiques).
    pub by_category: HashMap<Category, (usize, usize)>,
    /// Problèmes trouvés jusqu'ici, par gravité : critiques, attention, info.
    pub by_severity: [usize; 3],
    /// Dernier fichier dont l'analyse est terminée.
    pub last_file: Option<String>,
}

/// Fichiers avec relevés gardés pour le fil d'annonces.
const MAX_FINDINGS: usize = 50;

/// Un fichier dont l'analyse a relevé des problèmes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub path: String,
    /// Moment depuis le début de l'analyse des fichiers.
    pub at: Duration,
    pub count: usize,
    pub critical: usize,
    /// Titre de la règle du relevé le plus grave.
    pub top: String,
    pub severity: Severity,
}

impl Progress {
    /// Enregistre la fin de l'analyse d'un fichier et ses relevés.
    fn record(&mut self, path: &str, issues: &[EngineIssue], at: Duration) {
        self.done += 1;
        self.last_file = Some(path.to_owned());
        let Some(worst) = issues
            .iter()
            .min_by_key(|issue| severity_of(&issue.severity))
        else {
            return;
        };
        self.flagged += 1;
        let mut critical = 0;
        for issue in issues {
            self.by_severity[severity_of(&issue.severity) as usize] += 1;
            let entry = self
                .by_category
                .entry(category_of(&issue.category))
                .or_default();
            entry.0 += 1;
            if severity_of(&issue.severity) == Severity::Critical {
                entry.1 += 1;
                critical += 1;
            }
        }
        self.findings.push(Finding {
            path: path.to_owned(),
            at,
            count: issues.len(),
            critical,
            top: rule_title(&worst.rule),
            severity: severity_of(&worst.severity),
        });
        if self.findings.len() > MAX_FINDINGS {
            self.findings.remove(0);
        }
    }
}

pub type SharedPhase = Arc<Mutex<Progress>>;

/// Ce qu'il faut pour analyser un projet.
pub struct Request<'a> {
    pub path: &'a Path,
    pub remote: Option<&'a str>,
    pub previous_score: Option<u8>,
    /// Tests dynamiques demandés pour cet audit (cible autorisée et
    /// confirmée par l'utilisateur).
    pub dast: Option<DastRun>,
}

/// Campagne DAST validée : cible autorisée par `dast::authorize` (machine
/// locale ou `dast_allowed_targets`) et confirmée par la saisie de son hôte.
#[derive(Clone, Debug)]
pub struct DastRun {
    pub target: vigie_engine::plugins::dast::Target,
    pub tools: Vec<String>,
}

/// Lance les outils DAST et ajoute leurs contrôles et constats à la réponse
/// (comme `vigie scan --dast-target`) : ils entrent dans le rapport d'audit.
fn run_dast(dast: &DastRun, response: &mut vigie_engine::types::AnalyzeResponse) {
    let (cfg, error) = vigie_engine::plugins::PluginsConfig::load_user();
    if let Some(error) = error {
        log::error!("[dast] plugins.toml : {error}");
    }
    let outcome = vigie_engine::plugins::dast::run(&dast.tools, &dast.target, &cfg);
    response.checks.extend(outcome.checks);
    for (url, issue) in outcome.issues {
        match response.files.iter_mut().find(|f| f.path == url) {
            Some(file) => file.issues.push(issue),
            None => response.files.push(vigie_engine::types::FileResult {
                path: url,
                issues: vec![issue],
            }),
        }
    }
}

/// Résultat d'une analyse : le rapport et les dépendances déclarées (pour les CVE).
pub struct Analysis {
    pub report: AnalysisReport,
    pub dependencies: Vec<cve::Dependency>,
    /// Rapport d'audit de sécurité (phases, notes séparées, cartographie,
    /// checklist ASVS L2) : onglet « Sécurité » et exports HTML/SARIF.
    pub audit: vigie_engine::report::Report,
}

/// Lance toute l'analyse. Bloquant : à appeler hors du fil d'interface.
pub fn analyze_project(request: Request<'_>, phase: &SharedPhase) -> Result<Analysis, String> {
    set_phase(phase, Phase::Preparing);
    workspace::prepare(request.path, request.remote)?;
    set_phase(phase, Phase::Rules);
    let mut rule_sources = rules::sources();
    // Règles écrites dans l'éditeur de l'app.
    merge_custom(&mut rule_sources, rules::custom_sources());
    if let Ok(mut progress) = phase.lock() {
        // `Some(0)` : catalogue intégré au moteur.
        progress.rules = Some(0);
    }

    set_phase(phase, Phase::Reading { read: 0, total: 0 });
    let started = Instant::now();
    let collected = collect::collect_files(request.path, max_files(), |read, total| {
        set_phase(phase, Phase::Reading { read, total });
    });
    let candidate_count = collected.candidates;
    let mut files = collected.files;
    let packages = detect_packages(request.path, &files);
    let mut config = Config {
        rule_sources,
        // En local, tout le projet est analysé, même au-delà du budget de temps du serveur.
        no_time_budget: true,
        ..Config::default()
    };
    settings::apply(request.path, &mut config, &mut files);
    // Règles désactivées sur l'écran « Règles » (après vigie.toml, qui remplace `rules`).
    config.rules.disable.extend(rules::disabled_by_user());
    if files.is_empty() {
        return Err("Aucun fichier de code reconnu dans ce dossier.".to_owned());
    }

    if let Ok(mut progress) = phase.lock() {
        progress.files = files.iter().map(|file| file.path.clone()).collect();
        progress.phase = Phase::Analyzing { files: files.len() };
    }
    let mut engine_request = AnalyzeRequest {
        files,
        git: workspace::git_context(request.path),
        root: Some(request.path.to_path_buf()),
    };
    // Chaque fichier terminé alimente le fil d'annonces de l'interface.
    let files_started = Instant::now();
    let on_file = |path: &str, issues: &[EngineIssue]| {
        if let Ok(mut progress) = phase.lock() {
            progress.record(path, issues, files_started.elapsed());
        }
    };
    let mut response = runtime()?.block_on(vigie_engine::analyze_with_progress(
        &engine_request,
        &config,
        &on_file,
    ));
    if let Some(dast) = &request.dast {
        run_dast(dast, &mut response);
    }
    let duration = started.elapsed();
    let audit = security_audit(request.path, &engine_request, &response);
    // Les exclusions justifiées de `.vigieignore` valent aussi pour la note,
    // la liste des problèmes et les exports de l'app.
    audit.remove_suppressed(&mut response, Some(request.path));
    // Avant de libérer le code : un fichier vidé ne doit pas sortir du
    // dénominateur des notes (sinon la note de l'app diffère de la CLI).
    let counted = scoring::counted_files(&engine_request.files);
    release_unneeded_code(&mut engine_request.files, &response);

    set_phase(phase, Phase::Dependencies);
    let dependencies = cve::dependencies(request.path, &engine_request.files);
    set_phase(phase, Phase::Scoring);
    let report = build_report(
        &engine_request.files,
        &response,
        &scoring::ReportContext {
            previous_score: request.previous_score,
            duration,
            candidate_count,
            packages: &packages,
            counted: &counted,
        },
    );
    Ok(Analysis {
        report,
        dependencies,
        audit,
    })
}

/// Rapport d'audit du moteur, construit tant que le code des fichiers est
/// encore en mémoire (empreintes des constats, cartographie).
/// Libellé d'un projet dans les rapports : le nom de son dossier.
fn target_label(root: &Path) -> String {
    root.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| root.display().to_string())
}

fn security_audit(
    root: &Path,
    request: &AnalyzeRequest,
    response: &AnalyzeResponse,
) -> vigie_engine::report::Report {
    use vigie_engine::report::{IgnoreFile, Options, Report};
    use vigie_engine::util::date;

    let now = date::unix_now();
    let ignore = IgnoreFile::load(root, now);
    let contents: HashMap<&str, &str> = request
        .files
        .iter()
        .map(|f| (f.path.as_str(), f.code.as_str()))
        .collect();
    let source = |path: &str| -> Option<String> {
        contents
            .get(path)
            .map(|c| (*c).to_owned())
            .or_else(|| std::fs::read_to_string(root.join(path)).ok())
    };
    let mut report = Report::build(
        response,
        Options {
            root: Some(root),
            // Nom du dossier (du dépôt pour un clone), pas le chemin complet :
            // il sert de titre aux rapports HTML, Markdown et SARIF.
            target: target_label(root),
            generated_at: date::rfc3339(now),
            files_analyzed: vigie_engine::types::analyzed_files(&request.files),
            phases: None,
            ignore: Some(&ignore),
            baseline: None,
            source: &source,
        },
    );
    report.cartography = Some(vigie_engine::cartography::map(
        Some(root),
        &request.files,
        Some(&ignore),
    ));
    report.with_asvs(2)
}

/// Analyse terminée : le code n'est plus utile que pour les fichiers avec des
/// relevés (extraits) et les manifestes (dépendances). Le reste est libéré
/// avant le calcul du rapport, pour garder l'analyse légère en mémoire.
fn release_unneeded_code(files: &mut [FileInput], response: &AnalyzeResponse) {
    let concerned: HashSet<&str> = response
        .files
        .iter()
        .filter(|file| !file.issues.is_empty())
        .map(|file| file.path.as_str())
        .collect();
    for file in files.iter_mut() {
        if !concerned.contains(file.path.as_str())
            && !vigie_engine::dependencies::manifest::is_manifest(&file.path)
        {
            file.code = String::new();
        }
    }
}

/// Limite de fichiers choisie dans Réglages > Analyse (une valeur inconnue
/// revient à la limite par défaut).
pub fn max_files() -> usize {
    crate::store::text_setting(collect::MAX_FILES_SETTING)
        .and_then(|value| value.parse().ok())
        .filter(|limit| collect::FILE_LIMITS.contains(limit))
        .unwrap_or(collect::DEFAULT_MAX_FILES)
}

/// Ajoute les règles personnelles ; votre version d'une règle officielle la
/// remplace (même identifiant) au lieu de s'y ajouter.
fn merge_custom(sources: &mut Vec<String>, custom: Vec<String>) {
    let custom_ids: HashSet<String> = custom
        .iter()
        .filter_map(|source| vigie_engine::dsl::parse_meta(source).ok().map(|m| m.id))
        .collect();
    sources.retain(|source| {
        vigie_engine::dsl::parse_meta(source).map_or(true, |m| !custom_ids.contains(&m.id))
    });
    sources.extend(custom);
}

fn set_phase(phase: &SharedPhase, value: Phase) {
    if let Ok(mut progress) = phase.lock() {
        progress.phase = value;
    }
}

/// Le moteur est asynchrone et utilise `block_in_place` : il lui faut un runtime
/// Tokio multi-thread, créé une fois pour toutes.
/// Une création qui échoue renvoie une erreur (pas de panique) et pourra être
/// retentée à l'analyse suivante.
fn runtime() -> Result<&'static tokio::runtime::Runtime, String> {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    runtime_in(&RUNTIME, || {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("vigie-engine")
            .build()
    })
}

fn runtime_in(
    cell: &'static OnceLock<tokio::runtime::Runtime>,
    build: impl FnOnce() -> std::io::Result<tokio::runtime::Runtime>,
) -> Result<&'static tokio::runtime::Runtime, String> {
    if let Some(rt) = cell.get() {
        return Ok(rt);
    }
    let rt =
        build().map_err(|e| format!("démarrage du moteur impossible (runtime Tokio) : {e}"))?;
    Ok(cell.get_or_init(|| rt))
}

/// Extrait affichable d'un fichier.
fn source_file(path: &str, code: &str) -> SourceFile {
    SourceFile {
        path: path.to_owned().into(),
        lines: code
            .lines()
            .map(|line| SharedString::from(line.to_owned()))
            .collect(),
    }
}

/// Relit depuis le disque les fichiers cités par un rapport sauvegardé (le code
/// n'est pas stocké). Un fichier disparu ou trop gros n'a simplement pas d'extrait.
pub fn read_sources(root: &Path, issues: &[Issue]) -> Vec<SourceFile> {
    let files: HashSet<&str> = issues.iter().map(|issue| issue.file.as_ref()).collect();
    files
        .into_iter()
        .filter(|file| !file.starts_with('/') && !file.contains(".."))
        .filter_map(|file| {
            let full = root.join(file);
            let size = std::fs::metadata(&full).ok()?.len();
            if size > collect::MAX_FILE_BYTES {
                return None;
            }
            let code = std::fs::read_to_string(&full).ok()?;
            Some(source_file(file, &code))
        })
        .collect()
}

#[cfg(test)]
mod tests;
