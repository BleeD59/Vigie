use serde::{Deserialize, Serialize};

use tree_sitter::Tree;

use crate::{category::Category, language::Language};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Error,
}

#[derive(Debug, Clone, Serialize)]
pub struct Issue {
    pub rule: String,
    pub category: Category,
    pub severity: Severity,
    pub message: String,
    pub line: usize,
    pub column: usize,
}

#[derive(Debug, Deserialize)]
pub struct FileInput {
    pub path: String,
    pub code: String,
}

/// Nombre de fichiers réellement analysés (contenu non vide) : dénominateur
/// commun des notes de la CLI et de l'app. Un fichier parcouru mais non lu
/// (Markdown, image…) ne dilue pas la densité des constats, pas plus qu'un
/// fichier vide ou fait seulement d'espaces et de fins de ligne.
pub fn analyzed_files(files: &[FileInput]) -> usize {
    files.iter().filter(|f| counts_for_score(f)).count()
}

/// Le fichier compte dans le dénominateur des notes (contenu non blanc).
pub fn counts_for_score(file: &FileInput) -> bool {
    !file.code.trim().is_empty()
}

/// Note à 13 paliers (A+ à F) plutôt que 5 lettres brutes — un score qui
/// stagne à 92 restait invisible tant qu'il ne franchissait pas 90 puis 100 ;
/// les +/- rendent la progression lisible dans cet intervalle. `F` reste sans
/// subdivision : en dessous de 40, l'écart entre les repos ne mérite pas plus
/// de granularité que "à revoir en profondeur".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Grade {
    #[serde(rename = "A+")]
    APlus,
    A,
    #[serde(rename = "A-")]
    AMinus,
    #[serde(rename = "B+")]
    BPlus,
    B,
    #[serde(rename = "B-")]
    BMinus,
    #[serde(rename = "C+")]
    CPlus,
    C,
    #[serde(rename = "C-")]
    CMinus,
    #[serde(rename = "D+")]
    DPlus,
    D,
    #[serde(rename = "D-")]
    DMinus,
    F,
}

impl Grade {
    pub const fn label(self) -> &'static str {
        match self {
            Self::APlus => "A+",
            Self::A => "A",
            Self::AMinus => "A-",
            Self::BPlus => "B+",
            Self::B => "B",
            Self::BMinus => "B-",
            Self::CPlus => "C+",
            Self::C => "C",
            Self::CMinus => "C-",
            Self::DPlus => "D+",
            Self::D => "D",
            Self::DMinus => "D-",
            Self::F => "F",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Score {
    pub value: u32,
    pub grade: Grade,
    pub errors: usize,
    pub warnings: usize,
    pub infos: usize,
}

#[derive(Debug, Default, Deserialize)]
pub struct AnalyzeRequest {
    pub files: Vec<FileInput>,
    /// Optional git context — enables `branch:`/`commit:` rules.
    #[serde(default)]
    pub git: Option<GitContext>,
    /// Racine du projet sur le disque : permet de lire les lockfiles et les
    /// fichiers que `files` ne contient pas (analyse de dépendances).
    #[serde(default)]
    pub root: Option<std::path::PathBuf>,
}

/// État d'un contrôle de l'analyse. Un contrôle qui n'a pas pu s'exécuter
/// n'est jamais passé sous silence : il apparaît dans la section « Contrôles
/// non effectués » du rapport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    /// Effectué normalement.
    Done,
    /// Effectué partiellement ou avec une base périmée.
    Degraded,
    /// Non effectué.
    Skipped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckReport {
    /// Identifiant stable (`sca-osv`, `sca-lockfiles`, `time-budget`…).
    pub id: String,
    /// Libellé lisible du contrôle.
    pub label: String,
    pub status: CheckStatus,
    /// Raison, date de la base, action à mener.
    pub detail: String,
    /// Fichiers à l'origine d'un contrôle partiel (lockfile illisible…) :
    /// s'ils sont tous exclus par `.vigieignore`, le contrôle est complet
    /// sur le périmètre retenu.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
}

impl CheckReport {
    pub fn new(id: &str, label: &str, status: CheckStatus, detail: impl Into<String>) -> Self {
        Self {
            id: id.to_owned(),
            label: label.to_owned(),
            status,
            detail: detail.into(),
            paths: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_paths(mut self, paths: Vec<String>) -> Self {
        self.paths = paths;
        self
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct GitContext {
    #[serde(default)]
    pub branch: Option<String>,
    /// Sujets des derniers commits (les plus récents d'abord). Chacun est
    /// évalué contre les règles `commit:` ; les correspondances sont
    /// dédupliquées par règle (voir `analyze()`) pour qu'un dépôt à
    /// l'historique répétitif (ex. 20 commits "wip") ne pénalise pas plus
    /// qu'un dépôt avec un seul commit fautif.
    #[serde(default)]
    pub commits: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct FileResult {
    pub path: String,
    pub issues: Vec<Issue>,
}

#[derive(Debug, Serialize)]
pub struct AnalyzeResponse {
    pub files: Vec<FileResult>,
    pub total_issues: usize,
    pub score: Score,
    /// Contrôles exécutés, dégradés ou non effectués (ajout Vigie, absent du
    /// JSON historique).
    pub checks: Vec<CheckReport>,
}

impl AnalyzeResponse {
    /// Contrôles non effectués ou dégradés.
    pub fn incomplete_checks(&self) -> impl Iterator<Item = &CheckReport> {
        self.checks.iter().filter(|c| c.status != CheckStatus::Done)
    }
}

pub struct FnRule {
    pub name: &'static str,
    pub category: Category,
    pub check: fn(&str, Option<&Tree>, Language) -> Vec<Issue>,
}

pub trait Rule: Sync {
    fn name(&self) -> &'static str;
    fn category(&self) -> &Category;
    fn run(&self, code: &str, tree: Option<&Tree>, language: Language) -> Vec<Issue>;
}

impl Rule for FnRule {
    fn name(&self) -> &'static str {
        self.name
    }
    fn category(&self) -> &Category {
        &self.category
    }
    fn run(&self, code: &str, tree: Option<&Tree>, language: Language) -> Vec<Issue> {
        (self.check)(code, tree, language)
    }
}
