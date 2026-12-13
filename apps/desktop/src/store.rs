//! Stockage local (SQLite) : projets, historique des analyses et corrections
//! marquées, dépendances, alertes CVE (et leur état lu), cache des fiches OSV.
//!
//! Base : `vigie.db` dans le dossier de données de l'app (`paths::data_dir`, sur macOS
//! dossier de données de Vigie).
//! Rien n'en sort de la machine. Le code source n'y est pas copié : les extraits
//! affichés sont relus depuis le dossier du projet à l'ouverture.
//!
//! Toutes les fonctions sont tolérantes : si la base est inaccessible, l'app
//! fonctionne comme avant (en mémoire) et l'erreur est journalisée.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::engine::cve::{self, Dependency};
use crate::logging::OrLog;
use crate::model::{Advisory, AnalysisReport, CategoryScore, Issue, Project, Summary};

mod dependencies;
pub use dependencies::*;

mod alerts;
pub use alerts::*;

mod rules;
pub use rules::*;

mod settings;
pub use settings::*;

/// Dossier de l'app, partagé avec la session et les dépôts clonés.
const DB_FILE: &str = "vigie.db";
/// Analyses gardées par projet (les plus récentes).
const HISTORY_PER_PROJECT: i64 = 30;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS projects (
    path     TEXT PRIMARY KEY,
    name     TEXT NOT NULL,
    remote   TEXT,
    position INTEGER NOT NULL DEFAULT 0,
    added_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS analyses (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    project_path TEXT NOT NULL,
    analyzed_at  INTEGER NOT NULL,
    score        INTEGER NOT NULL,
    issue_count  INTEGER NOT NULL,
    report       TEXT NOT NULL,
    resolved     TEXT NOT NULL DEFAULT '[]',
    remote_id    INTEGER
);
CREATE INDEX IF NOT EXISTS analyses_by_project ON analyses (project_path, id);
CREATE TABLE IF NOT EXISTS dependencies (
    project_path TEXT NOT NULL,
    ecosystem    TEXT NOT NULL,
    name         TEXT NOT NULL,
    version      TEXT NOT NULL,
    PRIMARY KEY (project_path, ecosystem, name, version)
);
CREATE TABLE IF NOT EXISTS alerts (
    project_path      TEXT NOT NULL,
    osv_id            TEXT NOT NULL,
    package           TEXT NOT NULL,
    installed_version TEXT NOT NULL,
    data              TEXT NOT NULL,
    read              INTEGER NOT NULL DEFAULT 0,
    first_seen        INTEGER NOT NULL,
    PRIMARY KEY (project_path, osv_id, package, installed_version)
);
CREATE TABLE IF NOT EXISTS rule_overrides (
    id      TEXT PRIMARY KEY,
    enabled INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS custom_rules (
    id         TEXT PRIMARY KEY,
    source     TEXT NOT NULL,
    enabled    INTEGER NOT NULL DEFAULT 1,
    updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS project_settings (
    project_path TEXT PRIMARY KEY,
    config       TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS osv_cache (
    id         TEXT PRIMARY KEY,
    data       TEXT NOT NULL,
    fetched_at INTEGER NOT NULL
);
";

/// Rapport sérialisé : tout sauf le code source.
#[derive(Serialize, Deserialize)]
struct StoredReport {
    summary: Summary,
    categories: Vec<CategoryScore>,
    issues: Vec<Issue>,
    #[serde(default)]
    packages: Vec<crate::model::PackageScore>,
}

/// Une analyse de l'historique d'un projet (bandeau du héraut, courbes des cartes).
#[derive(Clone, Debug)]
pub struct HistoryEntry {
    /// Date de l'analyse (secondes Unix ; pas encore affichée).
    #[allow(dead_code)]
    pub analyzed_at: u64,
    pub score: u8,
    /// Problèmes de l'analyse (enregistrés ; plus affichés pour l'instant).
    #[allow(dead_code)]
    pub issue_count: u32,
    /// Notes par catégorie (seulement pour les analyses les plus récentes,
    /// voir `RECENT_CATEGORIES`).
    pub categories: Vec<CategoryScore>,
}

/// Analyses dont l'historique relit les notes par catégorie.
const RECENT_CATEGORIES: usize = 6;

/// Rapport enregistré réduit à ses notes par catégorie.
#[derive(Deserialize)]
struct StoredCategories {
    categories: Vec<CategoryScore>,
}

fn db() -> Option<MutexGuard<'static, Connection>> {
    static DB: OnceLock<Option<Mutex<Connection>>> = OnceLock::new();
    DB.get_or_init(|| match open() {
        Ok(conn) => Some(Mutex::new(conn)),
        Err(err) => {
            log::error!("[store] base locale indisponible : {err}");
            None
        }
    })
    .as_ref()
    .map(|db| db.lock().unwrap_or_else(|poisoned| poisoned.into_inner()))
}

fn open() -> Result<Connection, String> {
    let conn = if cfg!(test) {
        Connection::open_in_memory().map_err(|e| e.to_string())?
    } else {
        let dir = crate::paths::data_dir().ok_or("dossier de données introuvable")?;
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        Connection::open(dir.join(DB_FILE)).map_err(|e| e.to_string())?
    };
    conn.pragma_update(None, "journal_mode", "WAL")
        .map_err(|e| e.to_string())?;
    conn.pragma_update(None, "foreign_keys", "ON")
        .map_err(|e| e.to_string())?;
    conn.execute_batch(SCHEMA).map_err(|e| e.to_string())?;
    migrate(&conn);
    Ok(conn)
}

/// Colonnes ajoutées après la première version du schéma. Une colonne déjà
/// présente fait échouer `ALTER TABLE` : l'erreur est attendue et ignorée.
fn migrate(conn: &Connection) {
    const COLUMNS: &[&str] = &[
        // Dépendance déclarée par le projet (0 : transitive, lue dans un lockfile).
        "ALTER TABLE dependencies ADD COLUMN direct INTEGER NOT NULL DEFAULT 1",
        // Version exacte (lockfile ou version figée) ; 0 : borne basse d'une contrainte.
        "ALTER TABLE dependencies ADD COLUMN resolved INTEGER NOT NULL DEFAULT 0",
        // Fichier d'où vient la version.
        "ALTER TABLE dependencies ADD COLUMN source TEXT NOT NULL DEFAULT ''",
    ];
    for statement in COLUMNS {
        let _ = conn.execute(statement, []);
    }
}

fn log<T>(context: &str, result: rusqlite::Result<T>) -> Option<T> {
    result
        .map_err(|err| log::error!("[store] {context} : {err}"))
        .ok()
}

fn path_key(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

// ── Projets ────────────────────────────────────────────────────────────────

/// Projets sauvegardés, avec leur dernier rapport ; `None` au tout premier
/// lancement (aucune sauvegarde encore), pour proposer des dossiers.
pub fn load_projects() -> Option<Vec<Project>> {
    let conn = db()?;
    let initialized: Option<String> = log(
        "lecture meta",
        conn.query_row(
            "SELECT value FROM meta WHERE key = 'initialized'",
            [],
            |r| r.get(0),
        )
        .optional(),
    )
    .flatten();
    initialized.as_ref()?;

    let mut stmt = log(
        "lecture projets",
        conn.prepare("SELECT path, name, remote FROM projects ORDER BY position, added_at"),
    )?;
    let rows: Vec<(String, String, Option<String>)> = log(
        "lecture projets",
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .and_then(Iterator::collect),
    )?;
    drop(stmt);

    let projects = rows
        .into_iter()
        .map(|(path, name, remote)| {
            let path = PathBuf::from(path);
            let report = latest_report(&conn, &path);
            Project {
                name: name.into(),
                path,
                remote,
                report,
            }
        })
        .collect();
    Some(projects)
}

fn latest_report(conn: &Connection, path: &Path) -> Option<AnalysisReport> {
    let (json, resolved): (String, String) = log(
        "lecture rapport",
        conn.query_row(
            "SELECT report, resolved FROM analyses WHERE project_path = ?1 ORDER BY id DESC LIMIT 1",
            params![path_key(path)],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional(),
    )??;
    let stored: StoredReport = serde_json::from_str(&json)
        .map_err(|err| log::error!("[store] rapport illisible ({}) : {err}", path.display()))
        .ok()?;
    let mut stored = stored;
    // Titres et « À revoir » recalculés : un rapport ancien profite des textes
    // français et de la mesure de précision à jour.
    for issue in &mut stored.issues {
        issue.title = crate::model::rule_title(&issue.rule).into();
        issue.review = crate::engine::local_rules::needs_review(&issue.rule);
    }
    let mut summary = stored.summary;
    summary.analyzed_at = analyzed_label(summary.analyzed_at_unix).into();
    let sources = crate::engine::read_sources(path, &stored.issues);
    let packages = std::mem::take(&mut stored.packages);
    let mut report = AnalysisReport::new(summary, stored.categories, stored.issues, sources);
    report.packages = packages;
    let resolved: Vec<usize> =
        serde_json::from_str(&resolved).or_log("[store] constats résolus illisibles");
    report.set_resolved(resolved);
    Some(report)
}

/// « il y a 5 min », « il y a 2 j »…
pub fn analyzed_label(at: u64) -> String {
    if at == 0 {
        return "lors d'une session précédente".to_owned();
    }
    crate::time::relative_label(at, cve::unix_now())
}

/// Enregistre la liste des projets, dans l'ordre affiché.
pub fn save_projects(projects: &[Project]) {
    let Some(mut conn) = db() else { return };
    let now = cve::unix_now() as i64;
    let Some(tx) = log("transaction projets", conn.transaction()) else {
        return;
    };
    let keep: HashSet<String> = projects.iter().map(|p| path_key(&p.path)).collect();
    for (position, project) in projects.iter().enumerate() {
        log(
            "enregistrement projet",
            tx.execute(
                "INSERT INTO projects (path, name, remote, position, added_at) VALUES (?1, ?2, ?3, ?4, ?5) \
                 ON CONFLICT (path) DO UPDATE SET name = excluded.name, remote = \
                     excluded.remote, position = excluded.position",
                params![path_key(&project.path), project.name.as_ref(), project.remote, position as i64, now],
            ),
        );
    }
    // Projets retirés : on oublie aussi leurs analyses, dépendances et alertes.
    let existing: Vec<String> = tx
        .prepare("SELECT path FROM projects")
        .and_then(|mut stmt| stmt.query_map([], |r| r.get(0))?.collect())
        .or_log("[store] lecture des projets");
    for path in existing.into_iter().filter(|p| !keep.contains(p)) {
        // Requêtes fixes : aucun nom de table ou de colonne n'est assemblé.
        for sql in [
            "DELETE FROM projects WHERE path = ?1",
            "DELETE FROM analyses WHERE project_path = ?1",
            "DELETE FROM dependencies WHERE project_path = ?1",
            "DELETE FROM alerts WHERE project_path = ?1",
        ] {
            log("suppression projet", tx.execute(sql, params![path]));
        }
    }
    log(
        "meta",
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('initialized', '1')",
            [],
        ),
    );
    log("validation projets", tx.commit());
}

// ── Analyses ───────────────────────────────────────────────────────────────

/// Ajoute une analyse à l'historique du projet ; renvoie son identifiant local.
pub fn save_analysis(path: &Path, report: &AnalysisReport) -> Option<i64> {
    let conn = db()?;
    let stored = StoredReport {
        summary: report.summary.clone(),
        categories: report.categories.clone(),
        issues: report.issues.clone(),
        packages: report.packages.clone(),
    };
    let json = serde_json::to_string(&stored).ok()?;
    let resolved = serde_json::to_string(&report.resolved_indices()).ok()?;
    let key = path_key(path);
    log(
        "enregistrement analyse",
        conn.execute(
            "INSERT INTO analyses (project_path, analyzed_at, score, issue_count, report, resolved) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                key,
                report.summary.analyzed_at_unix as i64,
                i64::from(report.summary.score),
                report.issues.len() as i64,
                json,
                resolved
            ],
        ),
    )?;
    let id = conn.last_insert_rowid();
    log(
        "purge historique",
        conn.execute(
            "DELETE FROM analyses WHERE project_path = ?1 AND id NOT IN \
             (SELECT id FROM analyses WHERE project_path = ?1 ORDER BY id DESC LIMIT ?2)",
            params![key, HISTORY_PER_PROJECT],
        ),
    );
    Some(id)
}

/// Met à jour les corrections marquées de la dernière analyse du projet.
pub fn save_resolved(path: &Path, report: &AnalysisReport) {
    let Some(conn) = db() else { return };
    let Ok(resolved) = serde_json::to_string(&report.resolved_indices()) else {
        return;
    };
    log(
        "corrections",
        conn.execute(
            "UPDATE analyses SET resolved = ?2 WHERE id = \
             (SELECT id FROM analyses WHERE project_path = ?1 ORDER BY id DESC LIMIT 1)",
            params![path_key(path), resolved],
        ),
    );
}

/// Historique des notes du projet, du plus récent au plus ancien.
#[allow(dead_code)]
/// Analyses gardées d'un projet, la plus récente d'abord.
pub fn history(path: &Path) -> Vec<HistoryEntry> {
    let Some(conn) = db() else {
        return Vec::new();
    };
    conn.prepare(
        "SELECT analyzed_at, score, issue_count FROM analyses WHERE project_path = ?1 ORDER BY id DESC",
    )
    .and_then(|mut stmt| {
        stmt.query_map(params![path_key(path)], |r| {
            Ok(HistoryEntry {
                analyzed_at: r.get::<_, i64>(0)?.max(0) as u64,
                score: r.get::<_, i64>(1)?.clamp(0, 100) as u8,
                issue_count: r.get::<_, i64>(2)?.max(0) as u32,
                categories: Vec::new(),
            })
        })?
        .collect::<Result<Vec<_>, _>>()
    })
    .map(|mut entries| {
        // Notes par catégorie des dernières analyses (courbes de Général).
        let reports: Vec<String> = conn
            .prepare(
                "SELECT report FROM analyses WHERE project_path = ?1 ORDER BY id DESC LIMIT ?2",
            )
            .and_then(|mut stmt| {
                stmt.query_map(
                    params![path_key(path), RECENT_CATEGORIES as i64],
                    |r| r.get::<_, String>(0),
                )?
                .collect()
            })
            .or_log("[store] notes par catégorie");
        for (entry, report) in entries.iter_mut().zip(reports) {
            if let Ok(stored) = serde_json::from_str::<StoredCategories>(&report) {
                entry.categories = stored.categories;
            }
        }
        entries
    })
    .or_log("[store] historique des analyses")
}

// ── Dépendances ────────────────────────────────────────────────────────────

// ── Alertes ────────────────────────────────────────────────────────────────

// ── Règles ─────────────────────────────────────────────────────────────────

// ── Réglages d'un projet (onglet Paramètres) ──────────────────────────────

// ── Règles personnelles (éditeur .herald) ─────────────────────────────────

/// Règle écrite par l'utilisateur dans l'éditeur, gardée sur cette machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomRule {
    pub id: String,
    pub source: String,
    pub enabled: bool,
}

// ── Réglages et données locales ────────────────────────────────────────────

// ── Cache OSV ──────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests;
