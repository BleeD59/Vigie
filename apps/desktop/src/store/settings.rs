//! Réglages de l'app et des projets, dossier de données.

use super::*;

/// Réglages d'un projet gardés dans l'app : JSON au format de
/// `vigie.toml`. `None` : aucun réglage (valeurs recommandées).
pub fn project_settings(project: &Path) -> Option<String> {
    let conn = db()?;
    conn.query_row(
        "SELECT config FROM project_settings WHERE project_path = ?1",
        params![path_key(project)],
        |r| r.get(0),
    )
    .optional()
    .ok()
    .flatten()
}

/// Enregistre les réglages d'un projet ; `None` les efface.
pub fn save_project_settings(project: &Path, config: Option<&str>) {
    let Some(conn) = db() else { return };
    let key = path_key(project);
    let result = match config {
        Some(config) => conn.execute(
            "INSERT OR REPLACE INTO project_settings (project_path, config) VALUES (?1, ?2)",
            params![key, config],
        ),
        None => conn.execute(
            "DELETE FROM project_settings WHERE project_path = ?1",
            params![key],
        ),
    };
    log("réglages du projet", result);
}

/// Réglage booléen local (`meta`), `default` s'il n'a jamais été changé.
pub fn setting(key: &str, default: bool) -> bool {
    let Some(conn) = db() else { return default };
    log(
        "réglage",
        conn.query_row(
            "SELECT value FROM meta WHERE key = ?1",
            params![format!("setting.{key}")],
            |r| r.get::<_, String>(0),
        )
        .optional(),
    )
    .flatten()
    .map_or(default, |value| value == "1")
}

pub fn set_setting(key: &str, value: bool) {
    let Some(conn) = db() else { return };
    log(
        "réglage",
        conn.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)",
            params![format!("setting.{key}"), if value { "1" } else { "0" }],
        ),
    );
}

/// Réglage texte local (`meta`), `None` s'il n'a jamais été changé.
pub fn text_setting(key: &str) -> Option<String> {
    let conn = db()?;
    log(
        "réglage",
        conn.query_row(
            "SELECT value FROM meta WHERE key = ?1",
            params![format!("setting.{key}")],
            |r| r.get::<_, String>(0),
        )
        .optional(),
    )
    .flatten()
}

pub fn set_text_setting(key: &str, value: &str) {
    let Some(conn) = db() else { return };
    log(
        "réglage",
        conn.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)",
            params![format!("setting.{key}"), value],
        ),
    );
}

/// Oublie un réglage texte (projet retiré, copie locale effacée).
pub fn remove_text_setting(key: &str) {
    let Some(conn) = db() else { return };
    log(
        "réglage",
        conn.execute(
            "DELETE FROM meta WHERE key = ?1",
            params![format!("setting.{key}")],
        ),
    );
}

/// Dossier des données de l'app (base, dépôts clonés, session de développement).
pub fn data_dir() -> Option<PathBuf> {
    crate::paths::data_dir()
}

/// Taille de la base locale, en octets.
pub fn database_size() -> u64 {
    let Some(dir) = data_dir() else { return 0 };
    ["vigie.db", "vigie.db-wal", "vigie.db-shm"]
        .iter()
        .filter_map(|name| std::fs::metadata(dir.join(name)).ok())
        .map(|meta| meta.len())
        .sum()
}

/// Efface toutes les données locales : projets, analyses, alertes, cache OSV et
/// choix de règles. Les dossiers des projets ne sont pas touchés.
pub fn clear_local_data() {
    let Some(conn) = db() else { return };
    log(
        "effacement",
        conn.execute_batch(
            "DELETE FROM projects; DELETE FROM analyses; DELETE FROM dependencies; \
             DELETE FROM alerts; DELETE FROM osv_cache; DELETE FROM rule_overrides; \
             VACUUM;",
        ),
    );
}
