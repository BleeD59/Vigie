//! Dépendances relevées par projet.

use super::*;

pub fn save_dependencies(path: &Path, deps: &[Dependency]) {
    let Some(mut conn) = db() else { return };
    let Some(tx) = log("transaction dépendances", conn.transaction()) else {
        return;
    };
    let key = path_key(path);
    log(
        "dépendances",
        tx.execute(
            "DELETE FROM dependencies WHERE project_path = ?1",
            params![key],
        ),
    );
    for dep in deps {
        log(
            "dépendance",
            tx.execute(
                "INSERT OR IGNORE INTO dependencies (project_path, ecosystem, name, version, direct, resolved, source) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    key,
                    dep.ecosystem,
                    dep.name,
                    dep.version,
                    dep.direct,
                    dep.resolved,
                    dep.source
                ],
            ),
        );
    }
    log("validation dépendances", tx.commit());
}

/// Dépendances connues de chaque projet (revérification des CVE au démarrage,
/// onglet « Dépendances »), dans l'ordre d'enregistrement.
pub fn all_dependencies() -> HashMap<PathBuf, Vec<Dependency>> {
    let Some(conn) = db() else {
        return HashMap::new();
    };
    let rows: Vec<(String, Dependency)> = conn
        .prepare(
            "SELECT project_path, ecosystem, name, version, direct, resolved, source \
             FROM dependencies ORDER BY rowid",
        )
        .and_then(|mut stmt| {
            stmt.query_map([], |r| {
                Ok((
                    r.get(0)?,
                    Dependency {
                        ecosystem: r.get(1)?,
                        name: r.get(2)?,
                        version: r.get(3)?,
                        direct: r.get(4)?,
                        resolved: r.get(5)?,
                        source: r.get(6)?,
                    },
                ))
            })?
            .collect()
        })
        .or_log("[store] lecture des dépendances");
    let mut out: HashMap<PathBuf, Vec<Dependency>> = HashMap::new();
    for (path, dep) in rows {
        out.entry(PathBuf::from(path)).or_default().push(dep);
    }
    out
}
