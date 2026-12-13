//! Alertes CVE : enregistrement, lecture, état « lu ».

use super::*;

/// Remplace les alertes du projet par celles du dernier contrôle, en gardant
/// l'état « lue » des alertes déjà connues.
pub fn replace_alerts(path: &Path, advisories: &[Advisory]) {
    let Some(mut conn) = db() else { return };
    let Some(tx) = log("transaction alertes", conn.transaction()) else {
        return;
    };
    let key = path_key(path);
    let read: HashSet<(String, String, String)> = tx
        .prepare("SELECT osv_id, package, installed_version FROM alerts WHERE project_path = ?1 AND read = 1")
        .and_then(|mut stmt| {
            stmt.query_map(params![key], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect()
        })
        .or_log("[store] alertes lues");
    let first_seen: HashMap<(String, String, String), i64> = tx
        .prepare("SELECT osv_id, package, installed_version, first_seen FROM alerts WHERE project_path = ?1")
        .and_then(|mut stmt| {
            stmt.query_map(params![key], |r| {
                Ok(((r.get(0)?, r.get(1)?, r.get(2)?), r.get(3)?))
            })?
            .collect()
        })
        .or_log("[store] dates des alertes");
    log(
        "alertes",
        tx.execute("DELETE FROM alerts WHERE project_path = ?1", params![key]),
    );
    let now = cve::unix_now() as i64;
    for advisory in advisories {
        let id = (
            advisory.osv_id.to_string(),
            advisory.package.to_string(),
            advisory.installed_version.to_string(),
        );
        let mut advisory = advisory.clone();
        advisory.read = read.contains(&id);
        let Ok(data) = serde_json::to_string(&advisory) else {
            continue;
        };
        log(
            "alerte",
            tx.execute(
                "INSERT OR REPLACE INTO alerts (project_path, osv_id, package, \
                    installed_version, data, read, first_seen) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    key,
                    id.0,
                    id.1,
                    id.2,
                    data,
                    advisory.read,
                    first_seen.get(&id).copied().unwrap_or(now)
                ],
            ),
        );
    }
    log("validation alertes", tx.commit());
}

/// Toutes les alertes, les plus graves puis les plus récentes d'abord.
pub fn load_alerts() -> Vec<Advisory> {
    let Some(conn) = db() else {
        return Vec::new();
    };
    let rows: Vec<(String, bool)> = conn
        .prepare("SELECT data, read FROM alerts")
        .and_then(|mut stmt| {
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect()
        })
        .or_log("[store] lecture des alertes");
    let mut alerts: Vec<Advisory> = rows
        .into_iter()
        .filter_map(|(data, read)| {
            let mut advisory: Advisory = serde_json::from_str(&data).ok()?;
            advisory.read = read;
            Some(advisory)
        })
        .collect();
    alerts.sort_by(|a, b| {
        a.read
            .cmp(&b.read)
            .then(a.severity.cmp(&b.severity))
            .then(b.published_unix.cmp(&a.published_unix))
    });
    alerts
}

pub fn set_alert_read(advisory: &Advisory) {
    let Some(conn) = db() else { return };
    log(
        "alerte lue",
        conn.execute(
            "UPDATE alerts SET read = 1 WHERE project_path = ?1 AND osv_id = ?2 AND package = ?3 \
                AND installed_version = ?4",
            params![
                path_key(&advisory.project_path),
                advisory.osv_id.as_ref(),
                advisory.package.as_ref(),
                advisory.installed_version.as_ref()
            ],
        ),
    );
}

pub fn set_all_alerts_read() {
    let Some(conn) = db() else { return };
    log(
        "alertes lues",
        conn.execute("UPDATE alerts SET read = 1", []),
    );
}
