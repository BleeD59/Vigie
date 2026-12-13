//! Règles : surcharges (activée, désactivée) et règles personnelles.

use super::*;

/// Choix de l'utilisateur sur l'écran Règles : règle → activée ou non. Une
/// règle absente suit l'état par défaut du catalogue.
pub fn rule_overrides() -> HashMap<String, bool> {
    let Some(conn) = db() else {
        return HashMap::new();
    };
    conn.prepare("SELECT id, enabled FROM rule_overrides")
        .and_then(|mut stmt| {
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect()
        })
        .or_log("[store] règles désactivées")
}

/// Enregistre le choix pour une règle ; `None` revient à l'état par défaut.
pub fn set_rule_override(id: &str, enabled: Option<bool>) {
    let Some(conn) = db() else { return };
    let result = match enabled {
        Some(enabled) => conn.execute(
            "INSERT OR REPLACE INTO rule_overrides (id, enabled) VALUES (?1, ?2)",
            params![id, enabled],
        ),
        None => conn.execute("DELETE FROM rule_overrides WHERE id = ?1", params![id]),
    };
    log("règle", result);
}

/// Revient à l'état par défaut pour toutes les règles.
pub fn clear_rule_overrides() {
    let Some(conn) = db() else { return };
    log("règles", conn.execute("DELETE FROM rule_overrides", []));
}

/// Règles personnelles, par identifiant.
pub fn custom_rules() -> Vec<CustomRule> {
    let Some(conn) = db() else {
        return Vec::new();
    };
    conn.prepare("SELECT id, source, enabled FROM custom_rules ORDER BY id")
        .and_then(|mut stmt| {
            stmt.query_map([], |r| {
                Ok(CustomRule {
                    id: r.get(0)?,
                    source: r.get(1)?,
                    enabled: r.get(2)?,
                })
            })?
            .collect()
        })
        .or_log("[store] règles personnelles")
}

/// Enregistre une règle personnelle. `previous_id` : son identifiant avant
/// modification (renommée, l'ancienne ligne disparaît et l'état activé suit).
pub fn save_custom_rule(previous_id: Option<&str>, id: &str, source: &str) {
    let Some(mut conn) = db() else { return };
    let result = (|| {
        let tx = conn.transaction()?;
        let enabled: bool = previous_id
            .map(|previous| {
                tx.query_row(
                    "SELECT enabled FROM custom_rules WHERE id = ?1",
                    params![previous],
                    |r| r.get(0),
                )
                .optional()
            })
            .transpose()?
            .flatten()
            .unwrap_or(true);
        if let Some(previous) = previous_id.filter(|previous| *previous != id) {
            tx.execute("DELETE FROM custom_rules WHERE id = ?1", params![previous])?;
        }
        tx.execute(
            "INSERT OR REPLACE INTO custom_rules (id, source, enabled, updated_at) \
             VALUES (?1, ?2, ?3, ?4)",
            params![id, source, enabled, cve::unix_now() as i64],
        )?;
        tx.commit()
    })();
    log("règle personnelle", result);
}

pub fn set_custom_rule_enabled(id: &str, enabled: bool) {
    let Some(conn) = db() else { return };
    log(
        "règle personnelle",
        conn.execute(
            "UPDATE custom_rules SET enabled = ?2 WHERE id = ?1",
            params![id, enabled],
        ),
    );
}

pub fn delete_custom_rule(id: &str) {
    let Some(conn) = db() else { return };
    log(
        "règle personnelle",
        conn.execute("DELETE FROM custom_rules WHERE id = ?1", params![id]),
    );
}
