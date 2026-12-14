//! Base OSV locale (SQLite) : construction depuis les exports officiels
//! `<ECOSYSTEM>/all.zip` et interrogation hors ligne.
//!
//! Schéma :
//! - `meta(key, value)` : `format`, `built_at` (Unix), `ecosystems` (JSON) ;
//! - `vulns(id, modified, json)` : fiche OSV complète ;
//! - `affected(ecosystem, name, vuln_id)` : index (écosystème, nom normalisé).
//!
//! L'évaluation « version affectée » suit le schéma OSV : liste `versions`
//! explicite, puis plages `SEMVER` / `ECOSYSTEM` (`introduced`, `fixed`,
//! `last_affected`). Les plages `GIT` (commits) sont ignorées.

use std::cmp::Ordering;
use std::io::Read;
use std::path::Path;

use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use super::version;

/// Version du schéma de la base.
pub const FORMAT: u32 = 1;

/// Fiche OSV (champs utiles à Vigie ; le JSON complet est conservé en base).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Vuln {
    pub id: String,
    #[serde(default)]
    pub modified: String,
    #[serde(default)]
    pub published: String,
    #[serde(default)]
    pub withdrawn: Option<String>,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub details: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub severity: Vec<VulnSeverity>,
    #[serde(default)]
    pub affected: Vec<Affected>,
    #[serde(default)]
    pub database_specific: Option<DatabaseSpecific>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct VulnSeverity {
    #[serde(rename = "type")]
    pub kind: String,
    pub score: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DatabaseSpecific {
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub cwe_ids: Vec<String>,
    /// Rapports `MAL-` (OpenSSF Malicious Packages) : qui a signalé le paquet.
    #[serde(
        default,
        rename = "malicious-packages-origins",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub origins: Vec<Origin>,
}

/// Origine d'un rapport de paquet malveillant (`ossf-package-analysis`,
/// `ghsa-malware`, `socket`…).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Origin {
    #[serde(default)]
    pub source: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Affected {
    #[serde(default)]
    pub package: Option<AffectedPackage>,
    #[serde(default)]
    pub ranges: Vec<Range>,
    #[serde(default)]
    pub versions: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AffectedPackage {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub ecosystem: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Range {
    #[serde(rename = "type", default)]
    pub kind: String,
    #[serde(default)]
    pub events: Vec<Event>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Event {
    #[serde(default)]
    pub introduced: Option<String>,
    #[serde(default)]
    pub fixed: Option<String>,
    #[serde(default)]
    pub last_affected: Option<String>,
}

impl Vuln {
    /// Identifiant affiché : le CVE s'il existe, sinon l'identifiant OSV.
    pub fn display_id(&self) -> &str {
        self.aliases
            .iter()
            .find(|alias| alias.starts_with("CVE-"))
            .unwrap_or(&self.id)
    }

    /// Paquet malveillant (base OSV `MAL-`).
    pub fn is_malicious(&self) -> bool {
        std::iter::once(&self.id)
            .chain(&self.aliases)
            .any(|id| id.starts_with("MAL-"))
    }

    /// Sources d'un rapport de paquet malveillant, sans doublon, dans l'ordre.
    pub fn malicious_sources(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for o in self.database_specific.iter().flat_map(|d| &d.origins) {
            let s = o.source.trim();
            if !s.is_empty() && !out.iter().any(|x| x == s) {
                out.push(s.to_string());
            }
        }
        out
    }

    /// Niveau publié (`database_specific.severity`) en majuscules.
    pub fn level(&self) -> Option<String> {
        self.database_specific
            .as_ref()
            .and_then(|d| d.severity.as_deref())
            .map(str::to_ascii_uppercase)
    }

    /// Score CVSS 3 calculé depuis le premier vecteur `CVSS_V3`.
    pub fn cvss3(&self) -> Option<f32> {
        self.severity
            .iter()
            .filter(|s| s.kind == "CVSS_V3")
            .find_map(|s| super::cvss::cvss3_base_score(&s.score))
    }

    /// CWE déclarés (`CWE-79` → 79).
    pub fn cwes(&self) -> Vec<u32> {
        self.database_specific
            .iter()
            .flat_map(|d| &d.cwe_ids)
            .filter_map(|id| id.strip_prefix("CWE-")?.parse().ok())
            .collect()
    }

    /// Vrai si `version` de `name` (écosystème `ecosystem`) est affectée.
    pub fn affects(&self, ecosystem: &str, name: &str, version: &str) -> bool {
        if self.withdrawn.is_some() {
            return false;
        }
        let key = normalized_name(ecosystem, name);
        self.affected
            .iter()
            .filter(|a| {
                a.package.as_ref().is_some_and(|p| {
                    p.ecosystem == ecosystem && normalized_name(ecosystem, &p.name) == key
                })
            })
            .any(|a| affected_entry(ecosystem, a, version))
    }

    /// Plus petite version corrigée au-dessus de `version`, s'il y en a une.
    pub fn fixed_above(&self, ecosystem: &str, name: &str, version: &str) -> Option<String> {
        let key = normalized_name(ecosystem, name);
        self.affected
            .iter()
            .filter(|a| {
                a.package.as_ref().is_some_and(|p| {
                    p.ecosystem == ecosystem && normalized_name(ecosystem, &p.name) == key
                })
            })
            .flat_map(|a| &a.ranges)
            .flat_map(|r| &r.events)
            .filter_map(|e| e.fixed.as_deref())
            .filter(|fix| version::compare(ecosystem, fix, version) == Some(Ordering::Greater))
            .min_by(|a, b| version::compare(ecosystem, a, b).unwrap_or(Ordering::Equal))
            .map(str::to_owned)
    }
}

fn affected_entry(ecosystem: &str, affected: &Affected, version: &str) -> bool {
    if affected
        .versions
        .iter()
        .any(|v| version::compare(ecosystem, v, version) == Some(Ordering::Equal))
    {
        return true;
    }
    affected
        .ranges
        .iter()
        .filter(|r| r.kind == "SEMVER" || r.kind == "ECOSYSTEM")
        .any(|r| in_range(ecosystem, r, version))
}

/// Évalue une plage OSV : événements triés par version, `introduced: "0"` en
/// tête ; la version est affectée si le dernier événement applicable est une
/// introduction.
fn in_range(ecosystem: &str, range: &Range, version: &str) -> bool {
    #[derive(Clone, Copy, PartialEq)]
    enum Kind {
        Introduced,
        Fixed,
        LastAffected,
    }
    let mut events: Vec<(Kind, &str)> = range
        .events
        .iter()
        .filter_map(|e| {
            if let Some(v) = e.introduced.as_deref() {
                Some((Kind::Introduced, v))
            } else if let Some(v) = e.fixed.as_deref() {
                Some((Kind::Fixed, v))
            } else {
                e.last_affected.as_deref().map(|v| (Kind::LastAffected, v))
            }
        })
        .collect();
    let order = |v: &str, w: &str| -> Ordering {
        match (v == "0", w == "0") {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            _ => version::compare(ecosystem, v, w).unwrap_or(Ordering::Equal),
        }
    };
    events.sort_by(|a, b| order(a.1, b.1));
    let mut affected = false;
    for (kind, at) in events {
        let cmp = if at == "0" {
            Ordering::Less
        } else {
            match version::compare(ecosystem, at, version) {
                Some(c) => c,
                None => continue,
            }
        };
        match kind {
            Kind::Introduced if cmp != Ordering::Greater => affected = true,
            Kind::Fixed if cmp != Ordering::Greater => affected = false,
            Kind::LastAffected if cmp == Ordering::Less => affected = false,
            _ => {}
        }
    }
    affected
}

/// Nom normalisé pour l'index : PEP 503 pour PyPI, minuscules et `_` → `-`
/// pour crates.io, minuscules pour npm et Packagist, tel quel pour Go.
pub fn normalized_name(ecosystem: &str, name: &str) -> String {
    match ecosystem {
        "PyPI" => super::lockfile::normalized("PyPI", name),
        "crates.io" => name.to_ascii_lowercase().replace('_', "-"),
        "npm" | "Packagist" => name.to_ascii_lowercase(),
        _ => name.to_owned(),
    }
}

/// Base OSV locale ouverte en lecture seule.
pub struct LocalDb {
    conn: Connection,
}

/// Métadonnées d'une base construite.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DbInfo {
    pub built_at: u64,
    pub ecosystems: Vec<String>,
    pub vulns: u64,
}

impl LocalDb {
    pub fn open(path: &Path) -> Result<Self, String> {
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| format!("base OSV illisible ({}) : {e}", path.display()))?;
        let format: Option<String> = conn
            .query_row("SELECT value FROM meta WHERE key = 'format'", [], |r| {
                r.get(0)
            })
            .map_err(|e| format!("base OSV invalide : {e}"))?;
        if format.as_deref() != Some(&FORMAT.to_string()) {
            return Err(format!(
                "format de base OSV {} non pris en charge (attendu {FORMAT})",
                format.unwrap_or_default()
            ));
        }
        Ok(Self { conn })
    }

    pub fn info(&self) -> DbInfo {
        let get = |key: &str| -> Option<String> {
            let value = self
                .conn
                .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
                .optional();
            crate::util::warn_err(value, "base OSV : métadonnée illisible").flatten()
        };
        DbInfo {
            built_at: get("built_at").and_then(|v| v.parse().ok()).unwrap_or(0),
            ecosystems: get("ecosystems")
                .map(|v| crate::util::json_or_warn(&v, "base OSV : écosystèmes"))
                .unwrap_or_default(),
            vulns: self
                .conn
                .query_row("SELECT COUNT(*) FROM vulns", [], |r| r.get::<_, i64>(0))
                .map_or(0, |n| u64::try_from(n).unwrap_or(0)),
        }
    }

    /// Vulnérabilités qui touchent `name@version`.
    pub fn lookup(&self, ecosystem: &str, name: &str, version: &str) -> Result<Vec<Vuln>, String> {
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT v.json FROM affected a JOIN vulns v ON v.id = a.vuln_id \
                 WHERE a.ecosystem = ?1 AND a.name = ?2",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![ecosystem, normalized_name(ecosystem, name)], |r| {
                r.get::<_, String>(0)
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for row in rows {
            let json = row.map_err(|e| e.to_string())?;
            let vuln: Vuln = serde_json::from_str(&json).map_err(|e| e.to_string())?;
            if vuln.affects(ecosystem, name, version) {
                out.push(vuln);
            }
        }
        Ok(out)
    }
}

/// Construction d'une base à partir des exports OSV.
pub struct Builder {
    conn: Connection,
    ecosystems: Vec<String>,
}

impl Builder {
    /// Crée (en écrasant) la base `path`.
    pub fn create(path: &Path) -> Result<Self, String> {
        if path.exists() {
            std::fs::remove_file(path).map_err(|e| e.to_string())?;
        }
        let conn = Connection::open(path).map_err(|e| e.to_string())?;
        conn.execute_batch(
            "PRAGMA journal_mode = OFF; PRAGMA synchronous = OFF;
             CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE vulns(id TEXT PRIMARY KEY, modified TEXT, json TEXT NOT NULL);
             CREATE TABLE affected(ecosystem TEXT NOT NULL, name TEXT NOT NULL, vuln_id TEXT NOT NULL);
             BEGIN;",
        )
        .map_err(|e| e.to_string())?;
        Ok(Self {
            conn,
            ecosystems: Vec::new(),
        })
    }

    /// Ajoute une fiche OSV (JSON).
    pub fn add_json(&mut self, json: &str) -> Result<(), String> {
        let vuln: Vuln = serde_json::from_str(json).map_err(|e| e.to_string())?;
        self.conn
            .execute(
                "INSERT OR REPLACE INTO vulns(id, modified, json) VALUES (?1, ?2, ?3)",
                params![vuln.id, vuln.modified, json],
            )
            .map_err(|e| e.to_string())?;
        let mut seen = std::collections::HashSet::new();
        for affected in &vuln.affected {
            let Some(p) = &affected.package else { continue };
            let key = (p.ecosystem.clone(), normalized_name(&p.ecosystem, &p.name));
            if seen.insert(key.clone()) {
                self.conn
                    .execute(
                        "INSERT INTO affected(ecosystem, name, vuln_id) VALUES (?1, ?2, ?3)",
                        params![key.0, key.1, vuln.id],
                    )
                    .map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }

    /// Ajoute toutes les fiches d'un export `all.zip` d'un écosystème.
    /// Rend le nombre de fiches lues.
    pub fn add_zip(&mut self, ecosystem: &str, zip_path: &Path) -> Result<usize, String> {
        let file = std::fs::File::open(zip_path).map_err(|e| e.to_string())?;
        let mut archive = zip::ZipArchive::new(file).map_err(|e| e.to_string())?;
        let mut count = 0;
        for i in 0..archive.len() {
            let mut entry = archive.by_index(i).map_err(|e| e.to_string())?;
            let name = entry.name().map_err(|e| e.to_string())?.into_owned();
            if !name.ends_with(".json") {
                continue;
            }
            let mut json = String::new();
            entry.read_to_string(&mut json).map_err(|e| e.to_string())?;
            self.add_json(&json).map_err(|e| format!("{name} : {e}"))?;
            count += 1;
        }
        if !self.ecosystems.iter().any(|e| e == ecosystem) {
            self.ecosystems.push(ecosystem.to_owned());
        }
        Ok(count)
    }

    /// Termine la base : index, métadonnées.
    pub fn finish(self, built_at: u64) -> Result<DbInfo, String> {
        let ecosystems = serde_json::to_string(&self.ecosystems).map_err(|e| e.to_string())?;
        self.conn
            .execute_batch("CREATE INDEX affected_pkg ON affected(ecosystem, name);")
            .map_err(|e| e.to_string())?;
        for (key, value) in [
            ("format", FORMAT.to_string()),
            ("built_at", built_at.to_string()),
            ("ecosystems", ecosystems),
        ] {
            self.conn
                .execute(
                    "INSERT INTO meta(key, value) VALUES (?1, ?2)",
                    params![key, value],
                )
                .map_err(|e| e.to_string())?;
        }
        self.conn
            .execute_batch("COMMIT; VACUUM;")
            .map_err(|e| e.to_string())?;
        let vulns = self
            .conn
            .query_row("SELECT COUNT(*) FROM vulns", [], |r| r.get::<_, i64>(0))
            .map_or(0, |n| u64::try_from(n).unwrap_or(0));
        Ok(DbInfo {
            built_at,
            ecosystems: self.ecosystems,
            vulns,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests;
