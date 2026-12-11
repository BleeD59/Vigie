//! Bases de connaissances locales (lecture seule pendant une analyse).
//!
//! Disposition (voir `docs/ARCHITECTURE.md` §4) :
//!
//! ```text
//! <data>/bases/current/manifest.json   version active
//! <data>/bases/current/osv.sqlite      base OSV
//! ```
//!
//! `manifest.json` décrit chaque base (nom, date, fichiers et SHA-256). Son
//! intégrité (signature minisign, SHA-256) est vérifiée à l'installation par
//! `vigie update` / `vigie bundle import` ; ici on ne fait que lire l'état et
//! la fraîcheur, pour que chaque rapport l'indique.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::util::date;

/// Nom du manifeste d'une version de bases.
pub const MANIFEST: &str = "manifest.json";
/// Nom du dossier de la version active.
pub const CURRENT: &str = "current";
/// Nom de la base OSV.
pub const OSV_BASE: &str = "osv";
/// Fichier SQLite de la base OSV.
pub const OSV_FILE: &str = "osv.sqlite";

/// Manifeste d'une version de bases.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Manifest {
    /// Version du format du manifeste.
    pub format: u32,
    /// Identifiant de la version (`2026-12-11T0300Z`).
    pub version: String,
    /// Date de création (secondes Unix).
    pub created: u64,
    pub bases: Vec<BaseEntry>,
}

/// Une base du manifeste.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BaseEntry {
    /// `osv`, `packages-npm`, `asvs`…
    pub name: String,
    /// Date des données (secondes Unix).
    pub date: u64,
    /// Origine des données (URL officielle).
    #[serde(default)]
    pub source: String,
    /// Écosystèmes couverts (OSV, index de paquets).
    #[serde(default)]
    pub ecosystems: Vec<String>,
    pub files: Vec<FileEntry>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FileEntry {
    pub path: String,
    pub sha256: String,
}

/// État d'une base pour l'analyse en cours.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BaseState {
    /// Base absente : le contrôle qui en dépend n'est pas effectué.
    Missing { reason: String },
    /// Base présente ; `stale` si plus vieille que le seuil de fraîcheur.
    Present {
        path: PathBuf,
        date: u64,
        stale: bool,
        ecosystems: Vec<String>,
    },
}

impl BaseState {
    /// Phrase pour le rapport : « base absente » / « base datée du … ».
    pub fn describe(&self, freshness_days: u32) -> String {
        match self {
            BaseState::Missing { reason } => format!("{reason} — exécutez `vigie update`"),
            BaseState::Present { date, stale, .. } => {
                let label = date::date_label(*date);
                if *stale {
                    format!(
                        "base datée du {label}, plus ancienne que {freshness_days} jours — exécutez `vigie update`"
                    )
                } else {
                    format!("base datée du {label}")
                }
            }
        }
    }
}

/// Bases installées.
#[derive(Clone, Debug)]
pub struct Bases {
    dir: PathBuf,
    manifest: Option<Manifest>,
    error: Option<String>,
}

impl Bases {
    /// Bases du répertoire de données (`VIGIE_HOME` ou dossier du système).
    pub fn installed() -> Self {
        match crate::paths::bases_dir() {
            Some(dir) => Self::open(&dir.join(CURRENT)),
            None => Self {
                dir: PathBuf::new(),
                manifest: None,
                error: Some("répertoire de données introuvable".to_owned()),
            },
        }
    }

    /// Bases d'une version donnée (dossier contenant `manifest.json`).
    pub fn open(dir: &Path) -> Self {
        let path = dir.join(MANIFEST);
        let (manifest, error) = match std::fs::read_to_string(&path) {
            Ok(text) => match serde_json::from_str::<Manifest>(&text) {
                Ok(m) => (Some(m), None),
                Err(e) => (None, Some(format!("manifeste des bases invalide ({e})"))),
            },
            Err(_) => (None, Some("aucune base installée".to_owned())),
        };
        Self {
            dir: dir.to_path_buf(),
            manifest,
            error,
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn manifest(&self) -> Option<&Manifest> {
        self.manifest.as_ref()
    }

    /// État de la base `name` (fichier principal `file`) au regard du seuil
    /// de fraîcheur `freshness_days`.
    pub fn state(&self, name: &str, file: &str, freshness_days: u32, now: u64) -> BaseState {
        let Some(manifest) = &self.manifest else {
            return BaseState::Missing {
                reason: format!(
                    "base {name} absente ({})",
                    self.error.as_deref().unwrap_or("aucune base installée")
                ),
            };
        };
        let Some(entry) = manifest.bases.iter().find(|b| b.name == name) else {
            return BaseState::Missing {
                reason: format!("base {name} absente du manifeste"),
            };
        };
        let path = self.dir.join(file);
        if !path.is_file() {
            return BaseState::Missing {
                reason: format!("fichier {file} de la base {name} introuvable"),
            };
        }
        let age_days = now.saturating_sub(entry.date) / 86_400;
        BaseState::Present {
            path,
            date: entry.date,
            stale: age_days > u64::from(freshness_days),
            ecosystems: entry.ecosystems.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_manifest(dir: &Path, date: u64) {
        std::fs::create_dir_all(dir).unwrap();
        let manifest = Manifest {
            format: 1,
            version: "test".into(),
            created: date,
            bases: vec![BaseEntry {
                name: OSV_BASE.into(),
                date,
                source: "test".into(),
                ecosystems: vec!["npm".into()],
                files: vec![FileEntry {
                    path: OSV_FILE.into(),
                    sha256: String::new(),
                }],
            }],
        };
        std::fs::write(
            dir.join(MANIFEST),
            serde_json::to_string(&manifest).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn missing_present_and_stale() {
        let dir = std::env::temp_dir().join(format!("vigie-kb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let now = 1_800_000_000;
        assert!(matches!(
            Bases::open(&dir).state(OSV_BASE, OSV_FILE, 7, now),
            BaseState::Missing { .. }
        ));
        write_manifest(&dir, now - 2 * 86_400);
        // Manifeste sans le fichier : absente.
        assert!(matches!(
            Bases::open(&dir).state(OSV_BASE, OSV_FILE, 7, now),
            BaseState::Missing { .. }
        ));
        std::fs::write(dir.join(OSV_FILE), b"").unwrap();
        let fresh = Bases::open(&dir).state(OSV_BASE, OSV_FILE, 7, now);
        assert!(matches!(fresh, BaseState::Present { stale: false, .. }));
        write_manifest(&dir, now - 30 * 86_400);
        let stale = Bases::open(&dir).state(OSV_BASE, OSV_FILE, 7, now);
        assert!(matches!(stale, BaseState::Present { stale: true, .. }));
        assert!(stale.describe(7).contains("plus ancienne que 7 jours"));
        std::fs::remove_dir_all(&dir).ok();
    }
}
