//! Baseline : empreintes des constats acceptés à une date donnée. Avec
//! `--baseline`, seuls les constats **nouveaux** comptent pour le seuil
//! d'échec en CI ; les constats déjà connus restent affichés.
//!
//! Format 2 : chaque empreinte garde sa phase, sa règle et son chemin, pour
//! ne déclarer « non retrouvé » qu'un constat réévalué à périmètre comparable
//! (phase sélectionnée, contrôles complets). Le format 1 reste lisible.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::{Finding, Phase};

pub const FORMAT: u32 = 2;

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Baseline {
    pub format: u32,
    pub generated_at: String,
    pub tool_version: String,
    pub fingerprints: BTreeSet<String>,
    /// Format 2 : contexte de chaque empreinte (absent d'une baseline v1).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub entries: BTreeMap<String, Entry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub phase: Phase,
    pub rule: String,
    pub path: String,
}

impl Baseline {
    pub fn from_findings<'a>(
        findings: impl IntoIterator<Item = &'a Finding>,
        generated_at: &str,
    ) -> Self {
        let entries: BTreeMap<String, Entry> = findings
            .into_iter()
            .map(|f| {
                let entry = Entry {
                    phase: f.phase,
                    rule: f.rule.clone(),
                    path: f.path.clone(),
                };
                (f.fingerprint.clone(), entry)
            })
            .collect();
        Self {
            format: FORMAT,
            generated_at: generated_at.to_owned(),
            tool_version: env!("CARGO_PKG_VERSION").to_owned(),
            fingerprints: entries.keys().cloned().collect(),
            entries,
        }
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("baseline illisible ({}) : {e}", path.display()))?;
        let baseline: Self = serde_json::from_str(&text)
            .map_err(|e| format!("baseline invalide ({}) : {e}", path.display()))?;
        if !(1..=FORMAT).contains(&baseline.format) {
            return Err(format!(
                "format de baseline {} non pris en charge (attendu 1 à {FORMAT})",
                baseline.format
            ));
        }
        Ok(baseline)
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        std::fs::write(path, text + "\n")
            .map_err(|e| format!("écriture impossible ({}) : {e}", path.display()))
    }

    pub fn contains(&self, fingerprint: &str) -> bool {
        self.fingerprints.contains(fingerprint)
    }
}
