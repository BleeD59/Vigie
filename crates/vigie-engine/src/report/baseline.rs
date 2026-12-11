//! Baseline : empreintes des constats acceptés à une date donnée. Avec
//! `--baseline`, seuls les constats **nouveaux** comptent pour le seuil
//! d'échec en CI ; les constats déjà connus restent affichés.

use std::collections::BTreeSet;
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::Finding;

pub const FORMAT: u32 = 1;

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Baseline {
    pub format: u32,
    pub generated_at: String,
    pub tool_version: String,
    pub fingerprints: BTreeSet<String>,
}

impl Baseline {
    pub fn from_findings<'a>(
        findings: impl IntoIterator<Item = &'a Finding>,
        generated_at: &str,
    ) -> Self {
        Self {
            format: FORMAT,
            generated_at: generated_at.to_owned(),
            tool_version: env!("CARGO_PKG_VERSION").to_owned(),
            fingerprints: findings
                .into_iter()
                .map(|f| f.fingerprint.clone())
                .collect(),
        }
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("baseline illisible ({}) : {e}", path.display()))?;
        let baseline: Self = serde_json::from_str(&text)
            .map_err(|e| format!("baseline invalide ({}) : {e}", path.display()))?;
        if baseline.format != FORMAT {
            return Err(format!(
                "format de baseline {} non pris en charge (attendu {FORMAT})",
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
