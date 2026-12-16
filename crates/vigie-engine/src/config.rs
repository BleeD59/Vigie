use std::path::Path;

use serde::{Deserialize, Serialize};

/// Fichier de configuration d'un projet audité (racine du projet).
pub const CONFIG_FILE: &str = "vigie.toml";

/// Ancien fichier de configuration (JSON, projet d'origine), encore lu s'il n'y
/// a pas de `vigie.toml` (migration).
pub const LEGACY_CONFIG_FILE: &str = "herald.config.json";

/// Seuil de fraîcheur par défaut des bases de connaissances, en jours.
pub const DEFAULT_FRESHNESS_DAYS: u32 = 7;

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Config {
    pub ignore: Vec<String>,
    pub rules: RulesConfig,
    pub thresholds: Thresholds,
    pub bases: BasesConfig,
    pub secrets: SecretsConfig,
    /// Sources `.vigie` à exécuter (chargées depuis la base). Vide = catalogue
    /// compilé dans le binaire. Non sérialisé (injecté côté serveur).
    #[serde(skip)]
    pub rule_sources: Vec<String>,
    /// Pas de budget de temps : tous les fichiers sont analysés, quel que soit
    /// le temps (analyse locale de l'app bureau). Faux par défaut : le serveur
    /// garde son budget et rend un rapport partiel au-delà. Non sérialisé.
    #[serde(skip)]
    pub no_time_budget: bool,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct RulesConfig {
    pub disable: Vec<String>,
}

/// Bases de connaissances locales (OSV, index de paquets, référentiels).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct BasesConfig {
    /// Au-delà de ce nombre de jours, chaque rapport signale une base périmée.
    #[serde(alias = "freshnessDays")]
    pub freshness_days: u32,
}

impl Default for BasesConfig {
    fn default() -> Self {
        Self {
            freshness_days: DEFAULT_FRESHNESS_DAYS,
        }
    }
}

/// Recherche de secrets.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct SecretsConfig {
    /// Parcourir tout l'historique git (toutes les branches).
    pub history: bool,
    /// Budget de temps du parcours de l'historique, en secondes.
    pub history_budget_secs: u64,
}

impl Default for SecretsConfig {
    fn default() -> Self {
        Self {
            history: true,
            history_budget_secs: 120,
        }
    }
}

/// Seuils des règles de métriques. Clés `snake_case` dans `vigie.toml` ; les
/// clés `camelCase` de l'ancien fichier JSON restent acceptées.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct Thresholds {
    #[serde(alias = "maxFileLines")]
    pub max_file_lines: usize,
    #[serde(alias = "maxLineLength")]
    pub max_line_length: usize,
    // 0 = use the per-language default baked into each metric rule.
    #[serde(alias = "maxFunctionLines")]
    pub max_function_lines: usize,
    #[serde(alias = "maxParams")]
    pub max_params: usize,
    #[serde(alias = "maxComplexity")]
    pub max_complexity: usize,
    #[serde(alias = "maxNesting")]
    pub max_nesting: usize,
    #[serde(alias = "maxMethods")]
    pub max_methods: usize,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            max_file_lines: 500,
            // 0 = auto (seuil par langage, voir `long_line::default_max_line_length`).
            max_line_length: 0,
            max_function_lines: 0,
            max_params: 0,
            max_complexity: 0,
            max_nesting: 0,
            max_methods: 0,
        }
    }
}

/// Format d'un texte de configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Toml,
    /// Ancien fichier de configuration JSON.
    Json,
}

impl Config {
    /// Lit la configuration du projet `dir` : `vigie.toml`, sinon l'ancien
    /// fichier JSON, sinon les valeurs par défaut. Un fichier invalide
    /// donne la configuration par défaut et un avertissement sur stderr.
    pub fn load(dir: &Path) -> Self {
        match Self::try_load(dir) {
            Ok(config) => config,
            Err(e) => {
                log::warn!("{e} — configuration par défaut utilisée");
                Self::default()
            }
        }
    }

    /// Comme [`Config::load`], mais rend l'erreur de lecture au lieu de
    /// l'afficher (CLI : `--strict-config`, app de bureau).
    pub fn try_load(dir: &Path) -> Result<Self, String> {
        for (file, format) in [
            (CONFIG_FILE, Format::Toml),
            (LEGACY_CONFIG_FILE, Format::Json),
        ] {
            if let Ok(text) = std::fs::read_to_string(dir.join(file)) {
                return Self::parse(&text, format).map_err(|e| format!("{file} invalide ({e})"));
            }
        }
        Ok(Self::default())
    }

    /// Analyse un texte de configuration.
    pub fn parse(text: &str, format: Format) -> Result<Self, String> {
        match format {
            Format::Toml => toml::from_str(text).map_err(|e| e.to_string()),
            Format::Json => serde_json::from_str(text).map_err(|e| e.to_string()),
        }
    }

    /// Texte `vigie.toml` de cette configuration.
    pub fn to_toml(&self) -> Result<String, String> {
        toml::to_string_pretty(self).map_err(|e| e.to_string())
    }

    pub fn is_rule_enabled(&self, name: &str) -> bool {
        !self.rules.disable.iter().any(|d| d == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_vigie_toml_with_snake_case_keys() {
        let text = "ignore = [\"dist\"]\n[rules]\ndisable = \
            [\"todo-comment\"]\n[thresholds]\nmax_file_lines = 800\n[bases]\nfreshness_days = \
            3\n";
        let config = Config::parse(text, Format::Toml).unwrap();
        assert_eq!(config.ignore, ["dist"]);
        assert_eq!(config.rules.disable, ["todo-comment"]);
        assert_eq!(config.thresholds.max_file_lines, 800);
        assert_eq!(config.bases.freshness_days, 3);
    }

    #[test]
    fn still_reads_legacy_json() {
        let text = r#"{"ignore":["vendor"],"thresholds":{"maxParams":6}}"#;
        let config = Config::parse(text, Format::Json).unwrap();
        assert_eq!(config.ignore, ["vendor"]);
        assert_eq!(config.thresholds.max_params, 6);
        assert_eq!(config.bases.freshness_days, DEFAULT_FRESHNESS_DAYS);
    }

    #[test]
    fn toml_round_trip() {
        let mut config = Config::default();
        config.rules.disable.push("console-log".into());
        let again = Config::parse(&config.to_toml().unwrap(), Format::Toml).unwrap();
        assert_eq!(again.rules.disable, ["console-log"]);
    }

    #[test]
    fn load_prefers_vigie_toml_over_legacy_file() {
        let dir = std::env::temp_dir().join(format!("vigie-config-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(LEGACY_CONFIG_FILE), r#"{"ignore":["legacy"]}"#).unwrap();
        assert_eq!(Config::load(&dir).ignore, ["legacy"]);
        std::fs::write(dir.join(CONFIG_FILE), "ignore = [\"new\"]").unwrap();
        assert_eq!(Config::load(&dir).ignore, ["new"]);
        assert!(Config::try_load(&dir).is_ok());
        std::fs::write(dir.join(CONFIG_FILE), "ignore = ").unwrap();
        assert!(Config::try_load(&dir).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }
}
