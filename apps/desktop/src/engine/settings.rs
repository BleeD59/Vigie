//! Réglages d'un projet (fichiers ignorés, règles désactivées, seuils).
//!
//! Deux sources, une seule à la fois :
//! - le fichier `vigie.toml` à la racine du projet (ou l'ancien
//!   `herald.config.json`), s'il existe : il fait foi, pour l'app comme pour
//!   la CI et l'équipe ;
//! - sinon, les réglages gardés dans l'app (base locale), sur cette machine
//!   seulement. Rien n'est écrit dans le projet.

use crate::logging::OrLog;
use std::path::Path;

use vigie_engine::config::{CONFIG_FILE, Config, LEGACY_CONFIG_FILE};
use vigie_engine::types::FileInput;

use crate::store;

/// D'où viennent les réglages du projet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// `vigie.toml` existe : son texte, valide ou non.
    File(String),
    /// Réglages gardés dans l'app (`None` : aucun, valeurs recommandées).
    Local(Option<String>),
}

impl Source {
    /// Texte JSON des réglages, s'il y en a.
    pub fn text(&self) -> Option<&str> {
        match self {
            Source::File(text) => Some(text),
            Source::Local(text) => text.as_deref(),
        }
    }
}

/// Lit la source des réglages du projet `dir`. L'éditeur de l'app travaille en
/// JSON : un `vigie.toml` est converti à la lecture (texte brut s'il est
/// invalide, pour que l'erreur s'affiche) et reconverti à l'écriture.
pub fn source(dir: &Path) -> Source {
    if let Ok(text) = std::fs::read_to_string(dir.join(CONFIG_FILE)) {
        return Source::File(toml_to_json(&text).unwrap_or(text));
    }
    match std::fs::read_to_string(dir.join(LEGACY_CONFIG_FILE)) {
        Ok(text) => Source::File(text),
        Err(_) => Source::Local(store::project_settings(dir)),
    }
}

/// Texte JSON (éditeur) équivalent à un texte TOML.
pub fn toml_to_json(text: &str) -> Option<String> {
    let value: toml::Value = toml::from_str(text).ok()?;
    serde_json::to_string_pretty(&value).ok()
}

/// Texte TOML (`vigie.toml`) équivalent au JSON de l'éditeur.
pub fn json_to_toml(text: &str) -> Result<String, String> {
    let value: serde_json::Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    toml::to_string_pretty(&value).map_err(|e| e.to_string())
}

/// Réglages du projet pour le moteur ; valeurs recommandées si le JSON est
/// absent ou invalide.
pub fn config(dir: &Path) -> Config {
    let source = source(dir);
    let Some(text) = source.text() else {
        return Config::default();
    };
    serde_json::from_str(text).or_log("[réglages] JSON invalide, réglages recommandés appliqués")
}

/// Applique le `vigie.toml` à la racine du projet, comme `apply_repo_config`
/// du backend : fusionne `ignore`, `rules.disable` et `thresholds`, puis retire les
/// fichiers ignorés. Le fichier de configuration n'est pas lui-même analysé (le
/// backend ne le garde pas non plus) : le nombre de fichiers, donc la note, reste le même.
pub fn apply(root: &Path, config: &mut Config, files: &mut Vec<FileInput>) {
    // vigie.toml s'il existe, sinon les réglages gardés dans l'app.
    let source = source(root);
    let Some(raw) = source.text() else {
        return;
    };
    let repo_cfg: Config = match serde_json::from_str(raw) {
        Ok(c) => c,
        Err(e) => {
            log::error!("vigie: {CONFIG_FILE} invalide ({e})");
            return;
        }
    };
    config.ignore = repo_cfg.ignore;
    config.rules = repo_cfg.rules;
    config.thresholds = repo_cfg.thresholds;
    if !config.ignore.is_empty() {
        let ignore = config.ignore.clone();
        files.retain(|f| !path_ignored(&f.path, &ignore));
    }
}

/// Vrai si `path` (relatif au projet, séparé par `/`) est exclu par un des
/// `patterns` :
/// - un nom de dossier ou de fichier (`dist`, `legacy`) : n'importe où ;
/// - un chemin (`src/legacy`, `src/legacy/`, `src/legacy/**`) : ce dossier et
///   tout son contenu ;
/// - un motif avec `*` : sur le nom seul s'il n'a pas de `/` (`*.min.js`),
///   sinon sur tout le chemin (`**/*.generated.ts`, `src/*/fixtures/**`).
pub fn path_ignored(path: &str, patterns: &[String]) -> bool {
    patterns
        .iter()
        .any(|pattern| matches_pattern(path, pattern))
}

fn matches_pattern(path: &str, pattern: &str) -> bool {
    let pattern = pattern.trim().trim_start_matches("./");
    let pattern = pattern
        .strip_suffix("/**")
        .unwrap_or(pattern)
        .trim_matches('/');
    if pattern.is_empty() {
        return false;
    }
    if !pattern.contains('*') {
        return path.split('/').any(|part| part == pattern)
            || path == pattern
            || path.starts_with(&format!("{pattern}/"));
    }
    if !pattern.contains('/') {
        let name = path.rsplit('/').next().unwrap_or(path);
        return glob(name.as_bytes(), pattern.as_bytes(), false);
    }
    // Un dossier qui correspond exclut tout son contenu.
    let parts: Vec<&str> = path.split('/').collect();
    (1..=parts.len()).any(|n| glob(parts[..n].join("/").as_bytes(), pattern.as_bytes(), true))
}

/// `*` : n'importe quels caractères sauf `/` ; `**` : n'importe quoi, `/`
/// compris (`**/` peut aussi ne rien valoir). `?` : un caractère.
fn glob(text: &[u8], pattern: &[u8], slash_aware: bool) -> bool {
    match pattern.first() {
        None => text.is_empty(),
        Some(b'*') if pattern.get(1) == Some(&b'*') => {
            let rest = &pattern[2..];
            let rest_after_slash = rest.strip_prefix(b"/").unwrap_or(rest);
            (0..=text.len()).any(|i| {
                glob(&text[i..], rest, slash_aware)
                    || (rest.len() != rest_after_slash.len()
                        && glob(&text[i..], rest_after_slash, slash_aware))
            })
        }
        Some(b'*') => (0..=text.len())
            .take_while(|&i| i == 0 || !(slash_aware && text[i - 1] == b'/'))
            .any(|i| glob(&text[i..], &pattern[1..], slash_aware)),
        Some(b'?') => {
            !text.is_empty() && text[0] != b'/' && glob(&text[1..], &pattern[1..], slash_aware)
        }
        Some(&c) => text.first() == Some(&c) && glob(&text[1..], &pattern[1..], slash_aware),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn repo_config_filters_ignored_paths() {
        let root = std::env::temp_dir().join(format!("vigie-config-test-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join(CONFIG_FILE), r#"{"ignore":["styles"]}"#).unwrap();
        let mut config = Config::default();
        let mut files = vec![
            FileInput {
                path: "app/styles/theme.css".into(),
                code: String::new(),
            },
            FileInput {
                path: "app/page.tsx".into(),
                code: String::new(),
            },
        ];
        apply(&root, &mut config, &mut files);
        fs::remove_dir_all(&root).ok();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, "app/page.tsx");
    }

    fn ignored(path: &str, pattern: &str) -> bool {
        path_ignored(path, &[pattern.to_owned()])
    }

    #[test]
    fn folder_names_match_anywhere() {
        assert!(ignored("dist/app.js", "dist"));
        assert!(ignored("packages/web/dist/app.js", "dist/"));
        assert!(!ignored("src/distance.js", "dist"));
    }

    #[test]
    fn paths_match_the_folder_and_its_content() {
        assert!(ignored("src/legacy/old.js", "src/legacy"));
        assert!(ignored("src/legacy/a/b.js", "src/legacy/**"));
        assert!(ignored("src/legacy/a/b.js", "./src/legacy/"));
        assert!(!ignored("lib/src/legacy.js", "src/legacy"));
    }

    #[test]
    fn wildcards_match_names_or_whole_paths() {
        assert!(ignored("public/vendor.min.js", "*.min.js"));
        assert!(!ignored("public/vendor.js", "*.min.js"));
        assert!(ignored("src/api/types.generated.ts", "**/*.generated.ts"));
        assert!(ignored("types.generated.ts", "**/*.generated.ts"));
        assert!(ignored("src/a/fixtures/x.json", "src/*/fixtures/**"));
        assert!(!ignored("src/a/b/fixtures/x.json", "src/*/fixtures/**"));
    }
}
