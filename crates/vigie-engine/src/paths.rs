//! Répertoires de Vigie selon les conventions de chaque système, via la crate
//! `directories` :
//!
//! | Système | Données (`data_dir`) |
//! |---|---|
//! | Linux   | `$XDG_DATA_HOME/vigie` (défaut `~/.local/share/vigie`) |
//! | macOS   | `~/Library/Application Support/fr.Vigie.Vigie` |
//! | Windows | `%APPDATA%\Vigie\Vigie\data` |
//!
//! `VIGIE_HOME` remplace ces emplacements (CI, image Docker, tests, air-gap).

use std::path::PathBuf;

use directories::ProjectDirs;

/// Variable d'environnement qui remplace le répertoire de données.
pub const HOME_ENV: &str = "VIGIE_HOME";

/// Identifiant d'application (bundle macOS, dossiers de données).
pub const QUALIFIER: &str = "fr";
pub const ORGANIZATION: &str = "Vigie";
pub const APPLICATION: &str = "Vigie";

fn project_dirs() -> Option<ProjectDirs> {
    ProjectDirs::from(QUALIFIER, ORGANIZATION, APPLICATION)
}

/// Répertoire de données de Vigie (bases, règles, état de l'app de bureau).
pub fn data_dir() -> Option<PathBuf> {
    if let Some(home) = std::env::var_os(HOME_ENV).filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(home));
    }
    project_dirs().map(|p| p.data_dir().to_path_buf())
}

/// Répertoire des bases de connaissances (OSV, index de paquets, référentiels).
pub fn bases_dir() -> Option<PathBuf> {
    data_dir().map(|d| d.join("bases"))
}

/// Répertoire de cache (téléchargements temporaires de `vigie update`).
pub fn cache_dir() -> Option<PathBuf> {
    if let Some(home) = std::env::var_os(HOME_ENV).filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(home).join("cache"));
    }
    project_dirs().map(|p| p.cache_dir().to_path_buf())
}

/// Répertoire de configuration **de l'utilisateur** (jamais celle du projet
/// audité) : plugins externes autorisés, chemins de leurs binaires.
pub fn config_dir() -> Option<PathBuf> {
    if let Some(home) = std::env::var_os(HOME_ENV).filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(home).join("config"));
    }
    project_dirs().map(|p| p.config_dir().to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_dir_is_named_after_vigie() {
        // Sans VIGIE_HOME, le chemin se termine par un composant propre à Vigie.
        if std::env::var_os(HOME_ENV).is_some() {
            return;
        }
        let dir = data_dir().expect("répertoire de données");
        let text = dir.to_string_lossy().to_lowercase();
        assert!(text.contains("vigie"), "{text}");
    }
}
