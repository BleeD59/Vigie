//! Dossiers de l'app selon le système : ceux de `vigie_engine::paths`
//! (crate `directories`), partagés avec le CLI `vigie`.
//!
//! | Système | Données de l'app |
//! |---|---|
//! | Linux   | `$XDG_DATA_HOME/vigie` (défaut `~/.local/share/vigie`) |
//! | macOS   | `~/Library/Application Support/fr.Vigie.Vigie` |
//! | Windows | `%APPDATA%\Vigie\Vigie\data` |
//!
//! `VIGIE_HOME` remplace ces emplacements.

use std::path::PathBuf;

/// Dossier des données de l'app (base, dépôts clonés, session de développement).
pub fn data_dir() -> Option<PathBuf> {
    vigie_engine::paths::data_dir()
}

/// Dossier personnel de l'utilisateur (`~`, `C:\Users\<nom>`).
pub fn home_dir() -> Option<PathBuf> {
    directories::BaseDirs::new().map(|d| d.home_dir().to_path_buf())
}

#[cfg(test)]
mod tests {
    #[test]
    fn data_dir_is_shared_with_the_cli() {
        assert_eq!(super::data_dir(), vigie_engine::paths::data_dir());
    }
}
