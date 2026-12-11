//! Mise à jour de Vigie : bases de connaissances signées, bundles air-gap,
//! application. Seul crate de Vigie autorisé à utiliser le réseau, et
//! uniquement sur action explicite de l'utilisateur (`vigie update`,
//! `vigie self-update`, bouton de l'app).

pub mod bundle;
pub mod github;
pub mod integrity;
pub mod release;
pub mod store;

use std::path::Path;

use vigie_engine::kb::{MANIFEST, MANIFEST_SIG, Manifest};

use crate::github::{BASES_TAG_PREFIX, Client};
use crate::store::Store;

/// Résultat d'une mise à jour des bases.
#[derive(Debug)]
pub enum UpdateOutcome {
    /// La version publiée est déjà active.
    UpToDate(String),
    /// Nouvelle version installée et activée.
    Installed(Manifest),
}

/// Télécharge la dernière release de bases, la vérifie (signature minisign
/// avec la clé de Vigie, SHA-256) et l'active. Aucun fichier n'est conservé
/// si une vérification échoue.
pub fn update_bases(store: &Store, client: &Client) -> Result<UpdateOutcome, String> {
    let release = client.latest_release(BASES_TAG_PREFIX)?;
    let asset = |name: &str| {
        release
            .assets
            .iter()
            .find(|a| a.name == name)
            .ok_or_else(|| format!("{name} absent de la release {}", release.tag_name))
    };
    let staging = store
        .root()
        .join(format!(".download-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&staging);
    std::fs::create_dir_all(&staging).map_err(|e| e.to_string())?;
    let result = (|| {
        client.download(asset(MANIFEST)?, &staging.join(MANIFEST))?;
        client.download(asset(MANIFEST_SIG)?, &staging.join(MANIFEST_SIG))?;
        // Signature vérifiée AVANT de télécharger les fichiers volumineux.
        let manifest = integrity::verified_manifest(&staging, store.public_key())?;
        if store.current().as_deref() == Some(manifest.version.as_str())
            && store.verify_installed(&manifest.version).is_ok()
        {
            return Ok(UpdateOutcome::UpToDate(manifest.version));
        }
        for entry in manifest.bases.iter().flat_map(|b| &b.files) {
            let name = entry.asset.as_deref().unwrap_or(&entry.path);
            client.download(asset(name)?, &staging.join(name))?;
        }
        store
            .install_from_dir(&staging)
            .map(UpdateOutcome::Installed)
    })();
    let _ = std::fs::remove_dir_all(&staging);
    result
}

/// Installe des bases depuis un dossier local (miroir interne, CI).
pub fn install_from_dir(store: &Store, dir: &Path) -> Result<Manifest, String> {
    store.install_from_dir(dir)
}
