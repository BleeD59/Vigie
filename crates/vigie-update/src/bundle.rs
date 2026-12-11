//! Mode air-gap : `vigie bundle export` (machine connectée) produit une
//! archive unique de la version de bases active ; `vigie bundle import`
//! (machine isolée) la vérifie (signature de Vigie, SHA-256) avant de
//! l'installer. Le bundle ne contient que des fichiers signés.

use std::path::Path;

use vigie_engine::kb::{MANIFEST, MANIFEST_SIG};

use crate::integrity::{check_relative, verified_manifest};
use crate::store::Store;

/// Extension conseillée des bundles.
pub const EXTENSION: &str = "vigiebundle";

/// Exporte la version active (revérifiée) dans l'archive `out` (tar).
pub fn export(store: &Store, out: &Path) -> Result<String, String> {
    let id = store
        .current()
        .ok_or_else(|| "aucune base installée à exporter (exécutez `vigie update`)".to_owned())?;
    let manifest = store.verify_installed(&id)?;
    let dir = store.root().join(&id);
    let file = std::fs::File::create(out)
        .map_err(|e| format!("impossible de créer {} : {e}", out.display()))?;
    let mut tar = tar::Builder::new(file);
    let mut names = vec![MANIFEST.to_owned(), MANIFEST_SIG.to_owned()];
    names.extend(
        manifest
            .bases
            .iter()
            .flat_map(|b| &b.files)
            .map(|f| f.path.clone()),
    );
    for name in names {
        tar.append_path_with_name(dir.join(&name), &name)
            .map_err(|e| format!("ajout de {name} impossible : {e}"))?;
    }
    tar.finish().map_err(|e| e.to_string())?;
    Ok(id)
}

/// Importe un bundle : extraction dans un dossier temporaire (noms simples
/// uniquement), vérification complète, installation et activation.
pub fn import(store: &Store, bundle: &Path) -> Result<String, String> {
    let staging = store.root().join(format!(".bundle-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&staging);
    std::fs::create_dir_all(&staging).map_err(|e| e.to_string())?;
    let result = (|| {
        let file = std::fs::File::open(bundle)
            .map_err(|e| format!("{} illisible : {e}", bundle.display()))?;
        let mut archive = tar::Archive::new(file);
        for entry in archive.entries().map_err(|e| e.to_string())? {
            let mut entry = entry.map_err(|e| e.to_string())?;
            if !entry.header().entry_type().is_file() {
                return Err("bundle invalide : seule la présence de fichiers est admise".into());
            }
            let name = entry
                .path()
                .map_err(|e| e.to_string())?
                .to_string_lossy()
                .into_owned();
            check_relative(&name)?;
            let mut out = std::fs::File::create(staging.join(&name)).map_err(|e| e.to_string())?;
            std::io::copy(&mut entry, &mut out).map_err(|e| e.to_string())?;
        }
        verified_manifest(&staging, store.public_key())?;
        store.install_from_dir(&staging).map(|m| m.version)
    })();
    let _ = std::fs::remove_dir_all(&staging);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::integrity::tests::TestKey;
    use crate::store::tests::{signed_release, temp};

    #[test]
    fn export_then_import_on_an_isolated_machine() {
        let key = TestKey::new();
        let root = temp("bundle");
        let connected = Store::new(root.join("connected"), key.public_b64.clone());
        let release = root.join("release");
        signed_release(&release, "2026-12-11", 10, b"base osv", &key);
        connected.install_from_dir(&release).unwrap();

        let bundle = root.join(format!("bases.{EXTENSION}"));
        assert_eq!(export(&connected, &bundle).unwrap(), "2026-12-11");

        let isolated = Store::new(root.join("isolated"), key.public_b64.clone());
        assert_eq!(import(&isolated, &bundle).unwrap(), "2026-12-11");
        assert_eq!(isolated.current().as_deref(), Some("2026-12-11"));

        // Une machine qui fait confiance à une autre clé refuse le bundle.
        let stranger = Store::new(root.join("stranger"), TestKey::new().public_b64);
        assert!(import(&stranger, &bundle).is_err());
        assert!(stranger.current().is_none());
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn bundle_with_path_traversal_is_refused() {
        let key = TestKey::new();
        let root = temp("bundle-evil");
        let bundle = root.join("evil.vigiebundle");
        {
            let file = std::fs::File::create(&bundle).unwrap();
            let mut tar = tar::Builder::new(file);
            let data = b"x";
            let mut header = tar::Header::new_gnu();
            header.set_size(1);
            header.set_mode(0o644);
            header.set_cksum();
            tar.append_data(&mut header, "manifest.json", &data[..])
                .unwrap();
            // Nom piégé écrit directement dans l'en-tête.
            let mut header = tar::Header::new_old();
            header.as_old_mut().name[..9].copy_from_slice(b"../escape");
            header.set_size(1);
            header.set_mode(0o644);
            header.set_cksum();
            tar.append(&header, &data[..]).unwrap();
            tar.finish().unwrap();
        }
        let store = Store::new(root.join("bases"), key.public_b64.clone());
        assert!(import(&store, &bundle).is_err());
        assert!(!root.join("escape").exists());
        std::fs::remove_dir_all(&root).ok();
    }
}
