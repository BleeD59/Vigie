//! Versions de bases installées : installation vérifiée, bascule atomique,
//! retour arrière et nettoyage.
//!
//! Une installation n'est visible qu'une fois **entièrement** vérifiée
//! (signature du manifeste, SHA-256 de chaque fichier) : elle est préparée
//! dans un dossier temporaire, renommée, puis le pointeur `CURRENT` est
//! remplacé atomiquement. En cas d'échec, la version active est intacte.

use std::io::Write;
use std::path::{Path, PathBuf};

use vigie_engine::kb::{self, MANIFEST, MANIFEST_SIG, Manifest};

use crate::integrity::{sha256_file, verified_manifest};

/// Nombre de versions conservées (la version active comprise).
pub const KEEP_VERSIONS: usize = 3;

/// Dossier racine des bases (`<data>/bases`).
#[derive(Clone, Debug)]
pub struct Store {
    root: PathBuf,
    public_key_b64: String,
}

/// Version installée.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Installed {
    pub id: String,
    pub created: u64,
    pub active: bool,
}

impl Store {
    pub fn new(root: impl Into<PathBuf>, public_key_b64: impl Into<String>) -> Self {
        Self {
            root: root.into(),
            public_key_b64: public_key_b64.into(),
        }
    }

    /// Bases de l'utilisateur, vérifiées avec la clé de Vigie.
    pub fn user() -> Result<Self, String> {
        let root = vigie_engine::paths::bases_dir()
            .ok_or_else(|| "répertoire de données introuvable".to_owned())?;
        let key = crate::integrity::public_key_base64(crate::integrity::VIGIE_PUBLIC_KEY)?;
        Ok(Self::new(root, key))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn public_key(&self) -> &str {
        &self.public_key_b64
    }

    /// Identifiant de la version active.
    pub fn current(&self) -> Option<String> {
        let text = std::fs::read_to_string(self.root.join(kb::CURRENT)).ok()?;
        let id = text.trim();
        kb::is_version_id(id).then(|| id.to_owned())
    }

    /// Versions installées, de la plus récente à la plus ancienne.
    pub fn versions(&self) -> Vec<Installed> {
        let current = self.current();
        let mut out: Vec<Installed> = std::fs::read_dir(&self.root)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| {
                let id = entry.file_name().to_str()?.to_owned();
                if !kb::is_version_id(&id) || id.starts_with('.') {
                    return None;
                }
                let text = std::fs::read_to_string(entry.path().join(MANIFEST)).ok()?;
                let manifest: Manifest = serde_json::from_str(&text).ok()?;
                Some(Installed {
                    active: current.as_deref() == Some(id.as_str()),
                    id,
                    created: manifest.created,
                })
            })
            .collect();
        out.sort_by(|a, b| b.created.cmp(&a.created).then(b.id.cmp(&a.id)));
        out
    }

    /// Vérifie puis installe la version contenue dans `source` (dossier avec
    /// `manifest.json`, sa signature et les fichiers ou leurs versions `.gz`),
    /// et l'active. Rend le manifeste installé.
    pub fn install_from_dir(&self, source: &Path) -> Result<Manifest, String> {
        let manifest = verified_manifest(source, &self.public_key_b64)?;
        std::fs::create_dir_all(&self.root)
            .map_err(|e| format!("impossible de créer {} : {e}", self.root.display()))?;
        let target = self.root.join(&manifest.version);
        let staging = self.root.join(format!(
            ".staging-{}-{}",
            manifest.version,
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&staging);
        let result = self.stage(source, &staging, &manifest);
        if let Err(e) = result {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(e);
        }
        if target.exists() {
            std::fs::remove_dir_all(&target)
                .map_err(|e| format!("impossible de remplacer {} : {e}", target.display()))?;
        }
        std::fs::rename(&staging, &target).map_err(|e| format!("installation impossible : {e}"))?;
        self.activate(&manifest.version)?;
        self.prune();
        Ok(manifest)
    }

    fn stage(&self, source: &Path, staging: &Path, manifest: &Manifest) -> Result<(), String> {
        std::fs::create_dir_all(staging).map_err(|e| e.to_string())?;
        for name in [MANIFEST, MANIFEST_SIG] {
            std::fs::copy(source.join(name), staging.join(name))
                .map_err(|e| format!("copie de {name} impossible : {e}"))?;
        }
        for entry in manifest.bases.iter().flat_map(|b| &b.files) {
            let plain = source.join(&entry.path);
            let installed = staging.join(&entry.path);
            if plain.is_file() {
                std::fs::copy(&plain, &installed)
                    .map_err(|e| format!("copie de {} impossible : {e}", entry.path))?;
            } else if let Some(asset) = &entry.asset {
                let packed = source.join(asset);
                let expected = entry
                    .asset_sha256
                    .as_deref()
                    .ok_or_else(|| format!("SHA-256 manquant pour {asset}"))?;
                let actual = sha256_file(&packed)?;
                if actual != expected {
                    return Err(format!(
                        "SHA-256 de {asset} incorrect (attendu {expected}, obtenu {actual}) : \
                            téléchargement corrompu ou altéré"
                    ));
                }
                gunzip(&packed, &installed)?;
            } else {
                return Err(format!("fichier {} absent de la mise à jour", entry.path));
            }
            let actual = sha256_file(&installed)?;
            if actual != entry.sha256 {
                return Err(format!(
                    "SHA-256 de {} incorrect (attendu {}, obtenu {actual}) : fichier altéré",
                    entry.path, entry.sha256
                ));
            }
        }
        Ok(())
    }

    /// Fait de `id` la version active (remplacement atomique du pointeur).
    pub fn activate(&self, id: &str) -> Result<(), String> {
        if !kb::is_version_id(id) || !self.root.join(id).join(MANIFEST).is_file() {
            return Err(format!("version {id} non installée"));
        }
        let tmp = self
            .root
            .join(format!(".{}.{}", kb::CURRENT, std::process::id()));
        let mut file = std::fs::File::create(&tmp).map_err(|e| e.to_string())?;
        writeln!(file, "{id}").map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        drop(file);
        std::fs::rename(&tmp, self.root.join(kb::CURRENT)).map_err(|e| e.to_string())
    }

    /// Revient à la version précédente (la plus récente avant l'active),
    /// après en avoir revérifié l'intégrité.
    pub fn rollback(&self) -> Result<String, String> {
        let versions = self.versions();
        let active = versions.iter().position(|v| v.active);
        let previous = match active {
            Some(i) => versions.get(i + 1),
            None => versions.first(),
        }
        .ok_or_else(|| "aucune version précédente installée".to_owned())?;
        self.verify_installed(&previous.id)?;
        self.activate(&previous.id)?;
        Ok(previous.id.clone())
    }

    /// Revérifie signature et SHA-256 d'une version installée.
    pub fn verify_installed(&self, id: &str) -> Result<Manifest, String> {
        let dir = self.root.join(id);
        let manifest = verified_manifest(&dir, &self.public_key_b64)?;
        for entry in manifest.bases.iter().flat_map(|b| &b.files) {
            let actual = sha256_file(&dir.join(&entry.path))?;
            if actual != entry.sha256 {
                return Err(format!("{} altéré dans la version {id}", entry.path));
            }
        }
        Ok(manifest)
    }

    /// Supprime les versions au-delà de [`KEEP_VERSIONS`] (jamais l'active).
    pub fn prune(&self) {
        for old in self.versions().into_iter().skip(KEEP_VERSIONS) {
            if !old.active {
                let _ = std::fs::remove_dir_all(self.root.join(&old.id));
            }
        }
    }
}

fn gunzip(from: &Path, to: &Path) -> Result<(), String> {
    let input = std::fs::File::open(from).map_err(|e| e.to_string())?;
    let mut decoder = flate2::read::GzDecoder::new(std::io::BufReader::new(input));
    let mut output = std::fs::File::create(to).map_err(|e| e.to_string())?;
    std::io::copy(&mut decoder, &mut output)
        .map_err(|e| format!("décompression de {} impossible : {e}", from.display()))?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::integrity::tests::TestKey;
    use crate::release;

    pub fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("vigie-up-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Prépare une release signée par `key` dans `dir` (version `id`).
    pub fn signed_release(dir: &Path, id: &str, created: u64, content: &[u8], key: &TestKey) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(kb::OSV_FILE), content).unwrap();
        let manifest = Manifest {
            format: 1,
            version: id.into(),
            created,
            bases: vec![kb::BaseEntry {
                name: kb::OSV_BASE.into(),
                date: created,
                source: "test".into(),
                ecosystems: vec!["npm".into()],
                files: vec![kb::FileEntry {
                    path: kb::OSV_FILE.into(),
                    ..Default::default()
                }],
            }],
        };
        std::fs::write(dir.join(MANIFEST), serde_json::to_vec(&manifest).unwrap()).unwrap();
        release::prepare(dir, true).unwrap();
        let data = std::fs::read(dir.join(MANIFEST)).unwrap();
        std::fs::write(dir.join(MANIFEST_SIG), key.sign(&data)).unwrap();
    }

    #[test]
    fn install_activate_rollback_and_prune() {
        let key = TestKey::new();
        let root = temp("store");
        let store = Store::new(root.join("bases"), key.public_b64.clone());
        for (i, id) in ["v1", "v2", "v3", "v4"].iter().enumerate() {
            let rel = root.join(format!("rel-{id}"));
            signed_release(&rel, id, 1_000 + i as u64, id.as_bytes(), &key);
            // Seul le .gz est livré : la décompression est vérifiée.
            std::fs::remove_file(rel.join(kb::OSV_FILE)).unwrap();
            store.install_from_dir(&rel).unwrap();
            assert_eq!(store.current().as_deref(), Some(*id));
        }
        // 3 versions gardées.
        let ids: Vec<String> = store.versions().into_iter().map(|v| v.id).collect();
        assert_eq!(ids, ["v4", "v3", "v2"]);
        assert_eq!(
            std::fs::read(store.root().join("v4").join(kb::OSV_FILE)).unwrap(),
            b"v4"
        );
        assert_eq!(store.rollback().unwrap(), "v3");
        assert_eq!(store.current().as_deref(), Some("v3"));
        // Le moteur suit le pointeur.
        assert_eq!(kb::active_dir(store.root()), Some(store.root().join("v3")));
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn unsigned_or_tampered_updates_are_refused_and_change_nothing() {
        let key = TestKey::new();
        let root = temp("refuse");
        let store = Store::new(root.join("bases"), key.public_b64.clone());
        let good = root.join("good");
        signed_release(&good, "v1", 1, b"ok", &key);
        store.install_from_dir(&good).unwrap();

        // Signature d'une autre clé.
        let other = TestKey::new();
        let foreign = root.join("foreign");
        signed_release(&foreign, "v2", 2, b"evil", &other);
        assert!(
            store
                .install_from_dir(&foreign)
                .unwrap_err()
                .contains("signature")
        );

        // Fichier modifié après signature.
        let tampered = root.join("tampered");
        signed_release(&tampered, "v3", 3, b"ok", &key);
        std::fs::write(tampered.join(kb::OSV_FILE), b"altered").unwrap();
        assert!(
            store
                .install_from_dir(&tampered)
                .unwrap_err()
                .contains("SHA-256")
        );

        // Signature absente.
        let unsigned = root.join("unsigned");
        signed_release(&unsigned, "v4", 4, b"ok", &key);
        std::fs::remove_file(unsigned.join(MANIFEST_SIG)).unwrap();
        assert!(
            store
                .install_from_dir(&unsigned)
                .unwrap_err()
                .contains("non signée")
        );

        assert_eq!(store.current().as_deref(), Some("v1"));
        assert_eq!(
            store.versions().len(),
            1,
            "aucun reste d'installation ratée"
        );
        std::fs::remove_dir_all(&root).ok();
    }
}
