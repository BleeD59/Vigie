//! Intégrité : SHA-256 des fichiers et signature minisign du manifeste.

use std::io::Read;
use std::path::Path;

use sha2::{Digest, Sha256};
use vigie_engine::kb::{MANIFEST, MANIFEST_SIG, Manifest};

/// Clé publique minisign de Vigie (fichier `keys/vigie.pub`), compilée dans
/// le binaire : aucune mise à jour non signée par cette clé n'est acceptée.
pub const VIGIE_PUBLIC_KEY: &str = include_str!("../../../keys/vigie.pub");

/// Clé publique (base64) d'un fichier `.pub` minisign (2ᵉ ligne).
pub fn public_key_base64(pub_file: &str) -> Result<&str, String> {
    pub_file
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with("untrusted comment:"))
        .ok_or_else(|| "clé publique minisign vide".to_owned())
}

/// SHA-256 (hexadécimal) d'un fichier, lu par blocs.
pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file =
        std::fs::File::open(path).map_err(|e| format!("{} illisible : {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("{} illisible : {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex(&hasher.finalize()))
}

pub fn sha256_bytes(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Vérifie la signature minisign de `data` avec la clé `public_key_b64`.
pub fn verify_signature(data: &[u8], signature: &str, public_key_b64: &str) -> Result<(), String> {
    let pk = minisign_verify::PublicKey::from_base64(public_key_b64)
        .map_err(|e| format!("clé publique invalide : {e}"))?;
    let sig = minisign_verify::Signature::decode(signature)
        .map_err(|e| format!("signature illisible : {e}"))?;
    pk.verify(data, &sig, false)
        .map_err(|e| format!("signature invalide : {e}"))
}

/// Lit et vérifie le manifeste signé du dossier `dir` : la signature doit être
/// valide pour `public_key_b64`, sinon rien n'est accepté.
pub fn verified_manifest(dir: &Path, public_key_b64: &str) -> Result<Manifest, String> {
    let data =
        std::fs::read(dir.join(MANIFEST)).map_err(|e| format!("{MANIFEST} introuvable : {e}"))?;
    let signature = std::fs::read_to_string(dir.join(MANIFEST_SIG))
        .map_err(|_| format!("{MANIFEST_SIG} introuvable : mise à jour non signée refusée"))?;
    verify_signature(&data, &signature, public_key_b64)?;
    let manifest: Manifest =
        serde_json::from_slice(&data).map_err(|e| format!("{MANIFEST} invalide : {e}"))?;
    for entry in manifest.bases.iter().flat_map(|b| &b.files) {
        check_relative(&entry.path)?;
        if let Some(asset) = &entry.asset {
            check_relative(asset)?;
        }
        if entry.sha256.len() != 64 {
            return Err(format!("SHA-256 manquant pour {}", entry.path));
        }
    }
    if !vigie_engine::kb::is_version_id(&manifest.version) {
        return Err(format!(
            "identifiant de version invalide : {}",
            manifest.version
        ));
    }
    Ok(manifest)
}

/// Nom de fichier simple : ni chemin absolu, ni `..`, ni séparateur.
pub fn check_relative(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && !name.contains(['/', '\\'])
        && name != "."
        && name != ".."
        && !name.starts_with('.');
    if ok {
        Ok(())
    } else {
        Err(format!("nom de fichier refusé dans le manifeste : {name}"))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Paire de clés de test (jamais la clé de Vigie).
    pub struct TestKey {
        pub public_b64: String,
        secret: minisign::SecretKey,
    }

    impl TestKey {
        pub fn new() -> Self {
            let kp =
                minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519)
                    .unwrap();
            let pub_box = kp.pk.to_box().unwrap().to_string();
            let public_b64 = public_key_base64(&pub_box).unwrap().to_owned();
            Self {
                public_b64,
                secret: kp.sk,
            }
        }

        pub fn sign(&self, data: &[u8]) -> String {
            minisign::sign(None, &self.secret, std::io::Cursor::new(data), None, None)
                .unwrap()
                .to_string()
        }
    }

    #[test]
    fn embedded_key_is_the_vigie_key() {
        assert_eq!(
            public_key_base64(VIGIE_PUBLIC_KEY).unwrap(),
            "RWRJRRdAxmQxju8q8N8ZQfmpGX8+wfZ4epA4SZgNcXimbaFJtbOACS9h"
        );
    }

    #[test]
    fn signature_round_trip_and_tampering() {
        let key = TestKey::new();
        let sig = key.sign(b"manifest");
        verify_signature(b"manifest", &sig, &key.public_b64).unwrap();
        assert!(verify_signature(b"manifesT", &sig, &key.public_b64).is_err());
        let other = TestKey::new();
        assert!(verify_signature(b"manifest", &sig, &other.public_b64).is_err());
        // Une signature de test n'est jamais acceptée par la clé de Vigie.
        let vigie = public_key_base64(VIGIE_PUBLIC_KEY).unwrap();
        assert!(verify_signature(b"manifest", &sig, vigie).is_err());
    }

    #[test]
    fn sha256_known_value() {
        assert_eq!(
            sha256_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn manifest_names_cannot_escape_the_version_dir() {
        assert!(check_relative("osv.sqlite").is_ok());
        for bad in ["../x", "a/b", "/etc/passwd", "..", ".hidden", "a\\b", ""] {
            assert!(check_relative(bad).is_err(), "{bad}");
        }
    }
}
