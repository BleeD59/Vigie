//! Préparation d'une version de bases pour publication (CI) : SHA-256,
//! compression `.gz`, signature minisign du manifeste.

use std::path::Path;

use vigie_engine::kb::{MANIFEST, MANIFEST_SIG, Manifest};

use crate::integrity::{check_relative, sha256_file};

/// Calcule les SHA-256 des fichiers du manifeste de `dir` et, avec `gzip`,
/// produit `<fichier>.gz` (publié) et son SHA-256. Réécrit le manifeste.
pub fn prepare(dir: &Path, gzip: bool) -> Result<Manifest, String> {
    let text = std::fs::read_to_string(dir.join(MANIFEST))
        .map_err(|e| format!("{MANIFEST} introuvable : {e}"))?;
    let mut manifest: Manifest =
        serde_json::from_str(&text).map_err(|e| format!("{MANIFEST} invalide : {e}"))?;
    for entry in manifest.bases.iter_mut().flat_map(|b| b.files.iter_mut()) {
        check_relative(&entry.path)?;
        let path = dir.join(&entry.path);
        entry.sha256 = sha256_file(&path)?;
        if gzip {
            let asset = format!("{}.gz", entry.path);
            gzip_file(&path, &dir.join(&asset))?;
            entry.asset_sha256 = Some(sha256_file(&dir.join(&asset))?);
            entry.asset = Some(asset);
        }
    }
    let text = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?;
    std::fs::write(dir.join(MANIFEST), text).map_err(|e| e.to_string())?;
    Ok(manifest)
}

/// Signe `manifest.json` de `dir` avec une clé secrète minisign (texte du
/// fichier `.key`) chiffrée par `password`.
pub fn sign(dir: &Path, secret_key: &str, password: Option<String>) -> Result<(), String> {
    let data = std::fs::read(dir.join(MANIFEST)).map_err(|e| e.to_string())?;
    let sk = minisign::SecretKeyBox::from_string(secret_key)
        .map_err(|e| format!("clé secrète illisible : {e}"))?
        .into_secret_key(password)
        .map_err(|e| format!("clé secrète inutilisable : {e}"))?;
    let manifest: Manifest = serde_json::from_slice(&data).map_err(|e| e.to_string())?;
    let trusted = format!("vigie bases {}", manifest.version);
    let signature = minisign::sign(None, &sk, std::io::Cursor::new(&data), Some(&trusted), None)
        .map_err(|e| format!("signature impossible : {e}"))?;
    std::fs::write(dir.join(MANIFEST_SIG), signature.to_string()).map_err(|e| e.to_string())
}

/// Signe un fichier quelconque (ex. `SHA256SUMS` d'une version publiée) :
/// écrit `<fichier>.minisig`, vérifiable avec `minisign -Vm <fichier> -p vigie.pub`.
pub fn sign_file(
    file: &Path,
    secret_key: &str,
    password: Option<String>,
    trusted_comment: &str,
) -> Result<std::path::PathBuf, String> {
    let data = std::fs::read(file).map_err(|e| format!("{} : {e}", file.display()))?;
    let sk = minisign::SecretKeyBox::from_string(secret_key)
        .map_err(|e| format!("clé secrète illisible : {e}"))?
        .into_secret_key(password)
        .map_err(|e| format!("clé secrète inutilisable : {e}"))?;
    let signature = minisign::sign(
        None,
        &sk,
        std::io::Cursor::new(&data),
        Some(trusted_comment),
        None,
    )
    .map_err(|e| format!("signature impossible : {e}"))?;
    let mut out = file.as_os_str().to_owned();
    out.push(".minisig");
    let out = std::path::PathBuf::from(out);
    std::fs::write(&out, signature.to_string()).map_err(|e| e.to_string())?;
    Ok(out)
}

fn gzip_file(from: &Path, to: &Path) -> Result<(), String> {
    let mut input = std::fs::File::open(from).map_err(|e| e.to_string())?;
    let output = std::fs::File::create(to).map_err(|e| e.to_string())?;
    let mut encoder = flate2::write::GzEncoder::new(output, flate2::Compression::best());
    std::io::copy(&mut input, &mut encoder).map_err(|e| e.to_string())?;
    encoder.finish().map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::integrity::verified_manifest;

    #[test]
    fn sign_any_file_then_verify() {
        let dir = crate::store::tests::temp("release-sign-file");
        let kp = minisign::KeyPair::generate_encrypted_keypair(
            minisign::KeyAlgorithm::Ed25519,
            Some("mdp".into()),
        )
        .unwrap();
        let sk_text = kp.sk.to_box(None).unwrap().to_string();
        let pk_text = kp.pk.to_box().unwrap().to_string();
        let pk = crate::integrity::public_key_base64(&pk_text).unwrap();
        let file = dir.join("SHA256SUMS");
        std::fs::write(&file, b"abc  vigie.tar.gz\n").unwrap();
        let sig = sign_file(&file, &sk_text, Some("mdp".into()), "vigie 1.0.0").unwrap();
        let text = std::fs::read_to_string(&sig).unwrap();
        crate::integrity::verify_signature(b"abc  vigie.tar.gz\n", &text, pk).unwrap();
        assert!(crate::integrity::verify_signature(b"falsifie", &text, pk).is_err());
    }

    #[test]
    fn sign_with_an_encrypted_key_then_verify() {
        let dir = crate::store::tests::temp("release-sign");
        let kp = minisign::KeyPair::generate_encrypted_keypair(
            minisign::KeyAlgorithm::Ed25519,
            Some("mot de passe".into()),
        )
        .unwrap();
        let sk_text = kp.sk.to_box(None).unwrap().to_string();
        let pk_text = kp.pk.to_box().unwrap().to_string();
        let pk = crate::integrity::public_key_base64(&pk_text)
            .unwrap()
            .to_owned();

        std::fs::write(dir.join("osv.sqlite"), b"data").unwrap();
        let manifest = Manifest {
            format: 1,
            version: "2026-12-11".into(),
            created: 1,
            bases: vec![vigie_engine::kb::BaseEntry {
                name: "osv".into(),
                files: vec![vigie_engine::kb::FileEntry {
                    path: "osv.sqlite".into(),
                    ..Default::default()
                }],
                ..Default::default()
            }],
        };
        std::fs::write(dir.join(MANIFEST), serde_json::to_vec(&manifest).unwrap()).unwrap();
        let prepared = prepare(&dir, true).unwrap();
        assert_eq!(prepared.bases[0].files[0].sha256.len(), 64);
        assert!(dir.join("osv.sqlite.gz").is_file());
        assert!(sign(&dir, &sk_text, Some("mauvais".into())).is_err());
        sign(&dir, &sk_text, Some("mot de passe".into())).unwrap();
        verified_manifest(&dir, &pk).unwrap();
        std::fs::remove_dir_all(&dir).ok();
    }
}
