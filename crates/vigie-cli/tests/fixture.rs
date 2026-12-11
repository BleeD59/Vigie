//! Tests d'intégration sur `tests/fixtures/vulnerable-app` : chaque faille du
//! dépôt de test est détectée, et une analyse sans base locale produit un
//! avertissement explicite au lieu d'un résultat vide silencieux.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn fixture() -> PathBuf {
    repo_root().join("tests/fixtures/vulnerable-app")
}

/// Répertoire de données temporaire (VIGIE_HOME).
fn temp_home(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vigie-it-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// `all.zip` d'un écosystème à partir des fiches de `tests/fixtures/osv`.
fn ecosystem_zip(dir: &Path, ecosystem: &str) -> PathBuf {
    let path = dir.join(format!("{ecosystem}-all.zip"));
    let mut zip = zip::ZipWriter::new(std::fs::File::create(&path).unwrap());
    for entry in std::fs::read_dir(repo_root().join("tests/fixtures/osv")).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.ends_with(".json") {
            continue;
        }
        let text = std::fs::read_to_string(entry.path()).unwrap();
        let json: Value = serde_json::from_str(&text).unwrap();
        let matches = json["affected"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["package"]["ecosystem"] == ecosystem);
        if matches {
            zip.start_file(name, zip::write::SimpleFileOptions::default())
                .unwrap();
            zip.write_all(text.as_bytes()).unwrap();
        }
    }
    zip.finish().unwrap();
    path
}

fn vigie(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_vigie"));
    cmd.env("VIGIE_HOME", home);
    cmd
}

fn scan_json(home: &Path) -> (Value, i32) {
    let out = vigie(home)
        .args(["scan", "--json"])
        .arg(fixture())
        .output()
        .unwrap();
    let json: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "JSON invalide ({e}) : {}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (json, out.status.code().unwrap_or(-1))
}

fn check<'a>(json: &'a Value, id: &str) -> &'a Value {
    json["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap_or_else(|| panic!("contrôle {id} absent : {json}"))
}

fn issues<'a>(json: &'a Value, rule: &str) -> Vec<&'a Value> {
    json["files"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|f| f["issues"].as_array().unwrap())
        .filter(|i| i["rule"] == rule)
        .collect()
}

#[test]
fn without_bases_the_report_says_the_check_was_not_done() {
    let home = temp_home("no-bases");
    let (json, _) = scan_json(&home);
    let osv = check(&json, "sca-osv");
    assert_eq!(osv["status"], "skipped");
    let detail = osv["detail"].as_str().unwrap();
    assert!(detail.contains("contrôle non effectué"), "{detail}");
    assert!(detail.contains("vigie update"), "{detail}");
    assert!(issues(&json, "vulnerable-dependency").is_empty());

    // Sortie terminal : section explicite.
    let out = vigie(&home).arg("scan").arg(fixture()).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("CONTRÔLES NON EFFECTUÉS"), "{text}");
    std::fs::remove_dir_all(&home).ok();
}

#[test]
fn local_bases_detect_every_vulnerable_dependency_offline() {
    let home = temp_home("bases");
    let current = home.join("bases/current");
    let npm = ecosystem_zip(&home, "npm");
    let pypi = ecosystem_zip(&home, "PyPI");
    let built = vigie(&home)
        .args(["bases", "build", "--out"])
        .arg(&current)
        .arg("--osv-zip")
        .arg(format!("npm={}", npm.display()))
        .arg("--osv-zip")
        .arg(format!("PyPI={}", pypi.display()))
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );

    let (json, code) = scan_json(&home);
    assert_eq!(code, 1, "des erreurs (dépendances vulnérables) → code 1");
    assert_eq!(check(&json, "sca-osv")["status"], "done");
    let vulns = issues(&json, "vulnerable-dependency");
    let messages: Vec<&str> = vulns
        .iter()
        .map(|i| i["message"].as_str().unwrap())
        .collect();
    assert!(
        messages
            .iter()
            .any(|m| m.contains("lodash (4.17.15)") && m.contains("CVE-2020-8203")),
        "{messages:?}"
    );
    assert!(
        messages
            .iter()
            .any(|m| m.contains("jinja2 (2.10)") && m.contains("CVE-2019-10906")),
        "{messages:?}"
    );
    // Pipfile.lock illisible : signalé, pas ignoré.
    let lockfiles = check(&json, "sca-lockfiles");
    assert_eq!(lockfiles["status"], "degraded");
    assert!(
        lockfiles["detail"]
            .as_str()
            .unwrap()
            .contains("Pipfile.lock")
    );

    // `vigie status` voit la base.
    let status = vigie(&home).arg("status").output().unwrap();
    let text = String::from_utf8_lossy(&status.stdout);
    assert!(text.contains("OSV : base datée du"), "{text}");
    std::fs::remove_dir_all(&home).ok();
}

#[test]
fn update_refuses_bases_not_signed_by_vigie() {
    let home = temp_home("unsigned-update");
    let release = home.join("release");
    let npm = ecosystem_zip(&home, "npm");
    let built = vigie(&home)
        .args(["bases", "build", "--out"])
        .arg(&release)
        .arg("--osv-zip")
        .arg(format!("npm={}", npm.display()))
        .output()
        .unwrap();
    assert!(built.status.success());
    // Sans signature.
    let out = vigie(&home)
        .args(["update", "--from"])
        .arg(&release)
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("non signée"), "{err}");
    // Signature bidon.
    std::fs::write(
        release.join("manifest.json.minisig"),
        "untrusted comment: x\nRUQAAAAAAAAAAAAA\ntrusted comment: x\nAAAA\n",
    )
    .unwrap();
    let out = vigie(&home)
        .args(["update", "--from"])
        .arg(&release)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(!home.join("bases/CURRENT").exists(), "rien n'est activé");
    std::fs::remove_dir_all(&home).ok();
}
