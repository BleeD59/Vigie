use super::*;

/// Fiche OSV réelle simplifiée (GHSA-p6mc-m468-83gw, lodash < 4.17.19).
pub const LODASH: &str = r#"{
      "id": "GHSA-p6mc-m468-83gw", "modified": "2024-01-01T00:00:00Z",
      "published": "2020-07-15T00:00:00Z",
      "aliases": ["CVE-2020-8203"],
      "summary": "Prototype Pollution in lodash",
      "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H"}],
      "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
        "ranges": [{"type": "SEMVER", "events": [{"introduced": "3.7.0"}, {"fixed": "4.17.19"}]}]}],
      "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-1321"]}
    }"#;

fn vuln(json: &str) -> Vuln {
    serde_json::from_str(json).unwrap()
}

#[test]
fn semver_range_is_evaluated() {
    let v = vuln(LODASH);
    assert!(v.affects("npm", "lodash", "4.17.15"));
    assert!(v.affects("npm", "lodash", "3.7.0"));
    assert!(!v.affects("npm", "lodash", "4.17.19"));
    assert!(!v.affects("npm", "lodash", "3.6.0"));
    assert!(!v.affects("PyPI", "lodash", "4.17.15"));
    assert_eq!(v.display_id(), "CVE-2020-8203");
    assert_eq!(v.cwes(), [1321]);
    assert_eq!(
        v.fixed_above("npm", "lodash", "4.17.15").as_deref(),
        Some("4.17.19")
    );
}

#[test]
fn last_affected_versions_list_and_pypi_names() {
    let v = vuln(
        r#"{"id": "PYSEC-1", "affected": [{"package": {"ecosystem": "PyPI", "name": "Django_Rest"},
                 "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"last_affected": "2.0"}]}],
                 "versions": ["3.1rc1"]}]}"#,
    );
    assert!(v.affects("PyPI", "django-rest", "1.9"));
    assert!(v.affects("PyPI", "django.rest", "2.0"));
    assert!(!v.affects("PyPI", "django-rest", "2.0.1"));
    assert!(v.affects("PyPI", "django-rest", "3.1rc1"));
}

#[test]
fn withdrawn_and_git_ranges_are_ignored() {
    let v = vuln(
        r#"{"id": "X", "withdrawn": "2024-01-01T00:00:00Z",
                 "affected": [{"package": {"ecosystem": "npm", "name": "a"},
                 "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]}"#,
    );
    assert!(!v.affects("npm", "a", "1.0.0"));
    let v = vuln(
        r#"{"id": "Y", "affected": [{"package": {"ecosystem": "npm", "name": "a"},
                 "ranges": [{"type": "GIT", "events": [{"introduced": "0"}]}]}]}"#,
    );
    assert!(!v.affects("npm", "a", "1.0.0"));
}

/// Construit une base de test dans `dir` à partir de fiches JSON.
pub fn build_db(dir: &Path, jsons: &[&str]) -> std::path::PathBuf {
    let path = dir.join("osv.sqlite");
    let mut builder = Builder::create(&path).unwrap();
    for json in jsons {
        builder.add_json(json).unwrap();
    }
    builder.ecosystems.push("npm".into());
    builder.finish(1_700_000_000).unwrap();
    path
}

#[test]
fn database_round_trip_and_zip_import() {
    let dir = std::env::temp_dir().join(format!("vigie-osv-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // Export zip comme `npm/all.zip`.
    let zip_path = dir.join("all.zip");
    {
        let file = std::fs::File::create(&zip_path).unwrap();
        let mut zip = zip::ZipWriter::new(file);
        zip.start_file(
            "GHSA-p6mc-m468-83gw.json",
            zip::write::SimpleFileOptions::default(),
        )
        .unwrap();
        std::io::Write::write_all(&mut zip, LODASH.as_bytes()).unwrap();
        zip.finish().unwrap();
    }
    let db_path = dir.join("from-zip.sqlite");
    let mut builder = Builder::create(&db_path).unwrap();
    assert_eq!(builder.add_zip("npm", &zip_path).unwrap(), 1);
    let info = builder.finish(42).unwrap();
    assert_eq!(info.vulns, 1);

    let db = LocalDb::open(&db_path).unwrap();
    assert_eq!(db.info().ecosystems, ["npm"]);
    assert_eq!(db.info().built_at, 42);
    assert_eq!(db.lookup("npm", "lodash", "4.17.15").unwrap().len(), 1);
    assert!(db.lookup("npm", "lodash", "4.17.21").unwrap().is_empty());
    assert!(db.lookup("npm", "left-pad", "1.0.0").unwrap().is_empty());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn malicious_report_sources() {
    let v = vuln(
        r#"{"id":"MAL-2025-5345","aliases":["GHSA-cp9p-p4w4-mgj6"],"database_specific":{"malicious-packages-origins":[{"source":"ossf-package-analysis","sha256":"x"},{"source":"ghsa-malware"},{"source":"ossf-package-analysis"}]}}"#,
    );
    assert!(v.is_malicious());
    assert_eq!(
        v.malicious_sources(),
        vec!["ossf-package-analysis", "ghsa-malware"]
    );
}
