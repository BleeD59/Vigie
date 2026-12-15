use super::*;
use crate::kb::{BaseEntry, FileEntry, MANIFEST, Manifest};

fn project(name: &str) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!("vigie-sca-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(
        root.join("package.json"),
        r#"{"dependencies":{"lodash":"4.17.15"}}"#,
    )
    .unwrap();
    std::fs::write(
        root.join("package-lock.json"),
        r#"{"lockfileVersion":3,"packages":{"":{"dependencies":{"lodash":"4.17.15"}},
               "node_modules/lodash":{"version":"4.17.15"}}}"#,
    )
    .unwrap();
    root
}

fn bases(name: &str, date: u64) -> Bases {
    let dir = std::env::temp_dir().join(format!("vigie-sca-kb-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    osv::tests::build_db(&dir, &[osv::tests::LODASH]);
    let manifest = Manifest {
        format: 1,
        version: "t".into(),
        created: date,
        bases: vec![BaseEntry {
            name: kb::OSV_BASE.into(),
            date,
            source: String::new(),
            ecosystems: vec!["npm".into()],
            files: vec![FileEntry {
                path: kb::OSV_FILE.into(),
                sha256: String::new(),
                ..Default::default()
            }],
        }],
    };
    std::fs::write(
        dir.join(MANIFEST),
        serde_json::to_string(&manifest).unwrap(),
    )
    .unwrap();
    Bases::open(&dir)
}

fn check<'a>(outcome: &'a ScaOutcome, id: &str) -> &'a CheckReport {
    outcome.checks.iter().find(|c| c.id == id).unwrap()
}

#[test]
fn missing_base_is_an_explicit_skipped_check_never_silence() {
    let root = project("missing");
    let empty = Bases::open(&root.join("pas-de-bases"));
    let out = audit(
        Some(&root),
        &[],
        &AdvisorySource::Local(empty),
        7,
        1_800_000_000,
    );
    let osv = check(&out, CHECK_OSV);
    assert_eq!(osv.status, CheckStatus::Skipped);
    assert!(
        osv.detail.contains("contrôle non effectué"),
        "{}",
        osv.detail
    );
    assert!(osv.detail.contains("vigie update"));
    assert!(out.issues.is_empty());
    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn local_base_finds_the_vulnerable_transitive_version() {
    let root = project("found");
    let now = 1_800_000_000;
    let out = audit(
        Some(&root),
        &[],
        &AdvisorySource::Local(bases("found", now)),
        7,
        now,
    );
    assert_eq!(check(&out, CHECK_OSV).status, CheckStatus::Done);
    assert_eq!(out.issues.len(), 1);
    let (file, issue) = &out.issues[0];
    assert_eq!(file, "package-lock.json");
    assert!(issue.message.contains("CVE-2020-8203"), "{}", issue.message);
    assert!(issue.message.contains("maj: 4.17.19"));
    assert!(matches!(issue.severity, Severity::Error));
    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn stale_base_still_checks_but_says_so() {
    let root = project("stale");
    let now = 1_800_000_000;
    let source = AdvisorySource::Local(bases("stale", now - 40 * 86_400));
    let out = audit(Some(&root), &[], &source, 7, now);
    let osv = check(&out, CHECK_OSV);
    assert_eq!(osv.status, CheckStatus::Degraded);
    assert!(osv.detail.contains("plus ancienne que 7 jours"));
    assert_eq!(out.issues.len(), 1);
    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn uncovered_ecosystem_is_reported() {
    let root = project("uncovered");
    std::fs::write(root.join("requirements.txt"), "django==3.0.0\n").unwrap();
    let now = 1_800_000_000;
    let out = audit(
        Some(&root),
        &[],
        &AdvisorySource::Local(bases("unc", now)),
        7,
        now,
    );
    let osv = check(&out, CHECK_OSV);
    assert_eq!(osv.status, CheckStatus::Degraded);
    assert!(osv.detail.contains("PyPI"), "{}", osv.detail);
    std::fs::remove_dir_all(&root).ok();
}

/// Bases avec un index de paquets connaissant la dernière version npm.
fn bases_with_latest(name: &str, date: u64, latest: &str) -> Bases {
    use crate::supply_chain::{PACKAGES_BASE, PACKAGES_FILE, index::IndexBuilder};
    let dir = std::env::temp_dir().join(format!("vigie-sca-latest-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let list = dir.join("npm-latest.tsv");
    std::fs::write(&list, latest).unwrap();
    let mut b = IndexBuilder::create(&dir.join(PACKAGES_FILE)).unwrap();
    b.add_latest("npm", &list).unwrap();
    b.finish(date).unwrap();
    let manifest = Manifest {
        format: 1,
        version: "t".into(),
        created: date,
        bases: vec![BaseEntry {
            name: PACKAGES_BASE.into(),
            date,
            source: String::new(),
            ecosystems: vec!["npm".into()],
            files: vec![FileEntry {
                path: PACKAGES_FILE.into(),
                ..Default::default()
            }],
        }],
    };
    std::fs::write(
        dir.join(MANIFEST),
        serde_json::to_string(&manifest).unwrap(),
    )
    .unwrap();
    Bases::open(&dir)
}

#[test]
fn outdated_direct_dependency_is_reported_with_the_latest_version() {
    let root = project("outdated");
    let now = 1_800_000_000;
    let source = AdvisorySource::Local(bases_with_latest("old", now, "lodash\t4.17.21\n"));
    let out = audit(Some(&root), &[], &source, 7, now);
    let outdated = check(&out, CHECK_OUTDATED);
    assert_eq!(outdated.status, CheckStatus::Done, "{}", outdated.detail);
    let found: Vec<_> = out
        .issues
        .iter()
        .filter(|(_, i)| i.rule == "outdated-dependency")
        .collect();
    assert_eq!(found.len(), 1);
    assert!(
        found[0].1.message.contains("4.17.21"),
        "{}",
        found[0].1.message
    );
    assert!(matches!(found[0].1.severity, Severity::Info));

    assert!(
        outdated
            .detail
            .starts_with("1 dépendance(s) directe(s) comparée(s), 1 en retard")
    );

    // Paquet absent du registre : compté à part, pas comme comparé.
    let source = AdvisorySource::Local(bases_with_latest("absent", now, "react\t19.0.0\n"));
    let out = audit(Some(&root), &[], &source, 7, now);
    let detail = &check(&out, CHECK_OUTDATED).detail;
    assert!(
        detail.starts_with("0 dépendance(s) directe(s) comparée(s), 1 absente(s) du registre"),
        "{detail}"
    );

    // À jour : aucun constat.
    let source = AdvisorySource::Local(bases_with_latest("new", now, "lodash\t4.17.15\n"));
    let out = audit(Some(&root), &[], &source, 7, now);
    assert!(
        out.issues
            .iter()
            .all(|(_, i)| i.rule != "outdated-dependency")
    );
    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn outdated_check_is_partial_for_uncovered_ecosystems_and_skipped_without_bases() {
    let root = project("outdated-unc");
    std::fs::write(root.join("requirements.txt"), "django==3.0.0\n").unwrap();
    let now = 1_800_000_000;
    let source = AdvisorySource::Local(bases_with_latest("unc", now, "lodash\t4.17.21\n"));
    let out = audit(Some(&root), &[], &source, 7, now);
    let outdated = check(&out, CHECK_OUTDATED);
    assert_eq!(outdated.status, CheckStatus::Degraded);
    assert!(outdated.detail.contains("PyPI"), "{}", outdated.detail);
    assert_eq!(outdated.paths, vec!["requirements.txt".to_owned()]);

    let empty = Bases::open(&root.join("pas-de-bases"));
    let out = audit(Some(&root), &[], &AdvisorySource::Local(empty), 7, now);
    assert_eq!(check(&out, CHECK_OUTDATED).status, CheckStatus::Skipped);
    std::fs::remove_dir_all(&root).ok();
}
