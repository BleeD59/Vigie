use super::*;
use crate::model::advisory_for_tests;

fn dep(name: &str, version: &str, direct: bool) -> Dependency {
    Dependency {
        ecosystem: "npm".into(),
        name: name.into(),
        version: version.into(),
        direct,
        resolved: true,
        source: "package-lock.json".into(),
    }
}

#[test]
fn vulnerable_packages_come_first_with_the_highest_fix() {
    let deps = vec![
        dep("a-transitive", "1.0.0", false),
        dep("b-direct", "1.0.0", true),
        dep("express", "4.18.2", true),
    ];
    let mut first = advisory_for_tests(Some("4.19.2"));
    first.severity = Severity::Warning;
    let second = advisory_for_tests(Some("4.21.1"));
    let alerts = vec![first, second];
    let project = PathBuf::from("/tmp/demo");

    let rows = rows(&deps, &alerts, &project);
    let names: Vec<&str> = rows.iter().map(|row| row.dep.name.as_str()).collect();
    assert_eq!(names, vec!["express", "b-direct", "a-transitive"]);
    assert_eq!(rows[0].severity, Some(Severity::Critical));
    assert_eq!(rows[0].fix, Some("4.21.1"));
    assert_eq!(rows[0].advisories.len(), 2);

    // Les alertes d'un autre projet ne comptent pas.
    let other = rows_for_other(&deps, &alerts);
    assert!(other.iter().all(|row| !row.is_vulnerable()));
}

fn rows_for_other<'a>(deps: &'a [Dependency], alerts: &'a [Advisory]) -> Vec<Row<'a>> {
    rows(deps, alerts, &PathBuf::from("/tmp/autre"))
}

#[test]
fn source_sentence_names_lockfiles_and_unresolved() {
    let mut manifest_only = dep("x", "1.0.0", true);
    manifest_only.resolved = false;
    manifest_only.source = "api/package.json".into();
    let sentence = source_sentence(&[dep("a", "1.0.0", true), manifest_only]);
    assert!(sentence.starts_with("Versions installées, lues dans package-lock.json."));
    assert!(sentence.contains("1 dépendance sans version exacte"));
}
