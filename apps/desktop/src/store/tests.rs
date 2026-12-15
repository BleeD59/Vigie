use super::*;
use crate::model::{Category, Severity};

fn report(score: u8, at: u64) -> AnalysisReport {
    AnalysisReport::new(
        Summary {
            score,
            previous_score: None,
            file_count: 3,
            candidate_count: 3,
            language_count: 1,
            duration_ms: 10,
            issue_count: 1,
            dismissed_count: 0,
            analyzed_at: "à l'instant".into(),
            analyzed_at_unix: at,
        },
        vec![],
        vec![Issue {
            rule: "eval-usage".into(),
            title: "Eval usage".into(),
            severity: Severity::Critical,
            category: Category::Security,
            file: "src/a.js".into(),
            line: Some(1),
            explanation: None,
            fix: None,
            references: None,
            review: false,
        }],
        vec![],
    )
}

/// Ne touche que `custom_rules` : sans effet sur le test ci-dessous, qui
/// partage la même base en mémoire.
#[test]
fn custom_rules_round_trip() {
    save_custom_rule(None, "ma-regle", "rule ma-regle {}");
    assert_eq!(
        custom_rules(),
        vec![CustomRule {
            id: "ma-regle".into(),
            source: "rule ma-regle {}".into(),
            enabled: true,
        }]
    );

    // Désactivée puis renommée : elle reste désactivée, l'ancien id disparaît.
    set_custom_rule_enabled("ma-regle", false);
    save_custom_rule(
        Some("ma-regle"),
        "mon-autre-regle",
        "rule mon-autre-regle {}",
    );
    let rules = custom_rules();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].id, "mon-autre-regle");
    assert!(!rules[0].enabled);

    delete_custom_rule("mon-autre-regle");
    assert!(custom_rules().is_empty());
}

/// Un seul test : la base en mémoire est partagée par tout le binaire de test.
#[test]
fn projects_analyses_and_alerts_round_trip() {
    let path = PathBuf::from("/tmp/vigie-store-test");
    let project = Project::from_path(path.clone());
    save_projects(std::slice::from_ref(&project));

    save_analysis(&path, &report(40, 100));
    let mut latest = report(55, 200);
    latest.toggle_group_resolved(0);
    save_analysis(&path, &latest);
    save_resolved(&path, &latest);

    let projects = load_projects().expect("initialisée");
    assert_eq!(projects.len(), 1);
    let restored = projects[0].report.as_ref().expect("rapport");
    assert_eq!(restored.summary.score, 55);
    assert!(restored.is_resolved(0), "correction marquée conservée");
    assert_eq!(history(&path).len(), 2);

    let mut alert = crate::model::advisory_for_tests(Some("4.21.1"));
    alert.project_path = path.clone();
    replace_alerts(&path, std::slice::from_ref(&alert));
    set_alert_read(&alert);
    replace_alerts(&path, std::slice::from_ref(&alert));
    let alerts = load_alerts();
    assert_eq!(alerts.len(), 1);
    assert!(alerts[0].read, "l'état lu survit à un nouveau contrôle");

    set_rule_override("eval-usage", Some(false));
    set_rule_override("long-line", Some(true));
    set_rule_override("long-line", None);
    assert_eq!(
        rule_overrides(),
        HashMap::from([("eval-usage".to_owned(), false)])
    );
    clear_rule_overrides();
    assert!(rule_overrides().is_empty());

    assert!(setting("cve_on_start", true));
    set_setting("cve_on_start", false);
    assert!(!setting("cve_on_start", true));

    save_projects(&[]);
    assert!(load_projects().unwrap().is_empty());
    assert!(history(&path).is_empty());
    assert!(load_alerts().is_empty());
}
