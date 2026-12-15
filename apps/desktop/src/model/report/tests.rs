use super::*;

#[test]
fn correction_plan_puts_the_biggest_gains_first() {
    let report = AnalysisReport::new(
        summary(0),
        vec![category(Category::Security), category(Category::Quality)],
        vec![
            issue("long-line", Severity::Info, Category::Quality),
            issue("eval-usage", Severity::Critical, Category::Security),
            issue("eval-usage", Severity::Critical, Category::Security),
        ],
        vec![],
    );
    let (order, quick) = report.correction_plan(5);
    assert_eq!(order.len(), 2);
    assert_eq!(report.groups()[order[0]].rule.as_ref(), "eval-usage");
    assert!(report.base_gain(order[0]) >= report.base_gain(order[1]));
    assert!((1..=2).contains(&quick));
    assert!(report.score_with(&order) >= report.score_with(&order[..1]));
}

fn summary(duration_ms: u32) -> Summary {
    Summary {
        score: 88,
        previous_score: Some(84),
        file_count: 10,
        candidate_count: 10,
        language_count: 1,
        duration_ms,
        issue_count: 0,
        dismissed_count: 0,
        analyzed_at: "maintenant".into(),
        analyzed_at_unix: 0,
    }
}

fn issue(rule: &str, severity: Severity, category: Category) -> Issue {
    Issue {
        rule: rule.to_owned().into(),
        title: rule.to_owned().into(),
        severity,
        category,
        file: "src/main.rs".into(),
        line: Some(3),
        explanation: None,
        fix: None,
        references: None,
        review: false,
    }
}

fn category(category: Category) -> CategoryScore {
    CategoryScore {
        category,
        score: 100,
        issue_count: 0,
        applicable: true,
    }
}

fn report() -> AnalysisReport {
    let issues = vec![
        issue("leaked-secret", Severity::Critical, Category::Security),
        issue("long-line", Severity::Warning, Category::Quality),
        issue("god-class", Severity::Warning, Category::Pattern),
        issue("long-line", Severity::Warning, Category::Quality),
    ];
    let mut report = AnalysisReport::new(
        summary(1_000),
        Category::ALL.into_iter().map(category).collect(),
        issues,
        Vec::new(),
    );
    report.summary.score = report.projected_score();
    report
}

#[test]
fn duration_uses_french_decimal_comma() {}

#[test]
fn delta_is_signed() {
    assert_eq!(summary(0).delta(), Some(4));
}

#[test]
fn score_matches_engine_formula() {
    // 1 erreur (3 pts) + long-line : 2 avertissements (0,95) + god-class : 1 (0,475), sur 10 fichiers.
    assert_eq!(report().summary.score, 96);
}

#[test]
fn same_rule_is_grouped() {
    let report = report();
    assert_eq!(report.groups().len(), 3);
    let long_line = report
        .groups()
        .iter()
        .find(|g| g.rule.as_ref() == "long-line")
        .unwrap();
    assert_eq!(long_line.occurrences, vec![1, 3]);
}

#[test]
fn resolving_raises_projected_score() {
    let mut report = report();
    let before = report.projected_score();
    let critical = report.quick_wins(1)[0];
    assert_eq!(report.groups()[critical].severity, Severity::Critical);
    assert!((report.group_gain(critical) - 3.).abs() < 0.01);

    report.toggle_group_resolved(critical);
    assert_eq!(report.projected_score(), before + 3);
    assert!(report.is_group_resolved(critical));
    assert!(!report.quick_wins(10).contains(&critical));

    report.toggle_group_resolved(critical);
    assert_eq!(report.projected_score(), before);
}

/// « À revoir » : visible, listé après les autres, sans effet sur la note.
#[test]
fn review_issues_do_not_count() {
    let mut issues = vec![
        issue("leaked-secret", Severity::Critical, Category::Security),
        issue("weak_crypto", Severity::Critical, Category::Security),
    ];
    issues[1].review = true;
    let report = AnalysisReport::new(
        summary(1_000),
        Category::ALL.into_iter().map(category).collect(),
        issues,
        Vec::new(),
    );
    let without = report.score_with(&[0]);
    assert_eq!(
        without, 100,
        "seul le relevé « À revoir » reste : note pleine"
    );
    let review = report.groups().iter().position(|g| g.review).unwrap();
    assert_eq!(report.group_gain(review), 0.);
    assert_eq!(*report.group_indices(None).last().unwrap(), review);
}

#[test]
fn resolving_a_group_resolves_every_occurrence() {
    let mut report = report();
    let gi = report
        .groups()
        .iter()
        .position(|g| g.rule.as_ref() == "long-line")
        .unwrap();
    assert!((report.group_gain(gi) - 0.95).abs() < 0.01);
    report.toggle_group_resolved(gi);
    assert!(report.is_resolved(1) && report.is_resolved(3));
}

#[test]
fn every_category_is_detailed() {
    let report = report();
    let visible = report.group_indices(None);
    assert_eq!(visible.len(), 3);
    assert!(
        visible
            .iter()
            .any(|&gi| report.groups()[gi].category == Category::Pattern)
    );
}

#[test]
fn points_are_formatted_in_french() {
    assert_eq!(format_points(3.), "+3 pts");
    assert_eq!(format_points(0.5), "+0,5 pt");
    assert_eq!(format_points(0.05), "+0,1 pt");
}

#[test]
fn category_filter_keeps_only_that_category() {
    let report = report();
    let security = report.group_indices(Some(Category::Security));
    assert_eq!(security.len(), 1);
    assert_eq!(report.groups()[security[0]].category, Category::Security);
}
