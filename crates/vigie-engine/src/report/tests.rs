use super::*;
use crate::types::{FileResult, Score};

pub fn issue(rule: &str, category: Category, severity: Severity, line: usize) -> Issue {
    Issue {
        rule: rule.into(),
        category,
        severity,
        message: format!("message de {rule}"),
        line,
        column: 1,
    }
}

pub fn sample() -> AnalyzeResponse {
    AnalyzeResponse {
        files: vec![
            FileResult {
                path: "/p/src/a.js".into(),
                issues: vec![
                    issue("secret-detected", Category::Security, Severity::Error, 2),
                    issue("long-line", Category::Quality, Severity::Info, 1),
                    issue("eval-usage", Category::Security, Severity::Warning, 3),
                ],
            },
            FileResult {
                path: "/p/supabase/migrations/1.sql".into(),
                issues: vec![issue(
                    "supabase-table-without-rls",
                    Category::Security,
                    Severity::Error,
                    1,
                )],
            },
        ],
        total_issues: 4,
        score: Score {
            value: 0,
            grade: Grade::F,
            errors: 0,
            warnings: 0,
            infos: 0,
        },
        checks: vec![CheckReport::new(
            "sca-osv",
            "OSV",
            CheckStatus::Skipped,
            "contrôle non effectué : base absente",
        )],
    }
}

pub fn source(path: &str) -> Option<String> {
    path.ends_with("a.js")
        .then(|| "let x = 1;\nconst k = 'sk_live_x';\neval(x);\n".to_owned())
}

pub fn build(
    phases: Option<Vec<Phase>>,
    ignore: Option<&IgnoreFile>,
    baseline: Option<&Baseline>,
) -> Report {
    Report::build(
        &sample(),
        Options {
            root: Some(Path::new("/p")),
            target: "/p".into(),
            generated_at: "2026-12-11T10:00:00Z".into(),
            files_analyzed: 10,
            phases,
            ignore,
            baseline,
            source: &source,
        },
    )
}

#[test]
fn scores_are_split_capped_and_partial() {
    let r = build(None, None, None);
    assert_eq!(r.findings.len(), 4);
    assert_eq!(r.findings[0].path, "src/a.js");
    assert!(r.security.value <= CAP_CRITICAL);
    assert_eq!(r.security.caps.len(), 2, "{:?}", r.security.caps);
    assert!(r.security.partial);
    assert_eq!(r.quality.infos, 1);
    assert!(r.quality.value > 90);
    assert_eq!(r.by_phase.len(), 8);
}

#[test]
fn quality_not_selected_is_not_evaluated() {
    // Revue externe, constat 01 : la qualité écartée valait 100/A+ « complète ».
    let r = build(Some(vec![Phase::Secrets]), None, None);
    assert!(!r.quality.evaluated);
    assert_eq!(r.quality.label(), "non évaluée");
    let md = markdown::render(&r);
    assert!(md.contains("| Qualité | **non évaluée** |"), "{md}");
    let json = serde_json::to_value(&r).unwrap();
    assert!(json["quality"]["value"].is_null());
    assert!(json["quality"]["grade"].is_null());
    assert_eq!(json["quality"]["evaluated"], false);
    assert!(r.security.evaluated);

    let full = build(None, None, None);
    assert!(full.quality.evaluated);
    assert_eq!(full.quality.coverage(), "complète");
    assert_eq!(
        serde_json::to_value(&full).unwrap()["quality"]["value"],
        100
    );
}

#[test]
fn fingerprints_do_not_depend_on_line_numbers() {
    let a = build(None, None, None);
    let mut moved = sample();
    moved.files[0].issues[0].line = 2;
    let fp = |r: &Report| {
        r.findings
            .iter()
            .find(|f| f.rule == "secret-detected")
            .unwrap()
            .fingerprint
            .clone()
    };
    let b = Report::build(
        &moved,
        Options {
            root: Some(Path::new("/p")),
            target: "/p".into(),
            generated_at: String::new(),
            files_analyzed: 10,
            phases: None,
            ignore: None,
            baseline: None,
            // Une ligne insérée au-dessus : même contenu, ligne décalée.
            source: &|_| Some("// nouveau\nconst k = 'sk_live_x';\n".into()),
        },
    );
    assert_eq!(fp(&a), fp(&b));
}

#[test]
fn phases_filter_and_suppressions_and_baseline() {
    let r = build(Some(vec![Phase::Secrets]), None, None);
    assert_eq!(r.findings.len(), 1);
    assert_eq!(r.findings[0].rule, "secret-detected");

    let today = crate::util::date::parse_rfc3339_date("2026-12-01").unwrap();
    let ignore = IgnoreFile::parse(
        "[[ignore]]\nrule = \"eval-usage\"\npath = \"src/**\"\nreason = \"Interpréteur de \
                formules interne\"\nexpires = \"2027-01-01\"\n",
        today,
    );
    let r = build(None, Some(&ignore), None);
    assert_eq!(r.findings.len(), 3);
    assert_eq!(r.suppressed.len(), 1);
    // Revue externe, constat 17 : note brute publiée à côté de la note nette.
    let (raw, n) = r.security.without_exclusions.unwrap();
    assert_eq!(n, 1);
    assert!(raw <= r.security.value);
    assert!(r.quality.without_exclusions.is_none());
    let json = serde_json::to_value(&r).unwrap();
    assert_eq!(json["security"]["excluded"], 1);
    assert_eq!(json["security"]["value_without_exclusions"], raw);
    assert!(r.checks.iter().any(|c| c.id == "vigieignore"));

    let mut response = sample();
    r.remove_suppressed(&mut response, Some(Path::new("/p")));
    let left: usize = response.files.iter().map(|f| f.issues.len()).sum();
    assert_eq!(left, 3);
    assert!(
        response
            .files
            .iter()
            .flat_map(|f| &f.issues)
            .all(|i| i.rule != "eval-usage")
    );

    let base = Baseline::from_findings(r.findings.iter().take(2), "x");
    let r2 = build(None, Some(&ignore), Some(&base));
    let summary = r2.baseline.as_ref().unwrap();
    assert_eq!((summary.new, summary.known, summary.fixed), (1, 2, 0));
    assert_eq!(r2.gating().count(), 1);
}

#[test]
fn baseline_compares_only_rechecked_scope() {
    // Revue externe, constat 02 : une analyse restreinte annonçait 3 corrections.
    let full = build(None, None, None);
    let base = Baseline::from_findings(full.findings.iter(), "x");
    let r = build(Some(vec![Phase::Secrets]), None, Some(&base));
    let s = r.baseline.as_ref().unwrap();
    assert_eq!((s.known, s.new, s.fixed, s.not_rechecked), (1, 0, 0, 3));

    // Même périmètre, un constat de qualité disparu : une seule correction.
    let mut response = sample();
    response.files[0].issues.retain(|i| i.rule != "long-line");
    let options = Options {
        root: Some(Path::new("/p")),
        target: "/p".into(),
        generated_at: String::new(),
        files_analyzed: 10,
        phases: None,
        ignore: None,
        baseline: Some(&base),
        source: &source,
    };
    let r = Report::build(&response, options);
    let s = r.baseline.as_ref().unwrap();
    assert_eq!((s.known, s.fixed, s.not_rechecked), (3, 1, 0));

    // Baseline v1 (sans contexte) et analyse restreinte : rien n'est « corrigé ».
    let mut v1 = Baseline::from_findings(full.findings.iter(), "x");
    v1.entries.clear();
    v1.format = 1;
    let r = build(Some(vec![Phase::Secrets]), None, Some(&v1));
    let s = r.baseline.as_ref().unwrap();
    assert_eq!((s.fixed, s.not_rechecked), (0, 3));
}

#[test]
fn json_keeps_the_legacy_format() {
    let r = build(None, None, None);
    let json = serde_json::to_value(JsonReport::new(&r)).unwrap();
    for key in ["files", "total_issues", "score", "checks", "vigie"] {
        assert!(json.get(key).is_some(), "{key}");
    }
    assert_eq!(json["total_issues"], 4);
    assert_eq!(json["vigie"]["security"]["partial"], true);
}
