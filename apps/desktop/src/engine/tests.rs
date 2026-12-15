use super::*;

fn rule(id: &str, message: &str) -> String {
    format!(
        "rule {id} {{\n  meta {{\n    type: security\n    severity: warning\n    message: \
                \"{message}\"\n  }}\n  match js: eval($X)\n}}\n"
    )
}

#[test]
fn reports_are_titled_with_the_project_folder() {
    let clone = Path::new("/data/depots/Vigie");
    assert_eq!(super::target_label(clone), "Vigie");
    assert_eq!(super::target_label(Path::new("/")), "/");
}

#[test]
fn your_version_of_an_official_rule_replaces_it() {
    let mut sources = vec![rule("no-eval", "officielle"), rule("other", "officielle")];
    merge_custom(
        &mut sources,
        vec![rule("no-eval", "la mienne"), rule("mine", "la mienne")],
    );
    let ids: Vec<String> = sources
        .iter()
        .map(|s| vigie_engine::dsl::parse_meta(s).unwrap().id)
        .collect();
    assert_eq!(
        ids,
        vec!["other", "no-eval", "mine"],
        "une seule no-eval, la vôtre"
    );
    let no_eval = sources.iter().find(|s| s.contains("no-eval")).unwrap();
    assert!(no_eval.contains("la mienne"));
}

#[test]
fn analyzes_a_small_project_end_to_end() {
    let root = std::env::temp_dir().join(format!("vigie-engine-test-{}", std::process::id()));
    std::fs::create_dir_all(root.join("src")).unwrap();
    // Fausse clé Stripe, écrite en morceaux pour que les analyses de secrets
    // (GitHub, gitleaks) ne la prennent pas pour une vraie.
    std::fs::write(
        root.join("src/config.js"),
        concat!(
            "const apiKey = \"sk_",
            "live_",
            "51HxQwErTyUiOpAsDfGhJkLzXcVbNm\";\neval(userInput);\n"
        ),
    )
    .unwrap();
    std::fs::write(root.join("README.md"), "# test\n").unwrap();
    // Fichier d'environnement sans secret : relevé écarté (faux positif connu).
    std::fs::write(root.join(".env.production"), "MODE=\"production\"\n").unwrap();
    // Fichier propre : son code est libéré après l'analyse, mais il compte
    // toujours dans le dénominateur des notes (même valeur que la CLI).
    std::fs::write(root.join("src/ok.js"), "// Module sans code.\n").unwrap();

    let phase = SharedPhase::default();
    let analysis = analyze_project(
        Request {
            path: &root,
            remote: None,
            previous_score: None,
            dast: None,
        },
        &phase,
    )
    .expect("analyse");
    let report = analysis.report;
    std::fs::remove_dir_all(&root).ok();

    assert_eq!(
        report.summary.file_count, 3,
        "config.js, ok.js et .env.production ; README.md n'est pas analysé"
    );
    // Revue externe, constat 21 : le total et la liste comptent la même
    // population ; les relevés écartés sont comptés à part.
    assert_eq!(report.summary.issue_count as usize, report.issues.len());
    assert!(report.summary.dismissed_count >= 1);
    assert!(
        !report.issues.is_empty(),
        "un secret et un eval sont relevés"
    );
    assert!(report.summary.score < 100);
    assert_eq!(report.projected_score(), report.summary.score);
    let progress = phase.lock().unwrap();
    // Dernière étape : la note, après les dépendances.
    assert_eq!(progress.phase, Phase::Scoring);
    let in_files = report
        .issues
        .iter()
        .filter(|issue| issue.file.as_ref() != GIT_PSEUDO_FILE)
        .count();
    assert_eq!(progress.by_severity.iter().sum::<usize>(), in_files);
    assert_eq!(
        progress.files,
        vec![
            ".env.production".to_owned(),
            "src/config.js".to_owned(),
            "src/ok.js".to_owned()
        ]
    );
}

#[test]
fn runtime_failure_is_an_error_then_can_be_retried() {
    // Revue externe, constat 22 : plus de panique si Tokio ne démarre pas.
    static CELL: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
    let err = super::runtime_in(&CELL, || Err(std::io::Error::other("épuisé"))).unwrap_err();
    assert!(err.contains("épuisé"), "{err}");
    assert!(CELL.get().is_none());
    let ok = super::runtime_in(&CELL, || {
        tokio::runtime::Builder::new_current_thread().build()
    });
    assert!(ok.is_ok());
}
