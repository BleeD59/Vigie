//! Rapport de l'app : notes par catégorie et par paquet.

use super::*;

pub(super) fn category_of(category: &EngineCategory) -> Category {
    match category {
        EngineCategory::Security => Category::Security,
        EngineCategory::Quality => Category::Quality,
        EngineCategory::Git => Category::Git,
        EngineCategory::Devops => Category::Devops,
        EngineCategory::Pattern => Category::Pattern,
        EngineCategory::Dependencies => Category::Dependencies,
        EngineCategory::Testing => Category::Tests,
    }
}

pub(super) fn severity_of(severity: &vigie_engine::types::Severity) -> Severity {
    match severity {
        vigie_engine::types::Severity::Error => Severity::Critical,
        vigie_engine::types::Severity::Warning => Severity::Warning,
        vigie_engine::types::Severity::Info => Severity::Info,
    }
}

/// `(erreurs, avertissements, infos)` par règle : l'entrée du barème du moteur.
pub(super) fn breakdown<'a>(
    issues: impl IntoIterator<Item = &'a EngineIssue>,
) -> Vec<(u32, u32, u32)> {
    let mut per_rule: HashMap<&str, (u32, u32, u32)> = HashMap::new();
    for issue in issues {
        let slot = per_rule.entry(issue.rule.as_str()).or_default();
        match issue.severity {
            vigie_engine::types::Severity::Error => slot.0 += 1,
            vigie_engine::types::Severity::Warning => slot.1 += 1,
            vigie_engine::types::Severity::Info => slot.2 += 1,
        }
    }
    per_rule.into_values().collect()
}

/// Contexte d'une analyse pour construire le rapport.
#[derive(Clone, Copy)]
pub(super) struct ReportContext<'a> {
    pub previous_score: Option<u8>,
    pub duration: Duration,
    pub candidate_count: usize,
    pub packages: &'a [monorepo::Package],
    /// Fichiers qui comptent dans le dénominateur des notes (contenu non
    /// blanc), relevés avant que le code des fichiers sans constat soit libéré.
    pub counted: &'a HashSet<String>,
}

/// Fichiers comptés dans les notes, à relever tant que le code est en mémoire.
pub(super) fn counted_files(files: &[FileInput]) -> HashSet<String> {
    files
        .iter()
        .filter(|f| vigie_engine::types::counts_for_score(f))
        .map(|f| f.path.clone())
        .collect()
}

/// Même regroupement que `grouped_response` du backend.
pub(super) fn build_report(
    files: &[FileInput],
    response: &AnalyzeResponse,
    ctx: &ReportContext<'_>,
) -> AnalysisReport {
    let ReportContext {
        previous_score,
        duration,
        candidate_count,
        packages,
        counted,
    } = *ctx;
    // Même dénominateur que la CLI : les sources vides ne diluent pas la note.
    let total_files = counted.len();
    let code: HashMap<&str, &str> = files
        .iter()
        .map(|file| (file.path.as_str(), file.code.as_str()))
        .collect();
    let flat: Vec<(&str, &EngineIssue)> = response
        .files
        .iter()
        .flat_map(|file| {
            file.issues
                .iter()
                .map(move |issue| (file.path.as_str(), issue))
        })
        // Sécurité : documentation, exemples, tests et bundles minifiés ne
        // sont pas la surface d'attaque du projet (voir `local_rules`).
        .filter(|(path, issue)| {
            issue.category != EngineCategory::Security
                || !local_rules::dismissed(
                    &issue.rule,
                    path,
                    code.get(path).copied().unwrap_or_default(),
                )
        })
        .collect();

    // DevOps / Tests ne comptent dans la note globale que s'il y a de quoi examiner.
    let has_devops_files = files
        .iter()
        .any(|f| devops::is_dockerfile(&f.path) || devops::is_ci_workflow(&f.path));
    let has_test_files = files.iter().any(|f| is_test_file(&f.path));
    let is_applicable = |category: Category| match category {
        Category::Devops => has_devops_files,
        Category::Tests => has_test_files,
        _ => true,
    };

    let mut categories = Vec::with_capacity(Category::ALL.len());
    let mut overall_issues: Vec<&EngineIssue> = Vec::new();
    for category in Category::ALL {
        let issues: Vec<&EngineIssue> = flat
            .iter()
            .map(|(_, issue)| *issue)
            .filter(|issue| category_of(&issue.category) == category)
            .collect();
        let applicable = is_applicable(category);
        let issue_count = issues.len() as u32;
        // Relevés « À revoir » : affichés, mais hors note.
        let issues: Vec<&EngineIssue> = issues
            .into_iter()
            .filter(|issue| !local_rules::needs_review(&issue.rule))
            .collect();
        categories.push(CategoryScore {
            category,
            score: overall_score(breakdown(issues.iter().copied()), total_files) as u8,
            issue_count,
            applicable,
        });
        if applicable {
            overall_issues.extend(issues);
        }
    }
    let score = overall_score(breakdown(overall_issues), total_files) as u8;

    let issues: Vec<Issue> = flat
        .iter()
        .map(|(path, issue)| Issue {
            rule: issue.rule.clone().into(),
            title: rule_title(&issue.rule).into(),
            severity: severity_of(&issue.severity),
            category: category_of(&issue.category),
            file: if *path == GIT_PSEUDO_FILE {
                "Historique Git".into()
            } else {
                SharedString::from(path.to_string())
            },
            line: (issue.line > 0).then_some(issue.line as u32),
            explanation: Some(issue.message.clone().into()),
            fix: None,
            references: None,
            review: local_rules::needs_review(&issue.rule),
        })
        .collect();

    // Code des fichiers concernés, pour l'extrait autour de la ligne (en mémoire seulement).
    let concerned: HashSet<&str> = flat.iter().map(|(path, _)| *path).collect();
    let sources = files
        .iter()
        .filter(|file| concerned.contains(file.path.as_str()))
        .map(|file| source_file(&file.path, &file.code))
        .collect();

    let language_count = files
        .iter()
        .filter_map(|file| Language::from_path(&file.path))
        .collect::<HashSet<_>>()
        .len();

    let package_scores = package_scores(packages, counted, &flat, &is_applicable);

    let mut report = AnalysisReport::new(
        Summary {
            score,
            previous_score,
            file_count: total_files as u32,
            candidate_count: candidate_count.max(total_files) as u32,
            language_count: language_count as u32,
            duration_ms: duration.as_millis().min(u128::from(u32::MAX)) as u32,
            // Même population que la liste : les relevés écartés à part.
            issue_count: flat.len() as u32,
            dismissed_count: response
                .files
                .iter()
                .map(|f| f.issues.len())
                .sum::<usize>()
                .saturating_sub(flat.len()) as u32,
            analyzed_at: "à l'instant".into(),
            analyzed_at_unix: cve::unix_now(),
        },
        categories,
        issues,
        sources,
    );
    report.packages = package_scores;
    report
}

/// Paquets du monorepo (vide sinon), avant que le code ne soit libéré : les
/// noms viennent des manifestes, les déclarations de workspace de la racine.
pub(super) fn detect_packages(root: &Path, files: &[FileInput]) -> Vec<monorepo::Package> {
    let extra: Vec<FileInput> = monorepo::WORKSPACE_FILES
        .iter()
        .filter(|name| !files.iter().any(|f| f.path == **name))
        .filter_map(|name| {
            let code = std::fs::read_to_string(root.join(name)).ok()?;
            Some(FileInput {
                path: (*name).to_owned(),
                code,
            })
        })
        .collect();
    monorepo::detect(files, &extra)
}

/// Note de chaque paquet (et des fichiers hors paquets), au même barème que la
/// note globale : catégories applicables, relevés « À revoir » exclus.
pub(super) fn package_scores(
    packages: &[monorepo::Package],
    counted: &HashSet<String>,
    flat: &[(&str, &EngineIssue)],
    is_applicable: &impl Fn(Category) -> bool,
) -> Vec<PackageScore> {
    if packages.is_empty() {
        return Vec::new();
    }
    let key = |path: &str| monorepo::package_of(packages, path).map(|p| p.path.as_str());
    let mut rows: Vec<(Option<&str>, String)> = packages
        .iter()
        .map(|p| (Some(p.path.as_str()), p.name.clone()))
        .collect();
    rows.push((None, "Hors paquets".to_owned()));
    rows.into_iter()
        .filter_map(|(path, name)| {
            let file_count = counted.iter().filter(|f| key(f) == path).count();
            if file_count == 0 {
                return None;
            }
            let issues: Vec<&EngineIssue> = flat
                .iter()
                .filter(|(file, _)| *file != GIT_PSEUDO_FILE && key(file) == path)
                .map(|(_, issue)| *issue)
                .collect();
            let critical_count = issues
                .iter()
                .filter(|i| matches!(i.severity, vigie_engine::types::Severity::Error))
                .count();
            let scored = issues
                .iter()
                .copied()
                .filter(|i| is_applicable(category_of(&i.category)))
                .filter(|i| !local_rules::needs_review(&i.rule));
            Some(PackageScore {
                name: name.into(),
                path: path.unwrap_or_default().to_owned().into(),
                file_count: file_count as u32,
                score: overall_score(breakdown(scored), file_count) as u8,
                issue_count: issues.len() as u32,
                critical_count: critical_count as u32,
            })
        })
        .collect()
}
