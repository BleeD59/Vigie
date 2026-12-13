pub mod asvs;
pub mod baas;
pub mod builtins;
pub mod cartography;
pub mod category;
pub mod config;
pub mod dependencies;
pub mod dsl;
pub mod frontend;
pub mod helpers;
pub mod kb;
pub mod language;
pub mod mcp;
pub mod parser;
pub mod paths;
pub mod plugins;
pub mod prod_scope;
pub mod report;
pub mod rules;
pub mod sbom;
pub mod sca;
pub mod score;
pub mod secrets;
pub mod semantic;
pub mod supply_chain;
pub mod types;
pub mod util;

use std::time::{Duration, Instant};

use rayon::prelude::*;

use crate::config::Config;
use crate::language::Language;
use crate::types::{AnalyzeRequest, AnalyzeResponse, CheckReport, CheckStatus, FileResult, Issue};

/// Budget pour l'étape la plus coûteuse (parsing + règles sur tous les
/// fichiers) : sans plafond, un monorepo à plusieurs milliers de fichiers
/// peut bloquer la requête bien au-delà de ce qui reste raisonnable. Coopératif
/// plutôt qu'un `tokio::time::timeout` autour de tout `analyze()` : ce dernier
/// arrêterait juste d'ATTENDRE sans stopper le calcul CPU déjà lancé dans
/// `block_in_place` (rayon continuerait à tourner en arrière-plan pour rien).
/// Ici, chaque fichier vérifie le budget avant de démarrer son propre
/// traitement : le travail déjà en cours va au bout, mais aucun nouveau
/// fichier n'est entamé une fois le budget dépassé.
const ANALYZE_BUDGET: Duration = Duration::from_secs(50);

pub async fn analyze(req: &AnalyzeRequest, config: &Config) -> AnalyzeResponse {
    analyze_with_progress(req, config, &|_, _| {}).await
}

/// Comme [`analyze`], avec une source d'avis de sécurité explicite (base
/// locale d'un dossier donné, ou API en ligne avec la fonctionnalité `online`).
pub async fn analyze_with(
    req: &AnalyzeRequest,
    config: &Config,
    advisories: &sca::AdvisorySource,
) -> AnalyzeResponse {
    run(req, config, advisories, &|_, _| {})
}

/// Comme [`analyze`], en appelant `on_file` après l'analyse de chaque fichier,
/// avec ses relevés propres (hors analyses transverses, faites à la fin).
/// Les fichiers sont analysés en parallèle : `on_file` est appelé depuis les
/// fils de calcul, dans l'ordre où ils se terminent.
/// Langage et symboles d'un fichier, pour l'analyse entre fichiers.
type Symbols = Option<(Language, semantic::FileSymbols)>;

pub async fn analyze_with_progress(
    req: &AnalyzeRequest,
    config: &Config,
    on_file: &(dyn Fn(&str, &[Issue]) + Sync),
) -> AnalyzeResponse {
    run(req, config, &sca::AdvisorySource::default(), on_file)
}

fn run(
    req: &AnalyzeRequest,
    config: &Config,
    advisories: &sca::AdvisorySource,
    on_file: &(dyn Fn(&str, &[Issue]) + Sync),
) -> AnalyzeResponse {
    let mut checks: Vec<CheckReport> = Vec::new();
    // Règles de la base si fournies (data-driven), sinon catalogue compilé.
    let compiled = if config.rule_sources.is_empty() {
        None
    } else {
        Some(dsl::compile(&config.rule_sources)).filter(|c| !c.is_empty())
    };

    let deadline = (!config.no_time_budget).then(|| Instant::now() + ANALYZE_BUDGET);
    let over_budget = || deadline.is_some_and(|deadline| Instant::now() >= deadline);

    let (mut per_file, cross) = tokio::task::block_in_place(|| {
        let computed: Vec<(Symbols, Vec<Issue>)> = req
            .files
            .par_iter()
            .map(|f| {
                // Budget dépassé : on n'entame plus de nouveau fichier, mais on
                // ne coupe pas ceux déjà en cours sur les autres threads.
                if over_budget() {
                    return (None, Vec::new());
                }
                let lang = Language::from_path(&f.path);
                let tree = lang.and_then(|l| parser::parse(&f.code, l));
                let mut issues = match &compiled {
                    Some(set) => dsl::run_all_on(set, &f.code, tree.as_ref(), lang, |id| {
                        config.is_rule_enabled(id)
                    }),
                    None => rules::run_all(&f.code, tree.as_ref(), lang, config),
                };
                // path-based rules (e.g. .env / key files committed)
                issues.extend(rules::run_context(Some(&f.path), None, None, config));
                // Les règles « prod-only » (fiabilité) ne comptent pas sur du
                // code de test/bench/exemple, ni dans les blocs `#[cfg(test)]`.
                prod_scope::retain_prod(&mut issues, &f.path, tree.as_ref(), &f.code, lang);
                // DevOps (Dockerfile / pipelines CI) : ni l'un ni l'autre n'a de
                // langage reconnu, donc routées par nom de fichier plutôt que
                // par la DSL — hors périmètre de `retain_prod` (pas du code).
                issues.extend(rules::run_devops(&f.path, &f.code, config));
                on_file(&f.path, &issues);
                // Seuls les symboles servent à l'analyse entre fichiers : l'arbre
                // est libéré ici, fichier par fichier.
                let symbols = lang.map(|l| (l, semantic::symbols(tree.as_ref(), &f.code, l)));
                (symbols, issues)
            })
            .collect();

        let (symbols, per_file): (Vec<Symbols>, Vec<Vec<Issue>>) = computed.into_iter().unzip();

        let cross = semantic::analyze(&req.files, symbols, config);
        (per_file, cross)
    });

    if over_budget() {
        let skipped = per_file
            .iter()
            .zip(&req.files)
            .filter(|(i, _)| i.is_empty())
            .count();
        checks.push(CheckReport::new(
            "time-budget",
            "Analyse de tous les fichiers",
            CheckStatus::Degraded,
            format!(
                "budget de {}s dépassé sur {} fichiers : rapport partiel (jusqu'à {skipped} fichiers non analysés)",
                ANALYZE_BUDGET.as_secs(),
                req.files.len()
            ),
        ));
    }

    let all_manifests: Vec<(usize, Vec<dependencies::Dependency>)> = req
        .files
        .iter()
        .enumerate()
        .filter_map(|(i, f)| dependencies::manifest::parse(&f.path, &f.code).map(|deps| (i, deps)))
        .collect();

    // Cross-manifest (monorepo) : une même dépendance à versions divergentes
    // entre plusieurs manifests — a besoin de voir TOUS les manifests avant de
    // conclure, donc calculé à part du traitement par-fichier ci-dessous.
    let flat_deps: Vec<(usize, dependencies::Dependency)> = all_manifests
        .iter()
        .flat_map(|(i, deps)| deps.iter().cloned().map(move |d| (*i, d)))
        .collect();
    for (i, issue) in dependencies::to_duplicate_version_issues(&flat_deps) {
        per_file[i].push(issue);
    }
    for (i, deps) in &all_manifests {
        per_file[*i].extend(dependencies::to_wildcard_issues(deps));
    }

    // Vulnérabilités des dépendances : base OSV locale, hors ligne.
    let outcome = sca::audit(
        req.root.as_deref(),
        &req.files,
        advisories,
        config.bases.freshness_days,
        util::date::unix_now(),
    );
    checks.extend(outcome.checks);
    let mut extra_files: Vec<FileResult> = Vec::new();
    for (source, issue) in outcome.issues {
        attach(req, &mut per_file, &mut extra_files, &source, issue);
    }

    // Chaîne d'approvisionnement : slopsquatting, typosquatting, scripts
    // d'installation, dépendances git/URL, lockfiles.
    let supply = supply_chain::audit(
        req.root.as_deref(),
        &outcome.dependencies,
        advisories.bases(),
        config.bases.freshness_days,
        util::date::unix_now(),
    );
    checks.extend(supply.checks);
    for (source, issue) in supply.issues {
        attach(req, &mut per_file, &mut extra_files, &source, issue);
    }

    // Gabarits front-end injectant du HTML brut.
    for (source, issue) in frontend::scan(req.root.as_deref(), &req.files) {
        attach(req, &mut per_file, &mut extra_files, &source, issue);
    }

    // Backends as a Service : RLS Supabase, règles Firebase.
    let baas = baas::audit(req.root.as_deref());
    checks.extend(baas.checks);
    for (source, issue) in baas.issues {
        attach(req, &mut per_file, &mut extra_files, &source, issue);
    }

    // Configurations MCP versionnées (serveurs d'outils des agents).
    let mcp = mcp::audit(req.root.as_deref());
    checks.extend(mcp.checks);
    for (source, issue) in mcp.issues {
        attach(req, &mut per_file, &mut extra_files, &source, issue);
    }

    // Secrets : fichiers du projet (cachés et build compris) et historique git.
    checks.extend(scan_secrets(req, config, &mut per_file, &mut extra_files));

    let mut files: Vec<FileResult> = req
        .files
        .iter()
        .zip(per_file)
        .map(|(f, mut issues)| {
            if let Some(extra) = cross.get(&f.path) {
                issues.extend(extra.iter().cloned());
            }
            FileResult {
                path: f.path.clone(),
                issues,
            }
        })
        .collect();
    files.extend(extra_files);

    // Repo-global git-metadata rules (branch / commit messages).
    if let Some(git) = &req.git {
        let mut meta = rules::run_context(None, git.branch.as_deref(), None, config);
        // Un message par commit, mais une seule remontée par règle : sinon un
        // historique répétitif (ex. 20 commits "wip") écraserait le score bien
        // plus qu'un dépôt avec un seul commit fautif.
        let mut flagged_rules = std::collections::HashSet::new();
        for commit in &git.commits {
            for issue in rules::run_context(None, None, Some(commit), config) {
                if flagged_rules.insert(issue.rule.clone()) {
                    meta.push(issue);
                }
            }
        }
        if !meta.is_empty() {
            files.push(FileResult {
                path: "(git)".to_string(),
                issues: meta,
            });
        }
    }

    let total_issues: usize = files.iter().map(|f| f.issues.len()).sum();
    let score = score::calculate(
        files.iter().flat_map(|f| f.issues.iter()),
        types::analyzed_files(&req.files),
    );

    AnalyzeResponse {
        files,
        total_issues,
        score,
        checks,
    }
}

/// Range un relevé dont le fichier est donné relativement à la racine : dans
/// le fichier analysé correspondant, sinon dans une entrée supplémentaire
/// (lockfile, `.env`, fichier supprimé présent dans l'historique…).
fn attach(
    req: &AnalyzeRequest,
    per_file: &mut [Vec<Issue>],
    extra_files: &mut Vec<FileResult>,
    source: &str,
    issue: Issue,
) {
    let on_disk = req.root.as_deref().map(|root| root.join(source));
    let index = req.files.iter().position(|f| {
        f.path == source || on_disk.as_deref() == Some(std::path::Path::new(&f.path))
    });
    if let Some(i) = index {
        per_file[i].push(issue);
        return;
    }
    // Même forme de chemin que les fichiers fournis : préfixés par la racine
    // (CLI) ou relatifs à elle (app de bureau).
    let prefixed = req.root.as_deref().is_some_and(|root| {
        req.files
            .iter()
            .any(|f| std::path::Path::new(&f.path).starts_with(root))
    });
    let path = match on_disk {
        Some(p) if prefixed => p.display().to_string(),
        _ => source.to_owned(),
    };
    match extra_files.iter_mut().find(|f| f.path == path) {
        Some(file) => file.issues.push(issue),
        None => extra_files.push(FileResult {
            path,
            issues: vec![issue],
        }),
    }
}

/// Secrets du projet et de son historique git. Rend les contrôles effectués.
fn scan_secrets(
    req: &AnalyzeRequest,
    config: &Config,
    per_file: &mut [Vec<Issue>],
    extra_files: &mut Vec<FileResult>,
) -> Vec<CheckReport> {
    let mut checks = Vec::new();
    // Rappel de révocation sur les règles de secrets héritées de Herald.
    for issues in per_file.iter_mut() {
        for issue in issues.iter_mut() {
            if secrets::SECRET_RULES.contains(&issue.rule.as_str())
                && !issue.message.contains(secrets::REVOKE)
            {
                issue.message = format!("{} — {}", issue.message, secrets::REVOKE);
            }
        }
    }
    if !config.is_rule_enabled("secret-detected") {
        return checks;
    }

    let root = req.root.as_deref();
    let current = secrets::scan_files(root, &req.files);
    let mut fingerprints = std::collections::HashSet::new();
    let mut count = 0;
    for (source, found) in &current {
        fingerprints.insert(found.fingerprint());
        // Déjà signalé par une règle de secrets sur la même ligne.
        let on_disk = root.map(|r| r.join(source));
        let duplicate = req
            .files
            .iter()
            .position(|f| {
                f.path == *source || on_disk.as_deref() == Some(std::path::Path::new(&f.path))
            })
            .is_some_and(|i| {
                per_file[i].iter().any(|is| {
                    is.line == found.line && secrets::SECRET_RULES.contains(&is.rule.as_str())
                })
            });
        if !duplicate {
            count += 1;
            attach(
                req,
                per_file,
                extra_files,
                source,
                secrets::to_issue(found, "secret-detected", source, None),
            );
        }
    }
    checks.push(CheckReport::new(
        "secrets-files",
        "Secrets dans les fichiers (cachés, build et sourcemaps compris)",
        CheckStatus::Done,
        format!(
            "{} secret(s) détecté(s), {count} nouveau(x) par rapport aux règles",
            current.len()
        ),
    ));

    const HISTORY: &str = "Secrets dans tout l'historique git";
    if !config.secrets.history {
        checks.push(CheckReport::new(
            "secrets-history",
            HISTORY,
            CheckStatus::Skipped,
            "désactivé par la configuration ([secrets] history = false)",
        ));
        return checks;
    }
    let Some(root) = root else {
        checks.push(CheckReport::new(
            "secrets-history",
            HISTORY,
            CheckStatus::Skipped,
            "aucune racine de projet fournie",
        ));
        return checks;
    };
    let limits = secrets::history::Limits {
        budget: std::time::Duration::from_secs(config.secrets.history_budget_secs),
        ..Default::default()
    };
    match secrets::history::scan(root, limits) {
        Ok(scan) => {
            let mut reported = std::collections::HashSet::new();
            let mut found_in_history = 0;
            for item in &scan.findings {
                let fp = item.found.fingerprint();
                // Encore présent dans les fichiers : déjà signalé.
                if fingerprints.contains(&fp) || !reported.insert(fp) {
                    continue;
                }
                found_in_history += 1;
                let origin = format!("(historique git : commit {}, {})", item.commit, item.path);
                attach(
                    req,
                    per_file,
                    extra_files,
                    &item.path,
                    secrets::to_issue(
                        &item.found,
                        "secret-in-git-history",
                        &item.path,
                        Some(&origin),
                    ),
                );
            }
            let detail = format!(
                "{} commits, {} versions de fichiers lues, {found_in_history} secret(s) \
                    présent(s) uniquement dans l'historique",
                scan.commits, scan.blobs
            );
            checks.push(match scan.partial {
                Some(reason) => CheckReport::new(
                    "secrets-history",
                    HISTORY,
                    CheckStatus::Degraded,
                    format!("{reason} ; {detail}"),
                ),
                None => CheckReport::new("secrets-history", HISTORY, CheckStatus::Done, detail),
            });
        }
        Err(e) => checks.push(CheckReport::new(
            "secrets-history",
            HISTORY,
            CheckStatus::Skipped,
            format!("contrôle non effectué : {e}"),
        )),
    }
    checks
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::types::{FileInput, GitContext};

    fn git_issues(response: &AnalyzeResponse) -> Vec<&Issue> {
        response
            .files
            .iter()
            .find(|f| f.path == "(git)")
            .map(|f| f.issues.iter().collect())
            .unwrap_or_default()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn repeated_wip_commits_flag_the_rule_only_once() {
        let req = AnalyzeRequest {
            files: vec![FileInput {
                path: "a.js".into(),
                code: "const x = 1;".into(),
            }],
            git: Some(GitContext {
                branch: None,
                commits: vec!["wip".into(), "wip: more".into(), "fixup! oops".into()],
            }),
            root: None,
        };
        let res = analyze(&req, &Config::default()).await;
        let wip_hits = git_issues(&res)
            .iter()
            .filter(|i| i.rule == "no-wip-commit")
            .count();
        assert_eq!(
            wip_hits, 1,
            "20 wip-ish commits should not multiply the same rule's penalty"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn branch_and_commit_rules_both_run_from_git_context() {
        let req = AnalyzeRequest {
            files: vec![FileInput {
                path: "a.js".into(),
                code: "const x = 1;".into(),
            }],
            git: Some(GitContext {
                branch: Some("johns-random-branch".into()),
                commits: vec!["feat: add login".into()],
            }),
            root: None,
        };
        let res = analyze(&req, &Config::default()).await;
        let rules: Vec<&str> = git_issues(&res).iter().map(|i| i.rule.as_str()).collect();
        assert!(
            rules.contains(&"branch-naming"),
            "non-conventional branch should be flagged"
        );
        assert!(
            !rules.contains(&"conventional-commit"),
            "conventional commit message should not be flagged"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn no_git_context_means_no_git_metadata_issues() {
        let req = AnalyzeRequest {
            files: vec![FileInput {
                path: "a.js".into(),
                code: "const x = 1;".into(),
            }],
            git: None,
            root: None,
        };
        let res = analyze(&req, &Config::default()).await;
        assert!(res.files.iter().all(|f| f.path != "(git)"));
    }
}
