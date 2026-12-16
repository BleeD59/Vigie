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
pub mod prompt;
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
use crate::types::{
    AnalyzeRequest, AnalyzeResponse, CheckReport, CheckStatus, FileInput, FileResult, Issue,
};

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

/// Relevés propres d'un fichier et ses symboles (analyse entre fichiers).
fn analyze_file(
    f: &FileInput,
    compiled: Option<&dsl::CompiledRules>,
    config: &Config,
    on_file: &(dyn Fn(&str, &[Issue]) + Sync),
) -> (Symbols, Vec<Issue>) {
    let lang = Language::from_path(&f.path);
    let tree = lang.and_then(|l| parser::parse(&f.code, l));
    let mut issues = match compiled {
        Some(set) => dsl::run_all_on(set, &f.code, tree.as_ref(), lang, |id| {
            config.is_rule_enabled(id)
        }),
        None => rules::run_all(&f.code, tree.as_ref(), lang, config),
    };
    // path-based rules (e.g. .env / key files committed)
    issues.extend(rules::run_context(Some(&f.path), None, None, config));
    // Les règles « prod-only » (fiabilité) ne comptent pas sur du code de
    // test/bench/exemple, ni dans les blocs `#[cfg(test)]`.
    prod_scope::retain_prod(&mut issues, &f.path, tree.as_ref(), &f.code, lang);
    // DevOps (Dockerfile / pipelines CI) : ni l'un ni l'autre n'a de langage
    // reconnu, donc routées par nom de fichier plutôt que par la DSL — hors
    // périmètre de `retain_prod` (pas du code).
    issues.extend(rules::run_devops(&f.path, &f.code, config));
    on_file(&f.path, &issues);
    // Seuls les symboles servent à l'analyse entre fichiers : l'arbre est
    // libéré ici, fichier par fichier.
    let symbols = lang.map(|l| (l, semantic::symbols(tree.as_ref(), &f.code, l)));
    (symbols, issues)
}

/// Relevés en cours de constitution : par fichier analysé, plus les fichiers
/// non analysés (lockfiles, historique…) et les contrôles effectués.
struct Collected<'r> {
    req: &'r AnalyzeRequest,
    per_file: Vec<Vec<Issue>>,
    extra_files: Vec<FileResult>,
    checks: Vec<CheckReport>,
}

impl Collected<'_> {
    fn attach_all(&mut self, issues: Vec<(String, Issue)>) {
        for (source, issue) in issues {
            attach(
                self.req,
                &mut self.per_file,
                &mut self.extra_files,
                &source,
                issue,
            );
        }
    }

    /// Dépendances : versions divergentes entre manifests (monorepo) et
    /// contraintes génériques.
    fn manifests(&mut self) {
        let all: Vec<(usize, Vec<dependencies::Dependency>)> = self
            .req
            .files
            .iter()
            .enumerate()
            .filter_map(|(i, f)| dependencies::manifest::parse(&f.path, &f.code).map(|d| (i, d)))
            .collect();
        // Une même dépendance à versions divergentes entre plusieurs
        // manifests : il faut les voir TOUS avant de conclure.
        let flat: Vec<(usize, dependencies::Dependency)> = all
            .iter()
            .flat_map(|(i, deps)| deps.iter().cloned().map(move |d| (*i, d)))
            .collect();
        for (i, issue) in dependencies::to_duplicate_version_issues(&flat) {
            self.per_file[i].push(issue);
        }
        for (i, deps) in &all {
            self.per_file[*i].extend(dependencies::to_wildcard_issues(deps));
        }
    }

    /// Analyses du projet entier : vulnérabilités, chaîne d'approvisionnement,
    /// gabarits front-end, BaaS, MCP.
    fn project_audits(&mut self, config: &Config, advisories: &sca::AdvisorySource) {
        let root = self.req.root.as_deref();
        let freshness = config.bases.freshness_days;
        // Vulnérabilités des dépendances : base OSV locale, hors ligne.
        let outcome = sca::audit(
            root,
            &self.req.files,
            advisories,
            freshness,
            util::date::unix_now(),
        );
        self.checks.extend(outcome.checks);
        self.attach_all(outcome.issues);
        // Slopsquatting, typosquatting, scripts d'installation, git/URL, lockfiles.
        let supply = supply_chain::audit(
            root,
            &outcome.dependencies,
            advisories.bases(),
            freshness,
            util::date::unix_now(),
        );
        self.checks.extend(supply.checks);
        self.attach_all(supply.issues);
        // Gabarits front-end injectant du HTML brut.
        self.attach_all(frontend::scan(root, &self.req.files));
        // Backends as a Service : RLS Supabase, règles Firebase.
        let baas = baas::audit(root);
        self.checks.extend(baas.checks);
        self.attach_all(baas.issues);
        // Configurations MCP versionnées (serveurs d'outils des agents).
        let mcp = mcp::audit(root);
        self.checks.extend(mcp.checks);
        self.attach_all(mcp.issues);
    }
}

/// Règles des métadonnées git (branche, messages de commit) : une seule
/// remontée par règle, sinon un historique répétitif (20 commits « wip »)
/// écraserait la note bien plus qu'un seul commit fautif.
fn git_metadata(git: &types::GitContext, config: &Config) -> Option<FileResult> {
    let mut meta = rules::run_context(None, git.branch.as_deref(), None, config);
    let mut flagged_rules = std::collections::HashSet::new();
    for commit in &git.commits {
        for issue in rules::run_context(None, None, Some(commit), config) {
            if flagged_rules.insert(issue.rule.clone()) {
                meta.push(issue);
            }
        }
    }
    (!meta.is_empty()).then(|| FileResult {
        path: "(git)".to_string(),
        issues: meta,
    })
}

fn run(
    req: &AnalyzeRequest,
    config: &Config,
    advisories: &sca::AdvisorySource,
    on_file: &(dyn Fn(&str, &[Issue]) + Sync),
) -> AnalyzeResponse {
    // Règles de la base si fournies (data-driven), sinon catalogue compilé.
    let compiled = if config.rule_sources.is_empty() {
        None
    } else {
        Some(dsl::compile(&config.rule_sources)).filter(|c| !c.is_empty())
    };

    let deadline = (!config.no_time_budget).then(|| Instant::now() + ANALYZE_BUDGET);
    let over_budget = || deadline.is_some_and(|deadline| Instant::now() >= deadline);

    let (per_file, cross, skipped, truncated) = tokio::task::block_in_place(|| {
        // Résumés des fonctions Python : suivi des données d'un fichier à l'autre.
        // Les résumés ne prennent que la moitié du budget : au-delà, les
        // fichiers restants ne sont pas résumés (suivi entre fichiers partiel)
        // mais restent analysés.
        let half = deadline.map(|d| d - ANALYZE_BUDGET / 2);
        let py = builtins::security::flow::summarize_until(&req.files, half);
        // `None` : fichier non entamé (budget dépassé). Distinct d'un fichier
        // analysé sans constat, pour compter exactement les fichiers sautés.
        let computed: Vec<Option<(Symbols, Vec<Issue>, bool)>> = req
            .files
            .par_iter()
            .map(|f| {
                // Budget dépassé : on n'entame plus de nouveau fichier, mais on
                // ne coupe pas ceux déjà en cours sur les autres threads.
                if over_budget() {
                    return None;
                }
                Some(builtins::security::flow::with_summaries(
                    py.clone(),
                    &f.path,
                    || {
                        builtins::security::flow::take_truncated();
                        let (symbols, issues) = analyze_file(f, compiled.as_ref(), config, on_file);
                        (symbols, issues, builtins::security::flow::take_truncated())
                    },
                ))
            })
            .collect();
        let skipped = computed.iter().filter(|c| c.is_none()).count();
        let truncated: Vec<String> = computed
            .iter()
            .zip(&req.files)
            .filter(|(c, _)| c.as_ref().is_some_and(|c| c.2))
            .map(|(_, f)| f.path.clone())
            .collect();
        let (symbols, per_file): (Vec<Symbols>, Vec<Vec<Issue>>) = computed
            .into_iter()
            .map(|c| c.map(|(s, i, _)| (s, i)).unwrap_or_default())
            .unzip();
        let cross = semantic::analyze(&req.files, symbols, config);
        (per_file, cross, skipped, truncated)
    });

    let mut collected = Collected {
        req,
        per_file,
        extra_files: Vec::new(),
        checks: Vec::new(),
    };
    if skipped > 0 || over_budget() {
        // Budget dépassé sans fichier sauté : tous les fichiers sont analysés,
        // mais les résumés entre fichiers ont pu être tronqués.
        let what = if skipped > 0 {
            format!("{skipped} fichier(s) non analysé(s)")
        } else {
            "tous les fichiers analysés, suivi entre fichiers possiblement incomplet".to_owned()
        };
        collected.checks.push(CheckReport::new(
            "time-budget",
            "Analyse de tous les fichiers",
            CheckStatus::Degraded,
            format!(
                "budget de {}s dépassé sur {} fichiers : rapport partiel ({what})",
                ANALYZE_BUDGET.as_secs(),
                req.files.len()
            ),
        ));
    }
    if !truncated.is_empty() {
        collected.checks.push(
            CheckReport::new(
                "flow-budget",
                "Analyse de flux complète",
                CheckStatus::Degraded,
                format!(
                    "analyse de flux arrêtée avant la fin (budget d'étapes) dans {} fichier(s) : \
                     constats d'injection possiblement manquants",
                    truncated.len()
                ),
            )
            .with_paths(truncated),
        );
    }
    collected.manifests();
    collected.project_audits(config, advisories);
    // Secrets : fichiers du projet (cachés et build compris) et historique git.
    let secret_checks = scan_secrets(
        req,
        config,
        &mut collected.per_file,
        &mut collected.extra_files,
    );
    let Collected {
        per_file,
        extra_files,
        mut checks,
        ..
    } = collected;
    checks.extend(secret_checks);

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
    files.extend(req.git.as_ref().and_then(|git| git_metadata(git, config)));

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
    // Rappel de révocation sur les règles de secrets historiques.
    let legacy = per_file
        .iter_mut()
        .flatten()
        .filter(|i| secrets::SECRET_RULES.contains(&i.rule.as_str()));
    for issue in legacy {
        if !issue.message.contains(secrets::REVOKE) {
            issue.message = format!("{} — {}", issue.message, secrets::REVOKE);
        }
    }
    if !config.is_rule_enabled("secret-detected") {
        return Vec::new();
    }
    let (check, fingerprints) = file_secrets(req, per_file, extra_files);
    vec![
        check,
        history_secrets(req, config, &fingerprints, per_file, extra_files),
    ]
}

/// Secrets des fichiers du projet non déjà signalés par une règle ; rend le
/// contrôle et les empreintes des secrets trouvés.
fn file_secrets(
    req: &AnalyzeRequest,
    per_file: &mut [Vec<Issue>],
    extra_files: &mut Vec<FileResult>,
) -> (CheckReport, std::collections::HashSet<u64>) {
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
            let issue = secrets::to_issue(found, "secret-detected", source, None);
            attach(req, per_file, extra_files, source, issue);
        }
    }
    let check = CheckReport::new(
        "secrets-files",
        "Secrets dans les fichiers (cachés, build et sourcemaps compris)",
        CheckStatus::Done,
        format!(
            "{} secret(s) détecté(s), {count} nouveau(x) par rapport aux règles",
            current.len()
        ),
    );
    (check, fingerprints)
}

/// Secrets présents uniquement dans l'historique git.
fn history_secrets(
    req: &AnalyzeRequest,
    config: &Config,
    in_files: &std::collections::HashSet<u64>,
    per_file: &mut [Vec<Issue>],
    extra_files: &mut Vec<FileResult>,
) -> CheckReport {
    const ID: &str = "secrets-history";
    const HISTORY: &str = "Secrets dans tout l'historique git";
    let skipped = |detail: String| CheckReport::new(ID, HISTORY, CheckStatus::Skipped, detail);
    if !config.secrets.history {
        return skipped("désactivé par la configuration ([secrets] history = false)".into());
    }
    let Some(root) = req.root.as_deref() else {
        return skipped("aucune racine de projet fournie".into());
    };
    let limits = secrets::history::Limits {
        budget: std::time::Duration::from_secs(config.secrets.history_budget_secs),
        ..Default::default()
    };
    let scan = match secrets::history::scan(root, limits) {
        Ok(scan) => scan,
        Err(e) => return skipped(format!("contrôle non effectué : {e}")),
    };
    let mut reported = std::collections::HashSet::new();
    let mut found_in_history = 0;
    for item in &scan.findings {
        let fp = item.found.fingerprint();
        // Encore présent dans les fichiers : déjà signalé.
        if in_files.contains(&fp) || !reported.insert(fp) {
            continue;
        }
        found_in_history += 1;
        let origin = format!("(historique git : commit {}, {})", item.commit, item.path);
        let issue = secrets::to_issue(
            &item.found,
            "secret-in-git-history",
            &item.path,
            Some(&origin),
        );
        attach(req, per_file, extra_files, &item.path, issue);
    }
    let detail = format!(
        "{} commits, {} versions de fichiers lues, {found_in_history} secret(s) présent(s) \
         uniquement dans l'historique",
        scan.commits, scan.blobs
    );
    match scan.partial {
        Some(reason) => CheckReport::new(
            ID,
            HISTORY,
            CheckStatus::Degraded,
            format!("{reason} ; {detail}"),
        ),
        None => CheckReport::new(ID, HISTORY, CheckStatus::Done, detail),
    }
}

#[cfg(test)]
mod tests;
