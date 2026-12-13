//! Chaîne d'approvisionnement : paquets inexistants (hallucinations de code
//! généré, « slopsquatting »), noms proches de paquets populaires
//! (typosquatting), scripts d'installation, dépendances tirées d'un dépôt
//! git ou d'une URL, lockfiles absents ou non commités.

pub mod index;
pub mod names;

use std::collections::BTreeSet;
use std::path::Path;

use crate::category::Category;
use crate::kb::{BaseState, Bases};
use crate::sca::{Dependency, lockfile};
use crate::types::{CheckReport, CheckStatus, Issue, Severity};

/// Nom de la base et de son fichier.
pub const PACKAGES_BASE: &str = "packages";
pub const PACKAGES_FILE: &str = "packages.sqlite";

pub const CHECK_SLOPSQUATTING: &str = "supply-slopsquatting";
pub const CHECK_LOCAL: &str = "supply-chain";

/// Écosystèmes pour lesquels un index public est construit.
pub const INDEXED: &[&str] = &["npm", "PyPI", "crates.io"];

fn issue(rule: &str, severity: Severity, message: String, line: usize) -> Issue {
    Issue {
        rule: rule.to_owned(),
        category: Category::Dependencies,
        severity,
        message,
        line,
        column: 0,
    }
}

/// Ligne (1-based) de la première occurrence de `needle`, 0 sinon.
fn find_line(text: &str, needle: &str) -> usize {
    text.lines()
        .position(|l| l.contains(needle))
        .map_or(0, |i| i + 1)
}

fn read(root: &Path, relative: &str) -> Option<String> {
    let path = root.join(relative);
    let size = std::fs::metadata(&path).ok()?.len();
    (size <= lockfile::MAX_LOCKFILE_BYTES)
        .then(|| std::fs::read_to_string(path).ok())
        .flatten()
}

/// Résultat de l'analyse de la chaîne d'approvisionnement.
#[derive(Debug, Default)]
pub struct Outcome {
    pub issues: Vec<(String, Issue)>,
    pub checks: Vec<CheckReport>,
}

/// Analyse la chaîne d'approvisionnement de `root` à partir de l'inventaire.
pub fn audit(
    root: Option<&Path>,
    deps: &[Dependency],
    bases: &Bases,
    freshness_days: u32,
    now: u64,
) -> Outcome {
    let mut out = Outcome::default();
    slopsquatting(root, deps, bases, freshness_days, now, &mut out);
    if let Some(root) = root {
        local_checks(root, &mut out);
    } else {
        out.checks.push(CheckReport::new(
            CHECK_LOCAL,
            "Scripts d'installation, dépendances git/URL, lockfiles",
            CheckStatus::Skipped,
            "aucune racine de projet fournie",
        ));
    }
    out
}

/// Le projet déclare-t-il un registre privé (paquets absents de l'index
/// public sans être des hallucinations) ?
fn private_registry(root: Option<&Path>, ecosystem: &str) -> bool {
    let Some(root) = root else { return false };
    match ecosystem {
        "npm" => read(root, ".npmrc").is_some_and(|t| {
            t.lines()
                .any(|l| l.contains("registry=") && !l.contains("registry.npmjs.org"))
        }),
        "PyPI" => ["pip.conf", "requirements.txt", "pyproject.toml"]
            .iter()
            .filter_map(|f| read(root, f))
            .any(|t| {
                t.contains("--index-url")
                    || t.contains("--extra-index-url")
                    || t.contains("[[tool.poetry.source]]")
                    || t.contains("[[tool.uv.index]]")
            }),
        "crates.io" => read(root, ".cargo/config.toml").is_some_and(|t| t.contains("[registries")),
        _ => false,
    }
}

/// Paquet direct inexistant (slopsquatting) ou au nom trompeur
/// (typosquatting) ; `Err` si l'index ne se lit pas.
fn check_package(
    root: Option<&Path>,
    index: &index::PackageIndex,
    dep: &Dependency,
) -> Result<Option<Issue>, String> {
    let text = root.and_then(|r| read(r, &dep.source)).unwrap_or_default();
    let line = find_line(&text, &dep.name);
    if !index.exists(&dep.ecosystem, &dep.name)? {
        let private = dep.name.starts_with('@') || private_registry(root, &dep.ecosystem);
        let (severity, note) = if private {
            (
                Severity::Warning,
                " (registre privé ou portée privée détecté : vérifier qu'il s'agit bien d'un \
                 paquet interne)",
            )
        } else {
            (Severity::Error, "")
        };
        return Ok(Some(issue(
            "hallucinated-package",
            severity,
            format!(
                "Paquet inexistant sur {} : « {} » — possible hallucination (slopsquatting) ; \
                 ne pas l'installer avant d'avoir vérifié le nom exact{note}",
                dep.ecosystem, dep.name
            ),
            line,
        )));
    }
    let key = crate::sca::osv::normalized_name(&dep.ecosystem, &dep.name);
    let popular = index.popular(&dep.ecosystem);
    if popular.contains(&key) {
        return Ok(None);
    }
    Ok(popular
        .iter()
        .find_map(|p| names::resembles(&key, p).map(|why| (p, why)))
        .map(|(target, why)| {
            issue(
                "typosquatted-package",
                Severity::Warning,
                format!(
                    "« {} » ressemble au paquet populaire « {target} » ({}) — typosquatting \
                     possible : vérifier l'éditeur et le nom avant d'installer",
                    dep.name,
                    why.describe()
                ),
                line,
            )
        }))
}

fn slopsquatting(
    root: Option<&Path>,
    deps: &[Dependency],
    bases: &Bases,
    freshness_days: u32,
    now: u64,
    out: &mut Outcome,
) {
    const LABEL: &str = "Paquets inexistants (slopsquatting) et noms trompeurs (typosquatting)";
    let direct: Vec<&Dependency> = deps.iter().filter(|d| d.direct).collect();
    if direct.is_empty() {
        out.checks.push(CheckReport::new(
            CHECK_SLOPSQUATTING,
            LABEL,
            CheckStatus::Done,
            "aucune dépendance directe",
        ));
        return;
    }
    let state = bases.state(PACKAGES_BASE, PACKAGES_FILE, freshness_days, now);
    let BaseState::Present { path, stale, .. } = &state else {
        out.checks.push(CheckReport::new(
            CHECK_SLOPSQUATTING,
            LABEL,
            CheckStatus::Skipped,
            format!(
                "contrôle non effectué : {} ({} dépendances directes non vérifiées)",
                state.describe(freshness_days),
                direct.len()
            ),
        ));
        return;
    };
    let index = match index::PackageIndex::open(path) {
        Ok(index) => index,
        Err(e) => {
            out.checks.push(CheckReport::new(
                CHECK_SLOPSQUATTING,
                LABEL,
                CheckStatus::Skipped,
                format!("contrôle non effectué : {e}"),
            ));
            return;
        }
    };
    let mut uncovered = BTreeSet::new();
    let mut checked = 0;
    for dep in direct {
        if !index.covers(&dep.ecosystem) {
            uncovered.insert(dep.ecosystem.clone());
            continue;
        }
        checked += 1;
        match check_package(root, &index, dep) {
            Ok(Some(found)) => out.issues.push((dep.source.clone(), found)),
            Ok(None) => {}
            Err(e) => {
                out.checks.push(CheckReport::new(
                    CHECK_SLOPSQUATTING,
                    LABEL,
                    CheckStatus::Skipped,
                    format!("contrôle non effectué : index illisible ({e})"),
                ));
                return;
            }
        }
    }
    let mut detail = format!(
        "{checked} dépendances directes vérifiées ; {}",
        state.describe(freshness_days)
    );
    let mut status = if *stale {
        CheckStatus::Degraded
    } else {
        CheckStatus::Done
    };
    if !uncovered.is_empty() {
        status = CheckStatus::Degraded;
        let list: Vec<String> = uncovered.into_iter().collect();
        detail.push_str(&format!(
            " ; écosystèmes sans index public, non vérifiés : {}",
            list.join(", ")
        ));
    }
    out.checks
        .push(CheckReport::new(CHECK_SLOPSQUATTING, LABEL, status, detail));
}

/// Fichiers de dépendances du projet (chemins relatifs), hors dépendances
/// installées.
fn dependency_files(root: &Path) -> Vec<String> {
    const SKIP: &[&str] = &[
        "node_modules",
        ".git",
        "target",
        "vendor",
        ".venv",
        "venv",
        "dist",
        "build",
    ];
    let mut out = Vec::new();
    let walker = ignore::WalkBuilder::new(root)
        .hidden(false)
        .git_ignore(false)
        .ignore(false)
        .max_depth(Some(8))
        .filter_entry(|e| {
            !(e.file_type().is_some_and(|t| t.is_dir())
                && e.file_name().to_str().is_some_and(|n| SKIP.contains(&n)))
        })
        .build();
    for entry in walker.flatten() {
        if !entry.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(root) else {
            continue;
        };
        let rel = rel.to_string_lossy().replace('\\', "/");
        let name = rel.rsplit('/').next().unwrap_or(&rel);
        if matches!(
            name,
            "package.json" | "requirements.txt" | "pyproject.toml" | "Cargo.toml" | "go.mod"
        ) || lockfile::is_lockfile(name)
        {
            out.push(rel);
        }
    }
    out.sort();
    out
}

fn dir_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(d, _)| d)
}

/// Un lockfile de la famille de `manifest` existe-t-il dans son dossier ou un
/// dossier parent (racine d'un workspace) ?
fn has_lockfile(files: &[String], manifest: &str, locks: &[&str]) -> bool {
    let mut dir = dir_of(manifest).to_owned();
    loop {
        if locks.iter().any(|lock| {
            let candidate = if dir.is_empty() {
                (*lock).to_owned()
            } else {
                format!("{dir}/{lock}")
            };
            files.contains(&candidate)
        }) {
            return true;
        }
        if dir.is_empty() {
            return false;
        }
        dir = dir_of(&dir).to_owned();
    }
}

const NPM_LOCKS: &[&str] = &[
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
    "bun.lockb",
];
const PY_LOCKS: &[&str] = &["poetry.lock", "uv.lock", "Pipfile.lock", "pdm.lock"];

/// Spécification de version npm qui désigne un dépôt git, une URL ou un
/// fichier local plutôt qu'une version publiée.
fn npm_spec_is_url(spec: &str) -> bool {
    let s = spec.trim();
    [
        "git+",
        "git:",
        "git@",
        "github:",
        "gitlab:",
        "bitbucket:",
        "http:",
        "https:",
        "file:",
        "link:",
    ]
    .iter()
    .any(|p| s.starts_with(p))
        || (s.contains('/') && !s.starts_with('@') && !s.starts_with("npm:") && !s.contains(' '))
}

fn local_checks(root: &Path, out: &mut Outcome) {
    let files = dependency_files(root);
    for file in &files {
        let name = file.rsplit('/').next().unwrap_or(file);
        let Some(text) = read(root, file) else {
            continue;
        };
        let issues = match name {
            "package.json" => package_json_issues(&files, file, &text),
            "requirements.txt" => requirements_issues(&text),
            "pyproject.toml" => pyproject_issues(&files, file, &text),
            "Cargo.toml" => cargo_git_issues(&text),
            "go.mod" => go_mod_issues(&files, file, &text),
            "package-lock.json" | "npm-shrinkwrap.json" => {
                lockfile_scripts_issue(&text).into_iter().collect()
            }
            _ => Vec::new(),
        };
        out.issues
            .extend(issues.into_iter().map(|issue| (file.clone(), issue)));
    }

    // Lockfiles non commités (dépôt git uniquement).
    let mut detail = format!("{} fichiers de dépendances examinés", files.len());
    match tracked_files(root) {
        Some(tracked) => {
            let untracked = files
                .iter()
                .filter(|f| lockfile::is_lockfile(f) && !tracked.contains(f.as_str()));
            for file in untracked {
                out.issues.push((file.clone(), uncommitted_lockfile()));
            }
        }
        None => detail.push_str(" ; pas de dépôt git : lockfiles non commités non vérifiés"),
    }
    out.checks.push(CheckReport::new(
        CHECK_LOCAL,
        "Scripts d'installation, dépendances git/URL, lockfiles",
        CheckStatus::Done,
        detail,
    ));
}

fn uncommitted_lockfile() -> Issue {
    issue(
        "uncommitted-lockfile",
        Severity::Warning,
        "Lockfile présent mais non commité : la CI et les autres développeurs \
         installent des versions différentes ; commitez-le"
            .to_owned(),
        0,
    )
}

/// `package.json` : scripts d'installation, dépendances git/URL, lockfile.
fn package_json_issues(files: &[String], file: &str, text: &str) -> Vec<Issue> {
    let Ok(json) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let mut issues = Vec::new();
    for hook in ["preinstall", "install", "postinstall"] {
        if let Some(cmd) = json["scripts"][hook].as_str() {
            issues.push(issue(
                "install-script",
                Severity::Warning,
                format!(
                    "Script « {hook} » exécuté à chaque installation (`{}`) — vecteur classique \
                     d'attaque de la chaîne d'approvisionnement ; préférez une commande explicite",
                    cmd.chars().take(80).collect::<String>()
                ),
                find_line(text, &format!("\"{hook}\"")),
            ));
        }
    }
    let sections = ["dependencies", "devDependencies", "optionalDependencies"]
        .into_iter()
        .filter_map(|section| json[section].as_object());
    let mut has_deps = false;
    for map in sections {
        has_deps |= !map.is_empty();
        let from_url = map
            .iter()
            .filter_map(|(dep, spec)| Some((dep, spec.as_str()?)))
            .filter(|(_, spec)| npm_spec_is_url(spec));
        for (dep, spec) in from_url {
            issues.push(issue(
                "dependency-from-url",
                Severity::Warning,
                format!(
                    "« {dep} » vient d'un dépôt git, d'une URL ou d'un fichier (`{spec}`) : \
                     ni version publiée ni avis de sécurité ; épinglez un commit ou publiez le paquet"
                ),
                find_line(text, &format!("\"{dep}\"")),
            ));
        }
    }
    if has_deps && !has_lockfile(files, file, NPM_LOCKS) {
        issues.push(issue(
            "missing-lockfile",
            Severity::Warning,
            "Aucun lockfile npm/yarn/pnpm : chaque installation peut résoudre des versions \
             différentes (et nouvelles) des dépendances ; commitez le lockfile"
                .to_owned(),
            0,
        ));
    }
    issues
}

/// `requirements.txt` : dépendances tirées d'une URL ou d'un dépôt git.
fn requirements_issues(text: &str) -> Vec<Issue> {
    text.lines()
        .enumerate()
        .map(|(i, line)| (i, line.split('#').next().unwrap_or("").trim()))
        .filter(|(_, l)| {
            l.starts_with("git+")
                || l.contains(" @ git+")
                || l.contains(" @ http")
                || l.starts_with("http://")
                || l.starts_with("https://")
        })
        .map(|(i, l)| {
            issue(
                "dependency-from-url",
                Severity::Warning,
                format!("Dépendance tirée d'une URL ou d'un dépôt git : `{l}`"),
                i + 1,
            )
        })
        .collect()
}

/// `pyproject.toml` : dépendances déclarées sans lockfile.
fn pyproject_issues(files: &[String], file: &str, text: &str) -> Vec<Issue> {
    let Ok(doc) = toml::from_str::<toml::Value>(text) else {
        return Vec::new();
    };
    let pep621 = doc
        .get("project")
        .and_then(|p| p.get("dependencies"))
        .and_then(toml::Value::as_array)
        .is_some_and(|a| !a.is_empty());
    let poetry = doc
        .get("tool")
        .and_then(|t| t.get("poetry"))
        .and_then(|p| p.get("dependencies"))
        .and_then(toml::Value::as_table)
        .is_some_and(|t| t.keys().any(|k| k != "python"));
    if !(pep621 || poetry) || has_lockfile(files, file, PY_LOCKS) {
        return Vec::new();
    }
    vec![issue(
        "missing-lockfile",
        Severity::Info,
        "Aucun lockfile Python (poetry.lock, uv.lock, Pipfile.lock, pdm.lock) : \
         les versions installées ne sont pas reproductibles"
            .to_owned(),
        0,
    )]
}

/// `Cargo.toml` : dépendances tirées d'un dépôt git.
fn cargo_git_issues(text: &str) -> Vec<Issue> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| line.contains("git =") || line.contains("git="))
        .map(|(i, _)| {
            issue(
                "dependency-from-url",
                Severity::Info,
                "Dépendance Rust tirée d'un dépôt git : épinglez `rev` et surveillez-la \
                 (aucun avis de sécurité crates.io)"
                    .to_owned(),
                i + 1,
            )
        })
        .collect()
}

/// `go.mod` : modules requis sans `go.sum`.
fn go_mod_issues(files: &[String], file: &str, text: &str) -> Vec<Issue> {
    if !text.contains("require") || files.contains(&format!("{}go.sum", prefix(file))) {
        return Vec::new();
    }
    vec![issue(
        "missing-lockfile",
        Severity::Warning,
        "go.sum absent : les sommes de contrôle des modules ne sont pas vérifiées".to_owned(),
        0,
    )]
}

/// Dépendances avec scripts d'installation (package-lock v2/v3).
fn lockfile_scripts_issue(text: &str) -> Option<Issue> {
    let json = serde_json::from_str::<serde_json::Value>(text).ok()?;
    let packages = json["packages"].as_object()?;
    let with_scripts: Vec<&str> = packages
        .iter()
        .filter(|(_, p)| p["hasInstallScript"].as_bool() == Some(true))
        .filter_map(|(k, _)| k.rsplit_once("node_modules/").map(|(_, n)| n))
        .collect();
    if with_scripts.is_empty() {
        return None;
    }
    let shown: Vec<&str> = with_scripts.iter().take(10).copied().collect();
    let more = if with_scripts.len() > shown.len() {
        ", …"
    } else {
        ""
    };
    Some(issue(
        "install-script",
        Severity::Info,
        format!(
            "{} dépendance(s) exécutent un script à l'installation ({}{more}) : \
             envisagez `npm ci --ignore-scripts` et une liste d'autorisations",
            with_scripts.len(),
            shown.join(", "),
        ),
        0,
    ))
}

fn prefix(file: &str) -> String {
    match file.rsplit_once('/') {
        Some((dir, _)) => format!("{dir}/"),
        None => String::new(),
    }
}

/// Fichiers suivis par git (arbre de HEAD), relatifs à `root` ; `None` si
/// `root` n'est pas la racine d'un dépôt lisible.
fn tracked_files(root: &Path) -> Option<std::collections::HashSet<String>> {
    let repo = gix::open(root).ok()?;
    let tree = repo.head_commit().ok()?.tree().ok()?;
    let mut out = std::collections::HashSet::new();
    let mut stack = vec![(tree.id, String::new())];
    while let Some((id, prefix)) = stack.pop() {
        let object = repo.find_object(id).ok()?;
        let tree = object.try_into_tree().ok()?;
        let decoded = tree.decode().ok()?;
        for entry in &decoded.entries {
            let name = entry.filename.to_string();
            let path = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            if entry.mode.is_tree() {
                if !path.ends_with("node_modules") {
                    stack.push((entry.oid.to_owned(), path));
                }
            } else {
                out.insert(path);
            }
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests;
