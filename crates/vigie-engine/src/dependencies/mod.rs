//! Dépendances déclarées dans les manifestes et règles locales associées
//! (versions non figées, versions divergentes). Les vulnérabilités sont
//! traitées hors ligne par `crate::sca`.

pub mod manifest;

use crate::category::Category;
use crate::types::{Issue, Severity as IssueSeverity};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageManager {
    Npm,
    Cargo,
    Pip,
    Go,
}

impl PackageManager {
    pub fn osv_ecosystem(self) -> &'static str {
        match self {
            PackageManager::Npm => "npm",
            PackageManager::Cargo => "crates.io",
            PackageManager::Pip => "PyPI",
            PackageManager::Go => "Go",
        }
    }

    /// Page de documentation du paquet (registre de l'écosystème).
    pub fn doc_url(self, name: &str) -> String {
        match self {
            PackageManager::Npm => format!("https://www.npmjs.com/package/{name}"),
            PackageManager::Cargo => format!("https://crates.io/crates/{name}"),
            PackageManager::Pip => format!("https://pypi.org/project/{name}"),
            PackageManager::Go => format!("https://pkg.go.dev/{name}"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Dependency {
    pub manager: PackageManager,
    pub name: String,
    pub version_spec: String,
}

/// Version non figée (`"*"`, `"latest"`…) : le paquet réellement installé peut
/// changer d'une build à l'autre sans qu'un humain le décide — un risque de
/// chaîne d'approvisionnement distinct d'`outdated-dependency`, qui suppose
/// au contraire une version figée mais dépassée. Vérif purement locale (pas
/// de réseau), donc indépendante de `check_all`/`to_issues`.
pub fn to_wildcard_issues(deps: &[Dependency]) -> Vec<Issue> {
    deps.iter()
        .filter(|d| is_wildcard_spec(&d.version_spec))
        .map(|d| Issue {
            rule: "unpinned-dependency-wildcard".into(),
            category: Category::Dependencies,
            severity: IssueSeverity::Warning,
            message: format!(
                "{} : version non figée ({}) — épingle une version précise pour des builds reproductibles",
                d.name, d.version_spec
            ),
            line: 0,
            column: 0,
        })
        .collect()
}

/// Même dépendance déclarée avec des contraintes de version différentes dans
/// plusieurs manifests d'un même dépôt (monorepo) — un `npm install` à un
/// endroit et un autre ailleurs peuvent résoudre deux versions différentes du
/// même paquet. Vérif purement locale (texte des specs), pas de réseau.
///
/// Limité à Npm/Pip : Cargo (et Go) résolvent TOUJOURS une version unique
/// pour tout le workspace via un lockfile partagé (Cargo.lock/go.sum), donc
/// des contraintes différentes par crate/module n'y sont pas un vrai risque —
/// juste du bruit (37 faux positifs sur le seul workspace ripgrep).
pub fn to_duplicate_version_issues(all: &[(usize, Dependency)]) -> Vec<(usize, Issue)> {
    use std::collections::HashMap;
    let mut by_name: HashMap<&str, Vec<(usize, &str)>> = HashMap::new();
    for (i, d) in all {
        if !matches!(d.manager, PackageManager::Npm | PackageManager::Pip) {
            continue;
        }
        by_name
            .entry(d.name.as_str())
            .or_default()
            .push((*i, d.version_spec.as_str()));
    }

    let mut out = Vec::new();
    for (name, occurrences) in by_name {
        let mut distinct: Vec<&str> = occurrences.iter().map(|(_, v)| *v).collect();
        distinct.sort_unstable();
        distinct.dedup();
        if distinct.len() < 2 {
            continue;
        }
        let versions = distinct.join(", ");
        for (i, _) in &occurrences {
            out.push((
                *i,
                Issue {
                    rule: "duplicate-dependency-version".into(),
                    category: Category::Dependencies,
                    severity: IssueSeverity::Warning,
                    message: format!(
                        "{name} : versions divergentes entre manifests ({versions}) — un même \
                            paquet peut résoudre différemment selon l'endroit du monorepo, \
                            aligne les contraintes"
                    ),
                    line: 0,
                    column: 0,
                },
            ));
        }
    }
    out
}

fn is_wildcard_spec(spec: &str) -> bool {
    let s = spec.trim().trim_start_matches(['^', '~', '=']).trim();
    s.eq_ignore_ascii_case("*") || s.eq_ignore_ascii_case("latest") || s == "x" || s == "x.x.x"
}
