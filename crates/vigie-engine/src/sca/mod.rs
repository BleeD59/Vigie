//! Analyse des dépendances (SCA) hors ligne : inventaire (lockfiles,
//! manifestes) croisé avec la base OSV locale.
//!
//! Aucun appel réseau, sauf avec la fonctionnalité `online` et l'option
//! `--online` du CLI. Toute impossibilité (base absente ou périmée, lockfile
//! illisible, écosystème non couvert, API injoignable) produit un
//! [`CheckReport`] : jamais un résultat vide silencieux.

pub mod cvss;
pub mod inventory;
pub mod lockfile;
#[cfg(feature = "online")]
pub mod online;
pub mod osv;
pub mod reach;
pub mod version;

use std::collections::BTreeSet;
use std::path::Path;

pub use inventory::Dependency;
use osv::Vuln;

use crate::category::Category;
use crate::kb::{self, BaseState, Bases};
use crate::types::{CheckReport, CheckStatus, FileInput, Issue, Severity};

/// Identifiants des contrôles SCA.
pub const CHECK_OSV: &str = "sca-osv";
pub const CHECK_LOCKFILES: &str = "sca-lockfiles";
pub const CHECK_OUTDATED: &str = "sca-outdated";

/// D'où viennent les avis de sécurité.
pub enum AdvisorySource {
    /// Base OSV locale (défaut).
    Local(Bases),
    /// API OSV en ligne (`--online`), base locale en repli.
    #[cfg(feature = "online")]
    Online(Bases),
}

impl AdvisorySource {
    /// Bases locales associées (index de paquets, référentiels…).
    pub fn bases(&self) -> &Bases {
        match self {
            AdvisorySource::Local(bases) => bases,
            #[cfg(feature = "online")]
            AdvisorySource::Online(bases) => bases,
        }
    }
}

impl Default for AdvisorySource {
    fn default() -> Self {
        AdvisorySource::Local(Bases::installed())
    }
}

/// Résultat de l'analyse des dépendances.
#[derive(Debug, Default)]
pub struct ScaOutcome {
    /// (fichier source de la dépendance, relevé).
    pub issues: Vec<(String, Issue)>,
    pub checks: Vec<CheckReport>,
    pub dependencies: Vec<Dependency>,
    /// Avis par dépendance (même ordre que `dependencies`).
    pub advisories: Vec<Vec<Vuln>>,
}

/// Analyse les dépendances du projet.
pub fn audit(
    root: Option<&Path>,
    files: &[FileInput],
    source: &AdvisorySource,
    freshness_days: u32,
    now: u64,
) -> ScaOutcome {
    let inventory = inventory::collect(root, files);
    let mut outcome = ScaOutcome {
        checks: vec![lockfile_check(&inventory)],
        ..ScaOutcome::default()
    };
    let deps = inventory.dependencies;

    let lookup = match source {
        AdvisorySource::Local(bases) => local_lookup(bases, &deps, freshness_days, now),
        #[cfg(feature = "online")]
        AdvisorySource::Online(bases) => match online::lookup(&deps) {
            Ok(found) => Lookup {
                advisories: Some(found),
                check: CheckReport::new(
                    CHECK_OSV,
                    "Vulnérabilités des dépendances (OSV)",
                    CheckStatus::Done,
                    "API OSV en ligne (--online)",
                ),
            },
            Err(error) => {
                let mut local = local_lookup(bases, &deps, freshness_days, now);
                if local.check.status == CheckStatus::Done {
                    local.check.status = CheckStatus::Degraded;
                }
                local.check.detail = format!(
                    "API OSV injoignable ({error}) ; repli : {}",
                    local.check.detail
                );
                local
            }
        },
    };
    outcome.checks.push(lookup.check);
    let (check, outdated) = outdated_check(source.bases(), &deps, freshness_days, now);
    outcome.checks.push(check);
    outcome.issues.extend(outdated);

    let advisories = lookup
        .advisories
        .unwrap_or_else(|| vec![Vec::new(); deps.len()]);
    let imports = reach::Imports::collect(files);
    for (dep, vulns) in deps.iter().zip(&advisories) {
        if let Some(issue) = to_issue(dep, vulns, imports.reach(dep)) {
            outcome.issues.push((dep.source.clone(), issue));
        }
    }
    outcome.dependencies = deps;
    outcome.advisories = advisories;
    outcome
}

const OUTDATED_LABEL: &str = "Dépendances obsolètes";

/// Dépendances directes en retard sur la dernière version stable publiée
/// (index de paquets des bases locales). Seules les versions exactes
/// (lockfile, version figée) sont comparées : pour une contrainte (`^1.2`),
/// la version installée peut déjà être la dernière.
fn outdated_check(
    bases: &Bases,
    deps: &[Dependency],
    freshness_days: u32,
    now: u64,
) -> (CheckReport, Vec<(String, Issue)>) {
    use crate::supply_chain::{PACKAGES_BASE, PACKAGES_FILE, index::PackageIndex};
    let report =
        |status, detail: String| CheckReport::new(CHECK_OUTDATED, OUTDATED_LABEL, status, detail);
    let direct: Vec<&Dependency> = deps.iter().filter(|d| d.direct && d.resolved).collect();
    if direct.is_empty() {
        return (
            report(
                CheckStatus::Done,
                "aucune dépendance directe à version exacte".into(),
            ),
            Vec::new(),
        );
    }
    let state = bases.state(PACKAGES_BASE, PACKAGES_FILE, freshness_days, now);
    let BaseState::Present { path, stale, .. } = &state else {
        return (
            report(
                CheckStatus::Skipped,
                format!("non vérifié : {}", state.describe(freshness_days)),
            ),
            Vec::new(),
        );
    };
    let index = match PackageIndex::open(path) {
        Ok(index) => index,
        Err(e) => {
            return (
                report(CheckStatus::Skipped, format!("non vérifié : {e}")),
                Vec::new(),
            );
        }
    };

    let mut issues = Vec::new();
    // Comptes distincts : comparées (version connue des deux côtés), absentes
    // du registre (paquet privé, chemin local), versions non comparables.
    let (mut compared, mut absent, mut incomparable) = (0usize, 0usize, 0usize);
    let mut uncovered: std::collections::BTreeMap<&str, usize> = Default::default();
    // Fichiers des dépendances non comparées : s'ils sont tous exclus par
    // `.vigieignore` (jeux de test), le contrôle est complet (`IgnoreFile::settle`).
    let mut uncovered_files: BTreeSet<String> = BTreeSet::new();
    for dep in direct {
        if !index.latest_covers(&dep.ecosystem) {
            *uncovered.entry(dep.ecosystem.as_str()).or_default() += 1;
            uncovered_files.insert(dep.source.clone());
            continue;
        }
        let latest = match index.latest(&dep.ecosystem, &dep.name) {
            Ok(Some(latest)) => latest,
            // Paquet absent du registre (privé, chemin local) : rien à comparer.
            Ok(None) => {
                absent += 1;
                continue;
            }
            Err(e) => {
                return (
                    report(CheckStatus::Degraded, format!("index illisible : {e}")),
                    issues,
                );
            }
        };
        let order = version::compare(&dep.ecosystem, &dep.version, &latest);
        if order.is_none() {
            incomparable += 1;
            continue;
        }
        compared += 1;
        if order == Some(std::cmp::Ordering::Less) {
            issues.push((
                dep.source.clone(),
                Issue {
                    rule: "outdated-dependency".into(),
                    category: Category::Dependencies,
                    severity: Severity::Info,
                    message: format!(
                        "{} ({}) : version {latest} disponible ({})",
                        dep.name, dep.version, dep.ecosystem
                    ),
                    line: 0,
                    column: 0,
                },
            ));
        }
    }
    let stale = if *stale { " ; bases anciennes" } else { "" };
    let mut counts = format!("{compared} dépendance(s) directe(s) comparée(s)");
    if absent > 0 {
        counts.push_str(&format!(", {absent} absente(s) du registre"));
    }
    if incomparable > 0 {
        counts.push_str(&format!(", {incomparable} version(s) non comparable(s)"));
    }
    let check = if uncovered.is_empty() {
        report(
            CheckStatus::Done,
            format!("{counts}, {} en retard{stale}", issues.len()),
        )
    } else {
        let missing: Vec<String> = uncovered
            .iter()
            .map(|(eco, n)| format!("{eco} ({n})"))
            .collect();
        report(
            CheckStatus::Degraded,
            format!(
                "{counts} ; dernières versions inconnues des bases pour : {}{stale}",
                missing.join(", ")
            ),
        )
        .with_paths(uncovered_files.into_iter().collect())
    };
    (check, issues)
}

struct Lookup {
    /// `None` : contrôle non effectué.
    advisories: Option<Vec<Vec<Vuln>>>,
    check: CheckReport,
}

fn local_lookup(bases: &Bases, deps: &[Dependency], freshness_days: u32, now: u64) -> Lookup {
    const LABEL: &str = "Vulnérabilités des dépendances (OSV)";
    if deps.is_empty() {
        return Lookup {
            advisories: Some(Vec::new()),
            check: CheckReport::new(
                CHECK_OSV,
                LABEL,
                CheckStatus::Done,
                "aucune dépendance détectée",
            ),
        };
    }
    let state = bases.state(kb::OSV_BASE, kb::OSV_FILE, freshness_days, now);
    let skipped = |detail: String| Lookup {
        advisories: None,
        check: CheckReport::new(CHECK_OSV, LABEL, CheckStatus::Skipped, detail),
    };
    let BaseState::Present {
        path,
        stale,
        ecosystems,
        ..
    } = &state
    else {
        return skipped(format!(
            "contrôle non effectué : {} ({} dépendances non vérifiées)",
            state.describe(freshness_days),
            deps.len()
        ));
    };
    let db = match osv::LocalDb::open(path) {
        Ok(db) => db,
        Err(e) => return skipped(format!("contrôle non effectué : {e}")),
    };
    let mut advisories = Vec::with_capacity(deps.len());
    let mut uncovered = BTreeSet::new();
    for dep in deps {
        if !ecosystems.iter().any(|e| e == &dep.ecosystem) {
            uncovered.insert(dep.ecosystem.clone());
            advisories.push(Vec::new());
            continue;
        }
        match db.lookup(&dep.ecosystem, &dep.name, &dep.version) {
            Ok(found) => advisories.push(found),
            Err(e) => return skipped(format!("contrôle non effectué : base OSV illisible ({e})")),
        }
    }
    let mut detail = state.describe(freshness_days);
    let mut status = if *stale {
        CheckStatus::Degraded
    } else {
        CheckStatus::Done
    };
    if !uncovered.is_empty() {
        status = CheckStatus::Degraded;
        let list: Vec<String> = uncovered.into_iter().collect();
        detail.push_str(&format!(
            " ; écosystèmes absents de la base, non vérifiés : {}",
            list.join(", ")
        ));
    }
    Lookup {
        advisories: Some(advisories),
        check: CheckReport::new(CHECK_OSV, LABEL, status, detail),
    }
}

fn lockfile_check(inventory: &inventory::Inventory) -> CheckReport {
    const LABEL: &str = "Lecture des lockfiles (dépendances transitives)";
    if !inventory.errors.is_empty() {
        let list: Vec<String> = inventory
            .errors
            .iter()
            .map(|(path, error)| format!("{path} ({error})"))
            .collect();
        return CheckReport::new(
            CHECK_LOCKFILES,
            LABEL,
            CheckStatus::Degraded,
            format!(
                "lockfiles illisibles, dépendances non vérifiées : {}",
                list.join(" ; ")
            ),
        )
        .with_paths(inventory.errors.iter().map(|(p, _)| p.clone()).collect());
    }
    if inventory.lockfiles.is_empty() && !inventory.dependencies.is_empty() {
        return CheckReport::new(
            CHECK_LOCKFILES,
            LABEL,
            CheckStatus::Degraded,
            "aucun lockfile : seules les versions déclarées dans les manifestes sont vérifiées, \
             pas les dépendances transitives",
        );
    }
    CheckReport::new(
        CHECK_LOCKFILES,
        LABEL,
        CheckStatus::Done,
        format!("{} lockfile(s) lu(s)", inventory.lockfiles.len()),
    )
}

/// Gravité Vigie d'une vulnérabilité.
pub fn severity_of(vuln: &Vuln) -> Severity {
    let cvss = vuln.cvss3();
    match (vuln.level().as_deref(), cvss) {
        _ if vuln.is_malicious() => Severity::Error,
        (Some("CRITICAL" | "HIGH"), _) => Severity::Error,
        (Some("MODERATE" | "MEDIUM"), _) => Severity::Warning,
        (Some("LOW"), _) => Severity::Info,
        (_, Some(score)) if score >= 7.0 => Severity::Error,
        (_, Some(score)) if score >= 4.0 => Severity::Warning,
        (_, Some(_)) => Severity::Info,
        // Sans niveau publié, une vulnérabilité connue reste à regarder.
        (_, None) => Severity::Warning,
    }
}

fn rank(severity: &Severity) -> u8 {
    match severity {
        Severity::Info => 0,
        Severity::Warning => 1,
        Severity::Error => 2,
    }
}

/// URL de l'avis (GitHub pour les GHSA, OSV sinon).
pub fn advisory_url(id: &str) -> String {
    if id.starts_with("GHSA") {
        format!("https://github.com/advisories/{id}")
    } else {
        format!("https://osv.dev/vulnerability/{id}")
    }
}

/// Un relevé par dépendance vulnérable : la vulnérabilité la plus grave, le
/// nombre d'autres, la plus petite version corrigée.
fn to_issue(dep: &Dependency, vulns: &[Vuln], reach: reach::Reach) -> Option<Issue> {
    let worst = vulns.iter().max_by_key(|v| rank(&severity_of(v)))?;
    let extra = match vulns.len() - 1 {
        0 => String::new(),
        1 => " (+1 autre)".to_owned(),
        n => format!(" (+{n} autres)"),
    };
    let fixes: Vec<String> = vulns
        .iter()
        .filter_map(|v| v.fixed_above(&dep.ecosystem, &dep.name, &dep.version))
        .collect();
    let fix = fixes
        .iter()
        .max_by(|a, b| version::compare(&dep.ecosystem, a, b).unwrap_or(std::cmp::Ordering::Equal))
        .map(|f| format!(" · maj: {f}"))
        .unwrap_or_default();
    let summary = if worst.summary.trim().is_empty() {
        "vulnérabilité publiée".to_owned()
    } else {
        worst.summary.trim().to_owned()
    };
    let malicious = if worst.is_malicious() {
        let sources = worst.malicious_sources();
        let by = if sources.is_empty() {
            String::new()
        } else {
            format!(" (signalé par : {})", sources.join(", "))
        };
        format!("paquet malveillant{by}, à retirer et à considérer comme compromis : ")
    } else {
        String::new()
    };
    let unconfirmed = if dep.resolved {
        ""
    } else {
        " · à confirmer (version déclarée, pas installée)"
    };
    Some(Issue {
        rule: "vulnerable-dependency".into(),
        category: Category::Dependencies,
        severity: severity_of(worst),
        message: format!(
            "{} ({}): {malicious}{summary} [{}]{extra}{fix}{unconfirmed}{} · doc: {}",
            dep.name,
            dep.version,
            worst.display_id(),
            reach.note(),
            advisory_url(&worst.id)
        ),
        line: 0,
        column: 0,
    })
}

#[cfg(test)]
mod tests;
