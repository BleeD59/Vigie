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
    for (dep, vulns) in deps.iter().zip(&advisories) {
        if let Some(issue) = to_issue(dep, vulns) {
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
    let mut checked = 0;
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
        checked += 1;
        let latest = match index.latest(&dep.ecosystem, &dep.name) {
            Ok(Some(latest)) => latest,
            // Paquet absent du registre (privé, chemin local) : rien à comparer.
            Ok(None) => continue,
            Err(e) => {
                return (
                    report(CheckStatus::Degraded, format!("index illisible : {e}")),
                    issues,
                );
            }
        };
        if version::compare(&dep.ecosystem, &dep.version, &latest) == Some(std::cmp::Ordering::Less)
        {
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
    let check = if uncovered.is_empty() {
        report(
            CheckStatus::Done,
            format!(
                "{checked} dépendance(s) directe(s) comparée(s), {} en retard{stale}",
                issues.len()
            ),
        )
    } else {
        let missing: Vec<String> = uncovered
            .iter()
            .map(|(eco, n)| format!("{eco} ({n})"))
            .collect();
        report(
            CheckStatus::Degraded,
            format!(
                "{checked} dépendance(s) comparée(s) ; dernières versions inconnues des bases pour : {}{stale}",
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
fn to_issue(dep: &Dependency, vulns: &[Vuln]) -> Option<Issue> {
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
        "paquet malveillant, à retirer et à considérer comme compromis : "
    } else {
        ""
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
            "{} ({}): {malicious}{summary} [{}]{extra}{fix}{unconfirmed} · doc: {}",
            dep.name,
            dep.version,
            worst.display_id(),
            advisory_url(&worst.id)
        ),
        line: 0,
        column: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kb::{BaseEntry, FileEntry, MANIFEST, Manifest};

    fn project(name: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!("vigie-sca-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"dependencies":{"lodash":"4.17.15"}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("package-lock.json"),
            r#"{"lockfileVersion":3,"packages":{"":{"dependencies":{"lodash":"4.17.15"}},
               "node_modules/lodash":{"version":"4.17.15"}}}"#,
        )
        .unwrap();
        root
    }

    fn bases(name: &str, date: u64) -> Bases {
        let dir = std::env::temp_dir().join(format!("vigie-sca-kb-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        osv::tests::build_db(&dir, &[osv::tests::LODASH]);
        let manifest = Manifest {
            format: 1,
            version: "t".into(),
            created: date,
            bases: vec![BaseEntry {
                name: kb::OSV_BASE.into(),
                date,
                source: String::new(),
                ecosystems: vec!["npm".into()],
                files: vec![FileEntry {
                    path: kb::OSV_FILE.into(),
                    sha256: String::new(),
                    ..Default::default()
                }],
            }],
        };
        std::fs::write(
            dir.join(MANIFEST),
            serde_json::to_string(&manifest).unwrap(),
        )
        .unwrap();
        Bases::open(&dir)
    }

    fn check<'a>(outcome: &'a ScaOutcome, id: &str) -> &'a CheckReport {
        outcome.checks.iter().find(|c| c.id == id).unwrap()
    }

    #[test]
    fn missing_base_is_an_explicit_skipped_check_never_silence() {
        let root = project("missing");
        let empty = Bases::open(&root.join("pas-de-bases"));
        let out = audit(
            Some(&root),
            &[],
            &AdvisorySource::Local(empty),
            7,
            1_800_000_000,
        );
        let osv = check(&out, CHECK_OSV);
        assert_eq!(osv.status, CheckStatus::Skipped);
        assert!(
            osv.detail.contains("contrôle non effectué"),
            "{}",
            osv.detail
        );
        assert!(osv.detail.contains("vigie update"));
        assert!(out.issues.is_empty());
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn local_base_finds_the_vulnerable_transitive_version() {
        let root = project("found");
        let now = 1_800_000_000;
        let out = audit(
            Some(&root),
            &[],
            &AdvisorySource::Local(bases("found", now)),
            7,
            now,
        );
        assert_eq!(check(&out, CHECK_OSV).status, CheckStatus::Done);
        assert_eq!(out.issues.len(), 1);
        let (file, issue) = &out.issues[0];
        assert_eq!(file, "package-lock.json");
        assert!(issue.message.contains("CVE-2020-8203"), "{}", issue.message);
        assert!(issue.message.contains("maj: 4.17.19"));
        assert!(matches!(issue.severity, Severity::Error));
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn stale_base_still_checks_but_says_so() {
        let root = project("stale");
        let now = 1_800_000_000;
        let source = AdvisorySource::Local(bases("stale", now - 40 * 86_400));
        let out = audit(Some(&root), &[], &source, 7, now);
        let osv = check(&out, CHECK_OSV);
        assert_eq!(osv.status, CheckStatus::Degraded);
        assert!(osv.detail.contains("plus ancienne que 7 jours"));
        assert_eq!(out.issues.len(), 1);
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn uncovered_ecosystem_is_reported() {
        let root = project("uncovered");
        std::fs::write(root.join("requirements.txt"), "django==3.0.0\n").unwrap();
        let now = 1_800_000_000;
        let out = audit(
            Some(&root),
            &[],
            &AdvisorySource::Local(bases("unc", now)),
            7,
            now,
        );
        let osv = check(&out, CHECK_OSV);
        assert_eq!(osv.status, CheckStatus::Degraded);
        assert!(osv.detail.contains("PyPI"), "{}", osv.detail);
        std::fs::remove_dir_all(&root).ok();
    }

    /// Bases avec un index de paquets connaissant la dernière version npm.
    fn bases_with_latest(name: &str, date: u64, latest: &str) -> Bases {
        use crate::supply_chain::{PACKAGES_BASE, PACKAGES_FILE, index::IndexBuilder};
        let dir =
            std::env::temp_dir().join(format!("vigie-sca-latest-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let list = dir.join("npm-latest.tsv");
        std::fs::write(&list, latest).unwrap();
        let mut b = IndexBuilder::create(&dir.join(PACKAGES_FILE)).unwrap();
        b.add_latest("npm", &list).unwrap();
        b.finish(date).unwrap();
        let manifest = Manifest {
            format: 1,
            version: "t".into(),
            created: date,
            bases: vec![BaseEntry {
                name: PACKAGES_BASE.into(),
                date,
                source: String::new(),
                ecosystems: vec!["npm".into()],
                files: vec![FileEntry {
                    path: PACKAGES_FILE.into(),
                    ..Default::default()
                }],
            }],
        };
        std::fs::write(
            dir.join(MANIFEST),
            serde_json::to_string(&manifest).unwrap(),
        )
        .unwrap();
        Bases::open(&dir)
    }

    #[test]
    fn outdated_direct_dependency_is_reported_with_the_latest_version() {
        let root = project("outdated");
        let now = 1_800_000_000;
        let source = AdvisorySource::Local(bases_with_latest("old", now, "lodash\t4.17.21\n"));
        let out = audit(Some(&root), &[], &source, 7, now);
        let outdated = check(&out, CHECK_OUTDATED);
        assert_eq!(outdated.status, CheckStatus::Done, "{}", outdated.detail);
        let found: Vec<_> = out
            .issues
            .iter()
            .filter(|(_, i)| i.rule == "outdated-dependency")
            .collect();
        assert_eq!(found.len(), 1);
        assert!(
            found[0].1.message.contains("4.17.21"),
            "{}",
            found[0].1.message
        );
        assert!(matches!(found[0].1.severity, Severity::Info));

        // À jour : aucun constat.
        let source = AdvisorySource::Local(bases_with_latest("new", now, "lodash\t4.17.15\n"));
        let out = audit(Some(&root), &[], &source, 7, now);
        assert!(
            out.issues
                .iter()
                .all(|(_, i)| i.rule != "outdated-dependency")
        );
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn outdated_check_is_partial_for_uncovered_ecosystems_and_skipped_without_bases() {
        let root = project("outdated-unc");
        std::fs::write(root.join("requirements.txt"), "django==3.0.0\n").unwrap();
        let now = 1_800_000_000;
        let source = AdvisorySource::Local(bases_with_latest("unc", now, "lodash\t4.17.21\n"));
        let out = audit(Some(&root), &[], &source, 7, now);
        let outdated = check(&out, CHECK_OUTDATED);
        assert_eq!(outdated.status, CheckStatus::Degraded);
        assert!(outdated.detail.contains("PyPI"), "{}", outdated.detail);
        assert_eq!(outdated.paths, vec!["requirements.txt".to_owned()]);

        let empty = Bases::open(&root.join("pas-de-bases"));
        let out = audit(Some(&root), &[], &AdvisorySource::Local(empty), 7, now);
        assert_eq!(check(&out, CHECK_OUTDATED).status, CheckStatus::Skipped);
        std::fs::remove_dir_all(&root).ok();
    }
}
