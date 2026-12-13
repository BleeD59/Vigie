//! Alertes CVE : dépendances du projet (versions installées lues dans les
//! lockfiles, sinon déclarées dans les manifestes), croisées avec la **base
//! OSV locale** installée par `vigie update` (aucun accès réseau).
//!
//! L'inventaire et la base viennent du moteur (`vigie_engine::sca`), partagés
//! avec le CLI. Sans base installée, la vérification échoue avec un message
//! explicite (jamais une liste vide silencieuse).

use std::path::Path;

use gpui::SharedString;
use vigie_engine::kb::{self, BaseState, Bases};
use vigie_engine::sca::osv::{LocalDb, Vuln};
use vigie_engine::sca::{inventory, lockfile};
use vigie_engine::types::FileInput;

use crate::model::{Advisory, Severity};

pub use vigie_engine::sca::Dependency;
pub use vigie_engine::util::date::{date_label, unix_now};

/// Dépendances du projet, directes et transitives, sans doublon. Celles d'un
/// fichier exclu par `.vigieignore` (jeu de test volontairement vulnérable…)
/// sont écartées, comme leurs constats dans le rapport du moteur.
pub fn dependencies(root: &Path, files: &[FileInput]) -> Vec<Dependency> {
    let ignore = vigie_engine::report::IgnoreFile::load(root, unix_now());
    without_ignored(inventory::collect(Some(root), files).dependencies, &ignore)
}

/// Retire les dépendances dont le fichier source est exclu pour la règle
/// `vulnerable-dependency` (ou toutes les règles). Une exclusion par
/// empreinte ne vise qu'un constat précis : elle n'écarte pas un paquet.
fn without_ignored(
    deps: Vec<Dependency>,
    ignore: &vigie_engine::report::IgnoreFile,
) -> Vec<Dependency> {
    deps.into_iter()
        .filter(|dep| {
            ignore
                .find("vulnerable-dependency", &dep.source, "")
                .is_none()
        })
        .collect()
}

/// Vrai si `path` est un lockfile lu par le moteur.
pub fn is_lockfile(path: &str) -> bool {
    lockfile::is_lockfile(path)
}

/// Vulnérabilités connues des dépendances du projet, depuis la base OSV
/// locale. Erreur explicite si la base est absente ou illisible ; une base
/// périmée est utilisée et signalée par `base_notice`.
pub fn scan(
    project_name: &str,
    project_path: &Path,
    deps: &[Dependency],
) -> Result<Vec<Advisory>, String> {
    if deps.is_empty() {
        return Ok(Vec::new());
    }
    let freshness = vigie_engine::config::DEFAULT_FRESHNESS_DAYS;
    let state = Bases::installed().state(kb::OSV_BASE, kb::OSV_FILE, freshness, unix_now());
    let BaseState::Present { path, .. } = &state else {
        return Err(format!(
            "Vérification non effectuée : {}.",
            state.describe(freshness)
        ));
    };
    let db = LocalDb::open(path)?;
    let mut advisories = Vec::new();
    for dep in deps {
        for vuln in db.lookup(&dep.ecosystem, &dep.name, &dep.version)? {
            advisories.push(to_advisory(&vuln, dep, project_name, project_path));
        }
    }
    advisories.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then(b.cvss.unwrap_or(0.).total_cmp(&a.cvss.unwrap_or(0.)))
            .then(b.published_unix.cmp(&a.published_unix))
    });
    // Un même avis peut être publié par plusieurs sources (GHSA, PYSEC…) sous
    // le même identifiant affiché : une seule ligne, la plus grave (tri).
    let mut seen = std::collections::HashSet::new();
    advisories
        .retain(|a| seen.insert((a.package.clone(), a.installed_version.clone(), a.id.clone())));
    Ok(advisories)
}

/// État de la base OSV locale, pour l'écran Dépendances : `None` si elle est
/// à jour, sinon la phrase à afficher.
pub fn base_notice() -> Option<String> {
    let freshness = vigie_engine::config::DEFAULT_FRESHNESS_DAYS;
    let state = Bases::installed().state(kb::OSV_BASE, kb::OSV_FILE, freshness, unix_now());
    match &state {
        BaseState::Present { stale: false, .. } => None,
        _ => Some(state.describe(freshness)),
    }
}

fn to_advisory(vuln: &Vuln, dep: &Dependency, project_name: &str, project_path: &Path) -> Advisory {
    let cvss = vuln.cvss3();
    let malicious = vuln.is_malicious();
    let severity = match (vuln.level().as_deref(), cvss) {
        _ if malicious => Severity::Critical,
        (Some("CRITICAL" | "HIGH"), _) => Severity::Critical,
        (Some("MODERATE" | "MEDIUM"), _) => Severity::Warning,
        (Some("LOW"), _) => Severity::Info,
        (_, Some(score)) if score >= 7.0 => Severity::Critical,
        (_, Some(score)) if score >= 4.0 => Severity::Warning,
        (_, Some(_)) => Severity::Info,
        // Sans niveau publié, une vulnérabilité connue reste à regarder.
        (_, None) => Severity::Warning,
    };
    let summary = if vuln.summary.trim().is_empty() {
        first_sentence(&vuln.details)
    } else {
        vuln.summary.trim().to_owned()
    };
    let summary = if malicious {
        format!("Paquet malveillant, à retirer et à considérer comme compromis : {summary}")
    } else {
        summary
    };

    Advisory {
        id: vuln.display_id().to_owned().into(),
        osv_id: vuln.id.clone().into(),
        summary: summary.into(),
        severity,
        cvss,
        ecosystem: dep.ecosystem.clone().into(),
        package: dep.name.clone().into(),
        installed_version: dep.version.clone().into(),
        fixed_version: vuln
            .fixed_above(&dep.ecosystem, &dep.name, &dep.version)
            .map(SharedString::from),
        project: project_name.to_owned().into(),
        project_path: project_path.to_path_buf(),
        url: vigie_engine::sca::advisory_url(&vuln.id).into(),
        published_unix: vigie_engine::util::date::parse_rfc3339_date(&vuln.published).unwrap_or(0),
        read: false,
        confirmed: dep.resolved,
        direct: dep.direct,
    }
}

/// La plus haute des versions (comparaison semver, sinon texte) : la version
/// qui corrige toutes les failles d'un paquet.
pub fn highest_version<'a>(versions: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    versions
        .into_iter()
        .max_by(|a, b| match (semver_lenient(a), semver_lenient(b)) {
            (Some(a), Some(b)) => a.cmp(&b),
            _ => a.cmp(b),
        })
}

fn first_sentence(text: &str) -> String {
    let line = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'));
    let line = line.unwrap_or("Vulnérabilité publiée");
    let mut out: String = line.chars().take(180).collect();
    if line.chars().count() > 180 {
        out.push('…');
    }
    out
}

/// `1.2` → `1.2.0`, `v1.2.3` → `1.2.3`.
fn semver_lenient(version: &str) -> Option<semver::Version> {
    let version = version.trim_start_matches('v');
    semver::Version::parse(version).ok().or_else(|| {
        let parts: Vec<&str> = version.split('.').collect();
        match parts.as_slice() {
            [major] => semver::Version::parse(&format!("{major}.0.0")).ok(),
            [major, minor] => semver::Version::parse(&format!("{major}.{minor}.0")).ok(),
            _ => None,
        }
    })
}

// ── Dates ──────────────────────────────────────────────────────────────────

/// « il y a 3 j » jusqu'à une semaine, puis la date (« 12/03/2024 »).
pub fn published_label(at: u64, now: u64) -> String {
    if at == 0 {
        return "date inconnue".to_owned();
    }
    if now.saturating_sub(at) < 7 * 86_400 {
        return crate::time::relative_label(at, now);
    }
    format!("le {}", date_label(at))
}

#[cfg(test)]
mod tests {
    use super::*;
    use vigie_engine::sca::cvss::cvss3_base_score;

    #[test]
    fn cvss_vectors_match_the_specification() {
        assert_eq!(
            cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            Some(9.8)
        );
        assert_eq!(
            cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
            Some(6.1)
        );
        assert_eq!(
            cvss3_base_score("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H"),
            Some(5.9)
        );
        assert_eq!(cvss3_base_score("CVSS:4.0/AV:N"), None);
    }

    #[test]
    fn dates_round_trip() {
        let at = vigie_engine::util::date::parse_rfc3339_date("2024-03-12T15:30:00Z").unwrap();
        assert_eq!(at, 1_710_201_600);
        assert_eq!(published_label(at, at + 30 * 86_400), "le 12/03/2024");
    }

    fn project(name: &str, files: &[(&str, &str)]) -> (std::path::PathBuf, Vec<FileInput>) {
        let root = std::env::temp_dir().join(format!("vigie-deps-{name}-{}", std::process::id()));
        std::fs::remove_dir_all(&root).ok();
        let mut inputs = Vec::new();
        for (path, code) in files {
            let full = root.join(path);
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(&full, code).unwrap();
            if vigie_engine::dependencies::manifest::is_manifest(path) {
                inputs.push(FileInput {
                    path: (*path).into(),
                    code: (*code).into(),
                });
            }
        }
        (root, inputs)
    }

    #[test]
    fn manifest_alone_gives_declared_versions_to_confirm() {
        let (root, files) = project(
            "manifest",
            &[(
                "package.json",
                r#"{"dependencies":{"lodash":"^4.17.15","left-pad":"*","react":"18.2.0","old":">=1.0.0"}}"#,
            )],
        );
        let deps = dependencies(&root, &files);
        std::fs::remove_dir_all(&root).ok();
        let summary: Vec<(&str, &str, bool)> = deps
            .iter()
            .map(|d| (d.name.as_str(), d.version.as_str(), d.resolved))
            .collect();
        assert_eq!(
            summary,
            vec![("lodash", "4.17.15", false), ("react", "18.2.0", true)]
        );
        assert!(deps.iter().all(|d| d.direct && d.source == "package.json"));
    }

    #[test]
    fn lockfile_wins_over_the_manifest_and_adds_transitives() {
        let (root, files) = project(
            "lock",
            &[
                ("package.json", r#"{"dependencies":{"lodash":"^4.17.15"}}"#),
                (
                    "package-lock.json",
                    r#"{"lockfileVersion":3,"packages":{
                        "":{"dependencies":{"lodash":"^4.17.15"}},
                        "node_modules/lodash":{"version":"4.17.21"},
                        "node_modules/minimist":{"version":"1.2.5"}}}"#,
                ),
                ("api/requirements.txt", "requests>=2.0\ndjango==4.2.1\n"),
            ],
        );
        let deps = dependencies(&root, &files);
        std::fs::remove_dir_all(&root).ok();
        let summary: Vec<(&str, &str, bool, bool)> = deps
            .iter()
            .map(|d| (d.name.as_str(), d.version.as_str(), d.direct, d.resolved))
            .collect();
        assert_eq!(
            summary,
            vec![
                // Version installée, pas la borne basse du manifeste.
                ("lodash", "4.17.21", true, true),
                ("minimist", "1.2.5", false, true),
                // `requests>=2.0` ne dit rien de la version installée : écarté.
                ("django", "4.2.1", true, true),
            ]
        );
    }

    #[test]
    fn malicious_packages_are_critical() {
        let vuln: Vuln = serde_json::from_str(
            r#"{"id":"MAL-2025-1234","summary":"Malicious code in evil-pkg (npm)"}"#,
        )
        .unwrap();
        let advisory = to_advisory(&vuln, &lodash("1.0.0"), "demo", Path::new("/tmp/demo"));
        assert_eq!(advisory.severity, Severity::Critical);
        assert!(advisory.summary.starts_with("Paquet malveillant"));
    }

    #[test]
    fn highest_version_compares_semver() {
        assert_eq!(
            highest_version(["4.17.12", "4.17.21", "4.9.0"]),
            Some("4.17.21")
        );
    }

    #[test]
    fn fixed_version_is_the_next_one_above_installed() {
        let vuln: Vuln = serde_json::from_str(
            r#"{"id":"GHSA-1","affected":[{"package":{"name":"lodash","ecosystem":"npm"},
                "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]},
                          {"type":"SEMVER","events":[{"introduced":"3.0.0"},{"fixed":"4.17.12"}]}]}]}"#,
        )
        .unwrap();
        assert_eq!(
            vuln.fixed_above("npm", "lodash", "4.17.15").as_deref(),
            Some("4.17.21")
        );
    }

    #[test]
    fn dependencies_of_ignored_files_are_left_out() {
        let ignore = vigie_engine::report::IgnoreFile::parse(
            concat!(
                "[[ignore]]\nrule = \"*\"\npath = \"tests/fixtures/**\"\n",
                "reason = \"jeux de test\"\nexpires = \"2099-01-01\"\n\n",
                "[[ignore]]\nrule = \"vulnerable-dependency\"\npath = \"Cargo.lock\"\n",
                "fingerprint = \"abc\"\nreason = \"un constat\"\nexpires = \"2099-01-01\"\n",
            ),
            unix_now(),
        );
        let mut fixture = lodash("4.17.15");
        fixture.source = "tests/fixtures/app/package.json".into();
        let mut real = lodash("4.17.15");
        real.source = "Cargo.lock".into();
        let kept = without_ignored(vec![fixture, real], &ignore);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].source, "Cargo.lock");
    }

    fn lodash(version: &str) -> Dependency {
        Dependency {
            ecosystem: "npm".into(),
            name: "lodash".into(),
            version: version.into(),
            direct: true,
            resolved: true,
            source: "package-lock.json".into(),
        }
    }
}
