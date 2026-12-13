//! `.vigieignore` : exclusions **justifiées et datées**.
//!
//! Format TOML, une table `[[ignore]]` par exclusion :
//!
//! ```toml
//! [[ignore]]
//! rule = "secret-detected"        # identifiant de règle, ou "*"
//! path = "tests/fixtures/**"      # motif de chemin (facultatif : tout le projet)
//! fingerprint = "…"               # facultatif : un seul constat précis
//! reason = "Jetons factices des tests d'intégration"   # obligatoire
//! expires = "2027-06-30"          # obligatoire, AAAA-MM-JJ
//! ```
//!
//! Une exclusion sans justification, sans date, mal formée ou expirée n'est
//! **pas** appliquée et le rapport le signale. Les constats exclus restent
//! listés dans le rapport (section « Exclusions appliquées »).

use std::path::Path;

use globset::{Glob, GlobMatcher};
use serde::Deserialize;

use crate::types::{CheckReport, CheckStatus};
use crate::util::date;

pub const FILE_NAME: &str = ".vigieignore";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntry {
    rule: Option<String>,
    path: Option<String>,
    fingerprint: Option<String>,
    reason: Option<String>,
    expires: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    #[serde(default)]
    ignore: Vec<RawEntry>,
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub rule: String,
    pub path: Option<String>,
    matcher: Option<GlobMatcher>,
    pub fingerprint: Option<String>,
    pub reason: String,
    pub expires: String,
}

impl Entry {
    pub fn matches(&self, rule: &str, path: &str, fingerprint: &str) -> bool {
        (self.rule == "*" || self.rule == rule)
            && self.matcher.as_ref().is_none_or(|m| m.is_match(path))
            && self.fingerprint.as_deref().is_none_or(|f| f == fingerprint)
    }
}

#[derive(Debug, Default)]
pub struct IgnoreFile {
    /// Exclusions valides et non expirées.
    pub entries: Vec<Entry>,
    /// Problèmes rencontrés (entrées refusées, expirées, fichier illisible).
    pub problems: Vec<String>,
    pub present: bool,
}

impl IgnoreFile {
    /// Lit `<root>/.vigieignore` (absent = aucune exclusion).
    pub fn load(root: &Path, today: u64) -> Self {
        match std::fs::read_to_string(root.join(FILE_NAME)) {
            Ok(text) => Self::parse(&text, today),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self::default(),
            Err(e) => Self {
                problems: vec![format!("{FILE_NAME} illisible : {e}")],
                present: true,
                ..Self::default()
            },
        }
    }

    pub fn parse(text: &str, today: u64) -> Self {
        let mut out = Self {
            present: true,
            ..Self::default()
        };
        let raw: RawFile = match toml::from_str(text) {
            Ok(raw) => raw,
            Err(e) => {
                out.problems.push(format!(
                    "{FILE_NAME} invalide, aucune exclusion appliquée : {e}"
                ));
                return out;
            }
        };
        let today = date::iso_date(today);
        for (n, entry) in raw.ignore.into_iter().enumerate() {
            let n = n + 1;
            let Some(rule) = entry.rule.filter(|r| !r.trim().is_empty()) else {
                out.problems
                    .push(format!("exclusion n°{n} refusée : `rule` manquant"));
                continue;
            };
            let Some(reason) = entry.reason.filter(|r| r.trim().len() >= 10) else {
                out.problems.push(format!(
                    "exclusion n°{n} ({rule}) refusée : justification `reason` absente ou trop courte"
                ));
                continue;
            };
            let Some(expires) = entry
                .expires
                .filter(|e| e.len() == 10 && date::parse_rfc3339_date(e).is_some())
            else {
                out.problems.push(format!(
                    "exclusion n°{n} ({rule}) refusée : date d'expiration `expires` (AAAA-MM-JJ) absente ou invalide"
                ));
                continue;
            };
            if expires.as_str() < today.as_str() {
                out.problems.push(format!(
                    "exclusion n°{n} ({rule}) expirée le {expires} : constats de nouveau signalés"
                ));
                continue;
            }
            let matcher = match entry.path.as_deref().map(Glob::new) {
                None => None,
                Some(Ok(glob)) => Some(glob.compile_matcher()),
                Some(Err(e)) => {
                    out.problems.push(format!(
                        "exclusion n°{n} ({rule}) refusée : motif invalide ({e})"
                    ));
                    continue;
                }
            };
            out.entries.push(Entry {
                rule,
                path: entry.path,
                matcher,
                fingerprint: entry.fingerprint,
                reason,
                expires,
            });
        }
        out
    }

    pub fn find(&self, rule: &str, path: &str, fingerprint: &str) -> Option<&Entry> {
        self.entries
            .iter()
            .find(|e| e.matches(rule, path, fingerprint))
    }

    /// Exclusion de *toutes* les règles sur `path` (entrée `rule = "*"`
    /// avec chemin, sans empreinte) : le fichier est hors périmètre.
    pub fn excludes_path(&self, path: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| {
            e.rule == "*"
                && e.fingerprint.is_none()
                && e.matcher.as_ref().is_some_and(|m| m.is_match(path))
        })
    }

    /// Contrôle partiel uniquement à cause de fichiers hors périmètre :
    /// il devient complet, la raison de l'exclusion reste dans le détail.
    pub fn settle(&self, check: &mut CheckReport) {
        if check.status == CheckStatus::Done || check.paths.is_empty() {
            return;
        }
        let reasons: Option<Vec<&str>> = check
            .paths
            .iter()
            .map(|p| self.excludes_path(p).map(|e| e.reason.as_str()))
            .collect();
        if let Some(mut reasons) = reasons {
            reasons.dedup();
            check.status = CheckStatus::Done;
            check.detail = format!(
                "complet hors fichiers exclus par .vigieignore ({}) : {}",
                reasons.join(" ; "),
                check.detail
            );
        }
    }

    /// Contrôle à ajouter au rapport (`None` sans fichier `.vigieignore`).
    pub fn check(&self, applied: usize) -> Option<CheckReport> {
        if !self.present {
            return None;
        }
        let (status, detail) = if self.problems.is_empty() {
            (
                CheckStatus::Done,
                format!(
                    "{} exclusion(s) valide(s), {applied} constat(s) exclu(s)",
                    self.entries.len()
                ),
            )
        } else {
            (
                CheckStatus::Degraded,
                format!(
                    "{} exclusion(s) valide(s), {applied} constat(s) exclu(s) ; {}",
                    self.entries.len(),
                    self.problems.join(" ; ")
                ),
            )
        };
        Some(CheckReport::new(
            "vigieignore",
            "Exclusions .vigieignore",
            status,
            detail,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_degraded_only_by_excluded_files_are_settled() {
        let file = IgnoreFile::parse(
            r#"
[[ignore]]
rule = "*"
path = "tests/fixtures/**"
reason = "jeux de test volontairement vulnérables"
expires = "2027-06-30"
"#,
            today(),
        );
        let degraded = |paths: &[&str]| {
            CheckReport::new("sca-lockfiles", "L", CheckStatus::Degraded, "illisible")
                .with_paths(paths.iter().map(|p| (*p).to_owned()).collect())
        };
        let mut excluded = degraded(&["tests/fixtures/a/Pipfile.lock"]);
        file.settle(&mut excluded);
        assert_eq!(excluded.status, CheckStatus::Done);
        assert!(excluded.detail.contains("volontairement vulnérables"));

        let mut mixed = degraded(&["tests/fixtures/a/Pipfile.lock", "Pipfile.lock"]);
        file.settle(&mut mixed);
        assert_eq!(mixed.status, CheckStatus::Degraded);

        // Sans fichier en cause, rien ne change.
        let mut bare = CheckReport::new("x", "X", CheckStatus::Skipped, "base absente");
        file.settle(&mut bare);
        assert_eq!(bare.status, CheckStatus::Skipped);
    }

    fn today() -> u64 {
        date::parse_rfc3339_date("2026-12-01").unwrap()
    }

    #[test]
    fn valid_entries_apply_and_invalid_ones_are_reported() {
        let file = IgnoreFile::parse(
            r#"
[[ignore]]
rule = "secret-detected"
path = "tests/**"
reason = "Jetons factices des tests"
expires = "2027-01-31"

[[ignore]]
rule = "long-line"
expires = "2027-01-31"

[[ignore]]
rule = "eval-usage"
reason = "Ancienne exclusion, à revoir"
expires = "2026-11-30"

[[ignore]]
rule = "*"
reason = "Sans date d'expiration du tout"
"#,
            today(),
        );
        assert_eq!(file.entries.len(), 1);
        assert_eq!(file.problems.len(), 3, "{:?}", file.problems);
        assert!(file.problems.iter().any(|p| p.contains("expirée")));
        assert!(file.find("secret-detected", "tests/a/b.js", "x").is_some());
        assert!(file.find("secret-detected", "src/a.js", "x").is_none());
        assert!(file.find("eval-usage", "tests/a.js", "x").is_none());
        let check = file.check(2).unwrap();
        assert_eq!(check.status, CheckStatus::Degraded);
    }

    #[test]
    fn fingerprint_targets_a_single_finding() {
        let file = IgnoreFile::parse(
            r#"
[[ignore]]
rule = "xss"
fingerprint = "abc"
reason = "Contenu assaini en amont par DOMPurify"
expires = "2027-01-31"
"#,
            today(),
        );
        assert!(file.find("xss", "a.js", "abc").is_some());
        assert!(file.find("xss", "a.js", "abd").is_none());
    }

    #[test]
    fn malformed_file_applies_nothing() {
        let file = IgnoreFile::parse("[[ignore]\nrule=", today());
        assert!(file.entries.is_empty());
        assert_eq!(file.problems.len(), 1);
        let unknown = IgnoreFile::parse(
            "[[ignore]]\nrule = \"x\"\nreason = \"une raison valable\"\nexpires = \
                \"2027-01-01\"\nuntil = \"2028-01-01\"\n",
            today(),
        );
        assert!(unknown.entries.is_empty());
    }
}
