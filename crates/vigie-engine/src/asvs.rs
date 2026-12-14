//! Checklist OWASP ASVS 5.0.0 (L1, L2, L3) alimentée par les constats.
//!
//! Chaque exigence reçoit un statut **honnête** :
//! - `failed` : au moins un constat d'une règle rattachée (écart avéré à
//!   vérifier) ;
//! - `no_issue_found` : contrôle automatique effectué sans constat — cela ne
//!   prouve pas la conformité, seulement l'absence des motifs recherchés ;
//! - `not_checked` : contrôle automatique prévu mais non effectué (base
//!   absente…) ;
//! - `manual` : aucune vérification automatique possible (documentation,
//!   configuration d'exploitation, logique métier) — à vérifier à la main.
//!
//! Texte des exigences : OWASP ASVS 5.0.0, © OWASP Foundation, CC BY-SA 4.0
//! (`data/asvs/`).

use serde::Serialize;

use crate::report::Finding;
use crate::types::{CheckReport, CheckStatus};

pub const VERSION: &str = "5.0.0";
pub const ATTRIBUTION: &str =
    "OWASP Application Security Verification Standard 5.0.0, © OWASP Foundation, CC BY-SA 4.0";
const CSV: &str =
    include_str!("../data/asvs/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv");

#[derive(Debug, Clone, Serialize)]
pub struct Requirement {
    pub id: String,
    pub chapter_id: String,
    pub chapter: String,
    pub section_id: String,
    pub section: String,
    pub description: String,
    pub level: u8,
}

/// Exigences ASVS 5.0.0, dans l'ordre du standard.
pub fn requirements() -> Vec<Requirement> {
    let mut reader = csv::Reader::from_reader(CSV.as_bytes());
    reader
        .records()
        .filter_map(Result::ok)
        .filter_map(|r| {
            Some(Requirement {
                chapter_id: r.get(0)?.to_owned(),
                chapter: r.get(1)?.to_owned(),
                section_id: r.get(2)?.to_owned(),
                section: r.get(3)?.to_owned(),
                id: r.get(4)?.to_owned(),
                description: r.get(5)?.to_owned(),
                level: r.get(6)?.trim().parse().ok()?,
            })
        })
        .collect()
}

/// Exigence → (règles Vigie qui en détectent un écart, contrôles dont elle
/// dépend). Seules les correspondances directes sont retenues : une règle
/// n'est rattachée que si un constat de cette règle contredit l'exigence.
const MAPPING: &[(&str, &[&str], &[&str])] = &[
    // V1 Encoding and Sanitization
    (
        "V1.2.1",
        &[
            "taint-xss",
            "no_inner_html",
            "document-write",
            "dangerously-set-inner-html",
            "vue-v-html",
            "svelte-raw-html",
            "angular-inner-html",
        ],
        &[],
    ),
    (
        "V1.2.4",
        &[
            "sql_injection",
            "sql-string-format",
            "taint-sql-injection",
            "nosql_injection",
        ],
        &[],
    ),
    (
        "V1.2.5",
        &[
            "command_injection",
            "taint-command-injection",
            "mcp-tool-shell-exec",
        ],
        &[],
    ),
    (
        "V1.3.2",
        &[
            "no_eval",
            "settimeout-string",
            "taint-code-injection",
            "llm-output-to-exec",
        ],
        &[],
    ),
    ("V1.3.6", &["ssrf"], &[]),
    ("V1.3.7", &["ssti"], &[]),
    ("V1.5.1", &["xxe"], &[]),
    (
        "V1.5.2",
        &["unsafe_deserialization", "taint-deserialization"],
        &[],
    ),
    // V3 Web Frontend Security
    (
        "V3.2.2",
        &[
            "no_inner_html",
            "document-write",
            "dangerously-set-inner-html",
            "vue-v-html",
            "svelte-raw-html",
            "angular-inner-html",
        ],
        &[],
    ),
    ("V3.3.1", &["insecure_cookie", "cookie-not-secure"], &[]),
    ("V3.3.4", &["cookie-missing-httponly"], &[]),
    (
        "V3.4.2",
        &["permissive_cors", "cors-credentialed-wildcard"],
        &[],
    ),
    ("V3.7.2", &["open-redirect", "taint-open-redirect"], &[]),
    // V5 File Handling
    (
        "V5.3.2",
        &["path-traversal", "zip-slip", "taint-path-traversal"],
        &[],
    ),
    // V6 / V9 Tokens
    (
        "V6.8.2",
        &["insecure-jwt", "jwt-decode-without-verify"],
        &[],
    ),
    (
        "V9.1.1",
        &["insecure-jwt", "jwt-decode-without-verify"],
        &[],
    ),
    ("V9.1.2", &["insecure-jwt"], &[]),
    // V8 Authorization
    ("V8.2.1", &["missing-auth-guard"], &[]),
    (
        "V8.2.2",
        &[
            "supabase-table-without-rls",
            "supabase-table-readable-anon",
            "supabase-policy-always-true",
            "supabase-policy-without-auth",
            "firebase-rules-open",
            "firebase-rules-test-mode",
            "firebase-rules-any-authenticated",
        ],
        &["baas-supabase", "baas-firebase"],
    ),
    (
        "V8.3.1",
        &[
            "client-side-authorization",
            "supabase-service-role-public-env",
        ],
        &[],
    ),
    // V11 Cryptography
    ("V11.3.1", &["weak-cipher"], &[]),
    ("V11.3.2", &["weak-cipher"], &[]),
    ("V11.4.1", &["weak_crypto", "weak-hash"], &[]),
    ("V11.5.1", &["insecure-random"], &[]),
    // V12 Secure Communication
    (
        "V12.2.1",
        &["insecure_transport", "mcp-remote-plaintext"],
        &[],
    ),
    ("V12.3.2", &["tls_verification_disabled"], &[]),
    // V13 Configuration
    (
        "V13.3.1",
        &[
            "secret-detected",
            "secret-in-git-history",
            "leaked-secret",
            "hardcoded_secret",
            "hardcoded_password",
            "hardcoded-private-key",
            "private-key-block",
            "committed-env-file",
            "committed-secret-file",
            "dockerfile-hardcoded-secret",
            "mcp-env-literal-secret",
            "llm-api-key-public-env",
            "llm-client-in-browser",
            "supabase-service-role-public-env",
        ],
        &["secrets-files", "secrets-history"],
    ),
    // V15 Secure Coding and Architecture
    (
        "V15.2.1",
        &["vulnerable-dependency"],
        &["sca-osv", "sca-lockfiles"],
    ),
    ("V15.3.3", &["mass-assignment"], &[]),
    ("V15.3.6", &["prototype-pollution"], &[]),
    // V16 Logging and Error Handling
    ("V16.5.3", &["fail-open-auth"], &[]),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Failed,
    NoIssueFound,
    NotChecked,
    Manual,
}

impl Status {
    pub const fn label(self) -> &'static str {
        match self {
            Status::Failed => "Écart détecté",
            Status::NoIssueFound => "Aucun écart détecté (vérification automatique partielle)",
            Status::NotChecked => "Contrôle automatique non effectué",
            Status::Manual => "À vérifier manuellement",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Item {
    #[serde(flatten)]
    pub requirement: Requirement,
    pub status: Status,
    /// Règles Vigie rattachées.
    pub rules: Vec<&'static str>,
    /// Constats (chemin:ligne règle).
    pub evidence: Vec<String>,
    /// Contrôles dont dépend l'exigence et qui n'ont pas été effectués.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub missing_checks: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Checklist {
    pub version: &'static str,
    pub level: u8,
    pub attribution: &'static str,
    pub failed: usize,
    pub no_issue_found: usize,
    pub not_checked: usize,
    pub manual: usize,
    pub items: Vec<Item>,
}

/// `L1`/`L2`/`L3` (ou `1`/`2`/`3`) → niveau.
pub fn parse_level(text: &str) -> Result<u8, String> {
    match text.trim().trim_start_matches(['L', 'l']) {
        "1" => Ok(1),
        "2" => Ok(2),
        "3" => Ok(3),
        _ => Err(format!("niveau ASVS invalide : `{text}` (L1, L2 ou L3)")),
    }
}

/// Checklist du niveau `level` (cumulatif) à partir des constats retenus et
/// des contrôles exécutés.
pub fn evaluate(level: u8, findings: &[Finding], checks: &[CheckReport]) -> Checklist {
    let items: Vec<Item> = requirements()
        .into_iter()
        .filter(|r| r.level <= level)
        .map(|requirement| {
            let mapping = MAPPING.iter().find(|(id, _, _)| *id == requirement.id);
            let Some((_, rules, deps)) = mapping else {
                return Item {
                    requirement,
                    status: Status::Manual,
                    rules: Vec::new(),
                    evidence: Vec::new(),
                    missing_checks: Vec::new(),
                };
            };
            let evidence: Vec<String> = findings
                .iter()
                .filter(|f| rules.contains(&f.rule.as_str()))
                .map(|f| format!("{}:{} {}", f.path, f.line, f.rule))
                .collect();
            let missing: Vec<String> = deps
                .iter()
                .filter_map(|d| {
                    checks
                        .iter()
                        .find(|c| c.id == *d && c.status != CheckStatus::Done)
                        .map(|c| format!("{} : {}", c.label, c.detail))
                })
                .collect();
            let status = if !evidence.is_empty() {
                Status::Failed
            } else if !missing.is_empty() {
                Status::NotChecked
            } else {
                Status::NoIssueFound
            };
            Item {
                requirement,
                status,
                rules: rules.to_vec(),
                evidence,
                missing_checks: missing,
            }
        })
        .collect();
    let count = |s: Status| items.iter().filter(|i| i.status == s).count();
    Checklist {
        version: VERSION,
        level,
        attribution: ATTRIBUTION,
        failed: count(Status::Failed),
        no_issue_found: count(Status::NoIssueFound),
        not_checked: count(Status::NotChecked),
        manual: count(Status::Manual),
        items,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::tests::build;

    #[test]
    fn embedded_csv_has_the_whole_standard() {
        let all = requirements();
        assert_eq!(all.len(), 345);
        assert_eq!(all.iter().filter(|r| r.level == 1).count(), 70);
        assert_eq!(all.iter().filter(|r| r.level == 2).count(), 183);
        assert_eq!(all[0].id, "V1.1.1");
    }

    #[test]
    fn every_mapped_requirement_exists_and_is_unique() {
        let all = requirements();
        let mut seen = std::collections::HashSet::new();
        for (id, rules, _) in MAPPING {
            assert!(all.iter().any(|r| r.id == *id), "{id} absent d'ASVS 5.0.0");
            assert!(seen.insert(*id), "{id} en double");
            assert!(!rules.is_empty(), "{id}");
        }
    }

    #[test]
    fn statuses_follow_findings_and_checks() {
        let report = build(None, None, None);
        let list = evaluate(2, &report.findings, &report.checks);
        assert_eq!(list.items.len(), 253);
        let item = |id: &str| list.items.iter().find(|i| i.requirement.id == id).unwrap();
        // secret-detected dans l'échantillon → V13.3.1 en écart.
        assert_eq!(item("V13.3.1").status, Status::Failed);
        // sca-osv non effectué dans l'échantillon → V15.2.1 non contrôlée.
        assert_eq!(item("V15.2.1").status, Status::NotChecked);
        assert_eq!(item("V1.2.4").status, Status::NoIssueFound);
        assert_eq!(item("V1.1.1").status, Status::Manual);
        assert_eq!(
            list.failed + list.no_issue_found + list.not_checked + list.manual,
            253
        );
        assert_eq!(evaluate(1, &[], &[]).items.len(), 70);
    }

    #[test]
    fn levels() {
        assert_eq!(parse_level("L2").unwrap(), 2);
        assert_eq!(parse_level("3").unwrap(), 3);
        assert!(parse_level("L4").is_err());
    }
}
