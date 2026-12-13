//! Backends as a Service : Supabase (RLS des migrations SQL) et Firebase
//! (règles Firestore, Storage, Realtime Database).

pub mod firebase;
pub mod supabase;

use std::path::Path;

use crate::category::Category;
use crate::types::{CheckReport, CheckStatus, Issue, Severity};

pub const CHECK_SUPABASE: &str = "baas-supabase";
pub const CHECK_FIREBASE: &str = "baas-firebase";

/// Résultat de l'analyse BaaS.
#[derive(Debug, Default)]
pub struct Outcome {
    pub issues: Vec<(String, Issue)>,
    pub checks: Vec<CheckReport>,
    /// Tables `public` sans RLS (pour plafonner la note sécurité).
    pub tables_without_rls: usize,
    /// Règles Firebase ouvertes à tous.
    pub open_firebase_rules: usize,
}

const SKIP: &[&str] = &[
    "node_modules",
    ".git",
    "target",
    "vendor",
    ".venv",
    "venv",
    "dist",
    "build",
    ".next",
];

pub(crate) fn files(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let walker = ignore::WalkBuilder::new(root)
        .hidden(false)
        .git_ignore(false)
        .ignore(false)
        .max_depth(Some(10))
        .filter_entry(|e| {
            !(e.file_type().is_some_and(|t| t.is_dir())
                && e.file_name().to_str().is_some_and(|n| SKIP.contains(&n)))
        })
        .build();
    for entry in walker.flatten() {
        if entry.file_type().is_some_and(|t| t.is_file())
            && let Ok(rel) = entry.path().strip_prefix(root)
        {
            out.push(rel.to_string_lossy().replace('\\', "/"));
        }
    }
    out.sort();
    out
}

fn issue(rule: &str, critical: bool, message: String, line: usize) -> Issue {
    Issue {
        rule: rule.to_owned(),
        category: Category::Security,
        severity: if critical {
            Severity::Error
        } else {
            Severity::Warning
        },
        message,
        line,
        column: 0,
    }
}

/// Migrations Supabase du projet (chemin relatif, contenu), triées.
pub fn supabase_migrations(root: &Path) -> Vec<(String, String)> {
    files(root)
        .into_iter()
        .filter(|f| f.ends_with(".sql") && (f.starts_with("supabase/") || f.contains("/supabase/")))
        .filter_map(|f| {
            let text = std::fs::read_to_string(root.join(&f)).ok()?;
            Some((f, text))
        })
        .collect()
}

/// Le projet utilise-t-il Supabase ?
fn uses_supabase(root: &Path, all: &[String]) -> bool {
    all.iter()
        .any(|f| f.starts_with("supabase/") || f.contains("/supabase/"))
        || all
            .iter()
            .filter(|f| {
                f.ends_with("package.json")
                    || f.ends_with("requirements.txt")
                    || f.ends_with("pyproject.toml")
            })
            .filter_map(|f| std::fs::read_to_string(root.join(f)).ok())
            .any(|t| t.contains("@supabase/") || t.contains("supabase"))
}

/// Analyse les migrations Supabase et les règles Firebase de `root`.
pub fn audit(root: Option<&Path>) -> Outcome {
    let mut out = Outcome::default();
    let Some(root) = root else {
        for (id, label) in [
            (CHECK_SUPABASE, "Supabase (RLS)"),
            (CHECK_FIREBASE, "Firebase (règles)"),
        ] {
            out.checks.push(CheckReport::new(
                id,
                label,
                CheckStatus::Skipped,
                "aucune racine de projet fournie",
            ));
        }
        return out;
    };
    let all = files(root);
    audit_supabase(root, &all, &mut out);
    audit_firebase(root, &all, &mut out);
    out
}

/// Supabase : migrations dans l'ordre d'application (noms triés).
fn audit_supabase(root: &Path, all: &[String], out: &mut Outcome) {
    const LABEL: &str = "Supabase : RLS des migrations SQL";
    let sql: Vec<&String> = all
        .iter()
        .filter(|f| f.ends_with(".sql") && (f.starts_with("supabase/") || f.contains("/supabase/")))
        .collect();
    if sql.is_empty() {
        let (status, detail) = if uses_supabase(root, all) {
            (
                CheckStatus::Degraded,
                "projet Supabase sans migrations versionnées (supabase/migrations) : RLS non \
                 vérifiable hors ligne ; utilisez le test actif (--supabase-url, \
                 --supabase-anon-key)",
            )
        } else {
            (
                CheckStatus::Done,
                "non applicable : aucun projet Supabase détecté",
            )
        };
        out.checks
            .push(CheckReport::new(CHECK_SUPABASE, LABEL, status, detail));
        return;
    }
    let migrations: Vec<(String, String)> = sql
        .iter()
        .filter_map(|f| Some(((*f).clone(), std::fs::read_to_string(root.join(f)).ok()?)))
        .collect();
    let findings = supabase::analyze(&migrations);
    out.tables_without_rls = findings
        .iter()
        .filter(|f| f.rule == "supabase-table-without-rls")
        .count();
    let count = findings.len();
    for f in findings {
        out.issues
            .push((f.file, issue(f.rule, f.critical, f.message, f.line)));
    }
    out.checks.push(CheckReport::new(
        CHECK_SUPABASE,
        LABEL,
        CheckStatus::Done,
        format!(
            "{} migration(s) analysée(s), {count} constat(s)",
            migrations.len()
        ),
    ));
}

/// Firebase : règles Firestore, Storage et Realtime Database.
fn audit_firebase(root: &Path, all: &[String], out: &mut Outcome) {
    const LABEL: &str = "Firebase : règles de sécurité";
    let rules: Vec<&String> = all
        .iter()
        .filter(|f| {
            let name = f.rsplit('/').next().unwrap_or(f);
            matches!(
                name,
                "firestore.rules" | "storage.rules" | "database.rules.json"
            )
        })
        .collect();
    if rules.is_empty() {
        let (status, detail) = if all.iter().any(|f| f.ends_with("firebase.json")) {
            (
                CheckStatus::Degraded,
                "firebase.json présent mais aucun fichier de règles versionné : règles non \
                 vérifiables",
            )
        } else {
            (
                CheckStatus::Done,
                "non applicable : aucun projet Firebase détecté",
            )
        };
        out.checks
            .push(CheckReport::new(CHECK_FIREBASE, LABEL, status, detail));
        return;
    }
    let mut count = 0;
    for file in &rules {
        let Ok(text) = std::fs::read_to_string(root.join(file)) else {
            continue;
        };
        let findings = if file.ends_with(".json") {
            firebase::analyze_database_rules(&text)
        } else {
            firebase::analyze_rules(&text)
        };
        count += findings.len();
        for f in findings {
            if f.rule == "firebase-rules-open" || f.rule == "firebase-rules-test-mode" {
                out.open_firebase_rules += 1;
            }
            out.issues.push((
                (*file).clone(),
                issue(f.rule, f.critical, f.message, f.line),
            ));
        }
    }
    out.checks.push(CheckReport::new(
        CHECK_FIREBASE,
        LABEL,
        CheckStatus::Done,
        format!("{} fichier(s) de règles, {count} constat(s)", rules.len()),
    ));
}
