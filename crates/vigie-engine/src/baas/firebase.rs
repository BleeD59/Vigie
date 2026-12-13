//! Firebase : règles de sécurité Firestore / Storage (`firestore.rules`,
//! `storage.rules`) et Realtime Database (`database.rules.json`).

use std::sync::LazyLock;

use regex::Regex;

/// Constat sur un fichier de règles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RulesFinding {
    pub rule: &'static str,
    pub critical: bool,
    pub line: usize,
    pub message: String,
}

static ALLOW: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*allow\s+([a-z,\s]+?)\s*(?::\s*if\s+(.+?))?\s*;").unwrap());
static TEST_MODE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"request\.time\s*<\s*timestamp\.date\s*\(").unwrap());
static MATCH_ALL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"match\s+/\{\w+=\*\*\}").unwrap());

fn is_write(ops: &str) -> bool {
    ops.split(',')
        .map(str::trim)
        .any(|op| matches!(op, "write" | "create" | "update" | "delete"))
}

/// Analyse `firestore.rules` / `storage.rules`.
pub fn analyze_rules(text: &str) -> Vec<RulesFinding> {
    let mut out = Vec::new();
    // Ligne du dernier `match` englobant tout (`/{document=**}`).
    let mut wildcard_depth: Option<usize> = None;
    let mut depth = 0usize;
    for (i, line) in text.lines().enumerate() {
        let number = i + 1;
        let code = line.split("//").next().unwrap_or(line);
        if MATCH_ALL.is_match(code) {
            wildcard_depth = Some(depth);
        }
        depth += code.matches('{').count();
        depth = depth.saturating_sub(code.matches('}').count());
        if wildcard_depth.is_some_and(|d| depth <= d) {
            wildcard_depth = None;
        }
        let Some(c) = ALLOW.captures(code) else {
            continue;
        };
        let ops = c[1].trim().to_owned();
        let condition = c.get(2).map_or("", |m| m.as_str()).trim();
        let write = is_write(&ops);
        if condition.is_empty() || condition == "true" {
            out.push(RulesFinding {
                rule: "firebase-rules-open",
                critical: true,
                line: number,
                message: format!(
                    "`allow {ops}` sans condition (ou `if true`) : {} par n'importe qui, sans authentification",
                    if write { "données lisibles et modifiables" } else { "données lisibles" }
                ),
            });
        } else if TEST_MODE.is_match(condition) {
            out.push(RulesFinding {
                rule: "firebase-rules-test-mode",
                critical: true,
                line: number,
                message: format!(
                    "Règles du « mode test » (`allow {ops}: if request.time < \
                        timestamp.date(…)`) : base ouverte à tous \
                     jusqu'à la date indiquée ; écrivez de vraies règles par utilisateur"
                ),
            });
        } else if write
            && wildcard_depth.is_some()
            && condition.replace(' ', "") == "request.auth!=null"
        {
            out.push(RulesFinding {
                rule: "firebase-rules-any-authenticated",
                critical: false,
                line: number,
                message: format!(
                    "`allow {ops}: if request.auth != null` sur toute la base (`/{{document=**}}`) : n'importe quel \
                     utilisateur connecté peut modifier les données des autres ; vérifiez `request.auth.uid`"
                ),
            });
        }
    }
    out
}

/// Analyse `database.rules.json` (Realtime Database).
pub fn analyze_database_rules(text: &str) -> Vec<RulesFinding> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let compact = line.replace(' ', "");
        for (key, what) in [(".read", "lisibles"), (".write", "modifiables")] {
            if compact.contains(&format!("\"{key}\":true"))
                || compact.contains(&format!("\"{key}\":\"true\""))
            {
                out.push(RulesFinding {
                    rule: "firebase-rules-open",
                    critical: true,
                    line: i + 1,
                    message: format!(
                        "Realtime Database : `\"{key}\": true` — données {what} par n'importe qui ; \
                         conditionnez sur `auth.uid`"
                    ),
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_rules_test_mode_and_any_authenticated() {
        let rules = "rules_version = '2';\nservice cloud.firestore {\n  match \
            /databases/{database}/documents {\n    match /{document=**} {\n      allow read, \
            write: if true;\n      allow write: if request.auth != null;\n    }\n    match \
            /public/{id} {\n      allow read;\n      allow write: if request.time < \
            timestamp.date(2026, 1, 1);\n    }\n    match /users/{uid} {\n      allow read, \
            write: if request.auth != null && request.auth.uid == uid;\n      allow write: if \
            request.auth != null;\n    }\n  }\n}\n";
        let found = analyze_rules(rules);
        let ids: Vec<(&str, usize)> = found.iter().map(|f| (f.rule, f.line)).collect();
        assert_eq!(
            ids,
            [
                ("firebase-rules-open", 5),
                ("firebase-rules-any-authenticated", 6),
                ("firebase-rules-open", 9),
                ("firebase-rules-test-mode", 10),
            ],
            "{found:#?}"
        );
    }

    #[test]
    fn realtime_database_rules() {
        let json =
            "{\n  \"rules\": {\n    \".read\": true,\n    \".write\": \"auth != null\"\n  }\n}";
        let found = analyze_database_rules(json);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].line, 3);
    }
}
