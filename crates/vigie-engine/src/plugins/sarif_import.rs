//! Import des résultats SARIF 2.1.0 produits par les outils externes.

use std::path::Path;

use serde_json::Value;

use crate::category::Category;
use crate::types::{Issue, Severity};

/// Un résultat importé : chemin relatif à la racine analysée + constat.
pub type Imported = (String, Issue);

fn rule_severity(run: &Value, rule_id: &str, index: Option<u64>) -> Option<f64> {
    let rules = run["tool"]["driver"]["rules"].as_array()?;
    let rule = index
        .and_then(|i| rules.get(i as usize))
        .filter(|r| r["id"] == rule_id)
        .or_else(|| rules.iter().find(|r| r["id"] == rule_id))?;
    let sev = &rule["properties"]["security-severity"];
    sev.as_str()
        .and_then(|s| s.parse().ok())
        .or_else(|| sev.as_f64())
}

fn rule_text(run: &Value, rule_id: &str) -> Option<String> {
    let rules = run["tool"]["driver"]["rules"].as_array()?;
    let rule = rules.iter().find(|r| r["id"] == rule_id)?;
    rule["shortDescription"]["text"]
        .as_str()
        .or_else(|| rule["fullDescription"]["text"].as_str())
        .map(str::to_owned)
}

/// Chemin d'un résultat rendu relatif à `root` (URI `file://`, absolue ou
/// relative, encodage `%XX`).
fn relative(uri: &str, root: &Path) -> String {
    let raw = uri.strip_prefix("file://").unwrap_or(uri);
    let decoded = percent_decode(raw);
    let p = Path::new(&decoded);
    let root_canon = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let rel = p
        .strip_prefix(root)
        .or_else(|_| p.strip_prefix(&root_canon))
        .map(|r| r.to_path_buf())
        .unwrap_or_else(|_| p.to_path_buf());
    rel.to_string_lossy()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_owned()
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(b) = u8::from_str_radix(&s[i + 1..i + 3], 16)
        {
            out.push(b);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Convertit un document SARIF en constats Vigie. Les identifiants de règle
/// sont préfixés par l'outil (`gitleaks:aws-access-token`).
pub fn import(sarif: &Value, tool: &str, category: Category, root: &Path) -> Vec<Imported> {
    let mut out = Vec::new();
    for run in sarif["runs"].as_array().into_iter().flatten() {
        for result in run["results"].as_array().into_iter().flatten() {
            // Résultats supprimés par l'outil lui-même : ignorés.
            if result["suppressions"]
                .as_array()
                .is_some_and(|s| !s.is_empty())
            {
                continue;
            }
            let rule_id = result["ruleId"]
                .as_str()
                .or_else(|| result["rule"]["id"].as_str())
                .unwrap_or("resultat");
            let security = rule_severity(run, rule_id, result["ruleIndex"].as_u64());
            let severity = match (security, result["level"].as_str()) {
                (Some(s), _) if s >= 7.0 => Severity::Error,
                (Some(s), _) if s >= 4.0 => Severity::Warning,
                (Some(_), _) => Severity::Info,
                (None, Some("error")) => Severity::Error,
                (None, Some("note" | "none")) => Severity::Info,
                _ => Severity::Warning,
            };
            let message = result["message"]["text"]
                .as_str()
                .map(str::to_owned)
                .or_else(|| rule_text(run, rule_id))
                .unwrap_or_else(|| rule_id.to_owned());
            let loc = &result["locations"][0]["physicalLocation"];
            let path = loc["artifactLocation"]["uri"]
                .as_str()
                .map(|u| relative(u, root))
                .unwrap_or_else(|| format!("({tool})"));
            let line = loc["region"]["startLine"].as_u64().unwrap_or(0) as usize;
            let column = loc["region"]["startColumn"].as_u64().unwrap_or(0) as usize;
            out.push((
                path,
                Issue {
                    rule: format!("{tool}:{rule_id}"),
                    category,
                    severity,
                    message: format!("[{tool}] {}", message.trim()),
                    line,
                    column,
                },
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn imports_results_with_relative_paths_and_severities() {
        let sarif = json!({
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "t", "rules": [
                    {"id": "r1", "properties": {"security-severity": "9.1"}},
                    {"id": "r2", "shortDescription": {"text": "Règle deux"}}
                ]}},
                "results": [
                    {"ruleId": "r1", "ruleIndex": 0, "level": "warning", "message": {"text": "grave"},
                     "locations": [{"physicalLocation": {
                         "artifactLocation": {"uri": "file:///proj/src/a%20b.js"},
                         "region": {"startLine": 3}}}]},
                    {"ruleId": "r2", "level": "note", "message": {},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": "lib/c.py"}}}]},
                    {"ruleId": "r2", "suppressions": [{"kind": "inSource"}]}
                ]
            }]
        });
        let out = import(&sarif, "tool", Category::Security, Path::new("/proj"));
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].0, "src/a b.js");
        assert_eq!(out[0].1.rule, "tool:r1");
        assert!(matches!(out[0].1.severity, Severity::Error));
        assert_eq!(out[0].1.line, 3);
        assert_eq!(out[1].0, "lib/c.py");
        assert!(out[1].1.message.contains("Règle deux"));
        assert!(matches!(out[1].1.severity, Severity::Info));
    }
}
