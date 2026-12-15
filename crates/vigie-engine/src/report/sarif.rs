//! Rendu SARIF 2.1.0 (OASIS), dans le sous-ensemble exploité par GitHub code
//! scanning : `tool.driver.rules[]` avec `properties.security-severity` et
//! `tags`, résultats avec `ruleId`/`ruleIndex`/`level`, emplacement relatif à
//! la racine du dépôt (`%SRCROOT%`) et `partialFingerprints`. Les contrôles
//! non effectués sont des `toolExecutionNotifications` ; les constats exclus
//! par `.vigieignore` portent une `suppression` justifiée.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::{Finding, Phase, Report};
use crate::types::{CheckStatus, Severity};

pub const SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const INFORMATION_URI: &str = "https://github.com/BleeD59/Vigie";

fn level(s: &Severity) -> &'static str {
    match s {
        Severity::Error => "error",
        Severity::Warning => "warning",
        Severity::Info => "note",
    }
}

/// Gravité GitHub (`security-severity`, 0.1 à 10) : > 9 critique, 7–8.9
/// élevée, 4–6.9 moyenne, 0.1–3.9 faible.
fn security_severity(f: &Finding) -> Option<&'static str> {
    if f.phase == Phase::Quality {
        return None;
    }
    Some(match f.severity {
        Severity::Error if super::cap_of(&f.rule, &f.severity).is_some() => "9.5",
        Severity::Error => "8.0",
        Severity::Warning => "5.5",
        Severity::Info => "2.0",
    })
}

/// Encode un chemin relatif en référence URI (RFC 3986) : seuls les
/// caractères non réservés et `/` restent tels quels.
pub fn uri(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let mut s: String = text.chars().take(max - 1).collect();
    s.push('…');
    s
}

fn refs_text(f: &Finding) -> String {
    if f.references.is_empty() {
        String::new()
    } else {
        format!(" OWASP : {}.", f.references.join(", "))
    }
}

fn is_file_path(path: &str) -> bool {
    !(path.starts_with('(') || path.contains("://"))
}

/// Une règle par identifiant, avec la gravité la plus haute observée.
fn distinct_rules(report: &Report) -> BTreeMap<&str, &Finding> {
    let mut rules: BTreeMap<&str, &Finding> = BTreeMap::new();
    let all = report
        .findings
        .iter()
        .chain(report.suppressed.iter().map(|s| &s.finding));
    for f in all {
        rules
            .entry(&f.rule)
            .and_modify(|cur| {
                if super::rank(&f.severity) < super::rank(&cur.severity) {
                    *cur = f;
                }
            })
            .or_insert(f);
    }
    rules
}

/// Descripteur SARIF d'une règle.
fn rule_json(f: &Finding) -> Value {
    let mut tags = vec![f.category.name().to_owned()];
    if f.phase != Phase::Quality {
        tags.insert(0, "security".into());
    }
    if let Some(n) = f.phase.number() {
        tags.push(format!("vigie-phase-{n}"));
    }
    tags.extend(f.references.iter().map(|r| super::standards::tag(r)));
    // GitHub refuse les étiquettes en double (« contains duplicate item »).
    let mut seen = std::collections::HashSet::new();
    tags.retain(|t| seen.insert(t.clone()));
    let mut properties = json!({ "tags": tags, "precision": "medium" });
    if let Some(sev) = security_severity(f) {
        properties["security-severity"] = json!(sev);
    }
    let label = f.phase.label();
    json!({
        "id": f.rule,
        "name": truncate(&f.rule, 255),
        "shortDescription": { "text": truncate(&format!("{} ({label})", f.rule), 1024) },
        "fullDescription": { "text": truncate(&f.message, 1024) },
        "defaultConfiguration": { "level": level(&f.severity) },
        "help": {
            "text": format!("{label} — règle Vigie `{}`.{}", f.rule, refs_text(f)),
            "markdown": format!("**{label}** — règle Vigie `{}`.{}", f.rule, refs_text(f)),
        },
        "properties": properties,
    })
}

/// Résultat SARIF d'un constat.
fn result_json(f: &Finding, index: &BTreeMap<&str, usize>) -> Value {
    let mut r = json!({
        "ruleId": f.rule,
        "ruleIndex": index[f.rule.as_str()],
        "level": level(&f.severity),
        "message": { "text": f.message },
        "partialFingerprints": { "vigieFingerprint/v1": f.fingerprint },
        "properties": { "phase": f.phase, "category": f.category.name() },
    });
    if is_file_path(&f.path) {
        r["locations"] = json!([{
            "physicalLocation": {
                "artifactLocation": { "uri": uri(&f.path), "uriBaseId": "%SRCROOT%" },
                "region": { "startLine": f.line.max(1), "startColumn": f.column.max(1) },
            }
        }]);
    }
    if let Some(n) = f.novelty {
        r["baselineState"] = json!(match n {
            super::Novelty::New => "new",
            super::Novelty::Known => "unchanged",
        });
    }
    r
}

/// Propriétés du run : notes, points d'entrée, ASVS.
fn run_properties(report: &Report) -> Value {
    json!({
        "securityScore": report.security.value,
        "securityGrade": report.security.grade.label(),
        "securityScorePartial": report.security.partial,
        "qualityScore": report.quality.evaluated.then_some(report.quality.value),
        "endpoints": report.cartography.as_ref().map(|c| json!({
            "total": c.routes.len(),
            "withoutVisibleGuard": c.unguarded(),
        })),
        "asvs": report.asvs.as_ref().map(|a| json!({
            "version": a.version,
            "level": a.level,
            "failed": a.failed,
            "noIssueFound": a.no_issue_found,
            "notChecked": a.not_checked,
            "manual": a.manual,
        })),
    })
}

pub fn render(report: &Report) -> Value {
    let rules = distinct_rules(report);
    let index: BTreeMap<&str, usize> = rules.keys().enumerate().map(|(i, k)| (*k, i)).collect();
    let rules_json: Vec<Value> = rules.values().map(|f| rule_json(f)).collect();

    let mut results: Vec<Value> = report
        .findings
        .iter()
        .map(|f| result_json(f, &index))
        .collect();
    for s in &report.suppressed {
        let mut r = result_json(&s.finding, &index);
        r["suppressions"] = json!([{
            "kind": "external",
            "status": "accepted",
            "justification": format!("{} (expire le {})", s.reason, s.expires),
        }]);
        results.push(r);
    }

    let notifications: Vec<Value> = report
        .incomplete_checks()
        .map(|c| {
            json!({
                "level": if c.status == CheckStatus::Skipped { "error" } else { "warning" },
                "descriptor": { "id": c.id },
                "message": { "text": format!("{} : {}", c.label, c.detail) },
            })
        })
        .collect();

    json!({
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "Vigie",
                "version": report.tool_version,
                "semanticVersion": report.tool_version,
                "informationUri": INFORMATION_URI,
                "rules": rules_json,
            }},
            "invocations": [{
                "executionSuccessful": true,
                "endTimeUtc": report.generated_at,
                "toolExecutionNotifications": notifications,
            }],
            "results": results,
            "properties": run_properties(report),
        }],
    })
}

#[cfg(test)]
mod tests {
    use super::super::tests::build;
    use super::*;

    #[test]
    fn sarif_has_the_github_subset() {
        let r = build(None, None, None);
        let s = render(&r);
        assert_eq!(s["version"], "2.1.0");
        let run = &s["runs"][0];
        let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 4);
        let results = run["results"].as_array().unwrap();
        assert_eq!(results.len(), 4);
        for r in results {
            let i = r["ruleIndex"].as_u64().unwrap() as usize;
            assert_eq!(rules[i]["id"], r["ruleId"]);
            let loc = &r["locations"][0]["physicalLocation"];
            assert!(
                !loc["artifactLocation"]["uri"]
                    .as_str()
                    .unwrap()
                    .starts_with('/')
            );
            assert!(loc["region"]["startLine"].as_u64().unwrap() >= 1);
        }
        let secret = rules.iter().find(|r| r["id"] == "secret-detected").unwrap();
        assert_eq!(secret["properties"]["security-severity"], "9.5");
        for rule in rules {
            let tags = rule["properties"]["tags"].as_array().unwrap();
            let unique: std::collections::HashSet<_> = tags.iter().collect();
            assert_eq!(unique.len(), tags.len(), "étiquettes en double : {tags:?}");
        }
        let quality = rules.iter().find(|r| r["id"] == "long-line").unwrap();
        assert!(quality["properties"].get("security-severity").is_none());
        let notes = run["invocations"][0]["toolExecutionNotifications"]
            .as_array()
            .unwrap();
        assert_eq!(notes.len(), 1);
    }

    #[test]
    fn uris_are_percent_encoded() {
        assert_eq!(uri("src/mon fichier#1.js"), "src/mon%20fichier%231.js");
        assert_eq!(uri("é.js"), "%C3%A9.js");
    }
}
