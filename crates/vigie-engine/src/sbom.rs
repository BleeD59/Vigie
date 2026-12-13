//! SBOM CycloneDX 1.7 (JSON) du projet audité, à partir de l'inventaire des
//! dépendances (lockfiles et manifestes) et, si la base OSV est présente,
//! des vulnérabilités connues. Aucune donnée n'est téléchargée.

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::sca::inventory::Dependency;
use crate::sca::osv::Vuln;

pub const SPEC_VERSION: &str = "1.7";
pub const SCHEMA: &str = "http://cyclonedx.org/schema/bom-1.7.schema.json";

/// Encodage pourcent d'un segment de purl (caractères non réservés gardés).
fn encode(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for b in segment.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn encode_path(path: &str) -> String {
    path.split('/').map(encode).collect::<Vec<_>>().join("/")
}

/// Package URL (purl) d'une dépendance, `None` pour un écosystème inconnu.
pub fn purl(dep: &Dependency) -> Option<String> {
    let version = encode(&dep.version);
    let (kind, name) = match dep.ecosystem.as_str() {
        "npm" => ("npm", encode_path(&dep.name)),
        // PEP 503 : minuscules, suites de `-`, `_`, `.` remplacées par `-`.
        "PyPI" => {
            let mut n = String::new();
            for c in dep.name.to_lowercase().chars() {
                if matches!(c, '-' | '_' | '.') {
                    if !n.ends_with('-') {
                        n.push('-');
                    }
                } else {
                    n.push(c);
                }
            }
            ("pypi", encode(&n))
        }
        "crates.io" => ("cargo", encode(&dep.name)),
        "Go" => ("golang", encode_path(&dep.name)),
        "Packagist" => ("composer", encode_path(&dep.name.to_lowercase())),
        "RubyGems" => ("gem", encode(&dep.name)),
        "NuGet" => ("nuget", encode(&dep.name)),
        "Maven" => ("maven", encode_path(&dep.name.replace(':', "/"))),
        _ => return None,
    };
    let version = if version.is_empty() {
        String::new()
    } else {
        format!("@{version}")
    };
    Some(format!("pkg:{kind}/{name}{version}"))
}

/// URN UUID v4 dérivé d'une graine (le numéro de série doit être unique par
/// document ; la graine contient l'horodatage et le processus).
fn serial(seed: &str) -> String {
    let digest = Sha256::digest(seed.as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// Document CycloneDX du projet `project`.
pub fn cyclonedx(
    project: &str,
    deps: &[Dependency],
    advisories: Option<&[Vec<Vuln>]>,
    timestamp: &str,
) -> Value {
    let mut components = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut refs: Vec<Option<String>> = Vec::with_capacity(deps.len());
    for dep in deps {
        let Some(purl) = purl(dep) else {
            refs.push(None);
            continue;
        };
        refs.push(Some(purl.clone()));
        if !seen.insert(purl.clone()) {
            continue;
        }
        components.push(json!({
            "type": "library",
            "bom-ref": purl,
            "name": dep.name,
            "version": dep.version,
            "purl": purl,
            "properties": [
                { "name": "vigie:ecosystem", "value": dep.ecosystem },
                { "name": "vigie:direct", "value": dep.direct.to_string() },
                { "name": "vigie:resolved", "value": dep.resolved.to_string() },
                { "name": "vigie:source", "value": dep.source },
            ],
        }));
    }

    let serial_seed = format!(
        "{project}|{timestamp}|{}|{:?}",
        std::process::id(),
        std::time::SystemTime::now()
    );
    let mut doc = json!({
        "$schema": SCHEMA,
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": serial(&serial_seed),
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": { "components": [{
                "type": "application",
                "name": "Vigie",
                "version": env!("CARGO_PKG_VERSION"),
                "externalReferences": [{ "type": "vcs", "url": "https://github.com/BleeD59/Vigie" }],
            }]},
            "component": { "type": "application", "bom-ref": "projet", "name": project },
        },
        "components": components,
    });

    if let Some(advisories) = advisories {
        let mut by_id: std::collections::BTreeMap<String, (String, Vec<String>)> =
            std::collections::BTreeMap::new();
        for (vulns, r) in advisories.iter().zip(&refs) {
            let Some(r) = r else { continue };
            for v in vulns {
                let entry = by_id
                    .entry(v.id.clone())
                    .or_insert_with(|| (v.summary.clone(), Vec::new()));
                if !entry.1.contains(r) {
                    entry.1.push(r.clone());
                }
            }
        }
        let vulnerabilities: Vec<Value> = by_id
            .into_iter()
            .map(|(id, (summary, affects))| {
                json!({
                    "id": id,
                    "source": { "name": "OSV", "url": format!("https://osv.dev/vulnerability/{id}") },
                    "description": summary,
                    "affects": affects.iter().map(|r| json!({ "ref": r })).collect::<Vec<_>>(),
                })
            })
            .collect();
        doc["vulnerabilities"] = json!(vulnerabilities);
    }
    doc
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dep(eco: &str, name: &str, version: &str) -> Dependency {
        Dependency {
            ecosystem: eco.into(),
            name: name.into(),
            version: version.into(),
            direct: true,
            resolved: true,
            source: "lock".into(),
        }
    }

    #[test]
    fn purls_follow_the_spec() {
        assert_eq!(
            purl(&dep("npm", "@scope/pkg", "1.0.0")).unwrap(),
            "pkg:npm/%40scope/pkg@1.0.0"
        );
        assert_eq!(
            purl(&dep("PyPI", "Jinja2", "2.10")).unwrap(),
            "pkg:pypi/jinja2@2.10"
        );
        assert_eq!(
            purl(&dep("PyPI", "Typing__Extensions.x", "4.0.0")).unwrap(),
            "pkg:pypi/typing-extensions-x@4.0.0"
        );
        assert_eq!(
            purl(&dep("Go", "github.com/gin-gonic/gin", "v1.9.1")).unwrap(),
            "pkg:golang/github.com/gin-gonic/gin@v1.9.1"
        );
        assert_eq!(
            purl(&dep("crates.io", "serde", "1.0.0+build")).unwrap(),
            "pkg:cargo/serde@1.0.0%2Bbuild"
        );
        assert!(purl(&dep("Inconnu", "x", "1")).is_none());
    }

    #[test]
    fn document_has_components_and_vulnerabilities() {
        let deps = vec![
            dep("npm", "lodash", "4.17.15"),
            dep("npm", "lodash", "4.17.15"),
        ];
        let vuln: Vuln =
            serde_json::from_value(json!({"id": "GHSA-x", "summary": "Prototype pollution"}))
                .unwrap();
        let doc = cyclonedx(
            "app",
            &deps,
            Some(&[vec![vuln], vec![]]),
            "2026-12-11T10:00:00Z",
        );
        assert_eq!(doc["bomFormat"], "CycloneDX");
        assert_eq!(doc["specVersion"], "1.7");
        assert!(
            doc["serialNumber"]
                .as_str()
                .unwrap()
                .starts_with("urn:uuid:")
        );
        assert_eq!(doc["components"].as_array().unwrap().len(), 1);
        assert_eq!(
            doc["vulnerabilities"][0]["affects"][0]["ref"],
            "pkg:npm/lodash@4.17.15"
        );
        let s = serial("x");
        assert_eq!(&s[23..24], "4");
    }
}
