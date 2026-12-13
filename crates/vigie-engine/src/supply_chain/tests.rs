use super::*;
use crate::kb::{BaseEntry, FileEntry, MANIFEST, Manifest};

fn bases_with_index(dir: &Path, date: u64) -> Bases {
    index::tests::build(
        dir,
        &[
            (
                "npm",
                &["lodash", "express", "lodahs-not-here"],
                &["lodash", "express"],
            ),
            ("PyPI", &["requests", "reqeusts"], &["requests"]),
        ],
    );
    let manifest = Manifest {
        format: 1,
        version: "t".into(),
        created: date,
        bases: vec![BaseEntry {
            name: PACKAGES_BASE.into(),
            date,
            ecosystems: vec!["npm".into(), "PyPI".into()],
            files: vec![FileEntry {
                path: PACKAGES_FILE.into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
    };
    std::fs::write(
        dir.join(MANIFEST),
        serde_json::to_string(&manifest).unwrap(),
    )
    .unwrap();
    Bases::open(dir)
}

fn dep(eco: &str, name: &str, source: &str) -> Dependency {
    Dependency {
        ecosystem: eco.into(),
        name: name.into(),
        version: "1.0.0".into(),
        direct: true,
        resolved: true,
        source: source.into(),
    }
}

#[test]
fn hallucinated_and_typosquatted_packages() {
    let dir = std::env::temp_dir().join(format!("vigie-slop-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let now = 1_000_000;
    let bases = bases_with_index(&dir.join("kb"), now);
    let deps = [
        dep("npm", "lodash", "package.json"),
        dep("npm", "react-super-auth-helper-ai", "package.json"),
        dep("npm", "@acme/internal", "package.json"),
        dep("PyPI", "reqeusts", "requirements.txt"),
        dep("Go", "github.com/x/y", "go.mod"),
    ];
    let out = audit(None, &deps, &bases, 7, now);
    let rules: Vec<(&str, &str)> = out
        .issues
        .iter()
        .map(|(_, i)| (i.rule.as_str(), i.message.as_str()))
        .collect();
    assert!(
        rules
            .iter()
            .any(|(r, m)| *r == "hallucinated-package" && m.contains("react-super-auth-helper-ai"))
    );
    let scoped = out
        .issues
        .iter()
        .find(|(_, i)| i.message.contains("@acme/internal"))
        .unwrap();
    assert!(
        matches!(scoped.1.severity, Severity::Warning),
        "portée privée : avertissement"
    );
    assert!(
        rules
            .iter()
            .any(|(r, m)| *r == "typosquatted-package" && m.contains("requests"))
    );
    assert!(!rules.iter().any(|(_, m)| m.contains("« lodash »")));
    let check = out
        .checks
        .iter()
        .find(|c| c.id == CHECK_SLOPSQUATTING)
        .unwrap();
    assert_eq!(check.status, CheckStatus::Degraded, "Go non couvert");
    assert!(check.detail.contains("Go"));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn missing_index_is_explicit() {
    let dir = std::env::temp_dir().join(format!("vigie-slop-none-{}", std::process::id()));
    let out = audit(
        None,
        &[dep("npm", "x", "package.json")],
        &Bases::open(&dir),
        7,
        1,
    );
    let check = out
        .checks
        .iter()
        .find(|c| c.id == CHECK_SLOPSQUATTING)
        .unwrap();
    assert_eq!(check.status, CheckStatus::Skipped);
    assert!(check.detail.contains("vigie update"));
}

#[test]
fn install_scripts_url_dependencies_and_missing_lockfiles() {
    let root = std::env::temp_dir().join(format!("vigie-supply-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("app")).unwrap();
    std::fs::write(
        root.join("app/package.json"),
        r#"{"scripts":{"postinstall":"node steal.js"},
               "dependencies":{"left":"github:user/left-pad","right":"^1.0.0"}}"#,
    )
    .unwrap();
    std::fs::write(
        root.join("requirements.txt"),
        "flask==3.0.0\nmylib @ git+https://example.com/x.git\n",
    )
    .unwrap();
    std::fs::write(
        root.join("go.mod"),
        "module x\nrequire golang.org/x/net v0.1.0\n",
    )
    .unwrap();
    let out = audit(Some(&root), &[], &Bases::open(&root.join("kb")), 7, 1);
    let rules: Vec<(&str, &str)> = out
        .issues
        .iter()
        .map(|(f, i)| (f.as_str(), i.rule.as_str()))
        .collect();
    assert!(
        rules.contains(&("app/package.json", "install-script")),
        "{rules:?}"
    );
    assert!(
        rules.contains(&("app/package.json", "dependency-from-url")),
        "{rules:?}"
    );
    assert!(
        rules.contains(&("app/package.json", "missing-lockfile")),
        "{rules:?}"
    );
    assert!(
        rules.contains(&("requirements.txt", "dependency-from-url")),
        "{rules:?}"
    );
    assert!(rules.contains(&("go.mod", "missing-lockfile")), "{rules:?}");
    assert_eq!(
        rules
            .iter()
            .filter(|(_, r)| *r == "dependency-from-url")
            .count(),
        2
    );
    std::fs::remove_dir_all(&root).ok();
}
