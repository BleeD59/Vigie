use super::*;

fn temp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("vigie-plugins-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn config_is_strict() {
    let cfg: PluginsConfig = toml::from_str(
        "enabled = [\"gitleaks\"]\n[opengrep]\nrules = [\"/r\"]\n[trivy]\ncache_dir = \"/c\"\n",
    )
    .unwrap();
    assert_eq!(cfg.enabled, vec!["gitleaks"]);
    assert!(toml::from_str::<PluginsConfig>("[gitleaks]\nargs = [\"x\"]\n").is_err());
    assert_eq!(
        selected(&cfg, &["Trivy".into(), "gitleaks".into()]),
        vec!["gitleaks", "trivy"]
    );
}

#[test]
fn binary_inside_the_audited_project_is_refused() {
    let root = temp("inside");
    let bin = root.join("gitleaks");
    std::fs::write(&bin, "#!/bin/sh\n").unwrap();
    let cfg = ToolConfig {
        path: Some(bin),
        ..Default::default()
    };
    let err = resolve(tool("gitleaks").unwrap(), Some(&cfg), Some(&root)).unwrap_err();
    assert!(err.contains("projet audité"), "{err}");
    let rel = ToolConfig {
        path: Some(PathBuf::from("bin/gitleaks")),
        ..Default::default()
    };
    assert!(resolve(tool("gitleaks").unwrap(), Some(&rel), Some(&root)).is_err());
    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn arguments_keep_tools_offline() {
    let root = Path::new("/proj");
    let out = Path::new("/tmp/w/rapport.sarif");
    let (trivy, _) = arguments(tool("trivy").unwrap(), None, root, out).unwrap();
    for flag in ["--skip-db-update", "--offline-scan", "--disable-telemetry"] {
        assert!(trivy.iter().any(|a| a == flag), "{flag}");
    }
    let (th, at) = arguments(tool("trufflehog").unwrap(), None, root, out).unwrap();
    assert!(th.iter().any(|a| a == "--no-verification"));
    assert!(matches!(at, SarifAt::Stdout));
    let (ck, at) = arguments(tool("checkov").unwrap(), None, root, out).unwrap();
    assert!(ck.contains(&"--directory=/proj".to_owned()));
    assert!(!ck.iter().any(|a| a == "-d" || a == "--directory"));
    assert!(matches!(at, SarifAt::File(p) if p.ends_with("results_sarif.sarif")));
    assert!(arguments(tool("opengrep").unwrap(), None, root, out).is_err());
}

#[cfg(unix)]
#[test]
fn runs_a_tool_and_imports_its_sarif() {
    use std::os::unix::fs::PermissionsExt;
    let bin_dir = temp("bin");
    let root = temp("proj");
    std::fs::write(root.join("a.js"), "x").unwrap();
    // Faux gitleaks : écrit un SARIF à l'emplacement --report-path.
    let script = "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 8.30.1; exit 0; fi\n\
            while [ $# -gt 0 ]; do if [ \"$1\" = --report-path ]; then out=$2; fi; shift; done\n\
            printf '{\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"gitleaks\"}},\
                \"results\":[{\"ruleId\":\"generic-api-key\",\"level\":\"error\",\
                \"message\":{\"text\":\"secret\"},\"locations\":[{\
                \"physicalLocation\":{\"artifactLocation\":{\"uri\":\"a.js\"},\"region\":{\"startLine\":1}}}]}]}]}' > \
                \"$out\"\n";
    let bin = bin_dir.join("gitleaks");
    std::fs::write(&bin, script).unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    let cfg = PluginsConfig {
        gitleaks: ToolConfig {
            path: Some(bin),
            ..Default::default()
        },
        ..Default::default()
    };
    let outcome = run(&["gitleaks".into(), "nope".into()], &root, &cfg);
    assert_eq!(outcome.issues.len(), 1, "{:?}", outcome.checks);
    assert_eq!(outcome.issues[0].0, "a.js");
    assert_eq!(outcome.issues[0].1.rule, "gitleaks:generic-api-key");
    assert_eq!(outcome.checks[0].status, CheckStatus::Done);
    assert_eq!(outcome.checks[1].status, CheckStatus::Skipped);
    // Aucun fichier écrit dans le projet.
    assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1);
    std::fs::remove_dir_all(&root).ok();
    std::fs::remove_dir_all(&bin_dir).ok();
}
