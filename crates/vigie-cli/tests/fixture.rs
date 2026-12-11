//! Tests d'intégration sur `tests/fixtures/vulnerable-app` : chaque faille du
//! dépôt de test est détectée, et une analyse sans base locale produit un
//! avertissement explicite au lieu d'un résultat vide silencieux.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn fixture() -> PathBuf {
    repo_root().join("tests/fixtures/vulnerable-app")
}

/// Répertoire de données temporaire (VIGIE_HOME).
fn temp_home(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vigie-it-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// `all.zip` d'un écosystème à partir des fiches de `tests/fixtures/osv`.
fn ecosystem_zip(dir: &Path, ecosystem: &str) -> PathBuf {
    let path = dir.join(format!("{ecosystem}-all.zip"));
    let mut zip = zip::ZipWriter::new(std::fs::File::create(&path).unwrap());
    for entry in std::fs::read_dir(repo_root().join("tests/fixtures/osv")).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.ends_with(".json") {
            continue;
        }
        let text = std::fs::read_to_string(entry.path()).unwrap();
        let json: Value = serde_json::from_str(&text).unwrap();
        let matches = json["affected"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["package"]["ecosystem"] == ecosystem);
        if matches {
            zip.start_file(name, zip::write::SimpleFileOptions::default())
                .unwrap();
            zip.write_all(text.as_bytes()).unwrap();
        }
    }
    zip.finish().unwrap();
    path
}

fn vigie(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_vigie"));
    cmd.env("VIGIE_HOME", home);
    cmd
}

fn scan_json(home: &Path) -> (Value, i32) {
    let out = vigie(home)
        .args(["scan", "--json"])
        .arg(fixture())
        .output()
        .unwrap();
    let json: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "JSON invalide ({e}) : {}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (json, out.status.code().unwrap_or(-1))
}

fn check<'a>(json: &'a Value, id: &str) -> &'a Value {
    json["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap_or_else(|| panic!("contrôle {id} absent : {json}"))
}

fn issues<'a>(json: &'a Value, rule: &str) -> Vec<&'a Value> {
    json["files"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|f| f["issues"].as_array().unwrap())
        .filter(|i| i["rule"] == rule)
        .collect()
}

#[test]
fn without_bases_the_report_says_the_check_was_not_done() {
    let home = temp_home("no-bases");
    let (json, _) = scan_json(&home);
    let osv = check(&json, "sca-osv");
    assert_eq!(osv["status"], "skipped");
    let detail = osv["detail"].as_str().unwrap();
    assert!(detail.contains("contrôle non effectué"), "{detail}");
    assert!(detail.contains("vigie update"), "{detail}");
    assert!(issues(&json, "vulnerable-dependency").is_empty());

    // Sortie terminal : section explicite.
    let out = vigie(&home).arg("scan").arg(fixture()).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("CONTRÔLES NON EFFECTUÉS"), "{text}");
    std::fs::remove_dir_all(&home).ok();
}

#[test]
fn local_bases_detect_every_vulnerable_dependency_offline() {
    let home = temp_home("bases");
    let current = home.join("bases/current");
    let npm = ecosystem_zip(&home, "npm");
    let pypi = ecosystem_zip(&home, "PyPI");
    let built = vigie(&home)
        .args(["bases", "build", "--out"])
        .arg(&current)
        .arg("--osv-zip")
        .arg(format!("npm={}", npm.display()))
        .arg("--osv-zip")
        .arg(format!("PyPI={}", pypi.display()))
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );

    let (json, code) = scan_json(&home);
    assert_eq!(code, 1, "des erreurs (dépendances vulnérables) → code 1");
    assert_eq!(check(&json, "sca-osv")["status"], "done");
    let vulns = issues(&json, "vulnerable-dependency");
    let messages: Vec<&str> = vulns
        .iter()
        .map(|i| i["message"].as_str().unwrap())
        .collect();
    assert!(
        messages
            .iter()
            .any(|m| m.contains("lodash (4.17.15)") && m.contains("CVE-2020-8203")),
        "{messages:?}"
    );
    assert!(
        messages
            .iter()
            .any(|m| m.contains("jinja2 (2.10)") && m.contains("CVE-2019-10906")),
        "{messages:?}"
    );
    // Pipfile.lock illisible : signalé, pas ignoré.
    let lockfiles = check(&json, "sca-lockfiles");
    assert_eq!(lockfiles["status"], "degraded");
    assert!(
        lockfiles["detail"]
            .as_str()
            .unwrap()
            .contains("Pipfile.lock")
    );

    // `vigie status` voit la base.
    let status = vigie(&home).arg("status").output().unwrap();
    let text = String::from_utf8_lossy(&status.stdout);
    assert!(text.contains("OSV : base datée du"), "{text}");
    std::fs::remove_dir_all(&home).ok();
}

#[test]
fn update_refuses_bases_not_signed_by_vigie() {
    let home = temp_home("unsigned-update");
    let release = home.join("release");
    let npm = ecosystem_zip(&home, "npm");
    let built = vigie(&home)
        .args(["bases", "build", "--out"])
        .arg(&release)
        .arg("--osv-zip")
        .arg(format!("npm={}", npm.display()))
        .output()
        .unwrap();
    assert!(built.status.success());
    // Sans signature.
    let out = vigie(&home)
        .args(["update", "--from"])
        .arg(&release)
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("non signée"), "{err}");
    // Signature bidon.
    std::fs::write(
        release.join("manifest.json.minisig"),
        "untrusted comment: x\nRUQAAAAAAAAAAAAA\ntrusted comment: x\nAAAA\n",
    )
    .unwrap();
    let out = vigie(&home)
        .args(["update", "--from"])
        .arg(&release)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(!home.join("bases/CURRENT").exists(), "rien n'est activé");
    std::fs::remove_dir_all(&home).ok();
}

/// Copie du dépôt vulnérable dans un dossier temporaire (pour y ajouter des
/// secrets factices et un historique git sans rien versionner de sensible).
fn copy_fixture(dest: &Path) {
    fn copy(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        for entry in std::fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let target = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy(&entry.path(), &target);
            } else {
                std::fs::copy(entry.path(), target).unwrap();
            }
        }
    }
    copy(&fixture(), dest);
}

fn git(dir: &Path, args: &[&str]) -> bool {
    Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@t")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@t")
        .status()
        .is_ok_and(|s| s.success())
}

#[test]
fn secrets_in_files_mcp_config_build_output_and_git_history() {
    let home = temp_home("secrets");
    let project = home.join("project");
    copy_fixture(&project);
    // Jetons factices au format valide, assemblés ici : rien de sensible
    // n'est versionné dans le dépôt de Vigie.
    let aws = ["AKIA", "Z7QW4ERT9YUI3OPL"].concat();
    let gh = ["gh", "p_", "Zq8Lr2Vt6Wm4Kd1Ns9Hb3Jc7Fy5Gx0Pa1Bc2D"].concat();
    let service_role = [
        "eyJhbGciOiJIUzI1NiJ9",
        ".eyJyb2xlIjoic2VydmljZV9yb2xlIiwiaXNzIjoic3VwYWJhc2UifQ",
        ".c2lnbmF0dXJlc2lnbmF0dXJl",
    ]
    .concat();
    std::fs::write(
        project.join("web/.env.local"),
        format!("SUPABASE_SERVICE_ROLE_KEY={service_role}\n"),
    )
    .unwrap();
    std::fs::create_dir_all(project.join(".cursor")).unwrap();
    std::fs::write(
        project.join(".cursor/mcp.json"),
        format!("{{\"mcpServers\":{{\"gh\":{{\"env\":{{\"GITHUB_TOKEN\":\"{gh}\"}}}}}}}}"),
    )
    .unwrap();
    std::fs::create_dir_all(project.join("web/dist")).unwrap();
    std::fs::write(
        project.join("web/dist/app.js.map"),
        format!("{{\"sourcesContent\":[\"const k='{aws}'\"]}}"),
    )
    .unwrap();

    // Historique : un secret commité puis retiré.
    let history_ok = git(&project, &["init", "-q"])
        && {
            let gitlab = ["glpat-", "Xy7Zq8Lr2Vt6Wm4Kd1Ns"].concat();
            std::fs::write(project.join("deploy.sh"), format!("TOKEN={gitlab}\n")).unwrap();
            git(&project, &["add", "deploy.sh"])
        }
        && git(&project, &["commit", "-qm", "deploy"])
        && {
            std::fs::write(project.join("deploy.sh"), "TOKEN=$DEPLOY_TOKEN\n").unwrap();
            git(&project, &["commit", "-qam", "retrait du jeton"])
        };

    let out = vigie(&home)
        .args(["scan", "--json"])
        .arg(&project)
        .output()
        .unwrap();
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    let found: Vec<(String, String)> = json["files"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|f| {
            let path = f["path"].as_str().unwrap().to_owned();
            f["issues"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|i| i["rule"].as_str().is_some_and(|r| r.starts_with("secret-")))
                .map(move |i| (path.clone(), i["message"].as_str().unwrap().to_owned()))
        })
        .collect();
    let has = |file: &str, text: &str| {
        found.iter().any(|(p, m)| {
            p.ends_with(file) && m.contains(text) && m.contains("RÉVOQUER ET REMPLACER")
        })
    };
    assert!(has("web/.env.local", "service_role"), "{found:#?}");
    assert!(has(".cursor/mcp.json", "GitHub"), "{found:#?}");
    assert!(has("web/dist/app.js.map", "AWS"), "{found:#?}");
    assert!(
        !found
            .iter()
            .any(|(_, m)| m.contains(&aws) || m.contains(&gh)),
        "secrets jamais affichés en clair"
    );
    if history_ok {
        assert!(has("deploy.sh", "historique git"), "{found:#?}");
        assert_eq!(check(&json, "secrets-history")["status"], "done");
    }
    std::fs::remove_dir_all(&home).ok();
}

#[test]
fn hallucinated_typosquatted_and_risky_dependencies() {
    let home = temp_home("supply");
    let packages = repo_root().join("tests/fixtures/packages");
    let built = vigie(&home)
        .args(["bases", "build", "--out"])
        .arg(home.join("bases/current"))
        .arg("--package-names")
        .arg(format!("npm={}", packages.join("npm-names.txt").display()))
        .arg("--popular")
        .arg(format!(
            "npm={}",
            packages.join("npm-popular.txt").display()
        ))
        .arg("--package-names")
        .arg(format!(
            "PyPI={}",
            packages.join("pypi-names.txt").display()
        ))
        .arg("--popular")
        .arg(format!(
            "PyPI={}",
            packages.join("pypi-popular.txt").display()
        ))
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );

    let (json, _) = scan_json(&home);
    let messages = |rule: &str| -> Vec<String> {
        issues(&json, rule)
            .iter()
            .map(|i| i["message"].as_str().unwrap().to_owned())
            .collect()
    };
    let hallucinated = messages("hallucinated-package");
    assert!(
        hallucinated
            .iter()
            .any(|m| m.contains("react-supabase-auth-helpers-pro") && m.contains("hallucination")),
        "{hallucinated:?}"
    );
    let typos = messages("typosquatted-package");
    assert!(
        typos
            .iter()
            .any(|m| m.contains("loadsh") && m.contains("lodash")),
        "{typos:?}"
    );
    assert!(!messages("install-script").is_empty());
    assert!(
        messages("dependency-from-url")
            .iter()
            .any(|m| m.contains("left-pad"))
    );
    assert_eq!(check(&json, "supply-slopsquatting")["status"], "done");
    std::fs::remove_dir_all(&home).ok();
}

#[test]
fn baas_and_ai_generated_code_flaws() {
    let home = temp_home("baas");
    // Copie hors de `tests/fixtures/` : le moteur écarte les relevés de
    // sécurité dans le code de test, sauf les secrets.
    let project = home.join("app");
    copy_fixture(&project);
    let out = vigie(&home)
        .args(["scan", "--json"])
        .arg(&project)
        .output()
        .unwrap();
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    let has = |rule: &str, file: &str| {
        json["files"].as_array().unwrap().iter().any(|f| {
            f["path"].as_str().unwrap().ends_with(file)
                && f["issues"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|i| i["rule"] == rule)
        })
    };
    for (rule, file) in [
        ("supabase-table-without-rls", "20260101000000_init.sql"),
        ("supabase-policy-always-true", "20260101000000_init.sql"),
        ("firebase-rules-open", "firestore.rules"),
        ("supabase-service-role-public-env", "web/src/Answer.jsx"),
        ("dangerously-set-inner-html", "web/src/Answer.jsx"),
        ("client-side-authorization", "web/src/Answer.jsx"),
        ("fail-open-auth", "web/src/auth.js"),
        ("jwt-decode-without-verify", "web/src/auth.js"),
    ] {
        assert!(has(rule, file), "{rule} absent de {file}");
    }
    // La table protégée n'est pas signalée.
    let flagged_profiles = issues(&json, "supabase-table-without-rls")
        .iter()
        .any(|i| i["message"].as_str().unwrap().contains("profiles"));
    assert!(!flagged_profiles);
    std::fs::remove_dir_all(&home).ok();
}

#[test]
fn rule_examples_all_pass() {
    let home = temp_home("rule-tests");
    let out = vigie(&home).arg("test").output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    std::fs::remove_dir_all(&home).ok();
}

#[test]
fn reports_sarif_html_md_baseline_and_vigieignore() {
    let home = temp_home("reports");
    let project = home.join("app");
    copy_fixture(&project);
    let run = |args: &[&str]| {
        let out = vigie(&home)
            .arg("scan")
            .arg(&project)
            .args(args)
            .output()
            .unwrap();
        (out.status.code().unwrap_or(-1), out)
    };

    // SARIF 2.1.0 : chemins relatifs, règles indexées, contrôles non faits.
    let sarif_path = home.join("r.sarif");
    let (code, _) = run(&["--format", "sarif", "-o", sarif_path.to_str().unwrap()]);
    assert_eq!(code, 1, "erreurs présentes : échec attendu");
    let sarif: Value =
        serde_json::from_str(&std::fs::read_to_string(&sarif_path).unwrap()).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    let run0 = &sarif["runs"][0];
    let results = run0["results"].as_array().unwrap();
    assert!(!results.is_empty());
    for r in results {
        if let Some(loc) = r["locations"].get(0) {
            let uri = loc["physicalLocation"]["artifactLocation"]["uri"]
                .as_str()
                .unwrap();
            assert!(
                !uri.starts_with('/') && !uri.contains(&*home.to_string_lossy()),
                "{uri}"
            );
        }
    }
    assert!(
        !run0["invocations"][0]["toolExecutionNotifications"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // HTML autonome et Markdown.
    let (_, out) = run(&["--format", "html"]);
    let html = String::from_utf8(out.stdout).unwrap();
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("Contrôles non effectués"));
    assert!(!html.contains("<script"));
    let (_, out) = run(&["--format", "md"]);
    assert!(String::from_utf8(out.stdout).unwrap().contains("## Notes"));

    // Phases : seulement les secrets.
    let (_, out) = run(&["--json", "--phases", "1"]);
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(
        json["vigie"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["phase"] == "secrets")
    );

    // Baseline : rien de nouveau => succès malgré les erreurs connues.
    let base = home.join("baseline.json");
    run(&[
        "--write-baseline",
        base.to_str().unwrap(),
        "--format",
        "json",
    ]);
    let (code, out) = run(&["--baseline", base.to_str().unwrap(), "--json"]);
    assert_eq!(code, 0, "{}", String::from_utf8_lossy(&out.stderr));
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["vigie"]["baseline"]["new"], 0);
    // Un nouveau défaut fait échouer.
    std::fs::write(project.join("web/src/new.js"), "eval(location.hash);\n").unwrap();
    let (code, _) = run(&["--baseline", base.to_str().unwrap(), "--fail-on", "warning"]);
    assert_eq!(code, 1);
    // --strict : les bases manquent, donc échec.
    let (code, _) = run(&[
        "--baseline",
        base.to_str().unwrap(),
        "--fail-on",
        "none",
        "--strict",
    ]);
    assert_eq!(code, 1);
    let (code, _) = run(&["--fail-on", "none"]);
    assert_eq!(code, 0);

    // .vigieignore : exclusion justifiée appliquée, exclusion sans date refusée.
    std::fs::write(
        project.join(".vigieignore"),
        "[[ignore]]\nrule = \"firebase-rules-open\"\npath = \"firestore.rules\"\nreason = \"Base Firebase de démonstration, vide\"\nexpires = \"2099-01-01\"\n\n[[ignore]]\nrule = \"*\"\nreason = \"tout ignorer sans date\"\n",
    )
    .unwrap();
    let (_, out) = run(&["--json"]);
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(issues(&json, "firebase-rules-open").is_empty());
    assert_eq!(json["vigie"]["suppressed"].as_array().unwrap().len(), 1);
    assert_eq!(check(&json, "vigieignore")["status"], "degraded");
    std::fs::remove_dir_all(&home).ok();
}

#[test]
fn llm_and_mcp_flaws_with_owasp_references() {
    let home = temp_home("llm");
    let project = home.join("app");
    copy_fixture(&project);
    let out = vigie(&home)
        .args(["scan", "--json"])
        .arg(&project)
        .output()
        .unwrap();
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    let findings = json["vigie"]["findings"].as_array().unwrap();
    let find = |rule: &str, file: &str| {
        findings
            .iter()
            .find(|f| f["rule"] == rule && f["path"].as_str().unwrap().ends_with(file))
    };
    for (rule, file) in [
        ("llm-client-in-browser", "web/src/chat.js"),
        ("llm-api-key-public-env", "web/src/chat.js"),
        ("llm-system-prompt-user-input", "web/src/chat.js"),
        ("llm-output-to-exec", "web/src/chat.js"),
        ("mcp-tool-shell-exec", "api/agent_server.py"),
        ("mcp-filesystem-broad", ".vscode/mcp.json"),
        ("mcp-remote-plaintext", ".vscode/mcp.json"),
        ("mcp-docker-privileged", ".vscode/mcp.json"),
    ] {
        let f = find(rule, file).unwrap_or_else(|| panic!("{rule} absent de {file}"));
        assert_eq!(f["phase"], "llm", "{rule}");
    }
    // Deux serveurs non épinglés (npx et docker), pas le serveur épinglé.
    let unpinned = findings
        .iter()
        .filter(|f| f["rule"] == "mcp-server-unpinned")
        .count();
    assert_eq!(unpinned, 2);
    let exec = find("llm-output-to-exec", "web/src/chat.js").unwrap();
    assert_eq!(
        exec["references"],
        serde_json::json!(["LLM10:2026", "ASI05"])
    );
    assert_eq!(check(&json, "llm-mcp-config")["status"], "done");
    std::fs::remove_dir_all(&home).ok();
}

#[test]
fn asvs_checklist_from_findings() {
    let home = temp_home("asvs");
    let project = home.join("app");
    copy_fixture(&project);
    let out = vigie(&home)
        .args(["scan", "--json", "--asvs", "L2"])
        .arg(&project)
        .output()
        .unwrap();
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    let asvs = &json["vigie"]["asvs"];
    assert_eq!(asvs["version"], "5.0.0");
    let items = asvs["items"].as_array().unwrap();
    assert_eq!(items.len(), 253);
    let status = |id: &str| {
        items.iter().find(|i| i["id"] == id).unwrap()["status"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(status("V8.2.2"), "failed"); // table Supabase sans RLS
    assert_eq!(status("V1.3.2"), "failed"); // eval de la réponse du LLM
    assert_eq!(status("V15.2.1"), "not_checked"); // pas de base OSV
    assert_eq!(status("V6.1.1"), "manual");
    let out = vigie(&home)
        .args(["scan", "--format", "html", "--asvs", "L1"])
        .arg(&project)
        .output()
        .unwrap();
    let html = String::from_utf8(out.stdout).unwrap();
    assert!(html.contains("Checklist OWASP ASVS 5.0.0"));
    assert!(html.contains("CC BY-SA 4.0"));
    let bad = vigie(&home)
        .args(["scan", "--asvs", "L9"])
        .arg(&project)
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));
    std::fs::remove_dir_all(&home).ok();
}

#[cfg(unix)]
#[test]
fn external_plugin_results_are_imported_and_missing_ones_reported() {
    use std::os::unix::fs::PermissionsExt;
    let home = temp_home("plugins");
    let project = home.join("app");
    copy_fixture(&project);
    // Faux trufflehog (hors du projet) : SARIF sur la sortie standard.
    let bin = home.join("bin/trufflehog");
    std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
    std::fs::write(
        &bin,
        "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'trufflehog 3.100.1'; exit 0; fi\n\
         echo '{\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"trufflehog\",\"rules\":[{\"id\":\"Stripe\",\"properties\":{\"security-severity\":\"9.0\"}}]}},\"results\":[{\"ruleId\":\"Stripe\",\"message\":{\"text\":\"Clé Stripe\"},\"locations\":[{\"physicalLocation\":{\"artifactLocation\":{\"uri\":\"web/src/auth.js\"},\"region\":{\"startLine\":4}}}]}]}]}'\n",
    )
    .unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::create_dir_all(home.join("config")).unwrap();
    std::fs::write(
        home.join("config/plugins.toml"),
        format!("[trufflehog]\npath = \"{}\"\n", bin.display()),
    )
    .unwrap();
    let out = vigie(&home)
        .args(["scan", "--json", "--plugins", "trufflehog,opengrep"])
        .arg(&project)
        .output()
        .unwrap();
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    let f = json["vigie"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "trufflehog:Stripe")
        .expect("constat importé");
    assert_eq!(f["path"], "web/src/auth.js");
    assert_eq!(f["phase"], "secrets");
    assert_eq!(f["severity"], "error");
    assert_eq!(check(&json, "plugin-trufflehog")["status"], "done");
    // opengrep sans règles locales : signalé, pas ignoré.
    assert_eq!(check(&json, "plugin-opengrep")["status"], "skipped");
    // Plugin inconnu en ligne de commande : signalé.
    let out = vigie(&home)
        .args(["scan", "--json", "--plugins", "inconnu"])
        .arg(&project)
        .output()
        .unwrap();
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(check(&json, "plugin-inconnu")["status"], "skipped");
    std::fs::remove_dir_all(&home).ok();
}

/// Petite API locale vulnérable : renvoie la facture à quiconque.
fn vulnerable_api() -> String {
    use std::io::{Read, Write as _};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = format!("http://{}", listener.local_addr().unwrap());
    // Fil détaché : il s'arrête avec le processus de test.
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut s = stream.unwrap();
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let body = "{\"facture\":1,\"client\":\"alice\",\"montant\":42}";
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    addr
}

#[cfg(unix)]
#[test]
fn dast_requires_authorization_and_confirmation_then_finds_idor() {
    use std::os::unix::fs::PermissionsExt;
    let home = temp_home("dast");
    let project = home.join("app");
    copy_fixture(&project);

    // Cible distante non autorisée : refus (code 2).
    let out = vigie(&home)
        .args([
            "scan",
            "--dast-target",
            "https://prod.example.com",
            "--dast-confirm",
            "prod.example.com",
        ])
        .arg(&project)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("non autorisée"));

    // Cible locale sans confirmation (pas de terminal) : refus.
    let out = vigie(&home)
        .args(["scan", "--dast-target", "http://127.0.0.1:9"])
        .arg(&project)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("non confirmé"));

    // Faux nuclei + API locale + plan IDOR.
    let url = vulnerable_api();
    let templates = home.join("templates");
    std::fs::create_dir_all(&templates).unwrap();
    let bin = home.join("bin/nuclei");
    std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
    std::fs::write(
        &bin,
        "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'Nuclei Engine Version: v3.11.1'; exit 0; fi\n\
         while [ $# -gt 0 ]; do if [ \"$1\" = -se ]; then out=$2; fi; shift; done\n\
         echo '{\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"nuclei\",\"rules\":[{\"id\":\"git-config\",\"properties\":{\"security-severity\":\"5\"}}]}},\"results\":[{\"ruleId\":\"git-config\",\"level\":\"note\",\"message\":{\"text\":\"Git Config Disclosure\"},\"locations\":[{\"physicalLocation\":{\"artifactLocation\":{\"uri\":\"/.git/config\"}}}]}]}]}' > \"$out\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::create_dir_all(home.join("config")).unwrap();
    std::fs::write(
        home.join("config/plugins.toml"),
        format!(
            "[nuclei]\npath = \"{}\"\ntemplates = [\"{}\"]\n",
            bin.display(),
            templates.display()
        ),
    )
    .unwrap();
    let plan = home.join("idor.toml");
    std::fs::write(
        &plan,
        format!(
            "[[users]]\nname = \"alice\"\nheaders = {{ Authorization = \"Bearer a\" }}\n\
             [[users]]\nname = \"bob\"\nheaders = {{ Authorization = \"Bearer b\" }}\n\
             [[resources]]\nurl = \"{url}/api/factures/1\"\nowner = \"alice\"\n"
        ),
    )
    .unwrap();
    let out = vigie(&home)
        .args([
            "scan",
            "--json",
            "--dast-target",
            &url,
            "--dast-confirm",
            "127.0.0.1",
            "--dast-idor",
        ])
        .arg(&plan)
        .arg(&project)
        .output()
        .unwrap();
    let json: Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("{e} {}", String::from_utf8_lossy(&out.stderr)));
    let findings = json["vigie"]["findings"].as_array().unwrap();
    let rule = |r: &str| findings.iter().find(|f| f["rule"] == r);
    let idor = rule("dast-idor").expect("IDOR détecté");
    assert_eq!(idor["phase"], "dast");
    assert!(rule("dast-unauthenticated-access").is_some());
    let nuclei = rule("nuclei:git-config").expect("constat nuclei");
    assert!(nuclei["path"].as_str().unwrap().ends_with("/.git/config"));
    assert_eq!(check(&json, "dast-nuclei")["status"], "done");
    assert_eq!(check(&json, "dast-idor")["status"], "done");
    // Les en-têtes d'authentification ne sont jamais dans le rapport.
    assert!(!String::from_utf8_lossy(&out.stdout).contains("Bearer a"));
    std::fs::remove_dir_all(&home).ok();
}

#[test]
fn cartography_and_cyclonedx_sbom() {
    let home = temp_home("carto");
    let project = home.join("app");
    copy_fixture(&project);
    let sbom = home.join("sbom.cdx.json");
    let out = vigie(&home)
        .args(["scan", "--json", "--sbom"])
        .arg(&sbom)
        .arg(&project)
        .output()
        .unwrap();
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    let carto = &json["vigie"]["cartography"];
    assert!(
        carto["frameworks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f == "Express")
    );
    assert!(
        carto["services"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f == "Supabase")
    );
    let routes = carto["routes"].as_array().unwrap();
    let route = |m: &str, p: &str| {
        routes
            .iter()
            .find(|r| r["method"] == m && r["path"] == p)
            .unwrap_or_else(|| panic!("{m} {p} absent : {routes:#?}"))
    };
    assert_eq!(route("DELETE", "/api/factures/:id")["guard"], "none");
    assert_eq!(route("GET", "/api/factures/:id")["guard"], "visible");
    assert_eq!(route("GET", "/health")["file"], "web/src/server.js");

    let doc: Value = serde_json::from_str(&std::fs::read_to_string(&sbom).unwrap()).unwrap();
    assert_eq!(doc["bomFormat"], "CycloneDX");
    assert_eq!(doc["specVersion"], "1.7");
    let purls: Vec<&str> = doc["components"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["purl"].as_str().unwrap())
        .collect();
    assert!(purls.contains(&"pkg:npm/lodash@4.17.15"), "{purls:?}");
    assert!(purls.contains(&"pkg:pypi/jinja2@2.10"), "{purls:?}");
    // Sans base OSV : pas de section vulnérabilités inventée.
    assert!(doc.get("vulnerabilities").is_none());

    // Phase 0 exclue : pas de cartographie.
    let out = vigie(&home)
        .args(["scan", "--json", "--phases", "1-6"])
        .arg(&project)
        .output()
        .unwrap();
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(json["vigie"].get("cartography").is_none());
    std::fs::remove_dir_all(&home).ok();
}
