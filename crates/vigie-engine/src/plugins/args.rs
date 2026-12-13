//! Arguments des outils externes (mode hors ligne, sorties SARIF).

use super::*;

pub(super) fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

/// Arguments d'un outil ; `Err` si non applicable (avec la raison). Le
/// rapport SARIF est écrit dans `out` (ou sur la sortie standard).
pub(super) fn arguments(
    tool: &Tool,
    cfg: Option<&ToolConfig>,
    root: &Path,
    out: &Path,
) -> Result<(Vec<String>, SarifAt), String> {
    let root_s = root.display().to_string();
    let out_s = out.display().to_string();
    let to_file = |args| Ok((args, SarifAt::File(out.to_path_buf())));
    match tool.id {
        "gitleaks" => {
            let mut a = strings(&[
                "dir",
                &root_s,
                "--no-banner",
                "--redact",
                "--exit-code",
                "0",
            ]);
            a.extend(strings(&[
                "--report-format",
                "sarif",
                "--report-path",
                &out_s,
            ]));
            to_file(a)
        }
        "trufflehog" => Ok((
            strings(&[
                "filesystem",
                &root_s,
                "--sarif",
                "--no-verification",
                "--no-update",
            ]),
            SarifAt::Stdout,
        )),
        "trivy" => to_file(trivy_arguments(cfg, root_s, out_s)),
        "checkov" => Ok((
            checkov_arguments(&root_s, out),
            SarifAt::File(out.with_file_name("results_sarif.sarif")),
        )),
        "opengrep" => to_file(opengrep_arguments(cfg, root, root_s, out_s)?),
        other => Err(format!("plugin inconnu : {other}")),
    }
}

/// trivy hors ligne : aucune mise à jour de base ni télémétrie.
pub(super) fn trivy_arguments(
    cfg: Option<&ToolConfig>,
    root_s: String,
    out_s: String,
) -> Vec<String> {
    let mut a = strings(&["fs", "--scanners", "vuln,misconfig", "--format", "sarif"]);
    a.extend(["--output".into(), out_s]);
    a.extend(strings(&[
        "--skip-db-update",
        "--skip-java-db-update",
        "--skip-check-update",
        "--skip-vex-repo-update",
        "--offline-scan",
        "--skip-version-check",
        "--disable-telemetry",
        "--no-progress",
        "--quiet",
        "--exit-code",
        "0",
    ]));
    if let Some(cache) = cfg.and_then(|c| c.cache_dir.as_ref()) {
        a.extend(["--cache-dir".into(), cache.display().to_string()]);
    }
    a.push(root_s);
    a
}

pub(super) fn checkov_arguments(root_s: &str, out: &Path) -> Vec<String> {
    let dir = out.parent().unwrap_or(out).display().to_string();
    // Forme `=` : voir la note de sécurité en tête de module.
    let mut a = vec![format!("--directory={root_s}")];
    a.extend(strings(&["--output", "sarif", "--output-file-path", &dir]));
    a.extend(strings(&[
        "--skip-download",
        "--quiet",
        "--compact",
        "--soft-fail",
    ]));
    a
}

/// opengrep : règles locales obligatoires, hors du projet audité.
pub(super) fn opengrep_arguments(
    cfg: Option<&ToolConfig>,
    root: &Path,
    root_s: String,
    out_s: String,
) -> Result<Vec<String>, String> {
    let rules = cfg.map(|c| c.rules.clone()).unwrap_or_default();
    if rules.is_empty() {
        return Err(
            "aucun jeu de règles local : indiquez `rules = [\"/chemin/regles\"]` dans [opengrep] \
             (les règles en ligne et `--config auto` sont refusés)"
                .into(),
        );
    }
    let mut a = vec!["scan".to_owned()];
    for r in rules {
        if !r.is_absolute() || !r.exists() {
            return Err(format!(
                "règles introuvables ou chemin relatif : {}",
                r.display()
            ));
        }
        if is_inside(&r, root) {
            return Err("règles situées dans le projet audité : refusées".into());
        }
        a.extend(["--config".into(), r.display().to_string()]);
    }
    a.extend(["--sarif-output".into(), out_s, "--quiet".into(), root_s]);
    Ok(a)
}
