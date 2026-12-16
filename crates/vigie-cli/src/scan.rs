//! `vigie scan` : analyse, plugins, DAST, rapport et code de sortie de CI.

use super::*;

pub(super) struct DastOptions {
    pub(super) target: String,
    pub(super) tools: Vec<String>,
    pub(super) confirm: Option<String>,
    pub(super) idor: Option<PathBuf>,
}

/// Options de rapport et de CI de `vigie scan`.
pub(super) struct ScanOptions {
    pub(super) format: Format,
    pub(super) output: Option<PathBuf>,
    pub(super) phases: Option<Vec<Phase>>,
    pub(super) asvs: Option<u8>,
    pub(super) plugins: Vec<String>,
    pub(super) sbom: Option<PathBuf>,
    pub(super) dast: Option<DastOptions>,
    pub(super) fail_on: FailOn,
    pub(super) min_security_score: Option<u32>,
    pub(super) strict: bool,
    pub(super) baseline: Option<PathBuf>,
    pub(super) write_baseline: Option<PathBuf>,
    pub(super) prompt_max: usize,
}

/// Range des constats (chemin, constat) dans la réponse du moteur.
pub(super) fn merge_issues(
    response: &mut vigie_engine::types::AnalyzeResponse,
    issues: impl IntoIterator<Item = (String, vigie_engine::types::Issue)>,
) {
    for (path, issue) in issues {
        match response.files.iter_mut().find(|f| f.path == path) {
            Some(f) => f.issues.push(issue),
            None => response.files.push(vigie_engine::types::FileResult {
                path,
                issues: vec![issue],
            }),
        }
    }
}

/// Test actif Supabase en lecture seule ; la note est recalculée.
pub(super) fn probe_supabase(
    request: &AnalyzeRequest,
    response: &mut vigie_engine::types::AnalyzeResponse,
    (url, key): (String, String),
) {
    let tables = request
        .root
        .as_deref()
        .map(|root| {
            vigie_engine::baas::supabase::public_tables(&vigie_engine::baas::supabase_migrations(
                root,
            ))
        })
        .unwrap_or_default();
    eprintln!(
        "vigie: test actif Supabase en lecture seule sur {url} ({} table(s))",
        tables.len()
    );
    let probe = supabase_probe::run(&url, &key, &tables);
    response.checks.push(probe.check);
    merge_issues(
        response,
        probe
            .issues
            .into_iter()
            .map(|i| ("(supabase)".to_owned(), i)),
    );
    response.total_issues = response.files.iter().map(|f| f.issues.len()).sum();
    response.score = vigie_engine::score::calculate(
        response.files.iter().flat_map(|f| f.issues.iter()),
        vigie_engine::types::analyzed_files(&request.files),
    );
}

/// Plugins externes demandés ou activés ; rend leur configuration.
pub(super) fn run_plugins(
    request: &AnalyzeRequest,
    response: &mut vigie_engine::types::AnalyzeResponse,
    requested: &[String],
) -> PluginsConfig {
    let (plugin_cfg, plugin_cfg_error) = PluginsConfig::load_user();
    let wanted = vigie_engine::plugins::selected(&plugin_cfg, requested);
    if let Some(e) = plugin_cfg_error {
        response.checks.push(vigie_engine::types::CheckReport::new(
            "plugins-config",
            "Configuration des plugins",
            CheckStatus::Degraded,
            e,
        ));
    }
    if let Some(root) = request.root.as_deref().filter(|_| !wanted.is_empty()) {
        eprintln!("vigie: plugins externes : {}", wanted.join(", "));
        let outcome = vigie_engine::plugins::run(&wanted, root, &plugin_cfg);
        response.checks.extend(outcome.checks);
        let issues = outcome
            .issues
            .into_iter()
            .map(|(rel, issue)| (root.join(&rel).display().to_string(), issue));
        merge_issues(response, issues);
    }
    plugin_cfg
}

/// Rapport d'audit : exclusions, baseline, empreintes, cartographie, ASVS.
pub(super) fn build_report(
    target: &Path,
    request: &AnalyzeRequest,
    response: &vigie_engine::types::AnalyzeResponse,
    options: &ScanOptions,
) -> Result<Report, String> {
    let today = date::unix_now();
    let ignore = request
        .root
        .as_deref()
        .map(|root| IgnoreFile::load(root, today))
        .unwrap_or_default();
    let baseline = options
        .baseline
        .as_deref()
        .map(Baseline::load)
        .transpose()?;
    let contents: std::collections::HashMap<&str, &str> = request
        .files
        .iter()
        .map(|f| (f.path.as_str(), f.code.as_str()))
        .collect();
    let file_source = |path: &str| -> Option<String> {
        contents
            .get(path)
            .map(|c| (*c).to_owned())
            .or_else(|| fs::read_to_string(path).ok())
    };
    let mut report = Report::build(
        response,
        report::Options {
            root: request.root.as_deref(),
            target: target_label(target),
            generated_at: date::rfc3339(today),
            files_analyzed: vigie_engine::types::analyzed_files(&request.files),
            phases: options.phases.clone(),
            ignore: Some(&ignore),
            baseline: baseline.as_ref(),
            source: &file_source,
        },
    );
    if options
        .phases
        .as_ref()
        .is_none_or(|p| p.contains(&Phase::Cartography))
    {
        report.cartography = Some(vigie_engine::cartography::map(
            request.root.as_deref(),
            &request.files,
            Some(&ignore),
        ));
    }
    if let Some(level) = options.asvs {
        report = report.with_asvs(level);
    }
    Ok(report)
}

/// Écrit la baseline des constats actuels (exclus compris).
pub(super) fn write_baseline(report: &Report, path: &Path) -> Result<(), String> {
    let all = report
        .findings
        .iter()
        .chain(report.suppressed.iter().map(|s| &s.finding));
    Baseline::from_findings(all, &report.generated_at).save(path)?;
    eprintln!("vigie: baseline écrite : {}", path.display());
    Ok(())
}

/// Rapport PDF dans `--output`.
pub(super) fn write_pdf(report: &Report, path: &Path) -> Result<(), String> {
    let blocks = vigie_pdf::report::audit_blocks(report, &|rule| rule.to_owned());
    let title = format!("Rapport Vigie — {}", report.target);
    vigie_pdf::render(&blocks, &title)
        .and_then(|pdf| fs::write(path, pdf).map_err(|e| e.to_string()))
        .map_err(|e| format!("écriture impossible ({}) : {e}", path.display()))
}

/// Prompt de correction pour une IA (secrets masqués, constats les plus
/// graves d'abord). Vigie n'envoie rien : le texte est à copier.
fn correction_prompt(report: &Report, target: &Path, max_items: usize) -> String {
    // Cible fichier : les chemins des constats sont relatifs à son dossier.
    let root = if target.is_file() {
        target.parent().unwrap_or(target).to_path_buf()
    } else {
        target.to_path_buf()
    };
    let request = vigie_engine::prompt::Request {
        project: report.target.clone(),
        languages: vigie_engine::prompt::languages_of(report),
        max_items,
    };
    let items = vigie_engine::prompt::items_from_report(report);
    vigie_engine::prompt::render(&request, &items, &|path| {
        fs::read_to_string(root.join(path)).ok()
    })
}

/// Rapport au format demandé, sur la sortie standard ou dans `--output`.
pub(super) fn emit(report: &Report, options: &ScanOptions, target: &Path) -> Result<(), String> {
    if options.format == Format::Pdf {
        let Some(path) = &options.output else {
            return Err("--format pdf exige --output FICHIER.pdf".to_owned());
        };
        write_pdf(report, path)?;
        eprintln!("vigie: rapport écrit : {}", path.display());
        print_summary(report);
        return Ok(());
    }
    let rendered = match options.format {
        Format::Terminal | Format::Pdf => None,
        Format::Json => serde_json::to_string_pretty(&JsonReport::new(report)).ok(),
        Format::Sarif => serde_json::to_string_pretty(&report::sarif::render(report)).ok(),
        Format::Html => Some(report::html::render(report)),
        Format::Md => Some(report::markdown::render(report)),
        Format::Prompt => Some(correction_prompt(report, target, options.prompt_max)),
    };
    match (rendered, &options.output) {
        (None, None) => print_human(report),
        (None, Some(path)) => {
            return Err(format!(
                "--output demande un format de fichier (--format json|sarif|html|md|pdf|prompt) : {}",
                path.display()
            ));
        }
        (Some(text), None) => println!("{}", text.trim_end()),
        (Some(text), Some(path)) => {
            fs::write(path, text)
                .map_err(|e| format!("écriture impossible ({}) : {e}", path.display()))?;
            eprintln!("vigie: rapport écrit : {}", path.display());
            print_summary(report);
        }
    }
    Ok(())
}

pub(super) async fn scan(
    target: &Path,
    options: ScanOptions,
    online: bool,
    supabase: Option<(String, String)>,
) -> ExitCode {
    if !target.exists() {
        eprintln!("vigie: cible introuvable : {}", target.display());
        return ExitCode::from(2);
    }
    let config = Config::load(&config_dir(target));
    let files = collect_files(target, &config);
    if files.is_empty() {
        eprintln!("vigie: aucun fichier supporté à : {}", target.display());
        return ExitCode::from(2);
    }
    let request = AnalyzeRequest {
        files,
        git: None,
        root: target.is_dir().then(|| target.to_path_buf()),
    };
    let advisory_source = if online {
        AdvisorySource::Online(Bases::installed())
    } else {
        AdvisorySource::Local(Bases::installed())
    };
    let mut response = vigie_engine::analyze_with(&request, &config, &advisory_source).await;
    if let Some(probe) = supabase {
        probe_supabase(&request, &mut response, probe);
    }
    let plugin_cfg = run_plugins(&request, &mut response, &options.plugins);
    if let Some(dast) = &options.dast {
        match run_dast(dast, &plugin_cfg) {
            Ok((checks, issues)) => {
                response.checks.extend(checks);
                merge_issues(&mut response, issues);
            }
            Err(e) => return fail(e),
        }
    }
    let result = build_report(target, &request, &response, &options).and_then(|report| {
        if let Some(path) = &options.sbom {
            write_sbom(target, &request, &advisory_source, &config, path)?;
        }
        if let Some(path) = &options.write_baseline {
            write_baseline(&report, path)?;
        }
        emit(&report, &options, target)?;
        Ok(report)
    });
    match result {
        Ok(report) => gate(&report, &options),
        Err(e) => fail(e),
    }
}

/// Libellé de la cible : le nom du dossier plutôt que « . ».
pub(super) fn target_label(target: &Path) -> String {
    fs::canonicalize(target)
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| target.display().to_string())
}

/// Phase 5 : autorisation de la cible, confirmation explicite, outils
/// externes puis test IDOR natif.
#[allow(clippy::type_complexity)]
pub(super) fn run_dast(
    dast: &DastOptions,
    cfg: &PluginsConfig,
) -> Result<
    (
        Vec<vigie_engine::types::CheckReport>,
        Vec<(String, vigie_engine::types::Issue)>,
    ),
    String,
> {
    use std::io::{BufRead, IsTerminal, Write};
    use vigie_engine::plugins::dast;

    let target = dast::authorize(&dast.target, &cfg.dast_allowed_targets)?;
    let confirmed = match &dast.confirm {
        Some(host) => host.eq_ignore_ascii_case(&target.host),
        None if std::io::stdin().is_terminal() => {
            eprint!(
                "vigie: les tests dynamiques envoient des requêtes d'ATTAQUE à {} ({}).\n\
                 N'utilisez que sur une application de test qui vous appartient.\n\
                 Tapez le nom d'hôte « {} » pour confirmer : ",
                target.origin,
                dast.tools.join(", "),
                target.host
            );
            let _ = std::io::stderr().flush();
            let mut line = String::new();
            let _ = std::io::stdin().lock().read_line(&mut line);
            line.trim().eq_ignore_ascii_case(&target.host)
        }
        None => false,
    };
    if !confirmed {
        return Err(format!(
            "test dynamique non confirmé : relancez avec --dast-confirm {} (ou répondez à la question)",
            target.host
        ));
    }
    eprintln!(
        "vigie: tests dynamiques sur {} : {}",
        target.origin,
        dast.tools.join(", ")
    );
    let outcome = dast::run(&dast.tools, &target, cfg);
    let mut checks = outcome.checks;
    let mut issues = outcome.issues;
    if let Some(path) = &dast.idor {
        let text = fs::read_to_string(path)
            .map_err(|e| format!("plan IDOR illisible ({}) : {e}", path.display()))?;
        let idor = dast_idor::run(&text, &target);
        checks.push(idor.check);
        issues.extend(idor.issues);
    }
    Ok((checks, issues))
}

/// SBOM CycloneDX du projet (inventaire + vulnérabilités de la base OSV).
pub(super) fn write_sbom(
    target: &Path,
    request: &AnalyzeRequest,
    source: &AdvisorySource,
    config: &Config,
    path: &Path,
) -> Result<(), String> {
    let now = date::unix_now();
    let outcome = vigie_engine::sca::audit(
        request.root.as_deref(),
        &request.files,
        source,
        config.bases.freshness_days,
        now,
    );
    let have_advisories = outcome
        .checks
        .iter()
        .any(|c| c.id == "sca-osv" && c.status != CheckStatus::Skipped);
    let name = target
        .canonicalize()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| target.display().to_string());
    let doc = vigie_engine::sbom::cyclonedx(
        &name,
        &outcome.dependencies,
        have_advisories.then_some(outcome.advisories.as_slice()),
        &date::rfc3339(now),
    );
    let text = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
    fs::write(path, text + "\n")
        .map_err(|e| format!("écriture impossible ({}) : {e}", path.display()))?;
    eprintln!(
        "vigie: SBOM CycloneDX {} écrit : {} ({} composant(s){})",
        vigie_engine::sbom::SPEC_VERSION,
        path.display(),
        doc["components"].as_array().map_or(0, Vec::len),
        if have_advisories {
            ""
        } else {
            ", sans vulnérabilités : base OSV absente"
        }
    );
    Ok(())
}

/// Code de sortie de CI : 1 si un seuil est franchi.
pub(super) fn gate(report: &Report, options: &ScanOptions) -> ExitCode {
    let threshold = match options.fail_on {
        FailOn::Error => Some(0),
        FailOn::Warning => Some(1),
        FailOn::Info => Some(2),
        FailOn::None => None,
    };
    let mut reasons = Vec::new();
    if let Some(t) = threshold {
        let n = report
            .gating()
            .filter(|f| report::rank(&f.severity) <= t)
            .count();
        if n > 0 {
            reasons.push(format!(
                "{n} constat(s){} au-dessus du seuil --fail-on",
                if report.baseline.is_some() {
                    " nouveau(x)"
                } else {
                    ""
                }
            ));
        }
    }
    if let Some(min) = options.min_security_score
        && report.security.value < min
    {
        reasons.push(format!(
            "note de sécurité {} < {min}",
            report.security.value
        ));
    }
    if options.strict {
        let n = report.incomplete_checks().count();
        if n > 0 {
            reasons.push(format!(
                "{n} contrôle(s) non effectué(s) ou partiel(s) (--strict)"
            ));
        }
    }
    if reasons.is_empty() {
        ExitCode::SUCCESS
    } else {
        eprintln!("vigie: échec : {}", reasons.join(" ; "));
        ExitCode::from(1)
    }
}
