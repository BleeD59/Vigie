//! Bases locales : état, mise à jour signée, transfert hors ligne, construction.

use super::*;

pub(super) fn status() -> ExitCode {
    let config = Config::load(Path::new("."));
    let bases = Bases::installed();
    let now = date::unix_now();
    println!("Bases locales : {}", bases.dir().display());
    let state = bases.state(kb::OSV_BASE, kb::OSV_FILE, config.bases.freshness_days, now);
    let mark = match &state {
        BaseState::Missing { .. } => "x",
        BaseState::Present { stale: true, .. } => "!",
        BaseState::Present { .. } => "ok",
    };
    println!(
        "  {mark} OSV : {}",
        state.describe(config.bases.freshness_days)
    );
    if let BaseState::Present { ecosystems, .. } = &state {
        println!("       écosystèmes : {}", ecosystems.join(", "));
    }
    {
        use vigie_engine::supply_chain::{PACKAGES_BASE, PACKAGES_FILE};
        let state = bases.state(
            PACKAGES_BASE,
            PACKAGES_FILE,
            config.bases.freshness_days,
            now,
        );
        let mark = match &state {
            BaseState::Missing { .. } => "x",
            BaseState::Present { stale: true, .. } => "!",
            BaseState::Present { .. } => "ok",
        };
        println!(
            "  {mark} Index des paquets (slopsquatting) : {}",
            state.describe(config.bases.freshness_days)
        );
    }
    if let Ok(store) = Store::user() {
        let versions = store.versions();
        if !versions.is_empty() {
            println!("Versions installées (retour arrière : `vigie update --rollback`) :");
            for v in versions {
                let mark = if v.active { "*" } else { " " };
                println!(
                    "  {mark} {} (créée le {})",
                    v.id,
                    date::date_label(v.created)
                );
            }
        }
    }
    ExitCode::SUCCESS
}

pub(super) fn update(rollback: bool, from: Option<&Path>) -> ExitCode {
    let store = match Store::user() {
        Ok(store) => store,
        Err(e) => return fail(e),
    };
    if rollback {
        return match store.rollback() {
            Ok(id) => {
                println!("Bases revenues à la version {id}.");
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        };
    }
    if let Some(dir) = from {
        return match vigie_update::install_from_dir(&store, dir) {
            Ok(m) => {
                println!(
                    "Bases {} installées et vérifiées (signature, SHA-256).",
                    m.version
                );
                ExitCode::SUCCESS
            }
            Err(e) => fail(format!("mise à jour refusée : {e}")),
        };
    }
    let token_file = vigie_engine::paths::data_dir().map(|d| d.join("github-token"));
    let client = github::Client::new(github::token(token_file.as_deref()));
    println!(
        "Recherche de la dernière version des bases sur {}/{}…",
        github::OWNER,
        github::REPO
    );
    match vigie_update::update_bases(&store, &client) {
        Ok(UpdateOutcome::UpToDate(id)) => {
            println!("Bases déjà à jour (version {id}).");
            ExitCode::SUCCESS
        }
        Ok(UpdateOutcome::Installed(m)) => {
            println!(
                "Bases {} installées et vérifiées (signature, SHA-256).",
                m.version
            );
            ExitCode::SUCCESS
        }
        Err(e) => fail(format!("mise à jour impossible, bases inchangées : {e}")),
    }
}

pub(super) fn bundle(command: BundleCommand) -> ExitCode {
    let store = match Store::user() {
        Ok(store) => store,
        Err(e) => return fail(e),
    };
    match command {
        BundleCommand::Export { file } => match vigie_update::bundle::export(&store, &file) {
            Ok(id) => {
                println!("Bases {id} exportées dans {}.", file.display());
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        },
        BundleCommand::Import { file } => match vigie_update::bundle::import(&store, &file) {
            Ok(id) => {
                println!("Bases {id} importées et vérifiées (signature, SHA-256).");
                ExitCode::SUCCESS
            }
            Err(e) => fail(format!("import refusé : {e}")),
        },
    }
}

pub(super) fn bases_sign(dir: &Path) -> ExitCode {
    let Ok(key) = std::env::var("VIGIE_MINISIGN_KEY") else {
        return fail("VIGIE_MINISIGN_KEY absent (contenu du fichier de clé secrète minisign)");
    };
    let password = std::env::var("VIGIE_MINISIGN_PASSWORD").ok();
    if let Err(e) = vigie_update::release::prepare(dir, true) {
        return fail(e);
    }
    match vigie_update::release::sign(dir, &key, password) {
        Ok(()) => {
            println!("Manifeste signé : {}", dir.join(kb::MANIFEST_SIG).display());
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

pub(super) fn sign_file(file: &Path, comment: &str) -> ExitCode {
    let Ok(key) = std::env::var("VIGIE_MINISIGN_KEY") else {
        return fail("VIGIE_MINISIGN_KEY absent (contenu du fichier de clé secrète minisign)");
    };
    let password = std::env::var("VIGIE_MINISIGN_PASSWORD").ok();
    match vigie_update::release::sign_file(file, &key, password, comment) {
        Ok(sig) => {
            println!("Signature : {}", sig.display());
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

/// `ECOSYSTEME=chemin` → (écosystème, chemin).
pub(super) fn split_spec(spec: &str, option: &str) -> Result<(String, PathBuf), String> {
    spec.split_once('=')
        .map(|(eco, path)| (eco.to_owned(), PathBuf::from(path)))
        .ok_or_else(|| format!("{option} attend ECOSYSTEME=chemin, reçu « {spec} »"))
}

/// Listes d'entrée de `vigie bases build` (chacune `ECOSYSTEME=FICHIER`).
pub(super) struct BuildLists {
    pub(super) zips: Vec<String>,
    pub(super) names: Vec<String>,
    pub(super) popular: Vec<String>,
    pub(super) latest: Vec<String>,
}

pub(super) fn bases_build(lists: &BuildLists, out: &Path, date_arg: Option<u64>) -> ExitCode {
    match build_bases(lists, out, date_arg) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(e),
    }
}

pub(super) fn build_bases(
    lists: &BuildLists,
    out: &Path,
    date_arg: Option<u64>,
) -> Result<(), String> {
    let (zips, names, popular) = (&lists.zips, &lists.names, &lists.popular);
    if !lists.latest.is_empty() && names.is_empty() {
        return Err("--latest demande aussi --package-names (même index)".into());
    }
    if zips.is_empty() && names.is_empty() {
        return Err("rien à construire : --osv-zip ou --package-names requis".into());
    }
    let built_at = date_arg.unwrap_or_else(date::unix_now);
    std::fs::create_dir_all(out)
        .map_err(|e| format!("impossible de créer {} : {e}", out.display()))?;
    let mut bases = Vec::new();

    if !zips.is_empty() {
        let mut builder = osv::Builder::create(&out.join(kb::OSV_FILE))?;
        for spec in zips {
            let (ecosystem, zip) = split_spec(spec, "--osv-zip")?;
            let n = builder
                .add_zip(&ecosystem, &zip)
                .map_err(|e| format!("{} : {e}", zip.display()))?;
            eprintln!("  OSV {ecosystem} : {n} fiches");
        }
        let info = builder.finish(built_at)?;
        eprintln!(
            "Base OSV : {} fiches ({})",
            info.vulns,
            info.ecosystems.join(", ")
        );
        bases.push(kb::BaseEntry {
            name: kb::OSV_BASE.into(),
            date: built_at,
            source: "https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/all.zip".into(),
            ecosystems: info.ecosystems,
            files: vec![kb::FileEntry {
                path: kb::OSV_FILE.into(),
                ..Default::default()
            }],
        });
    }

    if !names.is_empty() {
        use vigie_engine::supply_chain::{PACKAGES_BASE, PACKAGES_FILE, index::IndexBuilder};
        let mut builder = IndexBuilder::create(&out.join(PACKAGES_FILE))?;
        for spec in names {
            let (ecosystem, list) = split_spec(spec, "--package-names")?;
            let n = builder.add_names(&ecosystem, &list)?;
            eprintln!("  noms {ecosystem} : {n}");
        }
        for spec in popular {
            let (ecosystem, list) = split_spec(spec, "--popular")?;
            let n = builder.add_popular(&ecosystem, &list, 5_000)?;
            eprintln!("  populaires {ecosystem} : {n}");
        }
        for spec in &lists.latest {
            let (ecosystem, list) = split_spec(spec, "--latest")?;
            let n = builder.add_latest(&ecosystem, &list)?;
            eprintln!("  dernières versions {ecosystem} : {n}");
        }
        let ecosystems = builder.finish(built_at)?;
        bases.push(kb::BaseEntry {
            name: PACKAGES_BASE.into(),
            date: built_at,
            source: "registres npm, PyPI, crates.io ; dernières versions : dump crates.io (voir \
                docs/VERIFICATIONS.md)"
                .into(),
            ecosystems,
            files: vec![kb::FileEntry {
                path: PACKAGES_FILE.into(),
                ..Default::default()
            }],
        });
    }

    let manifest = kb::Manifest {
        format: 1,
        version: date::iso_date(built_at),
        created: built_at,
        bases,
    };
    let text = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?;
    std::fs::write(out.join(kb::MANIFEST), text).map_err(|e| e.to_string())?;
    vigie_update::release::prepare(out, false)?;
    Ok(())
}
