//! Contrôles locaux : scripts d'installation, dépendances git/URL, lockfiles.

use super::*;

pub(super) fn local_checks(root: &Path, out: &mut Outcome) {
    let files = dependency_files(root);
    for file in &files {
        let name = file.rsplit('/').next().unwrap_or(file);
        let Some(text) = read(root, file) else {
            continue;
        };
        let issues = match name {
            "package.json" => package_json_issues(&files, file, &text),
            "requirements.txt" => requirements_issues(&text),
            "pyproject.toml" => pyproject_issues(&files, file, &text),
            "Cargo.toml" => cargo_git_issues(&text),
            "go.mod" => go_mod_issues(&files, file, &text),
            "package-lock.json" | "npm-shrinkwrap.json" => {
                lockfile_scripts_issue(&text).into_iter().collect()
            }
            _ => Vec::new(),
        };
        out.issues
            .extend(issues.into_iter().map(|issue| (file.clone(), issue)));
    }

    // Lockfiles non commités (dépôt git uniquement).
    let mut detail = format!("{} fichiers de dépendances examinés", files.len());
    match tracked_files(root) {
        Some(tracked) => {
            let untracked = files
                .iter()
                .filter(|f| lockfile::is_lockfile(f) && !tracked.contains(f.as_str()));
            for file in untracked {
                out.issues.push((file.clone(), uncommitted_lockfile()));
            }
        }
        None => detail.push_str(" ; pas de dépôt git : lockfiles non commités non vérifiés"),
    }
    out.checks.push(CheckReport::new(
        CHECK_LOCAL,
        "Scripts d'installation, dépendances git/URL, lockfiles",
        CheckStatus::Done,
        detail,
    ));
}

pub(super) fn uncommitted_lockfile() -> Issue {
    issue(
        "uncommitted-lockfile",
        Severity::Warning,
        "Lockfile présent mais non commité : la CI et les autres développeurs \
         installent des versions différentes ; commitez-le"
            .to_owned(),
        0,
    )
}

/// `package.json` : scripts d'installation, dépendances git/URL, lockfile.
pub(super) fn package_json_issues(files: &[String], file: &str, text: &str) -> Vec<Issue> {
    let Ok(json) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let mut issues = Vec::new();
    for hook in ["preinstall", "install", "postinstall"] {
        if let Some(cmd) = json["scripts"][hook].as_str() {
            issues.push(issue(
                "install-script",
                Severity::Warning,
                format!(
                    "Script « {hook} » exécuté à chaque installation (`{}`) — vecteur classique \
                     d'attaque de la chaîne d'approvisionnement ; préférez une commande explicite",
                    cmd.chars().take(80).collect::<String>()
                ),
                find_line(text, &format!("\"{hook}\"")),
            ));
        }
    }
    let sections = ["dependencies", "devDependencies", "optionalDependencies"]
        .into_iter()
        .filter_map(|section| json[section].as_object());
    let mut has_deps = false;
    for map in sections {
        has_deps |= !map.is_empty();
        let from_url = map
            .iter()
            .filter_map(|(dep, spec)| Some((dep, spec.as_str()?)))
            .filter(|(_, spec)| npm_spec_is_url(spec));
        for (dep, spec) in from_url {
            issues.push(issue(
                "dependency-from-url",
                Severity::Warning,
                format!(
                    "« {dep} » vient d'un dépôt git, d'une URL ou d'un fichier (`{spec}`) : \
                     ni version publiée ni avis de sécurité ; épinglez un commit ou publiez le paquet"
                ),
                find_line(text, &format!("\"{dep}\"")),
            ));
        }
    }
    if has_deps && !has_lockfile(files, file, NPM_LOCKS) {
        issues.push(issue(
            "missing-lockfile",
            Severity::Warning,
            "Aucun lockfile npm/yarn/pnpm : chaque installation peut résoudre des versions \
             différentes (et nouvelles) des dépendances ; commitez le lockfile"
                .to_owned(),
            0,
        ));
    }
    issues
}

/// `requirements.txt` : dépendances tirées d'une URL ou d'un dépôt git.
pub(super) fn requirements_issues(text: &str) -> Vec<Issue> {
    text.lines()
        .enumerate()
        .map(|(i, line)| (i, line.split('#').next().unwrap_or("").trim()))
        .filter(|(_, l)| {
            l.starts_with("git+")
                || l.contains(" @ git+")
                || l.contains(" @ http")
                || l.starts_with("http://")
                || l.starts_with("https://")
        })
        .map(|(i, l)| {
            issue(
                "dependency-from-url",
                Severity::Warning,
                format!("Dépendance tirée d'une URL ou d'un dépôt git : `{l}`"),
                i + 1,
            )
        })
        .collect()
}

/// `pyproject.toml` : dépendances déclarées sans lockfile.
pub(super) fn pyproject_issues(files: &[String], file: &str, text: &str) -> Vec<Issue> {
    let Ok(doc) = toml::from_str::<toml::Value>(text) else {
        return Vec::new();
    };
    let pep621 = doc
        .get("project")
        .and_then(|p| p.get("dependencies"))
        .and_then(toml::Value::as_array)
        .is_some_and(|a| !a.is_empty());
    let poetry = doc
        .get("tool")
        .and_then(|t| t.get("poetry"))
        .and_then(|p| p.get("dependencies"))
        .and_then(toml::Value::as_table)
        .is_some_and(|t| t.keys().any(|k| k != "python"));
    if !(pep621 || poetry) || has_lockfile(files, file, PY_LOCKS) {
        return Vec::new();
    }
    vec![issue(
        "missing-lockfile",
        Severity::Info,
        "Aucun lockfile Python (poetry.lock, uv.lock, Pipfile.lock, pdm.lock) : \
         les versions installées ne sont pas reproductibles"
            .to_owned(),
        0,
    )]
}

/// `Cargo.toml` : dépendances tirées d'un dépôt git.
pub(super) fn cargo_git_issues(text: &str) -> Vec<Issue> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| line.contains("git =") || line.contains("git="))
        .map(|(i, _)| {
            issue(
                "dependency-from-url",
                Severity::Info,
                "Dépendance Rust tirée d'un dépôt git : épinglez `rev` et surveillez-la \
                 (aucun avis de sécurité crates.io)"
                    .to_owned(),
                i + 1,
            )
        })
        .collect()
}

/// `go.mod` : modules requis sans `go.sum`.
pub(super) fn go_mod_issues(files: &[String], file: &str, text: &str) -> Vec<Issue> {
    if !text.contains("require") || files.contains(&format!("{}go.sum", prefix(file))) {
        return Vec::new();
    }
    vec![issue(
        "missing-lockfile",
        Severity::Warning,
        "go.sum absent : les sommes de contrôle des modules ne sont pas vérifiées".to_owned(),
        0,
    )]
}

/// Dépendances avec scripts d'installation (package-lock v2/v3).
pub(super) fn lockfile_scripts_issue(text: &str) -> Option<Issue> {
    let json = serde_json::from_str::<serde_json::Value>(text).ok()?;
    let packages = json["packages"].as_object()?;
    let with_scripts: Vec<&str> = packages
        .iter()
        .filter(|(_, p)| p["hasInstallScript"].as_bool() == Some(true))
        .filter_map(|(k, _)| k.rsplit_once("node_modules/").map(|(_, n)| n))
        .collect();
    if with_scripts.is_empty() {
        return None;
    }
    let shown: Vec<&str> = with_scripts.iter().take(10).copied().collect();
    let more = if with_scripts.len() > shown.len() {
        ", …"
    } else {
        ""
    };
    Some(issue(
        "install-script",
        Severity::Info,
        format!(
            "{} dépendance(s) exécutent un script à l'installation ({}{more}) : \
             envisagez `npm ci --ignore-scripts` et une liste d'autorisations",
            with_scripts.len(),
            shown.join(", "),
        ),
        0,
    ))
}

pub(super) fn prefix(file: &str) -> String {
    match file.rsplit_once('/') {
        Some((dir, _)) => format!("{dir}/"),
        None => String::new(),
    }
}

/// Fichiers suivis par git (arbre de HEAD), relatifs à `root` ; `None` si
/// `root` n'est pas la racine d'un dépôt lisible.
pub(super) fn tracked_files(root: &Path) -> Option<std::collections::HashSet<String>> {
    let repo = gix::open(root).ok()?;
    let tree = repo.head_commit().ok()?.tree().ok()?;
    let mut out = std::collections::HashSet::new();
    let mut stack = vec![(tree.id, String::new())];
    while let Some((id, prefix)) = stack.pop() {
        let object = repo.find_object(id).ok()?;
        let tree = object.try_into_tree().ok()?;
        let decoded = tree.decode().ok()?;
        for entry in &decoded.entries {
            let name = entry.filename.to_string();
            let path = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            if entry.mode.is_tree() {
                if !path.ends_with("node_modules") {
                    stack.push((entry.oid.to_owned(), path));
                }
            } else {
                out.insert(path);
            }
        }
    }
    Some(out)
}
