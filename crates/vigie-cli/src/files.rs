//! Fichiers à analyser : parcours du projet, dossiers ignorés.

use super::*;

/// Dossiers jamais analysés (dépendances installées, métadonnées git).
pub(super) const SKIP_DIRS: &[&str] = &[
    "node_modules",
    ".git",
    "vendor",
    ".venv",
    "venv",
    "__pycache__",
];

/// Fichiers du projet : respecte `.gitignore` (sorties de build ignorées),
/// inclut les fichiers cachés (`.github/`, `.cursor/`…). Les secrets sont
/// cherchés séparément dans tous les fichiers, build compris.
pub(super) fn collect_files(p: &Path, config: &Config) -> Vec<FileInput> {
    if p.is_file() {
        return read_file(p).into_iter().collect();
    }
    let walker = ignore::WalkBuilder::new(p)
        .hidden(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .require_git(false)
        .filter_entry(|e| {
            !(e.file_type().is_some_and(|t| t.is_dir())
                && e.file_name()
                    .to_str()
                    .is_some_and(|n| SKIP_DIRS.contains(&n)))
        })
        .build();
    walker
        .flatten()
        .filter(|e| e.file_type().is_some_and(|t| t.is_file()))
        .filter(|e| !is_ignored(e.path(), &config.ignore))
        .map(|e| {
            let path = e.path();
            let display = path.display().to_string();
            let wanted = is_supported(path)
                || is_manifest(path)
                || display.ends_with(".properties")
                || vigie_engine::builtins::devops::is_dockerfile(&display)
                || vigie_engine::builtins::devops::is_ci_workflow(&display);
            let code = if wanted {
                vigie_engine::util::or_warn(
                    fs::read_to_string(path),
                    &format!("{display} illisible, ignoré"),
                )
            } else {
                String::new()
            };
            FileInput {
                path: display,
                code,
            }
        })
        .collect()
}

pub(super) fn is_supported(p: &Path) -> bool {
    Language::from_path(&p.display().to_string()).is_some()
}

pub(super) fn is_manifest(p: &Path) -> bool {
    p.to_str().is_some_and(manifest::is_manifest)
}

pub(super) fn is_ignored(path: &Path, patterns: &[String]) -> bool {
    patterns.iter().any(|pat| {
        let pat = pat.trim_matches('/');
        !pat.is_empty() && path.components().any(|c| c.as_os_str() == pat)
    })
}

pub(super) fn read_file(p: &Path) -> Option<FileInput> {
    let code = fs::read_to_string(p).ok()?;
    Some(FileInput {
        path: p.display().to_string(),
        code,
    })
}
