//! Collecte des fichiers d'un projet, avec les mêmes règles que le backend quand il
//! récupère un dépôt (`herald-app/src/source/filter.rs` et `source/mod.rs`) : mêmes
//! dossiers ignorés, même taille maximale, même bruit écarté, mêmes fichiers gardés.
//!
//! En local, le dossier contient aussi ce qu'un clone n'aurait pas : fichiers
//! ignorés par Git, caches, environnements et produits de compilation. Le
//! parcours les écarte (`walk_project`) : règles `.gitignore` / `.ignore` /
//! `.git/info/exclude` à tous les niveaux, dossiers cachés (sauf ceux de
//! configuration), dossiers générés connus, et dossiers marqués comme cache
//! (`CACHEDIR.TAG`), environnement Python (`pyvenv.cfg`) ou paquet compilé
//! (`.app`, `.framework`…).

use std::fs;
use std::path::Path;

use ignore::{DirEntry, WalkBuilder};

use vigie_engine::builtins::devops;
use vigie_engine::dependencies::manifest;
use vigie_engine::language::Language;
use vigie_engine::types::FileInput;

/// Limites proposées dans Réglages > Analyse (le backend gardait 5 000 fichiers ;
/// l'analyse étant locale, la limite suit les gros dépôts).
pub const FILE_LIMITS: [usize; 4] = [5_000, 20_000, 50_000, 100_000];
/// Limite par défaut, tant que l'utilisateur n'en a pas choisi une autre.
pub const DEFAULT_MAX_FILES: usize = 50_000;
/// Réglage local : nombre maximal de fichiers analysés.
pub const MAX_FILES_SETTING: &str = "max_files";
/// Code lu au plus pour une analyse. Le moteur garde tous les fichiers en
/// mémoire en même temps (ses règles croisent les fichiers) : ce budget borne
/// la mémoire, quelle que soit la limite de fichiers.
pub const MAX_TOTAL_BYTES: u64 = 512 * 1024 * 1024;

/// Taille maximale d'un fichier (`MAX_FILE_BYTES` du backend).
pub const MAX_FILE_BYTES: u64 = 500 * 1024;

const SKIP_DIRS: &[&str] = &[
    "node_modules",
    "vendor",
    "dist",
    "build",
    "target",
    "bin",
    "obj",
    "out",
    ".git",
    ".claude",
    ".idea",
    ".vscode",
    "__pycache__",
    ".next",
    "coverage",
    ".cache",
    ".turbo",
    ".vercel",
    "generated",
    "storybook-static",
];

/// Dossiers générés par les outils (caches, dépendances installées, sorties de
/// compilation), en plus de `SKIP_DIRS` ; les dossiers cachés sont traités à part.
const GENERATED_DIRS: &[&str] = &[
    "DerivedData",
    "Pods",
    "Carthage",
    "xcuserdata",
    "venv",
    "bower_components",
    "jspm_packages",
    "site-packages",
    "htmlcov",
    "_build",
    "deps",
    "elm-stuff",
    "zig-cache",
    "zig-out",
];

/// Suffixes de dossiers compilés ou d'empaquetage (`App.app`, `Capacitor.framework`…).
const GENERATED_DIR_SUFFIXES: &[&str] = &[
    ".app",
    ".framework",
    ".xcframework",
    ".dsym",
    ".xcarchive",
    ".egg-info",
];

/// Dossiers cachés qui contiennent de la configuration à analyser (CI, hooks,
/// conteneurs de développement) ; les autres (`.venv`, `.gradle`, `.utmp`…)
/// sont des caches ou des réglages d'outils.
const KEPT_HIDDEN_DIRS: &[&str] = &[
    ".github",
    ".gitlab",
    ".circleci",
    ".buildkite",
    ".gitea",
    ".forgejo",
    ".woodpecker",
    ".tekton",
    ".devcontainer",
    ".docker",
    ".husky",
    ".config",
    ".storybook",
    ".well-known",
    ".changeset",
    ".cargo",
];

/// Fichiers qui marquent un dossier comme cache (norme `CACHEDIR.TAG`) ou
/// comme environnement virtuel Python.
const GENERATED_DIR_MARKERS: &[&str] = &["CACHEDIR.TAG", "pyvenv.cfg"];

/// Dossier à ne pas parcourir (voir l'en-tête du module).
fn is_skipped_dir(name: &str, path: &Path) -> bool {
    if SKIP_DIRS.contains(&name) || GENERATED_DIRS.contains(&name) || name == ".DS_Store" {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    if GENERATED_DIR_SUFFIXES
        .iter()
        .any(|suffix| lower.ends_with(suffix))
    {
        return true;
    }
    if name.starts_with('.') && !KEPT_HIDDEN_DIRS.contains(&name) {
        return true;
    }
    GENERATED_DIR_MARKERS
        .iter()
        .any(|marker| path.join(marker).is_file())
}

/// Parcourt les fichiers du projet (liens symboliques non suivis) et appelle
/// `visit` avec le chemin relatif (séparateur `/`) et la taille ; `visit`
/// renvoie `false` pour arrêter.
fn walk_project(root: &Path, mut visit: impl FnMut(String, u64) -> bool) {
    let walker = WalkBuilder::new(root)
        // Les dossiers cachés sont filtrés par `is_skipped_dir` ; les fichiers
        // cachés (`.env`, `.gitlab-ci.yml`) restent analysés.
        .hidden(false)
        // Seulement les règles du projet : pas celles des dossiers parents ni
        // l'exclusion globale de l'utilisateur, pour un résultat reproductible.
        .parents(false)
        .git_global(false)
        .require_git(false)
        .follow_links(false)
        .filter_entry(|entry: &DirEntry| {
            entry.depth() == 0
                || !entry.file_type().is_some_and(|kind| kind.is_dir())
                || !is_skipped_dir(&entry.file_name().to_string_lossy(), entry.path())
        })
        .build();
    for entry in walker.flatten() {
        if !entry.file_type().is_some_and(|kind| kind.is_file()) {
            continue;
        }
        let Ok(relative) = entry.path().strip_prefix(root) else {
            continue;
        };
        let relative = relative
            .components()
            .map(|c| c.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/");
        let size = entry.metadata().map_or(u64::MAX, |m| m.len());
        if !visit(relative, size) {
            return;
        }
    }
}

/// Fichiers lus pour l'analyse.
pub struct Collected {
    pub files: Vec<FileInput>,
    /// Fichiers qui auraient été analysés sans limite (`files.len()` au moins).
    pub candidates: usize,
}

/// Fichiers retenus, chemins relatifs à `root` avec des `/`, dans un ordre
/// stable. Au plus `max_files` fichiers et [`MAX_TOTAL_BYTES`] de code, pris à
/// tour de rôle dans chaque dossier de premier niveau quand tout ne tient pas.
/// `on_read(lus, à lire)` suit la lecture.
pub fn collect_files(
    root: &Path,
    max_files: usize,
    mut on_read: impl FnMut(usize, usize),
) -> Collected {
    let mut candidates = Vec::new();
    walk_project(root, |relative, size| {
        if keep(&relative, size) {
            candidates.push((relative, size));
        }
        true
    });
    let total = candidates.len();
    let chosen = select_fairly(candidates, max_files, MAX_TOTAL_BYTES);

    let to_read = chosen.len();
    let mut files = Vec::with_capacity(to_read);
    for (ix, relative) in chosen.into_iter().enumerate() {
        if let Ok(code) = fs::read_to_string(root.join(&relative)) {
            files.push(FileInput {
                path: relative,
                code,
            });
        }
        if ix % 250 == 0 || ix + 1 == to_read {
            on_read(ix + 1, to_read);
        }
    }
    Collected {
        files,
        candidates: total,
    }
}

/// Choisit au plus `max_files` fichiers et `max_bytes` octets parmi
/// `candidates` (chemin, taille). Tout tient : tout est gardé. Sinon les
/// dossiers de premier niveau (les paquets d'un monorepo, `src`, `tests`…)
/// fournissent un fichier chacun à leur tour, pour qu'aucun ne soit écarté en
/// bloc par l'ordre alphabétique. Résultat trié.
fn select_fairly(
    mut candidates: Vec<(String, u64)>,
    max_files: usize,
    max_bytes: u64,
) -> Vec<String> {
    candidates.sort();
    let bytes: u64 = candidates.iter().map(|(_, size)| *size).sum();
    if candidates.len() <= max_files && bytes <= max_bytes {
        return candidates.into_iter().map(|(path, _)| path).collect();
    }

    // Files par dossier de premier niveau, dans l'ordre des chemins.
    let mut groups: Vec<(String, std::collections::VecDeque<(String, u64)>)> = Vec::new();
    for (path, size) in candidates {
        let top = path.split_once('/').map_or("", |(top, _)| top).to_owned();
        match groups.last_mut() {
            Some((name, queue)) if *name == top => queue.push_back((path, size)),
            _ => groups.push((top, std::collections::VecDeque::from([(path, size)]))),
        }
    }

    let mut chosen = Vec::new();
    let mut used = 0u64;
    while chosen.len() < max_files && groups.iter().any(|(_, queue)| !queue.is_empty()) {
        for (_, queue) in &mut groups {
            if chosen.len() >= max_files {
                break;
            }
            if let Some(path) = take_fitting(queue, &mut used, max_bytes) {
                chosen.push(path);
            }
        }
    }
    chosen.sort();
    chosen
}

/// Premier fichier de la file qui tient dans le budget restant ; ceux qui le
/// dépassent sont passés (un plus petit du même dossier peut encore tenir).
fn take_fitting(
    queue: &mut std::collections::VecDeque<(String, u64)>,
    used: &mut u64,
    max_bytes: u64,
) -> Option<String> {
    while let Some((path, size)) = queue.pop_front() {
        if *used + size <= max_bytes {
            *used += size;
            return Some(path);
        }
    }
    None
}

/// Chemins des fichiers que l'analyse retiendrait, sans les lire (carte du
/// code de l'onglet Général), triés.
pub fn analyzed_paths(root: &Path, max_files: usize) -> Vec<String> {
    let mut candidates = Vec::new();
    walk_project(root, |relative, size| {
        if keep(&relative, size) {
            candidates.push((relative, size));
        }
        true
    });
    select_fairly(candidates, max_files, MAX_TOTAL_BYTES)
}

/// Tous les fichiers du projet pour l'explorateur (dossiers ignorés ou générés
/// écartés, aucun filtre de taille ni de type), chemins relatifs avec des `/`, triés.
pub fn project_files(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    walk_project(root, |relative, _| {
        if !relative.ends_with(".DS_Store") {
            out.push(relative);
        }
        out.len() < MAX_TREE_FILES
    });
    out.sort();
    out
}

/// Limite de l'explorateur, pour garder l'arbre lisible et rapide.
const MAX_TREE_FILES: usize = 100_000;

/// Copie de `filter::keep` du backend.
fn keep(path: &str, size: u64) -> bool {
    if size > MAX_FILE_BYTES {
        return false;
    }
    if path.split('/').any(|seg| SKIP_DIRS.contains(&seg)) {
        return false;
    }
    // `.github` reste ignoré, sauf les workflows CI (matière de la catégorie DevOps).
    if path.split('/').any(|seg| seg == ".github") && !devops::is_ci_workflow(path) {
        return false;
    }
    if is_noise(path) {
        return false;
    }
    Language::from_path(path).is_some()
        || manifest::is_manifest(path)
        // Configuration Java : valeurs lues par `getProperty` (analyse de flux).
        || path.ends_with(".properties")
        || is_sensitive(path)
        || is_web_asset(path)
        || devops::is_dockerfile(path)
        || devops::is_ci_workflow(path)
}

fn is_web_asset(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    [".html", ".htm", ".xhtml", ".css", ".scss", ".sass", ".less"]
        .iter()
        .any(|e| name.ends_with(e))
}

fn is_noise(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    if name.ends_with(".min.js")
        || name.ends_with(".min.mjs")
        || name.ends_with(".min.css")
        || name.ends_with(".bundle.js")
        || name.ends_with(".map")
    {
        return true;
    }
    if name.ends_with(".d.ts") || name.contains(".generated.") || name.contains(".gen.") {
        return true;
    }
    if lower.split('/').any(|s| {
        matches!(
            s,
            "seeds" | "fixtures" | "snapshots" | "__snapshots__" | "__mocks__"
        )
    }) {
        return true;
    }
    name.starts_with("seed-") || name.starts_with("seed.")
}

fn is_sensitive(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    name.starts_with(".env")
        || matches!(
            name.as_str(),
            "id_rsa"
                | "id_dsa"
                | "id_ecdsa"
                | "id_ed25519"
                | "credentials.json"
                | ".npmrc"
                | ".pypirc"
                | ".netrc"
                | ".htpasswd"
                | "kubeconfig"
                | ".dockercfg"
                | ".pgpass"
                | ".boto"
                | ".s3cfg"
                | "terraform.tfstate"
                | "terraform.tfstate.backup"
        )
        || [".pem", ".key", ".p12", ".pfx", ".keystore", ".jks", ".ppk"]
            .iter()
            .any(|e| name.ends_with(e))
}

#[cfg(test)]
mod tests;
