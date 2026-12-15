//! Inventaire des dépendances d'un projet : versions installées (lockfiles),
//! directes et transitives, sinon versions déclarées (manifestes).
//!
//! Repris de l'app de bureau de Herald (`apps/desktop/src/engine/cve.rs`) et
//! rendu commun au CLI et à l'app.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::lockfile;
use crate::dependencies::{Dependency as Declared, manifest};
use crate::types::FileInput;

/// Dossiers jamais parcourus pour chercher des lockfiles (dépendances
/// installées, sorties de build, environnements virtuels).
const SKIP_DIRS: &[&str] = &[
    "node_modules",
    ".git",
    "target",
    "vendor",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    ".next",
    ".nuxt",
    ".turbo",
];

/// Profondeur maximale de recherche des lockfiles (monorepos).
const MAX_DEPTH: usize = 8;

/// Dépendance du projet, avec la version vérifiée.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Dependency {
    /// Écosystème au sens OSV (`npm`, `crates.io`, `PyPI`, `Go`, `Packagist`).
    pub ecosystem: String,
    pub name: String,
    /// Version installée (lockfile) ou, à défaut, déclarée (`^4.18.2` → `4.18.2`).
    pub version: String,
    /// Déclarée par le projet (sinon : tirée par une autre dépendance).
    pub direct: bool,
    /// Version exacte : lue dans un lockfile ou figée dans le manifeste
    /// (`==2.31.0`). Sinon c'est la borne basse d'une contrainte (`^4.18.2`) :
    /// la version installée peut être plus récente, une faille est à confirmer.
    pub resolved: bool,
    /// Fichier d'où vient la version (`package-lock.json`, `api/Cargo.toml`).
    pub source: String,
}

/// Résultat de l'inventaire.
#[derive(Clone, Debug, Default)]
pub struct Inventory {
    pub dependencies: Vec<Dependency>,
    /// Lockfiles lus (chemins relatifs).
    pub lockfiles: Vec<String>,
    /// Lockfiles illisibles : (chemin, erreur).
    pub errors: Vec<(String, String)>,
}

/// Fichiers utiles à l'inventaire sous `root` (chemins relatifs, `/`).
fn dependency_files(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let walker = ignore::WalkBuilder::new(root)
        .hidden(false)
        .git_ignore(false)
        .git_global(false)
        .git_exclude(false)
        .ignore(false)
        .max_depth(Some(MAX_DEPTH))
        .filter_entry(|entry| {
            !(entry.file_type().is_some_and(|t| t.is_dir())
                && entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| SKIP_DIRS.contains(&name)))
        })
        .build();
    for entry in walker.flatten() {
        if !entry.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        let Ok(relative) = entry.path().strip_prefix(root) else {
            continue;
        };
        let relative = relative.to_string_lossy().replace('\\', "/");
        if lockfile::is_lockfile(&relative)
            || lockfile::is_declaration(&relative)
            || manifest::is_manifest(&relative)
        {
            out.push(relative);
        }
    }
    out.sort();
    out
}

/// Dépendances du projet, directes et transitives, sans doublon.
///
/// Avec `root`, les lockfiles et manifestes sont relus sur le disque ; sans
/// `root`, seuls les manifestes présents dans `files` sont utilisés.
pub fn collect(root: Option<&Path>, files: &[FileInput]) -> Inventory {
    let source = Source {
        root,
        on_disk: root.map(dependency_files).unwrap_or_default(),
    };
    let manifests = source.manifests(files);
    let declared = source.declared(&manifests);
    let mut inventory = Inventory::default();
    let mut out = Deduped::default();
    // 1. Lockfiles : versions installées, directes et transitives.
    let locked = source.add_locked(&declared, &mut inventory, &mut out);
    // 2. Manifestes : seulement ce qu'aucun lockfile ne couvre.
    add_declared(manifests, &locked, &mut out);
    inventory.dependencies = out.list;
    inventory
}

type Key = (String, String);

fn key(ecosystem: &str, name: &str) -> Key {
    (ecosystem.to_owned(), lockfile::normalized(ecosystem, name))
}

/// Fichiers de dépendances du projet, lus sur le disque si `root` est donné.
struct Source<'a> {
    root: Option<&'a Path>,
    on_disk: Vec<String>,
}

impl Source<'_> {
    fn read(&self, relative: &str) -> Option<String> {
        let full = self.root?.join(relative);
        let size = std::fs::metadata(&full).ok()?.len();
        if size > lockfile::MAX_LOCKFILE_BYTES {
            return None;
        }
        std::fs::read_to_string(full).ok()
    }

    /// Manifestes : ceux du disque, sinon ceux des fichiers fournis.
    fn manifests(&self, files: &[FileInput]) -> Vec<(String, Vec<Declared>)> {
        if self.root.is_none() {
            return files
                .iter()
                .filter_map(|f| Some((f.path.clone(), manifest::parse(&f.path, &f.code)?)))
                .collect();
        }
        self.on_disk
            .iter()
            .filter(|p| manifest::is_manifest(p))
            .filter_map(|p| Some((p.clone(), manifest::parse(p, &self.read(p)?)?)))
            .collect()
    }

    /// Noms déclarés (manifestes et fichiers de déclaration) : distinguent
    /// les dépendances directes.
    fn declared(&self, manifests: &[(String, Vec<Declared>)]) -> HashSet<Key> {
        let mut declared: HashSet<Key> = manifests
            .iter()
            .flat_map(|(_, deps)| deps)
            .map(|dep| key(dep.manager.osv_ecosystem(), &dep.name))
            .collect();
        for path in self.on_disk.iter().filter(|p| lockfile::is_declaration(p)) {
            if let Some(text) = self.read(path) {
                let names = lockfile::declared_names(path, &text);
                declared.extend(names.into_iter().map(|(eco, name)| key(eco, &name)));
            }
        }
        declared
    }

    /// Versions des lockfiles ; `go.sum` seulement pour les modules que
    /// `go.mod` ne liste pas. Renvoie les paquets couverts.
    fn add_locked(
        &self,
        declared: &HashSet<Key>,
        inventory: &mut Inventory,
        out: &mut Deduped,
    ) -> HashSet<Key> {
        let mut locked = HashSet::new();
        let (go_sums, lockfiles): (Vec<&String>, Vec<&String>) = self
            .on_disk
            .iter()
            .filter(|p| lockfile::is_lockfile(p))
            .partition(|p| p.ends_with("go.sum"));
        for path in lockfiles.into_iter().chain(go_sums) {
            let Some(found) = self.parse_lockfile(path, inventory) else {
                continue;
            };
            inventory.lockfiles.push(path.clone());
            let is_go_sum = path.ends_with("go.sum");
            for entry in found {
                let k = key(entry.ecosystem, &entry.name);
                if is_go_sum && locked.contains(&k) {
                    continue;
                }
                let direct = entry.direct.unwrap_or_else(|| declared.contains(&k));
                locked.insert(k);
                out.push(Dependency {
                    ecosystem: entry.ecosystem.to_owned(),
                    name: entry.name,
                    version: entry.version,
                    direct,
                    resolved: true,
                    source: path.clone(),
                });
            }
        }
        locked
    }

    /// Entrées d'un lockfile, ou l'erreur notée dans l'inventaire.
    fn parse_lockfile(
        &self,
        path: &str,
        inventory: &mut Inventory,
    ) -> Option<Vec<lockfile::Locked>> {
        let Some(text) = self.read(path) else {
            inventory.errors.push((
                path.to_owned(),
                "fichier illisible ou trop volumineux".into(),
            ));
            return None;
        };
        if let Some(error) = lockfile::syntax_error(path, &text) {
            inventory.errors.push((path.to_owned(), error));
            return None;
        }
        lockfile::parse(path, &text)
    }
}

/// Dépendances des manifestes qu'aucun lockfile ne couvre.
fn add_declared(manifests: Vec<(String, Vec<Declared>)>, locked: &HashSet<Key>, out: &mut Deduped) {
    for (path, deps) in manifests {
        for dep in deps {
            let ecosystem = dep.manager.osv_ecosystem();
            if locked.contains(&key(ecosystem, &dep.name)) {
                continue;
            }
            let Some((version, resolved)) = declared_version(ecosystem, &dep.version_spec) else {
                continue;
            };
            out.push(Dependency {
                ecosystem: ecosystem.to_owned(),
                name: dep.name,
                version,
                direct: true,
                resolved,
                source: path.clone(),
            });
        }
    }
}

/// Liste sans doublon (écosystème, nom, version) ; un paquet à la fois direct
/// et transitif reste direct.
#[derive(Default)]
struct Deduped {
    list: Vec<Dependency>,
    index: HashMap<(String, String, String), usize>,
}

impl Deduped {
    fn push(&mut self, dep: Dependency) {
        let key = (dep.ecosystem.clone(), dep.name.clone(), dep.version.clone());
        match self.index.get(&key) {
            Some(&ix) => self.list[ix].direct |= dep.direct,
            None => {
                self.index.insert(key, self.list.len());
                self.list.push(dep);
            }
        }
    }
}

/// Version à vérifier pour une contrainte de manifeste, et si elle est exacte.
///
/// `None` quand la contrainte ne dit rien de la version installée (`*`,
/// `latest`, `>=2.0`, `<3`) : la vérifier produirait des faux positifs.
pub fn declared_version(ecosystem: &str, spec: &str) -> Option<(String, bool)> {
    let spec = spec.trim();
    let version = clean_version(spec)?;
    let exact = match ecosystem {
        // pip : seul `==` fige la version ; `~=1.4` en donne la borne basse.
        "PyPI" => {
            if spec.starts_with("~=") && !spec.contains(',') {
                return Some((version, false));
            }
            if !spec.starts_with("==") || spec.contains(['*', ',']) {
                return None;
            }
            true
        }
        // go.mod : toujours une version exacte.
        "Go" => true,
        // npm / Cargo : une borne haute ou une union ne donne pas la version installée.
        _ => {
            if spec.starts_with(['>', '<']) || spec.contains("||") || spec.contains(' ') {
                return None;
            }
            // Version nue : exacte en npm, compatible (`^`) en Cargo.
            match ecosystem {
                "npm" => spec.starts_with('=') || spec.starts_with(|c: char| c.is_ascii_digit()),
                _ => spec.starts_with('='),
            }
        }
    };
    Some((version, exact))
}

/// `^4.18.2` → `4.18.2` ; `None` pour une version non figée (`*`, `latest`, plage).
fn clean_version(spec: &str) -> Option<String> {
    let version = spec
        .trim()
        .trim_start_matches(|c: char| !c.is_ascii_digit())
        .split([' ', ',', '|'])
        .next()
        .unwrap_or_default()
        .trim();
    let valid = !version.is_empty()
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+' | '_'))
        && !version.contains(['x', 'X'])
        && version.chars().next().is_some_and(|c| c.is_ascii_digit());
    valid.then(|| version.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn project(name: &str, files: &[(&str, &str)]) -> std::path::PathBuf {
        let root =
            std::env::temp_dir().join(format!("vigie-inventory-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for (path, text) in files {
            let full = root.join(path);
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(full, text).unwrap();
        }
        root
    }

    #[test]
    fn lockfile_wins_over_the_manifest_and_adds_transitives() {
        let root = project(
            "lock",
            &[
                ("package.json", r#"{"dependencies":{"express":"^4.18.0"}}"#),
                (
                    "package-lock.json",
                    r#"{"lockfileVersion":3,"packages":{
                        "":{"dependencies":{"express":"^4.18.0"}},
                        "node_modules/express":{"version":"4.21.1"},
                        "node_modules/qs":{"version":"6.11.0"}}}"#,
                ),
                ("node_modules/x/package-lock.json", "{ ignoré"),
            ],
        );
        let inv = collect(Some(&root), &[]);
        assert!(inv.errors.is_empty(), "{:?}", inv.errors);
        let express = inv
            .dependencies
            .iter()
            .find(|d| d.name == "express")
            .unwrap();
        assert_eq!((express.version.as_str(), express.direct), ("4.21.1", true));
        let qs = inv.dependencies.iter().find(|d| d.name == "qs").unwrap();
        assert!(!qs.direct && qs.resolved);
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn unreadable_lockfile_is_reported_not_ignored() {
        let root = project("broken", &[("Cargo.lock", "[[package]\nname =")]);
        let inv = collect(Some(&root), &[]);
        assert_eq!(inv.errors.len(), 1);
        assert_eq!(inv.errors[0].0, "Cargo.lock");
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn manifest_alone_gives_declared_versions_to_confirm() {
        let files = [FileInput {
            path: "package.json".into(),
            code: r#"{"dependencies":{"lodash":"^4.17.15","left-pad":"*"}}"#.into(),
        }];
        let inv = collect(None, &files);
        assert_eq!(inv.dependencies.len(), 1);
        assert_eq!(inv.dependencies[0].version, "4.17.15");
        assert!(!inv.dependencies[0].resolved);
    }

    #[test]
    fn declared_versions_by_ecosystem() {
        assert_eq!(
            declared_version("PyPI", "==2.31.0"),
            Some(("2.31.0".into(), true))
        );
        assert_eq!(declared_version("PyPI", ">=2.0"), None);
        assert_eq!(
            declared_version("npm", "4.17.21"),
            Some(("4.17.21".into(), true))
        );
        assert_eq!(
            declared_version("crates.io", "1.0"),
            Some(("1.0".into(), false))
        );
        assert_eq!(declared_version("npm", "^1.0.0 || ^2.0.0"), None);
    }
}
