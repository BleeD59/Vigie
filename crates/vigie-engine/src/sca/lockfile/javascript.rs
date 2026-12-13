//! Lockfiles JavaScript : npm (v1 à v3), Yarn (classique et Berry), pnpm.

use super::*;

#[derive(Deserialize)]
pub(super) struct NpmLock {
    /// v2 / v3 : `"node_modules/a/node_modules/b": { "version": … }`.
    #[serde(default)]
    packages: BTreeMap<String, NpmPackage>,
    /// v1 : arbre imbriqué.
    #[serde(default)]
    dependencies: BTreeMap<String, NpmV1Dependency>,
}

#[derive(Deserialize)]
pub(super) struct NpmPackage {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    link: bool,
    #[serde(default)]
    dependencies: BTreeMap<String, serde_json::Value>,
    #[serde(default, rename = "devDependencies")]
    dev_dependencies: BTreeMap<String, serde_json::Value>,
    #[serde(default, rename = "optionalDependencies")]
    optional_dependencies: BTreeMap<String, serde_json::Value>,
}

#[derive(Deserialize)]
pub(super) struct NpmV1Dependency {
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    dependencies: BTreeMap<String, NpmV1Dependency>,
}

pub(super) fn npm_lock(text: &str) -> Vec<Locked> {
    let Ok(lock) = serde_json::from_str::<NpmLock>(text) else {
        return Vec::new();
    };
    if lock.packages.is_empty() {
        let mut out = Vec::new();
        npm_v1(&lock.dependencies, true, &mut out);
        return out;
    }
    // Dépendances directes : celles du projet racine et des workspaces
    // (entrées hors `node_modules/`).
    let direct: HashSet<&str> = lock
        .packages
        .iter()
        .filter(|(key, _)| !key.contains("node_modules/"))
        .flat_map(|(_, package)| {
            package
                .dependencies
                .keys()
                .chain(package.dev_dependencies.keys())
                .chain(package.optional_dependencies.keys())
        })
        .map(String::as_str)
        .collect();
    lock.packages
        .iter()
        .filter(|(_, package)| !package.link)
        .filter_map(|(key, package)| {
            let (_, installed_as) = key.rsplit_once("node_modules/")?;
            // Alias (`"foo": "npm:bar@1.0.0"`) : le vrai paquet est `name`.
            let name = package.name.as_deref().unwrap_or(installed_as);
            // Seul l'exemplaire hissé à la racine est une dépendance directe.
            let top_level = key.matches("node_modules/").count() == 1;
            let is_direct = top_level && direct.contains(installed_as);
            locked("npm", name, package.version.as_deref()?, Some(is_direct))
        })
        .collect()
}

pub(super) fn npm_v1(
    deps: &BTreeMap<String, NpmV1Dependency>,
    top_level: bool,
    out: &mut Vec<Locked>,
) {
    for (name, dep) in deps {
        // v1 ne distingue pas direct / transitif à la racine : les manifestes tranchent.
        let direct = (!top_level).then_some(false);
        if let Some(found) = dep
            .version
            .as_deref()
            .and_then(|version| locked("npm", name, version, direct))
        {
            out.push(found);
        }
        npm_v1(&dep.dependencies, false, out);
    }
}

/// Nom d'un paquet dans un spécificateur `nom@contrainte` (`@scope/nom@^1`).
pub(super) fn npm_name_of_spec(spec: &str) -> Option<&str> {
    let spec = spec.trim().trim_matches('"');
    let at = spec[1..].find('@')? + 1;
    Some(&spec[..at])
}

pub(super) fn yarn_lock(text: &str) -> Vec<Locked> {
    let mut out = Vec::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') {
            current = None;
            let header = line.trim_end_matches(':');
            let first = header
                .split(", ")
                .next()
                .unwrap_or_default()
                .trim_matches('"');
            // Paquets du dépôt lui-même (workspaces, liens) : pas sur npm.
            let local = ["@workspace:", "@link:", "@portal:", "@file:"]
                .iter()
                .any(|marker| first.contains(marker));
            if !local && first != "__metadata" {
                current = npm_name_of_spec(first).map(str::to_owned);
            }
            continue;
        }
        let Some(name) = &current else { continue };
        let trimmed = line.trim();
        // v1 : `version "1.2.3"` ; Berry : `version: 1.2.3`.
        let version = trimmed
            .strip_prefix("version ")
            .or_else(|| trimmed.strip_prefix("version: "));
        if let Some(found) = version.and_then(|version| locked("npm", name, version, None)) {
            out.push(found);
            current = None;
        }
    }
    out
}

pub(super) fn pnpm_lock(text: &str) -> Vec<Locked> {
    let mut out = Vec::new();
    let mut in_packages = false;
    for line in text.lines() {
        if !line.starts_with(' ') && !line.trim().is_empty() {
            in_packages = line.trim_end() == "packages:";
            continue;
        }
        // Clés de paquet : exactement deux espaces d'indentation.
        if !in_packages || !line.starts_with("  ") || line.starts_with("   ") {
            continue;
        }
        let key = line.trim().trim_end_matches(':').trim_matches(['\'', '"']);
        let key = key.strip_prefix('/').unwrap_or(key);
        // Suffixe de peers v6+ : `(react@18.2.0)`.
        let key = key.split('(').next().unwrap_or(key);
        let Some((name, version)) = pnpm_name_version(key) else {
            continue;
        };
        if let Some(found) = locked("npm", name, version, None) {
            out.push(found);
        }
    }
    out
}

/// `nom@1.2.3`, `@scope/nom@1.2.3` (v6+) ou `nom/1.2.3`, `@scope/nom/1.2.3_peer@2` (v5).
pub(super) fn pnpm_name_version(key: &str) -> Option<(&str, &str)> {
    // Le `@` d'un scope est en tête : on cherche le séparateur après lui.
    let scope = usize::from(key.starts_with('@'));
    let rest = key.get(scope..)?;
    let slash_after_scope = if scope == 1 {
        rest.find('/')? + scope + 1
    } else {
        0
    };
    let tail = &key[slash_after_scope..];
    if let Some(at) = tail.find('@') {
        let split = slash_after_scope + at;
        let (name, version) = (&key[..split], &key[split + 1..]);
        // v5 avec peer (`nom/1.0.0_peer@2`) : le `@` est celui du peer.
        if !name.contains('/') || (scope == 1 && name.matches('/').count() == 1) {
            return Some((name, version));
        }
    }
    let (name, version) = key.rsplit_once('/')?;
    Some((name, version.split('_').next().unwrap_or(version)))
}
