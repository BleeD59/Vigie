//! Atteignabilité des dépendances vulnérables : le paquet est-il importé par
//! le code du projet ? Une dépendance directe jamais importée (outil de
//! build, reliquat) expose bien moins qu'une bibliothèque appelée partout.
//!
//! Niveau « import » seulement : on ne suit pas jusqu'à la fonction
//! vulnérable, et les dépendances transitives restent indéterminées.

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;

use super::inventory::Dependency;
use crate::types::FileInput;

/// Ce que l'on sait de l'usage d'une dépendance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    Imported,
    NotImported,
    Unknown,
}

impl Reach {
    /// Suffixe ajouté au message du relevé.
    pub fn note(self) -> &'static str {
        match self {
            Reach::Imported => " · importé par le code",
            Reach::NotImported => {
                " · aucun import statique reconnu (atteignabilité faible, sauf chargement \
                 dynamique, plugin ou configuration)"
            }
            Reach::Unknown => "",
        }
    }
}

static JS_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:\brequire\s*\(|\bimport\s*\(|\bfrom\s+|\bimport\s+)\s*['"]([^'"\s]+)['"]"#)
        .expect("regex JS")
});
static PY_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*(?:from\s+([A-Za-z_][\w]*)|import\s+([A-Za-z_][\w.]*(?:\s*,\s*[A-Za-z_][\w.]*)*))").expect("regex Python")
});
static RUST_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:extern\s+crate\s+([A-Za-z_]\w*)|([A-Za-z_]\w*)::)").expect("regex Rust")
});
/// Déclarations d'import Go : `import "x"`, `import alias "x"` et blocs
/// `import ( … )`. Une chaîne de données ailleurs dans le code ne compte pas.
static GO_IMPORT_DECL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?ms)^\s*import\s*(?:\((.*?)\)|((?:[\w.]+\s+)?"[^"\n]+"))"#).expect("regex Go")
});
static GO_IMPORT_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^\s*(?:[\w.]+\s+)?"([a-zA-Z0-9][\w.\-]*\.[a-z]{2,}/[^"\s]+)""#)
        .expect("regex Go")
});

/// Distributions PyPI dont le module importé porte un autre nom.
const PY_MODULES: &[(&str, &str)] = &[
    ("pyyaml", "yaml"),
    ("beautifulsoup4", "bs4"),
    ("pillow", "pil"),
    ("scikit-learn", "sklearn"),
    ("python-dateutil", "dateutil"),
    ("opencv-python", "cv2"),
    ("opencv-python-headless", "cv2"),
    ("psycopg2-binary", "psycopg2"),
    ("pyjwt", "jwt"),
    ("python-jose", "jose"),
    ("attrs", "attr"),
    ("protobuf", "google"),
    ("djangorestframework", "rest_framework"),
    ("python-multipart", "multipart"),
    ("pycryptodome", "crypto"),
    ("pycryptodomex", "cryptodome"),
    ("pyopenssl", "openssl"),
    ("python-dotenv", "dotenv"),
    ("ruamel.yaml", "ruamel"),
    ("setuptools", "pkg_resources"),
    ("msgpack-python", "msgpack"),
    ("pymongo", "bson"),
    ("python-magic", "magic"),
    ("pyserial", "serial"),
];

/// Modules et paquets importés par le code, par langage.
#[derive(Default)]
pub struct Imports {
    js: HashSet<String>,
    py: HashSet<String>,
    rust: HashSet<String>,
    go: Vec<String>,
    /// Le projet contient du code de ce langage (sinon : indéterminé).
    has_js: bool,
    has_py: bool,
    has_rust: bool,
    has_go: bool,
}

/// Paquet npm d'un chemin importé (`@scope/pkg/sub` → `@scope/pkg`).
fn npm_package(spec: &str) -> Option<String> {
    let spec = spec.strip_prefix("node:").unwrap_or(spec);
    if spec.starts_with('.') || spec.starts_with('/') || spec.starts_with('#') || spec.contains(':')
    {
        return None;
    }
    let mut parts = spec.split('/');
    let first = parts.next()?;
    if first.starts_with('@') {
        Some(format!("{first}/{}", parts.next()?))
    } else {
        Some(first.to_string())
    }
}

impl Imports {
    pub fn collect(files: &[FileInput]) -> Self {
        let mut out = Imports::default();
        for f in files {
            let ext = f.path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
            match ext.as_str() {
                "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts" | "vue" | "svelte"
                | "astro" => {
                    out.has_js = true;
                    out.js.extend(
                        JS_IMPORT
                            .captures_iter(&f.code)
                            .filter_map(|c| npm_package(&c[1])),
                    );
                }
                "py" => {
                    out.has_py = true;
                    for c in PY_IMPORT.captures_iter(&f.code) {
                        let names = c.get(1).or(c.get(2)).map_or("", |m| m.as_str());
                        for n in names.split(',') {
                            let top = n.trim().split(['.', ' ']).next().unwrap_or("");
                            out.py.insert(top.to_ascii_lowercase());
                        }
                    }
                }
                "rs" => {
                    out.has_rust = true;
                    for c in RUST_PATH.captures_iter(&f.code) {
                        if let Some(m) = c.get(1).or(c.get(2)) {
                            out.rust.insert(m.as_str().to_string());
                        }
                    }
                }
                "go" => {
                    out.has_go = true;
                    for decl in GO_IMPORT_DECL.captures_iter(&f.code) {
                        let body = decl.get(1).or(decl.get(2)).map_or("", |m| m.as_str());
                        out.go
                            .extend(GO_IMPORT_PATH.captures_iter(body).map(|c| c[1].to_string()));
                    }
                }
                _ => {}
            }
        }
        out
    }

    /// Usage d'une dépendance directe.
    pub fn reach(&self, dep: &Dependency) -> Reach {
        if !dep.direct {
            return Reach::Unknown;
        }
        let found = match dep.ecosystem.as_str() {
            "npm" if self.has_js => self.js.contains(&dep.name),
            "PyPI" if self.has_py => self.python(&dep.name),
            "crates.io" if self.has_rust => self.rust.contains(&dep.name.replace('-', "_")),
            "Go" if self.has_go => {
                let module = dep.name.as_str();
                self.go
                    .iter()
                    .any(|p| p == module || p.starts_with(&format!("{module}/")))
            }
            _ => return Reach::Unknown,
        };
        if found {
            Reach::Imported
        } else {
            Reach::NotImported
        }
    }

    fn python(&self, dist: &str) -> bool {
        let lower = dist.to_ascii_lowercase();
        let mut candidates = vec![lower.replace(['-', '.'], "_"), lower.clone()];
        if let Some(rest) = lower.strip_prefix("python-") {
            candidates.push(rest.replace('-', "_"));
        }
        if let Some((_, module)) = PY_MODULES.iter().find(|(d, _)| *d == lower) {
            candidates.push((*module).to_string());
        }
        // `Flask-Login` → `flask_login`, `django-cors-headers` → `corsheaders`.
        candidates.push(lower.replace(['-', '.'], ""));
        candidates.iter().any(|c| self.py.contains(c))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dep(eco: &str, name: &str) -> Dependency {
        Dependency {
            ecosystem: eco.into(),
            name: name.into(),
            version: "1.0.0".into(),
            direct: true,
            resolved: true,
            source: "manifest".into(),
        }
    }

    fn file(path: &str, code: &str) -> FileInput {
        FileInput {
            path: path.into(),
            code: code.into(),
        }
    }

    #[test]
    fn imports_by_ecosystem() {
        let files = vec![
            file(
                "a.ts",
                "import express from 'express';\nconst x = require(\"@scope/pkg/sub\");\nimport('./local');",
            ),
            file(
                "b.py",
                "import yaml, os\nfrom flask_login import LoginManager\n",
            ),
            file(
                "c.rs",
                "use serde_json::Value;\nfn f() { tokio::spawn(async {}); }",
            ),
            file(
                "d.go",
                "import (\n\t\"github.com/gin-gonic/gin/binding\"\n)",
            ),
        ];
        let im = Imports::collect(&files);
        assert_eq!(im.reach(&dep("npm", "express")), Reach::Imported);
        assert_eq!(im.reach(&dep("npm", "@scope/pkg")), Reach::Imported);
        assert_eq!(im.reach(&dep("npm", "lodash")), Reach::NotImported);
        assert_eq!(im.reach(&dep("PyPI", "PyYAML")), Reach::Imported);
        assert_eq!(im.reach(&dep("PyPI", "Flask-Login")), Reach::Imported);
        assert_eq!(im.reach(&dep("PyPI", "requests")), Reach::NotImported);
        assert_eq!(im.reach(&dep("crates.io", "serde-json")), Reach::Imported);
        assert_eq!(im.reach(&dep("crates.io", "tokio")), Reach::Imported);
        assert_eq!(
            im.reach(&dep("Go", "github.com/gin-gonic/gin")),
            Reach::Imported
        );
        assert_eq!(
            im.reach(&dep("Packagist", "laravel/framework")),
            Reach::Unknown
        );
        // Revue externe, constat 14 : une chaîne de données n'est pas un import.
        let only_string = vec![file(
            "e.go",
            "package main\n\nimport \"fmt\"\nimport lib2 \"example.com/demo/other\"\n\
             const aide = \"example.com/demo/lib\"\nfunc main() { fmt.Println(aide) }",
        )];
        let im2 = Imports::collect(&only_string);
        assert_eq!(
            im2.reach(&dep("Go", "example.com/demo/lib")),
            Reach::NotImported
        );
        assert_eq!(
            im2.reach(&dep("Go", "example.com/demo/other")),
            Reach::Imported
        );
        let mut transitive = dep("npm", "lodash");
        transitive.direct = false;
        assert_eq!(im.reach(&transitive), Reach::Unknown);
    }

    #[test]
    fn no_code_of_that_language_is_unknown() {
        let im = Imports::collect(&[file("a.py", "import os")]);
        assert_eq!(im.reach(&dep("npm", "express")), Reach::Unknown);
    }
}
