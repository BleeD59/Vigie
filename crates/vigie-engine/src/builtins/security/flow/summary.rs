//! Résumés des fonctions Python du projet, pour suivre les données d'un
//! fichier à l'autre.
//!
//! Avant l'analyse fichier par fichier, chaque fonction du projet est
//! analysée deux fois : paramètres souillés, puis paramètres propres. On en
//! tire ce que renvoie la fonction (rien de dangereux, l'entrée distante
//! elle-même, ou ce qu'on lui passe) et les flux que ses paramètres
//! atteignent à l'intérieur (un `os.system(cmd)` dans une fonction d'aide).
//! À l'appel, dans un autre fichier, le résumé remplace la règle par défaut
//! (« le résultat porte la souillure des arguments »).

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use rayon::prelude::*;

use super::value::Kinds;
use crate::language::Language;
use crate::types::FileInput;

/// Ce que renvoie une fonction.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Ret {
    /// Jamais de donnée souillée.
    Clean,
    /// L'entrée distante, quels que soient les arguments (masque : flux
    /// pour lesquels elle est assainie).
    Source(Kinds),
    /// La souillure des arguments (et de l'objet), assainie pour le masque.
    Propagate(Kinds),
}

#[derive(Clone, Debug, PartialEq)]
pub(super) struct Summary {
    pub ret: Ret,
    /// Paramètres, dans l'ordre (`self` compris).
    pub params: Vec<String>,
    /// Paramètres dont la souillure atteint la valeur renvoyée (bits).
    pub deps: u64,
    /// Flux atteints dans la fonction, par paramètre.
    pub sinks: Vec<Kinds>,
    /// Constructeur de classe : l'objet garde tout ce qu'on lui passe, y
    /// compris l'objet requête.
    pub ctor: bool,
    /// Flux neutralisés pour chaque paramètre quand la fonction réussit : elle
    /// renvoie une erreur (`false`, `WP_Error`, exception) tant que la valeur
    /// n'est pas sûre.
    pub validates: Vec<Kinds>,
    /// Validateur « booléen » : ses échecs sont tous `false`.
    pub boolean: bool,
}

/// Résumés du projet, par nom court (dernier segment) puis nom qualifié
/// (`paquet.module.Classe.fonction`).
#[derive(Default)]
pub struct Summaries {
    id: u64,
    by_name: HashMap<String, Vec<(String, Summary)>>,
    /// Valeurs des fichiers `.properties` du projet (configuration lue par
    /// `getProperty`) : clé → (nom du fichier, valeur), un couple par fichier.
    props: HashMap<String, Vec<(String, String)>>,
}

/// Noms de méthodes partagés avec la bibliothèque standard et les frameworks
/// courants : jamais résolus vers une fonction du projet par leur seul nom.
const COMMON_METHODS: &[&str] = &[
    "get",
    "post",
    "put",
    "patch",
    "delete",
    "head",
    "items",
    "keys",
    "values",
    "read",
    "write",
    "open",
    "close",
    "run",
    "call",
    "execute",
    "format",
    "split",
    "join",
    "update",
    "pop",
    "append",
    "extend",
    "copy",
    "save",
    "filter",
    "exclude",
    "all",
    "first",
    "last",
    "decode",
    "encode",
    "lower",
    "upper",
    "strip",
    "replace",
    "search",
    "match",
    "find",
    "send",
    "load",
    "loads",
    "dump",
    "dumps",
    "parse",
    "render",
    "set",
    "add",
    "remove",
    "clear",
    "sort",
    "index",
    "count",
    "create",
    "delete",
    "list",
    "process",
    "handle",
    "validate",
    "clean",
    "is_valid",
    "dispatch",
    "setup",
    "start",
    "stop",
    "connect",
    "commit",
    "fetch",
    "fetchone",
    "fetchall",
    "getlist",
    "get_all",
    "readlines",
    "readline",
    "communicate",
    "result",
];

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

thread_local! {
    static CURRENT: RefCell<Option<Context>> = const { RefCell::new(None) };
    /// L'analyse du fichier en cours a épuisé son budget d'étapes.
    static TRUNCATED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Note que l'interprète a arrêté l'analyse du fichier en cours avant la fin
/// (budget d'étapes) : ses constats peuvent être incomplets.
pub(super) fn mark_truncated() {
    TRUNCATED.with(|t| t.set(true));
}

/// Lit et remet à zéro l'indicateur de troncature du fichier en cours.
pub fn take_truncated() -> bool {
    TRUNCATED.with(|t| t.replace(false))
}

/// Résumés du projet et module du fichier en cours d'analyse.
#[derive(Clone)]
pub(super) struct Context {
    pub sums: Arc<Summaries>,
    pub module: String,
}

/// Exécute `f` (analyse du fichier `path`) avec les résumés du projet
/// visibles par l'analyse Python de ce thread (rétablit l'état ensuite).
pub fn with_summaries<R>(s: Option<Arc<Summaries>>, path: &str, f: impl FnOnce() -> R) -> R {
    let ctx = s.map(|sums| Context {
        sums,
        module: module_name(path),
    });
    let previous = CURRENT.with_borrow_mut(|c| std::mem::replace(c, ctx));
    let out = f();
    CURRENT.with_borrow_mut(|c| *c = previous);
    out
}

pub(super) fn current() -> Option<Context> {
    CURRENT.with_borrow(Clone::clone)
}

impl Summaries {
    pub(super) fn id(&self) -> u64 {
        self.id
    }

    /// Valeur d'une clé des fichiers `.properties` du projet.
    /// Valeur d'une clé dans les fichiers `.properties` nommés `file` (tous si
    /// `None`). Connue seulement si tous ces fichiers s'accordent : deux modules
    /// aux valeurs différentes donnent une valeur inconnue, quel que soit
    /// l'ordre des fichiers.
    pub(super) fn property(&self, key: &str, file: Option<&str>) -> Option<&str> {
        let mut values = self
            .props
            .get(key)?
            .iter()
            .filter(|(name, _)| file.is_none_or(|f| name == f))
            .map(|(_, v)| v.as_str());
        let first = values.next()?;
        values.all(|v| v == first).then_some(first)
    }

    /// Résumé d'un appel (`lang` : `py` ou `js`) : `full` est le nom tel qu'écrit (`helpers.m.f`,
    /// `obj.methode`, `f`), `caller` le module appelant. Parmi plusieurs
    /// candidats, les plus proches de l'appelant (même paquet) l'emportent ;
    /// il faut alors qu'ils aient tous le même résumé.
    pub(super) fn lookup(
        &self,
        lang: &str,
        full: &str,
        method: &str,
        caller: &str,
    ) -> Option<Summary> {
        let candidates = self.by_name.get(&format!("{lang}:{method}"))?;
        let qualified: Vec<&(String, Summary)> = candidates
            .iter()
            .filter(|(q, _)| q == full || q.ends_with(&format!(".{full}")))
            .collect();
        let pool: Vec<&(String, Summary)> = if !qualified.is_empty() {
            qualified
        } else if full != method && COMMON_METHODS.contains(&method) {
            // Méthode au nom courant (`get`, `read`…) sur un objet : bien plus
            // souvent celle d'une bibliothèque que celle du projet.
            return None;
        } else {
            candidates.iter().collect()
        };
        let best = pool.iter().map(|(q, _)| shared_prefix(q, caller)).max()?;
        let nearest: Vec<&Summary> = pool
            .iter()
            .filter(|(q, _)| shared_prefix(q, caller) == best)
            .map(|(_, s)| s)
            .collect();
        let first = *nearest.first()?;
        nearest.iter().all(|s| *s == first).then(|| first.clone())
    }
}

/// Nombre de segments de tête communs à deux noms pointés.
fn shared_prefix(a: &str, b: &str) -> usize {
    a.split('.')
        .zip(b.split('.'))
        .take_while(|(x, y)| x == y)
        .count()
}

/// Nom de module d'un fichier : `pkg/sub/mod.py` → `pkg.sub.mod`,
/// `src/lib/util.ts` → `src.lib.util` (`__init__`/`index` : le dossier).
pub(super) fn module_name(path: &str) -> String {
    let p = path.trim_start_matches("./");
    let p = p
        .rsplit_once('.')
        .filter(|(_, ext)| !ext.contains('/'))
        .map_or(p, |(stem, _)| stem);
    let p = p
        .strip_suffix("/__init__")
        .or_else(|| p.strip_suffix("/index"))
        .unwrap_or(p);
    p.replace(['/', '\\'], ".")
}

/// Résumés d'un fichier : (nom court, nom qualifié, résumé).
pub(super) type FileSummaries = Vec<(String, String, Summary)>;

/// Résumés de toutes les fonctions du projet (Python, JavaScript/TypeScript, Java).
pub fn summarize(files: &[FileInput]) -> Option<Arc<Summaries>> {
    summarize_until(files, None)
}

/// Comme [`summarize`], sans entamer de nouveau fichier après `deadline`.
pub fn summarize_until(files: &[FileInput], deadline: Option<Instant>) -> Option<Arc<Summaries>> {
    let per_file: Vec<(&str, FileSummaries)> = files
        .par_iter()
        .filter(|_| deadline.is_none_or(|d| Instant::now() < d))
        .filter_map(|f| match Language::from_path(&f.path)? {
            Language::Python => Some(("py", super::python::summarize_file(&f.path, &f.code))),
            Language::Java => Some(("java", super::java::summarize_file(&f.path, &f.code))),
            Language::Php => Some(("php", super::php::summarize_file(&f.path, &f.code))),
            Language::Go => Some(("go", super::go::summarize_file(&f.path, &f.code))),
            Language::CSharp => Some(("cs", super::cs::summarize_file(&f.path, &f.code))),
            lang @ (Language::JavaScript | Language::TypeScript) => {
                Some(("js", super::js::summarize_file(&f.path, &f.code, lang)))
            }
            _ => None,
        })
        .collect();
    let props = properties(files);
    if per_file.is_empty() && props.is_empty() {
        return None;
    }
    let mut by_name: HashMap<String, Vec<(String, Summary)>> = HashMap::new();
    for (lang, entries) in per_file {
        for (name, qualified, summary) in entries {
            by_name
                .entry(format!("{lang}:{name}"))
                .or_default()
                .push((qualified, summary));
        }
    }
    Some(Arc::new(Summaries {
        id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
        by_name,
        props,
    }))
}

/// Clés et valeurs des fichiers `.properties` (`clé=valeur`, `clé: valeur`).
fn properties(files: &[FileInput]) -> HashMap<String, Vec<(String, String)>> {
    let mut out: HashMap<String, Vec<(String, String)>> = HashMap::new();
    for f in files.iter().filter(|f| f.path.ends_with(".properties")) {
        let name = f.path.rsplit(['/', '\\']).next().unwrap_or(&f.path);
        let mut seen = HashSet::new();
        for line in f.code.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
                continue;
            }
            if let Some((k, v)) = line.split_once(['=', ':']) {
                let k = k.trim();
                // Dans un même fichier, la première définition l'emporte.
                if seen.insert(k.to_string()) {
                    out.entry(k.to_string())
                        .or_default()
                        .push((name.to_string(), v.trim().to_string()));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncation_flag_is_read_once() {
        assert!(!take_truncated());
        mark_truncated();
        assert!(take_truncated());
        assert!(!take_truncated());
    }
    use crate::builtins::security::flow::{COMMAND, XSS_FLOW, check};

    fn file(path: &str, code: &str) -> FileInput {
        FileInput {
            path: path.into(),
            code: code.into(),
        }
    }

    /// Constats de `main.py` avec les résumés du projet.
    fn scan(helpers: &str, main: &str, flow: &crate::builtins::security::flow::Flow) -> usize {
        let files = vec![file("app/helpers.py", helpers), file("app/main.py", main)];
        let sums = summarize(&files);
        let tree = crate::parser::parse(main, Language::Python);
        with_summaries(sums, "app/main.py", || {
            check(main, tree.as_ref(), Language::Python, flow).len()
        })
    }

    const ROUTE: &str = "@app.route('/x', methods=['POST'])\ndef h():\n";

    #[test]
    fn helpers_from_other_files_are_summarized() {
        let helpers = concat!(
            "class Wrapper:\n",
            "    def __init__(self, r):\n        self.r = r\n",
            "    def get_param(self, n):\n        return self.r.form.get(n)\n",
            "    def get_safe(self, n):\n        return 'bar'\n\n",
            "def run(cmd):\n    os.system(cmd)\n",
        );
        let tainted =
            format!("{ROUTE}    w = app.helpers.Wrapper(request)\n    return w.get_param('a')\n");
        assert_eq!(scan(helpers, &tainted, &XSS_FLOW), 1);
        let safe =
            format!("{ROUTE}    w = app.helpers.Wrapper(request)\n    return w.get_safe('a')\n");
        assert_eq!(scan(helpers, &safe, &XSS_FLOW), 0);
        let sink = format!("{ROUTE}    app.helpers.run(request.args['c'])\n    return 'ok'\n");
        assert_eq!(scan(helpers, &sink, &COMMAND), 1);
        let fixed = format!("{ROUTE}    app.helpers.run('ls')\n    return 'ok'\n");
        assert_eq!(scan(helpers, &fixed, &COMMAND), 0);
    }

    #[test]
    fn common_method_names_are_not_resolved_to_project_code() {
        let views = "class V:\n    def get(self, r):\n        return 'page'\n";
        let main = format!(
            "{ROUTE}    d = request.form.get('d', '')\n    os.system('dig ' + d)\n    return 'ok'\n"
        );
        assert_eq!(scan(views, &main, &COMMAND), 1);
    }

    #[test]
    fn library_calls_do_not_return_the_request_object() {
        let main = format!("{ROUTE}    html = build_page(request)\n    return html\n");
        assert_eq!(scan("", &main, &XSS_FLOW), 0);
    }

    #[test]
    fn nearest_package_wins() {
        let bad = file("bad/lib.py", "def create(u):\n    os.system(u)\n");
        let good = file(
            "good/lib.py",
            "def create(u):\n    os.system(shlex.quote(u))\n",
        );
        let main = format!("{ROUTE}    lib.create(request.form['u'])\n    return 'ok'\n");
        let sums = summarize(&[bad, good]);
        let tree = crate::parser::parse(&main, Language::Python);
        let n = |path: &str| {
            with_summaries(sums.clone(), path, || {
                check(&main, tree.as_ref(), Language::Python, &COMMAND).len()
            })
        };
        assert_eq!(n("bad/views.py"), 1);
        assert_eq!(n("good/views.py"), 0);
    }

    #[test]
    fn module_names() {
        assert_eq!(module_name("helpers/utils.py"), "helpers.utils");
        assert_eq!(module_name("./pkg/__init__.py"), "pkg");
    }
}
