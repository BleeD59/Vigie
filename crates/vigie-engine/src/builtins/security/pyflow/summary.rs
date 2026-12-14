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
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rayon::prelude::*;
use tree_sitter::Node;

use super::interp::{Env, Interp, collect_funcs};
use super::value::{CLEAN, Kinds, Val};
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
}

/// Résumés du projet, par nom court (dernier segment) puis nom qualifié
/// (`paquet.module.Classe.fonction`).
#[derive(Default)]
pub struct Summaries {
    id: u64,
    by_name: HashMap<String, Vec<(String, Summary)>>,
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

    /// Résumé d'un appel : `full` est le nom tel qu'écrit (`helpers.m.f`,
    /// `obj.methode`, `f`), `caller` le module appelant. Parmi plusieurs
    /// candidats, les plus proches de l'appelant (même paquet) l'emportent ;
    /// il faut alors qu'ils aient tous le même résumé.
    pub(super) fn lookup(&self, full: &str, method: &str, caller: &str) -> Option<Summary> {
        let candidates = self.by_name.get(method)?;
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

/// Nom de module d'un fichier : `pkg/sub/mod.py` → `pkg.sub.mod`.
fn module_name(path: &str) -> String {
    let p = path.trim_start_matches("./").trim_end_matches(".py");
    let p = p.strip_suffix("/__init__").unwrap_or(p);
    p.replace(['/', '\\'], ".")
}

/// Classe qui contient directement une fonction (méthode), le cas échéant.
fn class_of<'t>(f: Node<'t>, src: &'t [u8]) -> Option<&'t str> {
    let mut n = f.parent()?;
    if n.kind() == "decorated_definition" {
        n = n.parent()?;
    }
    if n.kind() == "block" {
        n = n.parent()?;
    }
    (n.kind() == "class_definition")
        .then(|| n.child_by_field_name("name"))
        .flatten()
        .and_then(|name| name.utf8_text(src).ok())
}

/// Classes du fichier : l'objet construit porte ce qu'on passe au
/// constructeur (`Wrapper(request)` garde la requête).
fn classes(root: Node, src: &[u8], module: &str) -> Vec<(String, String, Summary)> {
    let mut out = Vec::new();
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if n.kind() == "class_definition"
            && let Some(name) = n
                .child_by_field_name("name")
                .and_then(|x| x.utf8_text(src).ok())
        {
            let summary = Summary {
                ret: Ret::Propagate(0),
                params: Vec::new(),
                deps: 0,
                sinks: Vec::new(),
                ctor: true,
            };
            out.push((name.to_string(), format!("{module}.{name}"), summary));
        }
        let mut c = n.walk();
        stack.extend(n.named_children(&mut c));
    }
    out
}

/// Résumés des fonctions d'un fichier.
fn summarize_file(path: &str, code: &str) -> Vec<(String, String, Summary)> {
    let Some(tree) = crate::parser::parse(code, Language::Python) else {
        return Vec::new();
    };
    let src = code.as_bytes();
    let module = module_name(path);
    let mut all = Vec::new();
    collect_funcs(tree.root_node(), &mut all);
    let mut it = Interp::new(src, &all, false);
    let mut out = classes(tree.root_node(), src, &module);
    for f in &all {
        let Some(name) = f
            .child_by_field_name("name")
            .and_then(|n| n.utf8_text(src).ok())
        else {
            continue;
        };
        let qualified = match class_of(*f, src) {
            Some(class) => format!("{module}.{class}.{name}"),
            None => format!("{module}.{name}"),
        };
        out.push((name.to_string(), qualified, it.summarize(*f)));
    }
    out
}

/// Résumés de toutes les fonctions Python du projet.
pub fn summarize(files: &[FileInput]) -> Option<Arc<Summaries>> {
    let per_file: Vec<Vec<(String, String, Summary)>> = files
        .par_iter()
        .filter(|f| Language::from_path(&f.path) == Some(Language::Python))
        .map(|f| summarize_file(&f.path, &f.code))
        .collect();
    if per_file.is_empty() {
        return None;
    }
    let mut by_name: HashMap<String, Vec<(String, Summary)>> = HashMap::new();
    for (name, qualified, summary) in per_file.into_iter().flatten() {
        by_name.entry(name).or_default().push((qualified, summary));
    }
    Some(Arc::new(Summaries {
        id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
        by_name,
    }))
}

/// Au-delà, les paramètres sont sondés ensemble (résumé moins fin).
const MAX_PROBED_PARAMS: usize = 12;

impl<'t> Interp<'t> {
    /// Analyse une fonction avec les paramètres `tainted` souillés, les autres
    /// propres ; renvoie sa valeur de retour et les flux qu'elle atteint.
    fn probe(
        &mut self,
        f: Node<'t>,
        params: &[String],
        tainted: &dyn Fn(usize) -> bool,
    ) -> (Val, Kinds) {
        let mut env = Env::new();
        for (i, p) in params.iter().enumerate() {
            // Un paramètre `request` reste l'objet requête (ses membres sont
            // des sources ; le passer tel quel à une bibliothèque ne propage
            // rien).
            if p != "request" {
                env.insert(p.clone(), if tainted(i) { Val::source() } else { CLEAN });
            }
        }
        let before = self.found.len();
        let ret = self.run_function(f, env).unwrap_or(CLEAN);
        let kinds = self
            .found
            .drain(before..)
            .fold(0, |k, found| k | found.kind);
        (ret, kinds)
    }

    fn summarize(&mut self, f: Node<'t>) -> Summary {
        let params = self.params(f);
        let (clean, sinks_clean) = self.probe(f, &params, &|_| false);
        let (tainted, sinks_all) = self.probe(f, &params, &|_| true);
        let mut deps = 0u64;
        let mut sinks = vec![0; params.len()];
        if params.len() <= MAX_PROBED_PARAMS {
            for (i, slot) in sinks.iter_mut().enumerate() {
                let (ret, kinds) = self.probe(f, &params, &|j| j == i);
                if ret.is_tainted() {
                    deps |= 1 << i;
                }
                *slot = kinds & !sinks_clean;
            }
        } else if tainted.is_tainted() {
            deps = u64::MAX;
            sinks.fill(sinks_all & !sinks_clean);
        }
        let ret = match (clean.flat(), tainted.flat()) {
            (Val::Taint(m), _) => Ret::Source(m),
            (_, Val::Taint(m)) => Ret::Propagate(m),
            _ => Ret::Clean,
        };
        Summary {
            ret,
            params,
            deps,
            sinks,
            ctor: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builtins::security::pyflow::{COMMAND, XSS_FLOW, check};

    fn file(path: &str, code: &str) -> FileInput {
        FileInput {
            path: path.into(),
            code: code.into(),
        }
    }

    /// Constats de `main.py` avec les résumés du projet.
    fn scan(helpers: &str, main: &str, flow: &crate::builtins::security::pyflow::Flow) -> usize {
        let files = vec![file("app/helpers.py", helpers), file("app/main.py", main)];
        let sums = summarize(&files);
        let tree = crate::parser::parse(main, Language::Python);
        with_summaries(sums, "app/main.py", || {
            check(main, tree.as_ref(), flow).len()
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
                check(&main, tree.as_ref(), &COMMAND).len()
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
