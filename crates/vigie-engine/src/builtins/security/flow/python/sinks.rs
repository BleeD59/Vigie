//! Sinks par flux : appels dangereux et argument contrôlé.

use tree_sitter::Node;

use super::call::Args;
use super::interp::Interp;
use crate::builtins::security::flow::value::{
    CLEAN, CMD, CODE, Const, DESER, Kinds, LDAP, PATH, REDIRECT, SQL, SSRF, TRUST, Val, XPATH, XSS,
};

const PATH_FUNCS: &[&str] = &[
    "open",
    "io.open",
    "codecs.open",
    "os.open",
    "os.remove",
    "os.unlink",
    "os.rmdir",
    "os.mkdir",
    "os.makedirs",
    "os.listdir",
    "os.scandir",
    "os.rename",
    "os.replace",
    "os.stat",
    "os.chmod",
    "shutil.copy",
    "shutil.copyfile",
    "shutil.copy2",
    "shutil.move",
    "shutil.rmtree",
    "send_file",
    "flask.send_file",
    "tarfile.open",
    "zipfile.ZipFile",
    "fileinput.input",
    // Sonder l'existence d'un fichier arbitraire révèle le contenu du disque.
    "os.path.exists",
    "os.path.isfile",
    "os.path.isdir",
    "os.path.getsize",
    "os.path.getmtime",
    "os.access",
];
/// Méthodes d'un objet chemin (pathlib) qui touchent au système de fichiers.
const PATH_METHODS: &[&str] = &[
    "open",
    "read_text",
    "read_bytes",
    "write_text",
    "write_bytes",
    "unlink",
    "rmdir",
    "mkdir",
    "touch",
    "iterdir",
];
/// Tests d'existence : seulement sur un objet chemin connu (sinon
/// `queryset.exists()` serait pris pour un accès disque).
const PATH_PROBES: &[&str] = &["exists", "is_file", "is_dir"];
const DESER_FUNCS: &[&str] = &[
    "pickle.loads",
    "pickle.load",
    "cPickle.loads",
    "_pickle.loads",
    "marshal.loads",
    "marshal.load",
    "dill.loads",
    "jsonpickle.decode",
    "shelve.open",
    "yaml.unsafe_load",
    "yaml.unsafe_load_all",
];
const REDIRECTS: &[&str] = &[
    "redirect",
    "flask.redirect",
    "HttpResponseRedirect",
    "HttpResponsePermanentRedirect",
    "RedirectResponse",
];
pub(super) const HTML_SINKS: &[&str] = &[
    "make_response",
    "flask.make_response",
    "render_template_string",
    "flask.render_template_string",
    "Markup",
    "markupsafe.Markup",
    "mark_safe",
    "HttpResponse",
    "HTMLResponse",
];
/// Un appel vu par les sinks.
pub(super) struct Site<'a, 't> {
    pub at: Node<'t>,
    /// Nom appelé complet (`os.path.exists`) et dernier segment (`exists`).
    pub full: &'a str,
    pub method: &'a str,
    /// Objet sur lequel la méthode est appelée.
    pub recv: Option<&'a Val>,
    /// L'objet est un chemin pathlib.
    pub path_like: bool,
    pub args: &'a Args<'t>,
}

/// Ce qu'un sink connu demande de vérifier (flux, valeur) ; `None` : rien.
type Target = Option<(Kinds, Val)>;

const SHELL_FUNCS: &[&str] = &[
    "os.system",
    "os.popen",
    "subprocess.getoutput",
    "subprocess.getstatusoutput",
    "commands.getoutput",
    "asyncio.create_subprocess_shell",
];
const SESSION_WRITES: &[&str] = &[
    "session.update",
    "flask.session.update",
    "session.setdefault",
    "flask.session.setdefault",
];

/// Injection de commande : shell, ou programme lancé avec une liste.
fn command_target(s: &Site) -> Option<Target> {
    if SHELL_FUNCS.contains(&s.full) {
        return Some(Some((CMD, s.args.arg(0, "cmd"))));
    }
    let spawn = (s.full.starts_with("subprocess.")
        && matches!(
            s.method,
            "run" | "call" | "Popen" | "check_output" | "check_call"
        ))
        || s.full.starts_with("os.exec")
        || s.full.starts_with("os.spawn");
    if !spawn {
        return None;
    }
    let shell = s
        .args
        .kw
        .iter()
        .any(|(k, v, _)| k == "shell" && matches!(v, Val::Clean(Some(Const::Bool(true)))));
    let cmd = s.args.arg(0, "args");
    let hit = match &cmd {
        _ if shell => cmd.hits(CMD),
        // Liste : le programme lancé (1er élément), ou un shell (`sh -c …`).
        Val::List { items, rest, shell } => {
            items.first().unwrap_or(rest).hits(CMD) || (*shell && cmd.hits(CMD))
        }
        other => other.hits(CMD),
    };
    Some(Some((CMD, if hit { cmd.flat() } else { CLEAN })))
}

/// Requêtes sortantes vers une adresse (SSRF) : requests, httpx, urllib.
fn outbound_target(s: &Site) -> Option<Target> {
    let verbs = matches!(
        s.method,
        "get" | "post" | "put" | "patch" | "delete" | "head" | "options"
    );
    let client = matches!(s.full.split('.').next(), Some("requests" | "httpx"));
    if client && verbs {
        return Some(Some((SSRF, s.args.arg(0, "url"))));
    }
    if client && s.method == "request" {
        return Some(Some((SSRF, s.args.arg(1, "url"))));
    }
    if matches!(
        s.full,
        "urllib.request.urlopen" | "urlopen" | "urllib.request.Request" | "urllib.urlopen"
    ) {
        return Some(Some((SSRF, s.args.arg(0, "url"))));
    }
    None
}

/// eval/exec et requêtes SQL.
fn code_sql_target(s: &Site) -> Option<Target> {
    if matches!(
        s.full,
        "eval" | "exec" | "compile" | "builtins.eval" | "builtins.exec"
    ) {
        return Some(Some((CODE, s.args.arg(0, "source"))));
    }
    let query = matches!(
        s.method,
        "execute" | "executemany" | "executescript" | "raw" | "mogrify"
    ) && s.recv.is_some();
    if query
        || matches!(
            s.full,
            "pandas.read_sql" | "pd.read_sql" | "pd.read_sql_query"
        )
    {
        return Some(Some((SQL, s.args.arg(0, "sql"))));
    }
    None
}

/// Accès au système de fichiers par nom ou par objet chemin.
fn file_target(s: &Site) -> Option<Target> {
    if PATH_FUNCS.contains(&s.full) {
        return Some(Some((PATH, s.args.arg(0, "file"))));
    }
    let on_path =
        PATH_METHODS.contains(&s.method) || (s.path_like && PATH_PROBES.contains(&s.method));
    match s.recv {
        Some(r) if on_path && r.is_tainted() => Some(Some((PATH, r.clone()))),
        _ => None,
    }
}

/// Filtres LDAP et expressions XPath.
fn query_target(s: &Site) -> Option<Target> {
    let a = s.args;
    if s.method == "search" && s.recv.is_some() && a.pos.len() + a.kw.len() >= 2 {
        return Some(Some((LDAP, a.arg(1, "search_filter"))));
    }
    if matches!(
        s.method,
        "search_s" | "search_st" | "search_ext" | "search_ext_s"
    ) {
        return Some(Some((LDAP, a.arg(2, "filterstr"))));
    }
    if s.method == "xpath" || s.full.ends_with("etree.XPath") {
        return Some(Some((XPATH, a.arg(0, "_path"))));
    }
    if s.full.ends_with("elementpath.select") || s.full == "select" {
        return Some(Some((XPATH, a.arg(1, "path"))));
    }
    None
}

impl<'t> Interp<'t> {
    /// Redirection, désérialisation, session.
    fn web_target(&self, s: &Site) -> Option<Target> {
        if REDIRECTS.contains(&s.full) {
            return Some(Some((REDIRECT, s.args.arg(0, "location"))));
        }
        if DESER_FUNCS.contains(&s.full) {
            return Some(Some((DESER, s.args.arg(0, "data"))));
        }
        if matches!(s.full, "yaml.load" | "yaml.load_all") {
            let safe = s
                .args
                .kw
                .iter()
                .any(|(k, _, n)| k == "Loader" && self.text(*n).contains("Safe"));
            return Some((!safe).then(|| (DESER, s.args.arg(0, "stream"))));
        }
        if SESSION_WRITES.contains(&s.full) {
            return Some(Some((TRUST, s.args.all())));
        }
        None
    }

    /// Signale les sinks atteints ; `true` si l'appel est un sink connu (son
    /// résultat n'est alors pas l'entrée de l'utilisateur).
    pub(super) fn check_sinks(&mut self, s: &Site<'_, 't>) -> bool {
        if HTML_SINKS.contains(&s.full) {
            let body = super::stmt::response_body(&s.args.arg(0, "response"));
            self.sink(XSS, &body, s.at);
            return false;
        }
        let target = command_target(s)
            .or_else(|| code_sql_target(s))
            .or_else(|| file_target(s))
            .or_else(|| outbound_target(s))
            .or_else(|| query_target(s))
            .or_else(|| self.web_target(s));
        match target {
            None => false,
            Some(t) => {
                if let Some((kind, v)) = t {
                    self.sink(kind, &v, s.at);
                }
                true
            }
        }
    }
}

/// Générateur non cryptographique : fonctions du module `random` (pas
/// `random.SystemRandom`) et de `numpy.random`.
pub(super) fn is_weak_random(full: &str) -> bool {
    let Some(f) = full
        .strip_prefix("random.")
        .or_else(|| full.strip_prefix("numpy.random."))
        .or_else(|| full.strip_prefix("np.random."))
    else {
        return false;
    };
    matches!(
        f,
        "random"
            | "randint"
            | "randrange"
            | "getrandbits"
            | "randbytes"
            | "choice"
            | "choices"
            | "sample"
            | "uniform"
            | "normalvariate"
            | "gauss"
            | "triangular"
            | "betavariate"
            | "expovariate"
            | "lognormvariate"
            | "vonmisesvariate"
            | "paretovariate"
            | "weibullvariate"
            | "rand"
            | "bytes"
            | "integers"
    )
}
