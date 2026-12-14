//! Appels : sinks par flux, assainisseurs, méthodes des conteneurs suivis,
//! fonctions du fichier (analysées avec les valeurs des arguments).

use tree_sitter::Node;

use super::containers::string_method;
use super::interp::{Env, Interp};
use super::sinks::{HTML_SINKS, Site, is_weak_random};
use crate::builtins::security::flow::summary::{Ret, Summary};
use crate::builtins::security::flow::value::{
    CLEAN, CMD, Kinds, LDAP, PATH, Val, WEAKRAND, XSS, join_flow,
};

/// Arguments évalués d'un appel.
pub(super) struct Args<'t> {
    /// Souillure des arguments sans l'objet requête passé tel quel : une
    /// fonction de bibliothèque qui reçoit `request` (rendu, journalisation)
    /// ne renvoie pas pour autant les données de la requête.
    pub data: Val,
    pub pos: Vec<Val>,
    pub kw: Vec<(String, Val, Node<'t>)>,
}

impl Args<'_> {
    pub fn arg(&self, i: usize, name: &str) -> Val {
        self.pos
            .get(i)
            .cloned()
            .or_else(|| {
                self.kw
                    .iter()
                    .find(|(k, ..)| k == name)
                    .map(|(_, v, _)| v.clone())
            })
            .unwrap_or(CLEAN)
    }

    pub fn all(&self) -> Val {
        self.pos
            .iter()
            .chain(self.kw.iter().map(|(_, v, _)| v))
            .fold(CLEAN, |acc, v| join_flow(&acc, v))
    }
}

/// Un appel en cours d'analyse.
struct Call<'a, 't> {
    node: Node<'t>,
    func: Node<'t>,
    full: &'a str,
    method: &'a str,
    recv_node: Option<Node<'t>>,
    recv: Option<&'a Val>,
    args: &'a Args<'t>,
}

/// Fonctions dont le résultat ne porte plus la souillure (nombres, booléens).
const CLEANERS: &[&str] = &[
    "int",
    "float",
    "bool",
    "len",
    "abs",
    "round",
    "ord",
    "hash",
    "isinstance",
    "type",
    "id",
    "callable",
];

/// Assainisseurs : dernier segment du nom appelé -> flux protégés.
fn sanitizer(last: &str, full: &str) -> Option<Kinds> {
    Some(match last {
        "escape" if full.starts_with("re.") => return None,
        "escape" | "escape_for_html" | "conditional_escape" | "escape_html" | "clean"
            if !full.starts_with("bleach.linkify") =>
        {
            XSS
        }
        "quote" if full.starts_with("shlex.") || full.starts_with("pipes.") => CMD,
        "basename" | "secure_filename" => PATH,
        "escape_filter_chars" | "escape_rdn" | "escape_dn_chars" => LDAP,
        _ => return None,
    })
}

/// Appels de framework dont le résultat ne porte pas les données passées.
const NO_PROPAGATION: &[&str] = &[
    "render",
    "render_to_string",
    "render_to_response",
    "render_template",
    "TemplateResponse",
    "SimpleTemplateResponse",
    "get_template",
    "select_template",
    "get_object_or_404",
    "get_list_or_404",
    "reverse",
    "url_for",
    // Réponses JSON : le navigateur ne les interprète pas comme du HTML.
    "jsonify",
    "JsonResponse",
];

/// Méthodes qui versent leurs arguments dans l'objet (tampon, ensemble…).
const MUTATORS: &[&str] = &[
    "write",
    "writelines",
    "add",
    "update",
    "append",
    "extend",
    "insert",
];

impl<'t> Interp<'t> {
    pub fn eval_call(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let Some(func) = n.child_by_field_name("function") else {
            return CLEAN;
        };
        let args = self.eval_args(n, env);
        let full = self.text(func).to_string();
        let recv_node = (func.kind() == "attribute")
            .then(|| func.child_by_field_name("object"))
            .flatten();
        let method = match recv_node {
            Some(_) => func
                .child_by_field_name("attribute")
                .map_or("", |a| self.text(a)),
            None => full.as_str(),
        }
        .to_string();
        let recv = recv_node.map(|r| self.eval(r, env));
        let call = Call {
            node: n,
            func,
            full: &full,
            method: &method,
            recv_node,
            recv: recv.as_ref(),
            args: &args,
        };
        if let Some(v) = self.call_special(&call, env) {
            return v;
        }
        if let Some(v) = self.call_known(&call, env) {
            return v;
        }
        // Appel inconnu : le résultat porte la souillure des arguments et de
        // l'objet appelé.
        let base = match recv_node {
            Some(r) if self.is_request_object(r, env) => request_member(&method),
            _ => recv.map_or(CLEAN, |r| r.flat()),
        };
        if recv_node
            .is_some_and(|r| crate::builtins::security::flow::is_fetch(&method, self.text(r)))
        {
            return base;
        }
        join_flow(&base, &args.data)
    }

    /// Aléa faible, sinks, assainisseurs et constructeurs de conteneurs.
    fn call_special(&mut self, c: &Call<'_, 't>, env: &Env) -> Option<Val> {
        if self.weak {
            if is_weak_random(c.full) {
                return Some(Val::source());
            }
            if c.method == "set_cookie" && c.args.all().hits(WEAKRAND) {
                self.report(WEAKRAND, c.node);
            }
        } else {
            let site = Site {
                at: c.node,
                full: c.full,
                method: c.method,
                recv: c.recv,
                path_like: c.recv_node.is_some_and(|r| self.is_path_like(r, env)),
                args: c.args,
            };
            // Le résultat d'une commande, d'une requête ou d'une lecture de
            // fichier n'est pas l'entrée de l'utilisateur.
            if self.check_sinks(&site) || CLEANERS.contains(&c.full) {
                return Some(CLEAN);
            }
            if let Some(kind) = sanitizer(c.method, c.full) {
                return Some(c.args.all().sanitize(kind));
            }
        }
        if HTML_SINKS.contains(&c.full) {
            return Some(super::stmt::response_body(&c.args.arg(0, "response")).flat());
        }
        let empty = c.args.pos.is_empty();
        match c.full {
            "configparser.ConfigParser"
            | "configparser.RawConfigParser"
            | "ConfigParser"
            | "dict"
                if empty =>
            {
                Some(Val::empty_dict())
            }
            "list" if empty => Some(Val::empty_list()),
            _ => None,
        }
    }

    /// Conteneurs, chaînes, fonctions du fichier, objets remplis par méthode.
    fn call_known(&mut self, c: &Call<'_, 't>, env: &mut Env) -> Option<Val> {
        if let (Some(rn), Some(r)) = (c.recv_node, c.recv) {
            if let Some(v) = self.container_method(rn, r, c.method, c.args, env) {
                return Some(v);
            }
            if let Some(v) = string_method(r, c.method, c.args) {
                return Some(v);
            }
            // Méthode qui remplit l'objet (`buf.write(x)`) : l'objet porte x.
            if MUTATORS.contains(&c.method)
                && matches!(rn.kind(), "identifier" | "attribute")
                && c.args.all().is_tainted()
            {
                env.insert(self.text(rn).to_string(), join_flow(r, &c.args.all()));
                return Some(CLEAN);
            }
        }
        if let Some(v) = self.local_call(c.func, c.recv_node, c.method, c.args) {
            return Some(v);
        }
        if let Some(v) = self.external_call(c, env) {
            return Some(v);
        }
        // Rendu de gabarit, recherche en base : le résultat n'est pas l'entrée
        // (le gabarit échappe ; un objet lu en base n'est pas la requête).
        NO_PROPAGATION.contains(&c.method).then_some(CLEAN)
    }

    fn eval_args(&mut self, n: Node<'t>, env: &mut Env) -> Args<'t> {
        let mut args = Args {
            data: CLEAN,
            pos: Vec::new(),
            kw: Vec::new(),
        };
        let Some(list) = n.child_by_field_name("arguments") else {
            return args;
        };
        let mut c = list.walk();
        let parts: Vec<Node> = list.named_children(&mut c).collect();
        for p in parts {
            if p.kind() == "keyword_argument" {
                let name = p.child_by_field_name("name").map_or("", |k| self.text(k));
                if let Some(v) = p.child_by_field_name("value") {
                    let val = self.eval(v, env);
                    if !self.is_request_object(v, env) {
                        args.data = join_flow(&args.data, &val);
                    }
                    args.kw.push((name.to_string(), val, v));
                }
            } else if p.kind() != "comment" {
                let v = self.eval(p, env);
                if !self.is_request_object(p, env) {
                    args.data = join_flow(&args.data, &v);
                }
                args.pos.push(v);
            }
        }
        args
    }

    /// Expression qui désigne un chemin (pathlib) : `Path(…)`, `base / x`,
    /// `.resolve()`, ou variable affectée depuis l'une d'elles.
    pub fn is_path_like(&self, n: Node, env: &Env) -> bool {
        match n.kind() {
            "identifier" => env.contains_key(&path_key(self.text(n))),
            "parenthesized_expression" => {
                n.named_child(0).is_some_and(|c| self.is_path_like(c, env))
            }
            "binary_operator" => {
                n.child_by_field_name("operator")
                    .is_some_and(|o| self.text(o) == "/")
                    && ["left", "right"].iter().any(|f| {
                        n.child_by_field_name(f)
                            .is_some_and(|c| self.is_path_like(c, env))
                    })
            }
            "call" => {
                let f = n.child_by_field_name("function");
                let name = f.map_or("", |f| self.text(f));
                name.ends_with("Path")
                    || name.ends_with("PurePath")
                    || (f.is_some_and(|f| f.kind() == "attribute")
                        && [
                            "resolve",
                            "joinpath",
                            "absolute",
                            "with_name",
                            "with_suffix",
                        ]
                        .iter()
                        .any(|m| name.ends_with(m))
                        && f.and_then(|f| f.child_by_field_name("object"))
                            .is_some_and(|o| self.is_path_like(o, env)))
            }
            _ => false,
        }
    }

    /// Fonction d'un autre fichier, connue par son résumé.
    fn external_call(&mut self, c: &Call<'_, 't>, env: &Env) -> Option<Val> {
        if self.weak || self.funcs.contains_key(c.method) {
            return None;
        }
        // Méthode de l'objet requête : décrite par `request_member`.
        if c.recv_node.is_some_and(|r| self.is_request_object(r, env)) {
            return None;
        }
        let ext = self.ext.as_ref()?;
        let summary = ext.sums.lookup("py", c.full, c.method, &ext.module)?;
        if summary.ctor {
            // L'objet construit garde tout ce qu'on lui passe.
            return Some(c.args.all());
        }
        let input = self.summary_input(c, &summary);
        Some(match summary.ret {
            Ret::Clean => CLEAN,
            Ret::Source(m) => Val::Taint(m),
            Ret::Propagate(m) => match input.flat() {
                Val::Taint(x) => Val::Taint(x | m),
                other => other,
            },
        })
    }

    /// Souillure qui atteint le retour d'une fonction résumée ; signale au
    /// passage les flux que ses paramètres atteignent à l'intérieur.
    fn summary_input(&mut self, c: &Call<'_, 't>, summary: &Summary) -> Val {
        // `self` reçoit l'objet appelé ; les arguments viennent ensuite.
        let shift = usize::from(
            c.recv.is_some()
                && summary
                    .params
                    .first()
                    .is_some_and(|p| p == "self" || p == "cls"),
        );
        let mut input = CLEAN;
        for (i, name) in summary.params.iter().enumerate() {
            let v = match i.checked_sub(shift) {
                None => c.recv.cloned().unwrap_or(CLEAN),
                Some(k) => c.args.arg(k, name),
            };
            let kinds = summary.sinks.get(i).copied().unwrap_or(0);
            for kind in (0..Kinds::BITS).map(|b| 1 << b).filter(|k| kinds & k != 0) {
                if v.hits(kind) {
                    self.report(kind, c.node);
                }
            }
            if summary.deps & (1 << i.min(63)) != 0 {
                input = join_flow(&input, &v);
            }
        }
        input
    }

    /// L'objet requête lui-même (nom `request` non réaffecté).
    pub fn is_request_object(&self, n: Node, env: &Env) -> bool {
        !self.weak
            && match n.kind() {
                "identifier" => self.text(n) == "request" && !env.contains_key("request"),
                "attribute" => self.text(n) == "flask.request",
                _ => false,
            }
    }

    /// Fonction du fichier appelée par son nom (ou `self.méthode`) : analysée
    /// avec les valeurs réelles des arguments.
    fn local_call(
        &mut self,
        func: Node<'t>,
        recv_node: Option<Node<'t>>,
        method: &str,
        args: &Args,
    ) -> Option<Val> {
        let callable = match recv_node {
            None => func.kind() == "identifier",
            Some(r) => matches!(self.text(r), "self" | "cls"),
        };
        if !callable {
            return None;
        }
        let f = *self.funcs.get(method)?;
        let mut params = self.params(f);
        if recv_node.is_some() && params.first().is_some_and(|p| p == "self" || p == "cls") {
            params.remove(0);
        }
        let mut env = Env::new();
        for (i, p) in params.iter().enumerate() {
            // Un paramètre `request` reste l'objet requête (comme dans les
            // résumés) : ses membres sont des sources.
            if p != "request" {
                env.insert(p.clone(), args.arg(i, p));
            }
        }
        self.run_function(f, env)
    }
}

/// Valeur d'un membre de l'objet requête : seules les données envoyées par le
/// client sont souillées ; le chemin et l'hôte validé restent sur le site
/// (sans danger pour une redirection).
pub(super) fn request_member(member: &str) -> Val {
    use crate::builtins::security::flow::value::REDIRECT;
    match member {
        "path" | "path_info" | "get_full_path" | "get_full_path_info" | "get_host"
        | "build_absolute_uri" | "get_port" => Val::source().sanitize(REDIRECT),
        "args" | "form" | "values" | "json" | "data" | "cookies" | "headers" | "files"
        | "get_json" | "get_data" | "query_string" | "stream" | "environ" | "full_path" | "url"
        | "base_url" | "host" | "host_url" | "url_root" | "view_args" | "GET" | "POST"
        | "COOKIES" | "META" | "body" | "FILES" | "query_params" | "content_type"
        | "authorization" | "referrer" | "user_agent" | "remote_addr" | "query" | "match_info"
        | "path_params" | "query_args" | "form_data" => Val::source(),
        // Posés par le serveur : utilisateur authentifié, session, méthode…
        _ => CLEAN,
    }
}

/// Marqueur « variable chemin » dans l'environnement.
pub(super) fn path_key(var: &str) -> String {
    format!("@path:{var}")
}
