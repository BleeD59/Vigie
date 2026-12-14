//! Données du client en PHP : superglobales, `$_SERVER`, objets requête de
//! Laravel et Symfony.

use tree_sitter::Node;

use super::call::Call;
use super::interp::{Env, Interp};
use crate::builtins::security::flow::value::{CLEAN, REDIRECT, Val};

/// Superglobales entièrement fournies par le client.
const CLIENT_GLOBALS: &[&str] = &["$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_FILES"];

/// Entrées de `$_SERVER` choisies par le client (hors en-têtes `HTTP_*`).
const CLIENT_SERVER_KEYS: &[&str] = &[
    "QUERY_STRING",
    "REQUEST_URI",
    "PHP_SELF",
    "PATH_INFO",
    "PATH_TRANSLATED",
    "ORIG_PATH_INFO",
    "CONTENT_TYPE",
    "REMOTE_USER",
    "PHP_AUTH_USER",
    "PHP_AUTH_PW",
    "AUTH_TYPE",
    "SCRIPT_URI",
];

/// Méthodes de l'objet requête (Laravel, Symfony, PSR-7) qui renvoient une
/// donnée du client.
const REQUEST_METHODS: &[&str] = &[
    "input",
    "query",
    "post",
    "get",
    "all",
    "only",
    "except",
    "cookie",
    "header",
    "headers",
    "json",
    "string",
    "str",
    "integer",
    "collect",
    "keys",
    "file",
    "allfiles",
    "getcontent",
    "toarray",
    "validated",
    "validate",
    "safe",
    "getqueryparams",
    "getparsedbody",
    "getcookieparams",
    "getheader",
    "getheaderline",
    "getheaders",
    "getbody",
    "getuploadedfiles",
    "fullurl",
    "fullurlwithquery",
    "getrequesturi",
    "getquerystring",
    "server",
    "bearertoken",
];

/// Méthodes de la requête qui renvoient l'adresse demandée (sur le site).
const REQUEST_PATHS: &[&str] = &[
    "path",
    "url",
    "getpathinfo",
    "decodedpath",
    "segment",
    "segments",
    "geturi",
];

/// Sacs de paramètres Symfony (`$request->query->get('x')`).
const PARAMETER_BAGS: &[&str] = &["query", "request", "cookies", "headers", "files"];

/// Noms usuels de l'objet requête.
const REQUEST_NAMES: &[&str] = &["$request", "$req", "$httpRequest", "$serverRequest"];

impl<'t> Interp<'t> {
    /// Valeur d'une variable absente de la portée.
    pub(super) fn superglobal(&self, name: &str) -> Val {
        if !self.weak && CLIENT_GLOBALS.contains(&name) {
            Val::source()
        } else {
            CLEAN
        }
    }

    /// `$_SERVER['…']` : en-têtes et adresse demandée viennent du client.
    pub(super) fn server_entry(&self, key: Option<&str>) -> Val {
        let Some(k) = key else {
            return CLEAN;
        };
        if self.weak {
            return CLEAN;
        }
        if k.starts_with("HTTP_") || CLIENT_SERVER_KEYS.contains(&k) {
            return Val::source();
        }
        CLEAN
    }

    /// L'objet requête : `$request`, `request()`, `$this->request`, la façade
    /// `Request::`.
    pub(super) fn is_request_object(&self, n: Node, env: &Env) -> bool {
        if self.weak {
            return false;
        }
        let t = self.text(n);
        (REQUEST_NAMES.contains(&t) && !env.contains_key(t))
            || t == "$this->request"
            || t.eq_ignore_ascii_case("request()")
            || t == "Request"
    }

    /// `$request->nom` (Laravel : champ envoyé) ; sacs Symfony gardés tels quels.
    pub(super) fn request_property(&self, n: Node) -> Val {
        let name = n
            .child_by_field_name("name")
            .map_or(String::new(), |x| self.text(x).to_ascii_lowercase());
        match name.as_str() {
            "attributes" | "server" | "session" | "route" | "user" => CLEAN,
            _ => Val::source(),
        }
    }

    /// Appel de méthode sur la requête ou un de ses sacs : `Some` quand la
    /// réponse est connue.
    pub(super) fn request_call(&self, c: &Call<'_, 't>, env: &Env) -> Option<Val> {
        let recv = c.recv_node?;
        if self.is_request_object(recv, env) {
            return Some(match c.method.as_str() {
                m if REQUEST_METHODS.contains(&m) => Val::source(),
                m if REQUEST_PATHS.contains(&m) => Val::source().sanitize(REDIRECT),
                _ => CLEAN,
            });
        }
        // `$request->query->get('x')`, `$request->headers->all()`.
        let bag = recv.kind() == "member_access_expression"
            && recv
                .child_by_field_name("object")
                .is_some_and(|o| self.is_request_object(o, env))
            && recv.child_by_field_name("name").is_some_and(|n| {
                PARAMETER_BAGS.contains(&self.text(n).to_ascii_lowercase().as_str())
            });
        bag.then(|| match c.method.as_str() {
            "has" | "count" | "keys" => CLEAN,
            _ => Val::source(),
        })
    }

    /// Fonctions qui lisent la requête : `request('x')`, `getallheaders()`,
    /// `file_get_contents('php://input')`, `filter_input(…)`.
    pub(super) fn request_function(&self, c: &Call<'_, 't>) -> Option<Val> {
        if self.weak || c.recv_node.is_some() {
            return None;
        }
        match c.method.as_str() {
            "request" | "old" if !c.args.pos.is_empty() => Some(Val::source()),
            "getallheaders" | "apache_request_headers" => Some(Val::source()),
            "file_get_contents" | "fopen"
                if c.args
                    .arg(0)
                    .str_const()
                    .is_some_and(|s| s.starts_with("php://input")) =>
            {
                Some(Val::source())
            }
            "filter_input" | "filter_input_array" => Some(self.filtered(c, 2)),
            _ => None,
        }
    }
}
