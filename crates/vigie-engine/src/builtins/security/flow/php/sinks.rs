//! Sinks PHP : commandes, code, SQL, fichiers, annuaires, sortie HTML,
//! redirections, désérialisation, session, requêtes sortantes, aléa faible,
//! cookies et chiffrement.

use super::call::Call;
use super::interp::{Env, Interp};
use super::stmt::element;
use crate::builtins::security::flow::value::{
    CLEAN, CMD, CODE, COOKIE, Const, DESER, Kinds, LDAP, PATH, REDIRECT, SQL, SSRF, TRUST, Val,
    WEAKCIPHER, WEAKRAND, XPATH, XSS,
};

type Target = Option<(Kinds, Val)>;

const COMMAND_FUNCTIONS: &[&str] = &[
    "system",
    "exec",
    "shell_exec",
    "passthru",
    "popen",
    "proc_open",
    "pcntl_exec",
    "expect_popen",
];
const FILE_FUNCTIONS: &[&str] = &[
    "fopen",
    "file_get_contents",
    "file_put_contents",
    "readfile",
    "file",
    "unlink",
    "copy",
    "rename",
    "mkdir",
    "rmdir",
    "opendir",
    "scandir",
    "glob",
    "parse_ini_file",
    "highlight_file",
    "show_source",
    "simplexml_load_file",
    "touch",
    "chmod",
    "chown",
    "fileperms",
    "dir",
    "gzopen",
    "readgzfile",
    "symlink",
    "link",
    "tempnam",
    "ziparchive",
];
/// Fonctions SQL dont la requête est le dernier argument (la connexion vient avant).
const SQL_FUNCTIONS: &[&str] = &[
    "mysqli_query",
    "mysqli_real_query",
    "mysqli_multi_query",
    "mysqli_prepare",
    "mysql_query",
    "mysql_unbuffered_query",
    "pg_query",
    "pg_send_query",
    "pg_prepare",
    "sqlite_query",
    "sqlite_exec",
    "db2_exec",
    "db2_prepare",
    "oci_parse",
    "odbc_exec",
    "odbc_prepare",
    "sqlsrv_query",
    "sqlsrv_prepare",
    "mssql_query",
    "pg_query_params",
];
/// Méthodes d'objets base de données dont l'argument 0 est la requête.
const SQL_METHODS: &[&str] = &[
    "query",
    "exec",
    "prepare",
    "multi_query",
    "real_query",
    "executequery",
    "executestatement",
    "executeupdate",
    "fetchall",
    "fetchallassociative",
    "fetchassociative",
    "fetchone",
    "fetchcolumn",
    "fetchfirstcolumn",
    "fetchallnumeric",
    "get_results",
    "get_var",
    "get_row",
    "get_col",
    "createquery",
    "createnativequery",
    "unprepared",
];
/// Fragments SQL bruts des constructeurs de requêtes (Laravel, Doctrine).
const RAW_METHODS: &[&str] = &[
    "whereraw",
    "orwhereraw",
    "selectraw",
    "havingraw",
    "orhavingraw",
    "orderbyraw",
    "groupbyraw",
    "fromraw",
    "raw",
    "statement",
    "select",
    "insert",
    "update",
    "delete",
    "affectingstatement",
];
/// Objets d'accès aux données (`$pdo`, `$db`, `$this->conn`, `$wpdb`…).
const DB_RECEIVERS: &[&str] = &[
    "pdo",
    "db",
    "conn",
    "mysql",
    "sql",
    "wpdb",
    "dbh",
    "link",
    "database",
    "connection",
    "em",
    "entitymanager",
    "sqlite",
    "pgsql",
];
const OUTPUT_FUNCTIONS: &[&str] = &["printf", "vprintf", "print_r", "die", "exit", "wp_die"];
const REDIRECT_FUNCTIONS: &[&str] = &["wp_redirect", "redirect"];
const HTTP_METHODS: &[&str] = &[
    "get",
    "post",
    "put",
    "patch",
    "delete",
    "head",
    "request",
    "send",
    "sendrequest",
    "getasync",
    "postasync",
    "requestasync",
];
const WEAK_RANDOM: &[&str] = &[
    "rand",
    "mt_rand",
    "lcg_value",
    "str_shuffle",
    "array_rand",
    "shuffle",
    "uniqid",
];

/// Position de la requête : `pg_query($sql)` ou `pg_query($conn, $sql)`,
/// `pg_query_params([$conn,] $sql, $params)`.
fn query_position(function: &str, count: usize) -> usize {
    if function == "pg_query_params" {
        usize::from(count >= 3)
    } else {
        usize::from(count >= 2)
    }
}

/// Chiffrement OpenSSL faible (`des-…`, `rc4`, `bf-…`, mode ECB).
fn weak_openssl(alg: &str) -> bool {
    let a = alg.to_ascii_lowercase();
    a.ends_with("-ecb")
        || a == "aes-128"
        || a == "aes-256"
        || [
            "des", "rc2", "rc4", "bf", "blowfish", "cast5", "idea", "seed",
        ]
        .iter()
        .any(|p| a == *p || a.starts_with(&format!("{p}-")))
}

impl<'t> Interp<'t> {
    fn is_db(&self, c: &Call<'_, 't>) -> bool {
        let r = c.recv_text.trim_start_matches('$');
        DB_RECEIVERS.iter().any(|d| r.contains(d))
    }

    /// Commandes et code.
    fn exec_target(&self, c: &Call<'_, 't>) -> Option<Target> {
        let m = c.method.as_str();
        if c.is_function() && COMMAND_FUNCTIONS.contains(&m) {
            return Some(Some((CMD, c.args.arg(0))));
        }
        if (c.ctor && c.class == "Process") || (c.class == "Process" && m == "fromshellcommandline")
        {
            // Symfony : tableau [programme, args…] sûr sauf programme souillé.
            let cmd = c.args.arg(0);
            let v = match &cmd {
                Val::Dict { .. } => element(&cmd, Some("0")),
                other => other.clone(),
            };
            return Some(Some((CMD, v)));
        }
        let code = match m {
            "eval" | "assert" if c.is_function() => Some(c.args.arg(0)),
            "create_function" if c.is_function() => Some(c.args.arg(1)),
            "call_user_func" | "call_user_func_array" if c.is_function() => Some(c.args.arg(0)),
            "preg_replace" if c.is_function() && self.eval_modifier(c) => Some(c.args.arg(1)),
            _ => None,
        };
        code.map(|v| Some((CODE, v)))
    }

    /// `preg_replace('/…/e', …)` : le remplacement est exécuté comme du code.
    fn eval_modifier(&self, c: &Call<'_, 't>) -> bool {
        c.args.arg(0).str_const().is_some_and(|p| {
            let delim = p.chars().next().unwrap_or('/');
            p.rsplit(delim)
                .next()
                .is_some_and(|flags| flags.contains('e'))
        })
    }

    fn sql_target(&self, c: &Call<'_, 't>) -> Option<Target> {
        let m = c.method.as_str();
        if c.is_function() && SQL_FUNCTIONS.contains(&m) {
            let at = query_position(m, c.args.pos.len());
            return Some(Some((SQL, c.args.arg(at))));
        }
        let raw = (RAW_METHODS.contains(&m)
            && (c.class == "DB" || (m.ends_with("raw") && c.recv_node.is_some())))
            || (c.class == "DB" && m == "unprepared");
        if raw || (c.recv_node.is_some() && SQL_METHODS.contains(&m) && self.is_db(c)) {
            return Some(Some((SQL, c.args.arg(0))));
        }
        None
    }

    fn file_target(&self, c: &Call<'_, 't>) -> Option<Target> {
        let m = c.method.as_str();
        if c.is_function() && FILE_FUNCTIONS.contains(&m) {
            return Some(Some((PATH, c.args.arg(0))));
        }
        if c.is_function() && m == "move_uploaded_file" {
            return Some(Some((PATH, c.args.arg(1))));
        }
        let class_file = c.ctor
            && matches!(
                c.class,
                "SplFileObject" | "SplFileInfo" | "DirectoryIterator"
            );
        let storage =
            c.class == "Storage" && matches!(m, "get" | "put" | "delete" | "download" | "path");
        let download = c.recv_node.is_some()
            && matches!(m, "download" | "file")
            && c.recv_text.contains("response");
        (class_file || storage || download).then(|| Some((PATH, c.args.arg(0))))
    }

    fn query_target(&self, c: &Call<'_, 't>) -> Option<Target> {
        let m = c.method.as_str();
        if c.is_function() && matches!(m, "ldap_search" | "ldap_list" | "ldap_read") {
            return Some(Some((
                LDAP,
                crate::builtins::security::flow::value::join_flow(&c.args.arg(1), &c.args.arg(2)),
            )));
        }
        let xpath = c.recv_text.contains("xpath") || c.recv_text.contains("xp");
        if (xpath && matches!(m, "query" | "evaluate")) || (m == "xpath" && c.recv_node.is_some()) {
            return Some(Some((XPATH, c.args.arg(0))));
        }
        None
    }

    /// Sortie HTML : `printf`, `print_r`, `die`… (sauf format numérique ou
    /// `print_r($x, true)` qui renvoie le texte).
    fn output_target(&self, c: &Call<'_, 't>) -> Option<Target> {
        let m = c.method.as_str();
        if !c.is_function() || !OUTPUT_FUNCTIONS.contains(&m) {
            return None;
        }
        let returned = m == "print_r" && c.args.arg(1) == Val::konst(Const::Bool(true));
        let numeric = m.ends_with("printf")
            && c.args
                .arg(0)
                .str_const()
                .is_some_and(super::builtins::numeric_format);
        let v = if returned || numeric {
            CLEAN
        } else {
            c.args.all()
        };
        Some(Some((XSS, v)))
    }

    /// `header('Location: …')`, `wp_redirect`, `redirect()->to(…)`.
    fn redirect_target(&self, c: &Call<'_, 't>) -> Option<Target> {
        let m = c.method.as_str();
        if c.is_function() && m == "header" {
            let to = c.args.node(0).is_some_and(|n| {
                let t = self
                    .text(n)
                    .trim_start_matches(['"', '\''])
                    .to_ascii_lowercase();
                t.starts_with("location")
            });
            return Some(to.then(|| (REDIRECT, c.args.arg(0))));
        }
        let redirect =
            (c.is_function() && REDIRECT_FUNCTIONS.contains(&m) && !c.args.pos.is_empty())
                || (c.class == "Redirect" && matches!(m, "to" | "away"))
                || (c.recv_text.starts_with("redirect(") && matches!(m, "to" | "away"))
                || (c.ctor && c.class == "RedirectResponse");
        redirect.then(|| Some((REDIRECT, c.args.arg(0))))
    }

    /// Désérialisation, session.
    fn web_target(&self, c: &Call<'_, 't>) -> Option<Target> {
        let m = c.method.as_str();
        if c.is_function() && m == "unserialize" && !self.restricted_classes(c) {
            return Some(Some((DESER, c.args.arg(0))));
        }
        let session = (c.class == "Session" && m == "put")
            || (c.recv_text.contains("session") && matches!(m, "put" | "set" | "push"));
        session.then(|| Some((TRUST, c.args.all())))
    }

    /// `unserialize($x, ['allowed_classes' => false])`.
    fn restricted_classes(&self, c: &Call<'_, 't>) -> bool {
        matches!(
            element(&c.args.arg(1), Some("allowed_classes")),
            Val::Clean(Some(Const::Bool(false)))
        )
    }

    /// Requêtes sortantes : cURL, Guzzle, client HTTP de Laravel/Symfony.
    fn outbound_target(&self, c: &Call<'_, 't>) -> Option<Target> {
        let m = c.method.as_str();
        if c.is_function()
            && matches!(
                m,
                "curl_init" | "fsockopen" | "get_headers" | "stream_socket_client"
            )
        {
            return Some(Some((SSRF, c.args.arg(0))));
        }
        if c.is_function() && m == "curl_setopt" {
            let url = c
                .args
                .node(1)
                .is_some_and(|n| self.text(n).ends_with("CURLOPT_URL"));
            return Some(url.then(|| (SSRF, c.args.arg(2))));
        }
        let client = c.class == "Http"
            || ["client", "guzzle", "http"]
                .iter()
                .any(|k| c.recv_text.contains(k));
        if client && HTTP_METHODS.contains(&m) && !c.args.pos.is_empty() {
            // `request('GET', $url)` : l'adresse est le 2e argument.
            let at = usize::from(matches!(m, "request" | "requestasync") && c.args.pos.len() >= 2);
            return Some(Some((SSRF, c.args.arg(at))));
        }
        None
    }

    /// Signale les sinks atteints ; `true` si l'appel est un sink dont le
    /// résultat n'est pas l'entrée de l'utilisateur.
    pub(super) fn check_sinks(&mut self, c: &Call<'_, 't>, _env: &Env) -> bool {
        self.config_checks(c);
        let target = self
            .exec_target(c)
            .or_else(|| self.sql_target(c))
            .or_else(|| self.file_target(c))
            .or_else(|| self.query_target(c))
            .or_else(|| self.output_target(c))
            .or_else(|| self.redirect_target(c))
            .or_else(|| self.web_target(c))
            .or_else(|| self.outbound_target(c));
        let Some(t) = target else {
            return false;
        };
        if let Some((kind, v)) = t {
            self.sink(kind, &v, c.node);
        }
        // Les constructeurs et `Storage::` gardent l'objet : pas de valeur à rendre.
        !(c.ctor || c.method == "call_user_func")
    }

    /// Cookies sans `secure`, chiffrement OpenSSL faible.
    fn config_checks(&mut self, c: &Call<'_, 't>) {
        let m = c.method.as_str();
        if c.is_function() && matches!(m, "setcookie" | "setrawcookie") && self.insecure_cookie(c) {
            self.report(COOKIE, c.node);
        }
        if c.is_function()
            && matches!(m, "openssl_encrypt" | "openssl_decrypt")
            && c.args.arg(1).str_const().is_some_and(weak_openssl)
        {
            self.report(WEAKCIPHER, c.node);
        }
    }

    /// `setcookie(nom, valeur, expire, chemin, domaine, secure)` ou
    /// `setcookie(nom, valeur, ['secure' => true, …])`.
    fn insecure_cookie(&self, c: &Call<'_, 't>) -> bool {
        let third = c.args.arg(2);
        if let Val::Dict { .. } = third {
            return !matches!(
                element(&third, Some("secure")),
                Val::Clean(Some(Const::Bool(true)))
            );
        }
        match c.args.pos.get(5) {
            None => c
                .args
                .nodes
                .get(2)
                .is_none_or(|n| n.kind() != "variable_name"),
            Some(Val::Clean(Some(Const::Bool(false)))) => true,
            Some(_) => false,
        }
    }

    /// Passe « aléa faible » : `rand()`, `mt_rand()`… sont des sources ; un
    /// cookie, une session ou une variable de secret qui les reçoit est un
    /// constat.
    pub(super) fn weak_call(&mut self, c: &Call<'_, 't>) -> Option<Val> {
        let m = c.method.as_str();
        if c.is_function() && WEAK_RANDOM.contains(&m) {
            return Some(Val::source());
        }
        let stored = (c.is_function() && matches!(m, "setcookie" | "setrawcookie"))
            || (c.class == "Session" && m == "put")
            || (c.recv_text.contains("session") && matches!(m, "put" | "set"));
        if stored && c.args.all().hits(WEAKRAND) {
            self.report(WEAKRAND, c.node);
        }
        // `md5(mt_rand())` reste prévisible : pas d'assainissement ici.
        if c.is_function() && matches!(m, "random_int" | "random_bytes") {
            return Some(CLEAN);
        }
        None
    }
}
