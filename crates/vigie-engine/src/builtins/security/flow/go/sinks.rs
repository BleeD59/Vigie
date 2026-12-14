//! Sinks Go : commandes, SQL, fichiers, sortie HTTP, redirections, requêtes
//! sortantes, LDAP, XPath, aléa faible, cookies et chiffrement.

use super::builtins::numeric_format;
use super::call::Call;
use super::expr::SHELLS;
use super::interp::{Env, Interp};
use super::stmt::element;
use crate::builtins::security::flow::value::{
    CLEAN, CMD, COOKIE, Const, Kinds, LDAP, PATH, REDIRECT, SQL, SSRF, TRUST, Val, WEAKCIPHER,
    WEAKRAND, XPATH, XSS, join_flow,
};

type Target = Option<(Kinds, Val)>;

/// Méthodes SQL (database/sql, sqlx, pgx, GORM) : la requête est le premier
/// argument qui n'est ni un contexte ni une destination.
const SQL_METHODS: &[&str] = &[
    "Query",
    "QueryRow",
    "Exec",
    "QueryContext",
    "QueryRowContext",
    "ExecContext",
    "Prepare",
    "PrepareContext",
    "Queryx",
    "QueryRowx",
    "QueryxContext",
    "QueryRowxContext",
    "MustExec",
    "MustExecContext",
    "Select",
    "Get",
    "SelectContext",
    "GetContext",
    "NamedExec",
    "NamedQuery",
    "Raw",
    "Where",
    "Or",
    "Not",
    "Order",
    "Group",
    "Having",
    "Joins",
];
/// Objets d'accès aux données (`db`, `tx`, `conn`, `pool`…).
const DB_RECEIVERS: &[&str] = &[
    "db", "tx", "conn", "pool", "sql", "gorm", "repo", "store", "querier",
];
/// Méthodes de GORM qui acceptent aussi une structure ou une map (sûres) :
/// seul un texte SQL construit est un constat.
const GORM_CLAUSES: &[&str] = &[
    "Where", "Or", "Not", "Order", "Group", "Having", "Joins", "Select",
];
const FILE_FUNCTIONS: &[&str] = &[
    "Open",
    "OpenFile",
    "Create",
    "ReadFile",
    "WriteFile",
    "Remove",
    "RemoveAll",
    "Mkdir",
    "MkdirAll",
    "Rename",
    "ReadDir",
    "Chmod",
    "Chown",
    "Truncate",
    "Symlink",
    "Link",
    "DirFS",
];
const HTTP_FUNCTIONS: &[&str] = &["Get", "Head", "Post", "PostForm"];
/// Générateurs de `math/rand` (et `math/rand/v2`).
const WEAK_RANDOM: &[&str] = &[
    "Int",
    "Intn",
    "IntN",
    "Int31",
    "Int31n",
    "Int32",
    "Int32N",
    "Int63",
    "Int63n",
    "Int64",
    "Int64N",
    "Uint32",
    "Uint64",
    "Uint",
    "UintN",
    "Float32",
    "Float64",
    "Read",
    "Perm",
    "N",
    "New",
    "NewSource",
    "NewPCG",
    "NewChaCha8",
];

/// Commande : programme souillé, interpréteur (`sh -c`), ou programme non
/// constant avec un argument souillé.
fn command_hits(program: &Val, rest: &Val) -> bool {
    if program.hits(CMD) {
        return true;
    }
    match program.str_const() {
        Some(p) => SHELLS.contains(&p) && rest.hits(CMD),
        None => rest.hits(CMD),
    }
}

impl<'t> Interp<'t> {
    pub(super) fn is_db(&self, c: &Call<'_, 't>) -> bool {
        let r = c.recv_text.rsplit('.').next().unwrap_or(&c.recv_text);
        // Requête préparée : `stmt.Query(args…)` ne reçoit que des paramètres.
        DB_RECEIVERS.iter().any(|d| r.contains(d)) && !r.contains("stmt") && !r.contains("prepared")
    }

    /// Premier argument qui n'est ni un contexte (`ctx`) ni une destination
    /// (`&rows`).
    fn query_arg(&self, c: &Call<'_, 't>) -> Val {
        let i = c.args.nodes.iter().position(|n| {
            let t = self.text(*n).to_ascii_lowercase();
            !t.starts_with('&') && !t.contains("ctx") && !t.contains("context")
        });
        i.map_or(CLEAN, |i| c.args.arg(i))
    }

    fn exec_target(&self, c: &Call<'_, 't>) -> Option<Target> {
        let at = match c.pkg {
            Some("os/exec") if c.method == "Command" => 0,
            Some("os/exec") if c.method == "CommandContext" => 1,
            Some("syscall") if matches!(c.method, "Exec" | "ForkExec" | "StartProcess") => {
                return Some(Some((CMD, c.args.arg(0))));
            }
            _ => return None,
        };
        let hit = command_hits(&c.args.arg(at), &c.args.from(at + 1));
        Some(Some((CMD, if hit { c.args.from(at) } else { CLEAN })))
    }

    fn sql_target(&self, c: &Call<'_, 't>) -> Option<Target> {
        let db = c.recv_node.is_some() && SQL_METHODS.contains(&c.method) && self.is_db(c);
        if !db {
            return None;
        }
        let q = self.query_arg(c);
        let structured = GORM_CLAUSES.contains(&c.method) && matches!(q, Val::Dict { .. });
        Some(Some((SQL, if structured { CLEAN } else { q })))
    }

    fn file_target(&self, c: &Call<'_, 't>, env: &Env) -> Option<Target> {
        let path = match c.pkg {
            Some("os") if FILE_FUNCTIONS.contains(&c.method) => {
                if c.method == "Rename" {
                    c.args.all()
                } else {
                    c.args.arg(0)
                }
            }
            Some("io/ioutil") if matches!(c.method, "ReadFile" | "WriteFile" | "ReadDir") => {
                c.args.arg(0)
            }
            Some("net/http") if c.method == "ServeFile" => c.args.arg(2),
            _ => {
                let ctx = c.recv_node.is_some_and(|r| self.has_tag(r, "ctx", env));
                if !(ctx
                    && matches!(
                        c.method,
                        "File" | "FileAttachment" | "SendFile" | "Attachment" | "Download"
                    ))
                {
                    return None;
                }
                c.args.arg(0)
            }
        };
        Some(Some((PATH, path)))
    }

    /// Réponse HTTP : `w.Write`, `fmt.Fprintf(w, …)`, `io.WriteString(w, …)`,
    /// `template.HTML(x)`, `c.HTML(code, x)` (Echo), `c.Data(…, "text/html", …)`.
    fn output_target(&self, c: &Call<'_, 't>, env: &Env) -> Option<Target> {
        let to_writer = c
            .args
            .nodes
            .first()
            .is_some_and(|w| self.is_writer(*w, env) && !self.has_tag(*w, "plain", env));
        let v = match (c.pkg, c.method) {
            (Some("fmt"), "Fprintf") if to_writer => {
                if c.args.arg(1).str_const().is_some_and(numeric_format) {
                    CLEAN
                } else {
                    c.args.from(1)
                }
            }
            (Some("fmt"), "Fprint" | "Fprintln") if to_writer => c.args.from(1),
            (Some("io"), "WriteString" | "Copy") if to_writer => c.args.from(1),
            (Some("html/template"), "HTML" | "HTMLAttr" | "JS" | "CSS" | "URL" | "Srcset") => {
                c.args.arg(0)
            }
            (None, "Write" | "WriteString")
                if c.recv_node
                    .is_some_and(|r| self.is_writer(r, env) && !self.has_tag(r, "plain", env)) =>
            {
                c.args.arg(0)
            }
            (None, "HTML" | "HTMLBlob") if self.ctx_call(c, env) && c.args.pos.len() == 2 => {
                c.args.arg(1)
            }
            (None, "Data" | "Blob")
                if self.ctx_call(c, env)
                    && c.args
                        .arg(1)
                        .str_const()
                        .is_some_and(|t| t.contains("html")) =>
            {
                c.args.arg(2)
            }
            _ => return None,
        };
        Some(Some((XSS, v)))
    }

    fn ctx_call(&self, c: &Call<'_, 't>, env: &Env) -> bool {
        c.recv_node.is_some_and(|r| self.has_tag(r, "ctx", env))
    }

    /// Redirections, requêtes sortantes, annuaires, XPath, session.
    fn web_target(&self, c: &Call<'_, 't>, env: &Env) -> Option<Target> {
        let (kind, v) = match (c.pkg, c.method) {
            (Some("net/http"), "Redirect") => (REDIRECT, c.args.arg(2)),
            (None, "Redirect") if self.ctx_call(c, env) => {
                (REDIRECT, c.args.arg(usize::from(c.args.pos.len() > 1)))
            }
            (Some("net/http"), m) if HTTP_FUNCTIONS.contains(&m) => (SSRF, c.args.arg(0)),
            (Some("net/http"), "NewRequest") => (SSRF, c.args.arg(1)),
            (Some("net/http"), "NewRequestWithContext") => (SSRF, c.args.arg(2)),
            (Some("net"), "Dial" | "DialTimeout") => (SSRF, c.args.arg(1)),
            (None, m) if HTTP_FUNCTIONS.contains(&m) && c.recv_text.contains("client") => {
                (SSRF, c.args.arg(0))
            }
            (Some(p), "NewSearchRequest") if p.contains("ldap") => (LDAP, c.args.arg(6)),
            (Some(p), "Find" | "FindOne" | "Query" | "QueryAll") if p.contains("antchfx") => {
                (XPATH, c.args.arg(1))
            }
            (Some(p), "Compile" | "MustCompile") if p.contains("antchfx/xpath") => {
                (XPATH, c.args.arg(0))
            }
            (None, "Set") if c.recv_text.contains("session") => {
                (TRUST, join_flow(&c.args.arg(0), &c.args.arg(1)))
            }
            _ => return None,
        };
        Some(Some((kind, v)))
    }

    /// Signale les sinks atteints ; `true` si l'appel est un sink dont le
    /// résultat n'est pas l'entrée de l'utilisateur.
    pub(super) fn check_sinks(&mut self, c: &Call<'_, 't>, env: &Env) -> bool {
        self.config_checks(c, env);
        let target = self
            .exec_target(c)
            .or_else(|| self.sql_target(c))
            .or_else(|| self.file_target(c, env))
            .or_else(|| self.output_target(c, env))
            .or_else(|| self.web_target(c, env));
        let Some(t) = target else {
            return false;
        };
        if let Some((kind, v)) = t {
            self.sink(kind, &v, c.node);
        }
        // `template.HTML(x)` garde la donnée ; les autres sinks rendent un
        // résultat qui n'est pas l'entrée.
        c.pkg != Some("html/template")
    }

    /// `w.Header().Set("Content-Type", "application/json")` : la réponse
    /// n'est pas du HTML.
    pub(super) fn note_content_type(&self, c: &Call<'_, 't>, env: &mut Env) {
        if c.method != "Set"
            || !c
                .args
                .arg(0)
                .str_const()
                .is_some_and(|h| h.eq_ignore_ascii_case("content-type"))
        {
            return;
        }
        let Some(ty) = c.args.arg(1).str_const().map(str::to_ascii_lowercase) else {
            return;
        };
        let writer = c
            .recv_node
            .filter(|r| r.kind() == "call_expression")
            .and_then(|r| r.child_by_field_name("function"))
            .and_then(|f| f.child_by_field_name("operand"));
        if let Some(w) = writer.filter(|w| w.kind() == "identifier") {
            let key = super::interp::tag("plain", self.text(w));
            if ty.contains("html") {
                env.remove(&key);
            } else {
                env.insert(key, CLEAN);
            }
        }
    }

    /// Cookies sans `Secure`, chiffrements faibles.
    fn config_checks(&mut self, c: &Call<'_, 't>, env: &Env) {
        let insecure = match (c.pkg, c.method) {
            (Some("net/http"), "SetCookie") => !secure_cookie(&c.args.arg(1)),
            // Gin : `c.SetCookie(nom, valeur, âge, chemin, domaine, secure, httpOnly)`.
            (None, "SetCookie") if self.ctx_call(c, env) => {
                c.args.arg(5) == Val::konst(Const::Bool(false))
            }
            // Echo, Fiber : `c.SetCookie(&http.Cookie{…})`, `c.Cookie(&fiber.Cookie{…})`.
            (None, "Cookie") if self.ctx_call(c, env) && c.args.pos.len() == 1 => {
                !secure_cookie(&c.args.arg(0))
            }
            _ => false,
        };
        if insecure {
            self.report(COOKIE, c.node);
        }
        let weak_cipher = match c.pkg {
            Some("crypto/des") => matches!(c.method, "NewCipher" | "NewTripleDESCipher"),
            Some("crypto/rc4") => c.method == "NewCipher",
            Some(p) => p.ends_with("x/crypto/blowfish") || p.ends_with("x/crypto/cast5"),
            None => false,
        };
        if weak_cipher {
            self.report(WEAKCIPHER, c.node);
        }
    }

    /// Passe « aléa faible » : `math/rand` est une source ; un cookie ou une
    /// session qui le reçoit est un constat.
    pub(super) fn weak_call(&mut self, c: &Call<'_, 't>) -> Option<Val> {
        if matches!(c.pkg, Some("math/rand" | "math/rand/v2")) && WEAK_RANDOM.contains(&c.method) {
            return Some(Val::source());
        }
        let stored = matches!(
            (c.pkg, c.method),
            (Some("net/http"), "SetCookie") | (None, "SetCookie")
        ) || (c.recv_text.contains("session") && c.method == "Set");
        if stored && c.args.all().hits(WEAKRAND) {
            self.report(WEAKRAND, c.node);
        }
        None
    }
}

/// Cookie dont le champ `Secure` vaut `true` (valeur inconnue : présumé sûr).
fn secure_cookie(v: &Val) -> bool {
    match v {
        Val::Dict { items, .. } if !items.contains_key("Secure") => false,
        Val::Dict { .. } => element(v, Some("Secure")) != Val::konst(Const::Bool(false)),
        _ => true,
    }
}
