//! Sinks JavaScript/TypeScript (Node.js, Express, navigateur).

use super::call::{Args, Call};
use super::interp::Interp;
use crate::builtins::security::flow::value::{
    CLEAN, CMD, CODE, Const, DESER, Kinds, LDAP, NOSQL, PATH, REDIRECT, SQL, SSRF, Val, XPATH, XSS,
};

/// Ce qu'un sink connu demande de vérifier (flux, valeur) ; `None` : rien.
type Target = Option<(Kinds, Val)>;

const CHILD_PROCESS: &[&str] = &[
    "child_process",
    "cp",
    "childProcess",
    "require('child_process')",
];
const FS_OBJECTS: &[&str] = &["fs", "fsp", "fsPromises", "fs.promises", "fse", "fsExtra"];
const FS_FUNCS: &[&str] = &[
    "readFile",
    "readFileSync",
    "writeFile",
    "writeFileSync",
    "appendFile",
    "appendFileSync",
    "createReadStream",
    "createWriteStream",
    "unlink",
    "unlinkSync",
    "rm",
    "rmSync",
    "rmdir",
    "rmdirSync",
    "readdir",
    "readdirSync",
    "stat",
    "statSync",
    "lstat",
    "access",
    "accessSync",
    "open",
    "openSync",
    "existsSync",
    "mkdir",
    "mkdirSync",
    "copyFile",
    "rename",
    "renameSync",
];
const NOSQL_METHODS: &[&str] = &[
    "find",
    "findOne",
    "findOneAndUpdate",
    "findOneAndDelete",
    "findOneAndReplace",
    "updateOne",
    "updateMany",
    "deleteOne",
    "deleteMany",
    "countDocuments",
    "count",
    "distinct",
    "aggregate",
    "where",
    "replaceOne",
];
const HTTP_CLIENTS: &[&str] = &[
    "axios",
    "got",
    "http",
    "https",
    "needle",
    "superagent",
    "undici",
    "ky",
];
/// Méthodes SQL au nom générique : seulement sur un objet qui ressemble à une
/// connexion de base (sinon `map.get(k)` ou `logger.query(opts)` seraient des
/// requêtes).
const SQLITE_METHODS: &[&str] = &["all", "get", "run", "exec", "each", "prepare"];

fn db_like(recv: &str) -> bool {
    let r = recv.to_lowercase();
    [
        "db",
        "database",
        "conn",
        "connection",
        "pool",
        "client",
        "sql",
        "knex",
        "sequelize",
        "prisma",
        "pg",
        "mysql",
        "sqlite",
    ]
    .iter()
    .any(|k| r.contains(k))
}

/// Option `{ shell: true }` dans les arguments.
fn shell_option(args: &Args) -> bool {
    args.pos.iter().any(|v| match v {
        Val::Dict { items, .. } => matches!(
            items.get("shell"),
            Some(Val::Clean(Some(Const::Bool(true))))
        ),
        _ => false,
    })
}

/// Commandes : `exec`, `spawn`… de child_process.
fn command_target(s: &Call) -> Option<Target> {
    let child = s.recv_text.is_empty() || CHILD_PROCESS.contains(&s.recv_text);
    if (child && matches!(s.method, "exec" | "execSync"))
        || matches!(s.full, "shell.exec" | "shelljs.exec")
    {
        return Some(Some((CMD, s.args.arg(0))));
    }
    if !(child
        && matches!(
            s.method,
            "spawn" | "spawnSync" | "execFile" | "execFileSync" | "fork"
        ))
    {
        return None;
    }
    let program = s.args.arg(0);
    let list = s.args.arg(1);
    let shell_program = program
        .str_const()
        .is_some_and(|p| super::expr::SHELLS.contains(&p));
    let hit = if shell_option(s.args) {
        s.args.all().hits(CMD)
    } else {
        program.hits(CMD) || (shell_program && list.hits(CMD))
    };
    Some(Some((CMD, if hit { s.args.all() } else { CLEAN })))
}

/// eval et assimilés.
fn code_target(s: &Call) -> Option<Target> {
    let code = matches!(
        s.full,
        "eval" | "Function" | "window.eval" | "vm.Script" | "Script"
    ) || (matches!(s.full, "setTimeout" | "setInterval" | "setImmediate")
        && s.args.arg(0).str_const().is_none())
        || (s.recv_text == "vm"
            && matches!(
                s.method,
                "runInNewContext" | "runInThisContext" | "runInContext" | "compileFunction"
            ));
    if !code {
        return None;
    }
    // `setTimeout(fonction, …)` : la fonction n'est pas du code à évaluer.
    Some(Some((CODE, s.args.arg(0))))
}

/// Requêtes SQL et NoSQL.
fn query_target(s: &Call) -> Option<Target> {
    let sql = matches!(
        s.method,
        "raw"
            | "whereRaw"
            | "havingRaw"
            | "orderByRaw"
            | "joinRaw"
            | "$queryRawUnsafe"
            | "$executeRawUnsafe"
            | "unsafe"
    ) || ((SQLITE_METHODS.contains(&s.method)
        || matches!(s.method, "query" | "execute"))
        && db_like(s.recv_text));
    if sql && !s.recv_text.is_empty() {
        // mysql : `query({ sql, values })`.
        let q = match s.args.arg(0) {
            Val::Dict { items, .. } => items.get("sql").cloned().unwrap_or(CLEAN),
            other => other,
        };
        return Some(Some((SQL, q)));
    }
    if NOSQL_METHODS.contains(&s.method) && !s.recv_text.is_empty() {
        // Sequelize (`{ where: … }`) : un objet venu du JSON ne peut pas porter
        // d'opérateur (symboles), ce n'est pas une requête MongoDB.
        let filter = s.args.arg(0);
        let sequelize = matches!(&filter, Val::Dict { items, .. }
            if ["where", "include", "attributes", "order", "limit"].iter().any(|k| items.contains_key(*k)));
        return Some((!sequelize).then_some((NOSQL, filter)));
    }
    None
}

/// Système de fichiers, `res.sendFile`.
fn file_target(s: &Call) -> Option<Target> {
    let fs =
        FS_OBJECTS.contains(&s.recv_text) || (s.recv_text.is_empty() && s.method.ends_with("Sync"));
    if fs && FS_FUNCS.contains(&s.method) {
        return Some(Some((PATH, s.args.arg(0))));
    }
    if matches!(s.head, "res" | "response") && matches!(s.method, "sendFile" | "download") {
        // `sendFile(nom, { root })` borne le chemin au dossier racine.
        let rooted = s
            .args
            .pos
            .iter()
            .any(|v| matches!(v, Val::Dict { items, .. } if items.contains_key("root")));
        return Some((!rooted).then(|| (PATH, s.args.arg(0))));
    }
    None
}

/// Réponses Express : HTML envoyé, redirection.
fn response_target(s: &Call) -> Option<Target> {
    if !matches!(s.head, "res" | "response" | "reply") {
        return None;
    }
    match s.method {
        "send" | "write" | "end" => {
            // Un objet part en JSON, pas en HTML.
            let body = s.args.arg(0);
            let html = !matches!(body, Val::Dict { .. } | Val::List { .. });
            Some(html.then_some((XSS, body)))
        }
        "redirect" => {
            let i = usize::from(s.args.pos.len() >= 2);
            Some(Some((REDIRECT, s.args.arg(i))))
        }
        _ => None,
    }
}

/// Navigateur : HTML inséré dans la page, navigation.
fn dom_target(s: &Call) -> Option<Target> {
    if matches!(s.full, "document.write" | "document.writeln")
        || s.method == "createContextualFragment"
    {
        return Some(Some((XSS, s.args.arg(0))));
    }
    if s.method == "insertAdjacentHTML" {
        return Some(Some((XSS, s.args.arg(1))));
    }
    let jquery = matches!(s.head, "$" | "jQuery");
    if jquery && matches!(s.method, "html" | "append" | "prepend" | "after" | "before") {
        return Some(Some((XSS, s.args.arg(0))));
    }
    let location = matches!(
        s.recv_text,
        "location" | "window.location" | "document.location"
    );
    if (location && matches!(s.method, "assign" | "replace")) || s.full == "window.open" {
        return Some(Some((REDIRECT, s.args.arg(0))));
    }
    None
}

/// Requêtes sortantes (SSRF) et désérialisation.
fn outbound_target(s: &Call) -> Option<Target> {
    let client_method = matches!(
        s.method,
        "get" | "post" | "put" | "patch" | "delete" | "head" | "request" | "fetch"
    );
    if matches!(s.full, "fetch" | "axios" | "got")
        || (HTTP_CLIENTS.contains(&s.recv_text) && client_method)
    {
        let url = match s.args.arg(0) {
            Val::Dict { items, .. } => items.get("url").cloned().unwrap_or(CLEAN),
            other => other,
        };
        return Some(Some((SSRF, url)));
    }
    (s.method == "unserialize").then(|| Some((DESER, s.args.arg(0))))
}

/// Filtres LDAP et expressions XPath.
fn directory_target(s: &Call) -> Option<Target> {
    if s.method == "search" && s.args.pos.len() >= 2 {
        let filter = match s.args.arg(1) {
            Val::Dict { items, .. } => items.get("filter").cloned(),
            other if s.recv_text.to_lowercase().contains("ldap") => Some(other),
            _ => None,
        };
        return filter.map(|f| Some((LDAP, f)));
    }
    if (s.recv_text == "xpath" && matches!(s.method, "select" | "select1" | "evaluate" | "parse"))
        || s.full == "document.evaluate"
    {
        return Some(Some((XPATH, s.args.arg(0))));
    }
    None
}

impl<'t> Interp<'t> {
    /// Signale les sinks atteints ; `true` si l'appel est un sink connu (son
    /// résultat n'est alors pas l'entrée de l'utilisateur).
    pub(super) fn check_sinks(&mut self, s: &Call<'_, 't>) -> bool {
        let at = s.node;
        let target = command_target(s)
            .or_else(|| code_target(s))
            .or_else(|| query_target(s))
            .or_else(|| file_target(s))
            .or_else(|| response_target(s))
            .or_else(|| dom_target(s))
            .or_else(|| outbound_target(s))
            .or_else(|| directory_target(s));
        match target {
            None => false,
            Some(t) => {
                if let Some((kind, v)) = t {
                    self.sink(kind, &v, at);
                }
                true
            }
        }
    }
}
