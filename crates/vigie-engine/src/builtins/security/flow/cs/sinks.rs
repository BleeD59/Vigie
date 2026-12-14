//! Sinks C# : SQL (ADO.NET, Entity Framework, Dapper), processus, fichiers,
//! réponse HTML, redirections, requêtes sortantes, LDAP, XPath,
//! désérialisation, session, aléa faible, cookies et chiffrement.

use super::call::Call;
use super::expr::SHELLS;
use super::interp::{Env, Interp};
use super::stmt::element;
use crate::builtins::security::flow::value::{
    CLEAN, CMD, COOKIE, Const, DESER, Kinds, LDAP, PATH, REDIRECT, SQL, SSRF, TRUST, Val,
    WEAKCIPHER, WEAKRAND, XPATH, XSS, join_flow,
};

type Target = Option<(Kinds, Val)>;

const COMMANDS: &[&str] = &[
    "SqlCommand",
    "NpgsqlCommand",
    "MySqlCommand",
    "SqliteCommand",
    "SQLiteCommand",
    "OracleCommand",
    "OleDbCommand",
    "OdbcCommand",
    "SqlDataAdapter",
    "MySqlDataAdapter",
    "NpgsqlDataAdapter",
];
/// Entity Framework : requêtes SQL brutes.
const RAW_SQL: &[&str] = &[
    "FromSqlRaw",
    "ExecuteSqlRaw",
    "ExecuteSqlRawAsync",
    "SqlQueryRaw",
    "ExecuteSqlCommand",
    "ExecuteSqlCommandAsync",
];
/// Dapper : la requête est le premier argument.
const DAPPER: &[&str] = &[
    "Query",
    "QueryAsync",
    "QueryFirst",
    "QueryFirstAsync",
    "QueryFirstOrDefault",
    "QueryFirstOrDefaultAsync",
    "QuerySingle",
    "QuerySingleAsync",
    "QuerySingleOrDefault",
    "QuerySingleOrDefaultAsync",
    "QueryMultiple",
    "QueryMultipleAsync",
    "Execute",
    "ExecuteAsync",
    "ExecuteScalar",
    "ExecuteScalarAsync",
    "ExecuteReader",
    "ExecuteReaderAsync",
];
const DB_RECEIVERS: &[&str] = &[
    "conn",
    "db",
    "connection",
    "sql",
    "cnn",
    "dapper",
    "context",
];
const FILE_STATIC: &[&str] = &["File", "Directory", "FileSystem"];
const FILE_METHODS: &[&str] = &[
    "ReadAllText",
    "ReadAllTextAsync",
    "ReadAllBytes",
    "ReadAllBytesAsync",
    "ReadAllLines",
    "ReadAllLinesAsync",
    "ReadLines",
    "WriteAllText",
    "WriteAllTextAsync",
    "WriteAllBytes",
    "WriteAllBytesAsync",
    "WriteAllLines",
    "AppendAllText",
    "AppendAllTextAsync",
    "Open",
    "OpenRead",
    "OpenWrite",
    "OpenText",
    "Create",
    "CreateText",
    "Delete",
    "Copy",
    "Move",
    "Replace",
    "CreateDirectory",
    "GetFiles",
    "GetDirectories",
    "EnumerateFiles",
    "EnumerateDirectories",
];
const FILE_TYPES: &[&str] = &[
    "FileStream",
    "StreamReader",
    "StreamWriter",
    "FileInfo",
    "DirectoryInfo",
    "PhysicalFileResult",
];
const HTTP_METHODS: &[&str] = &[
    "GetAsync",
    "GetStringAsync",
    "GetStreamAsync",
    "GetByteArrayAsync",
    "PostAsync",
    "PutAsync",
    "PatchAsync",
    "DeleteAsync",
    "GetFromJsonAsync",
    "PostAsJsonAsync",
    "PutAsJsonAsync",
    "DownloadString",
    "DownloadStringTaskAsync",
    "DownloadData",
    "DownloadFile",
    "OpenRead",
    "UploadString",
    "UploadData",
];
const FORMATTERS: &[&str] = &[
    "binaryformatter",
    "soapformatter",
    "netdatacontractserializer",
    "losformatter",
    "objectstateformatter",
];

/// Algorithme de chiffrement faible (`DES.Create()`, `new RC2CryptoServiceProvider()`).
fn weak_cipher(c: &Call<'_, '_>) -> bool {
    let types = ["DES", "TripleDES", "RC2"];
    (c.method == "Create" && types.contains(&c.class))
        || (c.ctor
            && matches!(
                c.class,
                "DESCryptoServiceProvider"
                    | "TripleDESCryptoServiceProvider"
                    | "RC2CryptoServiceProvider"
            ))
}

impl<'t> Interp<'t> {
    fn is_db(&self, c: &Call<'_, 't>) -> bool {
        let r = c.recv_text.rsplit('.').next().unwrap_or(&c.recv_text);
        DB_RECEIVERS.iter().any(|d| r.contains(d))
    }

    fn sql_target(&self, c: &Call<'_, 't>) -> Option<Target> {
        // `FromSql($"… {x}")` (EF Core 7+) paramètre l'interpolation ; une
        // chaîne déjà construite est envoyée telle quelle.
        let interpolated = c
            .args
            .nodes
            .first()
            .is_some_and(|n| n.kind() == "interpolated_string_expression");
        let formattable = matches!(
            c.method,
            "FromSql" | "ExecuteSql" | "ExecuteSqlAsync" | "SqlQuery"
        ) && !interpolated;
        let sql = (c.ctor && COMMANDS.contains(&c.class))
            || RAW_SQL.contains(&c.method)
            || formattable
            || (DAPPER.contains(&c.method)
                && c.recv_node.is_some()
                && self.is_db(c)
                && !c.args.pos.is_empty());
        sql.then(|| Some((SQL, c.args.arg(0))))
    }

    /// `Process.Start(programme, arguments)`, `new ProcessStartInfo { … }`.
    fn process_target(&self, c: &Call<'_, 't>) -> Option<Target> {
        let start = c.class == "Process" && c.method == "Start";
        let info = c.ctor && c.class == "ProcessStartInfo" && !c.args.pos.is_empty();
        if !start && !info {
            return None;
        }
        let (program, args) = match c.args.arg(0) {
            d @ Val::Dict { .. } => (
                element(&d, Some("FileName")),
                element(&d, Some("Arguments")),
            ),
            p => (p, c.args.arg(1)),
        };
        let shell = program
            .str_const()
            .is_some_and(|p| SHELLS.contains(&p.to_ascii_lowercase().as_str()));
        let hit = program.hits(CMD) || (shell && args.hits(CMD));
        Some(Some((
            CMD,
            if hit {
                join_flow(&program, &args)
            } else {
                CLEAN
            },
        )))
    }

    fn file_target(&self, c: &Call<'_, 't>) -> Option<Target> {
        let path = (FILE_STATIC.contains(&c.class) && FILE_METHODS.contains(&c.method))
            || (c.ctor && FILE_TYPES.contains(&c.class))
            || (c.class.is_empty() && c.recv_node.is_none() && c.method == "PhysicalFile");
        // `new StreamReader(Request.Body)` : un flux, pas un chemin.
        let stream = c.ctor
            && c.args.nodes.first().is_some_and(|n| {
                let t = self.text(*n).to_ascii_lowercase();
                t.contains("body") || t.contains("stream")
            });
        (path && !stream).then(|| {
            Some((
                PATH,
                if c.method == "Copy" || c.method == "Move" {
                    c.args.all()
                } else {
                    c.args.arg(0)
                },
            ))
        })
    }

    /// Réponse HTML, redirections.
    fn web_target(&self, c: &Call<'_, 't>, env: &Env) -> Option<Target> {
        let html = |i: usize| {
            c.args
                .arg(i)
                .str_const()
                .is_some_and(|t| t.contains("html"))
        };
        let response = c.recv_node.is_some_and(|r| self.is_response(r, env));
        let (kind, v) = match (c.class, c.method) {
            ("", "Content") if c.recv_node.is_none() && html(1) => (XSS, c.args.arg(0)),
            ("Results" | "TypedResults", "Content") if html(1) => (XSS, c.args.arg(0)),
            ("", "WriteAsync" | "Write") if response => (XSS, c.args.arg(0)),
            ("Html", "Raw") | ("HtmlString", _) => (XSS, c.args.arg(0)),
            _ if c.ctor && c.class == "HtmlString" => (XSS, c.args.arg(0)),
            (
                "",
                "Redirect"
                | "RedirectPermanent"
                | "RedirectPreserveMethod"
                | "RedirectPermanentPreserveMethod",
            ) if c.recv_node.is_none() || response => (REDIRECT, c.args.arg(0)),
            ("Results" | "TypedResults", "Redirect") => (REDIRECT, c.args.arg(0)),
            _ if c.ctor && c.class == "RedirectResult" => (REDIRECT, c.args.arg(0)),
            _ => return None,
        };
        Some(Some((kind, v)))
    }

    /// Requêtes sortantes, annuaires, XPath, désérialisation, session.
    /// Requêtes sortantes : `HttpClient`, `WebClient`, `WebRequest`.
    fn outbound_target(&self, c: &Call<'_, 't>) -> Option<Target> {
        let client = c.recv_text.contains("client") || c.recv_text.contains("http");
        let v = match (c.class, c.method) {
            (_, m) if HTTP_METHODS.contains(&m) && client => c.args.arg(0),
            _ if c.ctor && c.class == "HttpRequestMessage" => c.args.arg(1),
            ("WebRequest" | "HttpWebRequest", "Create" | "CreateHttp") => c.args.arg(0),
            _ => return None,
        };
        Some(Some((SSRF, v)))
    }

    fn other_target(&self, c: &Call<'_, 't>) -> Option<Target> {
        let (kind, v) = match (c.class, c.method) {
            _ if c.ctor && c.class == "DirectorySearcher" => {
                let filter = if c.args.pos.len() == 1 {
                    c.args.arg(0)
                } else {
                    c.args.arg(1)
                };
                (LDAP, filter)
            }
            ("", "SelectNodes" | "SelectSingleNode" | "Evaluate" | "Compile" | "Select")
                if c.recv_text.contains("xp")
                    || c.recv_text.contains("doc")
                    || c.recv_text.contains("nav") =>
            {
                (XPATH, c.args.arg(0))
            }
            ("XPathExpression", "Compile") => (XPATH, c.args.arg(0)),
            (_, "Deserialize" | "UnsafeDeserialize")
                if FORMATTERS.iter().any(|f| c.recv_text.contains(f)) =>
            {
                (DESER, c.args.arg(0))
            }
            // Type choisi par le client : `new XmlSerializer(Type.GetType(nom))`.
            _ if c.ctor
                && matches!(
                    c.class,
                    "XmlSerializer" | "DataContractSerializer" | "DataContractJsonSerializer"
                ) =>
            {
                (DESER, c.args.arg(0))
            }
            // Json.NET avec `TypeNameHandling` autre que `None`.
            (_, "DeserializeObject") if self.typed_json(c) => (DESER, c.args.arg(0)),
            (_, "SetString" | "SetInt32" | "Set") if c.recv_text.ends_with("session") => {
                (TRUST, c.args.all())
            }
            _ => return None,
        };
        Some(Some((kind, v)))
    }

    fn typed_json(&self, c: &Call<'_, 't>) -> bool {
        let t = self.text(c.node);
        [
            "TypeNameHandling.All",
            "TypeNameHandling.Auto",
            "TypeNameHandling.Objects",
            "TypeNameHandling.Arrays",
        ]
        .iter()
        .any(|h| t.contains(h))
    }

    pub(super) fn check_sinks(&mut self, c: &Call<'_, 't>, env: &Env) -> bool {
        self.config_checks(c);
        let target = self
            .sql_target(c)
            .or_else(|| self.process_target(c))
            .or_else(|| self.file_target(c))
            .or_else(|| self.web_target(c, env))
            .or_else(|| self.outbound_target(c))
            .or_else(|| self.other_target(c));
        let Some(t) = target else {
            return false;
        };
        let mut keeps_data = false;
        if let Some((kind, v)) = t {
            self.sink(kind, &v, c.node);
            // `doc.SelectNodes(…)` renvoie des morceaux du document.
            keeps_data = kind == XPATH;
        }
        // Les objets construits (commande SQL, flux, requête) ne sont pas
        // l'entrée de l'utilisateur.
        !keeps_data
    }

    /// Cookies sans `Secure`, chiffrements faibles.
    fn config_checks(&mut self, c: &Call<'_, 't>) {
        if c.method == "Append" && c.recv_text.ends_with("cookies") && !secure_options(c) {
            self.report(COOKIE, c.node);
        }
        if weak_cipher(c) {
            self.report(WEAKCIPHER, c.node);
        }
    }

    /// Passe « aléa faible » : `System.Random` est une source ; un cookie ou
    /// une session qui le reçoit est un constat.
    pub(super) fn weak_call(&mut self, c: &Call<'_, 't>, env: &mut Env) -> Option<Val> {
        if c.ctor && c.class == "Random" {
            return Some(Val::source());
        }
        if c.recv_text.ends_with("random.shared") && c.method.starts_with("Next") {
            return Some(Val::source());
        }
        // `rng.NextBytes(tampon)` remplit le tableau passé.
        if c.method == "NextBytes"
            && c.recv.is_some_and(Val::is_tainted)
            && let Some(buf) = c.args.nodes.first().copied()
        {
            self.assign(buf, Val::source(), env);
            return Some(CLEAN);
        }
        let stored = (c.method == "Append" && c.recv_text.ends_with("cookies"))
            || (matches!(c.method, "SetString" | "Set") && c.recv_text.ends_with("session"));
        if stored && c.args.all().hits(WEAKRAND) {
            self.report(WEAKRAND, c.node);
        }
        None
    }
}

/// `Response.Cookies.Append(nom, valeur, new CookieOptions { Secure = true })`.
fn secure_options(c: &Call<'_, '_>) -> bool {
    match c.args.arg(2) {
        Val::Dict { ref items, .. } if items.contains_key("Secure") => {
            element(&c.args.arg(2), Some("Secure")) != Val::konst(Const::Bool(false))
        }
        Val::Dict { .. } => false,
        _ => c.args.pos.len() > 2,
    }
}
