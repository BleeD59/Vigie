//! Sinks Java (servlets, JDBC, Spring, JNDI, XPath, fichiers, processus) et
//! passe « aléa faible ».

use super::call::Call;
use super::interp::{Env, Interp};
use crate::builtins::security::flow::value::{
    CLEAN, CMD, Kinds, LDAP, PATH, SQL, SSRF, TRUST, Val, WEAKRAND, XPATH, XSS, join_flow,
};

/// Ce qu'un sink connu demande de vérifier (flux, valeur) ; `None` : rien.
type Target = Option<(Kinds, Val)>;

const FILE_TYPES: &[&str] = &[
    "File",
    "FileInputStream",
    "FileOutputStream",
    "FileReader",
    "FileWriter",
    "RandomAccessFile",
    "PrintWriter",
    "PrintStream",
    "ZipFile",
    "JarFile",
];
const FILES_METHODS: &[&str] = &[
    "readAllBytes",
    "readAllLines",
    "readString",
    "lines",
    "newInputStream",
    "newOutputStream",
    "newBufferedReader",
    "newBufferedWriter",
    "write",
    "writeString",
    "delete",
    "deleteIfExists",
    "copy",
    "move",
    "createFile",
    "createDirectories",
    "list",
    "walk",
    "newByteChannel",
];
const SQL_METHODS: &[&str] = &[
    "executeQuery",
    "executeUpdate",
    "executeLargeUpdate",
    "addBatch",
    "prepareStatement",
    "prepareCall",
    "nativeSQL",
    "createQuery",
    "createNativeQuery",
    "createSQLQuery",
];
/// Objets d'accès aux données (`statement`, `conn`, `session`, `jdbc`…).
const DB_RECEIVERS: &[&str] = &[
    "stat", "stmt", "conn", "sql", "jdbc", "session", "db", "template",
];
const TEMPLATE_METHODS: &[&str] = &[
    "query",
    "queryForObject",
    "queryForList",
    "queryForMap",
    "queryForRowSet",
    "queryForLong",
    "queryForInt",
    "update",
    "batchUpdate",
    "execute",
    "queryForStream",
];
const WRITER_METHODS: &[&str] = &["print", "println", "write", "format", "printf", "append"];
const WEAK_METHODS: &[&str] = &[
    "nextInt",
    "nextLong",
    "nextDouble",
    "nextFloat",
    "nextBoolean",
    "nextGaussian",
    "nextBytes",
    "ints",
    "longs",
    "doubles",
];

/// Commande d'un `ProcessBuilder` : un argument (liste) ou plusieurs (varargs).
fn builder_command(args: &[Val]) -> Val {
    match args {
        [single] => single.clone(),
        many => Val::List {
            items: many.to_vec(),
            rest: Box::new(CLEAN),
            shell: many.iter().any(|v| {
                v.str_const()
                    .is_some_and(|s| super::expr::SHELLS.contains(&s))
            }),
        },
    }
}

/// Tableau de commande : programme souillé, interpréteur (`sh -c`), ou
/// programme non constant (choisi à l'exécution) avec une partie souillée.
fn command_hits(v: &Val) -> bool {
    match v {
        Val::List { items, rest, shell } => {
            let program = items.first().unwrap_or(rest);
            let unknown = program.str_const().is_none();
            program.hits(CMD) || ((*shell || unknown) && v.hits(CMD))
        }
        other => other.hits(CMD),
    }
}

impl<'t> Interp<'t> {
    /// `Runtime.exec`, `ProcessBuilder`.
    fn command_target(&self, c: &Call<'_, 't>, env: &Env) -> Option<Target> {
        let runtime = c.recv_text.contains("getRuntime()")
            || c.recv_node.is_some_and(|r| self.has_tag(r, "runtime", env));
        if runtime && c.method == "exec" {
            // exec(commande, environnement, dossier) : commande ou variables
            // d'environnement souillées.
            let hit = command_hits(&c.args.arg(0)) || c.args.arg(1).hits(CMD);
            return Some(Some((CMD, if hit { c.args.all() } else { CLEAN })));
        }
        let builder = (c.ctor && c.method == "ProcessBuilder") || c.method == "command";
        if builder && !c.args.pos.is_empty() {
            let cmd = builder_command(&c.args.pos);
            let hit = command_hits(&cmd);
            return Some(Some((CMD, if hit { cmd.flat() } else { CLEAN })));
        }
        None
    }

    /// JDBC, JPA, Hibernate, `JdbcTemplate`.
    fn sql_target(&self, c: &Call<'_, 't>) -> Option<Target> {
        let recv = c.recv_text.to_lowercase();
        let template = recv.contains("template");
        // `execute` est aussi celui d'un `Executor`, d'une commande, d'une
        // classe parente : seulement sur un objet d'accès aux données.
        let generic = c.method == "execute" && DB_RECEIVERS.iter().any(|r| recv.contains(r));
        let sql = (SQL_METHODS.contains(&c.method)
            || generic
            || (template && TEMPLATE_METHODS.contains(&c.method)))
            && !c.ctor
            && !matches!(c.recv_text, "" | "this" | "super");
        (sql && !c.args.pos.is_empty()).then(|| Some((SQL, c.args.arg(0))))
    }

    /// Fichiers : constructeurs `java.io`, `Files.*`.
    fn file_target(&self, c: &Call<'_, 't>) -> Option<Target> {
        if c.ctor && FILE_TYPES.contains(&c.method) {
            return Some(Some((PATH, c.args.all())));
        }
        let files = c.recv_text.ends_with("Files");
        // `Files.copy(flux, cible)` : le chemin écrit est le dernier argument.
        let path = match c.method {
            "copy" | "move" => c.args.arg(c.args.pos.len().saturating_sub(1)),
            _ => c.args.arg(0),
        };
        (files && FILES_METHODS.contains(&c.method)).then_some(Some((PATH, path)))
    }

    /// LDAP (`DirContext.search`) et XPath (`xp.evaluate/compile`).
    fn query_target(&self, c: &Call<'_, 't>) -> Option<Target> {
        let recv = c.recv_text.to_lowercase();
        let directory = ["ctx", "context", "ldap", "dir", "idc"]
            .iter()
            .any(|d| recv.contains(d));
        if c.method == "search" && c.args.pos.len() >= 2 && directory {
            return Some(Some((LDAP, c.args.arg(1))));
        }
        let xpath = c.recv_text.to_lowercase().contains("xp");
        (xpath && matches!(c.method, "evaluate" | "compile")).then(|| Some((XPATH, c.args.arg(0))))
    }

    /// Réponse HTTP, session, requêtes sortantes.
    fn web_target(&self, c: &Call<'_, 't>, env: &Env) -> Option<Target> {
        let writer = c.recv_text.contains("getWriter()")
            || c.recv_text.contains("getOutputStream()")
            || c.recv_node.is_some_and(|r| self.has_tag(r, "writer", env));
        if writer && WRITER_METHODS.contains(&c.method) {
            return Some(Some((XSS, c.args.all())));
        }
        if matches!(c.method, "setAttribute" | "putValue") && self.is_session(c, env) {
            return Some(Some((TRUST, join_flow(&c.args.arg(0), &c.args.arg(1)))));
        }
        if let Some(t) = self.outbound_target(c) {
            return Some(t);
        }
        // `response.sendRedirect(url)` (pas une méthode maison à plusieurs
        // paramètres qui porte le même nom).
        if c.method == "sendRedirect" && c.args.pos.len() == 1 {
            return Some(Some((
                crate::builtins::security::flow::value::REDIRECT,
                c.args.arg(0),
            )));
        }
        None
    }

    /// Requêtes sortantes : ouverture d'une connexion, clients HTTP.
    fn outbound_target(&self, c: &Call<'_, 't>) -> Option<Target> {
        // `new URL(x)` / `URI.create(x)` ne font que lire l'adresse : la
        // requête part à l'ouverture de la connexion.
        if matches!(c.method, "openConnection" | "openStream") && c.args.pos.len() <= 1 {
            return Some(Some((SSRF, c.recv.map_or(CLEAN, Val::flat))));
        }
        let client = matches!(
            c.method,
            "getForObject" | "getForEntity" | "postForObject" | "exchange"
        ) || (c.method == "uri" && c.recv.is_some())
            || c.full.ends_with("HttpRequest.newBuilder");
        if client && !c.args.pos.is_empty() {
            return Some(Some((SSRF, c.args.arg(0))));
        }
        None
    }

    fn is_session(&self, c: &Call<'_, 't>, env: &Env) -> bool {
        c.recv_text.contains("getSession(")
            || c.recv_node.is_some_and(|r| self.has_tag(r, "session", env))
    }

    /// Signale les sinks atteints ; `true` si l'appel est un sink dont le
    /// résultat n'est pas l'entrée de l'utilisateur.
    pub(super) fn check_sinks(&mut self, c: &Call<'_, 't>, env: &Env) -> bool {
        let target = self
            .command_target(c, env)
            .or_else(|| self.sql_target(c))
            .or_else(|| self.file_target(c))
            .or_else(|| self.query_target(c))
            .or_else(|| self.web_target(c, env));
        let Some(t) = target else {
            return false;
        };
        if let Some((kind, v)) = t {
            self.sink(kind, &v, c.node);
        }
        // `new File(x)` : l'objet garde le chemin.
        !(c.ctor && c.method == "File")
    }

    /// Passe « aléa faible » : `java.util.Random`, `Math.random()` sont des
    /// sources ; une session ou un cookie qui les reçoit est un constat.
    pub(super) fn weak_call(&mut self, c: &Call<'_, 't>, env: &mut Env) -> Option<Val> {
        // Variable : selon l'objet qu'elle a reçu ; expression (`new Random()`) :
        // selon son texte.
        let generator = match c.recv_node {
            Some(r) if r.kind() == "identifier" => self.has_tag(r, "random", env),
            _ => {
                c.recv_text.contains("Random")
                    && !c.recv_text.to_lowercase().contains("securerandom")
            }
        };
        if generator && c.method == "nextBytes" {
            // `rng.nextBytes(tampon)` remplit le tableau passé.
            if let Some(buf) = c.args.nodes.first().filter(|n| n.kind() == "identifier") {
                env.insert(self.text(*buf).to_string(), Val::source());
            }
            return Some(CLEAN);
        }
        if (generator && WEAK_METHODS.contains(&c.method)) || c.full.ends_with("Math.random") {
            return Some(Val::source());
        }
        let stored = (matches!(c.method, "setAttribute" | "putValue") && self.is_session(c, env))
            || (c.ctor && c.method == "Cookie");
        if stored && c.args.all().hits(WEAKRAND) {
            self.report(WEAKRAND, c.node);
        }
        None
    }
}
