//! Supabase : analyse des migrations SQL (`supabase/migrations/*.sql` et tout
//! fichier `.sql` du projet) pour la sécurité au niveau des lignes (RLS).
//!
//! Avec la clé `anon` (publique par conception), une table du schéma `public`
//! est lisible et modifiable par n'importe qui via l'API REST tant que la RLS
//! n'est pas activée ou qu'une politique l'ouvre à tous.
//!
//! Analyse textuelle (pas un parseur SQL complet) : instructions découpées en
//! respectant chaînes, identifiants entre guillemets, blocs `$$` et
//! commentaires ; l'état final de chaque table est calculé dans l'ordre des
//! migrations (noms de fichiers triés, comme Supabase les applique).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;

/// Une instruction SQL et sa ligne de départ (1-based).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    pub text: String,
    pub line: usize,
}

/// Découpeur d'instructions : curseur sur le script, instruction en cours.
struct Splitter {
    chars: Vec<char>,
    i: usize,
    line: usize,
    start_line: usize,
    current: String,
    out: Vec<Statement>,
}

impl Splitter {
    fn peek(&self, offset: usize) -> Option<char> {
        self.chars.get(self.i + offset).copied()
    }

    /// Range l'instruction en cours (si elle n'est pas vide).
    fn flush(&mut self) {
        let text = self.current.trim();
        if !text.is_empty() {
            self.out.push(Statement {
                text: text.to_owned(),
                line: self.start_line,
            });
        }
        self.current.clear();
    }

    /// Ajoute un caractère du script à l'instruction en cours.
    fn take(&mut self, c: char) {
        if c == '\n' {
            self.line += 1;
        }
        self.current.push(c);
        self.i += 1;
    }

    /// `-- …` jusqu'à la fin de ligne (non recopié).
    fn skip_line_comment(&mut self) {
        while self.peek(0).is_some_and(|c| c != '\n') {
            self.i += 1;
        }
    }

    /// `/* … */` (non recopié, sauts de ligne conservés pour les numéros).
    fn skip_block_comment(&mut self) {
        self.i += 2;
        while self.i + 1 < self.chars.len()
            && !(self.peek(0) == Some('*') && self.peek(1) == Some('/'))
        {
            if self.peek(0) == Some('\n') {
                self.line += 1;
                self.current.push('\n');
            }
            self.i += 1;
        }
        self.i += 2;
    }

    /// Chaîne ou identifiant entre guillemets ; un guillemet doublé échappe.
    fn quoted(&mut self, quote: char) {
        self.take(quote);
        while let Some(d) = self.peek(0) {
            self.take(d);
            if d == quote {
                if self.peek(0) == Some(quote) {
                    self.take(quote);
                    continue;
                }
                break;
            }
        }
    }

    /// Bloc `$tag$ … $tag$` ; un `$` isolé est recopié tel quel.
    fn dollar_quoted(&mut self) {
        let mut j = self.i + 1;
        while self
            .chars
            .get(j)
            .is_some_and(|c| c.is_alphanumeric() || *c == '_')
        {
            j += 1;
        }
        if self.chars.get(j) != Some(&'$') {
            self.take('$');
            return;
        }
        let tag: String = self.chars[self.i..=j].iter().collect();
        self.current.push_str(&tag);
        self.i = j + 1;
        let rest: String = self.chars[self.i..].iter().collect();
        match rest.find(&tag) {
            Some(end) => {
                let body = &rest[..end];
                self.line += body.matches('\n').count();
                self.current.push_str(body);
                self.current.push_str(&tag);
                self.i += body.chars().count() + tag.chars().count();
            }
            None => {
                self.current.push_str(&rest);
                self.i = self.chars.len();
            }
        }
    }
}

/// Découpe un script SQL en instructions.
pub fn statements(sql: &str) -> Vec<Statement> {
    let mut s = Splitter {
        chars: sql.chars().collect(),
        i: 0,
        line: 1,
        start_line: 1,
        current: String::new(),
        out: Vec::new(),
    };
    while let Some(c) = s.peek(0) {
        if s.current.trim().is_empty() && !c.is_whitespace() {
            s.start_line = s.line;
        }
        match (c, s.peek(1)) {
            ('-', Some('-')) => s.skip_line_comment(),
            ('/', Some('*')) => s.skip_block_comment(),
            ('\'' | '"', _) => s.quoted(c),
            ('$', _) => s.dollar_quoted(),
            (';', _) => {
                s.flush();
                s.i += 1;
            }
            _ => s.take(c),
        }
    }
    s.flush();
    s.out
}

/// Nom de table normalisé (`public.Profiles` / `"profiles"` → `profiles`) et
/// schéma (`public` par défaut).
fn table_name(raw: &str) -> (String, String) {
    let clean = raw.replace('"', "");
    match clean.rsplit_once('.') {
        Some((schema, name)) => (schema.to_ascii_lowercase(), name.to_ascii_lowercase()),
        None => ("public".to_owned(), clean.to_ascii_lowercase()),
    }
}

/// Identifiant SQL, éventuellement qualifié par son schéma (`"Notes"`,
/// `public.profiles`). Macro plutôt que constante : les motifs restent des
/// littéraux (`concat!`), vérifiés à la compilation par `clippy::invalid_regex`.
macro_rules! ident {
    () => {
        r#"((?:"[^"]+"|[A-Za-z_][\w$]*)(?:\s*\.\s*(?:"[^"]+"|[A-Za-z_][\w$]*))?)"#
    };
}

static CREATE_TABLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?is)^create\s+(?:unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?",
        ident!()
    ))
    .unwrap()
});
static ALTER_RLS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?is)^alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?",
        ident!(),
        r"\s+(enable|disable|force|no\s+force)\s+row\s+level\s+security"
    ))
    .unwrap()
});
static DROP_TABLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?is)^drop\s+table\s+(?:if\s+exists\s+)?",
        ident!()
    ))
    .unwrap()
});
static CREATE_POLICY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"(?is)^create\s+policy\s+("[^"]+"|\w+)\s+on\s+"#,
        ident!(),
        r"(.*)$"
    ))
    .unwrap()
});
static POLICY_FOR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)\bfor\s+(all|select|insert|update|delete)\b").unwrap());
static POLICY_TO: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)\bto\s+((?:\w+)(?:\s*,\s*\w+)*)").unwrap());
static USING_TRUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)\b(using|with\s+check)\s*\(\s*\(?\s*true\s*\)?\s*\)").unwrap()
});
static AUTH_FN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?is)\bauth\s*\.\s*(uid|jwt|role|email)\s*\(|current_user|session_user|request\.jwt",
    )
    .unwrap()
});
static SECURITY_DEFINER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?is)^create\s+(?:or\s+replace\s+)?function\s+",
        ident!(),
        r".*\bsecurity\s+definer\b"
    ))
    .unwrap()
});
static CREATE_VIEW: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?is)^create\s+(?:or\s+replace\s+)?(?:materialized\s+)?view\s+",
        r"(?:if\s+not\s+exists\s+)?",
        ident!()
    ))
    .unwrap()
});

/// Constat sur une migration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlFinding {
    pub rule: &'static str,
    pub critical: bool,
    pub file: String,
    pub line: usize,
    pub message: String,
}

impl SqlFinding {
    /// Constat sans emplacement (fixé ensuite par [`SqlFinding::located`]).
    fn new(rule: &'static str, critical: bool, message: String) -> Self {
        Self {
            rule,
            critical,
            file: String::new(),
            line: 0,
            message,
        }
    }

    fn located(mut self, file: &str, line: usize) -> Self {
        file.clone_into(&mut self.file);
        self.line = line;
        self
    }
}

#[derive(Default)]
struct TableState {
    file: String,
    line: usize,
    rls: bool,
    policies: usize,
}

/// Tables du schéma `public` qui existent à la fin des migrations.
pub fn public_tables(migrations: &[(String, String)]) -> Vec<String> {
    let mut tables = BTreeSet::new();
    for (_, sql) in migrations {
        for stmt in statements(sql) {
            if let Some(c) = CREATE_TABLE.captures(&stmt.text) {
                let (schema, name) = table_name(&c[1]);
                if schema == "public" {
                    tables.insert(name);
                }
            } else if let Some(c) = DROP_TABLE.captures(&stmt.text) {
                tables.remove(&table_name(&c[1]).1);
            }
        }
    }
    tables.into_iter().collect()
}

/// État de l'analyse au fil des migrations.
#[derive(Default)]
struct Analysis {
    tables: BTreeMap<String, TableState>,
    seen_policies: BTreeSet<(String, String)>,
    out: Vec<SqlFinding>,
}

impl Analysis {
    fn table(&mut self, name: String, file: &str, line: usize) -> &mut TableState {
        self.tables.entry(name).or_insert(TableState {
            file: file.to_owned(),
            line,
            ..Default::default()
        })
    }

    fn statement(&mut self, file: &str, stmt: &Statement) {
        let text = stmt.text.as_str();
        let finding = if let Some(c) = CREATE_TABLE.captures(text) {
            let (schema, name) = table_name(&c[1]);
            if schema == "public" {
                self.table(name, file, stmt.line);
            }
            None
        } else if let Some(c) = ALTER_RLS.captures(text) {
            let (schema, name) = table_name(&c[1]);
            if schema == "public" {
                let action = c[2].to_ascii_lowercase();
                let state = self.table(name, file, stmt.line);
                match action.as_str() {
                    "enable" => state.rls = true,
                    "disable" => state.rls = false,
                    _ => {}
                }
            }
            None
        } else if let Some(c) = DROP_TABLE.captures(text) {
            self.tables.remove(&table_name(&c[1]).1);
            None
        } else if let Some(c) = CREATE_POLICY.captures(text) {
            self.policy(&c[1], &c[2], &c[3])
        } else if let Some(c) = SECURITY_DEFINER.captures(text) {
            security_definer_finding(&c[1], text)
        } else if let Some(c) = CREATE_VIEW.captures(text) {
            view_finding(&c[1], text)
        } else {
            None
        };
        if let Some(finding) = finding {
            self.out.push(finding.located(file, stmt.line));
        }
    }

    /// `CREATE POLICY` : compte la politique et juge sa condition.
    fn policy(&mut self, policy: &str, table: &str, rest: &str) -> Option<SqlFinding> {
        let policy = policy.trim_matches('"').to_owned();
        let (schema, table) = table_name(table);
        if schema != "public" || !self.seen_policies.insert((table.clone(), policy.clone())) {
            return None;
        }
        if let Some(state) = self.tables.get_mut(&table) {
            state.policies += 1;
        }
        let command = POLICY_FOR
            .captures(rest)
            .map_or("all".to_owned(), |m| m[1].to_ascii_lowercase());
        let roles = POLICY_TO
            .captures(rest)
            .map_or("public".to_owned(), |m| m[1].to_ascii_lowercase());
        let to_everyone = roles.contains("public") || roles.contains("anon");
        if USING_TRUE.is_match(rest) {
            let write = command != "select";
            let who = if to_everyone {
                "tout le monde (clé anon comprise)"
            } else {
                "tout utilisateur connecté"
            };
            let note = if write {
                ""
            } else {
                " ; acceptable seulement pour des données réellement publiques"
            };
            return Some(SqlFinding::new(
                "supabase-policy-always-true",
                write && to_everyone,
                format!(
                    "Politique RLS « {policy} » sur « {table} » ({}) : condition `true`, ouverte \
                     à {who} — restreignez-la (ex. `auth.uid() = user_id`){note}",
                    command.to_ascii_uppercase(),
                ),
            ));
        }
        (!AUTH_FN.is_match(rest)).then(|| {
            SqlFinding::new(
                "supabase-policy-without-auth",
                false,
                format!(
                    "Politique RLS « {policy} » sur « {table} » sans `auth.uid()` / `auth.jwt()` : \
                     vérifiez qu'elle ne dépend pas de données que l'utilisateur contrôle"
                ),
            )
        })
    }

    /// Tables publiques restées sans RLS à la fin des migrations.
    fn finish(mut self) -> Vec<SqlFinding> {
        for (name, state) in self.tables {
            if !state.rls {
                self.out.push(SqlFinding {
                    rule: "supabase-table-without-rls",
                    critical: true,
                    file: state.file,
                    line: state.line,
                    message: format!(
                        "Table `public.{name}` sans `ENABLE ROW LEVEL SECURITY` : lisible et \
                         modifiable par quiconque possède la clé anon (publique) ; activez la RLS \
                         et ajoutez des politiques"
                    ),
                });
            }
        }
        self.out
    }
}

/// Fonction `SECURITY DEFINER` du schéma public sans `search_path` fixé.
fn security_definer_finding(raw_name: &str, text: &str) -> Option<SqlFinding> {
    let (schema, name) = table_name(raw_name);
    (schema == "public" && !text.to_ascii_lowercase().contains("search_path")).then(|| {
        SqlFinding::new(
            "supabase-security-definer-search-path",
            false,
            format!(
                "Fonction `{name}` en SECURITY DEFINER sans `SET search_path` : elle s'exécute \
                 avec les droits de son propriétaire et contourne la RLS ; fixez \
                 `search_path = ''` et vérifiez les appels"
            ),
        )
    })
}

/// Vue du schéma public sans `security_invoker`.
fn view_finding(raw_name: &str, text: &str) -> Option<SqlFinding> {
    let (schema, name) = table_name(raw_name);
    (schema == "public" && !text.to_ascii_lowercase().contains("security_invoker")).then(|| {
        SqlFinding::new(
            "supabase-view-security-definer",
            false,
            format!(
                "Vue `{name}` sans `security_invoker = true` : elle lit les tables avec les droits \
                 de son créateur et ignore la RLS des utilisateurs ; ajoutez \
                 `WITH (security_invoker = true)`"
            ),
        )
    })
}

/// Analyse un ensemble de migrations (chemin, contenu), dans l'ordre donné.
pub fn analyze(migrations: &[(String, String)]) -> Vec<SqlFinding> {
    let mut analysis = Analysis::default();
    for (file, sql) in migrations {
        for stmt in statements(sql) {
            analysis.statement(file, &stmt);
        }
    }
    analysis.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statements_respect_strings_comments_and_dollar_quotes() {
        let sql = "-- commentaire ; ignoré\ncreate table a (x text default ';');\n/* bloc\n; \
            */\ncreate function f() returns void as $$ begin perform 1; end $$ language \
            plpgsql;\nselect 1";
        let stmts = statements(sql);
        assert_eq!(stmts.len(), 3, "{stmts:#?}");
        assert_eq!(stmts[0].line, 2);
        assert!(stmts[1].text.contains("perform 1;"));
        assert_eq!(stmts[1].line, 5);
    }

    fn rules(findings: &[SqlFinding]) -> Vec<&'static str> {
        findings.iter().map(|f| f.rule).collect()
    }

    #[test]
    fn rls_state_is_tracked_across_migrations() {
        let migrations =
            vec![
            (
                "001.sql".to_owned(),
                "create table public.profiles (id uuid primary key);\ncreate table if not exists \
                    \"Notes\" (id int);\ncreate table private.secrets (id int);".to_owned(),
            ),
            (
                "002.sql".to_owned(),
                "alter table public.profiles enable row level security;\ncreate policy \
                    \"own\" on profiles for select using (auth.uid() = id);".to_owned(),
            ),
        ];
        let findings = analyze(&migrations);
        assert_eq!(
            rules(&findings),
            ["supabase-table-without-rls"],
            "{findings:#?}"
        );
        assert!(findings[0].message.contains("public.notes"));
        assert_eq!(findings[0].file, "001.sql");
        assert_eq!(findings[0].line, 2);
    }

    #[test]
    fn open_policies_and_definer_functions() {
        let sql = "create table posts (id int);\nalter table posts enable row level security;\n\
                   create policy \"read all\" on posts for select using (true);\n\
                   create policy \"anyone writes\" on public.posts for insert to anon with check (true);\n\
                   create policy \"by flag\" on posts for update using (is_public);\n\
                   create function public.admin_delete() returns void language sql security \
                       definer as $$ delete from posts $$;\n\
                   create view public.all_posts as select * from posts;";
        let findings = analyze(&[("m.sql".to_owned(), sql.to_owned())]);
        let r = rules(&findings);
        assert_eq!(
            r.iter()
                .filter(|r| **r == "supabase-policy-always-true")
                .count(),
            2,
            "{findings:#?}"
        );
        let write = findings
            .iter()
            .find(|f| f.message.contains("anyone writes"))
            .unwrap();
        assert!(write.critical);
        let read = findings
            .iter()
            .find(|f| f.message.contains("read all"))
            .unwrap();
        assert!(!read.critical);
        assert!(r.contains(&"supabase-policy-without-auth"));
        assert!(r.contains(&"supabase-security-definer-search-path"));
        assert!(r.contains(&"supabase-view-security-definer"));
        assert!(!r.contains(&"supabase-table-without-rls"));
    }

    #[test]
    fn disabling_rls_later_is_caught() {
        let sql = "create table t (id int); alter table t enable row level security; alter table \
            only public.t disable row level security;";
        assert_eq!(
            rules(&analyze(&[("m.sql".to_owned(), sql.to_owned())])),
            ["supabase-table-without-rls"]
        );
    }
}
