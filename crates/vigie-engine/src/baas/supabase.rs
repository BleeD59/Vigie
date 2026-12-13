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

/// Découpe un script SQL en instructions.
pub fn statements(sql: &str) -> Vec<Statement> {
    let chars: Vec<char> = sql.chars().collect();
    let mut out = Vec::new();
    let mut current = String::new();
    let mut line = 1;
    let mut start_line = 1;
    let mut i = 0;
    let push = |current: &mut String, start: usize, out: &mut Vec<Statement>| {
        let text = current.trim();
        if !text.is_empty() {
            out.push(Statement {
                text: text.to_owned(),
                line: start,
            });
        }
        current.clear();
    };
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        if current.trim().is_empty() && !c.is_whitespace() {
            start_line = line;
        }
        match c {
            '\n' => {
                line += 1;
                current.push(c);
                i += 1;
            }
            '-' if next == Some('-') => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            '/' if next == Some('*') => {
                i += 2;
                while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                    if chars[i] == '\n' {
                        line += 1;
                        current.push('\n');
                    }
                    i += 1;
                }
                i += 2;
            }
            '\'' | '"' => {
                current.push(c);
                i += 1;
                while i < chars.len() {
                    let d = chars[i];
                    current.push(d);
                    i += 1;
                    if d == '\n' {
                        line += 1;
                    }
                    if d == c {
                        // Guillemet doublé : échappement.
                        if chars.get(i) == Some(&c) {
                            current.push(c);
                            i += 1;
                            continue;
                        }
                        break;
                    }
                }
            }
            '$' => {
                // Bloc dollar-quoted : $tag$ … $tag$.
                let mut j = i + 1;
                while j < chars.len() && (chars[j].is_alphanumeric() || chars[j] == '_') {
                    j += 1;
                }
                if chars.get(j) == Some(&'$') {
                    let tag: String = chars[i..=j].iter().collect();
                    current.push_str(&tag);
                    i = j + 1;
                    let rest: String = chars[i..].iter().collect();
                    match rest.find(&tag) {
                        Some(end) => {
                            let body = &rest[..end];
                            line += body.matches('\n').count();
                            current.push_str(body);
                            current.push_str(&tag);
                            i += body.chars().count() + tag.chars().count();
                        }
                        None => {
                            current.push_str(&rest);
                            i = chars.len();
                        }
                    }
                } else {
                    current.push(c);
                    i += 1;
                }
            }
            ';' => {
                push(&mut current, start_line, &mut out);
                i += 1;
            }
            _ => {
                current.push(c);
                i += 1;
            }
        }
    }
    push(&mut current, start_line, &mut out);
    out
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

/// Analyse un ensemble de migrations (chemin, contenu), dans l'ordre donné.
pub fn analyze(migrations: &[(String, String)]) -> Vec<SqlFinding> {
    let mut tables: BTreeMap<String, TableState> = BTreeMap::new();
    let mut out = Vec::new();
    let mut seen_policies: BTreeSet<(String, String)> = BTreeSet::new();
    for (file, sql) in migrations {
        for stmt in statements(sql) {
            let text = stmt.text.as_str();
            if let Some(c) = CREATE_TABLE.captures(text) {
                let (schema, name) = table_name(&c[1]);
                if schema == "public" {
                    tables.entry(name).or_insert(TableState {
                        file: file.clone(),
                        line: stmt.line,
                        ..Default::default()
                    });
                }
            } else if let Some(c) = ALTER_RLS.captures(text) {
                let (schema, name) = table_name(&c[1]);
                if schema == "public" {
                    let action = c[2].to_ascii_lowercase();
                    let state = tables.entry(name).or_insert(TableState {
                        file: file.clone(),
                        line: stmt.line,
                        ..Default::default()
                    });
                    if action == "enable" {
                        state.rls = true;
                    } else if action == "disable" {
                        state.rls = false;
                    }
                }
            } else if let Some(c) = DROP_TABLE.captures(text) {
                let (_, name) = table_name(&c[1]);
                tables.remove(&name);
            } else if let Some(c) = CREATE_POLICY.captures(text) {
                let policy = c[1].trim_matches('"').to_owned();
                let (schema, table) = table_name(&c[2]);
                if schema != "public" || !seen_policies.insert((table.clone(), policy.clone())) {
                    continue;
                }
                let rest = &c[3];
                if let Some(state) = tables.get_mut(&table) {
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
                    out.push(SqlFinding {
                        rule: "supabase-policy-always-true",
                        critical: write && to_everyone,
                        file: file.clone(),
                        line: stmt.line,
                        message: format!(
                            "Politique RLS « {policy} » sur « {table} » ({}) : condition `true`, ouverte à {who} — \
                             restreignez-la (ex. `auth.uid() = user_id`){}",
                            command.to_ascii_uppercase(),
                            if write { "" } else { " ; acceptable seulement pour des données réellement publiques" }
                        ),
                    });
                } else if !AUTH_FN.is_match(rest) {
                    out.push(SqlFinding {
                        rule: "supabase-policy-without-auth",
                        critical: false,
                        file: file.clone(),
                        line: stmt.line,
                        message: format!(
                            "Politique RLS « {policy} » sur « {table} » sans `auth.uid()` / `auth.jwt()` : \
                             vérifiez qu'elle ne dépend pas de données que l'utilisateur contrôle"
                        ),
                    });
                }
            } else if let Some(c) = SECURITY_DEFINER.captures(text) {
                let (schema, name) = table_name(&c[1]);
                if schema == "public" && !text.to_ascii_lowercase().contains("search_path") {
                    out.push(SqlFinding {
                        rule: "supabase-security-definer-search-path",
                        critical: false,
                        file: file.clone(),
                        line: stmt.line,
                        message: format!(
                            "Fonction `{name}` en SECURITY DEFINER sans `SET search_path` : elle s'exécute avec les \
                             droits de son propriétaire et contourne la RLS ; fixez `search_path \
                                 = ''` et vérifiez les appels"
                        ),
                    });
                }
            } else if let Some(c) = CREATE_VIEW.captures(text) {
                let (schema, name) = table_name(&c[1]);
                if schema == "public" && !text.to_ascii_lowercase().contains("security_invoker") {
                    out.push(SqlFinding {
                        rule: "supabase-view-security-definer",
                        critical: false,
                        file: file.clone(),
                        line: stmt.line,
                        message: format!(
                            "Vue `{name}` sans `security_invoker = true` : elle lit les tables avec les droits de son \
                             créateur et ignore la RLS des utilisateurs ; ajoutez `WITH (security_invoker = true)`"
                        ),
                    });
                }
            }
        }
    }
    for (name, state) in tables {
        if !state.rls {
            out.push(SqlFinding {
                rule: "supabase-table-without-rls",
                critical: true,
                file: state.file,
                line: state.line,
                message: format!(
                    "Table `public.{name}` sans `ENABLE ROW LEVEL SECURITY` : lisible et modifiable par quiconque \
                     possède la clé anon (publique) ; activez la RLS et ajoutez des politiques"
                ),
            });
        }
    }
    out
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
