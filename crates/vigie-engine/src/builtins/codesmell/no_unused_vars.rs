use std::collections::HashMap;

use crate::category::Category;
use crate::helpers::ast_query;
use crate::language::Language;
use crate::types::{FnRule, Issue, Severity};
use tree_sitter::Tree;

pub const META: FnRule = FnRule {
    name: "no_unused_vars",
    category: Category::Quality,
    check,
};

fn decl_query(language: Language) -> Option<&'static str> {
    Some(match language {
        Language::JavaScript | Language::TypeScript => {
            "(variable_declarator name: (identifier) @decl)"
        }
        Language::Rust => "(let_declaration pattern: (identifier) @decl)",
        _ => return None,
    })
}

fn ref_query(language: Language) -> &'static str {
    match language {
        Language::JavaScript | Language::TypeScript => {
            "[(identifier) (shorthand_property_identifier)] @i"
        }
        _ => "(identifier) @i",
    }
}

/// Littéraux passés à une macro (`format!`, `println!`, `write!`, `ensure!`…),
/// où Rust 2021 permet de capturer une variable par `{nom}`.
const RUST_MACRO_STRINGS: &str = "(token_tree [(string_literal) (raw_string_literal)] @s)";

/// Variables capturées par un littéral de format Rust : `{nom}`, `{nom:?}`,
/// `{nom:>8}`… Les accolades doublées (`{{`) sont du texte, les positions
/// (`{0}`) et les paramètres nommés restent des arguments explicites.
fn format_captures(literal: &str) -> Vec<&str> {
    let mut names = Vec::new();
    let mut rest = literal;
    while let Some(start) = rest.find('{') {
        rest = &rest[start + 1..];
        if let Some(after) = rest.strip_prefix('{') {
            rest = after;
            continue;
        }
        let end = rest
            .find(|c: char| !(c.is_alphanumeric() || c == '_'))
            .unwrap_or(rest.len());
        let name = &rest[..end];
        let closes = rest[end..].starts_with('}') || rest[end..].starts_with(':');
        let identifier = name.starts_with(|c: char| c.is_alphabetic() || c == '_');
        if closes && identifier {
            names.push(name);
        }
        rest = &rest[end..];
        // Largeur ou précision nommées dans la spécification : `{n:>width$}`.
        if let Some(spec) = rest.strip_prefix(':') {
            let spec = &spec[..spec.find('}').unwrap_or(spec.len())];
            names.extend(dollar_names(spec));
        }
    }
    names
}

/// Identifiants suivis de `$` dans une spécification de format (`>w$.p$`).
fn dollar_names(spec: &str) -> Vec<&str> {
    let mut out = Vec::new();
    for (i, _) in spec.match_indices('$') {
        let start = spec[..i]
            .rfind(|c: char| !(c.is_alphanumeric() || c == '_'))
            .map_or(0, |p| p + 1);
        let name = &spec[start..i];
        if name.starts_with(|c: char| c.is_alphabetic() || c == '_') {
            out.push(name);
        }
    }
    out
}

/// Noms déclarés *et exportés* : jamais « inutilisés », ils font partie de l'API
/// publique du module. En JS/TS, `export const metadata` / `viewport` / `runtime`
/// / `alt` / `contentType` sont consommés par le framework, pas dans le fichier.
fn exported_query(language: Language) -> Option<&'static str> {
    Some(match language {
        Language::JavaScript | Language::TypeScript => {
            "(export_statement (lexical_declaration (variable_declarator name: (identifier) @exp))) \
             (export_statement (variable_declaration (variable_declarator name: (identifier) @exp)))"
        }
        _ => return None,
    })
}

pub fn check(code: &str, tree: Option<&Tree>, language: Language) -> Vec<Issue> {
    let Some(decls) = decl_query(language) else {
        return Vec::new();
    };

    let mut freq: HashMap<String, usize> = HashMap::new();
    ast_query(tree, code, language, ref_query(language), |text, _, _| {
        *freq.entry(text.to_string()).or_default() += 1;
        Vec::new()
    });

    if language == Language::Rust {
        // `format!("{name}")` capture la variable dans la chaîne : l'AST ne
        // voit qu'un littéral, pas d'identifiant.
        ast_query(tree, code, language, RUST_MACRO_STRINGS, |text, _, _| {
            for name in format_captures(text) {
                *freq.entry(name.to_string()).or_default() += 1;
            }
            Vec::new()
        });
    }

    let mut exported: std::collections::HashSet<String> = std::collections::HashSet::new();
    if let Some(q) = exported_query(language) {
        ast_query(tree, code, language, q, |name, _, _| {
            exported.insert(name.to_string());
            Vec::new()
        });
    }

    ast_query(tree, code, language, decls, |name, line, column| {
        if name.starts_with('_')
            || exported.contains(name)
            || freq.get(name).copied().unwrap_or(0) > 1
        {
            return Vec::new();
        }
        vec![Issue {
            rule: META.name.to_string(),
            category: Category::Quality,
            severity: Severity::Warning,
            message: format!("Variable '{name}' inutilisée — supprime-la ou préfixe-la par '_'"),
            line,
            column,
        }]
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tree_sitter::Tree;

    fn count(code: &str, lang: Language) -> usize {
        let mut p = tree_sitter::Parser::new();
        p.set_language(&lang.tree_sitter()).unwrap();
        let t: Tree = p.parse(code, None).unwrap();
        check(code, Some(&t), lang).len()
    }

    #[test]
    fn flags_truly_unused_local() {
        assert_eq!(count("const x = 1;\n", Language::TypeScript), 1);
    }

    #[test]
    fn skips_exported_bindings() {
        // Exports Next.js : consommés par le framework, jamais « inutilisés ».
        assert_eq!(
            count(
                "export const metadata = { title: 'a' };\n",
                Language::TypeScript
            ),
            0
        );
        assert_eq!(
            count("export const runtime = 'edge';\n", Language::TypeScript),
            0
        );
        assert_eq!(
            count(
                "export const viewport = { width: 1 };\n",
                Language::TypeScript
            ),
            0
        );
    }

    #[test]
    fn rust_format_captures_count_as_uses() {
        let used = "fn f(w: u32) -> String {\n    let fps = w * 2;\n    \
                    format!(\"{w} × {fps:>3} i/s\")\n}\n";
        assert_eq!(count(used, Language::Rust), 0);
        let raw = "fn f() {\n    let end = 'm';\n    \
                   let _ = format!(r\"\\x1b[<{end}\");\n}\n";
        assert_eq!(count(raw, Language::Rust), 0);
        // `{{fps}}` est du texte : la variable reste inutilisée.
        let escaped = "fn f() {\n    let fps = 1;\n    println!(\"{{fps}}\");\n}\n";
        assert_eq!(count(escaped, Language::Rust), 1);
        let unused = "fn f() {\n    let fps = 1;\n    println!(\"{}\", 2);\n}\n";
        assert_eq!(count(unused, Language::Rust), 1);
    }

    #[test]
    fn format_captures_ignore_positions_and_escapes() {
        assert_eq!(
            format_captures("\"{a} {b:?} {0} {{c}} {_d:>8} {} {e.f}\""),
            ["a", "b", "_d"]
        );
        // Largeur et précision nommées : `{n:>width$.prec$}`, mais pas `{n:>1$}`.
        assert_eq!(
            format_captures("\"{n:>width$.prec$} {m:>1$}\""),
            ["n", "width", "prec", "m"]
        );
    }

    #[test]
    fn skips_underscore_and_used() {
        assert_eq!(count("const _x = 1;\n", Language::TypeScript), 0);
        assert_eq!(
            count("const x = 1; console.log(x);\n", Language::TypeScript),
            0
        );
    }
}
