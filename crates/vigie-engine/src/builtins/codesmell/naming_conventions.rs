//! Per-language naming conventions. Deliberately conservative to avoid false
//! positives: only *unambiguous* violations are flagged. A single lowercase word
//! (`count`) is valid as both camelCase and snake_case, so it's never flagged.

use tree_sitter::Tree;

use crate::category::Category;
use crate::helpers::ast_query;
use crate::language::Language;
use crate::language::Language as L;
use crate::types::{FnRule, Issue, Severity};

pub const META: FnRule = FnRule {
    name: "naming-conventions",
    category: Category::Quality,
    check,
};

fn core(name: &str) -> &str {
    name.trim_matches('_')
}

fn is_dunder(name: &str) -> bool {
    name.starts_with("__") && name.ends_with("__")
}

fn has_internal_underscore(name: &str) -> bool {
    core(name).contains('_')
}

fn has_upper(name: &str) -> bool {
    name.chars().any(|c| c.is_ascii_uppercase())
}

fn starts_lower(name: &str) -> bool {
    core(name)
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_lowercase())
}

fn has_lower(name: &str) -> bool {
    name.chars().any(|c| c.is_ascii_lowercase())
}

/// `what` est un identifiant technique anglais (`"function"`, `"class"`…),
/// commun aux tables de règles par langage ci-dessous — traduit seulement au
/// point d'affichage plutôt que dans chacune de ces ~35 entrées.
fn what_fr(what: &str) -> &str {
    match what {
        "function" => "Fonction",
        "method" => "Méthode",
        "class" => "Classe",
        "interface" => "Interface",
        "enum" => "Énumération",
        "type" => "Type",
        "trait" => "Trait",
        "constant" => "Constante",
        "struct" => "Structure",
        "object" => "Objet",
        "protocol" => "Protocole",
        other => other,
    }
}

fn flag(name: &str, what: &str, want: &str, line: usize, column: usize) -> Issue {
    Issue {
        rule: META.name.to_string(),
        category: Category::Quality,
        severity: Severity::Warning,
        message: format!(
            "{} '{name}' ne suit pas la convention {want}",
            what_fr(what)
        ),
        line,
        column,
    }
}

/// Vrai si, DANS CE FICHIER, au moins deux tiers des noms capturés par `query`
/// utilisent déjà un underscore interne (snake_case) — un choix de style
/// assumé (ex: le cœur du compilateur Svelte, entièrement en snake_case) plutôt
/// que des fautes de frappe éparses. Se battre contre une convention locale
/// cohérente avec une convention "universelle" fixe ne fait que noyer le
/// rapport de bruit, sans rien qu'un humain va réellement corriger.
/// `total >= 4` : il faut un échantillon significatif, pas juste 1-2 noms.
fn snake_case_dominant(
    tree: Option<&Tree>,
    code: &str,
    language: Language,
    query: &'static str,
) -> bool {
    let mut total = 0usize;
    let mut snake = 0usize;
    ast_query(tree, code, language, query, |name, _line, _col| {
        if name != "_" && core(name).len() >= 2 {
            total += 1;
            if has_internal_underscore(name) {
                snake += 1;
            }
        }
        Vec::new()
    });
    total >= 4 && snake * 3 >= total * 2
}

/// Ce qu'une convention interdit, d'après le nom seul.
#[derive(Clone, Copy)]
enum Violation {
    /// snake_case attendu : une majuscule (hors `__dunder__`).
    SnakeFunc,
    /// camelCase attendu : un underscore interne.
    CamelFunc,
    /// PascalCase attendu : une initiale minuscule.
    PascalType,
    /// MixedCaps (Go) : un underscore interne.
    GoMixed,
    /// UPPER_SNAKE_CASE attendu : une minuscule.
    UpperConst,
}
use Violation::{CamelFunc, GoMixed, PascalType, SnakeFunc, UpperConst};

impl Violation {
    fn violated_by(self, name: &str) -> bool {
        match self {
            SnakeFunc => !is_dunder(name) && has_upper(name),
            CamelFunc | GoMixed => has_internal_underscore(name),
            PascalType => starts_lower(name),
            UpperConst => has_lower(name),
        }
    }
}

/// (langage, requête, quoi, convention, violation, convention souple).
/// « Souple » n'est vrai que pour camelCase-vs-snake_case sur des
/// fonctions/méthodes : le seul cas où les deux styles sont des choix
/// légitimes largement répandus selon les projets (contrairement à
/// PascalCase pour un type, quasi universel).
///
/// Notes par langage :
/// - PHP (PSR-1/PSR-12) : les fonctions hors méthode ne sont pas vérifiées
///   (PSR-1 n'impose rien, snake_case omniprésent dans le PHP historique) ;
/// - Ruby : classes et modules sont des `constant` (majuscule imposée par le
///   lexer), inutile de les vérifier ;
/// - C : snake_case des fonctions quasi universel (POSIX, libc, noyau) ; les
///   noms de struct/typedef trop variables pour être vérifiés sans bruit ;
/// - C++ : casse des fonctions trop variable selon les guides (Google, LLVM,
///   Qt) ; seuls les noms de classe/struct en PascalCase sont vérifiés ;
/// - Rust : rustc vérifie déjà `non_snake_case` / `non_camel_case_types` ;
/// - HTML/CSS : pas d'identifiants de fonction ou de classe au sens de la règle.
#[rustfmt::skip]
const RULES: &[(Language, &str, &str, &str, Violation, bool)] = &[
    (L::Python, "(function_definition name: (identifier) @n)", "function", "snake_case", SnakeFunc, false),
    (L::Python, "(class_definition name: (identifier) @n)", "class", "PascalCase", PascalType, false),
    (L::JavaScript, "(function_declaration name: (identifier) @n)", "function", "camelCase", CamelFunc, true),
    (L::JavaScript, "(method_definition name: (property_identifier) @n)", "method", "camelCase", CamelFunc, true),
    (L::JavaScript, "(class_declaration name: (identifier) @n)", "class", "PascalCase", PascalType, false),
    (L::TypeScript, "(function_declaration name: (identifier) @n)", "function", "camelCase", CamelFunc, true),
    (L::TypeScript, "(method_definition name: (property_identifier) @n)", "method", "camelCase", CamelFunc, true),
    (L::TypeScript, "(class_declaration name: (type_identifier) @n)", "class", "PascalCase", PascalType, false),
    (L::Java, "(method_declaration name: (identifier) @n)", "method", "camelCase", CamelFunc, true),
    (L::Java, "(class_declaration name: (identifier) @n)", "class", "PascalCase", PascalType, false),
    (L::Java, "(interface_declaration name: (identifier) @n)", "interface", "PascalCase", PascalType, false),
    (L::Java, "(enum_declaration name: (identifier) @n)", "enum", "PascalCase", PascalType, false),
    (L::Go, "(function_declaration name: (identifier) @n)", "function", "MixedCaps (no underscores)", GoMixed, true),
    (L::Go, "(method_declaration name: (field_identifier) @n)", "method", "MixedCaps (no underscores)", GoMixed, true),
    (L::Go, "(type_spec name: (type_identifier) @n)", "type", "MixedCaps (no underscores)", GoMixed, false),
    (L::Php, "(class_declaration name: (name) @n)", "class", "StudlyCaps", PascalType, false),
    (L::Php, "(interface_declaration name: (name) @n)", "interface", "StudlyCaps", PascalType, false),
    (L::Php, "(trait_declaration name: (name) @n)", "trait", "StudlyCaps", PascalType, false),
    (L::Php, "(enum_declaration name: (name) @n)", "enum", "StudlyCaps", PascalType, false),
    (L::Php, "(method_declaration name: (name) @n)", "method", "camelCase", CamelFunc, true),
    (L::Php, "(const_element (name) @n)", "constant", "UPPER_SNAKE_CASE", UpperConst, false),
    (L::CSharp, "(method_declaration name: (identifier) @n)", "method", "PascalCase", PascalType, false),
    (L::CSharp, "(class_declaration name: (identifier) @n)", "class", "PascalCase", PascalType, false),
    (L::CSharp, "(interface_declaration name: (identifier) @n)", "interface", "PascalCase", PascalType, false),
    (L::CSharp, "(struct_declaration name: (identifier) @n)", "struct", "PascalCase", PascalType, false),
    (L::CSharp, "(enum_declaration name: (identifier) @n)", "enum", "PascalCase", PascalType, false),
    (L::Ruby, "(method name: (identifier) @n)", "method", "snake_case", SnakeFunc, false),
    (L::Ruby, "(singleton_method name: (identifier) @n)", "method", "snake_case", SnakeFunc, false),
    (L::Kotlin, "(function_declaration name: (identifier) @n)", "function", "camelCase", CamelFunc, true),
    (L::Kotlin, "(class_declaration name: (identifier) @n)", "class", "PascalCase", PascalType, false),
    (L::Kotlin, "(object_declaration name: (identifier) @n)", "object", "PascalCase", PascalType, false),
    (L::C, "(function_definition declarator: (function_declarator declarator: (identifier) @n))",
        "function", "snake_case", SnakeFunc, false),
    (L::Cpp, "(class_specifier name: (type_identifier) @n)", "class", "PascalCase", PascalType, false),
    (L::Cpp, "(struct_specifier name: (type_identifier) @n)", "struct", "PascalCase", PascalType, false),
    (L::Swift, "(function_declaration name: (simple_identifier) @n)", "function", "camelCase", CamelFunc, true),
    (L::Swift, "(class_declaration name: (type_identifier) @n)", "type", "PascalCase", PascalType, false),
    (L::Swift, "(protocol_declaration name: (type_identifier) @n)", "protocol", "PascalCase", PascalType, false),
    (L::Lua, "(function_declaration name: (identifier) @n)", "function", "snake_case", SnakeFunc, false),
    (L::Dart, "(function_signature name: (identifier) @n)", "function", "camelCase", CamelFunc, true),
    (L::Dart, "(class_declaration name: (identifier) @n)", "class", "PascalCase", PascalType, false),
];

pub fn check(code: &str, tree: Option<&Tree>, language: Language) -> Vec<Issue> {
    let mut issues = Vec::new();
    let rules = RULES.iter().filter(|rule| rule.0 == language);
    for &(_, query, what, want, violation, flexible) in rules {
        if flexible && snake_case_dominant(tree, code, language, query) {
            continue;
        }
        issues.extend(ast_query(
            tree,
            code,
            language,
            query,
            |name, line, column| {
                if name == "_" || core(name).len() < 2 || !violation.violated_by(name) {
                    return Vec::new();
                }
                vec![flag(name, what, want, line, column)]
            },
        ));
    }

    issues.sort_by_key(|i| (i.line, i.column));
    issues.dedup_by_key(|i| (i.line, i.column));
    issues
}

#[cfg(test)]
mod tests;
