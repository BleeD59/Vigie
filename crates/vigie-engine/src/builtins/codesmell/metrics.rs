//! Function-level code metrics: length, parameter count, cyclomatic and
//! cognitive complexity, nesting depth, class size.
//!
//! They all share one principle for avoiding false positives: count *logical*
//! units (not raw text), respect each language's idioms (an options object is
//! one param, Go groups params, `self`/`this` don't count, Rust's `?` is not a
//! branch), and use per-language thresholds since verbosity differs a lot.

use tree_sitter::{Node, Tree};

use crate::category::Category;
use crate::language::Language;
use crate::types::{Issue, Severity};

mod cyclomatic;
pub use cyclomatic::*;

mod cognitive;
pub use cognitive::*;

mod structure;
pub use structure::*;

pub const FN_LENGTH_NAME: &str = "function-too-long";
pub const PARAMS_NAME: &str = "too-many-params";
pub const COMPLEXITY_NAME: &str = "high-complexity";
pub const COGNITIVE_NAME: &str = "high-cognitive-complexity";
pub const NESTING_NAME: &str = "deep-nesting";
pub const GOD_CLASS_NAME: &str = "god-class";

// ---- per-language defaults (used when the config threshold is 0 = "auto") ----

fn default_max_lines(lang: Language) -> usize {
    match lang {
        Language::Python | Language::JavaScript | Language::TypeScript => 50,
        Language::Go | Language::Rust => 60,
        Language::Java => 70, // boilerplate-heavy
        Language::Php => 60,  // type hints + docblocks stretch a method out
        _ => 50,
    }
}

fn default_max_params(lang: Language) -> usize {
    match lang {
        Language::JavaScript | Language::TypeScript => 4, // options-object idiom
        Language::Python | Language::Go | Language::Rust => 5,
        Language::Java => 7, // DI constructors
        Language::Php => 6,  // constructor promotion carries the DI deps
        _ => 5,
    }
}

fn default_max_complexity(lang: Language) -> usize {
    match lang {
        Language::JavaScript | Language::TypeScript | Language::Python => 10,
        Language::Java | Language::Go => 12,
        Language::Rust => 15, // match-heavy style
        Language::Php => 10,
        _ => 10,
    }
}

fn default_max_nesting(_lang: Language) -> usize {
    4
}

/// Cognitive complexity is about how hard code is to *follow*, so the threshold
/// doesn't vary with a language's verbosity. 15 is the usual industry default.
fn default_max_cognitive(_lang: Language) -> usize {
    15
}

fn default_max_methods(lang: Language) -> usize {
    match lang {
        Language::Java => 25, // boilerplate (getters/setters)
        _ => 20,
    }
}

// ---- function discovery ----

fn is_function_kind(lang: Language, kind: &str) -> bool {
    match lang {
        Language::JavaScript | Language::TypeScript => matches!(
            kind,
            "function_declaration"
                | "function_expression"
                | "function"
                | "arrow_function"
                | "method_definition"
                | "generator_function"
                | "generator_function_declaration"
        ),
        Language::Python => kind == "function_definition",
        Language::Java => matches!(
            kind,
            "method_declaration" | "constructor_declaration" | "lambda_expression"
        ),
        Language::Go => matches!(
            kind,
            "function_declaration" | "method_declaration" | "func_literal"
        ),
        Language::Rust => matches!(kind, "function_item" | "closure_expression"),
        Language::Php => matches!(
            kind,
            "function_definition" | "method_declaration" | "anonymous_function" | "arrow_function"
        ),
        Language::Zig => kind == "function_declaration",
        _ => false,
    }
}

fn collect_functions<'a>(node: Node<'a>, lang: Language, out: &mut Vec<Node<'a>>) {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if is_function_kind(lang, child.kind()) {
            out.push(child);
        }
        collect_functions(child, lang, out);
    }
}

fn functions(tree: Option<&Tree>, lang: Language) -> Vec<Node<'_>> {
    let mut out = Vec::new();
    if let Some(tree) = tree {
        collect_functions(tree.root_node(), lang, &mut out);
    }
    out
}

fn issue(name: &str, message: String, node: Node) -> Issue {
    let p = node.start_position();
    Issue {
        rule: name.to_string(),
        category: Category::Quality,
        severity: Severity::Warning,
        message,
        line: p.row + 1,
        column: p.column + 1,
    }
}

// ---- 1. function length (logical lines) ----

pub fn function_length(
    code: &str,
    tree: Option<&Tree>,
    lang: Language,
    override_max: usize,
) -> Vec<Issue> {
    let max = if override_max == 0 {
        default_max_lines(lang)
    } else {
        override_max
    };
    let lines: Vec<&str> = code.lines().collect();

    functions(tree, lang)
        .into_iter()
        .filter_map(|func| {
            let n = logical_lines(func, &lines);
            (n > max).then(|| {
                issue(
                    FN_LENGTH_NAME,
                    format!("Fonction trop longue : {n} lignes (max {max}) — découpe-la en fonctions plus petites"),
                    func,
                )
            })
        })
        .collect()
}

fn logical_lines(func: Node, lines: &[&str]) -> usize {
    let start = func.start_position().row;
    let end = func.end_position().row;
    (start..=end)
        .filter_map(|i| lines.get(i))
        .filter(|line| {
            let t = line.trim_start();
            !t.is_empty()
                && !t.starts_with("//")
                && !t.starts_with('#')
                && !t.starts_with("*")
                && !t.starts_with("/*")
        })
        .count()
}

// ---- 2. parameter count ----

pub fn param_count(
    code: &str,
    tree: Option<&Tree>,
    lang: Language,
    override_max: usize,
) -> Vec<Issue> {
    let max = if override_max == 0 {
        default_max_params(lang)
    } else {
        override_max
    };

    functions(tree, lang)
        .into_iter()
        .filter_map(|func| {
            let n = count_params(func, lang, code);
            (n > max).then(|| {
                issue(
                    PARAMS_NAME,
                    format!("Trop de paramètres : {n} (max {max}) — regroupe les arguments liés dans un objet/struct"),
                    func,
                )
            })
        })
        .collect()
}

fn params_node<'a>(func: Node<'a>) -> Option<Node<'a>> {
    if let Some(p) = func.child_by_field_name("parameters") {
        return Some(p);
    }
    let mut c = func.walk();
    func.children(&mut c).find(|ch| {
        matches!(
            ch.kind(),
            "formal_parameters" | "parameters" | "parameter_list" | "closure_parameters"
        )
    })
}

fn count_params(func: Node, lang: Language, code: &str) -> usize {
    let Some(pnode) = params_node(func) else {
        // unparenthesized arrow: `x => …`
        if func.kind() == "arrow_function" && func.child_by_field_name("parameter").is_some() {
            return 1;
        }
        return 0;
    };

    // Go groups names: `func f(a, b int)` is one parameter_declaration / 2 params.
    if lang == Language::Go {
        let mut total = 0;
        let mut c = pnode.walk();
        for decl in pnode.named_children(&mut c) {
            if decl.kind() == "comment" {
                continue;
            }
            let mut dc = decl.walk();
            let names = decl
                .named_children(&mut dc)
                .filter(|n| n.kind() == "identifier")
                .count();
            total += names.max(1);
        }
        return total;
    }

    let mut c = pnode.walk();
    pnode
        .named_children(&mut c)
        .filter(|ch| {
            let k = ch.kind();
            if k == "comment" || k == "self_parameter" {
                return false;
            }
            let t = ch.utf8_text(code.as_bytes()).unwrap_or("").trim();
            !(t == "self"
                || t == "cls"
                || t == "this"
                || t.starts_with("this:")
                || t.starts_with("self:"))
        })
        .count()
}

// ---- 3. cyclomatic complexity ----

// ---- 3b. cognitive complexity ----
//
// Cyclomatic complexity counts paths; cognitive complexity estimates how hard
// the code is to *read*. Three rules (Campbell / SonarSource):
//   1. each break in the linear flow costs 1 (`if`, loop, `switch`, `catch`, …);
//   2. each of those nested inside another costs 1 *extra per level*, so deep
//      code is punished much harder than long flat code;
//   3. `else` / `else if` cost 1 flat — they add a branch, not a level — and a
//      *sequence* of the same boolean operator costs 1, not one per operator.
// A `switch` costs 1 whatever its number of cases: reading it is one decision.

// ---- 4. nesting depth ----

// ---- 5. god class (too many methods) ----

#[cfg(test)]
mod tests;
