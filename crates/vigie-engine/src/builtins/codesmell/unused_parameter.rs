use std::collections::HashMap;

use tree_sitter::{Node, Tree};

use crate::category::Category;
use crate::language::Language;
use crate::types::{FnRule, Issue, Severity};

pub const META: FnRule = FnRule {
    name: "unused-parameter",
    category: Category::Quality,
    check,
};

fn is_function_kind(language: Language, kind: &str) -> bool {
    match language {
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

fn ident_name<'a>(node: Node<'a>, code: &str) -> Option<(String, Node<'a>)> {
    (node.kind() == "identifier").then(|| {
        (
            node.utf8_text(code.as_bytes()).unwrap_or("").to_string(),
            node,
        )
    })
}

// Extract a simple parameter name from a param node; None for destructuring /
// rest / variadic / anything we can't cleanly attribute.
fn simple_param<'a>(node: Node<'a>, code: &str) -> Option<(String, Node<'a>)> {
    match node.kind() {
        "identifier" => ident_name(node, code),
        // TS typed params, Python default/typed params expose a name/pattern.
        "required_parameter" | "optional_parameter" => node
            .child_by_field_name("pattern")
            .and_then(|p| ident_name(p, code)),
        "default_parameter" | "typed_parameter" | "typed_default_parameter" => node
            .child_by_field_name("name")
            .and_then(|p| ident_name(p, code))
            .or_else(|| {
                let mut c = node.walk();
                node.named_children(&mut c)
                    .find(|n| n.kind() == "identifier")
                    .and_then(|n| ident_name(n, code))
            }),
        "assignment_pattern" => node
            .child_by_field_name("left")
            .and_then(|p| ident_name(p, code)),
        _ => None,
    }
}

fn body_of<'a>(func: Node<'a>) -> Option<Node<'a>> {
    func.child_by_field_name("body")
}

fn count_idents(node: Node, lang: Language, code: &str, map: &mut HashMap<String, usize>) {
    let k = node.kind();
    if k == "identifier"
        || (matches!(lang, Language::JavaScript | Language::TypeScript)
            && k == "shorthand_property_identifier")
    {
        let t = node.utf8_text(code.as_bytes()).unwrap_or("");
        *map.entry(t.to_string()).or_default() += 1;
    }
    let mut c = node.walk();
    for child in node.children(&mut c) {
        count_idents(child, lang, code, map);
    }
}

fn skip_name(name: &str) -> bool {
    name.starts_with('_') || matches!(name, "self" | "cls" | "this")
}

/// (nom et nœud de déclaration, utilisé) de chaque paramètre positionnel.
type Slot<'t> = (Option<(String, Node<'t>)>, bool);

/// Paramètres d'une fonction et leur usage dans le corps.
fn slots<'t>(params: Node<'t>, body: Node<'t>, language: Language, code: &str) -> Vec<Slot<'t>> {
    let mut used_in_body = HashMap::new();
    count_idents(body, language, code, &mut used_in_body);
    let mut c = params.walk();
    params
        .named_children(&mut c)
        .filter(|child| child.kind() != "comment")
        .map(|child| match simple_param(child, code) {
            Some((name, node)) => {
                let used = skip_name(&name) || used_in_body.get(&name).copied().unwrap_or(0) > 0;
                (Some((name, node)), used)
            }
            // Destructuring/rest/variadic: treat as "used" so it doesn't get
            // flagged and so earlier params before it stay eligible.
            None => (None, true),
        })
        .collect()
}

/// Paramètres inutilisés d'une fonction, placés avant le dernier utilisé.
fn unused_params(func: Node, language: Language, code: &str) -> Vec<Issue> {
    let Some(params) = func.child_by_field_name("parameters") else {
        return Vec::new();
    };
    // Pas de corps (signature, méthode abstraite) : usage impossible à juger.
    let Some(body) = body_of(func) else {
        return Vec::new();
    };
    let slots = slots(params, body, language, code);
    // after-used: only flag unused params before the last used one.
    let Some(last_used) = slots.iter().rposition(|(_, used)| *used) else {
        return Vec::new();
    };
    slots[..last_used]
        .iter()
        .filter(|(_, used)| !used)
        .filter_map(|(info, _)| info.as_ref())
        .map(|(name, node)| {
            let p = node.start_position();
            Issue {
                rule: META.name.to_string(),
                category: Category::Quality,
                severity: Severity::Warning,
                message: format!(
                    "Paramètre '{name}' inutilisé — supprime-le ou préfixe-le par '_'"
                ),
                line: p.row + 1,
                column: p.column + 1,
            }
        })
        .collect()
}

pub fn check(code: &str, tree: Option<&Tree>, language: Language) -> Vec<Issue> {
    if !matches!(
        language,
        Language::JavaScript | Language::TypeScript | Language::Python
    ) {
        return Vec::new();
    }
    let Some(tree) = tree else {
        return Vec::new();
    };

    let mut funcs = Vec::new();
    collect_functions(tree.root_node(), language, &mut funcs);

    let mut issues: Vec<Issue> = funcs
        .into_iter()
        .flat_map(|func| unused_params(func, language, code))
        .collect();
    issues.sort_by_key(|i| (i.line, i.column));
    issues.dedup_by_key(|i| (i.line, i.column));
    issues
}
