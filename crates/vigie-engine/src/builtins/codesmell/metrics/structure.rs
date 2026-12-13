//! Structure : profondeur d'imbrication et classes fourre-tout.

use super::*;

pub fn nesting(code: &str, tree: Option<&Tree>, lang: Language, override_max: usize) -> Vec<Issue> {
    let _ = code;
    let max = if override_max == 0 {
        default_max_nesting(lang)
    } else {
        override_max
    };

    functions(tree, lang)
        .into_iter()
        .filter_map(|func| {
            let d = max_depth(func, lang, 0);
            (d > max).then(|| {
                issue(
                    NESTING_NAME,
                    format!(
                        "Imbrication trop profonde : {d} niveaux (max {max}) — utilise des \
                        retours anticipés ou extrais des fonctions"
                    ),
                    func,
                )
            })
        })
        .collect()
}

pub(super) fn is_nesting(lang: Language, kind: &str) -> bool {
    match lang {
        Language::JavaScript | Language::TypeScript => matches!(
            kind,
            "if_statement"
                | "for_statement"
                | "for_in_statement"
                | "while_statement"
                | "do_statement"
                | "switch_statement"
                | "try_statement"
        ),
        Language::Python => matches!(
            kind,
            "if_statement"
                | "for_statement"
                | "while_statement"
                | "with_statement"
                | "try_statement"
        ),
        Language::Java => matches!(
            kind,
            "if_statement"
                | "for_statement"
                | "enhanced_for_statement"
                | "while_statement"
                | "do_statement"
                | "switch_expression"
                | "switch_statement"
                | "try_statement"
        ),
        Language::Go => matches!(
            kind,
            "if_statement"
                | "for_statement"
                | "expression_switch_statement"
                | "type_switch_statement"
                | "select_statement"
        ),
        Language::Rust => matches!(
            kind,
            "if_expression"
                | "for_expression"
                | "while_expression"
                | "loop_expression"
                | "match_expression"
        ),
        // `else_if_clause` is deliberately absent: `elseif` is the same logical
        // level as its `if`, exactly like the `else if` case handled below.
        Language::Php => matches!(
            kind,
            "if_statement"
                | "for_statement"
                | "foreach_statement"
                | "while_statement"
                | "do_statement"
                | "switch_statement"
                | "match_expression"
                | "try_statement"
        ),
        Language::Zig => matches!(
            kind,
            "if_statement" | "for_statement" | "while_statement" | "switch_expression"
        ),
        _ => false,
    }
}

// `else if` is structurally a nested if, but it's the same logical level —
// don't let it inflate the depth.
pub(super) fn is_else_if(node: Node) -> bool {
    if !matches!(node.kind(), "if_statement" | "if_expression") {
        return false;
    }
    let Some(parent) = node.parent() else {
        return false;
    };
    match parent.kind() {
        "else_clause" => true, // JS/TS/Python
        "if_statement" | "if_expression" => parent
            .child_by_field_name("alternative")
            .is_some_and(|a| a.id() == node.id()), // Java/Go/Rust
        _ => false,
    }
}

pub(super) fn max_depth(node: Node, lang: Language, current: usize) -> usize {
    let mut max = current;
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if is_function_kind(lang, child.kind()) {
            continue; // nested function carries its own depth
        }
        let next = if is_nesting(lang, child.kind()) && !is_else_if(child) {
            current + 1
        } else {
            current
        };
        max = max.max(max_depth(child, lang, next));
    }
    max
}

pub fn god_class(
    code: &str,
    tree: Option<&Tree>,
    lang: Language,
    override_max: usize,
) -> Vec<Issue> {
    let _ = code;
    let max = if override_max == 0 {
        default_max_methods(lang)
    } else {
        override_max
    };

    let mut classes = Vec::new();
    if let Some(tree) = tree {
        collect_classes(tree.root_node(), lang, &mut classes);
    }

    classes
        .into_iter()
        .filter_map(|cls| {
            let n = count_methods(cls, lang);
            (n > max).then(|| {
                issue(
                    GOD_CLASS_NAME,
                    format!(
                        "Classe fourre-tout : {n} méthodes (max {max}) — répartis les \
                        responsabilités dans des classes plus petites"
                    ),
                    cls,
                )
            })
        })
        .collect()
}

pub(super) fn is_class_kind(lang: Language, kind: &str) -> bool {
    match lang {
        Language::JavaScript | Language::TypeScript => {
            matches!(kind, "class_declaration" | "class")
        }
        Language::Python => kind == "class_definition",
        Language::Java => kind == "class_declaration",
        Language::Go | Language::Rust => false,
        Language::Php => matches!(kind, "class_declaration" | "trait_declaration"),
        _ => false,
    }
}

pub(super) fn is_method_kind(lang: Language, kind: &str) -> bool {
    match lang {
        Language::JavaScript | Language::TypeScript => kind == "method_definition",
        Language::Python => kind == "function_definition",
        Language::Java => matches!(kind, "method_declaration" | "constructor_declaration"),
        Language::Go | Language::Rust => false,
        Language::Php => kind == "method_declaration",
        _ => false,
    }
}

pub(super) fn collect_classes<'a>(node: Node<'a>, lang: Language, out: &mut Vec<Node<'a>>) {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if is_class_kind(lang, child.kind()) {
            out.push(child);
        }
        collect_classes(child, lang, out);
    }
}

pub(super) fn count_methods(class: Node, lang: Language) -> usize {
    let Some(body) = class.child_by_field_name("body") else {
        return 0;
    };
    let mut cursor = body.walk();
    body.named_children(&mut cursor)
        .filter(|n| is_method_kind(lang, n.kind()))
        .count()
}
