//! Complexité cognitive (SonarSource) : ruptures de flux pondérées par l'imbrication.

use super::*;

pub fn cognitive(
    code: &str,
    tree: Option<&Tree>,
    lang: Language,
    override_max: usize,
) -> Vec<Issue> {
    let max = if override_max == 0 {
        default_max_cognitive(lang)
    } else {
        override_max
    };

    functions(tree, lang)
        .into_iter()
        .filter_map(|func| {
            let n = function_cognitive(func, lang, code);
            (n > max).then(|| {
                issue(
                    COGNITIVE_NAME,
                    format!(
                        "Complexité cognitive élevée : {n} (max {max}) — aplatis \
                        l'imbrication avec des clauses de garde"
                    ),
                    func,
                )
            })
        })
        .collect()
}

pub(super) fn function_cognitive(func: Node, lang: Language, code: &str) -> usize {
    let mut score = 0usize;
    for child in named_children(func) {
        walk_cognitive(child, lang, code, 0, &mut score);
    }
    score
}

pub(super) fn walk_cognitive(
    node: Node,
    lang: Language,
    code: &str,
    nesting: usize,
    score: &mut usize,
) {
    // A nested function is scored on its own, as with cyclomatic complexity.
    if is_function_kind(lang, node.kind()) {
        return;
    }

    let mut child_nesting = nesting;
    if is_cognitive_flow(lang, node.kind()) {
        if is_else_if(node) {
            // Already paid for as the `else` of the enclosing `if`, and it sits
            // at the same logical level — no increment, no extra nesting.
        } else {
            *score += 1 + nesting;
            child_nesting = nesting + 1;
        }
        // Each `else` / `elseif` branch is one flat point.
        *score += alternative_count(node);
    } else if is_logical_sequence_start(node, lang, code) {
        *score += 1;
    }

    for child in named_children(node) {
        walk_cognitive(child, lang, code, child_nesting, score);
    }
}

pub(super) fn named_children(node: Node) -> Vec<Node> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor).collect()
}

/// Structures that break the linear flow *and* nest what they contain.
/// `switch`/`match` count once as a whole — their cases are not extra branches.
pub(super) fn is_cognitive_flow(lang: Language, kind: &str) -> bool {
    match lang {
        Language::JavaScript | Language::TypeScript => matches!(
            kind,
            "if_statement"
                | "for_statement"
                | "for_in_statement"
                | "while_statement"
                | "do_statement"
                | "switch_statement"
                | "catch_clause"
                | "ternary_expression"
        ),
        Language::Python => matches!(
            kind,
            "if_statement"
                | "for_statement"
                | "while_statement"
                | "except_clause"
                | "conditional_expression"
                | "match_statement"
        ),
        Language::Java => matches!(
            kind,
            "if_statement"
                | "for_statement"
                | "enhanced_for_statement"
                | "while_statement"
                | "do_statement"
                | "switch_statement"
                | "switch_expression"
                | "catch_clause"
                | "ternary_expression"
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
                | "while_expression"
                | "for_expression"
                | "loop_expression"
                | "match_expression"
        ),
        Language::Php => matches!(
            kind,
            "if_statement"
                | "for_statement"
                | "foreach_statement"
                | "while_statement"
                | "do_statement"
                | "switch_statement"
                | "match_expression"
                | "catch_clause"
                | "conditional_expression"
        ),
        Language::Zig => matches!(
            kind,
            "if_statement" | "for_statement" | "while_statement" | "switch_expression"
        ),
        _ => false,
    }
}

/// How many `else` / `elseif` / `elif` branches hang off this node. Every
/// grammar here marks them with the `alternative` field, and PHP/Python can
/// carry several (`elseif … elseif … else`).
pub(super) fn alternative_count(node: Node) -> usize {
    let mut cursor = node.walk();
    if !cursor.goto_first_child() {
        return 0;
    }
    let mut n = 0;
    loop {
        if cursor.field_name() == Some("alternative") {
            n += 1;
        }
        if !cursor.goto_next_sibling() {
            break;
        }
    }
    n
}

/// The operator of a short-circuit boolean expression, if this node is one.
pub(super) fn logical_operator<'a>(node: Node, lang: Language, code: &'a str) -> Option<&'a str> {
    let kind = node.kind();
    let is_logical_kind = match lang {
        Language::Python => kind == "boolean_operator",
        _ => kind == "binary_expression",
    };
    if !is_logical_kind {
        return None;
    }
    let op = node.child_by_field_name("operator")?;
    let text = op.utf8_text(code.as_bytes()).ok()?;
    matches!(text, "&&" | "||" | "and" | "or").then_some(text)
}

/// True at the *start* of a sequence of identical boolean operators: `a && b && c`
/// reads as one condition and costs 1, while `a && b || c` costs 2.
pub(super) fn is_logical_sequence_start(node: Node, lang: Language, code: &str) -> bool {
    let Some(op) = logical_operator(node, lang, code) else {
        return false;
    };
    match node.parent() {
        Some(parent) => logical_operator(parent, lang, code) != Some(op),
        None => true,
    }
}
