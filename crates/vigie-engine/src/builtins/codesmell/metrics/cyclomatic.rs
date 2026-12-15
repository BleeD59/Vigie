//! Complexité cyclomatique : points de décision par fonction.

use super::*;

pub fn complexity(
    code: &str,
    tree: Option<&Tree>,
    lang: Language,
    override_max: usize,
) -> Vec<Issue> {
    let max = if override_max == 0 {
        default_max_complexity(lang)
    } else {
        override_max
    };

    functions(tree, lang)
        .into_iter()
        .filter_map(|func| {
            let n = function_complexity(func, lang, code);
            (n > max).then(|| {
                issue(
                    COMPLEXITY_NAME,
                    format!(
                        "Complexité cyclomatique élevée : {n} (max {max}) — simplifie la \
                        logique ou extrais des fonctions"
                    ),
                    func,
                )
            })
        })
        .collect()
}

pub(super) fn function_complexity(func: Node, lang: Language, code: &str) -> usize {
    let mut count = 1usize; // base path
    count_decisions(func, lang, code, &mut count);
    count
}

pub(super) fn count_decisions(node: Node, lang: Language, code: &str, count: &mut usize) {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        // A nested function carries its own complexity — don't descend into it.
        if is_function_kind(lang, child.kind()) {
            continue;
        }
        if is_decision(lang, child, code) {
            *count += 1;
        }
        count_decisions(child, lang, code, count);
    }
}

/// Nœuds de structure qui ouvrent un chemin, par langage.
fn structural_kinds(lang: Language) -> &'static [&'static str] {
    match lang {
        // `switch_case` : pas `switch_default`.
        Language::JavaScript | Language::TypeScript => &[
            "if_statement",
            "for_statement",
            "for_in_statement",
            "while_statement",
            "do_statement",
            "catch_clause",
            "ternary_expression",
            "switch_case",
        ],
        Language::Python => &[
            "if_statement",
            "elif_clause",
            "for_statement",
            "while_statement",
            "except_clause",
            "conditional_expression",
            "case_clause",
        ],
        Language::Java => &[
            "if_statement",
            "for_statement",
            "enhanced_for_statement",
            "while_statement",
            "do_statement",
            "catch_clause",
            "ternary_expression",
        ],
        Language::Go => &[
            "if_statement",
            "for_statement",
            "expression_case",
            "type_case",
            "communication_case",
        ],
        // `?` (try_expression) volontairement non compté : idiomatique en Rust.
        Language::Rust => &[
            "if_expression",
            "while_expression",
            "for_expression",
            "loop_expression",
            "match_arm",
        ],
        // `elseif` est son propre nœud (`else if` est un if_statement dans un
        // else_clause, déjà compté). `default:` / `default =>` n'ajoutent rien.
        Language::Php => &[
            "if_statement",
            "else_if_clause",
            "for_statement",
            "foreach_statement",
            "while_statement",
            "do_statement",
            "catch_clause",
            "conditional_expression",
            "case_statement",
            "match_conditional_expression",
        ],
        // Zig : `else if` est un if_statement dans un else_clause (déjà compté).
        Language::Zig => &["if_statement", "for_statement", "while_statement"],
        _ => &[],
    }
}

/// Opérateurs logiques qui ajoutent un chemin (court-circuit), par langage.
fn short_circuit_ops(lang: Language) -> &'static [&'static str] {
    match lang {
        // PHP les écrit aussi `and` / `or` (`xor` ne court-circuite pas).
        Language::Php => &["&&", "||", "??", "and", "or"],
        // Zig : `and`, `or`, et `orelse` (valeur de repli d'un optionnel).
        Language::Zig => &["and", "or", "orelse"],
        _ => &["&&", "||", "??"],
    }
}

pub(super) fn is_decision(lang: Language, node: Node, code: &str) -> bool {
    let k = node.kind();
    if structural_kinds(lang).contains(&k) {
        return true;
    }
    let text = || node.utf8_text(code.as_bytes()).unwrap_or("").trim_start();
    match (lang, k) {
        // Zig : chaque cas de `switch` ajoute un chemin, sauf `else =>`.
        (Language::Zig, "switch_case") => !text().starts_with("else"),
        // Java `case X:` est un switch_label ; `default:` exclu.
        (Language::Java, "switch_label") => text().starts_with("case"),
        (Language::Python, _) => k == "boolean_operator",
        (_, "binary_expression") => node
            .child_by_field_name("operator")
            .and_then(|op| op.utf8_text(code.as_bytes()).ok())
            .is_some_and(|op| short_circuit_ops(lang).contains(&op)),
        _ => false,
    }
}
