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

pub(super) fn is_decision(lang: Language, node: Node, code: &str) -> bool {
    let k = node.kind();

    let structural = match lang {
        Language::JavaScript | Language::TypeScript => matches!(
            k,
            "if_statement"
                | "for_statement"
                | "for_in_statement"
                | "while_statement"
                | "do_statement"
                | "catch_clause"
                | "ternary_expression"
                | "switch_case" // not switch_default
        ),
        Language::Python => matches!(
            k,
            "if_statement"
                | "elif_clause"
                | "for_statement"
                | "while_statement"
                | "except_clause"
                | "conditional_expression"
                | "case_clause"
        ),
        Language::Java => matches!(
            k,
            "if_statement"
                | "for_statement"
                | "enhanced_for_statement"
                | "while_statement"
                | "do_statement"
                | "catch_clause"
                | "ternary_expression"
        ),
        Language::Go => matches!(
            k,
            "if_statement"
                | "for_statement"
                | "expression_case"
                | "type_case"
                | "communication_case"
        ),
        Language::Rust => matches!(
            k,
            "if_expression"
                | "while_expression"
                | "for_expression"
                | "loop_expression"
                | "match_arm" // note: `?` (try_expression) intentionally NOT counted — idiomatic in Rust
        ),
        // `elseif` is its own node (`else if` is an if_statement inside an
        // else_clause, already counted). `default:` / `default =>` add no branch.
        Language::Php => matches!(
            k,
            "if_statement"
                | "else_if_clause"
                | "for_statement"
                | "foreach_statement"
                | "while_statement"
                | "do_statement"
                | "catch_clause"
                | "conditional_expression"
                | "case_statement"
                | "match_conditional_expression"
        ),
        // Zig : `else if` est un if_statement dans un else_clause (déjà compté) ;
        // chaque cas de `switch` ajoute un chemin.
        Language::Zig => matches!(k, "if_statement" | "for_statement" | "while_statement"),
        _ => false,
    };
    if structural {
        return true;
    }

    // Zig : chaque cas de `switch` ajoute un chemin, sauf `else =>`.
    if lang == Language::Zig && k == "switch_case" {
        let t = node.utf8_text(code.as_bytes()).unwrap_or("");
        return !t.trim_start().starts_with("else");
    }

    // Java `case X:` is a switch_label; exclude `default:`.
    if lang == Language::Java && k == "switch_label" {
        let t = node.utf8_text(code.as_bytes()).unwrap_or("");
        return t.trim_start().starts_with("case");
    }

    // Short-circuit boolean operators add a path.
    match lang {
        Language::Python => k == "boolean_operator",
        // PHP also spells them `and` / `or` (`xor` doesn't short-circuit, so it
        // adds no path).
        Language::Php => {
            if k == "binary_expression"
                && let Some(op) = node.child_by_field_name("operator")
            {
                let t = op.utf8_text(code.as_bytes()).unwrap_or("");
                return matches!(t, "&&" | "||" | "??" | "and" | "or");
            }
            false
        }
        // Zig : `and`, `or`, et `orelse` (valeur de repli d'un optionnel).
        Language::Zig => {
            if k == "binary_expression"
                && let Some(op) = node.child_by_field_name("operator")
            {
                let t = op.utf8_text(code.as_bytes()).unwrap_or("");
                return matches!(t, "and" | "or" | "orelse");
            }
            false
        }
        _ => {
            if k == "binary_expression"
                && let Some(op) = node.child_by_field_name("operator")
            {
                let t = op.utf8_text(code.as_bytes()).unwrap_or("");
                return t == "&&" || t == "||" || t == "??";
            }
            false
        }
    }
}
