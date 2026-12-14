//! Conditions Java décidables sans exécuter le programme (constantes).

use tree_sitter::Node;

use super::interp::{Env, Interp};
use crate::builtins::security::flow::value::{Const, Val};

impl<'t> Interp<'t> {
    /// Valeur d'une condition quand elle est décidable, sinon `None`. Évalue
    /// les opérandes dans tous les cas (un appel peut être un sink).
    pub fn cond(&mut self, n: Node<'t>, env: &mut Env) -> Option<bool> {
        match n.kind() {
            "parenthesized_expression" => self.cond(n.named_child(0)?, env),
            "unary_expression" => {
                let a = n.child_by_field_name("operand")?;
                let op = n
                    .child_by_field_name("operator")
                    .map_or("", |o| self.text(o));
                let v = self.cond(a, env);
                if op == "!" { v.map(|b| !b) } else { None }
            }
            "binary_expression" => self.cond_binary(n, env),
            _ => match self.eval(n, env) {
                Val::Clean(Some(Const::Bool(b))) => Some(b),
                _ => None,
            },
        }
    }

    fn cond_binary(&mut self, n: Node<'t>, env: &mut Env) -> Option<bool> {
        let op = n
            .child_by_field_name("operator")
            .map_or("", |o| self.text(o));
        let l = n.child_by_field_name("left")?;
        let r = n.child_by_field_name("right")?;
        if matches!(op, "&&" | "||") {
            let a = self.cond(l, env);
            let b = self.cond(r, env);
            return logical(op, a, b);
        }
        let a = self.eval(l, env);
        let b = self.eval(r, env);
        compare(op, &a, &b)
    }
}

/// `a && b`, `a || b` avec ce qui est connu de chaque côté.
fn logical(op: &str, a: Option<bool>, b: Option<bool>) -> Option<bool> {
    match (op, a, b) {
        ("&&", Some(false), _) | ("&&", _, Some(false)) => Some(false),
        ("&&", Some(true), Some(true)) => Some(true),
        ("||", Some(true), _) | ("||", _, Some(true)) => Some(true),
        ("||", Some(false), Some(false)) => Some(false),
        _ => None,
    }
}

/// Comparaison de deux constantes entières.
fn compare(op: &str, a: &Val, b: &Val) -> Option<bool> {
    if a.str_const().is_some() || b.str_const().is_some() {
        return None;
    }
    let (x, y) = (a.int_const()?, b.int_const()?);
    Some(match op {
        "<" => x < y,
        ">" => x > y,
        "<=" => x <= y,
        ">=" => x >= y,
        "==" => x == y,
        "!=" => x != y,
        _ => return None,
    })
}
