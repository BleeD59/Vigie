//! Conditions C# décidables sans exécuter le programme (constantes).

use tree_sitter::Node;

use super::interp::{Env, Interp};
use crate::builtins::security::flow::value::{Const, Val};

impl<'t> Interp<'t> {
    /// Valeur d'une condition quand elle est décidable, sinon `None`. Évalue
    /// les opérandes dans tous les cas (un appel peut être un sink).
    pub fn cond(&mut self, n: Node<'t>, env: &mut Env) -> Option<bool> {
        match n.kind() {
            "parenthesized_expression" => self.cond(n.named_child(0)?, env),
            "prefix_unary_expression" => {
                let a = n.child_by_field_name("operand").or(n.named_child(0))?;
                let v = self.cond(a, env);
                if self.op(n) == "!" {
                    v.map(|b| !b)
                } else {
                    None
                }
            }
            "binary_expression" => self.cond_binary(n, env),
            "boolean_literal" => Some(self.text(n) == "true"),
            _ => match self.eval(n, env) {
                Val::Clean(Some(Const::Bool(b))) => Some(b),
                _ => None,
            },
        }
    }

    pub(super) fn op(&self, n: Node) -> String {
        n.child_by_field_name("operator")
            .or_else(|| n.child(0).filter(|c| !c.is_named()))
            .map_or("", |o| self.text(o))
            .to_string()
    }

    fn cond_binary(&mut self, n: Node<'t>, env: &mut Env) -> Option<bool> {
        let op = self.op(n);
        let l = n.child_by_field_name("left")?;
        let r = n.child_by_field_name("right")?;
        if matches!(op.as_str(), "&&" | "||") {
            let a = self.cond(l, env);
            let b = self.cond(r, env);
            return logical(&op, a, b);
        }
        let a = self.eval(l, env);
        let b = self.eval(r, env);
        compare(&op, &a, &b)
    }
}

/// `a && b`, `a || b` avec ce qui est connu de chaque côté.
fn logical(op: &str, a: Option<bool>, b: Option<bool>) -> Option<bool> {
    let and = op == "&&";
    match (and, a, b) {
        (true, Some(false), _) | (true, _, Some(false)) => Some(false),
        (true, Some(true), Some(true)) => Some(true),
        (false, Some(true), _) | (false, _, Some(true)) => Some(true),
        (false, Some(false), Some(false)) => Some(false),
        _ => None,
    }
}

/// Comparaison de deux constantes (entiers, ou égalité de chaînes).
pub(super) fn compare(op: &str, a: &Val, b: &Val) -> Option<bool> {
    if let (Some(x), Some(y)) = (a.int_const(), b.int_const())
        && a.str_const().is_none()
        && b.str_const().is_none()
    {
        return Some(match op {
            "<" => x < y,
            ">" => x > y,
            "<=" => x <= y,
            ">=" => x >= y,
            "==" => x == y,
            "!=" => x != y,
            _ => return None,
        });
    }
    let (x, y) = (a.str_const()?, b.str_const()?);
    match op {
        "==" => Some(x == y),
        "!=" => Some(x != y),
        _ => None,
    }
}
