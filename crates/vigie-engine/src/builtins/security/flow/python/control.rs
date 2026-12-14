//! Flot de contrôle : `if` (conditions constantes, gardes), `match`,
//! boucles, `try`, `with`.

use tree_sitter::Node;

use super::interp::{Env, Interp};
use super::stmt::merge;
use crate::builtins::security::flow::value::CLEAN;

/// Premier bloc enfant d'une clause (`except …:`, `finally:`).
fn first_block(cl: Node) -> Option<Node> {
    let mut c = cl.walk();
    cl.named_children(&mut c).find(|n| n.kind() == "block")
}

impl<'t> Interp<'t> {
    /// Clauses `(condition, bloc)` d'un `if` dans l'ordre ; `else` sans
    /// condition.
    fn if_clauses(s: Node<'t>) -> Vec<(Option<Node<'t>>, Node<'t>)> {
        let mut clauses = Vec::new();
        if let Some(b) = s.child_by_field_name("consequence") {
            clauses.push((s.child_by_field_name("condition"), b));
        }
        let mut c = s.walk();
        for alt in s.children_by_field_name("alternative", &mut c) {
            let body = alt
                .child_by_field_name("consequence")
                .or_else(|| alt.child_by_field_name("body"));
            if let Some(b) = body {
                clauses.push((alt.child_by_field_name("condition"), b));
            }
        }
        clauses
    }

    pub(super) fn exec_if(&mut self, s: Node<'t>, env: &mut Env) -> bool {
        let mut outs: Vec<Env> = Vec::new();
        let mut fallthrough = true;
        for (cond, body) in Self::if_clauses(s) {
            let decided = cond.map_or(Some(true), |c| self.cond(c, env));
            if decided == Some(false) {
                continue;
            }
            let mut branch = env.clone();
            if let (None, Some(c)) = (decided, cond) {
                self.refine(c, true, &mut branch);
            }
            if self.exec_block(body, &mut branch) {
                outs.push(branch);
            }
            if decided == Some(true) {
                fallthrough = false;
                break;
            }
            // Clauses suivantes : cette condition était fausse.
            if let Some(c) = cond {
                self.refine(c, false, env);
            }
        }
        if fallthrough {
            outs.push(env.clone());
        }
        self.settle(outs, env)
    }

    /// Remplace l'environnement par la fusion des branches vivantes.
    fn settle(&mut self, outs: Vec<Env>, env: &mut Env) -> bool {
        match merge(outs) {
            Some(m) => {
                *env = m;
                true
            }
            None => false,
        }
    }

    pub(super) fn exec_match(&mut self, s: Node<'t>, env: &mut Env) -> bool {
        let subject = s
            .child_by_field_name("subject")
            .map_or(CLEAN, |n| self.eval(n, env));
        let known = subject.str_const().map(str::to_string);
        let Some(body) = s.child_by_field_name("body") else {
            return true;
        };
        let mut outs = Vec::new();
        let mut fallthrough = true;
        let mut c = body.walk();
        let cases: Vec<Node> = body
            .named_children(&mut c)
            .filter(|n| n.kind() == "case_clause")
            .collect();
        for case in cases {
            let decided = self.case_matches(case, known.as_deref());
            if decided == Some(false) {
                continue;
            }
            let mut branch = env.clone();
            let consequence = case.child_by_field_name("consequence");
            if consequence.is_none_or(|b| self.exec_block(b, &mut branch)) {
                outs.push(branch);
            }
            if decided == Some(true) {
                fallthrough = false;
                break;
            }
        }
        if fallthrough {
            outs.push(env.clone());
        }
        self.settle(outs, env)
    }

    /// Le `case` correspond-il au sujet constant ? (`'A'`, `'C' | 'D'`, `_`)
    fn case_matches(&self, case: Node, subject: Option<&str>) -> Option<bool> {
        let mut c = case.walk();
        let pattern = case
            .named_children(&mut c)
            .find(|n| n.kind() == "case_pattern")?;
        let text = self.text(pattern).trim();
        if text == "_" {
            return Some(true);
        }
        let subject = subject?;
        let mut all_literal = true;
        for alt in text.split('|').map(str::trim) {
            let quoted = alt.len() >= 2
                && ((alt.starts_with('\'') && alt.ends_with('\''))
                    || (alt.starts_with('"') && alt.ends_with('"')));
            if !quoted {
                all_literal = false;
                continue;
            }
            if &alt[1..alt.len() - 1] == subject {
                return Some(true);
            }
        }
        all_literal.then_some(false)
    }

    /// Boucle : le corps peut s'exécuter zéro, une ou plusieurs fois.
    pub(super) fn exec_loop(&mut self, s: Node<'t>, env: &mut Env) {
        let Some(body) = s.child_by_field_name("body") else {
            return;
        };
        let mut cur = env.clone();
        let mut outs = vec![env.clone()];
        for _ in 0..2 {
            let mut branch = cur.clone();
            self.exec_block(body, &mut branch);
            outs.push(branch.clone());
            cur = branch;
        }
        if let Some(m) = merge(outs) {
            *env = m;
        }
    }

    pub(super) fn exec_try(&mut self, s: Node<'t>, env: &mut Env) -> bool {
        let entry = env.clone();
        let mut c = s.walk();
        let clauses: Vec<Node> = s.named_children(&mut c).collect();
        let clause_block = |kind: &str| -> Option<Node<'t>> {
            let cl = clauses.iter().find(|cl| cl.kind() == kind)?;
            cl.child_by_field_name("body").or_else(|| first_block(*cl))
        };
        // Corps puis `else` (qui ne s'exécute que si le corps est allé au bout).
        let mut body_env = env.clone();
        let mut body_alive = s
            .child_by_field_name("body")
            .is_none_or(|b| self.exec_block(b, &mut body_env));
        if body_alive && let Some(b) = clause_block("else_clause") {
            body_alive = self.exec_block(b, &mut body_env);
        }
        let mut outs = Vec::new();
        if body_alive {
            outs.push(body_env.clone());
        }
        // Un `except` peut partir de n'importe quel point du corps.
        let handler_entry = merge(vec![entry, body_env]).unwrap_or_default();
        for cl in clauses
            .iter()
            .filter(|cl| matches!(cl.kind(), "except_clause" | "except_group_clause"))
        {
            let mut h = handler_entry.clone();
            if first_block(*cl).is_none_or(|b| self.exec_block(b, &mut h)) {
                outs.push(h);
            }
        }
        let alive = self.settle(outs, env);
        match clause_block("finally_clause") {
            Some(b) => self.exec_block(b, env) && alive,
            None => alive,
        }
    }

    pub(super) fn exec_with(&mut self, s: Node<'t>, env: &mut Env) -> bool {
        let mut c = s.walk();
        let clauses: Vec<Node> = s
            .named_children(&mut c)
            .filter(|p| p.kind() == "with_clause")
            .collect();
        for clause in clauses {
            let mut c2 = clause.walk();
            let items: Vec<Node> = clause.named_children(&mut c2).collect();
            for item in items {
                if let Some(value) = item.child_by_field_name("value") {
                    self.with_item(value, env);
                }
            }
        }
        s.child_by_field_name("body")
            .is_none_or(|b| self.exec_block(b, env))
    }

    /// `with open(p) as f` : évalue l'expression, lie l'alias.
    fn with_item(&mut self, value: Node<'t>, env: &mut Env) {
        if value.kind() != "as_pattern" {
            self.eval(value, env);
            return;
        }
        let v = value.named_child(0).map_or(CLEAN, |e| self.eval(e, env));
        if let Some(alias) = value.child_by_field_name("alias") {
            let target = alias.named_child(0).unwrap_or(alias);
            self.assign(target, v, env);
        }
    }
}
