//! Flot de contrôle PHP : `if`/`elseif` (conditions constantes, gardes),
//! `switch` avec chute, boucles, `try`.

use tree_sitter::Node;

use super::interp::{Env, Interp};
use super::stmt::{element, key_of, merge};
use crate::builtins::security::flow::value::{CLEAN, Val};

/// Un `case` (ou `default`) et ses instructions.
struct Case<'t> {
    /// `None` : `default` ; `Some(None)` : valeur non constante.
    label: Option<Option<String>>,
    stmts: Vec<Node<'t>>,
}

impl<'t> Interp<'t> {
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

    /// Exécute une instruction sur une copie ; garde l'état si elle continue.
    fn branch(&mut self, body: Node<'t>, mut env: Env, outs: &mut Vec<Env>) {
        // Copier l'état coûte : compté dans le budget du fichier.
        self.steps += env.len();
        if self.exec(body, &mut env) {
            outs.push(env);
        }
    }

    /// `if … elseif … else` : chaque condition est essayée dans l'ordre.
    pub(super) fn exec_if(&mut self, s: Node<'t>, env: &mut Env) -> bool {
        let mut c = s.walk();
        let alternatives: Vec<Node> = s.children_by_field_name("alternative", &mut c).collect();
        let mut arms = vec![(
            s.child_by_field_name("condition"),
            s.child_by_field_name("body"),
        )];
        arms.extend(alternatives.into_iter().map(|a| {
            (
                a.child_by_field_name("condition"),
                a.child_by_field_name("body"),
            )
        }));
        let mut outs = Vec::new();
        let mut rest = env.clone();
        for (cond, body) in arms {
            let Some(cond) = cond else {
                // `else` : prend tout ce qui reste.
                if let Some(b) = body {
                    self.branch(b, rest, &mut outs);
                }
                return self.settle(outs, env);
            };
            let decided = self.cond(cond, &mut rest);
            if decided != Some(false)
                && let Some(b) = body
            {
                let mut then = rest.clone();
                if decided.is_none() {
                    self.refine(cond, true, &mut then);
                }
                self.branch(b, then, &mut outs);
            }
            if decided == Some(true) {
                return self.settle(outs, env);
            }
            if decided.is_none() {
                self.refine(cond, false, &mut rest);
            }
        }
        outs.push(rest);
        self.settle(outs, env)
    }

    fn cases(&mut self, body: Node<'t>, env: &mut Env) -> Vec<Case<'t>> {
        let mut c = body.walk();
        let parts: Vec<Node> = body.named_children(&mut c).collect();
        parts
            .into_iter()
            .filter(|p| matches!(p.kind(), "case_statement" | "default_statement"))
            .map(|p| {
                let value = p.child_by_field_name("value");
                let label = match value {
                    Some(v) => {
                        let v = self.eval(v, env);
                        Some(key_of(&v))
                    }
                    None => None,
                };
                let mut c2 = p.walk();
                let stmts = p
                    .named_children(&mut c2)
                    .filter(|n| Some(*n) != value && n.kind() != "comment")
                    .collect();
                Case { label, stmts }
            })
            .collect()
    }

    /// Exécute à partir du cas `start` jusqu'au `break` (chute sur les
    /// suivants) ; `None` si l'exécution s'arrête.
    fn run_from(&mut self, cases: &[Case<'t>], start: usize, mut env: Env) -> Option<Env> {
        self.steps += env.len();
        for case in &cases[start..] {
            for st in &case.stmts {
                if st.kind() == "break_statement" {
                    return Some(env);
                }
                if !self.exec(*st, &mut env) {
                    return None;
                }
            }
        }
        Some(env)
    }

    /// `switch` : sur une valeur constante, seul le cas égal (ou `default`)
    /// s'exécute ; sinon tous les points d'entrée sont possibles.
    pub(super) fn exec_switch(&mut self, s: Node<'t>, env: &mut Env) -> bool {
        let subject = s
            .child_by_field_name("condition")
            .map_or(CLEAN, |v| self.eval(v, env));
        let known = key_of(&subject);
        let Some(body) = s.child_by_field_name("body") else {
            return true;
        };
        let cases = self.cases(body, env);
        let unknown_label = cases.iter().any(|c| matches!(c.label, Some(None)));
        let default = cases.iter().position(|c| c.label.is_none());
        let starts: Vec<usize> = match &known {
            Some(k) if !unknown_label => cases
                .iter()
                .position(|c| matches!(&c.label, Some(Some(v)) if v == k))
                .or(default)
                .into_iter()
                .collect(),
            _ => (0..cases.len()).collect(),
        };
        let mut outs: Vec<Env> = starts
            .iter()
            .filter_map(|i| self.run_from(&cases, *i, env.clone()))
            .collect();
        let exhaustive =
            (known.is_some() && !unknown_label && !starts.is_empty()) || default.is_some();
        if !exhaustive {
            outs.push(env.clone());
        }
        self.settle(outs, env)
    }

    /// Boucles : le corps peut s'exécuter zéro, une ou plusieurs fois.
    pub(super) fn exec_loop(&mut self, s: Node<'t>, env: &mut Env) {
        if let Some(init) = s.child_by_field_name("initialize") {
            self.eval(init, env);
        }
        if s.kind() == "foreach_statement" {
            self.bind_foreach(s, env);
        } else if s.kind() == "while_statement"
            && let Some(cnd) = s.child_by_field_name("condition")
            && self.cond(cnd, env) == Some(false)
        {
            return;
        }
        let Some(body) = s.child_by_field_name("body") else {
            return;
        };
        let mut cur = env.clone();
        let mut outs = vec![env.clone()];
        for _ in 0..2 {
            let mut branch = cur.clone();
            self.exec(body, &mut branch);
            if let Some(update) = s.child_by_field_name("update") {
                self.eval(update, &mut branch);
            }
            outs.push(branch.clone());
            cur = branch;
        }
        if let Some(m) = merge(outs) {
            *env = m;
        }
    }

    /// `foreach ($arr as $k => $v)` : `$v` reçoit un élément quelconque, `$k`
    /// une clé (souillée si le tableau vient du client).
    fn bind_foreach(&mut self, s: Node<'t>, env: &mut Env) {
        let mut c = s.walk();
        let parts: Vec<Node> = s
            .named_children(&mut c)
            .filter(|n| Some(*n) != s.child_by_field_name("body") && n.kind() != "comment")
            .collect();
        let Some(source) = parts.first() else {
            return;
        };
        let arr = self.eval(*source, env);
        let item = element(&arr, None);
        let keys = match &arr {
            Val::Taint(_) => arr.clone(),
            _ => CLEAN,
        };
        match parts.get(1) {
            Some(p) if p.kind() == "pair" => {
                if let Some(k) = p.named_child(0) {
                    self.assign(k, keys, env);
                }
                if let Some(v) = p.named_child(1) {
                    self.assign(v, item, env);
                }
            }
            Some(v) => self.assign(*v, item, env),
            None => {}
        }
    }

    pub(super) fn exec_try(&mut self, s: Node<'t>, env: &mut Env) -> bool {
        let entry = env.clone();
        let mut body_env = env.clone();
        let body_alive = s
            .child_by_field_name("body")
            .is_none_or(|b| self.exec(b, &mut body_env));
        let mut outs = Vec::new();
        if body_alive {
            outs.push(body_env.clone());
        }
        let handler_entry = merge(vec![entry, body_env]).unwrap_or_default();
        let mut c = s.walk();
        let clauses: Vec<Node> = s.named_children(&mut c).collect();
        for cl in clauses.iter().filter(|c| c.kind() == "catch_clause") {
            let mut h = handler_entry.clone();
            if cl
                .child_by_field_name("body")
                .is_none_or(|b| self.exec(b, &mut h))
            {
                outs.push(h);
            }
        }
        let alive = self.settle(outs, env);
        let finally = clauses
            .iter()
            .find(|c| c.kind() == "finally_clause")
            .and_then(|f| f.child_by_field_name("body"));
        match finally {
            Some(b) => self.exec(b, env) && alive,
            None => alive,
        }
    }
}
