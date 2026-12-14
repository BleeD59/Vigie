//! Flot de contrôle C# : `if` (conditions constantes, gardes), `switch`
//! (sections sans chute), boucles, `try`.

use tree_sitter::Node;

use super::interp::{Env, Interp};
use super::stmt::{children, element, key_of, merge};
use crate::builtins::security::flow::value::CLEAN;

/// Un `case` (ou `default`) et ses instructions.
struct Case<'t> {
    /// `None` : `default` ; sinon les valeurs (`None` : non constante).
    labels: Option<Vec<Option<String>>>,
    stmts: Vec<Node<'t>>,
}

impl<'t> Interp<'t> {
    fn settle(&mut self, outs: Vec<Env>, env: &mut Env) -> bool {
        match merge(outs) {
            Some(m) => {
                *env = m;
                true
            }
            None => false,
        }
    }

    fn branch(&mut self, body: Node<'t>, mut env: Env, outs: &mut Vec<Env>) {
        self.steps += env.len();
        if self.exec(body, &mut env) {
            outs.push(env);
        }
    }

    /// `if init; cond { … } else if … else { … }`.
    pub(super) fn exec_if(&mut self, s: Node<'t>, env: &mut Env) -> bool {
        let Some(cond) = s.child_by_field_name("condition") else {
            return true;
        };
        let decided = self.cond(cond, env);
        let mut outs = Vec::new();
        if decided != Some(false)
            && let Some(body) = s.child_by_field_name("consequence")
        {
            let mut then = env.clone();
            if decided.is_none() {
                self.refine(cond, true, &mut then);
            }
            self.branch(body, then, &mut outs);
        }
        if decided != Some(true) {
            let mut other = env.clone();
            if decided.is_none() {
                self.refine(cond, false, &mut other);
            }
            match s.child_by_field_name("alternative") {
                Some(alt) => self.branch(alt, other, &mut outs),
                None => outs.push(other),
            }
        }
        self.settle(outs, env)
    }

    fn cases(&mut self, s: Node<'t>, env: &mut Env) -> Vec<Case<'t>> {
        let mut out = Vec::new();
        let Some(body) = s.child_by_field_name("body") else {
            return out;
        };
        for sec in children(body)
            .into_iter()
            .filter(|c| c.kind() == "switch_section")
        {
            let parts = children(sec);
            let patterns: Vec<Node> = parts
                .iter()
                .copied()
                .filter(|p| p.kind().ends_with("pattern") || p.kind() == "discard")
                .collect();
            let stmts: Vec<Node> = parts
                .into_iter()
                .filter(|p| !patterns.contains(p) && p.kind() != "when_clause")
                .collect();
            let default = self.text(sec).trim_start().starts_with("default");
            let labels = (!default).then(|| {
                patterns
                    .iter()
                    .map(|p| match p.kind() {
                        "constant_pattern" => {
                            p.named_child(0).and_then(|e| key_of(&self.eval(e, env)))
                        }
                        _ => None,
                    })
                    .collect()
            });
            out.push(Case { labels, stmts });
        }
        out
    }

    /// Exécute le cas `start`, puis les suivants tant qu'il se termine par
    /// `fallthrough` ; `None` si l'exécution s'arrête.
    fn run_from(&mut self, cases: &[Case<'t>], start: usize, mut env: Env) -> Option<Env> {
        self.steps += env.len();
        // Une section vide partage les instructions de la suivante.
        for case in &cases[start..] {
            for st in &case.stmts {
                if st.kind() == "break_statement" {
                    return Some(env);
                }
                if !self.exec(*st, &mut env) {
                    return None;
                }
            }
            if !case.stmts.is_empty() {
                break;
            }
        }
        Some(env)
    }

    /// `switch` : sur une valeur constante, seul le cas égal (ou `default`) ;
    /// sinon tous les cas sont possibles.
    pub(super) fn exec_switch(&mut self, s: Node<'t>, env: &mut Env) -> bool {
        let subject = s.child_by_field_name("value").map(|v| self.eval(v, env));
        let known = subject.as_ref().and_then(key_of);
        let cases = self.cases(s, env);
        let unknown = cases.iter().any(|c| {
            c.labels
                .as_ref()
                .is_some_and(|l| l.iter().any(Option::is_none))
        });
        let default = cases.iter().position(|c| c.labels.is_none());
        let starts: Vec<usize> = match &known {
            Some(k) if !unknown => cases
                .iter()
                .position(|c| {
                    c.labels
                        .as_ref()
                        .is_some_and(|l| l.iter().any(|x| x.as_deref() == Some(k)))
                })
                .or(default)
                .into_iter()
                .collect(),
            _ => (0..cases.len()).collect(),
        };
        let mut outs: Vec<Env> = starts
            .iter()
            .filter_map(|i| self.run_from(&cases, *i, env.clone()))
            .collect();
        let exhaustive = (known.is_some() && !unknown && !starts.is_empty()) || default.is_some();
        if !exhaustive {
            outs.push(env.clone());
        }
        self.settle(outs, env)
    }

    /// Boucles : le corps s'exécute zéro, une ou plusieurs fois.
    pub(super) fn exec_loop(&mut self, s: Node<'t>, env: &mut Env) {
        if let Some(init) = s.child_by_field_name("initializer") {
            if init.kind() == "variable_declaration" {
                self.exec_declaration(init, env);
            } else {
                self.eval(init, env);
            }
        }
        if s.kind() == "foreach_statement" {
            let source = s
                .child_by_field_name("right")
                .map_or(CLEAN, |r| self.eval(r, env));
            if let Some(left) = s.child_by_field_name("left") {
                self.assign(left, element(&source, None), env);
            }
        } else if s.kind() == "while_statement"
            && let Some(c) = s.child_by_field_name("condition")
            && self.cond(c, env) == Some(false)
        {
            return;
        }
        let Some(body) = s.child_by_field_name("body") else {
            return;
        };
        let update = s.child_by_field_name("update");
        let mut cur = env.clone();
        let mut outs = vec![env.clone()];
        for _ in 0..2 {
            let mut branch = cur.clone();
            self.steps += branch.len();
            self.exec(body, &mut branch);
            if let Some(u) = update {
                self.eval(u, &mut branch);
            }
            outs.push(branch.clone());
            cur = branch;
        }
        if let Some(m) = merge(outs) {
            *env = m;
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
        let clauses = children(s);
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
            .and_then(|f| f.named_child(0));
        match finally {
            Some(b) => self.exec(b, env) && alive,
            None => alive,
        }
    }
}
