//! Flot de contrôle Java : `if` (conditions constantes, gardes), `switch`
//! (classique et à flèches), boucles, `try`.

use tree_sitter::Node;

use super::interp::{Env, Interp};
use super::stmt::merge;
use crate::builtins::security::flow::value::CLEAN;

/// Un groupe `case … :` (ou une règle `case … ->`).
struct SwitchGroup<'t> {
    /// `None` : `default` ; `Some(None)` : étiquette non constante.
    labels: Vec<Option<Option<String>>>,
    stmts: Vec<Node<'t>>,
    arrow: bool,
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
        if self.exec(body, &mut env) {
            outs.push(env);
        }
    }

    pub(super) fn exec_if(&mut self, s: Node<'t>, env: &mut Env) -> bool {
        let cond = s.child_by_field_name("condition");
        let decided = cond.and_then(|c| self.cond(c, env));
        let mut outs = Vec::new();
        if decided != Some(false)
            && let Some(body) = s.child_by_field_name("consequence")
        {
            let mut then = env.clone();
            if let (None, Some(c)) = (decided, cond) {
                self.refine(c, true, &mut then);
            }
            self.branch(body, then, &mut outs);
        }
        if decided != Some(true) {
            let mut other = env.clone();
            if let (None, Some(c)) = (decided, cond) {
                self.refine(c, false, &mut other);
            }
            match s.child_by_field_name("alternative") {
                Some(body) => self.branch(body, other, &mut outs),
                None => outs.push(other),
            }
        }
        self.settle(outs, env)
    }

    /// Valeur d'une étiquette `case` quand elle est constante (`None` pour
    /// `default`, `Some(None)` si inconnue).
    fn label_value(&mut self, label: Node<'t>, env: &mut Env) -> Option<Option<String>> {
        if self.text(label).trim() == "default" {
            return None;
        }
        let v = label.named_child(0).map(|e| self.eval(e, env));
        Some(v.and_then(|v| {
            v.str_const()
                .map(str::to_string)
                .or(v.int_const().map(|i| i.to_string()))
        }))
    }

    /// Groupes d'un `switch` : (étiquettes, instructions, à flèche ?).
    fn switch_groups(&mut self, body: Node<'t>, env: &mut Env) -> Vec<SwitchGroup<'t>> {
        let mut c = body.walk();
        let groups: Vec<Node> = body.named_children(&mut c).collect();
        groups
            .into_iter()
            .map(|g| {
                let mut c2 = g.walk();
                let parts: Vec<Node> = g.named_children(&mut c2).collect();
                let labels = parts
                    .iter()
                    .filter(|p| p.kind() == "switch_label")
                    .map(|l| self.label_value(*l, env))
                    .collect();
                let stmts = parts
                    .into_iter()
                    .filter(|p| p.kind() != "switch_label")
                    .collect();
                SwitchGroup {
                    labels,
                    stmts,
                    arrow: g.kind() == "switch_rule",
                }
            })
            .collect()
    }

    /// Exécute à partir du groupe `start` jusqu'au `break` (repli sur les
    /// groupes suivants) ; `None` si l'exécution s'arrête (return, throw).
    fn run_from(&mut self, groups: &[SwitchGroup<'t>], start: usize, mut env: Env) -> Option<Env> {
        for g in &groups[start..] {
            for st in &g.stmts {
                if st.kind() == "break_statement" {
                    return Some(env);
                }
                if !self.exec(*st, &mut env) {
                    return None;
                }
            }
            if g.arrow {
                return Some(env);
            }
        }
        Some(env)
    }

    /// `switch` : sur une valeur constante, seul le cas égal (ou `default`)
    /// s'exécute, avec le repli Java jusqu'au `break` ; sinon tous les points
    /// d'entrée sont possibles.
    pub(super) fn exec_switch(&mut self, s: Node<'t>, env: &mut Env) -> bool {
        let subject = s
            .child_by_field_name("condition")
            .map_or(CLEAN, |v| self.eval(v, env));
        let known = subject
            .str_const()
            .map(str::to_string)
            .or(subject.int_const().map(|i| i.to_string()));
        let Some(body) = s.child_by_field_name("body") else {
            return true;
        };
        let groups = self.switch_groups(body, env);
        let has = |g: &SwitchGroup, k: &str| {
            g.labels
                .iter()
                .any(|l| matches!(l, Some(Some(v)) if v == k))
        };
        let unknown_label = groups
            .iter()
            .any(|g| g.labels.iter().any(|l| matches!(l, Some(None))));
        let default = groups
            .iter()
            .position(|g| g.labels.iter().any(Option::is_none));
        let starts: Vec<usize> = match &known {
            Some(k) if !unknown_label => groups
                .iter()
                .position(|g| has(g, k))
                .or(default)
                .into_iter()
                .collect(),
            _ => (0..groups.len()).collect(),
        };
        let mut outs: Vec<Env> = starts
            .iter()
            .filter_map(|i| self.run_from(&groups, *i, env.clone()))
            .collect();
        let exhaustive =
            known.is_some() && !unknown_label && !starts.is_empty() || default.is_some();
        if !exhaustive {
            outs.push(env.clone());
        }
        self.settle(outs, env)
    }

    /// Boucles : le corps peut s'exécuter zéro, une ou plusieurs fois.
    pub(super) fn exec_loop(&mut self, s: Node<'t>, env: &mut Env) {
        let mut c = s.walk();
        let inits: Vec<Node> = s.children_by_field_name("init", &mut c).collect();
        for init in inits {
            if init.kind() == "local_variable_declaration" {
                self.exec_declaration(init, env);
            } else {
                self.eval(init, env);
            }
        }
        if s.kind() == "enhanced_for_statement" {
            let iter = s
                .child_by_field_name("value")
                .map_or(CLEAN, |r| self.eval(r, env));
            if let Some(name) = s.child_by_field_name("name") {
                self.assign(name, iter.flat(), env);
            }
        } else if let Some(cnd) = s.child_by_field_name("condition")
            && s.kind() == "while_statement"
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
            outs.push(branch.clone());
            cur = branch;
        }
        if let Some(m) = merge(outs) {
            *env = m;
        }
    }

    pub(super) fn exec_try(&mut self, s: Node<'t>, env: &mut Env) -> bool {
        if let Some(res) = s.child_by_field_name("resources") {
            self.exec_resources(res, env);
        }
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
            .and_then(|f| f.named_child(0));
        match finally {
            Some(b) => self.exec(b, env) && alive,
            None => alive,
        }
    }

    /// `try (InputStream in = new FileInputStream(p))`.
    fn exec_resources(&mut self, res: Node<'t>, env: &mut Env) {
        let mut c = res.walk();
        let items: Vec<Node> = res.named_children(&mut c).collect();
        for r in items {
            let v = r
                .child_by_field_name("value")
                .map_or(CLEAN, |e| self.eval(e, env));
            if let Some(name) = r.child_by_field_name("name") {
                self.assign(name, v, env);
            }
        }
    }
}
