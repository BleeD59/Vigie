//! Expressions PHP : littéraux, chaînes interpolées, opérateurs, tableaux,
//! accès, affectations, fonctions anonymes (analysées sur place).

use std::collections::BTreeMap;

use tree_sitter::Node;

use super::interp::{Env, Interp};
use super::stmt::{element, key_of, with_element};
use crate::builtins::security::flow::value::{
    CLEAN, CMD, Const, Kinds, PATH, REDIRECT, SSRF, Val, join, join_flow,
};

/// Valeur d'une séquence d'échappement courante.
fn unescape(s: &str) -> String {
    match s {
        "\\'" => "'".into(),
        "\\\"" => "\"".into(),
        "\\\\" => "\\".into(),
        "\\$" => "$".into(),
        "\\n" => "\n".into(),
        "\\t" => "\t".into(),
        other => other.into(),
    }
}

/// Flux neutralisés par un début de chaîne fixe : une adresse dont l'hôte
/// est écrit dans le code (`https://api.site/…`) ou un chemin du site (`/…`).
pub(super) fn prefix_kinds(prefix: &str) -> Kinds {
    let p = prefix.trim_start();
    let p = p
        .get(..9)
        .filter(|h| h.eq_ignore_ascii_case("location:"))
        .map_or(p, |_| p[9..].trim_start());
    if let Some((_, rest)) = p.split_once("://") {
        return if rest.contains('/') {
            REDIRECT | SSRF
        } else {
            0
        };
    }
    if p.starts_with('/') && !p.starts_with("//") && !p.starts_with("/\\") {
        return REDIRECT;
    }
    0
}

/// Concaténation : constante si tout est connu ; sinon souillée par les
/// morceaux souillés, assainie par un début fixe.
pub(super) fn concat(parts: &[Val]) -> Val {
    let texts: Option<Vec<String>> = parts.iter().map(key_of).collect();
    if let Some(t) = texts {
        return Val::konst(Const::Str(t.concat()));
    }
    let joined = parts.iter().fold(CLEAN, |acc, v| join_flow(&acc, v));
    let mut prefix = String::new();
    for p in parts {
        match key_of(p) {
            Some(t) => prefix.push_str(&t),
            None => break,
        }
    }
    joined.sanitize(prefix_kinds(&prefix))
}

impl<'t> Interp<'t> {
    pub fn eval(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        self.steps += 1;
        if let Some(v) = self.eval_atom(n, env) {
            return v;
        }
        if let Some(v) = self.eval_sink(n, env) {
            return v;
        }
        match n.kind() {
            "binary_expression" => self.eval_binary(n, env),
            "unary_op_expression" => self.eval_unary(n, env),
            "conditional_expression" => self.eval_ternary(n, env),
            "match_expression" => self.eval_match(n, env),
            "subscript_expression" => self.eval_subscript(n, env),
            "member_access_expression" | "nullsafe_member_access_expression" => {
                self.eval_member(n, env)
            }
            "array_creation_expression" => self.eval_array(n, env),
            "function_call_expression"
            | "member_call_expression"
            | "nullsafe_member_call_expression"
            | "scoped_call_expression"
            | "object_creation_expression" => self.eval_call(n, env),
            "assignment_expression" | "reference_assignment_expression" => {
                self.eval_assignment(n, env)
            }
            "augmented_assignment_expression" => self.eval_augmented(n, env),
            "anonymous_function" | "arrow_function" => self.eval_closure(n, env),
            _ => self.eval_children(n, env),
        }
    }

    /// Constructions du langage qui sont des sinks : `include`, `` `cmd` ``,
    /// `print`.
    fn eval_sink(&mut self, n: Node<'t>, env: &mut Env) -> Option<Val> {
        Some(match n.kind() {
            "include_expression"
            | "include_once_expression"
            | "require_expression"
            | "require_once_expression" => {
                let v = n.named_child(0).map_or(CLEAN, |e| self.eval(e, env));
                self.sink(PATH, &v, n);
                CLEAN
            }
            "shell_command_expression" => {
                let v = self.interpolated(n, env);
                self.sink(CMD, &v, n);
                CLEAN
            }
            "print_intrinsic" => {
                let v = n.named_child(0).map_or(CLEAN, |e| self.eval(e, env));
                self.sink(crate::builtins::security::flow::value::XSS, &v, n);
                Val::konst(Const::Int(1))
            }
            _ => return None,
        })
    }

    /// Nœud sans valeur propre : évalue ses enfants (un appel peut être un
    /// sink) ; renvoie la valeur du dernier.
    fn eval_children(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let mut c = n.walk();
        let kids: Vec<Node> = n
            .named_children(&mut c)
            .filter(|k| k.kind() != "comment")
            .collect();
        let pass = matches!(
            n.kind(),
            "parenthesized_expression"
                | "error_suppression_expression"
                | "clone_expression"
                | "sequence_expression"
        );
        let mut last = CLEAN;
        for k in kids {
            last = self.eval(k, env);
        }
        if pass { last } else { CLEAN }
    }

    /// Noms et littéraux.
    fn eval_atom(&mut self, n: Node<'t>, env: &mut Env) -> Option<Val> {
        Some(match n.kind() {
            "variable_name" => self.variable(n, env),
            "string" | "nowdoc" => Val::konst(Const::Str(self.literal(n))),
            "encapsed_string" | "heredoc" => self.interpolated(n, env),
            "integer" => self
                .text(n)
                .replace('_', "")
                .parse::<i64>()
                .map_or(CLEAN, |i| Val::konst(Const::Int(i))),
            "boolean" => Val::konst(Const::Bool(self.text(n).eq_ignore_ascii_case("true"))),
            "float"
            | "null"
            | "name"
            | "qualified_name"
            | "update_expression"
            | "class_constant_access_expression"
            | "scoped_property_access_expression" => CLEAN,
            "cast_expression" => {
                let ty = n
                    .child_by_field_name("type")
                    .map_or("", |t| self.text(t))
                    .to_ascii_lowercase();
                let v = n
                    .child_by_field_name("value")
                    .map_or(CLEAN, |e| self.eval(e, env));
                if matches!(ty.as_str(), "string" | "array" | "object" | "binary") {
                    v
                } else {
                    CLEAN
                }
            }
            _ => return None,
        })
    }

    /// Variable : environnement, sinon donnée du client (`$_GET`…).
    fn variable(&mut self, n: Node<'t>, env: &Env) -> Val {
        let name = self.text(n);
        match env.get(name) {
            Some(v) => v.clone(),
            None => self.superglobal(name),
        }
    }

    /// Texte d'une chaîne sans interpolation (`'…'`, nowdoc).
    pub(super) fn literal(&self, n: Node) -> String {
        let mut out = String::new();
        let mut stack = vec![n];
        while let Some(x) = stack.pop() {
            match x.kind() {
                "string_content" | "nowdoc_string" => out.insert_str(0, self.text(x)),
                "escape_sequence" => out.insert_str(0, &unescape(self.text(x))),
                _ => {
                    let mut c = x.walk();
                    stack.extend(x.named_children(&mut c));
                }
            }
        }
        out
    }

    /// Chaîne avec variables (`"…$x {$a['k']}"`, heredoc, `` `cmd $x` ``).
    pub(super) fn interpolated(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let mut c = n.walk();
        let mut parts = Vec::new();
        let kids: Vec<Node> = n.named_children(&mut c).collect();
        for k in kids {
            match k.kind() {
                "string_content" => parts.push(Val::konst(Const::Str(self.text(k).to_string()))),
                "escape_sequence" => parts.push(Val::konst(Const::Str(unescape(self.text(k))))),
                "heredoc_body" => parts.push(self.interpolated(k, env)),
                "heredoc_start" | "heredoc_end" => {}
                _ => parts.push(self.eval(k, env)),
            }
        }
        concat(&parts)
    }

    fn eval_binary(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let op = self.op(n);
        if matches!(
            op.as_str(),
            "==" | "==="
                | "!="
                | "!=="
                | "<>"
                | "<"
                | ">"
                | "<="
                | ">="
                | "&&"
                | "||"
                | "and"
                | "or"
        ) {
            let decided = self.cond(n, env);
            return decided.map_or(CLEAN, |b| Val::konst(Const::Bool(b)));
        }
        let (Some(l), Some(r)) = (
            n.child_by_field_name("left"),
            n.child_by_field_name("right"),
        ) else {
            return CLEAN;
        };
        let a = self.eval(l, env);
        let b = self.eval(r, env);
        match op.as_str() {
            "." => concat(&[a, b]),
            // `$_GET['x'] ?? 'défaut'` : l'un ou l'autre.
            "??" => join(&a, &b),
            "+" | "-" | "*" => match (a.int_const(), b.int_const(), a.str_const(), b.str_const()) {
                (Some(x), Some(y), None, None) => match op.as_str() {
                    "+" => x.checked_add(y),
                    "-" => x.checked_sub(y),
                    _ => x.checked_mul(y),
                }
                .map_or(CLEAN, |i| Val::konst(Const::Int(i))),
                // Opérations numériques : le résultat est un nombre.
                _ => CLEAN,
            },
            _ => CLEAN,
        }
    }

    fn eval_unary(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let arg = n.child_by_field_name("argument").or(n.named_child(0));
        match self.op(n).as_str() {
            "!" => self
                .cond(n, env)
                .map_or(CLEAN, |b| Val::konst(Const::Bool(b))),
            "-" => {
                let v = arg.map_or(CLEAN, |a| self.eval(a, env));
                v.int_const().map_or(CLEAN, |i| Val::konst(Const::Int(-i)))
            }
            _ => {
                arg.map(|a| self.eval(a, env));
                CLEAN
            }
        }
    }

    fn eval_ternary(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let Some(c) = n.child_by_field_name("condition") else {
            return CLEAN;
        };
        let alt = n.child_by_field_name("alternative");
        let Some(a) = n.child_by_field_name("body") else {
            // `$a ?: $b`.
            let x = self.eval(c, env);
            let y = alt.map_or(CLEAN, |b| self.eval(b, env));
            return join(&x, &y);
        };
        match self.cond(c, env) {
            Some(true) => self.eval(a, env),
            Some(false) => alt.map_or(CLEAN, |b| self.eval(b, env)),
            None => {
                let mut then = env.clone();
                self.refine(c, true, &mut then);
                let x = self.eval(a, &mut then);
                let mut other = env.clone();
                self.refine(c, false, &mut other);
                let y = alt.map_or(CLEAN, |b| self.eval(b, &mut other));
                join(&x, &y)
            }
        }
    }

    /// `match ($x) { 1, 2 => …, default => … }` : le bras égal à une valeur
    /// constante, sinon tous les bras possibles.
    fn eval_match(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let subject = n
            .child_by_field_name("condition")
            .map_or(CLEAN, |c| self.eval(c, env));
        let known = key_of(&subject);
        let Some(body) = n.child_by_field_name("body") else {
            return CLEAN;
        };
        let mut c = body.walk();
        let arms: Vec<Node> = body.named_children(&mut c).collect();
        let mut all = Vec::new();
        for arm in arms {
            let labels: Vec<Option<String>> =
                match arm.child_by_field_name("conditional_expressions") {
                    Some(list) => {
                        let mut c2 = list.walk();
                        let items: Vec<Node> = list.named_children(&mut c2).collect();
                        items
                            .into_iter()
                            .map(|i| key_of(&self.eval(i, env)))
                            .collect()
                    }
                    None => vec![known.clone()],
                };
            let Some(ret) = arm.child_by_field_name("return_expression") else {
                continue;
            };
            let v = self.eval(ret, env);
            if known.is_some() && labels.contains(&known) {
                return v;
            }
            all.push(v);
        }
        let mut it = all.into_iter();
        let first = it.next().unwrap_or(CLEAN);
        it.fold(first, |acc, v| join(&acc, &v))
    }

    fn eval_subscript(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let Some(base) = n.named_child(0) else {
            return CLEAN;
        };
        let key = n.named_child(1).map(|i| self.eval(i, env));
        let k = key.as_ref().and_then(key_of);
        if self.text(base) == "$_SERVER" && !env.contains_key("$_SERVER") {
            return self.server_entry(k.as_deref());
        }
        // `$_FILES['f']['tmp_name']` : chemin choisi par PHP, taille, code d'erreur.
        if self.text(base).starts_with("$_FILES")
            && matches!(k.as_deref(), Some("tmp_name" | "size" | "error"))
        {
            return CLEAN;
        }
        let b = self.eval(base, env);
        element(&b, k.as_deref())
    }

    /// `$obj->prop` : valeur connue, propriété de la requête, sinon l'objet.
    fn eval_member(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        if let Some(v) = env.get(self.text(n)) {
            return v.clone();
        }
        let Some(obj) = n.child_by_field_name("object") else {
            return CLEAN;
        };
        if self.is_request_object(obj, env) {
            return self.request_property(n);
        }
        if self.text(obj) == "$this" {
            return CLEAN;
        }
        self.eval(obj, env).flat()
    }

    fn eval_array(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let mut c = n.walk();
        let elems: Vec<Node> = n.named_children(&mut c).collect();
        let mut arr = Val::Dict {
            items: BTreeMap::new(),
            rest: Box::new(CLEAN),
        };
        for e in elems
            .into_iter()
            .filter(|e| e.kind() == "array_element_initializer")
        {
            if e.named_child_count() == 2 {
                let k = e.named_child(0).map(|k| self.eval(k, env));
                let v = e.named_child(1).map_or(CLEAN, |v| self.eval(v, env));
                arr = with_element(Some(arr), k.as_ref().and_then(key_of), false, v);
            } else if let Some(v) = e.named_child(0) {
                let spread = v.kind() == "variadic_unpacking";
                let val = self.eval(v, env);
                arr = if spread {
                    with_element(Some(arr), None, false, val.flat())
                } else {
                    with_element(Some(arr), None, true, val)
                };
            }
        }
        arr
    }

    fn eval_assignment(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let v = n
            .child_by_field_name("right")
            .map_or(CLEAN, |r| self.eval(r, env));
        if let Some(l) = n.child_by_field_name("left") {
            self.assign(l, v.clone(), env);
        }
        v
    }

    /// `$x .= y`, `$x ??= y` ; les autres opérateurs donnent un nombre.
    fn eval_augmented(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let (Some(l), Some(r)) = (
            n.child_by_field_name("left"),
            n.child_by_field_name("right"),
        ) else {
            return CLEAN;
        };
        let old = self.eval(l, env);
        let rhs = self.eval(r, env);
        let v = match self.op(n).as_str() {
            ".=" => self.compound(&old, &rhs),
            "??=" => join(&old, &rhs),
            _ => CLEAN,
        };
        self.assign(l, v.clone(), env);
        v
    }

    /// Fonction anonyme : analysée sur place avec les variables capturées
    /// (`use ($x)`) ou, pour `fn() =>`, toute la portée.
    fn eval_closure(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let mut scope = if n.kind() == "arrow_function" {
            env.clone()
        } else {
            Env::new()
        };
        let mut c = n.walk();
        let uses: Vec<Node> = n
            .named_children(&mut c)
            .filter(|k| k.kind() == "anonymous_function_use_clause")
            .collect();
        for u in uses {
            let mut c2 = u.walk();
            let vars: Vec<Node> = u.named_children(&mut c2).collect();
            for v in vars {
                let name = self.text(v).trim_start_matches('&').to_string();
                if let Some(val) = env.get(&name) {
                    scope.insert(name, val.clone());
                }
            }
        }
        for p in self.params(n) {
            scope.remove(&p);
        }
        self.run_function(n, scope);
        CLEAN
    }
}
