//! Validateurs du projet : fonctions qui renvoient une erreur (`false`,
//! `new WP_Error(…)`, exception, `die()`) tant que leur paramètre n'est pas
//! sûr, et une valeur ordinaire sinon. On les reconnaît en les exécutant
//! avec un paramètre souillé : à chaque sortie « réussie », le paramètre
//! doit avoir été nettoyé par une garde.
//!
//! Exemple : `validate_plugin($p)` de WordPress (`validate_file`, liste des
//! extensions installées). L'appelant écrit ensuite
//! `if (is_wp_error(validate_plugin($p))) return;`.

use tree_sitter::Node;

use super::interp::{Env, Interp};
use crate::builtins::security::flow::value::{CLEAN, Const, Kinds, Val};

/// Sortie d'une fonction sondée : (échec, flux neutralisés pour le paramètre).
pub(super) type Exit = (bool, Kinds);

/// Valeur renvoyée qui signale un échec.
pub(super) fn is_failure(e: Option<Node>, src: &[u8]) -> bool {
    let Some(e) = e else {
        return false;
    };
    let text = e.utf8_text(src).unwrap_or("");
    match e.kind() {
        "boolean" => text.eq_ignore_ascii_case("false"),
        "object_creation_expression" => text.contains("Error") || text.contains("Exception"),
        "unary_op_expression" => {
            text.trim_start_matches('-')
                .chars()
                .all(|c| c.is_ascii_digit())
                && text.starts_with('-')
        }
        _ => false,
    }
}

impl<'t> Interp<'t> {
    /// Retient une sortie de la fonction sondée (cadre de premier niveau).
    pub(super) fn record_exit(&mut self, failure: bool, env: &Env) {
        if self.stack.len() != 1 {
            return;
        }
        if let Some((param, exits)) = self.exits.as_mut() {
            let kinds = match env.get(param.as_str()).map(Val::flat) {
                Some(Val::Taint(m)) => m,
                _ => Kinds::MAX,
            };
            exits.push((failure, kinds));
        }
    }

    /// Flux que `f` neutralise pour chaque paramètre quand elle réussit, et
    /// si ses échecs sont tous `false` (validateur booléen).
    pub(super) fn validators(&mut self, f: Node<'t>, params: &[String]) -> (Vec<Kinds>, bool) {
        let body = f.child_by_field_name("body").map_or("", |b| self.text(b));
        let fails = [
            "return false",
            "Error(",
            "throw ",
            "die(",
            "exit",
            "wp_die(",
        ]
        .iter()
        .any(|k| body.contains(k));
        if !fails || params.is_empty() || params.len() > 4 {
            return (Vec::new(), false);
        }
        let mut out = vec![0; params.len()];
        for (i, p) in params.iter().enumerate() {
            let mut env = Env::new();
            for (j, q) in params.iter().enumerate() {
                env.insert(q.clone(), if i == j { Val::source() } else { CLEAN });
            }
            self.exits = Some((p.clone(), Vec::new()));
            self.run_function(f, env);
            let exits = self.exits.take().map(|(_, e)| e).unwrap_or_default();
            let fails_somewhere = exits.iter().any(|(fail, _)| *fail);
            let mut successes = exits.iter().filter(|(fail, _)| !fail).peekable();
            if fails_somewhere && successes.peek().is_some() {
                out[i] = successes.fold(Kinds::MAX, |acc, (_, k)| acc & k);
            }
        }
        let any = out.iter().any(|k| *k != 0);
        let boolean = any && self.failures_are_false(f);
        if any {
            (out, boolean)
        } else {
            (Vec::new(), false)
        }
    }

    /// Sonde les fonctions nommées du fichier (dans l'ordre : un validateur
    /// peut s'appuyer sur un autre défini plus haut).
    pub(super) fn find_local_validators(&mut self, all: &[Node<'t>]) {
        // Les sondes souillent des paramètres : leurs constats ne comptent pas.
        let before = self.found.len();
        for f in all {
            let Some(name) = super::interp::function_name(*f, self.src) else {
                continue;
            };
            let params = self.params(*f);
            let found = self.validators(*f, &params);
            if !found.0.is_empty() {
                self.local_validators.insert(name, found);
            }
        }
        self.found.truncate(before);
    }

    /// Tous les `return` d'échec de `f` renvoient-ils `false` ?
    fn failures_are_false(&self, f: Node<'t>) -> bool {
        let mut stack = vec![f];
        while let Some(n) = stack.pop() {
            if n.kind() == "return_statement" {
                let e = n.named_child(0);
                if is_failure(e, self.src) && e.is_none_or(|e| e.kind() != "boolean") {
                    return false;
                }
            }
            let mut c = n.walk();
            stack.extend(n.named_children(&mut c).filter(|k| {
                !super::interp::FUNCTION_KINDS.contains(&k.kind()) || k.id() == f.id()
            }));
        }
        true
    }

    /// Validation d'une fonction du projet (résumés) : flux par paramètre et
    /// validateur booléen.
    pub(super) fn validation(&self, name: &str) -> Option<(Vec<Kinds>, bool)> {
        let name = name.to_ascii_lowercase();
        if let Some(v) = self.local_validators.get(&name) {
            return Some(v.clone());
        }
        let ext = self.ext.as_ref()?;
        let s = ext.sums.lookup("php", &name, &name, &ext.module)?;
        (!s.validates.is_empty()).then(|| (s.validates.clone(), s.boolean))
    }

    /// `$ok = validate_x($p)` : retient que `$ok` dit si `$p` est valide.
    pub(super) fn note_validation(&self, target: Node<'t>, call: Node<'t>, env: &mut Env) {
        if call.kind() != "function_call_expression" || target.kind() != "variable_name" {
            return;
        }
        let Some((name, args)) = self.call_parts(call) else {
            return;
        };
        let Some((kinds, boolean)) = self.validation(name) else {
            return;
        };
        for (a, k) in args
            .iter()
            .zip(kinds)
            .filter(|(a, k)| *k != 0 && a.kind() == "variable_name")
        {
            let key = format!(
                "@checked{}:{}",
                if boolean { "b" } else { "" },
                self.text(target)
            );
            env.insert(
                key,
                Val::konst(Const::Str(format!("{}\u{1}{k}", self.text(*a)))),
            );
        }
    }

    /// Nom et arguments d'un appel de fonction.
    pub(super) fn call_parts(&self, call: Node<'t>) -> Option<(&'t str, Vec<Node<'t>>)> {
        let name = self.text(call.child_by_field_name("function")?);
        let list = call.child_by_field_name("arguments")?;
        let mut c = list.walk();
        let args = list
            .named_children(&mut c)
            .filter(|a| a.kind() == "argument")
            .filter_map(|a| a.named_child(a.named_child_count().saturating_sub(1) as u32))
            .collect();
        Some((name, args))
    }

    /// Variables validées par un appel de validateur dans une condition :
    /// `validate_x($p)` vrai (validateur booléen) ou `is_wp_error(validate_x($p))`
    /// faux ; idem avec la variable qui a reçu son résultat.
    pub(super) fn validated_by(
        &self,
        cond: Node<'t>,
        truth: bool,
        env: &Env,
    ) -> Vec<(String, Kinds)> {
        let Some((name, args)) = self.call_parts(cond) else {
            return self.validated_var(cond, truth, false, env);
        };
        if name.eq_ignore_ascii_case("is_wp_error") {
            return match (truth, args.first()) {
                (false, Some(inner)) if inner.kind() == "function_call_expression" => {
                    self.validated_args(*inner, false)
                }
                (false, Some(inner)) => self.validated_var(*inner, true, true, env),
                _ => Vec::new(),
            };
        }
        if truth {
            self.validated_args(cond, true)
        } else {
            Vec::new()
        }
    }

    fn validated_args(&self, call: Node<'t>, need_boolean: bool) -> Vec<(String, Kinds)> {
        let Some((name, args)) = self.call_parts(call) else {
            return Vec::new();
        };
        let Some((kinds, boolean)) = self.validation(name) else {
            return Vec::new();
        };
        if need_boolean && !boolean {
            return Vec::new();
        }
        args.iter()
            .zip(kinds)
            .filter(|(a, k)| *k != 0 && a.kind() == "variable_name")
            .map(|(a, k)| (self.text(*a).to_string(), k))
            .collect()
    }

    /// `$ok` (vrai) après `$ok = validate_x($p)` ; `error` : la condition est
    /// « pas une erreur ».
    fn validated_var(
        &self,
        n: Node<'t>,
        truth: bool,
        error: bool,
        env: &Env,
    ) -> Vec<(String, Kinds)> {
        if n.kind() != "variable_name" || !truth {
            return Vec::new();
        }
        let name = self.text(n);
        let mut keys = vec![format!("@checkedb:{name}")];
        if error {
            keys.push(format!("@checked:{name}"));
        }
        keys.iter()
            .filter_map(|k| env.get(k).and_then(|v| v.str_const()))
            .filter_map(|v| {
                let (var, k) = v.split_once('\u{1}')?;
                Some((var.to_string(), k.parse().ok()?))
            })
            .collect()
    }
}
