//! Méthodes des conteneurs suivis (listes, dictionnaires, ConfigParser) et
//! des chaînes.

use tree_sitter::Node;

use super::call::Args;
use super::interp::{Env, Interp};
use crate::builtins::security::flow::value::{CLEAN, Val, XPATH, join, join_flow};

use std::collections::BTreeMap;

/// Interpréteurs ajoutés à une liste d'arguments de commande.
const SHELLS: &[&str] = &["sh", "bash", "cmd.exe", "cmd", "/bin/sh", "powershell"];

/// Clé d'un dictionnaire (`'k'`) ou d'un ConfigParser (`'section/clé'`).
fn key_of(a: &Val, b: Option<&Val>) -> Option<String> {
    let a = a.str_const()?;
    Some(match b {
        Some(b) => format!("{a}/{}", b.str_const()?),
        None => a.to_string(),
    })
}

/// Effet d'une méthode sur une liste : (valeur renvoyée, liste modifiée ?).
fn list_method(
    items: &mut Vec<Val>,
    shell: &mut bool,
    whole: &Val,
    method: &str,
    args: &Args,
) -> Option<(Val, bool)> {
    let changed = |v: Val| Some((v, true));
    match method {
        "append" => {
            let v = args.arg(0, "object");
            *shell |= v.str_const().is_some_and(|s| SHELLS.contains(&s));
            items.push(v);
            changed(CLEAN)
        }
        "extend" => {
            match args.arg(0, "iterable") {
                Val::List { items: m, .. } => items.extend(m),
                other => items.push(other.flat()),
            }
            changed(CLEAN)
        }
        "insert" => {
            let v = args.arg(1, "object");
            let at = args
                .arg(0, "index")
                .int_const()
                .and_then(|i| usize::try_from(i).ok());
            match at {
                Some(i) if i <= items.len() => items.insert(i, v),
                _ => items.push(v),
            }
            changed(CLEAN)
        }
        "pop" => {
            let at = args
                .pos
                .first()
                .and_then(Val::int_const)
                .map(|i| usize::try_from(i).ok().filter(|i| *i < items.len()));
            let v = match at {
                None => items.pop().unwrap_or_else(|| whole.flat()),
                Some(Some(i)) => items.remove(i),
                Some(None) => whole.flat(),
            };
            changed(v)
        }
        "copy" => Some((whole.clone(), false)),
        "index" | "count" => Some((CLEAN, false)),
        _ => None,
    }
}

/// Effet d'une méthode sur un dictionnaire ou un ConfigParser.
fn dict_method(
    items: &mut BTreeMap<String, Val>,
    rest: &mut Val,
    whole: &Val,
    method: &str,
    args: &Args,
) -> Option<(Val, bool)> {
    let p = &args.pos;
    match (method, p.len()) {
        // ConfigParser : set(section, clé, valeur) / get(section, clé)
        ("set", 3) => {
            match key_of(&p[0], Some(&p[1])) {
                Some(k) => {
                    items.insert(k, p[2].clone());
                }
                None => *rest = join(rest, &p[2]),
            }
            Some((CLEAN, true))
        }
        ("get", 2) => {
            let found = key_of(&p[0], Some(&p[1]))
                .and_then(|k| items.get(&k).cloned())
                .or_else(|| key_of(&p[0], None).and_then(|k| items.get(&k).cloned()));
            Some((found.unwrap_or_else(|| join(rest, &p[1])), false))
        }
        ("get", 1) => {
            let found = key_of(&p[0], None).and_then(|k| items.get(&k).cloned());
            Some((found.unwrap_or_else(|| rest.clone()), false))
        }
        ("setdefault", 2) => {
            if let Some(k) = key_of(&p[0], None) {
                items.entry(k).or_insert_with(|| p[1].clone());
            }
            Some((CLEAN, true))
        }
        ("update", _) => {
            if let Some(Val::Dict { items: more, .. }) = p.first() {
                items.extend(more.clone());
            }
            Some((CLEAN, true))
        }
        ("add_section" | "has_section" | "sections" | "keys", _) => Some((CLEAN, false)),
        ("values" | "items", _) => Some((whole.flat(), false)),
        _ => None,
    }
}

impl<'t> Interp<'t> {
    /// Méthodes des listes, dictionnaires et ConfigParser suivis : mettent à
    /// jour la variable qui porte le conteneur.
    pub(super) fn container_method(
        &mut self,
        recv_node: Node<'t>,
        recv: &Val,
        method: &str,
        args: &Args,
        env: &mut Env,
    ) -> Option<Val> {
        let (out, updated) = match recv.clone() {
            Val::List {
                mut items,
                rest,
                mut shell,
            } => {
                let (out, changed) = list_method(&mut items, &mut shell, recv, method, args)?;
                (out, changed.then_some(Val::List { items, rest, shell }))
            }
            Val::Dict { mut items, rest } => {
                let mut rest = *rest;
                let (out, changed) = dict_method(&mut items, &mut rest, recv, method, args)?;
                let rest = Box::new(rest);
                (out, changed.then_some(Val::Dict { items, rest }))
            }
            _ => return None,
        };
        if let Some(v) = updated
            && matches!(recv_node.kind(), "identifier" | "attribute")
        {
            env.insert(self.text(recv_node).to_string(), v);
        }
        Some(out)
    }
}

/// Méthodes de chaîne : la plupart propagent ; celles qui renvoient un
/// nombre ou un booléen non ; `replace("'", …)` neutralise les quotes XPath.
pub(super) fn string_method(recv: &Val, method: &str, args: &Args) -> Option<Val> {
    match method {
        "startswith" | "endswith" | "isdigit" | "isalnum" | "isalpha" | "isnumeric"
        | "isdecimal" | "find" | "rfind" | "count" | "index" | "rindex" | "__len__" => Some(CLEAN),
        "replace" if args.pos.first().and_then(Val::str_const) == Some("'") => {
            Some(join_flow(recv, &args.all()).sanitize(XPATH))
        }
        "join" => Some(join_flow(recv, &args.all())),
        "format" | "format_map" | "encode" | "decode" | "strip" | "lstrip" | "rstrip" | "lower"
        | "upper" | "title" | "capitalize" | "casefold" | "swapcase" | "replace" | "split"
        | "rsplit" | "splitlines" | "partition" | "rpartition" | "zfill" | "ljust" | "rjust"
        | "center" | "expandtabs" | "translate" | "removeprefix" | "removesuffix" => {
            Some(join_flow(recv, &args.all()))
        }
        _ => None,
    }
}
