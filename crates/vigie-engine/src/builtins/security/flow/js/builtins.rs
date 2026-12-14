//! Fonctions et méthodes connues : nombres, assainisseurs, chaînes,
//! tableaux, `Map`, `Object`, `JSON`.

use std::collections::BTreeMap;

use super::call::{Args, Call};
use super::interp::{Env, Interp};
use crate::builtins::security::flow::value::{
    CLEAN, CMD, Kinds, NOSQL, PATH, SQL, Val, XPATH, XSS, join, join_flow,
};

/// Fonctions qui rendent un nombre ou un booléen.
const CLEANERS: &[&str] = &[
    "Number",
    "parseInt",
    "parseFloat",
    "Boolean",
    "isNaN",
    "Number.parseInt",
    "Number.parseFloat",
    "Number.isInteger",
    "Array.isArray",
    "Date.now",
    "Math.floor",
    "Math.round",
    "Math.ceil",
    "Math.abs",
    "Math.min",
    "Math.max",
];

/// Méthodes de chaîne qui rendent un nombre ou un booléen.
const STRING_TESTS: &[&str] = &[
    "includes",
    "indexOf",
    "lastIndexOf",
    "startsWith",
    "endsWith",
    "test",
    "search",
    "localeCompare",
    "has",
    "isArray",
];

/// Méthodes qui rendent une chaîne dérivée de l'objet et des arguments.
const STRING_METHODS: &[&str] = &[
    "toLowerCase",
    "toUpperCase",
    "trim",
    "trimStart",
    "trimEnd",
    "slice",
    "substring",
    "substr",
    "replace",
    "replaceAll",
    "split",
    "concat",
    "padStart",
    "padEnd",
    "normalize",
    "at",
    "charAt",
    "repeat",
    "toString",
    "join",
    "toLocaleLowerCase",
    "toLocaleUpperCase",
    "match",
];

/// Assainisseurs : nom appelé -> flux protégés.
fn sanitizer(full: &str, method: &str, recv: &str) -> Option<Kinds> {
    Some(match method {
        "escape"
            if matches!(
                recv,
                "mysql" | "connection" | "conn" | "pool" | "SqlString" | "sqlstring" | "db"
            ) =>
        {
            SQL
        }
        "escapeLiteral" | "literal" => SQL,
        "escape" | "escapeHtml" | "escapeHTML" | "encode" | "xss" | "filterXSS"
        | "sanitizeHtml" => XSS,
        "sanitize" if recv == "DOMPurify" => XSS,
        "sanitize" | "mongoSanitize" => NOSQL | XSS,
        "encodeURIComponent" => XSS | CMD | SQL | XPATH | NOSQL,
        "encodeURI" => XSS,
        "basename" => PATH,
        "shellescape" | "escapeShellArg" => CMD,
        "quote" if recv.contains("shell") || recv == "shq" => CMD,
        "String" | "stringify" if full == "String" || full == "JSON.stringify" => NOSQL,
        _ => return None,
    })
}

/// Effet d'une méthode sur un tableau : (valeur renvoyée, tableau modifié).
fn list_method(recv: &Val, method: &str, args: &Args) -> Option<(Val, Option<Val>)> {
    let Val::List { items, rest, shell } = recv.clone() else {
        return None;
    };
    let mut items = items;
    Some(match method {
        "push" | "unshift" => {
            let shell = shell
                || args.pos.iter().any(|v| {
                    v.str_const()
                        .is_some_and(|s| super::expr::SHELLS.contains(&s))
                });
            if method == "push" {
                items.extend(args.pos.iter().cloned());
            } else {
                items.splice(0..0, args.pos.iter().cloned());
            }
            (CLEAN, Some(Val::List { items, rest, shell }))
        }
        "pop" | "shift" => {
            let v = if method == "pop" {
                items.pop()
            } else {
                (!items.is_empty()).then(|| items.remove(0))
            };
            let v = v.unwrap_or_else(|| *rest.clone());
            (v, Some(Val::List { items, rest, shell }))
        }
        "map" | "filter" | "slice" | "reverse" | "sort" | "flat" | "concat" => {
            let list = Val::List {
                items: Vec::new(),
                rest: Box::new(join_flow(&recv.flat(), &args.data)),
                shell: false,
            };
            (list, None)
        }
        _ => return None,
    })
}

/// Effet d'une méthode sur un objet suivi (`Map`) : `set` / `get`.
fn map_method(recv: &Val, method: &str, args: &Args) -> Option<(Val, Option<Val>)> {
    let Val::Dict { items, rest } = recv.clone() else {
        return None;
    };
    let mut items: BTreeMap<String, Val> = items;
    match (method, &args.pos[..]) {
        ("set", [k, v]) => {
            let rest = match k.str_const() {
                Some(k) => {
                    items.insert(k.to_string(), v.clone());
                    rest
                }
                None => Box::new(join(&rest, v)),
            };
            Some((CLEAN, Some(Val::Dict { items, rest })))
        }
        ("get", [k]) => {
            let v = k
                .str_const()
                .and_then(|k| items.get(k).cloned())
                .unwrap_or(*rest);
            Some((v, None))
        }
        _ => None,
    }
}

impl<'t> Interp<'t> {
    /// Assainisseurs, nombres, objets globaux, méthodes des chaînes et des
    /// conteneurs suivis.
    pub(super) fn builtin_result(&mut self, c: &Call<'_, 't>, env: &mut Env) -> Option<Val> {
        if !self.weak {
            if CLEANERS.contains(&c.full) || c.full.starts_with("Math.") {
                return Some(CLEAN);
            }
            if let Some(kind) = sanitizer(c.full, c.method, c.recv_text) {
                let input = c
                    .recv
                    .filter(|_| c.args.pos.is_empty())
                    .cloned()
                    .unwrap_or_else(|| c.args.all());
                return Some(input.sanitize(kind));
            }
        }
        self.global_builtin(c, env)
            .or_else(|| self.method_builtin(c, env))
    }

    /// `Map`, `Object.*`, `JSON.parse`, `Array.from`.
    fn global_builtin(&mut self, c: &Call<'_, 't>, env: &mut Env) -> Option<Val> {
        let empty = c.args.pos.is_empty();
        Some(match c.full {
            "Map" | "Object" | "Object.create" if empty => Val::empty_dict(),
            "Array" if empty => Val::empty_list(),
            "Object.keys" | "Object.values" | "Object.entries" | "Array.from" => Val::List {
                items: Vec::new(),
                rest: Box::new(c.args.all()),
                shell: false,
            },
            "JSON.parse" => c.args.all(),
            "Object.assign" => {
                let merged = c.args.all();
                if let Some(t) = c.args.nodes.first().filter(|t| t.kind() == "identifier") {
                    let name = self.text(*t).to_string();
                    let old = env.get(&name).cloned().unwrap_or(CLEAN);
                    env.insert(name, join(&old, &merged));
                }
                merged
            }
            _ => return None,
        })
    }

    /// Méthodes des chaînes et des conteneurs suivis.
    fn method_builtin(&mut self, c: &Call<'_, 't>, env: &mut Env) -> Option<Val> {
        let (recv, rn) = (c.recv?, c.recv_node?);
        if STRING_TESTS.contains(&c.method) {
            return Some(CLEAN);
        }
        if let Some((out, updated)) =
            list_method(recv, c.method, c.args).or_else(|| map_method(recv, c.method, c.args))
        {
            if let Some(v) = updated
                && matches!(rn.kind(), "identifier" | "member_expression")
            {
                env.insert(self.text(rn).to_string(), v);
            }
            return Some(out);
        }
        if !STRING_METHODS.contains(&c.method) {
            return None;
        }
        let v = join_flow(recv, &c.args.data).sanitize(NOSQL);
        // `x.replace(/'/g, …)` : plus de quote (XPath).
        let quote = matches!(c.method, "replace" | "replaceAll")
            && c.args
                .nodes
                .first()
                .is_some_and(|a| self.text(*a).contains('\''));
        Some(if quote { v.sanitize(XPATH) } else { v })
    }
}
