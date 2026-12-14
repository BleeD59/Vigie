//! Méthodes Java connues : conversions en nombre, encodeurs (ESAPI, OWASP
//! Encoder, Spring, Commons Text), chaînes, `StringBuilder`, collections.

use super::call::Call;
use super::interp::{Env, Interp};
use crate::builtins::security::flow::value::{
    CLEAN, CMD, Kinds, LDAP, PATH, SQL, Val, XPATH, XSS, join, join_flow,
};

/// Méthodes qui rendent un nombre ou un booléen.
const CLEANERS: &[&str] = &[
    "parseInt",
    "parseLong",
    "parseDouble",
    "parseFloat",
    "parseBoolean",
    "length",
    "size",
    "equals",
    "equalsIgnoreCase",
    "contains",
    "containsKey",
    "startsWith",
    "endsWith",
    "indexOf",
    "lastIndexOf",
    "isEmpty",
    "isBlank",
    "hasMoreElements",
    "hasNext",
    "matches",
    "compareTo",
    "hashCode",
    "exists",
    "isFile",
    "isDirectory",
];

/// Méthodes qui rendent une chaîne (ou un tableau) dérivée de l'objet et
/// des arguments.
const STRING_METHODS: &[&str] = &[
    "substring",
    "trim",
    "strip",
    "toLowerCase",
    "toUpperCase",
    "replace",
    "replaceAll",
    "replaceFirst",
    "split",
    "concat",
    "toCharArray",
    "getBytes",
    "toString",
    "intern",
    "format",
    "valueOf",
    "join",
    "charAt",
    "reverse",
    "nextElement",
    "next",
    "getValue",
    "getName",
    "decode",
    "encode",
    "getKey",
];

const LIST_TYPES: &[&str] = &[
    "ArrayList",
    "LinkedList",
    "Vector",
    "Stack",
    "ArrayDeque",
    "CopyOnWriteArrayList",
];
const MAP_TYPES: &[&str] = &[
    "HashMap",
    "TreeMap",
    "LinkedHashMap",
    "Hashtable",
    "ConcurrentHashMap",
    "Properties",
];

/// Encodeurs et assainisseurs : méthode -> flux protégés.
fn sanitizer(method: &str, recv: &str) -> Option<Kinds> {
    Some(match method {
        "encodeForHTML"
        | "encodeForHTMLAttribute"
        | "encodeForJavaScript"
        | "encodeForCSS"
        | "htmlEscape"
        | "escapeHtml"
        | "escapeHtml4"
        | "escapeXml"
        | "escapeXml11"
        | "forHtml"
        | "forHtmlContent"
        | "forHtmlAttribute"
        | "forJavaScript"
        | "sanitize" => XSS,
        "encodeForSQL" => SQL,
        "encodeForLDAP" | "encodeForDN" => LDAP,
        "encodeForXPath" => XPATH,
        "encodeForOS" => CMD,
        "getName" | "getBaseName" if recv.contains("FilenameUtils") => PATH,
        _ => return None,
    })
}

impl<'t> Interp<'t> {
    /// Conversions, encodeurs, chaînes, `StringBuilder`, collections.
    pub(super) fn builtin_result(&mut self, c: &Call<'_, 't>, env: &mut Env) -> Option<Val> {
        if c.ctor {
            return self.constructor_result(c);
        }
        if !self.weak {
            if let Some(kind) = sanitizer(c.method, c.recv_text) {
                return Some(c.args.all().sanitize(kind));
            }
            if CLEANERS.contains(&c.method) {
                return Some(CLEAN);
            }
        }
        if let Some(v) = self.collection_method(c, env) {
            return Some(v);
        }
        let recv = c.recv.cloned().unwrap_or(CLEAN);
        // `"ABC".charAt(1)` sur une constante : constante.
        if c.method == "charAt"
            && let (Some(s), Some(i)) = (recv.str_const(), c.args.arg(0).int_const())
        {
            let ch = usize::try_from(i).ok().and_then(|i| s.chars().nth(i));
            return Some(ch.map_or(CLEAN, |ch| {
                Val::konst(crate::builtins::security::flow::value::Const::Str(
                    ch.to_string(),
                ))
            }));
        }
        if matches!(c.method, "append" | "insert")
            && c.recv_node.is_some_and(|r| r.kind() == "identifier")
        {
            // `sb.append(x)` : le tampon porte x.
            let v = join_flow(&recv, &c.args.all());
            if let Some(r) = c.recv_node {
                env.insert(self.text(r).to_string(), v.clone());
            }
            return Some(v);
        }
        STRING_METHODS
            .contains(&c.method)
            .then(|| join_flow(&recv, &c.args.all()))
    }

    /// Constructeurs : collections vides, `StringBuilder(x)`, `String(x)`.
    fn constructor_result(&self, c: &Call<'_, 't>) -> Option<Val> {
        if LIST_TYPES.contains(&c.method) {
            return Some(match c.args.pos.first() {
                Some(v @ Val::List { .. }) => v.clone(),
                Some(other) => Val::List {
                    items: Vec::new(),
                    rest: Box::new(other.flat()),
                    shell: false,
                },
                None => Val::empty_list(),
            });
        }
        if MAP_TYPES.contains(&c.method) {
            return Some(Val::empty_dict());
        }
        None
    }

    /// `list.add/get/remove/set`, `map.put/get`, `Arrays.asList`.
    fn collection_method(&mut self, c: &Call<'_, 't>, env: &mut Env) -> Option<Val> {
        if matches!(
            c.full,
            "java.util.Arrays.asList" | "Arrays.asList" | "List.of"
        ) {
            let shell = c.args.pos.iter().any(|v| {
                v.str_const()
                    .is_some_and(|s| super::expr::SHELLS.contains(&s))
            });
            return Some(match &c.args.pos[..] {
                [v @ Val::List { .. }] => v.clone(),
                items => Val::List {
                    items: items.to_vec(),
                    rest: Box::new(CLEAN),
                    shell,
                },
            });
        }
        let recv = c.recv?;
        let (out, updated) = match recv {
            Val::List { .. } => list_method(recv, c.method, &c.args.pos)?,
            Val::Dict { .. } => map_method(recv, c.method, &c.args.pos)?,
            _ => return None,
        };
        if let (Some(v), Some(r)) = (updated, c.recv_node.filter(|r| r.kind() == "identifier")) {
            env.insert(self.text(r).to_string(), v);
        }
        Some(out)
    }
}

/// Effet d'une méthode sur une liste : (valeur renvoyée, liste modifiée).
fn list_method(recv: &Val, method: &str, args: &[Val]) -> Option<(Val, Option<Val>)> {
    let Val::List { items, rest, shell } = recv.clone() else {
        return None;
    };
    let mut items = items;
    let index = |v: &Val| v.int_const().and_then(|i| usize::try_from(i).ok());
    let shell = shell
        || args.iter().any(|v| {
            v.str_const()
                .is_some_and(|s| super::expr::SHELLS.contains(&s))
        });
    Some(match (method, args) {
        ("add" | "addLast" | "push" | "offer", [v]) => {
            items.push(v.clone());
            (CLEAN, Some(Val::List { items, rest, shell }))
        }
        ("add", [i, v]) => {
            match index(i) {
                Some(i) if i <= items.len() => items.insert(i, v.clone()),
                _ => items.push(v.clone()),
            }
            (CLEAN, Some(Val::List { items, rest, shell }))
        }
        ("remove" | "poll" | "pop" | "removeFirst", [] | [_]) => {
            let at = args.first().map_or(Some(0), index);
            let v = match at {
                Some(i) if i < items.len() => items.remove(i),
                _ => recv.flat(),
            };
            (v, Some(Val::List { items, rest, shell }))
        }
        ("get" | "elementAt", [i]) => {
            let v = index(i)
                .and_then(|i| items.get(i).cloned())
                .unwrap_or_else(|| recv.flat());
            (v, None)
        }
        ("set", [i, v]) => {
            match index(i) {
                Some(i) if i < items.len() => items[i] = v.clone(),
                _ => items.push(v.clone()),
            }
            (CLEAN, Some(Val::List { items, rest, shell }))
        }
        ("addAll", [more]) => {
            items.push(more.flat());
            (CLEAN, Some(Val::List { items, rest, shell }))
        }
        _ => return None,
    })
}

/// Effet d'une méthode sur une table : `put`, `get`, `getOrDefault`.
fn map_method(recv: &Val, method: &str, args: &[Val]) -> Option<(Val, Option<Val>)> {
    let Val::Dict { items, rest } = recv.clone() else {
        return None;
    };
    let mut items = items;
    Some(match (method, args) {
        ("put" | "setProperty", [k, v]) => {
            let rest = match k.str_const() {
                Some(key) => {
                    items.insert(key.to_string(), v.clone());
                    rest
                }
                None => Box::new(join(&rest, v)),
            };
            (CLEAN, Some(Val::Dict { items, rest }))
        }
        ("get" | "getProperty" | "getOrDefault", [k, ..]) => {
            let v = k.str_const().and_then(|key| items.get(key).cloned());
            let default = args.get(1).cloned().unwrap_or(CLEAN);
            (v.unwrap_or_else(|| join(&rest, &default)), None)
        }
        ("values" | "keySet" | "entrySet", []) => (recv.flat(), None),
        _ => return None,
    })
}
