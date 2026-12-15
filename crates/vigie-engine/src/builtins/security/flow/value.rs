//! Valeurs abstraites de l'interprète : propre (éventuellement constante),
//! souillée (avec les flux pour lesquels elle a été assainie) ou conteneur
//! dont on suit les éléments (liste, dictionnaire, ConfigParser).

use std::collections::BTreeMap;

/// Flux suivis (bits) : une donnée souillée est dangereuse pour un flux tant
/// qu'elle n'a pas été assainie pour lui.
pub type Kinds = u16;

pub const CMD: Kinds = 1;
pub const CODE: Kinds = 1 << 1;
pub const SQL: Kinds = 1 << 2;
pub const PATH: Kinds = 1 << 3;
pub const LDAP: Kinds = 1 << 4;
pub const XPATH: Kinds = 1 << 5;
pub const REDIRECT: Kinds = 1 << 6;
pub const XSS: Kinds = 1 << 7;
pub const DESER: Kinds = 1 << 8;
pub const TRUST: Kinds = 1 << 9;
/// Aléa non cryptographique (passe « aléa faible », sources `random.*`).
pub const WEAKRAND: Kinds = 1 << 10;
/// Requête sortante vers une adresse choisie par l'attaquant (SSRF).
pub const SSRF: Kinds = 1 << 11;
/// Objet de requête NoSQL (MongoDB) venu de l'entrée : opérateurs `$ne`,
/// `$where`… Une conversion en chaîne neutralise.
pub const NOSQL: Kinds = 1 << 12;
/// Chiffrement faible (DES, RC4, mode ECB…) — constante, pas une souillure.
pub const WEAKCIPHER: Kinds = 1 << 13;
/// Hachage faible (MD5, SHA-1…) — constante, pas une souillure.
pub const WEAKHASH: Kinds = 1 << 14;
/// Cookie envoyé sans l'attribut Secure.
pub const COOKIE: Kinds = 1 << 15;

#[derive(Clone, Debug, PartialEq)]
pub enum Const {
    Int(i64),
    Str(String),
    Bool(bool),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Val {
    /// Donnée non souillée ; constante quand elle est connue.
    Clean(Option<Const>),
    /// Donnée souillée ; les bits sont les flux pour lesquels elle est assainie.
    Taint(Kinds),
    /// Liste/tuple : éléments connus, plus le reste (éléments de position
    /// inconnue). `shell` : la liste contient un interpréteur (sh, cmd.exe…).
    List {
        items: Vec<Val>,
        rest: Box<Val>,
        shell: bool,
    },
    /// Dictionnaire (ou ConfigParser, clé « section/clé ») : clés constantes
    /// connues, plus la valeur des clés inconnues.
    Dict {
        items: BTreeMap<String, Val>,
        rest: Box<Val>,
    },
}

pub const CLEAN: Val = Val::Clean(None);

impl Val {
    pub fn source() -> Val {
        Val::Taint(0)
    }

    pub fn konst(c: Const) -> Val {
        Val::Clean(Some(c))
    }

    pub fn str_const(&self) -> Option<&str> {
        match self {
            Val::Clean(Some(Const::Str(s))) => Some(s),
            _ => None,
        }
    }

    pub fn int_const(&self) -> Option<i64> {
        match self {
            Val::Clean(Some(Const::Int(i))) => Some(*i),
            Val::Clean(Some(Const::Bool(b))) => Some(i64::from(*b)),
            _ => None,
        }
    }

    pub fn empty_list() -> Val {
        Val::List {
            items: Vec::new(),
            rest: Box::new(CLEAN),
            shell: false,
        }
    }

    pub fn empty_dict() -> Val {
        Val::Dict {
            items: BTreeMap::new(),
            rest: Box::new(CLEAN),
        }
    }

    /// La valeur vue comme un tout (chaîne construite, argument passé…) :
    /// souillée si un de ses éléments l'est.
    pub fn flat(&self) -> Val {
        match self {
            Val::Clean(_) => CLEAN,
            Val::Taint(m) => Val::Taint(*m),
            Val::List { items, rest, .. } => items
                .iter()
                .fold(rest.flat(), |acc, v| join_flow(&acc, &v.flat())),
            Val::Dict { items, rest } => items
                .values()
                .fold(rest.flat(), |acc, v| join_flow(&acc, &v.flat())),
        }
    }

    /// Dangereuse pour au moins un des flux `kind` ?
    pub fn hits(&self, kind: Kinds) -> bool {
        matches!(self.flat(), Val::Taint(m) if m & kind != kind)
    }

    pub fn is_tainted(&self) -> bool {
        matches!(self.flat(), Val::Taint(_))
    }

    /// Assainie pour `kind` (reste souillée pour les autres flux).
    pub fn sanitize(&self, kind: Kinds) -> Val {
        match self.flat() {
            Val::Taint(m) => Val::Taint(m | kind),
            other => other,
        }
    }
}

/// Combinaison de deux données dans un même résultat (concaténation, appel) :
/// souillée si l'une l'est ; assainie seulement là où les deux le sont.
pub fn join_flow(a: &Val, b: &Val) -> Val {
    match (a.flat(), b.flat()) {
        (Val::Taint(x), Val::Taint(y)) => Val::Taint(x & y),
        (Val::Taint(x), _) | (_, Val::Taint(x)) => Val::Taint(x),
        _ => CLEAN,
    }
}

/// Fusion de deux états possibles (fin d'un `if` sans branche connue).
pub fn join(a: &Val, b: &Val) -> Val {
    match (a, b) {
        (Val::Clean(x), Val::Clean(y)) => Val::Clean(if x == y { x.clone() } else { None }),
        (
            Val::List {
                items: ia,
                rest: ra,
                shell: sa,
            },
            Val::List {
                items: ib,
                rest: rb,
                shell: sb,
            },
        ) if ia.len() == ib.len() => Val::List {
            items: ia.iter().zip(ib).map(|(x, y)| join(x, y)).collect(),
            rest: Box::new(join(ra, rb)),
            shell: *sa || *sb,
        },
        (Val::List { shell: sa, .. }, Val::List { shell: sb, .. }) => Val::List {
            items: Vec::new(),
            rest: Box::new(join_flow(a, b)),
            shell: *sa || *sb,
        },
        (
            Val::Dict {
                items: ia,
                rest: ra,
            },
            Val::Dict {
                items: ib,
                rest: rb,
            },
        ) => {
            let mut items = BTreeMap::new();
            for k in ia.keys().chain(ib.keys()) {
                let x = ia.get(k).unwrap_or(ra);
                let y = ib.get(k).unwrap_or(rb);
                items.insert(k.clone(), join(x, y));
            }
            Val::Dict {
                items,
                rest: Box::new(join(ra, rb)),
            }
        }
        _ => join_flow(a, b),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_keeps_taint_and_common_sanitization() {
        assert_eq!(join(&Val::Taint(XSS), &CLEAN), Val::Taint(XSS));
        assert_eq!(
            join(&Val::Taint(XSS | SQL), &Val::Taint(XSS)),
            Val::Taint(XSS)
        );
        let a = Val::konst(Const::Int(1));
        assert_eq!(join(&a, &a), a);
        assert_eq!(join(&a, &Val::konst(Const::Int(2))), CLEAN);
    }

    #[test]
    fn sanitized_value_only_hits_other_kinds() {
        let v = Val::source().sanitize(XSS);
        assert!(!v.hits(XSS));
        assert!(v.hits(SQL));
    }
}

/// Fusion d'environnements de branches vivantes, commune aux six langages :
/// chaque nom de l'union est joint une seule fois ; un nom absent d'une
/// branche y vaut `CLEAN`.
pub fn merge_envs<S: std::hash::BuildHasher>(
    envs: Vec<std::collections::HashMap<String, Val, S>>,
) -> Option<std::collections::HashMap<String, Val, S>> {
    let mut it = envs.into_iter();
    let mut acc = it.next()?;
    for mut env in it {
        for (k, a) in acc.iter_mut() {
            let b = env.remove(k).unwrap_or(CLEAN);
            *a = join(a, &b);
        }
        for (k, b) in env {
            let v = join(&CLEAN, &b);
            acc.insert(k, v);
        }
    }
    Some(acc)
}

#[cfg(test)]
mod merge_tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn merge_joins_each_name_once_and_is_idempotent() {
        let a: HashMap<String, Val> = (0..100)
            .map(|i| (format!("v{i}"), Val::Taint(SQL)))
            .collect();
        let mut b = a.clone();
        b.insert("seul".into(), Val::Taint(CMD));
        let m = merge_envs(vec![a.clone(), b]).unwrap();
        assert_eq!(m.len(), 101);
        assert_eq!(m["seul"], join(&CLEAN, &Val::Taint(CMD)));
        let same = merge_envs(vec![a.clone(), a.clone()]).unwrap();
        assert_eq!(same, a);
    }
}
