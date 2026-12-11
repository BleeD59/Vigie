//! Proximité de noms de paquets (typosquatting) : distance de
//! Damerau-Levenshtein (crate `strsim`), confusion `-` / `_` / `.`, préfixes
//! et suffixes trompeurs (`node-`, `-js`, `python-`…).

/// Préfixes et suffixes souvent ajoutés pour imiter un paquet connu.
const AFFIXES: &[&str] = &[
    "node-",
    "-node",
    "js-",
    "-js",
    ".js",
    "py-",
    "-py",
    "py",
    "python-",
    "-python",
    "python3-",
    "-dev",
    "-cli",
    "-lib",
    "lib-",
    "-core",
    "-utils",
    "-util",
    "-api",
    "-sdk",
    "-official",
    "-secure",
    "-fixed",
    "-latest",
    "-new",
    "-v2",
    "2",
    "3",
];

/// Raison pour laquelle `candidate` ressemble à `popular`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resemblance {
    /// Mêmes lettres, séparateurs différents (`python_dateutil` / `python-dateutil`).
    Separators,
    /// Une ou deux fautes de frappe (insertion, suppression, substitution, inversion).
    Typo(usize),
    /// Nom connu avec un préfixe ou un suffixe ajouté (`lodash-js`).
    Affix(&'static str),
}

impl Resemblance {
    pub fn describe(&self) -> String {
        match self {
            Resemblance::Separators => "mêmes lettres, séparateurs différents".to_owned(),
            Resemblance::Typo(1) => "une faute de frappe d'écart".to_owned(),
            Resemblance::Typo(n) => format!("{n} fautes de frappe d'écart"),
            Resemblance::Affix(a) => format!("nom connu avec « {} » ajouté", a.trim_matches('-')),
        }
    }
}

fn squash(name: &str) -> String {
    name.chars()
        .filter(|c| !matches!(c, '-' | '_' | '.'))
        .flat_map(char::to_lowercase)
        .collect()
}

/// Ressemblance suspecte de `candidate` (absent des paquets populaires) avec
/// le paquet populaire `popular`. Noms comparés sans portée npm (`@scope/`).
pub fn resembles(candidate: &str, popular: &str) -> Option<Resemblance> {
    let strip = |n: &str| -> String {
        n.rsplit_once('/')
            .map_or(n, |(_, rest)| rest)
            .to_ascii_lowercase()
    };
    let (c, p) = (strip(candidate), strip(popular));
    if c == p {
        // Même nom sous une autre portée (`@evil/react`) : traité à part.
        return None;
    }
    if squash(&c) == squash(&p) {
        return Some(Resemblance::Separators);
    }
    // Les noms très courts produisent trop de collisions.
    if p.len() >= 5 {
        let distance = strsim::damerau_levenshtein(&c, &p);
        let allowed = if p.len() >= 10 { 2 } else { 1 };
        if distance <= allowed {
            return Some(Resemblance::Typo(distance));
        }
    }
    if p.len() >= 4 {
        for affix in AFFIXES {
            if c == format!("{p}{affix}") || c == format!("{affix}{p}") {
                return Some(Resemblance::Affix(affix));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typos_separators_and_affixes() {
        assert_eq!(resembles("lodahs", "lodash"), Some(Resemblance::Typo(1)));
        assert_eq!(resembles("expresss", "express"), Some(Resemblance::Typo(1)));
        assert_eq!(
            resembles("python_dateutil", "python-dateutil"),
            Some(Resemblance::Separators)
        );
        assert_eq!(
            resembles("requests-py", "requests"),
            Some(Resemblance::Affix("-py"))
        );
        assert_eq!(
            resembles("crossenv", "cross-env"),
            Some(Resemblance::Separators)
        );
        assert_eq!(
            resembles("reqeusts", "requests"),
            Some(Resemblance::Typo(1))
        );
    }

    #[test]
    fn unrelated_or_short_names_are_not_flagged() {
        assert_eq!(resembles("chalk", "chalk"), None);
        assert_eq!(resembles("vue", "vuex"), None, "nom trop court");
        assert_eq!(resembles("serde", "sentry"), None);
        assert_eq!(resembles("@acme/lodash", "lodash"), None);
    }
}
