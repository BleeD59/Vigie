//! Comparaison de versions par écosystème, pour évaluer les plages OSV
//! (`introduced` / `fixed` / `last_affected`) hors ligne.
//!
//! - `SEMVER` (npm, crates.io, Go) : SemVer 2.0 strict quand les deux versions
//!   s'y prêtent (préfixe `v` de Go retiré) ;
//! - sinon (PyPI, Packagist, versions non SemVer) : comparaison tolérante —
//!   partie numérique pointée comparée nombre à nombre, puis suffixe :
//!   pré-version (`a`, `b`, `rc`, `alpha`, `beta`, `dev`, `pre`) < version
//!   finale < post-version (`post`, `p`, `pl`, `patch`).
//!
//! Limite assumée : PEP 440 complet (époques `1!2.0`, versions locales `+abc`
//! comparées) n'est pas implémenté ; ces cas restent rares dans OSV.

use std::cmp::Ordering;

/// Compare deux versions d'un même écosystème. `None` si l'une est vide.
pub fn compare(ecosystem: &str, a: &str, b: &str) -> Option<Ordering> {
    let (a, b) = (clean(ecosystem, a), clean(ecosystem, b));
    if a.is_empty() || b.is_empty() {
        return None;
    }
    if let (Ok(mut va), Ok(mut vb)) = (semver::Version::parse(a), semver::Version::parse(b)) {
        // Les métadonnées de build (`+abc`) n'entrent pas dans la précédence.
        va.build = semver::BuildMetadata::EMPTY;
        vb.build = semver::BuildMetadata::EMPTY;
        return Some(va.cmp(&vb));
    }
    Some(lenient(a, b))
}

fn clean<'a>(ecosystem: &str, version: &'a str) -> &'a str {
    let version = version.trim();
    match ecosystem {
        "Go" | "Packagist" => version.strip_prefix('v').unwrap_or(version),
        _ => version,
    }
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Phase {
    Dev,
    Pre,
    Final,
    Post,
}

struct Parsed {
    release: Vec<u64>,
    phase: Phase,
    /// Jetons restants du suffixe (numéros de pré/post-version, etc.).
    rest: Vec<Token>,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Token {
    Num(u64),
    Text(String),
}

fn tokens(text: &str) -> Vec<Token> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut numeric = false;
    let flush = |current: &mut String, numeric: bool, out: &mut Vec<Token>| {
        if current.is_empty() {
            return;
        }
        if numeric {
            out.push(Token::Num(current.parse().unwrap_or(u64::MAX)));
        } else {
            out.push(Token::Text(current.to_ascii_lowercase()));
        }
        current.clear();
    };
    for c in text.chars() {
        if c.is_ascii_alphanumeric() {
            let is_digit = c.is_ascii_digit();
            if !current.is_empty() && is_digit != numeric {
                flush(&mut current, numeric, &mut out);
            }
            numeric = is_digit;
            current.push(c);
        } else {
            flush(&mut current, numeric, &mut out);
        }
    }
    flush(&mut current, numeric, &mut out);
    out
}

fn parse(version: &str) -> Parsed {
    // Version locale PEP 440 / métadonnées de build : ignorées.
    let version = version.split('+').next().unwrap_or(version);
    let mut release = Vec::new();
    let mut rest_start = version.len();
    let mut offset = 0;
    for part in version.split('.') {
        let digits: String = part.chars().take_while(char::is_ascii_digit).collect();
        if digits.is_empty() {
            rest_start = offset;
            break;
        }
        release.push(digits.parse().unwrap_or(u64::MAX));
        if digits.len() < part.len() {
            rest_start = offset + digits.len();
            break;
        }
        offset += part.len() + 1;
    }
    while release.last() == Some(&0) && release.len() > 1 {
        release.pop();
    }
    let rest = tokens(version.get(rest_start..).unwrap_or_default());
    let phase = match rest.first() {
        None => Phase::Final,
        Some(Token::Text(t)) if t == "dev" => Phase::Dev,
        Some(Token::Text(t))
            if matches!(
                t.as_str(),
                "a" | "b" | "c" | "rc" | "alpha" | "beta" | "pre" | "preview" | "snapshot"
            ) =>
        {
            Phase::Pre
        }
        Some(Token::Text(t)) if matches!(t.as_str(), "post" | "p" | "pl" | "patch" | "r") => {
            Phase::Post
        }
        // Suffixe numérique (`1.2.3-4`) : révision, après la version finale.
        Some(Token::Num(_)) => Phase::Post,
        Some(Token::Text(_)) => Phase::Pre,
    };
    Parsed {
        release,
        phase,
        rest,
    }
}

fn lenient(a: &str, b: &str) -> Ordering {
    let (pa, pb) = (parse(a), parse(b));
    let len = pa.release.len().max(pb.release.len());
    for i in 0..len {
        let x = pa.release.get(i).copied().unwrap_or(0);
        let y = pb.release.get(i).copied().unwrap_or(0);
        match x.cmp(&y) {
            Ordering::Equal => {}
            other => return other,
        }
    }
    pa.phase.cmp(&pb.phase).then_with(|| pa.rest.cmp(&pb.rest))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cmp::Ordering::*;

    #[test]
    fn semver_for_npm_crates_and_go() {
        assert_eq!(compare("npm", "4.17.15", "4.17.21"), Some(Less));
        assert_eq!(compare("npm", "1.0.0-beta.2", "1.0.0"), Some(Less));
        assert_eq!(compare("crates.io", "0.10.0", "0.9.9"), Some(Greater));
        assert_eq!(compare("Go", "v1.2.3", "1.2.3"), Some(Equal));
        assert_eq!(compare("npm", "", "1.0.0"), None);
    }

    #[test]
    fn lenient_for_pypi_and_packagist() {
        assert_eq!(compare("PyPI", "2.31", "2.31.0"), Some(Equal));
        assert_eq!(compare("PyPI", "1.0rc1", "1.0"), Some(Less));
        assert_eq!(compare("PyPI", "1.0", "1.0.post1"), Some(Less));
        assert_eq!(compare("PyPI", "1.0.dev1", "1.0a1"), Some(Less));
        assert_eq!(compare("PyPI", "1.0a2", "1.0b1"), Some(Less));
        assert_eq!(compare("PyPI", "3.10", "3.9"), Some(Greater));
        assert_eq!(compare("Packagist", "v5.4.1", "5.4.10"), Some(Less));
        assert_eq!(compare("PyPI", "2.0.0+local", "2.0.0"), Some(Equal));
    }
}
