//! Analyse de flux de données (taint) sur l'arbre syntaxique : Python
//! (`python`), JavaScript et TypeScript (`js`), Java (`java`).
//!
//! Un interprète abstrait parcourt chaque fonction dans l'ordre des
//! instructions : la dernière affectation l'emporte, les éléments des listes,
//! des dictionnaires et des ConfigParser sont suivis un par un, les conditions
//! constantes (`if 7 * 18 + num > 200`, `match` sur une constante) n'ouvrent
//! que la branche réellement prise, et les fonctions du même fichier sont
//! analysées à l'appel avec les valeurs réelles de leurs arguments.
//!
//! Un assainisseur ne vaut que pour son flux (`html.escape` protège du XSS,
//! pas de l'injection SQL). Les résultats des dix flux sont calculés en une
//! passe par fichier et mis en cache : chaque règle `.herald` lit le sien.
//!
//! Une seconde passe suit l'aléa non cryptographique (`random.*`) jusqu'aux
//! cookies, aux sessions et aux variables nommées comme des secrets.
//!
//! Les fonctions des autres fichiers sont connues par leur résumé
//! (`summary`), calculé une fois par analyse avant le passage fichier par
//! fichier.
//!
//! Limites : pas d'alias d'objets ; un résumé ne dépend pas de l'argument
//! (tous les paramètres sont souillés ou aucun) ; un nom de méthode partagé
//! par des classes aux comportements différents n'est pas résolu.

mod cs;
mod go;
mod java;
mod js;
mod php;
mod python;
pub(crate) mod summary;
pub(crate) mod value;

use std::cell::RefCell;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use tree_sitter::Tree;

use crate::category::Category;
use crate::language::Language;
use crate::types::{Issue, Severity};
pub use summary::{Summaries, summarize, summarize_until, take_truncated, with_summaries};
pub use value::Kinds;
use value::{
    CMD, CODE, COOKIE, DESER, LDAP, NOSQL, PATH, REDIRECT, SQL, SSRF, TRUST, WEAKCIPHER, WEAKHASH,
    WEAKRAND, XPATH, XSS,
};

/// Un flux et la règle qui le signale.
pub struct Flow {
    pub kind: Kinds,
    pub rule: &'static str,
    pub msg: &'static str,
    pub severity: Severity,
}

pub const COMMAND: Flow = Flow {
    kind: CMD,
    rule: "taint-command-injection",
    msg: "Injection de commande : une entrée non fiable atteint exec/spawn/os.system — un \
          attaquant peut exécuter des commandes arbitraires ; évite le shell, passe les arguments \
          en tableau et valide l'entrée",
    severity: Severity::Error,
};
pub const CODE_INJECTION: Flow = Flow {
    kind: CODE,
    rule: "taint-code-injection",
    msg: "Injection de code : une entrée non fiable atteint eval/Function/exec — exécution de \
          code arbitraire ; n'évalue jamais d'entrée, utilise un parseur (JSON.parse) ou une \
          table de dispatch",
    severity: Severity::Error,
};
pub const SQL_INJECTION: Flow = Flow {
    kind: SQL,
    rule: "taint-sql-injection",
    msg: "Injection SQL : une entrée non fiable est concaténée dans une requête puis exécutée — \
          utilise des requêtes paramétrées (placeholders), jamais de concaténation",
    severity: Severity::Error,
};
pub const XSS_FLOW: Flow = Flow {
    kind: XSS,
    rule: "taint-xss",
    msg: "XSS : une entrée non fiable est renvoyée dans la page sans échappement — injection de \
          script ; échappe la valeur (html.escape, markupsafe) ou passe par un gabarit qui échappe",
    severity: Severity::Error,
};
pub const PATH_TRAVERSAL: Flow = Flow {
    kind: PATH,
    rule: "taint-path-traversal",
    msg: "Path traversal : une entrée non fiable sert de chemin de fichier — un attaquant peut lire \
          ou écrire hors du dossier prévu ; résous le chemin et vérifie qu'il reste sous le dossier \
          de base (Path.resolve + is_relative_to), ou utilise os.path.basename",
    severity: Severity::Error,
};
pub const LDAP_INJECTION: Flow = Flow {
    kind: LDAP,
    rule: "taint-ldap-injection",
    msg: "Injection LDAP : une entrée non fiable entre dans un filtre de recherche — échappe-la \
          (ldap3.utils.conv.escape_filter_chars) avant de construire le filtre",
    severity: Severity::Error,
};
pub const XPATH_INJECTION: Flow = Flow {
    kind: XPATH,
    rule: "taint-xpath-injection",
    msg: "Injection XPath : une entrée non fiable entre dans une expression XPath — passe-la en \
          variable (root.xpath(expr, name=valeur)) au lieu de la concaténer",
    severity: Severity::Error,
};
pub const OPEN_REDIRECT: Flow = Flow {
    kind: REDIRECT,
    rule: "taint-open-redirect",
    msg: "Redirection ouverte : l'adresse de redirection vient d'une entrée non fiable — un \
          attaquant peut renvoyer l'utilisateur vers un site piégé ; n'accepte que des chemins \
          relatifs ou une liste de domaines autorisés",
    severity: Severity::Error,
};
pub const DESERIALIZATION: Flow = Flow {
    kind: DESER,
    rule: "taint-deserialization",
    msg: "Désérialisation non sûre : une entrée non fiable est désérialisée (pickle, yaml.load, \
          marshal) — exécution de code possible ; utilise JSON ou yaml.safe_load",
    severity: Severity::Error,
};
pub const TRUST_BOUNDARY: Flow = Flow {
    kind: TRUST,
    rule: "taint-trust-boundary",
    msg: "Violation de frontière de confiance : une entrée non fiable est stockée en session et \
          sera ensuite traitée comme sûre — valide-la avant de l'y placer",
    severity: Severity::Error,
};

pub const WEAK_RANDOM: Flow = Flow {
    kind: WEAKRAND,
    rule: "taint-weak-random",
    msg: "Aléa faible : une valeur du module random (non cryptographique, prévisible) sert de \
          jeton, de cookie ou de valeur de session — utilise le module secrets (token_urlsafe, \
          token_hex) ou random.SystemRandom",
    severity: Severity::Error,
};

pub const SSRF_FLOW: Flow = Flow {
    kind: SSRF,
    rule: "taint-ssrf",
    msg: "SSRF : une entrée non fiable choisit l'adresse d'une requête sortante (fetch, axios, \
          requests) — un attaquant peut viser le réseau interne ou les métadonnées du cloud ; \
          fixe l'hôte dans le code ou vérifie-le contre une liste autorisée",
    severity: Severity::Error,
};
pub const NOSQL_INJECTION: Flow = Flow {
    kind: NOSQL,
    rule: "taint-nosql-injection",
    msg: "Injection NoSQL : un objet venu de la requête est passé tel quel à une requête MongoDB \
          — un attaquant peut envoyer {\"$ne\": null} et contourner le filtre ; convertis la \
          valeur (String(x)) ou valide son type avant la requête",
    severity: Severity::Error,
};

pub const WEAK_CIPHER: Flow = Flow {
    kind: WEAKCIPHER,
    rule: "weak-cipher",
    msg: "Chiffrement faible : algorithme cassé ou mode non sûr (DES, 3DES, RC2, RC4, Blowfish, \
          ECB) — utilise AES-GCM ou ChaCha20-Poly1305",
    severity: Severity::Error,
};
pub const WEAK_HASH: Flow = Flow {
    kind: WEAKHASH,
    rule: "weak-hash",
    msg: "Hachage faible : MD2, MD4, MD5 ou SHA-1 permettent des collisions — utilise SHA-256 ou \
          plus (et Argon2/bcrypt/PBKDF2 pour les mots de passe)",
    severity: Severity::Error,
};
pub const COOKIE_NOT_SECURE: Flow = Flow {
    kind: COOKIE,
    rule: "cookie-not-secure",
    msg: "Cookie envoyé sans l'attribut Secure (setSecure(true) absent ou désactivé) — il peut \
          partir en clair sur HTTP",
    severity: Severity::Warning,
};

/// Méthode de lecture d'un objet de service, de dépôt ou de cache
/// (`repo.findById(id)`, `svc.GetUser(nom)`, `$this->cache->get($k)`) : elle
/// renvoie une donnée stockée, pas ses arguments. `receiver` est le texte de
/// l'objet : une classe ou un paquet (`Paths.get`, `Utils.getFile`) n'en est
/// pas un.
pub(crate) fn is_fetch(method: &str, receiver: &str) -> bool {
    let m = method.to_ascii_lowercase();
    let fetch = [
        "get", "find", "fetch", "lookup", "search", "count", "exists",
    ]
    .iter()
    .any(|p| m.starts_with(p));
    let object = !receiver.is_empty()
        && receiver
            .split(['.', ':', '-', '>', '$'])
            .filter(|s| !s.is_empty())
            .all(|s| !s.starts_with(char::is_uppercase) && !s.contains('('));
    fetch && object && m != "getclass"
}

/// Nom de fonction de validation (`isValidName`, `is_safe_path`,
/// `IsAllowedHost`) : vraie, la valeur testée est sûre.
pub(crate) fn is_validator_name(name: &str) -> bool {
    let n = name
        .rsplit(['.', ':', '>'])
        .next()
        .unwrap_or(name)
        .replace('_', "")
        .to_ascii_lowercase();
    [
        "isvalid",
        "issafe",
        "isallowed",
        "iswhitelisted",
        "isallowlisted",
        "ispermitted",
    ]
    .iter()
    .any(|p| n.starts_with(p))
}

/// Constat brut : flux, ligne et colonne (base 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Found {
    pub kind: Kinds,
    pub line: usize,
    pub column: usize,
}

thread_local! {
    /// Dernier fichier analysé : empreinte du code et constats des dix flux.
    static CACHE: RefCell<Option<(u64, Vec<Found>)>> = const { RefCell::new(None) };
}

fn fingerprint(code: &str) -> u64 {
    let mut h = DefaultHasher::new();
    code.hash(&mut h);
    h.finish()
}

fn all_found(code: &str, tree: &Tree, lang: Language) -> Vec<Found> {
    let ext = summary::current();
    // Les résumés du projet et le module changent le résultat : ils font
    // partie de la clé.
    let key = fingerprint(code)
        ^ ext
            .as_ref()
            .map_or(0, |c| fingerprint(&c.module) ^ c.sums.id().rotate_left(32))
        ^ (lang as u64).rotate_left(48);
    if let Some(found) = CACHE.with_borrow(|c| {
        c.as_ref()
            .filter(|(k, _)| *k == key)
            .map(|(_, f)| f.clone())
    }) {
        return found;
    }
    let found = match lang {
        Language::Python => python::analyze(code, tree, ext),
        Language::JavaScript | Language::TypeScript => js::analyze(code, tree, ext),
        Language::Java => java::analyze(code, tree, ext),
        Language::Go => go::analyze(code, tree, ext),
        Language::CSharp => cs::analyze(code, tree, ext),
        Language::Php => php::analyze(code, tree, ext),
        _ => Vec::new(),
    };
    CACHE.with_borrow_mut(|c| *c = Some((key, found.clone())));
    found
}

/// Constats d'un flux (Python, JavaScript, TypeScript).
pub fn check(code: &str, tree: Option<&Tree>, lang: Language, flow: &Flow) -> Vec<Issue> {
    let Some(tree) = tree else {
        return Vec::new();
    };
    all_found(code, tree, lang)
        .into_iter()
        .filter(|f| f.kind == flow.kind)
        .map(|f| Issue {
            rule: flow.rule.to_string(),
            category: Category::Security,
            severity: flow.severity.clone(),
            message: flow.msg.to_string(),
            line: f.line,
            column: f.column,
        })
        .collect()
}
