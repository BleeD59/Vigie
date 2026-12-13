//! Détecteurs de secrets par fournisseur (formats publics des jetons) et
//! détection générique par entropie.
//!
//! Les formats suivent ceux documentés par les fournisseurs et repris par la
//! configuration par défaut de gitleaks (MIT), qui sert de référence croisée
//! (voir docs/VERIFICATIONS.md). Chaque détecteur exige un préfixe distinctif
//! pour limiter les faux positifs ; la détection par entropie ne s'applique
//! qu'aux valeurs affectées à un nom évocateur (`secret`, `token`, `key`…).

use std::sync::LazyLock;

use regex::Regex;

/// Gravité d'un secret détecté.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// Donne un accès direct (clé d'API, jeton, clé privée).
    Critical,
    /// Probable secret, à confirmer (entropie, contexte générique).
    Probable,
}

pub struct Detector {
    pub id: &'static str,
    pub label: &'static str,
    pub level: Level,
    /// Le secret est le groupe nommé `secret` s'il existe, sinon le match.
    pub regex: Regex,
}

fn d(id: &'static str, label: &'static str, level: Level, pattern: &str) -> Detector {
    Detector {
        id,
        label,
        level,
        regex: Regex::new(pattern).expect("motif de détecteur valide"),
    }
}

/// Détecteurs par fournisseur.
pub static DETECTORS: LazyLock<Vec<Detector>> = LazyLock::new(|| {
    use Level::*;
    vec![
        d(
            "aws-access-key",
            "Clé d'accès AWS",
            Critical,
            r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b",
        ),
        d(
            "aws-secret-key",
            "Clé secrète AWS",
            Critical,
            r#"(?i)aws_?secret_?access_?key\s*[:=]\s*["']?(?P<secret>[A-Za-z0-9/+=]{40})\b"#,
        ),
        d(
            "github-token",
            "Jeton GitHub",
            Critical,
            r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}\b",
        ),
        d(
            "github-fine-grained",
            "Jeton GitHub (fine-grained)",
            Critical,
            r"\bgithub_pat_[A-Za-z0-9_]{82}\b",
        ),
        d(
            "gitlab-token",
            "Jeton GitLab",
            Critical,
            r"\bglpat-[A-Za-z0-9_\-]{20,}\b",
        ),
        d(
            "slack-token",
            "Jeton Slack",
            Critical,
            r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b",
        ),
        d(
            "slack-webhook",
            "Webhook Slack",
            Critical,
            r"https://hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]{20,}",
        ),
        d(
            "stripe-secret-key",
            "Clé secrète Stripe",
            Critical,
            r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b",
        ),
        d(
            "google-api-key",
            "Clé d'API Google / Firebase",
            Critical,
            r"\bAIza[0-9A-Za-z_\-]{35}\b",
        ),
        d(
            "gcp-service-account",
            "Compte de service Google Cloud / Firebase Admin",
            Critical,
            r#""type"\s*:\s*"service_account""#,
        ),
        d(
            "azure-storage-key",
            "Clé de compte de stockage Azure",
            Critical,
            r"AccountKey=(?P<secret>[A-Za-z0-9+/]{86}==)",
        ),
        d(
            "openai-api-key",
            "Clé d'API OpenAI",
            Critical,
            r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}T3BlbkFJ[A-Za-z0-9_\-]{20,}\b",
        ),
        d(
            "openai-project-key",
            "Clé d'API OpenAI (projet)",
            Critical,
            r"\bsk-proj-[A-Za-z0-9_\-]{40,}\b",
        ),
        d(
            "anthropic-api-key",
            "Clé d'API Anthropic",
            Critical,
            r"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{80,}\b",
        ),
        d(
            "supabase-secret-key",
            "Clé secrète Supabase",
            Critical,
            r"\bsb_secret_[A-Za-z0-9_\-]{20,}\b",
        ),
        d(
            "npm-token",
            "Jeton npm",
            Critical,
            r"\bnpm_[A-Za-z0-9]{36}\b",
        ),
        d(
            "pypi-token",
            "Jeton PyPI",
            Critical,
            r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}\b",
        ),
        d(
            "sendgrid-api-key",
            "Clé d'API SendGrid",
            Critical,
            r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b",
        ),
        d(
            "twilio-api-key",
            "Clé d'API Twilio",
            Critical,
            r"\bSK[0-9a-f]{32}\b",
        ),
        d(
            "telegram-bot-token",
            "Jeton de bot Telegram",
            Critical,
            r"\b\d{8,10}:AA[A-Za-z0-9_\-]{33}\b",
        ),
        d(
            "mailgun-api-key",
            "Clé d'API Mailgun",
            Critical,
            r"\bkey-[0-9a-f]{32}\b",
        ),
        d(
            "shopify-token",
            "Jeton Shopify",
            Critical,
            r"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b",
        ),
        d(
            "private-key",
            "Clé privée",
            Critical,
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----",
        ),
        d(
            "url-credentials",
            "Identifiants dans une URL",
            Probable,
            r"\b[a-z][a-z0-9+.\-]*://[^/\s:@'\x22]+:(?P<secret>[^/\s@'\x22]{6,})@[A-Za-z0-9.\-]+",
        ),
    ]
});

/// JWT : `eyJ…` en trois segments.
pub static JWT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b").unwrap()
});

/// Affectation `nom = "valeur"` / `nom: valeur` dont le nom évoque un secret.
pub static ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"(?i)(?P<name>[A-Za-z0-9_.\-]*(?:secret|token|passwd|password|api[_\-]?key|apikey"#,
        r#"|access[_\-]?key|private[_\-]?key|client[_\-]?secret|auth|credential)[A-Za-z0-9_"#,
        r#".\-]*)["']?\s*(?:=|:|=>|:=)\s*["']?(?P<value>[A-Za-z0-9+/=_\-.~]{16,})["']?"#,
    ))
    .unwrap()
});

/// Valeurs manifestement factices (documentation, exemples, gabarits).
pub fn is_placeholder(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    const WORDS: &[&str] = &[
        "example",
        "exemple",
        "placeholder",
        "dummy",
        "fake",
        "sample",
        "redacted",
        "changeme",
        "your",
        "votre",
        "xxxx",
        "test",
        "todo",
        "replace",
        "insert",
        "secret_here",
        "<",
        "${",
        "{{",
        "process.env",
        "os.environ",
        "getenv",
        "env(",
        "000000",
        "123456",
        "abcdef",
    ];
    if WORDS.iter().any(|w| lower.contains(w)) {
        return true;
    }
    // Une seule classe de caractères répétée (`aaaaaaaa…`, `********`).
    let mut chars = value.chars();
    let first = chars.next();
    first.is_some() && value.chars().all(|c| Some(c) == first)
}

/// Entropie de Shannon (bits par caractère).
pub fn entropy(value: &str) -> f64 {
    let mut counts = [0usize; 256];
    let mut total = 0usize;
    for b in value.bytes() {
        counts[b as usize] += 1;
        total += 1;
    }
    if total == 0 {
        return 0.;
    }
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / total as f64;
            -p * p.log2()
        })
        .sum()
}

/// Valeur qui ressemble à un identifiant non secret (UUID, empreinte de
/// lockfile, chemin, nom de variable).
pub fn looks_benign(value: &str) -> bool {
    static UUID: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
            .unwrap()
    });
    // Empreinte d'intégrité npm (`sha512-…`).
    static INTEGRITY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^sha\d+-").unwrap());
    UUID.is_match(value)
        || INTEGRITY.is_match(value)
        || value.contains('/') && !value.contains('+')
        || value.chars().all(|c| c.is_ascii_uppercase() || c == '_')
        || value
            .chars()
            .all(|c| c.is_ascii_lowercase() || c == '_' || c == '-' || c == '.')
}

/// Rôle déclaré dans la charge utile d'un JWT (`service_role`, `anon`…).
pub fn jwt_role(token: &str) -> Option<String> {
    let payload = token.split('.').nth(1)?;
    let bytes = base64url_decode(payload)?;
    let json: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    json.get("role")?.as_str().map(str::to_owned)
}

fn base64url_decode(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buffer = 0u32;
    let mut bits = 0;
    for c in input.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            b'=' => break,
            _ => return None,
        };
        buffer = (buffer << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// Secret masqué pour le rapport : début et fin seulement.
pub fn mask(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() <= 8 {
        return "****".to_owned();
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 2..].iter().collect();
    format!("{head}…{tail} ({} caractères)", chars.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn detect(text: &str) -> Vec<&'static str> {
        DETECTORS
            .iter()
            .filter(|d| d.regex.is_match(text))
            .map(|d| d.id)
            .collect()
    }

    /// Jetons de test assemblés à l'exécution : aucun motif de secret
    /// littéral dans ce fichier source (Vigie s'audite lui-même).
    fn token(prefix: &str, body: &str, len: usize) -> String {
        format!(
            "{prefix}{}",
            body.repeat(len / body.len() + 1)[..len].to_owned()
        )
    }

    #[test]
    fn provider_formats() {
        assert_eq!(
            detect(&token("AKIA", "Z7QW4ERT9YUI3OPL", 16)),
            ["aws-access-key"]
        );
        assert_eq!(
            detect(&token("ghp_", "Zq8Lr2Vt6Wm4Kd1Ns9", 36)),
            ["github-token"]
        );
        assert_eq!(
            detect(&token("sb_secret_", "a1B2c3D4e5", 32)),
            ["supabase-secret-key"]
        );
        assert_eq!(
            detect(&token("sk-ant-api03-", "a1B2c3D4e5_f6", 90)),
            ["anthropic-api-key"]
        );
        assert_eq!(
            detect(&token("AIza", "Sy1B2c3D4e5", 35)),
            ["google-api-key"]
        );
        assert!(detect("const url = 'https://api.example.com/v2'").is_empty());
        assert!(detect(&token("ghp_", "short", 10)).is_empty());
    }

    #[test]
    fn placeholders_and_benign_values() {
        assert!(is_placeholder("your-api-key-here"));
        assert!(is_placeholder("xxxxxxxxxxxxxxxx"));
        assert!(is_placeholder("${API_KEY}"));
        assert!(!is_placeholder("a8F3kZ9qLmP2xV7w"));
        assert!(looks_benign("123e4567-e89b-12d3-a456-426614174000"));
        assert!(looks_benign("sha512-abcdefabcdef"));
        assert!(looks_benign("MY_SECRET_ENV_VAR"));
        assert!(!looks_benign("a8F3kZ9qLmP2xV7w"));
        assert!(entropy("a8F3kZ9qLmP2xV7w") > 3.5);
        assert!(entropy("aaaaaaaabbbbbbbb") < 1.5);
    }

    #[test]
    fn jwt_role_is_read_from_the_payload() {
        // {"alg":"HS256"} . {"role":"service_role","iss":"supabase"} . signature
        let header = "eyJhbGciOiJIUzI1NiJ9";
        let payload = "eyJyb2xlIjoic2VydmljZV9yb2xlIiwiaXNzIjoic3VwYWJhc2UifQ";
        let jwt = format!("{header}.{payload}.c2lnbmF0dXJlc2lnbmF0dXJl");
        assert!(JWT.is_match(&jwt));
        assert_eq!(jwt_role(&jwt).as_deref(), Some("service_role"));
    }

    #[test]
    fn masks_secrets() {
        assert_eq!(mask("abcdefghijklmnop"), "abcd…op (16 caractères)");
        assert_eq!(mask("short"), "****");
    }
}
