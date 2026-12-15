//! Rattachement de chaque constat à une phase d'audit Vigie.
//!
//! | Phase | Contenu |
//! |---|---|
//! | 0 | Cartographie (pile, points d'entrée) |
//! | 1 | Secrets (fichiers et historique git) |
//! | 2 | Dépendances et chaîne d'approvisionnement |
//! | 3 | Analyse statique du code et de l'infrastructure (SAST / IaC) |
//! | 4 | Contrôle d'accès (authentification, autorisation, RLS, règles Firebase) |
//! | 5 | Tests dynamiques (DAST, cible autorisée uniquement) |
//! | 6 | Applications LLM et serveurs MCP |
//!
//! Les relevés de qualité (lisibilité, complexité, tests, git) ne relèvent
//! d'aucune phase de sécurité : ils sont rangés à part ([`Phase::Quality`]).

use serde::{Deserialize, Serialize};

use crate::category::Category;
use crate::secrets::SECRET_RULES;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Phase {
    Cartography,
    Secrets,
    SupplyChain,
    Sast,
    AccessControl,
    Dast,
    Llm,
    Quality,
}

impl Phase {
    pub const SECURITY: [Phase; 7] = [
        Phase::Cartography,
        Phase::Secrets,
        Phase::SupplyChain,
        Phase::Sast,
        Phase::AccessControl,
        Phase::Dast,
        Phase::Llm,
    ];

    /// Numéro de la phase (`None` pour la qualité).
    pub const fn number(self) -> Option<u8> {
        match self {
            Phase::Cartography => Some(0),
            Phase::Secrets => Some(1),
            Phase::SupplyChain => Some(2),
            Phase::Sast => Some(3),
            Phase::AccessControl => Some(4),
            Phase::Dast => Some(5),
            Phase::Llm => Some(6),
            Phase::Quality => None,
        }
    }

    pub fn from_number(n: u8) -> Option<Phase> {
        Phase::SECURITY.into_iter().find(|p| p.number() == Some(n))
    }

    pub const fn label(self) -> &'static str {
        match self {
            Phase::Cartography => "Phase 0 — Cartographie",
            Phase::Secrets => "Phase 1 — Secrets",
            Phase::SupplyChain => "Phase 2 — Dépendances et chaîne d'approvisionnement",
            Phase::Sast => "Phase 3 — Code et infrastructure (SAST / IaC)",
            Phase::AccessControl => "Phase 4 — Contrôle d'accès",
            Phase::Dast => "Phase 5 — Tests dynamiques (DAST)",
            Phase::Llm => "Phase 6 — LLM et MCP",
            Phase::Quality => "Qualité du code (hors sécurité)",
        }
    }
}

/// Règles de contrôle d'accès (phase 4), en plus des préfixes `supabase-`,
/// `firebase-`, `auth-` et `idor-`.
const ACCESS_CONTROL: &[&str] = &[
    "client-side-authorization",
    "fail-open-auth",
    "jwt-decode-without-verify",
    "missing-auth-guard",
    "jwt-none-algorithm",
    "jwt-no-verify",
    "cors-wildcard",
    "cors-allow-all",
];

/// Règles de chaîne d'approvisionnement hors catégorie `dependencies`.
const SUPPLY_CHAIN: &[&str] = &[
    "hallucinated-package",
    "typosquatted-package",
    "install-script",
    "dependency-from-url",
    "missing-lockfile",
    "uncommitted-lockfile",
    "vulnerable-dependency",
];

/// Phase d'un constat, d'après sa règle et sa catégorie.
pub fn phase_of(rule: &str, category: Category) -> Phase {
    if SECRET_RULES.contains(&rule)
        || rule == "supabase-service-role-public-env"
        || rule.starts_with("gitleaks:")
        || rule.starts_with("trufflehog:")
    {
        return Phase::Secrets;
    }
    if SUPPLY_CHAIN.contains(&rule) || category == Category::Dependencies {
        return Phase::SupplyChain;
    }
    if rule.starts_with("dast-") || rule.starts_with("zap:") || rule.starts_with("nuclei:") {
        return Phase::Dast;
    }
    if rule.starts_with("llm-") || rule.starts_with("mcp-") || rule.starts_with("prompt-") {
        return Phase::Llm;
    }
    if ACCESS_CONTROL.contains(&rule)
        || ["supabase-", "firebase-", "auth-", "idor-"]
            .iter()
            .any(|p| rule.starts_with(p))
    {
        return Phase::AccessControl;
    }
    match category {
        Category::Security | Category::Devops => Phase::Sast,
        _ => Phase::Quality,
    }
}

/// Lit une sélection de phases : `0-6`, `1,2,4`, `1-3,6`.
pub fn parse_selection(text: &str) -> Result<Vec<Phase>, String> {
    let mut out = Vec::new();
    for part in text.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (a, b) = match part.split_once('-') {
            Some((a, b)) => (a.trim(), b.trim()),
            None => (part, part),
        };
        let parse = |s: &str| {
            s.parse::<u8>()
                .ok()
                .filter(|n| *n <= 6)
                .ok_or_else(|| format!("phase invalide : `{s}` (attendu 0 à 6)"))
        };
        let (a, b) = (parse(a)?, parse(b)?);
        if a > b {
            return Err(format!("intervalle de phases invalide : `{part}`"));
        }
        for n in a..=b {
            let Some(phase) = Phase::from_number(n) else {
                return Err(format!("phase inconnue : {n}"));
            };
            if !out.contains(&phase) {
                out.push(phase);
            }
        }
    }
    if out.is_empty() {
        return Err("aucune phase sélectionnée".into());
    }
    out.sort();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_map_to_the_expected_phase() {
        assert_eq!(
            phase_of("secret-detected", Category::Security),
            Phase::Secrets
        );
        assert_eq!(
            phase_of("vulnerable-dependency", Category::Dependencies),
            Phase::SupplyChain
        );
        assert_eq!(
            phase_of("supabase-table-without-rls", Category::Security),
            Phase::AccessControl
        );
        assert_eq!(
            phase_of("sql-string-format", Category::Security),
            Phase::Sast
        );
        assert_eq!(phase_of("long-line", Category::Quality), Phase::Quality);
    }

    #[test]
    fn selection_accepts_ranges_and_lists() {
        assert_eq!(parse_selection("0-6").unwrap().len(), 7);
        assert_eq!(
            parse_selection("1,4-4,2").unwrap(),
            vec![Phase::Secrets, Phase::SupplyChain, Phase::AccessControl]
        );
        assert!(parse_selection("7").is_err());
        assert!(parse_selection("3-1").is_err());
    }
}
