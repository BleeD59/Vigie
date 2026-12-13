//! Textes français des règles : un titre clair, pourquoi c'est un problème et
//! comment le corriger. Le message du moteur reste affiché à côté : il porte
//! le détail de chaque relevé (valeur mesurée, paquet, version…).
//!
//! Une règle absente d'ici (règle personnelle, nouvelle règle du catalogue)
//! garde un titre tiré de son identifiant et le message du moteur.

use std::collections::HashMap;
use std::sync::LazyLock;

/// Textes d'une règle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleText {
    pub title: &'static str,
    /// Pourquoi c'est un problème, en une ou deux phrases.
    pub why: &'static str,
    /// Comment le corriger.
    pub fix: &'static str,
}

/// Textes chargés une fois depuis `rule_texts.toml` (embarqué). Les chaînes
/// vivent toute la durée du programme : elles sont rendues `'static` une fois
/// pour toutes, ce qui garde `RuleText` copiable.
static TEXTS: LazyLock<HashMap<&'static str, RuleText>> = LazyLock::new(|| {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Entry {
        title: String,
        why: String,
        fix: String,
    }
    let leak = |s: String| -> &'static str { Box::leak(s.into_boxed_str()) };
    match toml::from_str::<HashMap<String, Entry>>(include_str!("rule_texts.toml")) {
        Ok(entries) => entries
            .into_iter()
            .map(|(id, e)| {
                (
                    leak(id),
                    RuleText {
                        title: leak(e.title),
                        why: leak(e.why),
                        fix: leak(e.fix),
                    },
                )
            })
            .collect(),
        // Fichier embarqué : une erreur est un défaut de construction, détecté
        // par le test `texts_file_is_valid`.
        Err(err) => {
            log::error!("[rule_text] rule_texts.toml invalide : {err}");
            HashMap::new()
        }
    }
});

/// Titre français d'une règle, ou titre tiré de son identifiant.
pub fn rule_title(id: &str) -> String {
    rule_text(id).map_or_else(|| super::humanize_rule(id), |text| text.title.to_owned())
}

/// Textes français d'une règle connue.
pub fn rule_text(id: &str) -> Option<RuleText> {
    TEXTS.get(id).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texts_file_is_valid() {
        let parsed: HashMap<String, toml::Value> =
            toml::from_str(include_str!("rule_texts.toml")).expect("rule_texts.toml");
        assert_eq!(parsed.len(), TEXTS.len());
        assert!(TEXTS.len() > 100);
        let text = rule_text("nosql_injection").expect("texte");
        assert!(text.why.contains("{\"$ne\": null}"));
    }

    #[test]
    fn known_rules_have_french_texts() {
        let text = rule_text("sql-string-format").unwrap();
        assert!(text.title.starts_with("Requête SQL"));
        assert!(!text.why.is_empty() && !text.fix.is_empty());
        assert_eq!(rule_title("long-line"), "Ligne trop longue");
    }

    #[test]
    fn unknown_rules_fall_back_to_their_id() {
        assert_eq!(rule_title("ma-regle-perso"), "Ma regle perso");
    }

    /// Toutes les règles du moteur (catalogue intégré) ont un texte français.
    #[test]
    fn every_engine_rule_is_translated() {
        let missing: Vec<String> = vigie_engine::dsl::builtin_rules()
            .into_iter()
            .chain(vigie_engine::rules::extra_rules())
            .map(|rule| rule.id.to_string())
            .filter(|id| rule_text(id).is_none())
            .collect();
        assert!(
            missing.is_empty(),
            "règles sans texte français : {missing:?}"
        );
    }
}
