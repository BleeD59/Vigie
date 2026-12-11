//! Règles d'analyse : catalogue intégré au moteur. Les règles maintenues par
//! l'app (`rules/`, voir `local_rules`) remplacent celles de même identifiant.

use gpui::SharedString;
use vigie_engine::dsl::BuiltinRule;

use super::local_rules;
use crate::model::{Category, Rule, RuleCatalog, RuleOrigin, Severity};

/// Sources des règles actives : catalogue intégré au moteur, où les règles
/// maintenues par l'app (`rules/`) remplacent celles de même identifiant.
pub(super) fn sources() -> Vec<String> {
    local_rules::builtin_sources()
}

/// Règles personnelles activées dont la source se lit : celles que l'éditeur
/// refuse d'enregistrer ne peuvent pas arriver ici, mais une base modifiée à
/// la main ne doit pas faire échouer l'analyse.
pub(super) fn custom_sources() -> Vec<String> {
    crate::store::custom_rules()
        .into_iter()
        .filter(|rule| rule.enabled)
        .filter(|rule| vigie_engine::dsl::parse_meta(&rule.source).is_ok())
        .map(|rule| rule.source)
        .collect()
}

/// Source affichée sur l'écran « Règles » : celle que l'analyse exécute.
fn effective_source(id: &str, source: String) -> SharedString {
    local_rules::sources()
        .get(id)
        .map_or(source, |local| (*local).to_owned())
        .into()
}

/// Règles désactivées par l'utilisateur, ajoutées à `rules.disable` : le moteur
/// les ignore toutes, y compris celles écrites en Rust et le catalogue hors ligne.
pub(super) fn disabled_by_user() -> Vec<String> {
    crate::store::rule_overrides()
        .into_iter()
        .filter(|(_, enabled)| !enabled)
        .map(|(id, _)| id)
        .collect()
}

/// Catalogue affiché sur l'écran « Règles ». Bloquant : hors du fil d'interface.
pub fn catalog() -> RuleCatalog {
    let mut catalog = RuleCatalog::new(RuleOrigin::Builtin, builtin());
    catalog.apply_overrides(&crate::store::rule_overrides());
    catalog
}

/// Identifiants de toutes les règles connues : celles du moteur et les règles
/// personnelles, triés et sans doublon (autocomplétion de « désactiver une
/// règle »). Ne lit que le disque local : rapide.
pub fn known_rule_ids() -> Vec<String> {
    let mut ids: Vec<String> = vigie_engine::rules::list()
        .into_iter()
        .map(|(id, _)| id)
        .chain(crate::store::custom_rules().into_iter().map(|rule| rule.id))
        .collect();
    ids.sort();
    ids.dedup();
    ids
}

/// Règles `.herald` embarquées et règles écrites en Rust du moteur.
fn builtin() -> Vec<Rule> {
    vigie_engine::dsl::builtin_rules()
        .into_iter()
        .chain(vigie_engine::rules::extra_rules())
        .filter_map(|rule: BuiltinRule| {
            let source = effective_source(&rule.id, rule.source.to_owned());
            Some(Rule {
                id: rule.id.into(),
                category: Category::from_engine(rule.category)?,
                severity: Severity::from_engine(rule.severity),
                source,
                message: rule.message.into(),
                enabled: true,
                default_enabled: true,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_catalog_covers_every_engine_rule() {
        let engine_count = vigie_engine::rules::list().len();
        let rules = builtin();
        assert!(!rules.is_empty());
        assert_eq!(rules.len(), engine_count, "aucune catégorie inconnue");
    }
}
