pub mod date;

/// Valeur d'un résultat dont l'échec n'empêche pas l'analyse de continuer :
/// l'erreur est journalisée (façade `log`) avec son contexte, puis la valeur
/// par défaut est rendue. Évite qu'un fichier illisible disparaisse sans trace.
pub fn or_warn<T: Default, E: std::fmt::Display>(result: Result<T, E>, context: &str) -> T {
    warn_err(result, context).unwrap_or_default()
}

/// JSON désérialisé, ou la valeur par défaut après journalisation de l'erreur.
pub fn json_or_warn<T: serde::de::DeserializeOwned + Default>(text: &str, context: &str) -> T {
    or_warn(serde_json::from_str(text), context)
}

/// Comme [`or_warn`], mais rend `None` en cas d'échec.
pub fn warn_err<T, E: std::fmt::Display>(result: Result<T, E>, context: &str) -> Option<T> {
    result.map_err(|err| log::warn!("{context} : {err}")).ok()
}
