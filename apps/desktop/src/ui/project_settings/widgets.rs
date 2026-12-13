//! Éléments des réglages du projet : puces, aperçu du fichier, coloration JSON.

use super::*;

/// Règles proposées pour `query` : l'identifiant exact d'abord, puis ceux qui
/// commencent par la saisie, puis ceux qui la contiennent (identifiant ou
/// titre). Sans les règles de `exclude`, au plus [`SUGGESTIONS`].
pub(in crate::ui) fn suggest_rules<'a>(
    known: &'a [String],
    query: &str,
    exclude: &[String],
) -> Vec<&'a str> {
    let query = query.trim().to_lowercase();
    if query.is_empty() {
        return Vec::new();
    }
    let mut ranked: Vec<(u8, &str)> = known
        .iter()
        .filter(|id| !exclude.contains(id))
        .filter_map(|id| {
            let lower = id.to_lowercase();
            let rank = if lower == query {
                0
            } else if lower.starts_with(&query) {
                1
            } else if lower.contains(&query) {
                2
            } else if crate::model::rule_title(id).to_lowercase().contains(&query) {
                3
            } else {
                return None;
            };
            Some((rank, id.as_str()))
        })
        .collect();
    ranked.sort();
    ranked
        .into_iter()
        .take(SUGGESTIONS)
        .map(|(_, id)| id)
        .collect()
}

/// Pastille d'un réglage, avec × pour le retirer.
pub(in crate::ui) fn chip(
    id: impl Into<gpui::ElementId>,
    label: String,
    removing: Removing,
    mono: bool,
    theme: Theme,
    cx: &mut Context<VigieApp>,
) -> AnyElement {
    div()
        .flex()
        .items_center()
        .gap(metrics::SPACE_2)
        .pl(metrics::SPACE_3)
        .pr(metrics::SPACE_1)
        .py(px(3.))
        .rounded_full()
        .bg(theme.bg_hover)
        .border_1()
        .border_color(theme.border_soft)
        .text_size(metrics::TEXT_SM)
        .child(
            div()
                .when(mono, |this| this.font_family(fonts::MONO))
                .child(label),
        )
        .child(
            div()
                .id(id)
                .size(px(18.))
                .rounded_full()
                .flex()
                .items_center()
                .justify_center()
                .cursor_pointer()
                .hover(|style| style.bg(theme.border_soft))
                .on_click(
                    cx.listener(move |app, _, _, cx| app.remove_setting(removing.clone(), cx)),
                )
                .child(Icon::new(IconName::Close, theme.ink_muted).size(px(10.))),
        )
        .into_any_element()
}

pub(in crate::ui) fn pill(
    id: impl Into<gpui::ElementId>,
    label: &'static str,
    adding: Adding,
    theme: Theme,
    cx: &mut Context<VigieApp>,
) -> impl IntoElement {
    div()
        .id(id)
        .px(metrics::SPACE_3)
        .py(px(5.))
        .rounded_full()
        .border_1()
        .border_dashed()
        .border_color(theme.border)
        .bg(theme.bg_surface)
        .text_size(metrics::TEXT_SM)
        .text_color(theme.ink_muted)
        .cursor_pointer()
        .hover(|style| style.bg(theme.bg_hover).text_color(theme.ink))
        .on_click(cx.listener(move |app, _, window, cx| app.start_adding(adding, window, cx)))
        .child(label)
}

/// Le fichier, numéroté et coloré, avec une note au bout des lignes connues.
pub(in crate::ui) fn file_view(text: &str, theme: Theme) -> impl IntoElement {
    div()
        .py(metrics::SPACE_3)
        .flex()
        .flex_col()
        .font_family(fonts::MONO)
        .text_size(metrics::TEXT_BASE)
        .children(text.lines().enumerate().map(|(ix, line)| {
            div()
                .flex()
                .items_center()
                .min_h(px(24.))
                .child(
                    div()
                        .w(GUTTER_W)
                        .flex_none()
                        .pr(metrics::SPACE_3)
                        .flex()
                        .justify_end()
                        .text_color(theme.ink_soft.opacity(0.7))
                        .child((ix + 1).to_string()),
                )
                .child(
                    div()
                        .flex()
                        .whitespace_nowrap()
                        .children(json_spans(line).into_iter().map(|(span, kind)| {
                            div()
                                .text_color(span_color(kind, theme))
                                .child(span.to_owned())
                        })),
                )
                .children(line_note(line).map(|note| {
                    div()
                        .ml(metrics::SPACE_5)
                        .font_family(fonts::SANS)
                        .text_size(metrics::TEXT_SM)
                        .text_color(theme.ink_soft)
                        .child(note)
                }))
        }))
}

pub(in crate::ui) fn span_color(kind: Span, theme: Theme) -> Hsla {
    match kind {
        Span::Key => theme.accent_text,
        Span::Str => theme.success,
        Span::Num => theme.warning,
        Span::Punct => theme.ink_muted,
    }
}

/// Découpe une ligne JSON en morceaux colorés (clé, chaîne, nombre, reste).
pub(in crate::ui) fn json_spans(line: &str) -> Vec<(&str, Span)> {
    let bytes = line.as_bytes();
    let mut spans = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b.is_ascii_digit() || b == b'-' {
            if start < i {
                spans.push((&line[start..i], Span::Punct));
            }
            let begin = i;
            let kind = if b == b'"' {
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    i += if bytes[i] == b'\\' { 2 } else { 1 };
                }
                i = (i + 1).min(bytes.len());
                // Une chaîne suivie de « : » est une clé.
                if line[i..].trim_start().starts_with(':') {
                    Span::Key
                } else {
                    Span::Str
                }
            } else {
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                    i += 1;
                }
                Span::Num
            };
            spans.push((&line[begin..i], kind));
            start = i;
        } else {
            i += 1;
        }
    }
    if start < line.len() {
        spans.push((&line[start..], Span::Punct));
    }
    spans
}

/// Note affichée au bout d'une ligne qui porte un réglage connu.
pub(in crate::ui) fn line_note(line: &str) -> Option<String> {
    let key = line.trim_start().strip_prefix('"')?.split('"').next()?;
    match key {
        "ignore" => Some("← fichiers et dossiers non analysés".to_owned()),
        "disable" => Some("← règles désactivées".to_owned()),
        "rules" | "thresholds" => None,
        _ => THRESHOLDS
            .iter()
            .find(|t| t.0 == key)
            .map(|&(_, label, default)| format!("← {label} ({default} par défaut)")),
    }
}

/// Ajoute un réglage au JSON du fichier ; rend le nouveau contenu.
pub(in crate::ui) fn add_setting(
    text: &str,
    adding: Adding,
    value: &str,
) -> Result<String, String> {
    if value.is_empty() {
        return Err("Écris une valeur avant d'ajouter.".to_owned());
    }
    let mut root: Value = serde_json::from_str(text).map_err(|err| {
        format!(
            "Le fichier est invalide (ligne {}) : corrige-le d'abord dans l'éditeur.",
            err.line()
        )
    })?;
    let object = root
        .as_object_mut()
        .ok_or("Le fichier doit contenir un objet JSON { … }.")?;
    match adding {
        Adding::Ignore => push_unique(object, &["ignore"], value)?,
        Adding::Rule => push_unique(object, &["rules", "disable"], value)?,
        Adding::Threshold(Some(key)) => {
            let number: u64 = value
                .parse()
                .map_err(|_| "Le seuil doit être un nombre entier, ex. 800.".to_owned())?;
            let thresholds = object
                .entry("thresholds")
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
                .ok_or("« thresholds » doit être un objet { … }.")?;
            thresholds.insert(key.to_owned(), Value::from(number));
        }
        Adding::Threshold(None) => return Err("Choisis d'abord un seuil.".to_owned()),
    }
    let mut out = serde_json::to_string_pretty(&root).map_err(|err| err.to_string())?;
    out.push('\n');
    Ok(out)
}

/// Retire un réglage du JSON ; rend le nouveau contenu.
pub(in crate::ui) fn remove_setting(text: &str, removing: &Removing) -> Result<String, String> {
    let mut root: Value = serde_json::from_str(text)
        .map_err(|err| format!("Les réglages sont invalides (ligne {}).", err.line()))?;
    let drop_from = |list: Option<&mut Value>, value: &str| {
        if let Some(items) = list.and_then(Value::as_array_mut) {
            items.retain(|item| item.as_str() != Some(value));
        }
    };
    match removing {
        Removing::Ignore(value) => drop_from(root.get_mut("ignore"), value),
        Removing::Rule(value) => drop_from(
            root.get_mut("rules")
                .and_then(|rules| rules.get_mut("disable")),
            value,
        ),
        Removing::Threshold(key) => {
            if let Some(thresholds) = root.get_mut("thresholds").and_then(Value::as_object_mut) {
                thresholds.remove(*key);
            }
        }
    }
    let mut out = serde_json::to_string_pretty(&root).map_err(|err| err.to_string())?;
    out.push('\n');
    Ok(out)
}

/// Ajoute `value` au tableau `path` (créé au besoin), sans doublon.
pub(in crate::ui) fn push_unique(
    object: &mut Map<String, Value>,
    path: &[&str],
    value: &str,
) -> Result<(), String> {
    let (last, parents) = path.split_last().ok_or("chemin vide")?;
    let mut current = object;
    for key in parents {
        current = current
            .entry(*key)
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()
            .ok_or(format!("« {key} » doit être un objet {{ … }}."))?;
    }
    let list = current
        .entry(*last)
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
        .ok_or(format!("« {last} » doit être une liste [ … ]."))?;
    if list.iter().any(|item| item.as_str() == Some(value)) {
        return Err(format!("« {value} » y est déjà."));
    }
    list.push(Value::from(value));
    Ok(())
}
