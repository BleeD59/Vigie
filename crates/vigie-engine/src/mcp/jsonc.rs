//! JSONC de VS Code : commentaires et virgules finales retirés hors des chaînes.

/// Retire les commentaires `//` et `/* */` et les virgules finales (JSONC de
/// VS Code), sans toucher au contenu des chaînes. Les sauts de ligne sont
/// conservés pour garder les numéros de ligne.
pub fn strip_jsonc(text: &str) -> String {
    trailing_commas(&comments(text))
}

/// Recopie le caractère `chars[i]` d'une chaîne JSON (et le suivant s'il est
/// échappé) ; rend la position suivante et si la chaîne continue.
pub(super) fn copy_in_string(chars: &[char], i: usize, out: &mut String) -> (usize, bool) {
    let c = chars[i];
    out.push(c);
    if c == '\\' && i + 1 < chars.len() {
        out.push(chars[i + 1]);
        return (i + 2, true);
    }
    (i + 1, c != '"')
}

/// Retire les commentaires hors des chaînes JSON.
pub(super) fn comments(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let (mut i, mut in_str) = (0, false);
    while i < chars.len() {
        if in_str {
            (i, in_str) = copy_in_string(&chars, i, &mut out);
            continue;
        }
        let c = chars[i];
        match (c, chars.get(i + 1)) {
            ('/', Some('/')) => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            ('/', Some('*')) => i = skip_block_comment(&chars, i + 2, &mut out),
            _ => {
                in_str = c == '"';
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

/// Saute un commentaire `/* … */` commencé avant `i` ; garde ses sauts de
/// ligne. Rend la position qui suit le commentaire.
pub(super) fn skip_block_comment(chars: &[char], mut i: usize, out: &mut String) -> usize {
    while i < chars.len() && !(chars[i] == '*' && chars.get(i + 1) == Some(&'/')) {
        if chars[i] == '\n' {
            out.push('\n');
        }
        i += 1;
    }
    i + 2
}

pub(super) fn trailing_commas(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let (mut i, mut in_str) = (0, false);
    while i < chars.len() {
        if in_str {
            (i, in_str) = copy_in_string(&chars, i, &mut out);
            continue;
        }
        let c = chars[i];
        let closes = || {
            let next = chars[i + 1..].iter().find(|ch| !ch.is_whitespace());
            matches!(next, Some('}') | Some(']'))
        };
        if c == ',' && closes() {
            i += 1;
            continue;
        }
        in_str = c == '"';
        out.push(c);
        i += 1;
    }
    out
}
