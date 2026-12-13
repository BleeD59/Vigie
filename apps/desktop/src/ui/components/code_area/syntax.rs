use super::*;

/// Coloration simple, ligne par ligne : commentaires, chaînes, nombres, mots-clés.
#[derive(Clone, Debug, Default)]
pub(super) struct Syntax {
    pub(super) line_comment: &'static str,
    pub(super) keywords: &'static [&'static str],
}

/// Mots du langage des règles `.herald` (éditeur de règles).
pub(super) const VIGIE_KEYWORDS: &[&str] = &[
    "and", "constant", "dynamic", "fail", "find", "is", "match", "matches", "measure", "message",
    "meta", "not", "or", "pass", "rule", "severity", "tests", "type", "use", "when",
];

pub(super) const KEYWORDS: &[&str] = &[
    "abstract",
    "and",
    "as",
    "async",
    "await",
    "break",
    "case",
    "catch",
    "class",
    "const",
    "continue",
    "crate",
    "def",
    "default",
    "defer",
    "del",
    "do",
    "elif",
    "else",
    "enum",
    "except",
    "export",
    "extends",
    "false",
    "False",
    "final",
    "finally",
    "fn",
    "for",
    "from",
    "func",
    "function",
    "go",
    "if",
    "impl",
    "implements",
    "import",
    "in",
    "interface",
    "is",
    "let",
    "lambda",
    "loop",
    "match",
    "mod",
    "module",
    "mut",
    "new",
    "nil",
    "None",
    "not",
    "null",
    "or",
    "package",
    "pass",
    "private",
    "protected",
    "pub",
    "public",
    "raise",
    "return",
    "self",
    "Self",
    "static",
    "struct",
    "super",
    "switch",
    "this",
    "throw",
    "throws",
    "trait",
    "true",
    "True",
    "try",
    "type",
    "typeof",
    "use",
    "val",
    "var",
    "void",
    "where",
    "while",
    "with",
    "yield",
];

impl Syntax {
    pub(super) fn for_path(path: &str) -> Self {
        let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
        let ext = name.rsplit_once('.').map_or("", |(_, ext)| ext);
        let hash = matches!(
            ext,
            "py" | "rb"
                | "sh"
                | "bash"
                | "zsh"
                | "yml"
                | "yaml"
                | "toml"
                | "pl"
                | "r"
                | "ex"
                | "exs"
                | "conf"
                | "ini"
                | "mk"
        ) || name == "dockerfile"
            || name == "makefile"
            || name.starts_with(".env");
        let plain = matches!(
            ext,
            "md" | "txt" | "json" | "lock" | "csv" | "svg" | "xml" | "html"
        );
        Self {
            line_comment: if plain {
                ""
            } else if hash {
                "#"
            } else if matches!(ext, "sql" | "lua" | "hs") {
                "--"
            } else {
                "//"
            },
            keywords: if plain {
                &[]
            } else if ext == "herald" {
                VIGIE_KEYWORDS
            } else {
                KEYWORDS
            },
        }
    }

    /// Plages `(octets affichés, couleur)` d'une ligne affichée.
    pub(super) fn highlight(&self, line: &str, theme: &Theme) -> Vec<(Range<usize>, Hsla)> {
        let mut spans = Vec::new();
        let bytes = line.as_bytes();
        let mut i = 0;
        while i < line.len() {
            let rest = &line[i..];
            if !self.line_comment.is_empty() && rest.starts_with(self.line_comment) {
                spans.push((i..line.len(), theme.code_comment));
                break;
            }
            if rest.starts_with("/*") && self.line_comment == "//" {
                let end = rest.find("*/").map_or(line.len(), |e| i + e + 2);
                spans.push((i..end, theme.code_comment));
                i = end;
                continue;
            }
            let c = rest.chars().next().unwrap_or(' ');
            if matches!(c, '"' | '\'' | '`') && !self.keywords.is_empty() {
                // Apostrophe dans un mot (durée de vie Rust, anglais) : pas une chaîne.
                let after_word =
                    i > 0 && char_kind(line[..i].chars().last().unwrap_or(' ')) == CharKind::Word;
                if !(c == '\'' && after_word) {
                    let mut end = i + 1;
                    let mut escaped = false;
                    while end < line.len() {
                        let b = bytes[end];
                        if escaped {
                            escaped = false;
                        } else if b == b'\\' {
                            escaped = true;
                        } else if b == c as u8 {
                            end += 1;
                            break;
                        }
                        end += 1;
                    }
                    let end = end.min(line.len());
                    // Repli sur une frontière de caractère.
                    let end = (end..=line.len())
                        .find(|e| line.is_char_boundary(*e))
                        .unwrap_or(line.len());
                    spans.push((i..end, theme.code_string));
                    i = end;
                    continue;
                }
            }
            if char_kind(c) == CharKind::Word {
                let len = rest
                    .char_indices()
                    .find(|(_, ch)| char_kind(*ch) != CharKind::Word)
                    .map_or(rest.len(), |(ix, _)| ix);
                let word = &rest[..len];
                let starts_with_digit = word.chars().next().is_some_and(|d| d.is_ascii_digit());
                if starts_with_digit {
                    spans.push((i..i + len, theme.code_number));
                } else if self.keywords.contains(&word) {
                    spans.push((i..i + len, theme.code_keyword));
                }
                i += len;
                continue;
            }
            i += c.len_utf8();
        }
        spans
    }
}
