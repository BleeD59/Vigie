use super::*;

#[test]
fn buffer_indexes_lines() {
    let buffer = Buffer::new("ab\n\tc\n".to_owned());
    assert_eq!(buffer.line_count(), 3);
    assert_eq!(buffer.line(1), "\tc");
    assert_eq!(buffer.line(2), "");
    assert_eq!(buffer.point(4), (1, 1));
    assert_eq!(buffer.widest, TAB_WIDTH + 1);
}

/// L'index mis à jour sur place est identique à un index recalculé, pour
/// toutes les plages et tous les remplacements de quelques textes.
#[test]
fn incremental_line_index_matches_full_reindex() {
    let texts = ["", "a", "ab\ncd\n", "\n\n", "x\ny\nz", "é\n\tû\n"];
    let inserts = ["", "k", "\n", "a\nb", "\n\n", "é\n"];
    for text in texts {
        let bounds: Vec<usize> = (0..=text.len())
            .filter(|&i| text.is_char_boundary(i))
            .collect();
        for &start in &bounds {
            for &end in bounds.iter().filter(|&&end| end >= start) {
                for insert in inserts {
                    let mut buffer = Buffer::new(text.to_owned());
                    buffer.replace(start..end, insert);
                    let expected = Buffer::new(buffer.text.clone());
                    assert_eq!(
                        buffer.line_starts, expected.line_starts,
                        "{text:?} [{start}..{end}] ← {insert:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn maps_tabs_between_content_and_display() {
    let line = "\tx";
    assert_eq!(display_offset(line, 1), TAB_WIDTH);
    assert_eq!(content_offset(line, TAB_WIDTH), 1);
    assert_eq!(content_offset(line, 1), 0);
    assert_eq!(offset_for_column(line, TAB_WIDTH + 1), 2);
}

#[test]
fn detects_indent_unit() {
    assert_eq!(detect_indent("a\n\tb\n\tc\n"), "\t");
    assert_eq!(detect_indent("a\n  b\n    c\n"), "  ");
    assert_eq!(detect_indent("a\n    b\n"), "    ");
}

#[test]
fn highlights_comments_strings_and_keywords() {
    let theme = Theme::current();
    let syntax = Syntax::for_path("src/main.rs");
    let spans = syntax.highlight("let s = \"a\"; // note", &theme);
    assert!(
        spans
            .iter()
            .any(|(r, c)| *r == (0..3) && *c == theme.code_keyword)
    );
    assert!(
        spans
            .iter()
            .any(|(r, c)| *r == (8..11) && *c == theme.code_string)
    );
    assert!(spans.iter().any(|(_, c)| *c == theme.code_comment));
    assert_eq!(Syntax::for_path("app.py").line_comment, "#");
}
