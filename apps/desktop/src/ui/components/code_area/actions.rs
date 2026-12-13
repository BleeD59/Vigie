//! Actions clavier de l'éditeur : déplacements, édition, presse-papiers, annulation.

use super::*;

impl CodeArea {
    pub(super) fn backspace(&mut self, _: &Backspace, _: &mut Window, cx: &mut Context<Self>) {
        if !self.selected.is_empty() {
            return self.edit(self.selected.clone(), "", EditKind::Other, cx);
        }
        let cursor = self.cursor();
        let (row, col) = self.buffer.point(cursor);
        let line = self.buffer.line(row);
        // Dans l'indentation faite d'espaces : retire une unité d'indentation.
        let start = if col > 0 && self.indent != "\t" && line[..col].bytes().all(|b| b == b' ') {
            let unit = self.indent.len().max(1);
            cursor - (((col - 1) % unit) + 1)
        } else {
            self.previous_boundary(cursor)
        };
        self.edit(start..cursor, "", EditKind::Deleting, cx);
    }

    pub(super) fn delete_word_left(
        &mut self,
        _: &DeleteWordLeft,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.selected.is_empty() {
            return self.edit(self.selected.clone(), "", EditKind::Other, cx);
        }
        let cursor = self.cursor();
        let start = self.word_left(cursor);
        self.edit(start..cursor, "", EditKind::Other, cx);
    }

    pub(super) fn delete_to_line_start(
        &mut self,
        _: &DeleteToLineStart,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.selected.is_empty() {
            return self.edit(self.selected.clone(), "", EditKind::Other, cx);
        }
        let cursor = self.cursor();
        let row = self.buffer.row_of(cursor);
        let start = self.buffer.line_starts[row];
        let start = if start == cursor {
            self.previous_boundary(cursor)
        } else {
            start
        };
        self.edit(start..cursor, "", EditKind::Other, cx);
    }

    pub(super) fn delete(&mut self, _: &Delete, _: &mut Window, cx: &mut Context<Self>) {
        if !self.selected.is_empty() {
            return self.edit(self.selected.clone(), "", EditKind::Other, cx);
        }
        let cursor = self.cursor();
        let end = self.next_boundary(cursor);
        self.edit(cursor..end, "", EditKind::Deleting, cx);
    }

    pub(super) fn left(&mut self, _: &Left, _: &mut Window, cx: &mut Context<Self>) {
        let target = if self.selected.is_empty() {
            self.previous_boundary(self.cursor())
        } else {
            self.selected.start
        };
        self.move_cursor(target, false, cx);
        self.goal_column = None;
    }

    pub(super) fn right(&mut self, _: &Right, _: &mut Window, cx: &mut Context<Self>) {
        let target = if self.selected.is_empty() {
            self.next_boundary(self.cursor())
        } else {
            self.selected.end
        };
        self.move_cursor(target, false, cx);
        self.goal_column = None;
    }

    pub(super) fn up(&mut self, _: &Up, _: &mut Window, cx: &mut Context<Self>) {
        self.move_vertically(-1, false, cx);
    }

    pub(super) fn down(&mut self, _: &Down, _: &mut Window, cx: &mut Context<Self>) {
        self.move_vertically(1, false, cx);
    }

    pub(super) fn select_left(&mut self, _: &SelectLeft, _: &mut Window, cx: &mut Context<Self>) {
        let target = self.previous_boundary(self.cursor());
        self.move_cursor(target, true, cx);
        self.goal_column = None;
    }

    pub(super) fn select_right(&mut self, _: &SelectRight, _: &mut Window, cx: &mut Context<Self>) {
        let target = self.next_boundary(self.cursor());
        self.move_cursor(target, true, cx);
        self.goal_column = None;
    }

    pub(super) fn select_up(&mut self, _: &SelectUp, _: &mut Window, cx: &mut Context<Self>) {
        self.move_vertically(-1, true, cx);
    }

    pub(super) fn select_down(&mut self, _: &SelectDown, _: &mut Window, cx: &mut Context<Self>) {
        self.move_vertically(1, true, cx);
    }

    pub(super) fn word_left_action(
        &mut self,
        _: &WordLeft,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let target = self.word_left(self.cursor());
        self.move_cursor(target, false, cx);
        self.goal_column = None;
    }

    pub(super) fn word_right_action(
        &mut self,
        _: &WordRight,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let target = self.word_right(self.cursor());
        self.move_cursor(target, false, cx);
        self.goal_column = None;
    }

    pub(super) fn select_word_left(
        &mut self,
        _: &SelectWordLeft,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let target = self.word_left(self.cursor());
        self.move_cursor(target, true, cx);
        self.goal_column = None;
    }

    pub(super) fn select_word_right(
        &mut self,
        _: &SelectWordRight,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let target = self.word_right(self.cursor());
        self.move_cursor(target, true, cx);
        self.goal_column = None;
    }

    pub(super) fn line_start(&mut self, _: &LineStart, _: &mut Window, cx: &mut Context<Self>) {
        let target = self.line_start_target();
        self.move_cursor(target, false, cx);
        self.goal_column = None;
    }

    pub(super) fn line_end(&mut self, _: &LineEnd, _: &mut Window, cx: &mut Context<Self>) {
        let target = self.line_end_target();
        self.move_cursor(target, false, cx);
        self.goal_column = None;
    }

    pub(super) fn select_line_start(
        &mut self,
        _: &SelectLineStart,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let target = self.line_start_target();
        self.move_cursor(target, true, cx);
        self.goal_column = None;
    }

    pub(super) fn select_line_end(
        &mut self,
        _: &SelectLineEnd,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let target = self.line_end_target();
        self.move_cursor(target, true, cx);
        self.goal_column = None;
    }

    pub(super) fn doc_start(&mut self, _: &DocStart, _: &mut Window, cx: &mut Context<Self>) {
        self.move_cursor(0, false, cx);
        self.goal_column = None;
    }

    pub(super) fn doc_end(&mut self, _: &DocEnd, _: &mut Window, cx: &mut Context<Self>) {
        self.move_cursor(self.buffer.text.len(), false, cx);
        self.goal_column = None;
    }

    pub(super) fn select_doc_start(
        &mut self,
        _: &SelectDocStart,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.move_cursor(0, true, cx);
    }

    pub(super) fn select_doc_end(
        &mut self,
        _: &SelectDocEnd,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.move_cursor(self.buffer.text.len(), true, cx);
    }

    pub(super) fn page_up(&mut self, _: &PageUp, _: &mut Window, cx: &mut Context<Self>) {
        let rows = self.page_rows();
        self.move_vertically(-rows, false, cx);
    }

    pub(super) fn page_down(&mut self, _: &PageDown, _: &mut Window, cx: &mut Context<Self>) {
        let rows = self.page_rows();
        self.move_vertically(rows, false, cx);
    }

    pub(super) fn select_all(&mut self, _: &SelectAll, _: &mut Window, cx: &mut Context<Self>) {
        self.select_range(0..self.buffer.text.len(), false);
        cx.emit(CodeAreaEvent::CursorMoved);
        cx.notify();
    }

    pub(super) fn newline(&mut self, _: &Newline, _: &mut Window, cx: &mut Context<Self>) {
        let cursor = self.selected.start;
        let (row, col) = self.buffer.point(cursor);
        let line = self.buffer.line(row);
        let mut indent = leading_whitespace(line).to_owned();
        indent.truncate(indent.len().min(col));
        let before = line[..col].trim_end();
        if before.ends_with(['{', '(', '['])
            || (self.syntax.line_comment == "#" && before.ends_with(':'))
        {
            indent.push_str(&self.indent);
        }
        let text = format!("\n{indent}");
        self.edit(self.selected.clone(), &text, EditKind::Other, cx);
    }

    pub(super) fn indent_action(&mut self, _: &Indent, _: &mut Window, cx: &mut Context<Self>) {
        let rows = self.selected_rows();
        if self.selected.is_empty() || rows.len() == 1 && !self.selection_spans_line() {
            let unit = if self.indent == "\t" {
                "\t".to_owned()
            } else {
                let (row, col) = self.buffer.point(self.cursor());
                let column = display_column(self.buffer.line(row), col);
                let width = self.indent.len().max(1);
                " ".repeat(width - column % width)
            };
            return self.edit(self.selected.clone(), &unit, EditKind::Other, cx);
        }
        let unit = self.indent.clone();
        self.rewrite_rows(
            rows,
            |line| {
                if line.trim().is_empty() {
                    line.to_owned()
                } else {
                    format!("{unit}{line}")
                }
            },
            cx,
        );
    }

    pub(super) fn selection_spans_line(&self) -> bool {
        self.buffer.text[self.selected.clone()].contains('\n')
    }

    pub(super) fn outdent(&mut self, _: &Outdent, _: &mut Window, cx: &mut Context<Self>) {
        let rows = self.selected_rows();
        let width = self.indent.len().max(1);
        self.rewrite_rows(
            rows,
            |line| {
                if let Some(rest) = line.strip_prefix('\t') {
                    return rest.to_owned();
                }
                let spaces = line.len() - line.trim_start_matches(' ').len();
                line[spaces.min(width)..].to_owned()
            },
            cx,
        );
    }

    pub(super) fn toggle_comment(
        &mut self,
        _: &ToggleComment,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let prefix = self.syntax.line_comment;
        if prefix.is_empty() {
            return;
        }
        let rows = self.selected_rows();
        let all_commented = rows.clone().all(|row| {
            let line = self.buffer.line(row).trim_start();
            line.is_empty() || line.starts_with(prefix)
        });
        // Commentaire posé à l'indentation la plus faible du bloc.
        let column = rows
            .clone()
            .filter(|&row| !self.buffer.line(row).trim().is_empty())
            .map(|row| leading_whitespace(self.buffer.line(row)).len())
            .min()
            .unwrap_or(0);
        self.rewrite_rows(
            rows,
            |line| {
                if line.trim().is_empty() {
                    return line.to_owned();
                }
                if all_commented {
                    let indent = leading_whitespace(line);
                    let rest = &line[indent.len()..];
                    let rest = rest.strip_prefix(prefix).unwrap_or(rest);
                    let rest = rest.strip_prefix(' ').unwrap_or(rest);
                    format!("{indent}{rest}")
                } else {
                    let at = column.min(line.len());
                    format!("{}{prefix} {}", &line[..at], &line[at..])
                }
            },
            cx,
        );
    }

    pub(super) fn delete_line(&mut self, _: &DeleteLine, _: &mut Window, cx: &mut Context<Self>) {
        let rows = self.selected_rows();
        let start = self.buffer.line_starts[rows.start];
        let end = self
            .buffer
            .line_starts
            .get(rows.end)
            .copied()
            .unwrap_or(self.buffer.text.len());
        // Dernière ligne : retire aussi le saut de ligne qui la précède.
        let start = if end == self.buffer.text.len() && start > 0 {
            start - 1
        } else {
            start
        };
        self.edit(start..end, "", EditKind::Other, cx);
    }

    /// Texte copié : la sélection, ou la ligne entière sans sélection.
    pub(super) fn copied_range(&self) -> (Range<usize>, bool) {
        if !self.selected.is_empty() {
            return (self.selected.clone(), false);
        }
        let row = self.buffer.row_of(self.cursor());
        let start = self.buffer.line_starts[row];
        let end = self
            .buffer
            .line_starts
            .get(row + 1)
            .copied()
            .unwrap_or(self.buffer.text.len());
        (start..end, true)
    }

    pub(super) fn copy(&mut self, _: &Copy, _: &mut Window, cx: &mut Context<Self>) {
        let (range, whole_line) = self.copied_range();
        let mut text = self.buffer.text[range].to_owned();
        if whole_line && !text.ends_with('\n') {
            text.push('\n');
        }
        cx.write_to_clipboard(ClipboardItem::new_string(text));
    }

    pub(super) fn cut(&mut self, _: &Cut, _: &mut Window, cx: &mut Context<Self>) {
        let (range, whole_line) = self.copied_range();
        let mut text = self.buffer.text[range.clone()].to_owned();
        if whole_line && !text.ends_with('\n') {
            text.push('\n');
        }
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        self.edit(range, "", EditKind::Other, cx);
    }

    pub(super) fn paste(&mut self, _: &Paste, _: &mut Window, cx: &mut Context<Self>) {
        let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) else {
            return;
        };
        let text = text.replace("\r\n", "\n");
        self.edit(self.selected.clone(), &text, EditKind::Other, cx);
    }

    pub(super) fn undo_action(&mut self, _: &Undo, _: &mut Window, cx: &mut Context<Self>) {
        if let Some(snapshot) = self.undo.pop() {
            self.redo.push(self.snapshot());
            self.restore(snapshot, cx);
        }
    }

    pub(super) fn redo_action(&mut self, _: &Redo, _: &mut Window, cx: &mut Context<Self>) {
        if let Some(snapshot) = self.redo.pop() {
            self.undo.push(self.snapshot());
            self.restore(snapshot, cx);
        }
    }

    pub(super) fn save(&mut self, _: &Save, _: &mut Window, cx: &mut Context<Self>) {
        cx.emit(CodeAreaEvent::Save);
    }

    pub(super) fn cancel(&mut self, _: &Cancel, _: &mut Window, cx: &mut Context<Self>) {
        if !self.selected.is_empty() {
            let cursor = self.cursor();
            self.move_cursor(cursor, false, cx);
        }
    }

    pub(super) fn show_character_palette(
        &mut self,
        _: &ShowCharacterPalette,
        window: &mut Window,
        _: &mut Context<Self>,
    ) {
        window.show_character_palette();
    }

    // -- souris --------------------------------------------------------------
}
