//! Curseur, sélection, déplacements et modifications avec annulation.

use super::*;

impl CodeArea {
    pub(super) fn cursor(&self) -> usize {
        if self.reversed {
            self.selected.start
        } else {
            self.selected.end
        }
    }

    pub(super) fn anchor(&self) -> usize {
        if self.reversed {
            self.selected.end
        } else {
            self.selected.start
        }
    }

    pub(super) fn select_range(&mut self, range: Range<usize>, reversed: bool) {
        self.selected = range;
        self.reversed = reversed;
    }

    /// Déplace le curseur ; avec `extend`, étend la sélection depuis l'ancre.
    pub(super) fn move_cursor(&mut self, offset: usize, extend: bool, cx: &mut Context<Self>) {
        let offset = offset.min(self.buffer.text.len());
        if extend {
            let anchor = self.anchor();
            if offset < anchor {
                self.select_range(offset..anchor, true);
            } else {
                self.select_range(anchor..offset, false);
            }
        } else {
            self.select_range(offset..offset, false);
        }
        self.last_edit = EditKind::None;
        self.autoscroll = Some(Autoscroll::Fit);
        cx.emit(CodeAreaEvent::CursorMoved);
        cx.notify();
    }

    pub(super) fn previous_boundary(&self, offset: usize) -> usize {
        self.buffer.text[..offset]
            .grapheme_indices(true)
            .next_back()
            .map_or(0, |(ix, _)| ix)
    }

    pub(super) fn next_boundary(&self, offset: usize) -> usize {
        self.buffer.text[offset..]
            .graphemes(true)
            .next()
            .map_or(self.buffer.text.len(), |g| offset + g.len())
    }

    pub(super) fn word_left(&self, offset: usize) -> usize {
        let before = &self.buffer.text[..offset];
        let mut chars = before.char_indices().rev().peekable();
        // Espaces (sans franchir plus d'un saut de ligne), puis un groupe homogène.
        while let Some((_, c)) = chars.peek() {
            if c.is_whitespace() && *c != '\n' {
                chars.next();
            } else {
                break;
            }
        }
        let Some(&(ix, first)) = chars.peek() else {
            return 0;
        };
        if first == '\n' {
            return ix;
        }
        let kind = char_kind(first);
        let mut start = ix;
        for (ix, c) in chars {
            if char_kind(c) != kind || c == '\n' {
                break;
            }
            start = ix;
        }
        start
    }

    pub(super) fn word_right(&self, offset: usize) -> usize {
        let after = &self.buffer.text[offset..];
        let mut chars = after.char_indices().peekable();
        while let Some((_, c)) = chars.peek() {
            if c.is_whitespace() && *c != '\n' {
                chars.next();
            } else {
                break;
            }
        }
        let Some(&(ix, first)) = chars.peek() else {
            return self.buffer.text.len();
        };
        if first == '\n' {
            return offset + ix + 1;
        }
        let kind = char_kind(first);
        let mut end = offset + after.len();
        for (ix, c) in chars {
            if char_kind(c) != kind || c == '\n' {
                end = offset + ix;
                break;
            }
        }
        end
    }

    pub(super) fn vertical_target(&mut self, rows: isize) -> usize {
        let (row, col) = self.buffer.point(self.cursor());
        let column = *self
            .goal_column
            .get_or_insert_with(|| display_column(self.buffer.line(row), col));
        let target = row as isize + rows;
        if target < 0 {
            return 0;
        }
        let target = target as usize;
        if target >= self.buffer.line_count() {
            return self.buffer.text.len();
        }
        let line = self.buffer.line(target);
        self.buffer.line_starts[target] + offset_for_column(line, column)
    }

    pub(super) fn move_vertically(&mut self, rows: isize, extend: bool, cx: &mut Context<Self>) {
        if !extend && !self.selected.is_empty() && rows.abs() == 1 {
            let edge = if rows < 0 {
                self.selected.start
            } else {
                self.selected.end
            };
            self.select_range(edge..edge, false);
        }
        let goal = self.goal_column;
        let target = self.vertical_target(rows);
        let goal = goal.or(self.goal_column);
        self.move_cursor(target, extend, cx);
        self.goal_column = goal;
    }

    pub(super) fn line_start_target(&self) -> usize {
        // Début intelligent : début du code, puis colonne 0.
        let (row, col) = self.buffer.point(self.cursor());
        let indent = leading_whitespace(self.buffer.line(row)).len();
        let start = self.buffer.line_starts[row];
        if col == indent { start } else { start + indent }
    }

    pub(super) fn line_end_target(&self) -> usize {
        let row = self.buffer.row_of(self.cursor());
        self.buffer.line_range(row).end
    }

    pub(super) fn page_rows(&self) -> isize {
        self.layout.as_ref().map_or(20, |layout| {
            ((layout.bounds.size.height / layout.line_height).floor() as isize - 2).max(1)
        })
    }

    // -- modifications -------------------------------------------------------

    pub(super) fn snapshot(&self) -> Snapshot {
        Snapshot {
            text: self.buffer.text.clone(),
            selection: self.selected.clone(),
            diagnostics: self.diagnostics.clone(),
        }
    }

    pub(super) fn push_undo(&mut self, kind: EditKind) {
        let coalesce = kind != EditKind::Other && kind == self.last_edit;
        if !coalesce {
            self.undo.push(self.snapshot());
            if self.undo.len() > UNDO_LIMIT {
                self.undo.remove(0);
            }
        }
        self.redo.clear();
        self.last_edit = kind;
    }

    /// Remplace `range` par `new_text`, curseur après le texte inséré.
    pub(super) fn edit(
        &mut self,
        range: Range<usize>,
        new_text: &str,
        kind: EditKind,
        cx: &mut Context<Self>,
    ) {
        let len = self.buffer.text.len();
        let range = range.start.min(len)..range.end.min(len);
        if range.is_empty() && new_text.is_empty() {
            return;
        }
        self.push_undo(kind);
        self.shift_diagnostics(&range, new_text);
        self.buffer.replace(range.clone(), new_text);
        let cursor = range.start + new_text.len();
        self.select_range(cursor..cursor, false);
        self.marked = None;
        self.goal_column = None;
        self.version += 1;
        self.autoscroll = Some(Autoscroll::Fit);
        cx.emit(CodeAreaEvent::Edited);
        cx.notify();
    }

    /// Garde les marqueurs sur leurs lignes quand des lignes sont ajoutées ou retirées au-dessus.
    pub(super) fn shift_diagnostics(&mut self, range: &Range<usize>, new_text: &str) {
        let start_row = self.buffer.row_of(range.start);
        let removed = self.buffer.text[range.clone()].matches('\n').count();
        let inserted = new_text.matches('\n').count();
        if removed == 0 && inserted == 0 {
            return;
        }
        for diagnostic in &mut self.diagnostics {
            if diagnostic.row > start_row + removed {
                diagnostic.row = diagnostic.row + inserted - removed;
            } else if diagnostic.row > start_row {
                diagnostic.row = start_row + inserted.min(diagnostic.row - start_row);
            }
        }
    }

    pub(super) fn restore(&mut self, snapshot: Snapshot, cx: &mut Context<Self>) {
        self.buffer = Buffer::new(snapshot.text);
        let end = snapshot.selection.end.min(self.buffer.text.len());
        let start = snapshot.selection.start.min(end);
        self.select_range(start..end, false);
        self.diagnostics = snapshot.diagnostics;
        self.marked = None;
        self.last_edit = EditKind::None;
        self.version += 1;
        self.autoscroll = Some(Autoscroll::Fit);
        cx.emit(CodeAreaEvent::Edited);
        cx.notify();
    }

    /// Lignes touchées par la sélection (la dernière exclue si la sélection s'arrête à sa colonne 0).
    pub(super) fn selected_rows(&self) -> Range<usize> {
        let first = self.buffer.row_of(self.selected.start);
        let (last, col) = self.buffer.point(self.selected.end);
        let last = if col == 0 && last > first {
            last - 1
        } else {
            last
        };
        first..last + 1
    }

    /// Réécrit des lignes entières et garde une sélection équivalente.
    pub(super) fn rewrite_rows(
        &mut self,
        rows: Range<usize>,
        transform: impl Fn(&str) -> String,
        cx: &mut Context<Self>,
    ) {
        let start = self.buffer.line_starts[rows.start];
        let end = self.buffer.line_range(rows.end - 1).end;
        let old = self.buffer.text[start..end].to_owned();
        let new = old
            .split('\n')
            .map(&transform)
            .collect::<Vec<_>>()
            .join("\n");
        if new == old {
            return;
        }
        let had_selection = !self.selected.is_empty();
        let (cursor_row, cursor_col) = self.buffer.point(self.cursor());
        let old_line_len = self.buffer.line(cursor_row).len();
        self.edit(start..end, &new, EditKind::Other, cx);
        if had_selection {
            let end = start + new.len();
            self.select_range(start..end, false);
        } else {
            let line = self.buffer.line_range(cursor_row);
            let delta = line.len() as isize - old_line_len as isize;
            let col = (cursor_col as isize + delta).clamp(0, line.len() as isize) as usize;
            let offset = line.start + col;
            self.select_range(offset..offset, false);
        }
        cx.notify();
    }

    // -- actions -------------------------------------------------------------
}
