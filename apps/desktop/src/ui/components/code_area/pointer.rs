//! Souris, défilement et conversions UTF-16 (saisie du système).

use super::*;

impl CodeArea {
    pub(super) fn offset_for_position(&self, position: Point<Pixels>) -> Option<usize> {
        let layout = self.layout.as_ref()?;
        let y = position.y - layout.bounds.top() + self.scroll.y;
        let row =
            ((y / layout.line_height).floor().max(0.) as usize).min(self.buffer.line_count() - 1);
        let x = position.x - layout.text_left + self.scroll.x;
        let line = self.buffer.line(row);
        let display = match layout.lines.iter().find(|(r, _)| *r == row) {
            Some((_, shaped)) => shaped.closest_index_for_x(x.max(ZERO)),
            None => {
                let column = (x / layout.char_width).round().max(0.) as usize;
                display_offset(line, offset_for_column(line, column))
            }
        };
        Some(self.buffer.line_starts[row] + content_offset(line, display))
    }

    pub(super) fn on_mouse_down(
        &mut self,
        event: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        window.focus(&self.focus_handle, cx);
        let Some(offset) = self.offset_for_position(event.position) else {
            return;
        };
        match event.click_count {
            2 => {
                let start = self.word_left(self.next_boundary(offset).min(self.buffer.text.len()));
                let start = start.min(offset);
                let end = self.word_right(start).max(offset);
                self.select_range(start..end, false);
                cx.emit(CodeAreaEvent::CursorMoved);
                cx.notify();
            }
            3 => {
                let row = self.buffer.row_of(offset);
                let start = self.buffer.line_starts[row];
                let end = self
                    .buffer
                    .line_starts
                    .get(row + 1)
                    .copied()
                    .unwrap_or(self.buffer.text.len());
                self.select_range(start..end, false);
                cx.emit(CodeAreaEvent::CursorMoved);
                cx.notify();
            }
            _ => {
                self.is_selecting = true;
                self.move_cursor(offset, event.modifiers.shift, cx);
                self.goal_column = None;
            }
        }
    }

    pub(super) fn on_mouse_up(&mut self, _: &MouseUpEvent, _: &mut Window, _: &mut Context<Self>) {
        self.is_selecting = false;
    }

    pub(super) fn on_mouse_move(
        &mut self,
        event: &MouseMoveEvent,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.is_selecting {
            return;
        }
        if let Some(offset) = self.offset_for_position(event.position) {
            self.move_cursor(offset, true, cx);
        }
    }

    pub(super) fn on_scroll(
        &mut self,
        event: &ScrollEvent,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(layout) = &self.layout else {
            return;
        };
        let delta = event.delta.pixel_delta(layout.line_height);
        let max_y = layout.line_height * self.buffer.line_count().saturating_sub(1) as f32;
        let text_width = layout.bounds.right() - layout.text_left;
        let content_width = layout.char_width * (self.buffer.widest + 4) as f32;
        let max_x = (content_width - text_width).max(ZERO);
        self.scroll.y = (self.scroll.y - delta.y).clamp(ZERO, max_y);
        self.scroll.x = (self.scroll.x - delta.x).clamp(ZERO, max_x);
        cx.stop_propagation();
        cx.notify();
    }

    // -- UTF-16 (IME) --------------------------------------------------------

    pub(super) fn offset_from_utf16(&self, offset: usize) -> usize {
        let mut utf8 = 0;
        let mut utf16 = 0;
        for ch in self.buffer.text.chars() {
            if utf16 >= offset {
                break;
            }
            utf16 += ch.len_utf16();
            utf8 += ch.len_utf8();
        }
        utf8
    }

    pub(super) fn offset_to_utf16(&self, offset: usize) -> usize {
        self.buffer.text[..offset.min(self.buffer.text.len())]
            .chars()
            .map(char::len_utf16)
            .sum()
    }

    pub(super) fn range_to_utf16(&self, range: &Range<usize>) -> Range<usize> {
        self.offset_to_utf16(range.start)..self.offset_to_utf16(range.end)
    }

    pub(super) fn range_from_utf16(&self, range: &Range<usize>) -> Range<usize> {
        self.offset_from_utf16(range.start)..self.offset_from_utf16(range.end)
    }
}
