use super::*;

pub(super) struct CodeElement {
    pub(super) area: Entity<CodeArea>,
    pub(super) theme: Theme,
}

pub(super) struct PaintedLine {
    pub(super) row: usize,
    pub(super) y: Pixels,
    pub(super) text: ShapedLine,
    pub(super) number: ShapedLine,
    pub(super) background: Option<Hsla>,
    pub(super) marker: Option<Hsla>,
}

pub(super) struct PrepaintState {
    pub(super) layout: Layout,
    pub(super) plain: bool,
    pub(super) gutter_right: Pixels,
    pub(super) lines: Vec<PaintedLine>,
    pub(super) selections: Vec<PaintQuad>,
    pub(super) cursor: Option<PaintQuad>,
}

pub(super) fn severity_rank(severity: Severity) -> u8 {
    match severity {
        Severity::Critical => 0,
        Severity::Warning => 1,
        Severity::Info => 2,
    }
}

impl Element for CodeElement {
    type RequestLayoutState = ();
    type PrepaintState = PrepaintState;

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&gpui::InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let mut style = Style::default();
        style.size.width = relative(1.).into();
        style.size.height = relative(1.).into();
        (window.request_layout(style, [], cx), ())
    }

    fn prepaint(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _: &mut Self::RequestLayoutState,
        window: &mut Window,
        cx: &mut App,
    ) -> Self::PrepaintState {
        let font_size = metrics::TEXT_BASE;
        let line_height = metrics::SPACE_5;
        let mono: Font = font(fonts::MONO);
        let font_id = window.text_system().resolve_font(&mono);
        let char_width = window
            .text_system()
            .advance(font_id, font_size, 'm')
            .map_or(FALLBACK_CHAR_WIDTH, |advance| advance.width);

        let focused = self.area.read(cx).focus_handle.is_focused(window);
        let plain = self.area.read(cx).plain;
        let line_count = self.area.read(cx).buffer.line_count();
        let digits = line_count.to_string().len().max(3);
        let gutter_right = if plain {
            bounds.left()
        } else {
            bounds.left() + MARKER_COLUMN + char_width * digits as f32 + metrics::SPACE_2
        };
        let text_left = gutter_right + metrics::SPACE_3;
        let text_width = bounds.right() - text_left;
        self.area.update(cx, |area, _| {
            autoscroll(
                area,
                bounds.size.height,
                line_height,
                char_width,
                text_width,
            );
        });

        let area = self.area.read(cx);
        let scroll = area.scroll;
        let first_row = ((scroll.y / line_height).floor().max(0.) as usize).min(line_count - 1);
        let visible = (bounds.size.height / line_height).ceil() as usize + 1;
        let last_row = (first_row + visible).min(line_count);
        let cursor = area.cursor();
        let ctx = LineContext {
            area,
            theme: self.theme,
            base: TextRun {
                len: 0,
                font: mono.clone(),
                color: self.theme.code_text,
                background_color: None,
                underline: None,
                strikethrough: None,
            },
            font_size,
            line_height,
            char_width,
            text_left,
            scroll,
            top: bounds.top(),
            cursor,
            cursor_row: area.buffer.point(cursor).0,
            focused,
            plain,
            worst: worst_by_row(&area.diagnostics),
        };
        let mut lines = Vec::with_capacity(last_row - first_row);
        let mut selections = Vec::new();
        let mut cursor_quad = None;
        for row in first_row..last_row {
            let (line, selection, caret) = ctx.line(row, window);
            selections.extend(selection);
            cursor_quad = caret.or(cursor_quad);
            lines.push(line);
        }

        let layout = Layout {
            bounds,
            text_left,
            line_height,
            char_width,
            lines: lines
                .iter()
                .map(|line| (line.row, line.text.clone()))
                .collect(),
        };
        PrepaintState {
            layout,
            plain,
            gutter_right,
            lines,
            selections,
            cursor: cursor_quad,
        }
    }

    fn paint(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _: &mut Self::RequestLayoutState,
        prepaint: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        let theme = self.theme;
        let focus_handle = self.area.read(cx).focus_handle.clone();
        window.handle_input(
            &focus_handle,
            ElementInputHandler::new(bounds, self.area.clone()),
            cx,
        );
        let line_height = prepaint.layout.line_height;
        let text_left = prepaint.layout.text_left;
        let scroll_x = self.area.read(cx).scroll.x;

        window.with_content_mask(Some(ContentMask { bounds }), |window| {
            // Fonds de ligne (problème, ligne courante) sur toute la largeur.
            for line in &prepaint.lines {
                if let Some(color) = line.background {
                    window.paint_quad(fill(
                        Bounds::new(
                            point(bounds.left(), line.y),
                            size(bounds.size.width, line_height),
                        ),
                        color,
                    ));
                }
            }

            // Texte, sélection et curseur, coupés au bord de la marge.
            let text_bounds = Bounds::from_corners(
                point(text_left - metrics::SPACE_1, bounds.top()),
                bounds.bottom_right(),
            );
            window.with_content_mask(
                Some(ContentMask {
                    bounds: text_bounds,
                }),
                |window| {
                    for quad in prepaint.selections.drain(..) {
                        window.paint_quad(quad);
                    }
                    for line in &prepaint.lines {
                        line.text
                            .paint(
                                point(text_left - scroll_x, line.y),
                                line_height,
                                gpui::TextAlign::Left,
                                None,
                                window,
                                cx,
                            )
                            .ok();
                    }
                    if let Some(cursor) = prepaint.cursor.take() {
                        window.paint_quad(cursor);
                    }
                },
            );

            // Marge : numéros alignés à droite et marqueurs de problème.
            if prepaint.plain {
                return;
            }
            window.paint_quad(fill(
                Bounds::from_corners(
                    point(prepaint.gutter_right + metrics::SPACE_2, bounds.top()),
                    point(
                        prepaint.gutter_right + metrics::SPACE_2 + RULE_WIDTH,
                        bounds.bottom(),
                    ),
                ),
                theme.border_soft,
            ));
            for line in &prepaint.lines {
                let x = prepaint.gutter_right - line.number.width;
                line.number
                    .paint(
                        point(x, line.y),
                        line_height,
                        gpui::TextAlign::Left,
                        None,
                        window,
                        cx,
                    )
                    .ok();
                if let Some(color) = line.marker {
                    let offset = (line_height - MARKER_SIZE) / 2.;
                    window.paint_quad(
                        fill(
                            Bounds::new(
                                point(
                                    bounds.left() + (MARKER_COLUMN - MARKER_SIZE) / 2.,
                                    line.y + offset,
                                ),
                                size(MARKER_SIZE, MARKER_SIZE),
                            ),
                            color,
                        )
                        .corner_radii(MARKER_SIZE / 2.),
                    );
                }
            }
        });

        let layout = prepaint.layout.clone();
        self.area.update(cx, |area, _| area.layout = Some(layout));
    }
}

/// Défilement automatique vers le curseur (demandé par la dernière action).
fn autoscroll(
    area: &mut CodeArea,
    height: Pixels,
    line_height: Pixels,
    char_width: Pixels,
    text_width: Pixels,
) {
    let Some(mode) = area.autoscroll.take() else {
        return;
    };
    let (row, col) = area.buffer.point(area.cursor());
    let top = line_height * row as f32;
    match mode {
        Autoscroll::Center => {
            area.scroll.y = (top - height / 2.).max(ZERO);
        }
        Autoscroll::Fit => {
            let margin = line_height * 2.;
            if top - margin < area.scroll.y {
                area.scroll.y = (top - margin).max(ZERO);
            } else if top + line_height + margin > area.scroll.y + height {
                area.scroll.y = top + line_height + margin - height;
            }
        }
    }
    let x = char_width * display_column(area.buffer.line(row), col) as f32;
    let margin = char_width * 4.;
    if x - margin < area.scroll.x {
        area.scroll.x = (x - margin).max(ZERO);
    } else if x + margin > area.scroll.x + text_width {
        area.scroll.x = x + margin - text_width;
    }
}

/// Gravité la plus forte par ligne.
fn worst_by_row(diagnostics: &[Diagnostic]) -> std::collections::HashMap<usize, Severity> {
    let mut worst = std::collections::HashMap::new();
    for diagnostic in diagnostics {
        let entry = worst.entry(diagnostic.row).or_insert(diagnostic.severity);
        if severity_rank(diagnostic.severity) < severity_rank(*entry) {
            *entry = diagnostic.severity;
        }
    }
    worst
}

/// Ce qui est commun à toutes les lignes visibles pendant la mise en page.
struct LineContext<'a> {
    area: &'a CodeArea,
    theme: Theme,
    base: TextRun,
    font_size: Pixels,
    line_height: Pixels,
    char_width: Pixels,
    text_left: Pixels,
    scroll: Point<Pixels>,
    top: Pixels,
    cursor: usize,
    cursor_row: usize,
    focused: bool,
    plain: bool,
    worst: std::collections::HashMap<usize, Severity>,
}

impl LineContext<'_> {
    /// Ligne mise en forme, avec sa sélection et le curseur s'il s'y trouve.
    fn line(
        &self,
        row: usize,
        window: &Window,
    ) -> (PaintedLine, Option<PaintQuad>, Option<PaintQuad>) {
        let (area, theme) = (self.area, self.theme);
        let y = self.top + self.line_height * row as f32 - self.scroll.y;
        let raw = area.buffer.line(row);
        let shown = display_line(raw);
        let runs = self.runs(row, raw, &shown);
        let text = window
            .text_system()
            .shape_line(shown.into(), self.font_size, &runs, None);
        let number_color = if row == self.cursor_row {
            theme.code_text
        } else {
            theme.code_line_number
        };
        let number_text: SharedString = (row + 1).to_string().into();
        let number = window.text_system().shape_line(
            number_text.clone(),
            self.font_size,
            &[TextRun {
                len: number_text.len(),
                color: number_color,
                ..self.base.clone()
            }],
            None,
        );
        let severity = self.worst.get(&row).copied();
        let current =
            !self.plain && row == self.cursor_row && area.selected.is_empty() && self.focused;
        let background = match severity {
            Some(Severity::Critical) => Some(theme.code_line_critical),
            Some(Severity::Warning) => Some(theme.code_line_warning),
            _ if current => Some(theme.code_current_line),
            _ => None,
        };
        let marker = severity.map(|severity| match severity {
            Severity::Critical => theme.danger,
            Severity::Warning => theme.warning,
            Severity::Info => theme.ink_soft,
        });
        let selection = self.selection(row, raw, &text, y);
        let caret = (row == self.cursor_row && self.focused).then(|| {
            let col = self.cursor - area.buffer.line_range(row).start;
            let x = text.x_for_index(display_offset(raw, col));
            fill(
                Bounds::new(
                    point(self.text_left - self.scroll.x + x, y),
                    size(CURSOR_WIDTH, self.line_height),
                ),
                theme.ink,
            )
        });
        let line = PaintedLine {
            row,
            y,
            text,
            number,
            background,
            marker,
        };
        (line, selection, caret)
    }

    /// Segments colorés de la ligne ; le texte en cours de composition est souligné.
    fn runs(&self, row: usize, raw: &str, shown: &str) -> Vec<TextRun> {
        let (area, theme) = (self.area, self.theme);
        let mut colors: Vec<(Range<usize>, Hsla)> = Vec::new();
        let mut at = 0;
        for (range, color) in area.syntax.highlight(shown, &theme) {
            if range.start > at {
                colors.push((at..range.start, theme.code_text));
            }
            colors.push((range.clone(), color));
            at = range.end;
        }
        if at < shown.len() {
            colors.push((at..shown.len(), theme.code_text));
        }
        let marked = area.marked.as_ref().and_then(|marked| {
            let range = area.buffer.line_range(row);
            (marked.start >= range.start && marked.end <= range.end).then(|| {
                display_offset(raw, marked.start - range.start)
                    ..display_offset(raw, marked.end - range.start)
            })
        });
        colors
            .into_iter()
            .flat_map(|(range, color)| {
                // Découpe autour du texte marqué pour le souligner.
                let parts = match &marked {
                    Some(m) => [
                        (range.start..range.end.min(m.start), false),
                        (range.start.max(m.start)..range.end.min(m.end), true),
                        (range.start.max(m.end)..range.end, false),
                    ]
                    .into_iter()
                    .filter(|(r, _)| r.start < r.end)
                    .collect(),
                    None => vec![(range.clone(), false)],
                };
                parts
                    .into_iter()
                    .map(move |(r, underline)| (r, color, underline))
            })
            .map(|(range, color, underline)| TextRun {
                len: range.len(),
                color,
                underline: underline.then_some(UnderlineStyle {
                    color: Some(color),
                    thickness: UNDERLINE_THICKNESS,
                    wavy: false,
                }),
                ..self.base.clone()
            })
            .collect()
    }

    /// Partie sélectionnée de la ligne (le saut de ligne compris si la
    /// sélection continue après).
    fn selection(&self, row: usize, raw: &str, text: &ShapedLine, y: Pixels) -> Option<PaintQuad> {
        let selected = &self.area.selected;
        let range = self.area.buffer.line_range(row);
        if selected.is_empty() || selected.start > range.end || selected.end < range.start {
            return None;
        }
        let start = selected.start.max(range.start) - range.start;
        let end = selected.end.min(range.end) - range.start;
        let x0 = text.x_for_index(display_offset(raw, start));
        let mut x1 = text.x_for_index(display_offset(raw, end));
        if selected.end > range.end {
            x1 += self.char_width;
        }
        let left = self.text_left - self.scroll.x;
        (x1 > x0).then(|| {
            fill(
                Bounds::from_corners(point(left + x0, y), point(left + x1, y + self.line_height)),
                self.theme.code_selection,
            )
        })
    }
}
