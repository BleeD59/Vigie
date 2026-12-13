//! Éditeur de code multiligne : défilement, sélection à la souris et au clavier,
//! saisie composée (IME), presse-papiers, annuler/rétablir, indentation,
//! commentaire de ligne, coloration simple et marqueurs de problèmes dans la marge.
//!
//! Le texte est gardé en un seul `String` avec des `\n` ; les fins de ligne du
//! fichier sont restituées par l'appelant à l'enregistrement.

use std::ops::Range;

use gpui::{
    App, Bounds, ClipboardItem, ContentMask, Context, CursorStyle, ElementId, ElementInputHandler,
    Entity, EntityInputHandler, EventEmitter, FocusHandle, Focusable, Font, GlobalElementId, Hsla,
    KeyBinding, LayoutId, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, PaintQuad,
    Pixels, Point, ScrollEvent, ShapedLine, SharedString, Style, TextRun, UTF16Selection,
    UnderlineStyle, Window, actions, div, fill, font, point, prelude::*, px, relative, size,
};
use unicode_segmentation::UnicodeSegmentation;

use crate::model::Severity;
use crate::theme::{Theme, fonts, metrics};

mod buffer;
use buffer::*;

mod syntax;
use syntax::*;

mod element;
use element::*;

mod keys;
pub use keys::*;

mod actions;
mod editing;
mod input;
mod pointer;

actions!(
    code_area,
    [
        Backspace,
        DeleteWordLeft,
        DeleteToLineStart,
        Delete,
        Left,
        Right,
        Up,
        Down,
        SelectLeft,
        SelectRight,
        SelectUp,
        SelectDown,
        WordLeft,
        WordRight,
        SelectWordLeft,
        SelectWordRight,
        LineStart,
        LineEnd,
        SelectLineStart,
        SelectLineEnd,
        DocStart,
        DocEnd,
        SelectDocStart,
        SelectDocEnd,
        PageUp,
        PageDown,
        SelectAll,
        Newline,
        Indent,
        Outdent,
        ToggleComment,
        DeleteLine,
        Copy,
        Cut,
        Paste,
        Undo,
        Redo,
        Save,
        Cancel,
        ShowCharacterPalette,
    ]
);

const KEY_CONTEXT: &str = "CodeArea";
const TAB_WIDTH: usize = 4;
const UNDO_LIMIT: usize = 200;
const CURSOR_WIDTH: Pixels = px(2.);
const MARKER_SIZE: Pixels = px(7.);
/// Largeur réservée au marqueur de problème, à gauche des numéros de ligne.
const MARKER_COLUMN: Pixels = px(16.);
const UNDERLINE_THICKNESS: Pixels = px(1.);
const RULE_WIDTH: Pixels = px(1.);
const ZERO: Pixels = px(0.);
/// Largeur d'un caractère si la police ne répond pas.
const FALLBACK_CHAR_WIDTH: Pixels = px(7.8);

/// Événements émis vers l'écran qui contient l'éditeur.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeAreaEvent {
    /// Le texte a changé.
    Edited,
    /// Le curseur ou la sélection a bougé.
    CursorMoved,
    /// Cmd+S.
    Save,
}

/// Problème affiché dans la marge, sur une ligne (0-indexée).
#[derive(Clone, Debug)]
pub struct Diagnostic {
    pub row: usize,
    pub severity: Severity,
    pub message: SharedString,
}

// ---------------------------------------------------------------------------
// Texte

// ---------------------------------------------------------------------------
// Coloration

// ---------------------------------------------------------------------------
// Éditeur

#[derive(Clone)]
struct Snapshot {
    text: String,
    selection: Range<usize>,
    diagnostics: Vec<Diagnostic>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EditKind {
    None,
    Typing,
    Deleting,
    Other,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Autoscroll {
    Fit,
    Center,
}

/// Géométrie du dernier rendu, pour la souris et l'IME.
#[derive(Clone)]
struct Layout {
    bounds: Bounds<Pixels>,
    /// Bord gauche du texte (après la marge).
    text_left: Pixels,
    line_height: Pixels,
    char_width: Pixels,
    lines: Vec<(usize, ShapedLine)>,
}

pub struct CodeArea {
    focus_handle: FocusHandle,
    buffer: Buffer,
    selected: Range<usize>,
    reversed: bool,
    marked: Option<Range<usize>>,
    /// Colonne visée par les déplacements verticaux.
    goal_column: Option<usize>,
    scroll: Point<Pixels>,
    autoscroll: Option<Autoscroll>,
    diagnostics: Vec<Diagnostic>,
    syntax: Syntax,
    /// Unité d'indentation du fichier (`"\t"` ou des espaces).
    indent: String,
    undo: Vec<Snapshot>,
    redo: Vec<Snapshot>,
    last_edit: EditKind,
    version: u64,
    saved_version: u64,
    layout: Option<Layout>,
    is_selecting: bool,
    /// Zone de texte simple : ni numéros de ligne ni marge, fond de surface.
    plain: bool,
}

impl EventEmitter<CodeAreaEvent> for CodeArea {}

impl CodeArea {
    /// `path` choisit la coloration et le style de commentaire.
    pub fn new(text: &str, path: &str, cx: &mut Context<Self>) -> Self {
        let text = text.replace("\r\n", "\n");
        let indent = detect_indent(&text);
        Self {
            focus_handle: cx.focus_handle(),
            buffer: Buffer::new(text),
            selected: 0..0,
            reversed: false,
            marked: None,
            goal_column: None,
            scroll: Point::default(),
            autoscroll: None,
            diagnostics: Vec::new(),
            syntax: Syntax::for_path(path),
            indent,
            undo: Vec::new(),
            redo: Vec::new(),
            last_edit: EditKind::None,
            version: 0,
            saved_version: 0,
            layout: None,
            is_selecting: false,
            plain: false,
        }
    }

    /// Zone de texte simple (commentaire) : sans numéros de ligne ni marge.
    pub fn plain(mut self) -> Self {
        self.plain = true;
        self
    }

    pub fn text(&self) -> &str {
        &self.buffer.text
    }

    pub fn line_count(&self) -> usize {
        self.buffer.line_count()
    }

    pub fn is_dirty(&self) -> bool {
        self.version != self.saved_version
    }

    pub fn mark_saved(&mut self, cx: &mut Context<Self>) {
        self.saved_version = self.version;
        self.last_edit = EditKind::None;
        cx.emit(CodeAreaEvent::Edited);
    }

    pub fn set_diagnostics(&mut self, diagnostics: Vec<Diagnostic>, cx: &mut Context<Self>) {
        self.diagnostics = diagnostics;
        cx.notify();
    }

    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.diagnostics
    }

    /// Ligne et colonne (1-indexées) du curseur.
    pub fn cursor_position(&self) -> (usize, usize) {
        let (row, col) = self.buffer.point(self.cursor());
        let column = self.buffer.line(row)[..col].chars().count();
        (row + 1, column + 1)
    }

    /// Nombre de caractères sélectionnés.
    pub fn selection_len(&self) -> usize {
        self.buffer.text[self.selected.clone()].chars().count()
    }

    /// Place le curseur au début du code de la ligne (1-indexée), centrée à l'écran.
    pub fn go_to_line(&mut self, line: usize, cx: &mut Context<Self>) {
        let row = line.saturating_sub(1).min(self.buffer.line_count() - 1);
        let text = self.buffer.line(row);
        let offset = self.buffer.line_starts[row] + leading_whitespace(text).len();
        self.select_range(offset..offset, false);
        self.autoscroll = Some(Autoscroll::Center);
        self.goal_column = None;
        cx.emit(CodeAreaEvent::CursorMoved);
        cx.notify();
    }

    // -- sélection ----------------------------------------------------------
}

/// Tabulation si la majorité des lignes indentées commencent par une tabulation,
/// sinon la plus petite indentation en espaces (2 ou 4).
fn detect_indent(text: &str) -> String {
    let mut tabs = 0;
    let mut spaces = 0;
    let mut smallest = usize::MAX;
    for line in text.lines() {
        if line.starts_with('\t') {
            tabs += 1;
        } else if line.starts_with(' ') && !line.trim().is_empty() {
            spaces += 1;
            let count = line.len() - line.trim_start_matches(' ').len();
            smallest = smallest.min(count);
        }
    }
    if tabs > spaces {
        "\t".to_owned()
    } else if smallest == 2 {
        "  ".to_owned()
    } else {
        " ".repeat(TAB_WIDTH)
    }
}

impl Focusable for CodeArea {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for CodeArea {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = Theme::current();
        div()
            .size_full()
            .flex()
            .flex_col()
            .overflow_hidden()
            .key_context(KEY_CONTEXT)
            .track_focus(&self.focus_handle)
            .cursor(CursorStyle::IBeam)
            .bg(if self.plain {
                theme.bg_surface
            } else {
                theme.code_bg
            })
            .font_family(fonts::MONO)
            .text_size(metrics::TEXT_BASE)
            .on_action(cx.listener(Self::backspace))
            .on_action(cx.listener(Self::delete_word_left))
            .on_action(cx.listener(Self::delete_to_line_start))
            .on_action(cx.listener(Self::delete))
            .on_action(cx.listener(Self::left))
            .on_action(cx.listener(Self::right))
            .on_action(cx.listener(Self::up))
            .on_action(cx.listener(Self::down))
            .on_action(cx.listener(Self::select_left))
            .on_action(cx.listener(Self::select_right))
            .on_action(cx.listener(Self::select_up))
            .on_action(cx.listener(Self::select_down))
            .on_action(cx.listener(Self::word_left_action))
            .on_action(cx.listener(Self::word_right_action))
            .on_action(cx.listener(Self::select_word_left))
            .on_action(cx.listener(Self::select_word_right))
            .on_action(cx.listener(Self::line_start))
            .on_action(cx.listener(Self::line_end))
            .on_action(cx.listener(Self::select_line_start))
            .on_action(cx.listener(Self::select_line_end))
            .on_action(cx.listener(Self::doc_start))
            .on_action(cx.listener(Self::doc_end))
            .on_action(cx.listener(Self::select_doc_start))
            .on_action(cx.listener(Self::select_doc_end))
            .on_action(cx.listener(Self::page_up))
            .on_action(cx.listener(Self::page_down))
            .on_action(cx.listener(Self::select_all))
            .on_action(cx.listener(Self::newline))
            .on_action(cx.listener(Self::indent_action))
            .on_action(cx.listener(Self::outdent))
            .on_action(cx.listener(Self::toggle_comment))
            .on_action(cx.listener(Self::delete_line))
            .on_action(cx.listener(Self::copy))
            .on_action(cx.listener(Self::cut))
            .on_action(cx.listener(Self::paste))
            .on_action(cx.listener(Self::undo_action))
            .on_action(cx.listener(Self::redo_action))
            .on_action(cx.listener(Self::save))
            .on_action(cx.listener(Self::cancel))
            .on_action(cx.listener(Self::show_character_palette))
            .on_mouse_down(MouseButton::Left, cx.listener(Self::on_mouse_down))
            .on_mouse_up(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_up_out(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_move(cx.listener(Self::on_mouse_move))
            .on_scroll(cx.listener(Self::on_scroll))
            .child(div().flex_1().min_h_0().size_full().child(CodeElement {
                area: cx.entity(),
                theme,
            }))
            .child(self.render_position(theme))
    }
}

impl CodeArea {
    /// Ligne d'état de l'éditeur (position, sélection, problème de la ligne) :
    /// dessinée ici pour qu'un déplacement du curseur ne redessine que l'éditeur.
    fn render_position(&self, theme: Theme) -> impl IntoElement {
        let (line, column) = self.cursor_position();
        let mut position = format!("Ligne {line}, colonne {column}");
        let selected = self.selection_len();
        if selected > 0 {
            position.push_str(&format!(" · {selected} sélectionnés"));
        }
        let here = self
            .diagnostics
            .iter()
            .filter(|d| d.row + 1 == line)
            .min_by_key(|d| severity_rank(d.severity))
            .cloned();
        div()
            .flex_none()
            .flex()
            .items_center()
            .gap(metrics::SPACE_3)
            .h(metrics::CONTROL_H)
            .px(metrics::SPACE_3)
            .bg(theme.bg_surface)
            .border_t_1()
            .border_color(theme.border_soft)
            .font_family(fonts::SANS)
            .text_size(metrics::TEXT_SM)
            .text_color(theme.ink_muted)
            .child(div().flex_none().font_family(fonts::MONO).child(position))
            .when(self.is_dirty(), |this| {
                this.child(div().flex_none().child("Modifié"))
            })
            .children(here.map(|diagnostic| {
                let color = match diagnostic.severity {
                    Severity::Critical => theme.danger,
                    Severity::Warning => theme.warning,
                    Severity::Info => theme.ink_soft,
                };
                div()
                    .min_w_0()
                    .truncate()
                    .text_color(color)
                    .child(diagnostic.message)
            }))
    }
}

// ---------------------------------------------------------------------------
// Dessin

#[cfg(test)]
mod tests;
