use super::*;

/// Texte et débuts de ligne. Positions en octets UTF-8.
#[derive(Clone, Debug)]
pub(super) struct Buffer {
    pub(super) text: String,
    pub(super) line_starts: Vec<usize>,
    /// Plus longue ligne, en colonnes affichées (défilement horizontal).
    pub(super) widest: usize,
}

impl Buffer {
    pub(super) fn new(text: String) -> Self {
        let mut buffer = Self {
            text,
            line_starts: Vec::new(),
            widest: 0,
        };
        buffer.reindex();
        buffer
    }

    pub(super) fn reindex(&mut self) {
        self.line_starts.clear();
        self.line_starts.push(0);
        self.line_starts.extend(
            self.text
                .bytes()
                .enumerate()
                .filter(|(_, b)| *b == b'\n')
                .map(|(i, _)| i + 1),
        );
        self.widest = (0..self.line_count())
            .map(|row| display_width(self.line(row)))
            .max()
            .unwrap_or(0);
    }

    pub(super) fn line_count(&self) -> usize {
        self.line_starts.len()
    }

    /// Octets de la ligne, sans le `\n`.
    pub(super) fn line_range(&self, row: usize) -> Range<usize> {
        let start = self.line_starts[row];
        let end = self
            .line_starts
            .get(row + 1)
            .map_or(self.text.len(), |next| next - 1);
        start..end
    }

    pub(super) fn line(&self, row: usize) -> &str {
        &self.text[self.line_range(row)]
    }

    pub(super) fn row_of(&self, offset: usize) -> usize {
        match self.line_starts.binary_search(&offset) {
            Ok(row) => row,
            Err(next) => next - 1,
        }
    }

    /// `(ligne, colonne en octets)`.
    pub(super) fn point(&self, offset: usize) -> (usize, usize) {
        let row = self.row_of(offset);
        (row, offset - self.line_starts[row])
    }

    pub(super) fn replace(&mut self, range: Range<usize>, new_text: &str) {
        let start = range.start;
        // Index des lignes mis à jour sur place : les débuts de ligne avant
        // l'édition restent, ceux du texte retiré disparaissent, ceux du texte
        // inséré s'ajoutent et les suivants sont décalés. Une frappe ne relit
        // plus tout le fichier.
        let first = self.row_of(range.start);
        let last = self.row_of(range.end);
        let removed = range.end - range.start;
        let shift = |offset: usize| offset + new_text.len() - removed;
        self.text.replace_range(range, new_text);
        let tail: Vec<usize> = self.line_starts[last + 1..]
            .iter()
            .map(|&offset| shift(offset))
            .collect();
        self.line_starts.truncate(first + 1);
        self.line_starts.extend(
            new_text
                .bytes()
                .enumerate()
                .filter(|(_, b)| *b == b'\n')
                .map(|(i, _)| start + i + 1),
        );
        self.line_starts.extend(tail);
        // Largeur maximale : seules les lignes touchées peuvent l'agrandir. Une
        // suppression peut la réduire ; on garde l'ancienne valeur (un peu de
        // défilement horizontal en trop, sans conséquence).
        let first = self.row_of(start);
        let last = self.row_of((start + new_text.len()).min(self.text.len()));
        for row in first..=last {
            self.widest = self.widest.max(display_width(self.line(row)));
        }
    }
}

/// Largeur affichée (tabulations développées) d'un texte sans saut de ligne.
pub(super) fn display_width(line: &str) -> usize {
    line.chars()
        .map(|c| if c == '\t' { TAB_WIDTH } else { 1 })
        .sum()
}

/// Ligne affichée : tabulations remplacées par des espaces.
pub(super) fn display_line(line: &str) -> String {
    line.replace('\t', &" ".repeat(TAB_WIDTH))
}

/// Octet affiché qui correspond à l'octet `col` de la ligne.
pub(super) fn display_offset(line: &str, col: usize) -> usize {
    line[..col.min(line.len())]
        .chars()
        .map(|c| if c == '\t' { TAB_WIDTH } else { c.len_utf8() })
        .sum()
}

/// Octet de la ligne qui correspond à l'octet affiché `display`.
pub(super) fn content_offset(line: &str, display: usize) -> usize {
    let mut shown = 0;
    for (ix, c) in line.char_indices() {
        let width = if c == '\t' { TAB_WIDTH } else { c.len_utf8() };
        if shown + width > display {
            // Au milieu d'une tabulation : la plus proche des deux bornes.
            return if display - shown > width / 2 && c == '\t' {
                ix + c.len_utf8()
            } else {
                ix
            };
        }
        shown += width;
    }
    line.len()
}

/// Colonne affichée en caractères (déplacements verticaux).
pub(super) fn display_column(line: &str, col: usize) -> usize {
    display_width(&line[..col.min(line.len())])
}

/// Octet de la ligne le plus proche de la colonne affichée `column`.
pub(super) fn offset_for_column(line: &str, column: usize) -> usize {
    let mut shown = 0;
    for (ix, c) in line.char_indices() {
        let width = if c == '\t' { TAB_WIDTH } else { 1 };
        if shown + width > column {
            return ix;
        }
        shown += width;
    }
    line.len()
}

pub(super) fn leading_whitespace(line: &str) -> &str {
    let end = line.len() - line.trim_start_matches([' ', '\t']).len();
    &line[..end]
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum CharKind {
    Space,
    Word,
    Punct,
}

pub(super) fn char_kind(c: char) -> CharKind {
    if c.is_whitespace() {
        CharKind::Space
    } else if c.is_alphanumeric() || c == '_' {
        CharKind::Word
    } else {
        CharKind::Punct
    }
}
