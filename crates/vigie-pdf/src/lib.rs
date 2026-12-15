//! Rapports PDF de Vigie, en écriture seule.
//!
//! Le contenu est décrit en [`Block`]s (titre, sections, paragraphes,
//! éléments de liste, alertes), mis en page sur des pages A4 (coupure des
//! lignes à la largeur réelle des glyphes, titres jamais seuls en bas de
//! page, pied de page numéroté), puis écrit avec `krilla`.
//!
//! Choix de sécurité : aucune bibliothèque de *lecture* de PDF n'est
//! embarquée (l'ancienne chaîne printpdf 0.7 tirait lopdf 0.31, vulnérable
//! RUSTSEC-2026-0187) et la police Inter est compilée dans le binaire.

pub mod report;

use krilla::Document;
use krilla::color::rgb;
use krilla::geom::{PathBuilder, Point};
use krilla::metadata::Metadata;
use krilla::page::PageSettings;
use krilla::paint::{Fill, Stroke};
use krilla::text::{Font, GlyphId, KrillaGlyph};
use skrifa::instance::{LocationRef, Size};
use skrifa::{FontRef, MetadataProvider};

/// Élément du rapport, indépendant du format.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Block {
    Title(String),
    Meta(String),
    Heading(String),
    Subheading(String),
    Paragraph(String),
    Item(String),
    /// Paragraphe mis en évidence (contrôle non effectué, plafond…).
    Alert(String),
}

impl Block {
    pub fn text(&self) -> &str {
        match self {
            Block::Title(t)
            | Block::Meta(t)
            | Block::Heading(t)
            | Block::Subheading(t)
            | Block::Paragraph(t)
            | Block::Item(t)
            | Block::Alert(t) => t,
        }
    }
}

const REGULAR: &[u8] = include_bytes!("../fonts/inter-400.ttf");
const BOLD: &[u8] = include_bytes!("../fonts/inter-600.ttf");

/// A4 en points typographiques.
const PAGE_W: f32 = 595.28;
const PAGE_H: f32 = 841.89;
const MARGIN: f32 = 56.7;
const BOTTOM: f32 = 58.0;
const FOOTER_Y: f32 = PAGE_H - 30.0;

struct Style {
    size: f32,
    bold: bool,
    color: (u8, u8, u8),
    before: f32,
    after: f32,
    indent: f32,
}

/// (taille, gras, couleur, espace avant, espace après, retrait).
type StyleSpec = (f32, bool, (u8, u8, u8), f32, f32, f32);

fn style(block: &Block) -> Style {
    let (size, bold, color, before, after, indent): StyleSpec = match block {
        Block::Title(_) => (20., true, (26, 26, 26), 0., 6., 0.),
        Block::Meta(_) => (9., false, (110, 110, 110), 0., 3., 0.),
        Block::Heading(_) => (14., true, (26, 26, 26), 16., 7., 0.),
        Block::Subheading(_) => (11., true, (38, 38, 38), 10., 4., 0.),
        Block::Paragraph(_) => (9.5, false, (51, 51, 51), 0., 4., 0.),
        Block::Item(_) => (9., false, (64, 64, 64), 0., 2., 11.),
        Block::Alert(_) => (9.5, true, (161, 92, 0), 0., 4., 0.),
    };
    Style {
        size,
        bold,
        color,
        before,
        after,
        indent,
    }
}

/// Police : données pour krilla et chasses mesurées avec skrifa.
struct Face {
    font: Font,
    data: &'static [u8],
    units_per_em: f32,
}

impl Face {
    fn new(data: &'static [u8]) -> Result<Self, String> {
        let font = Font::new(data.to_vec().into(), 0).ok_or("police illisible")?;
        let skrifa = FontRef::new(data).map_err(|e| format!("police illisible : {e}"))?;
        let units_per_em = f32::from(
            skrifa
                .metrics(Size::unscaled(), LocationRef::default())
                .units_per_em,
        );
        Ok(Self {
            font,
            data,
            units_per_em,
        })
    }

    /// Glyphes d'une ligne (texte de gauche à droite, sans ligature).
    fn glyphs(&self, text: &str) -> Vec<KrillaGlyph> {
        let Ok(font) = FontRef::new(self.data) else {
            return Vec::new();
        };
        let charmap = font.charmap();
        let metrics = font.glyph_metrics(Size::unscaled(), LocationRef::default());
        let fallback = charmap.map('?').unwrap_or_default();
        text.char_indices()
            .map(|(i, c)| {
                let gid = charmap.map(c).unwrap_or(fallback);
                let advance = metrics.advance_width(gid).unwrap_or(0.0) / self.units_per_em;
                KrillaGlyph {
                    glyph_id: GlyphId::new(gid.to_u32()),
                    text_range: i..i + c.len_utf8(),
                    x_advance: advance,
                    x_offset: 0.0,
                    y_offset: 0.0,
                    y_advance: 0.0,
                    location: None,
                }
            })
            .collect()
    }

    /// La police a-t-elle un glyphe pour ce caractère ?
    fn has(&self, c: char) -> bool {
        FontRef::new(self.data).is_ok_and(|font| font.charmap().map(c).is_some())
    }

    fn width(&self, text: &str, size: f32) -> f32 {
        self.glyphs(text).iter().map(|g| g.x_advance * size).sum()
    }
}

/// Caractères absents de la police (sous-ensemble latin d'Inter) remplacés
/// par un équivalent lisible. Un caractère sans glyphe ni équivalent est
/// écrit `[U+26A0]` : jamais supprimé, pour que deux noms de fichier
/// différents (`lot⚠.rs`, `lot.rs`) restent distincts dans le PDF.
fn printable(face: &Face, text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '→' => out.push_str("->"),
            '←' => out.push_str("<-"),
            '≤' => out.push_str("<="),
            '≥' => out.push_str(">="),
            '✓' | '✔' => out.push('v'),
            // Sélecteur de variante (emoji) : invisible, sans contenu propre.
            '\u{FE0F}' => {}
            '\t' => out.push_str("    "),
            c if c.is_control() || face.has(c) => out.push(c),
            c => out.push_str(&format!("[U+{:04X}]", c as u32)),
        }
    }
    out
}

/// Coupe `text` en lignes d'au plus `width` points ; un mot plus long que
/// la ligne (chemin, URL) est coupé, jamais perdu.
fn wrap(face: &Face, text: &str, size: f32, width: f32) -> Vec<String> {
    let fits = |t: &str| face.width(t, size) <= width;
    let mut lines = Vec::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        let mut word = word.to_owned();
        while !fits(&word) {
            let head = longest_prefix(&word, &fits);
            word = word[head.len()..].to_owned();
            if !line.is_empty() {
                lines.push(std::mem::take(&mut line));
            }
            lines.push(head);
        }
        if word.is_empty() {
            continue;
        }
        if line.is_empty() {
            line = word;
        } else if fits(&format!("{line} {word}")) {
            line = format!("{line} {word}");
        } else {
            lines.push(std::mem::replace(&mut line, word));
        }
    }
    if !line.is_empty() {
        lines.push(line);
    }
    lines
}

/// Plus long début de `word` qui tient (au moins un caractère).
fn longest_prefix(word: &str, fits: &impl Fn(&str) -> bool) -> String {
    let mut head = String::new();
    for c in word.chars() {
        let mut candidate = head.clone();
        candidate.push(c);
        if !fits(&candidate) && !head.is_empty() {
            break;
        }
        head = candidate;
    }
    head
}

/// Texte placé sur une page, en points depuis le coin haut gauche.
#[derive(Debug, Clone, PartialEq)]
struct Run {
    x: f32,
    baseline: f32,
    size: f32,
    bold: bool,
    color: (u8, u8, u8),
    text: String,
}

/// Opération de dessin d'une page.
#[derive(Debug, Clone, PartialEq)]
enum Op {
    Text(Run),
    Rule { y: f32 },
}

/// Pages en cours de mise en page et position verticale.
struct Pager {
    pages: Vec<Vec<Op>>,
    y: f32,
}

impl Pager {
    /// Nouvelle page si `height` ne tient plus sous la position courante.
    fn reserve(&mut self, height: f32) {
        if self.y + height > PAGE_H - BOTTOM {
            self.pages.push(Vec::new());
            self.y = MARGIN;
        }
    }

    fn push(&mut self, op: Op) {
        if let Some(page) = self.pages.last_mut() {
            page.push(op);
        }
    }

    /// Lignes d'un bloc, avec la puce de la première ligne d'un élément.
    fn lines(&mut self, st: &Style, lines: Vec<String>, bullet: bool) {
        let line_h = st.size * 1.45;
        let run = |x, baseline, bold, text| Run {
            x,
            baseline,
            size: st.size,
            bold,
            color: st.color,
            text,
        };
        for (i, line) in lines.into_iter().enumerate() {
            self.reserve(line_h);
            self.y += line_h;
            if bullet && i == 0 {
                self.push(Op::Text(run(
                    MARGIN + st.indent - 9.,
                    self.y,
                    false,
                    "•".into(),
                )));
            }
            self.push(Op::Text(run(MARGIN + st.indent, self.y, st.bold, line)));
        }
    }
}

/// Mise en page : blocs → pages d'opérations.
fn layout(regular: &Face, bold: &Face, blocks: &[Block]) -> Vec<Vec<Op>> {
    let mut pager = Pager {
        pages: vec![Vec::new()],
        y: MARGIN,
    };
    for block in blocks {
        let st = style(block);
        let face = if st.bold { bold } else { regular };
        let width = PAGE_W - 2. * MARGIN - st.indent;
        let lines = wrap(face, &printable(face, block.text()), st.size, width);
        pager.y += st.before;
        // Un titre de section n'est jamais seul en bas de page.
        let keep = if matches!(block, Block::Heading(_) | Block::Subheading(_)) {
            3.
        } else {
            1.
        };
        pager.reserve(st.size * 1.45 * keep);
        pager.lines(&st, lines, matches!(block, Block::Item(_)));
        if matches!(block, Block::Heading(_)) {
            pager.y += 4.;
            pager.push(Op::Rule { y: pager.y });
        }
        pager.y += st.after;
    }
    pager.pages
}

fn fill(color: (u8, u8, u8)) -> Fill {
    Fill {
        paint: rgb::Color::new(color.0, color.1, color.2).into(),
        ..Fill::default()
    }
}

fn draw_run(surface: &mut krilla::surface::Surface<'_>, face: &Face, run: &Run) {
    surface.set_fill(Some(fill(run.color)));
    let glyphs = face.glyphs(&run.text);
    surface.draw_glyphs(
        Point::from_xy(run.x, run.baseline),
        &glyphs,
        face.font.clone(),
        &run.text,
        run.size,
        false,
    );
}

fn draw_rule(surface: &mut krilla::surface::Surface<'_>, y: f32) {
    let mut pb = PathBuilder::new();
    pb.move_to(MARGIN, y);
    pb.line_to(PAGE_W - MARGIN, y);
    if let Some(path) = pb.finish() {
        surface.set_fill(None);
        surface.set_stroke(Some(Stroke {
            paint: rgb::Color::new(217, 217, 217).into(),
            width: 0.6,
            ..Stroke::default()
        }));
        surface.draw_path(&path);
        surface.set_stroke(None);
    }
}

/// Rend `blocks` en PDF A4 ; `title` apparaît dans les métadonnées et le
/// pied de page.
pub fn render(blocks: &[Block], title: &str) -> Result<Vec<u8>, String> {
    let regular = Face::new(REGULAR)?;
    let bold = Face::new(BOLD)?;
    let pages = layout(&regular, &bold, blocks);
    let total = pages.len();

    let mut document = Document::new();
    document.set_metadata(
        Metadata::new()
            .title(title.to_owned())
            .creator(format!("Vigie {}", env!("CARGO_PKG_VERSION")))
            .language("fr".to_owned()),
    );
    let settings = PageSettings::from_wh(PAGE_W, PAGE_H).ok_or("format de page invalide")?;
    for (n, ops) in pages.iter().enumerate() {
        let mut page = document.start_page_with(settings.clone());
        let mut surface = page.surface();
        for op in ops {
            match op {
                Op::Text(run) => {
                    let face = if run.bold { &bold } else { &regular };
                    draw_run(&mut surface, face, run);
                }
                Op::Rule { y } => draw_rule(&mut surface, *y),
            }
        }
        let footer = Run {
            x: MARGIN,
            baseline: FOOTER_Y,
            size: 8.,
            bold: false,
            color: (140, 140, 140),
            text: printable(&regular, &format!("{title} · page {} / {total}", n + 1)),
        };
        draw_run(&mut surface, &regular, &footer);
        surface.finish();
        page.finish();
    }
    document
        .finish()
        .map_err(|e| format!("écriture du PDF : {e:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn faces() -> (Face, Face) {
        (Face::new(REGULAR).unwrap(), Face::new(BOLD).unwrap())
    }

    #[test]
    fn wrapping_keeps_words_and_width() {
        let (regular, _) = faces();
        let text = "Une phrase assez longue pour devoir passer sur plusieurs lignes du rapport PDF";
        let lines = wrap(&regular, text, 10., 120.);
        assert!(lines.len() > 1);
        assert_eq!(lines.join(" "), text);
        assert!(lines.iter().all(|l| regular.width(l, 10.) <= 120.));
        // Un chemin plus long que la ligne est coupé, pas perdu.
        let long = "a/".repeat(150);
        let cut = wrap(&regular, &long, 10., 120.);
        assert!(cut.len() > 1);
        assert_eq!(cut.concat(), long);
    }

    #[test]
    fn accents_and_symbols_have_glyphs() {
        let (regular, _) = faces();
        let notdef = |s: &str| regular.glyphs(s).iter().any(|g| g.glyph_id.to_u32() == 0);
        assert!(!notdef(
            "Évaluée à 39/100 — corrigé · « non effectué » … ×3 •"
        ));
        assert_eq!(printable(&regular, "a → b ⚠️"), "a -> b [U+26A0]");
        // Revue externe, constat 23 : deux identifiants restent distincts.
        assert_ne!(
            printable(&regular, "lot⚠.rs"),
            printable(&regular, "lot.rs")
        );
        assert_eq!(printable(&regular, "🔒"), "[U+1F512]");
    }

    #[test]
    fn headings_are_never_alone_at_the_bottom_and_pages_break() {
        let (regular, bold) = faces();
        let mut blocks: Vec<Block> = (0..400)
            .map(|i| Block::Item(format!("src/f{i}.rs:{i}")))
            .collect();
        blocks.insert(55, Block::Heading("Section".into()));
        let pages = layout(&regular, &bold, &blocks);
        assert!(pages.len() > 3);
        for page in &pages {
            for op in page {
                if let Op::Text(Run { baseline, .. }) = op {
                    assert!(*baseline <= PAGE_H - BOTTOM + 0.01);
                }
            }
            // La dernière opération d'une page n'est pas un titre suivi de rien.
            if let Some(Op::Rule { y }) = page.last() {
                assert!(*y < PAGE_H - BOTTOM - 20.);
            }
        }
    }

    #[test]
    fn renders_a_pdf() {
        let blocks = vec![
            Block::Title("Rapport Vigie — démo".into()),
            Block::Meta("Analysé le 12/12/2026".into()),
            Block::Heading("Problèmes".into()),
            Block::Alert("Contrôle non effectué : base absente".into()),
            Block::Subheading("Secret en dur — Critique ×2".into()),
            Block::Paragraph("Comment corriger : déplacez-le.".into()),
            Block::Item("src/config.js:12".into()),
        ];
        let bytes = render(&blocks, "Rapport Vigie — démo").unwrap();
        assert!(bytes.starts_with(b"%PDF-"));
        assert!(bytes.len() > 2000);
        let many: Vec<Block> = (0..400)
            .map(|i| Block::Item(format!("src/f{i}.rs:{i}")))
            .collect();
        let long = render(&many, "long").unwrap();
        assert!(long.len() > bytes.len());
        // Échantillon à relire : VIGIE_PDF_SAMPLE=/tmp/r.pdf cargo test -p vigie-pdf
        if let Some(path) = std::env::var_os("VIGIE_PDF_SAMPLE") {
            std::fs::write(path, &bytes).unwrap();
        }
    }
}
