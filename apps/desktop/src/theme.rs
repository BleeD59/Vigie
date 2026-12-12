//! Design system « Vigie — Cyber Watch » : couleurs, polices et métriques.
//!
//! Seule source des couleurs et dimensions de l'app de bureau : aucun écran
//! n'écrit de valeur en dur. Le thème sombre (bleu nuit, accents turquoise)
//! est le thème principal ; le thème clair en reprend la logique. Voir
//! `docs/IDENTITE.md`.

use std::sync::atomic::{AtomicBool, Ordering};

use gpui::{Hsla, rgb};

/// Familles de polices embarquées (voir [`crate::assets`]).
pub mod fonts {
    /// Interface générale.
    pub const SANS: &str = "Inter";
    /// Nom de famille enregistré dans les fichiers Fontsource de Space Grotesk.
    /// Identité Vigie, titres et indicateurs numériques.
    pub const DISPLAY: &str = "Space Grotesk Light";
    /// Code, chemins, identifiants (CVE, règles).
    pub const MONO: &str = "JetBrains Mono";
}

/// Tailles, espacements et rayons (grille de 4 px). Aucune autre valeur en
/// dur dans `src/ui/`.
pub mod metrics {
    use gpui::{Pixels, px};

    /// Badges.
    pub const TEXT_XS: Pixels = px(11.);
    /// Texte secondaire.
    pub const TEXT_SM: Pixels = px(12.);
    /// Texte des listes denses (problèmes, code).
    pub const TEXT_BASE: Pixels = px(13.);
    /// Texte standard.
    pub const TEXT_MD: Pixels = px(14.);
    /// Titre de carte.
    pub const TEXT_LG: Pixels = px(16.);
    /// Titre de section.
    pub const TEXT_XL: Pixels = px(20.);
    /// Titre principal d'un écran.
    pub const TEXT_TITLE: Pixels = px(26.);
    /// Compteurs du bandeau de criticité.
    pub const TEXT_COUNTER: Pixels = px(28.);
    /// Notes des jauges.
    pub const TEXT_SCORE: Pixels = px(40.);

    pub const SPACE_1: Pixels = px(4.);
    pub const SPACE_2: Pixels = px(8.);
    pub const SPACE_3: Pixels = px(12.);
    pub const SPACE_4: Pixels = px(16.);
    pub const SPACE_5: Pixels = px(20.);
    pub const SPACE_6: Pixels = px(24.);
    pub const SPACE_8: Pixels = px(32.);

    /// Boutons et champs.
    pub const RADIUS: Pixels = px(8.);
    /// Cartes et panneaux.
    pub const RADIUS_LG: Pixels = px(12.);
    /// Badges.
    pub const RADIUS_SM: Pixels = px(6.);

    /// Contrôles compacts (listes, filtres).
    pub const CONTROL_H: Pixels = px(28.);
    /// Boutons principaux de l'en-tête.
    pub const BUTTON_H: Pixels = px(38.);
    /// Lignes du menu latéral.
    pub const NAV_H: Pixels = px(36.);
    pub const BAR_H: Pixels = px(4.);
    pub const DOT: Pixels = px(6.);
    pub const ICON: Pixels = px(16.);
    pub const ICON_SM: Pixels = px(14.);
    /// Icônes du menu latéral et des cartes.
    pub const ICON_LG: Pixels = px(18.);

    /// Menu latéral : largeur nominale et réduite.
    pub const SIDEBAR_W: Pixels = px(248.);
    pub const SIDEBAR_W_COLLAPSED: Pixels = px(64.);
    /// Barre de statut.
    pub const STATUS_H: Pixels = px(34.);
}

/// Apparence choisie dans les Réglages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeMode {
    Light,
    Dark,
    /// Suit l'apparence de macOS.
    System,
}

impl ThemeMode {
    pub const ALL: [Self; 3] = [Self::Light, Self::Dark, Self::System];

    pub fn label(self) -> &'static str {
        match self {
            Self::Light => "Clair",
            Self::Dark => "Sombre",
            Self::System => "Système",
        }
    }

    /// Valeur enregistrée dans les réglages.
    pub fn key(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Dark => "dark",
            Self::System => "system",
        }
    }

    pub fn from_key(key: &str) -> Self {
        match key {
            "dark" => Self::Dark,
            "light" => Self::Light,
            "system" => Self::System,
            // Thème principal : Cyber Watch (sombre).
            _ => Self::Dark,
        }
    }
}

/// Thème sombre en cours (fixé par la fenêtre principale à chaque rendu).
static DARK: AtomicBool = AtomicBool::new(true);

/// Choisit le thème utilisé par [`Theme::current`].
pub fn set_dark(dark: bool) {
    DARK.store(dark, Ordering::Relaxed);
}

/// Jetons de couleur. `Copy` : les composants le reçoivent par valeur.
#[derive(Clone, Copy, Debug)]
pub struct Theme {
    /// Fond de la fenêtre.
    pub bg_page: Hsla,
    /// Menu latéral.
    pub bg_sidebar: Hsla,
    /// Cartes et panneaux.
    pub bg_surface: Hsla,
    pub bg_hover: Hsla,
    /// Élément sélectionné (fond turquoise sombre).
    pub bg_active: Hsla,
    pub border: Hsla,
    pub border_soft: Hsla,

    /// Texte principal, secondaire, discret.
    pub ink: Hsla,
    pub ink_muted: Hsla,
    pub ink_soft: Hsla,

    /// Turquoise : action principale, élément actif, progression.
    pub accent: Hsla,
    pub accent_hover: Hsla,
    pub accent_pressed: Hsla,
    /// Texte posé sur `accent`.
    pub on_accent: Hsla,
    /// Accent lisible en texte (liens, valeurs mises en avant).
    pub accent_text: Hsla,
    /// Fond teinté d'accent (bandeaux d'information).
    pub accent_soft: Hsla,

    pub success: Hsla,
    /// Fond d'une ligne marquée comme corrigée.
    pub success_bg: Hsla,
    pub warning: Hsla,
    pub danger: Hsla,
    /// Fond des jauges et barres.
    pub track: Hsla,

    /// Criticité : critique, élevée, modérée, faible, inconnue. « Faible »
    /// reste bleu, distinct du vert de réussite.
    pub severity_critical: Hsla,
    pub severity_high: Hsla,
    pub severity_medium: Hsla,
    pub severity_low: Hsla,
    pub severity_unknown: Hsla,

    /// Bandeaux d'information discrets (fond et bordure, texte).
    pub vigie_bg: Hsla,
    pub vigie_border: Hsla,
    pub vigie_text: Hsla,

    pub code_bg: Hsla,
    pub code_text: Hsla,
    pub code_comment: Hsla,
    pub code_line_number: Hsla,
    /// Éditeur de code : mots-clés, chaînes, nombres, sélection, ligne courante.
    pub code_keyword: Hsla,
    pub code_string: Hsla,
    pub code_number: Hsla,
    pub code_selection: Hsla,
    pub code_current_line: Hsla,
    /// Fond des lignes qui portent un problème, selon la gravité.
    pub code_line_critical: Hsla,
    pub code_line_warning: Hsla,
}

fn hex(value: u32) -> Hsla {
    rgb(value).into()
}

/// `color` avec l'opacité `alpha` (fonds teintés des badges).
pub fn alpha(color: Hsla, alpha: f32) -> Hsla {
    Hsla { a: alpha, ..color }
}

impl Theme {
    /// Thème choisi dans les Réglages (sombre par défaut).
    pub fn current() -> Self {
        if DARK.load(Ordering::Relaxed) {
            Self::dark()
        } else {
            Self::light()
        }
    }

    /// Cyber Watch : bleu nuit profond, accents turquoise.
    pub fn dark() -> Self {
        Self {
            bg_page: hex(0x0B1120),
            bg_sidebar: hex(0x0F172A),
            bg_surface: hex(0x151F32),
            bg_hover: hex(0x1B2A40),
            bg_active: hex(0x16383E),
            border: hex(0x263449),
            border_soft: hex(0x1C283B),

            ink: hex(0xF1F5F9),
            ink_muted: hex(0x94A3B8),
            ink_soft: hex(0x64748B),

            accent: hex(0x2DD4BF),
            accent_hover: hex(0x5EEAD4),
            accent_pressed: hex(0x14B8A6),
            on_accent: hex(0x04201C),
            accent_text: hex(0x5EEAD4),
            accent_soft: hex(0x112B33),

            success: hex(0x22C55E),
            success_bg: hex(0x10261C),
            warning: hex(0xFBBF24),
            danger: hex(0xEF4444),
            track: hex(0x263449),

            severity_critical: hex(0xEF4444),
            severity_high: hex(0xF97316),
            severity_medium: hex(0xFBBF24),
            severity_low: hex(0x60A5FA),
            severity_unknown: hex(0x64748B),

            vigie_bg: hex(0x112B33),
            vigie_border: hex(0x1F4D52),
            vigie_text: hex(0x5EEAD4),

            code_bg: hex(0x0E1626),
            code_text: hex(0xE2E8F0),
            code_comment: hex(0x64748B),
            code_line_number: hex(0x475569),
            code_keyword: hex(0xC4B5FD),
            code_string: hex(0x86EFAC),
            code_number: hex(0xFDBA74),
            code_selection: hex(0x1F4D52),
            code_current_line: hex(0x131D2E),
            code_line_critical: hex(0x3A1620),
            code_line_warning: hex(0x33270F),
        }
    }

    /// Thème clair : ardoise claire, turquoise foncé pour rester lisible.
    pub fn light() -> Self {
        Self {
            bg_page: hex(0xF1F5F9),
            bg_sidebar: hex(0xE8EEF5),
            bg_surface: hex(0xFFFFFF),
            bg_hover: hex(0xEEF3F8),
            bg_active: hex(0xD5F3EF),
            border: hex(0xD5DEE8),
            border_soft: hex(0xE5EBF2),

            ink: hex(0x0F172A),
            ink_muted: hex(0x475569),
            ink_soft: hex(0x64748B),

            accent: hex(0x14B8A6),
            accent_hover: hex(0x2DD4BF),
            accent_pressed: hex(0x0F766E),
            on_accent: hex(0x04201C),
            accent_text: hex(0x0F766E),
            accent_soft: hex(0xE6F7F5),

            success: hex(0x15803D),
            success_bg: hex(0xEAF7EE),
            warning: hex(0xA16207),
            danger: hex(0xDC2626),
            track: hex(0xE2E8F0),

            severity_critical: hex(0xDC2626),
            severity_high: hex(0xEA580C),
            severity_medium: hex(0xCA8A04),
            severity_low: hex(0x2563EB),
            severity_unknown: hex(0x64748B),

            vigie_bg: hex(0xE6F7F5),
            vigie_border: hex(0xA7E3DA),
            vigie_text: hex(0x0F766E),

            code_bg: hex(0xF8FAFC),
            code_text: hex(0x0F172A),
            code_comment: hex(0x64748B),
            code_line_number: hex(0x94A3B8),
            code_keyword: hex(0x7C3AED),
            code_string: hex(0x15803D),
            code_number: hex(0xC2410C),
            code_selection: hex(0xCCEFEA),
            code_current_line: hex(0xF1F5F9),
            code_line_critical: hex(0xFDECEC),
            code_line_warning: hex(0xFEF6E0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ThemeMode;

    #[test]
    fn theme_modes_round_trip_through_settings() {
        for mode in ThemeMode::ALL {
            assert_eq!(ThemeMode::from_key(mode.key()), mode);
        }
        assert_eq!(ThemeMode::from_key(""), ThemeMode::Dark);
    }
}
