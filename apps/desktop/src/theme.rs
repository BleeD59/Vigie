//! Charte graphique Vigie : couleurs, polices et métriques.
//!
//! Les couleurs reprennent `heraldapp-rs/style/_theme.scss` (or, encre brune,
//! fond crème).

use std::sync::atomic::{AtomicBool, Ordering};

use gpui::{Hsla, rgb};

/// Familles de polices embarquées (voir [`crate::assets`]).
pub mod fonts {
    pub const SANS: &str = "Inter";
    /// Nom de famille enregistré dans les fichiers Fontsource de Space Grotesk.
    /// Réservé au logotype et à la note du projet.
    pub const DISPLAY: &str = "Space Grotesk Light";
    pub const MONO: &str = "JetBrains Mono";
}

/// Tailles, espacements et rayons. Aucune autre valeur en dur dans `src/ui/`.
pub mod metrics {
    use gpui::{Pixels, px};

    pub const TEXT_XS: Pixels = px(11.);
    pub const TEXT_SM: Pixels = px(12.);
    pub const TEXT_BASE: Pixels = px(13.);
    pub const TEXT_MD: Pixels = px(14.);
    pub const TEXT_LG: Pixels = px(16.);
    pub const TEXT_XL: Pixels = px(20.);
    /// Note du projet, seul grand chiffre de l'interface.
    pub const TEXT_SCORE: Pixels = px(40.);

    pub const SPACE_1: Pixels = px(4.);
    pub const SPACE_2: Pixels = px(8.);
    pub const SPACE_3: Pixels = px(12.);
    pub const SPACE_4: Pixels = px(16.);
    pub const SPACE_5: Pixels = px(20.);
    pub const SPACE_6: Pixels = px(24.);
    pub const SPACE_8: Pixels = px(32.);

    pub const RADIUS: Pixels = px(6.);
    pub const RADIUS_LG: Pixels = px(8.);

    pub const CONTROL_H: Pixels = px(28.);
    pub const BAR_H: Pixels = px(4.);
    pub const DOT: Pixels = px(6.);
    pub const ICON: Pixels = px(16.);
    pub const ICON_SM: Pixels = px(14.);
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
            "system" => Self::System,
            _ => Self::Light,
        }
    }
}

/// Thème sombre en cours (fixé par la fenêtre principale à chaque rendu).
static DARK: AtomicBool = AtomicBool::new(false);

/// Choisit le thème utilisé par [`Theme::current`].
pub fn set_dark(dark: bool) {
    DARK.store(dark, Ordering::Relaxed);
}

/// Jetons de couleur. `Copy` : les composants le reçoivent par valeur.
#[derive(Clone, Copy, Debug)]
pub struct Theme {
    pub bg_page: Hsla,
    pub bg_surface: Hsla,
    pub bg_hover: Hsla,
    pub bg_active: Hsla,
    pub border: Hsla,
    pub border_soft: Hsla,

    pub ink: Hsla,
    pub ink_muted: Hsla,
    pub ink_soft: Hsla,

    /// Or de la marque : fond du bouton principal et barres de progression.
    pub accent: Hsla,
    /// Texte posé sur `accent`.
    pub on_accent: Hsla,
    /// Or lisible en texte sur fond clair (liens, points gagnés).
    pub accent_text: Hsla,

    pub success: Hsla,
    /// Fond d'une ligne marquée comme corrigée.
    pub success_bg: Hsla,
    /// Fond doré très clair (bandeau du plan de correction).
    pub accent_soft: Hsla,
    pub warning: Hsla,
    pub danger: Hsla,
    pub track: Hsla,

    /// Emblème animé du Vigie (`herald-pro-animated.svg`).
    pub emblem_wing: Hsla,
    pub emblem_wing_deep: Hsla,
    pub emblem_line: Hsla,
    /// Or du héraut : auréoles, ailes des titres, courbe de la note.
    pub halo: Hsla,
    /// Bandeau « Le héraut annonce » : fond et bordure.
    pub vigie_bg: Hsla,
    pub vigie_border: Hsla,
    /// Texte des titres ornés d'ailes.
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

impl Theme {
    /// Thème choisi dans les Réglages (clair, sombre ou selon le système).
    pub fn current() -> Self {
        if DARK.load(Ordering::Relaxed) {
            Self::dark()
        } else {
            Self::light()
        }
    }

    pub fn light() -> Self {
        Self {
            bg_page: hex(0xF5F0E6),
            bg_surface: hex(0xFFFFFF),
            bg_hover: hex(0xF8F4EA),
            bg_active: hex(0xF1E6C8),
            border: hex(0xE3D9C0),
            border_soft: hex(0xEEE8DA),

            ink: hex(0x2B2318),
            ink_muted: hex(0x6B6357),
            ink_soft: hex(0x8A7D62),

            accent: hex(0xEAA11A),
            on_accent: hex(0x2B2318),
            accent_text: hex(0x7A5A12),

            success: hex(0x2F7A4A),
            success_bg: hex(0xF2F8F3),
            accent_soft: hex(0xFFFBEF),
            warning: hex(0x8F5F00),
            danger: hex(0xB8372A),
            track: hex(0xECE3CD),

            emblem_wing: hex(0xFFFDF7),
            emblem_wing_deep: hex(0xF3E6C4),
            emblem_line: hex(0xB8914A),
            halo: hex(0xC8A96A),
            vigie_bg: hex(0xFDF7E6),
            vigie_border: hex(0xE6D6A8),
            vigie_text: hex(0x9A7A3A),

            code_bg: hex(0xFBF8F1),
            code_text: hex(0x2B2318),
            code_comment: hex(0x8A7D62),
            code_line_number: hex(0xB0A486),
            code_keyword: hex(0x8A3FA0),
            code_string: hex(0x2F7A4A),
            code_number: hex(0x9A5B0E),
            code_selection: hex(0xF3DFA8),
            code_current_line: hex(0xF5EFE2),
            code_line_critical: hex(0xFBE9E5),
            code_line_warning: hex(0xFBF1D9),
        }
    }

    /// Thème sombre : brun très foncé, encre crème, or conservé.
    pub fn dark() -> Self {
        Self {
            bg_page: hex(0x1B1712),
            bg_surface: hex(0x24201A),
            bg_hover: hex(0x2C2720),
            bg_active: hex(0x3A301F),
            border: hex(0x3A3328),
            border_soft: hex(0x2F2A22),

            ink: hex(0xEEE7DA),
            ink_muted: hex(0xB3A893),
            ink_soft: hex(0x8D826D),

            accent: hex(0xEAA11A),
            on_accent: hex(0x1B1712),
            accent_text: hex(0xE8BE68),

            success: hex(0x6CC28A),
            success_bg: hex(0x1F2D23),
            accent_soft: hex(0x2E2617),
            warning: hex(0xE0A63A),
            danger: hex(0xEF7A6A),
            track: hex(0x3A3328),

            emblem_wing: hex(0x2A241C),
            emblem_wing_deep: hex(0x3A301F),
            emblem_line: hex(0xC8A96A),
            halo: hex(0xC8A96A),
            vigie_bg: hex(0x2A2317),
            vigie_border: hex(0x4A3D22),
            vigie_text: hex(0xE0BE72),

            code_bg: hex(0x201C16),
            code_text: hex(0xE6DFD2),
            code_comment: hex(0x8D826D),
            code_line_number: hex(0x6B6253),
            code_keyword: hex(0xC792EA),
            code_string: hex(0x8FCB9B),
            code_number: hex(0xE9A45B),
            code_selection: hex(0x4A3D22),
            code_current_line: hex(0x29241D),
            code_line_critical: hex(0x3A2220),
            code_line_warning: hex(0x3A3020),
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
        assert_eq!(ThemeMode::from_key(""), ThemeMode::Light);
    }
}
