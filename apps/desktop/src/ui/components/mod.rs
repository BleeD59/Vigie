//! Composants visuels sans état, réutilisés par les écrans.

mod banner;
mod button;
mod code_area;
mod gauge;
mod icon;
mod labels;
mod logo;
mod progress_bar;
mod text_input;
mod tooltip;

pub use banner::{info_banner, info_banner_with};
pub use button::{Button, ButtonVariant};
pub use code_area::{CodeArea, CodeAreaEvent, Diagnostic};
pub use gauge::{ring_gauge, semi_gauge};
pub use icon::{Icon, IconName};
pub use labels::{GradeText, SeverityLabel, badge, grade_color};
pub use logo::Logo;
pub use progress_bar::ProgressBar;
pub use text_input::{TextInput, TextInputEvent};
pub use tooltip::Tooltip;

/// Raccourcis clavier des champs de saisie, à enregistrer une fois au démarrage.
pub fn bind_input_keys(cx: &mut gpui::App) {
    text_input::bind_text_input_keys(cx);
    code_area::bind_code_area_keys(cx);
}
