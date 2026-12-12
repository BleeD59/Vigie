use gpui::{App, Hsla, IntoElement, Pixels, RenderOnce, Styled, Window, svg};

use crate::theme::Theme;

/// Phare de Vigie : logo vectoriel (`assets/brand/vigie-logo-mono.svg`),
/// teinté de l'accent du thème sauf couleur imposée.
#[derive(IntoElement)]
pub struct Logo {
    size: Pixels,
    color: Option<Hsla>,
}

impl Logo {
    pub fn new(size: Pixels) -> Self {
        Self { size, color: None }
    }

    #[allow(dead_code)]
    pub fn color(mut self, color: Hsla) -> Self {
        self.color = Some(color);
        self
    }
}

impl RenderOnce for Logo {
    fn render(self, _window: &mut Window, _cx: &mut App) -> impl IntoElement {
        svg()
            .path("brand/vigie-logo-mono.svg")
            .flex_none()
            .size(self.size)
            .text_color(self.color.unwrap_or_else(|| Theme::current().accent))
    }
}
