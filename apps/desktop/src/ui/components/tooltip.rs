//! Infobulle : courte explication au survol (bouton inactif, indicateur).

use gpui::{
    AnyView, App, AppContext, Context, IntoElement, ParentElement, Render, SharedString, Styled,
    Window, div, px,
};

use crate::theme::{Theme, metrics};

pub struct Tooltip {
    text: SharedString,
}

impl Tooltip {
    pub fn view(text: impl Into<SharedString>, cx: &mut App) -> AnyView {
        let text = text.into();
        cx.new(|_| Self { text }).into()
    }
}

impl Render for Tooltip {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        let theme = Theme::current();
        div()
            .max_w(px(340.))
            .px(metrics::SPACE_3)
            .py(metrics::SPACE_2)
            .rounded(metrics::RADIUS)
            .bg(theme.bg_surface)
            .border_1()
            .border_color(theme.border)
            .shadow_md()
            .font_family(crate::theme::fonts::SANS)
            .text_size(metrics::TEXT_SM)
            .text_color(theme.ink)
            .child(self.text.clone())
    }
}
