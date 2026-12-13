//! Bandeau d'information : le phare, un intitulé, une phrase et une action
//! facultative. Statique : aucun effet animé.

use gpui::{AnyElement, Div, FontWeight, SharedString, div, prelude::*, px};

use super::Logo;
use crate::theme::{Theme, metrics};

/// Bandeau d'information avec une action facultative à droite.
pub fn info_banner(
    caption: &str,
    headline: impl Into<SharedString>,
    detail: impl Into<SharedString>,
    action: Option<AnyElement>,
    theme: Theme,
) -> Div {
    info_banner_with(caption, headline, detail, None, action, theme)
}

/// Bandeau d'information avec, sous le texte, un élément de plus (la barre
/// de progression pendant une analyse).
pub fn info_banner_with(
    caption: &str,
    headline: impl Into<SharedString>,
    detail: impl Into<SharedString>,
    below: Option<AnyElement>,
    action: Option<AnyElement>,
    theme: Theme,
) -> Div {
    div()
        .flex()
        .items_center()
        .gap(metrics::SPACE_4)
        .px(metrics::SPACE_5)
        .py(metrics::SPACE_3)
        .rounded(metrics::RADIUS_LG)
        .border_1()
        .border_color(theme.vigie_border)
        .bg(theme.vigie_bg)
        .child(
            div()
                .flex_none()
                .size(px(44.))
                .flex()
                .items_center()
                .justify_center()
                .rounded(metrics::RADIUS)
                .bg(theme.bg_page)
                .border_1()
                .border_color(theme.border)
                .child(Logo::new(px(30.))),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(2.))
                .child(
                    div()
                        .text_size(metrics::TEXT_XS)
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme.vigie_text)
                        .child(caption.to_uppercase()),
                )
                .child(
                    div()
                        .text_size(metrics::TEXT_MD)
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(headline.into()),
                )
                .child(
                    div()
                        .truncate()
                        .text_size(metrics::TEXT_SM)
                        .text_color(theme.ink_muted)
                        .child(detail.into()),
                )
                .children(below.map(|below| div().pt(metrics::SPACE_2).child(below))),
        )
        .children(action)
}
