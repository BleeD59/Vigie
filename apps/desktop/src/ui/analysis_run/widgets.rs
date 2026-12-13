//! Éléments de l'analyse en cours : anneau, bouton de fermeture.

use super::*;

pub(in crate::ui) fn close_button(theme: Theme, cx: &mut Context<VigieApp>) -> impl IntoElement {
    div()
        .id("analysis-dismiss")
        .flex_none()
        .p(metrics::SPACE_1)
        .rounded(metrics::RADIUS)
        .cursor_pointer()
        .hover(move |style| style.bg(theme.bg_hover))
        .on_click(cx.listener(|app, _, _, cx| app.dismiss_analysis(cx)))
        .child(Icon::new(IconName::Close, theme.ink_soft).size(metrics::ICON_SM))
}

pub(in crate::ui) fn grade_tone(score: u8, theme: &Theme) -> Hsla {
    if score >= 80 {
        theme.success
    } else if score >= 60 {
        theme.warning
    } else {
        theme.danger
    }
}

/// Jauge circulaire : la piste complète, puis l'arc de `value` (0 à 1) depuis le haut.
pub(in crate::ui) fn ring(value: f32, color: Hsla, track: Hsla) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |bounds, _, window, _| {
            let center = bounds.center();
            let radius = bounds.size.width.min(bounds.size.height) / 2. - GAUGE_STROKE / 2.;
            let at = |turn: f32| {
                let angle = (turn - 0.25) * std::f32::consts::TAU;
                point(
                    center.x + radius * angle.cos(),
                    center.y + radius * angle.sin(),
                )
            };
            let arc = |from: f32, to: f32| {
                let mut path = PathBuilder::stroke(GAUGE_STROKE);
                path.move_to(at(from));
                path.arc_to(point(radius, radius), px(0.), to - from > 0.5, true, at(to));
                path.build().ok()
            };
            // Un arc ne peut pas faire un tour complet : deux moitiés.
            for (from, to) in [(0., 0.5), (0.5, 0.9999)] {
                if let Some(path) = arc(from, to) {
                    window.paint_path(path, track);
                }
            }
            let value = value.clamp(0., 0.9999);
            if value > 0.005 {
                if let Some(path) = arc(0., value.min(0.5)) {
                    window.paint_path(path, color);
                }
                if value > 0.5
                    && let Some(path) = arc(0.5, value)
                {
                    window.paint_path(path, color);
                }
            }
        },
    )
    .size_full()
}

/// Durée en secondes, à la française (« 2,4 s »).
pub(in crate::ui) fn seconds(duration: Duration) -> String {
    format!("{:.1} s", duration.as_secs_f32()).replace('.', ",")
}
