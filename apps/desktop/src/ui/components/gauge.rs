//! Jauges vectorielles dessinées à partir de valeurs réelles (aucune image
//! statique) : demi-cercle des notes, anneau de couverture.

use gpui::{Hsla, IntoElement, PathBuilder, Pixels, Styled, canvas, point, px};

/// Demi-cercle ouvert vers le bas, de gauche à droite : la piste, puis la
/// part `value` (0 à 1). Remplit la zone donnée par le parent.
pub fn semi_gauge(value: f32, color: Hsla, track: Hsla, stroke: Pixels) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |bounds, _, window, _| {
            // Centre en bas de la zone ; le rayon tient dans la largeur et la hauteur.
            let radius = (bounds.size.width / 2.).min(bounds.size.height) - stroke / 2.;
            let center = point(bounds.center().x, bounds.origin.y + radius + stroke / 2.);
            // `turn` : 0 à gauche, 0,5 en haut, 1 à droite (angle de π à 2π).
            let at = |turn: f32| {
                let angle = std::f32::consts::PI * (1. + turn);
                point(
                    center.x + radius * angle.cos(),
                    center.y + radius * angle.sin(),
                )
            };
            let arc = |from: f32, to: f32| {
                let mut path = PathBuilder::stroke(stroke);
                path.move_to(at(from));
                path.arc_to(point(radius, radius), px(0.), false, true, at(to));
                path.build().ok()
            };
            if let Some(path) = arc(0., 1.) {
                window.paint_path(path, track);
            }
            let value = value.clamp(0., 1.);
            if value > 0.005
                && let Some(path) = arc(0., value)
            {
                window.paint_path(path, color);
            }
        },
    )
    .size_full()
}

/// Anneau complet : la piste, puis l'arc `value` (0 à 1) depuis le haut, dans
/// le sens horaire.
pub fn ring_gauge(value: f32, color: Hsla, track: Hsla, stroke: Pixels) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |bounds, _, window, _| {
            let center = bounds.center();
            let radius = bounds.size.width.min(bounds.size.height) / 2. - stroke / 2.;
            let at = |turn: f32| {
                let angle = (turn - 0.25) * std::f32::consts::TAU;
                point(
                    center.x + radius * angle.cos(),
                    center.y + radius * angle.sin(),
                )
            };
            let arc = |from: f32, to: f32| {
                let mut path = PathBuilder::stroke(stroke);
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
