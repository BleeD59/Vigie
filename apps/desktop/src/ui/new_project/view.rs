//! Vue de la modale « Nouveau projet ».

use super::*;

impl VigieApp {
    /// Voile et modale, par-dessus l'interface.
    pub(in crate::ui) fn render_new_project(
        &self,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> Option<impl IntoElement + use<>> {
        let modal = self.new_project.as_ref()?;
        let body = match modal.step {
            Step::Choose => choices(theme, cx).into_any_element(),
            Step::GitUrl => git_form(modal, theme, cx).into_any_element(),
        };
        let title = match modal.step {
            Step::Choose => "Nouveau projet",
            Step::GitUrl => "Cloner un dépôt Git",
        };

        Some(
            div()
                .id("new-project-overlay")
                .track_focus(&modal.focus)
                .on_key_down(cx.listener(|app, event: &KeyDownEvent, window, cx| {
                    if event.keystroke.key == "escape" {
                        match app.new_project.as_ref().map(|modal| modal.step) {
                            Some(Step::GitUrl) => app.back_to_choices(window, cx),
                            _ => app.close_new_project(cx),
                        }
                    }
                }))
                .absolute()
                .top_0()
                .left_0()
                .size_full()
                .flex()
                .items_center()
                .justify_center()
                .bg(theme.ink.opacity(0.35))
                .on_click(cx.listener(|app, _, _, cx| app.close_new_project(cx)))
                .child(
                    div()
                        .id("new-project-modal")
                        .w(MODAL_WIDTH)
                        .flex()
                        .flex_col()
                        .gap(metrics::SPACE_4)
                        .p(metrics::SPACE_6)
                        .rounded(metrics::RADIUS_LG)
                        .bg(theme.bg_surface)
                        .border_1()
                        .border_color(theme.border)
                        .shadow_lg()
                        // Un clic dans la modale ne la ferme pas.
                        .on_click(|_, _, cx| cx.stop_propagation())
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .child(
                                    div()
                                        .text_size(metrics::TEXT_LG)
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .child(title),
                                )
                                .child(
                                    div()
                                        .id("new-project-close")
                                        .p(metrics::SPACE_1)
                                        .rounded(metrics::RADIUS)
                                        .cursor_pointer()
                                        .hover(move |style| style.bg(theme.bg_hover))
                                        .on_click(
                                            cx.listener(|app, _, _, cx| app.close_new_project(cx)),
                                        )
                                        .child(
                                            Icon::new(IconName::Close, theme.ink_soft)
                                                .size(metrics::ICON_SM),
                                        ),
                                ),
                        )
                        .child(body),
                ),
        )
    }
}
