//! Rendu de la fenêtre principale.

use super::*;

impl Render for VigieApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        // Apparence : choix des Réglages, ou celle de macOS.
        let dark = match self.theme_mode {
            ThemeMode::Light => false,
            ThemeMode::Dark => true,
            ThemeMode::System => matches!(
                window.appearance(),
                WindowAppearance::Dark | WindowAppearance::VibrantDark
            ),
        };
        crate::theme::set_dark(dark);
        let theme = Theme::current();
        self.viewport_height = window.viewport_size().height;
        self.viewport_width = window.viewport_size().width;
        let root = div()
            .size_full()
            .font_family(fonts::SANS)
            .text_size(metrics::TEXT_BASE)
            .bg(theme.bg_page)
            .text_color(theme.ink);

        if self.screen == Screen::Analysis && self.workspace_view == WorkspaceView::Code {
            self.ensure_ide();
        }
        let (scroll_id, content) = match self.screen {
            Screen::Home => ("home", self.render_overview(theme, cx)),
            Screen::Dashboard => ("dashboard", self.render_dashboard(theme, cx)),
            Screen::Project => ("project", self.render_project_page(theme, cx)),
            Screen::Rules => ("rules", self.render_rules(theme, cx)),
            Screen::Analysis => ("analysis", self.render_analysis(theme, cx)),
            Screen::Alerts => ("alerts", self.render_alerts(theme, cx)),
            Screen::Settings => ("settings", self.render_settings(theme, cx)),
        };

        let title = format!(
            "Vigie — {}",
            match self.screen {
                Screen::Home => "Projets".to_owned(),
                Screen::Dashboard => "Vue d'ensemble".to_owned(),
                Screen::Project => self
                    .project()
                    .map_or_else(|| "Projet".to_owned(), |p| p.name.to_string()),
                Screen::Rules => "Règles".to_owned(),
                Screen::Analysis if self.workspace_view == WorkspaceView::Dependencies => {
                    "Dépendances".to_owned()
                }
                Screen::Analysis => "Problèmes".to_owned(),
                Screen::Alerts => "Alertes CVE".to_owned(),
                Screen::Settings => "Réglages".to_owned(),
            }
        );
        if self.window_title != title {
            window.set_window_title(&title);
            self.window_title = title;
        }
        // Écran d'un projet : la vue et le panneau de la note occupent toute la
        // place ; chaque vue gère ses marges et son défilement.
        let full_bleed = self.screen == Screen::Analysis;

        let new_project = self.render_new_project(theme, cx);
        let rule_drawer = (self.screen == Screen::Rules)
            .then(|| self.render_rule_drawer(theme, cx))
            .flatten();
        let dependency_modal = self.render_dependency_modal(theme, cx);
        let false_positive = self.render_false_positive(theme, cx);
        let header = self.render_header(theme, cx);
        let status_bar = self.render_app_status_bar(theme, cx);
        let project_menu = self.render_project_menu(theme, cx);
        root.relative()
            .flex()
            // Un dossier peut être déposé n'importe où dans la fenêtre.
            .drag_over::<ExternalPaths>(move |style, _, _, _| style.bg(theme.bg_active))
            .on_drop(cx.listener(|app, paths: &ExternalPaths, _, cx| {
                app.add_dropped_paths(paths.paths(), cx);
            }))
            .child(self.render_sidebar(theme, cx))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .flex()
                    .flex_col()
                    .child(header)
                    .child(
                        div()
                            .id(SharedString::new_static(scroll_id))
                            .flex_1()
                            .min_h_0()
                            .when(!full_bleed, |this| {
                                this.overflow_y_scroll()
                                    .px(metrics::SPACE_8)
                                    .py(metrics::SPACE_6)
                            })
                            .child(content),
                    )
                    // Analyse en cours : mémoire et processeur de Vigie.
                    .children(self.render_resource_bar(theme))
                    .child(status_bar),
            )
            .children(project_menu)
            .children(new_project)
            .children(rule_drawer)
            .children(dependency_modal)
            .children(false_positive)
    }
}
