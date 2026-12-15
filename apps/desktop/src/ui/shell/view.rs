//! Barres de l'interface : en-tête, statut.

use super::*;

impl VigieApp {
    /// Liste déroulante des projets sous le sélecteur de l'en-tête.
    pub(in crate::ui) fn render_project_menu(
        &self,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        if !self.project_menu_open {
            return None;
        }
        let left = if self.sidebar_collapsed {
            metrics::SIDEBAR_W_COLLAPSED
        } else {
            metrics::SIDEBAR_W
        } + metrics::SPACE_6;
        let rows = self.projects.iter().enumerate().map(|(ix, project)| {
            let selected = ix == self.selected_project;
            let group = SharedString::from(format!("menu-project-{ix}"));
            let cloned = project.remote.is_some();
            div()
                .id(("menu-project", ix))
                .group(group.clone())
                .flex()
                .items_center()
                .gap(metrics::SPACE_3)
                .px(metrics::SPACE_3)
                .py(metrics::SPACE_2)
                .rounded(metrics::RADIUS)
                .cursor_pointer()
                .when(selected, |this| this.bg(theme.bg_active))
                .when(!selected, |this| this.hover(|s| s.bg(theme.bg_hover)))
                .on_click(cx.listener(move |app, _, _, cx| {
                    app.project_menu_open = false;
                    app.open_project(ix, cx);
                }))
                .child(
                    Icon::new(
                        if project.remote.is_some() {
                            IconName::GitHub
                        } else {
                            IconName::Folder
                        },
                        if selected {
                            theme.accent
                        } else {
                            theme.ink_muted
                        },
                    )
                    .size(metrics::ICON),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .child(div().truncate().child(project.name.clone()))
                        .child(
                            div()
                                .truncate()
                                .font_family(fonts::MONO)
                                .text_size(metrics::TEXT_XS)
                                .text_color(theme.ink_soft)
                                .child(project.path.display().to_string()),
                        ),
                )
                .child(crate::ui::components::GradeText::new(
                    project.grade(),
                    theme,
                ))
                .child(
                    div()
                        .id(("menu-remove-project", ix))
                        .flex_none()
                        .p(metrics::SPACE_1)
                        .rounded(metrics::RADIUS_SM)
                        .opacity(0.)
                        .group_hover(group, |s| s.opacity(1.))
                        .hover(|s| s.bg(theme.border))
                        .on_click(cx.listener(move |app, _, window, cx| {
                            cx.stop_propagation();
                            app.project_menu_open = false;
                            app.confirm_remove_project(ix, window, cx);
                        }))
                        .tooltip(move |_, cx| {
                            Tooltip::view(
                                if cloned {
                                    "Supprimer le projet et sa copie locale"
                                } else {
                                    "Retirer de Vigie (le dossier reste sur le disque)"
                                },
                                cx,
                            )
                        })
                        .child(Icon::new(IconName::Close, theme.ink_soft).size(metrics::ICON_SM)),
                )
        });
        Some(
            div()
                .id("project-menu-backdrop")
                .absolute()
                .inset_0()
                .on_click(cx.listener(|app, _, _, cx| {
                    app.project_menu_open = false;
                    cx.notify();
                }))
                .child(
                    div()
                        .id("project-menu")
                        .absolute()
                        .top(px(104.))
                        .left(left)
                        .w(px(560.))
                        .max_h(px(440.))
                        .overflow_y_scroll()
                        .flex()
                        .flex_col()
                        .gap(px(2.))
                        .p(metrics::SPACE_2)
                        .rounded(metrics::RADIUS_LG)
                        .bg(theme.bg_surface)
                        .border_1()
                        .border_color(theme.border)
                        .shadow_lg()
                        .on_click(|_, _, cx| cx.stop_propagation())
                        .children(rows)
                        .when(self.projects.is_empty(), |this| {
                            this.child(
                                div()
                                    .p(metrics::SPACE_3)
                                    .text_color(theme.ink_muted)
                                    .child("Aucun projet pour l'instant."),
                            )
                        })
                        .child(div().h(px(1.)).my(metrics::SPACE_1).bg(theme.border_soft))
                        .child(
                            div()
                                .flex()
                                .gap(metrics::SPACE_2)
                                .child(
                                    Button::new("menu-new-project", "Nouveau projet", theme)
                                        .icon(IconName::Plus)
                                        .variant(ButtonVariant::Ghost)
                                        .on_click(cx.listener(|app, _, window, cx| {
                                            app.project_menu_open = false;
                                            app.open_new_project(window, cx);
                                        })),
                                )
                                .child(
                                    Button::new("menu-all-projects", "Tous les projets", theme)
                                        .variant(ButtonVariant::Ghost)
                                        .on_click(cx.listener(|app, _, _, cx| {
                                            app.project_menu_open = false;
                                            app.go_home(cx);
                                        })),
                                ),
                        ),
                )
                .into_any_element(),
        )
    }

    pub(in crate::ui) fn render_app_status_bar(
        &self,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let project = self.project();
        let snapshot = project.and_then(|p| self.dashboards.get(&p.path));
        let report = self.report();
        let analyzing = project.is_some_and(|p| self.is_analyzing(&p.path));
        let mut items: Vec<AnyElement> = Vec::new();

        if analyzing {
            items.push(status_item(
                IconName::Hourglass,
                "Audit en cours".into(),
                theme.accent,
                theme,
            ));
        } else if let Some(report) = report {
            let seconds = report.summary.duration_ms as f32 / 1000.;
            let partial = snapshot.is_some_and(|s| s.security.partial);
            items.push(status_item(
                if partial {
                    IconName::AlertTriangle
                } else {
                    IconName::CheckCircle
                },
                format!(
                    "Audit {} en {} · {}",
                    if partial { "partiel" } else { "terminé" },
                    duration_label(seconds),
                    report.summary.analyzed_at
                )
                .into(),
                if partial {
                    theme.warning
                } else {
                    theme.success
                },
                theme,
            ));
            items.push(status_item(
                IconName::Layers,
                format!("{} fichiers analysés", report.summary.file_count).into(),
                theme.ink_muted,
                theme,
            ));
        } else if project.is_some() {
            items.push(status_item(
                IconName::Circle,
                "Aucun audit pour ce projet".into(),
                theme.ink_soft,
                theme,
            ));
        }

        let (icon, text, color) = match &self.bases_status {
            BasesStatus::Checking => (
                IconName::Hourglass,
                "Bases locales : vérification de la signature…".to_owned(),
                theme.ink_muted,
            ),
            BasesStatus::Verified { version, date } => (
                IconName::Database,
                match date {
                    Some(d) => format!("Bases signées ({}) · vérifiées", date::date_label(*d)),
                    None => format!("Bases signées {version} · vérifiées"),
                },
                theme.success,
            ),
            BasesStatus::Missing => (
                IconName::AlertTriangle,
                "Bases locales absentes : contrôles de dépendances non effectués".to_owned(),
                theme.warning,
            ),
            BasesStatus::Failed(e) => (
                IconName::XCircle,
                format!("Bases locales : signature non vérifiée ({e})"),
                theme.danger,
            ),
        };
        items.push(status_item(icon, text.into(), color, theme));

        let has_audit = project.is_some_and(|p| self.audits.contains_key(&p.path));
        let export = Button::new("status-export-html", "Rapport HTML", theme)
            .icon(IconName::FileText)
            .disabled(!has_audit)
            .tooltip(if has_audit {
                "Exporter le rapport d'audit en HTML autonome (hors ligne)"
            } else {
                "Lancez un audit dans cette session pour exporter le rapport HTML"
            })
            .on_click(cx.listener(|app, _, _, cx| app.export_audit_html(cx)));

        let mut row = div()
            .flex_none()
            .flex()
            .items_center()
            .gap(metrics::SPACE_4)
            .h(metrics::STATUS_H + metrics::SPACE_3)
            .px(metrics::SPACE_6)
            .border_t_1()
            .border_color(theme.border_soft)
            .bg(theme.bg_sidebar)
            .text_size(metrics::TEXT_SM);
        for (i, item) in items.into_iter().enumerate() {
            if i > 0 {
                row = row.child(div().w(px(1.)).h(px(16.)).bg(theme.border));
            }
            row = row.child(item);
        }
        row.child(div().flex_1()).child(export).into_any_element()
    }
}
