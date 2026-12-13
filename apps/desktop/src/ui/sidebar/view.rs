//! Vue de la barre latérale.

use super::*;

impl VigieApp {
    pub(in crate::ui) fn nav_badge(&self, nav: Nav, theme: Theme) -> Option<Badge> {
        let snapshot = self.project().and_then(|p| self.dashboards.get(&p.path));
        let count = |n: usize, color| (n > 0).then_some(Badge::Count(n, color));
        match nav {
            Nav::Projects => count(self.projects.len(), theme.ink_soft),
            Nav::Vulnerabilities => snapshot.and_then(|s| {
                count(
                    s.counts.errors + s.counts.warnings + s.counts.infos,
                    if s.counts.errors > 0 {
                        theme.severity_critical
                    } else {
                        theme.severity_high
                    },
                )
            }),
            Nav::Secrets => snapshot.and_then(|s| {
                s.phases
                    .iter()
                    .find(|p| p.number == 1)
                    .and_then(|p| count(p.findings, theme.severity_critical))
            }),
            Nav::Dependencies => self.project().and_then(|project| {
                count(
                    self.alerts
                        .iter()
                        .filter(|a| a.project_path == project.path && a.confirmed)
                        .count(),
                    theme.severity_high,
                )
            }),
            Nav::Alerts => count(self.unread_alert_count(), theme.severity_high),
            Nav::Bases => Some(match &self.bases_status {
                crate::ui::shell::BasesStatus::Verified { .. } => {
                    Badge::Icon(IconName::CheckCircle, theme.success)
                }
                crate::ui::shell::BasesStatus::Checking => {
                    Badge::Icon(IconName::Hourglass, theme.ink_soft)
                }
                crate::ui::shell::BasesStatus::Missing => {
                    Badge::Icon(IconName::AlertTriangle, theme.warning)
                }
                crate::ui::shell::BasesStatus::Failed(_) => {
                    Badge::Icon(IconName::XCircle, theme.danger)
                }
            }),
            _ => None,
        }
    }

    pub(in crate::ui) fn render_sidebar(
        &self,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let collapsed = self.sidebar_collapsed;
        let mut nav = div().flex().flex_col().gap(metrics::SPACE_3);
        for (title, items) in GROUPS {
            let mut group = div().flex().flex_col().gap(px(2.));
            if collapsed {
                group = group.child(div().h(px(1.)).mx(metrics::SPACE_2).bg(theme.border_soft));
            } else {
                group = group.child(section_label(title, theme));
            }
            for &item in items {
                if item == Nav::Alerts && !ALERTS_ENABLED {
                    continue;
                }
                group = group.child(nav_row(
                    item,
                    self.nav_active(item),
                    self.nav_badge(item, theme),
                    collapsed,
                    theme,
                    cx.listener(move |app, _, window, cx| app.navigate(item, window, cx)),
                ));
            }
            nav = nav.child(group);
        }

        let identity = div()
            .flex()
            .items_center()
            .gap(metrics::SPACE_3)
            .px(if collapsed { px(0.) } else { metrics::SPACE_2 })
            .when(collapsed, |this| this.justify_center())
            .child(Logo::new(if collapsed { px(34.) } else { px(46.) }))
            .when(!collapsed, |this| {
                this.child(
                    div()
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .font_family(fonts::DISPLAY)
                                .font_weight(FontWeight::BOLD)
                                .text_size(px(26.))
                                .line_height(px(28.))
                                .child("VIGIE"),
                        )
                        .child(
                            div()
                                .text_size(metrics::TEXT_SM)
                                .text_color(theme.ink_muted)
                                .child("Audit de sécurité du code"),
                        ),
                )
            });

        let footer = div()
            .flex()
            .items_center()
            .gap(metrics::SPACE_2)
            .pt(metrics::SPACE_3)
            .px(metrics::SPACE_2)
            .border_t_1()
            .border_color(theme.border_soft)
            .when(collapsed, |this| this.flex_col())
            .when(!collapsed, |this| {
                this.child(
                    div()
                        .flex_1()
                        .text_size(metrics::TEXT_SM)
                        .text_color(theme.ink_soft)
                        .child(format!("Vigie v{}", crate::VERSION)),
                )
            })
            .child(
                div()
                    .id("sidebar-collapse")
                    .p(metrics::SPACE_1)
                    .rounded(metrics::RADIUS_SM)
                    .cursor_pointer()
                    .hover(move |s| s.bg(theme.bg_hover))
                    .tooltip(move |_, cx| {
                        Tooltip::view(
                            if collapsed {
                                "Déplier le menu"
                            } else {
                                "Réduire le menu aux icônes"
                            },
                            cx,
                        )
                    })
                    .on_click(cx.listener(|app, _, _, cx| {
                        app.sidebar_collapsed = !app.sidebar_collapsed;
                        store::set_setting(
                            crate::ui::shell::SIDEBAR_COLLAPSED,
                            app.sidebar_collapsed,
                        );
                        cx.notify();
                    }))
                    .child(Icon::new(IconName::Menu, theme.ink_soft).size(metrics::ICON)),
            );

        div()
            .id("sidebar")
            .w(if collapsed {
                metrics::SIDEBAR_W_COLLAPSED
            } else {
                metrics::SIDEBAR_W
            })
            .flex_none()
            .h_full()
            .flex()
            .flex_col()
            .gap(metrics::SPACE_5)
            .px(metrics::SPACE_3)
            .pt(metrics::SPACE_5)
            .pb(metrics::SPACE_3)
            .bg(theme.bg_sidebar)
            .border_r_1()
            .border_color(theme.border_soft)
            .child(identity)
            .child(
                div()
                    .id("sidebar-nav")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .child(nav),
            )
            .child(footer)
    }
}
