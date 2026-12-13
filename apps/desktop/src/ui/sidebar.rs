//! Menu latéral : identité Vigie, navigation par groupes (espace projet,
//! cybersécurité, configuration), version. Chaque entrée ouvre un écran ou
//! une vue qui existe ; les badges ne montrent que des nombres réels.

use gpui::{FontWeight, SharedString, Window, div, prelude::*, px};

use super::app::{ALERTS_ENABLED, Screen, VigieApp, WorkspaceView};
use super::components::{Icon, IconName, Logo, Tooltip};
use super::security::SecurityFocus;
use super::settings::SettingsTab;
use crate::store;
use crate::theme::{Theme, alpha, fonts, metrics};

/// Destinations du menu.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Nav {
    Projects,
    Dashboard,
    Analysis,
    Cartography,
    Vulnerabilities,
    Secrets,
    Dependencies,
    AccessControl,
    Llm,
    Asvs,
    Dast,
    Alerts,
    Bases,
    Rules,
    Plugins,
    Settings,
}

impl Nav {
    fn label(self) -> &'static str {
        match self {
            Self::Projects => "Projets",
            Self::Dashboard => "Vue d'ensemble",
            Self::Analysis => "Analyse",
            Self::Cartography => "Cartographie",
            Self::Vulnerabilities => "Vulnérabilités",
            Self::Secrets => "Secrets",
            Self::Dependencies => "Dépendances",
            Self::AccessControl => "Contrôle d'accès",
            Self::Llm => "LLM & MCP",
            Self::Asvs => "OWASP / ASVS",
            Self::Dast => "Tests dynamiques",
            Self::Alerts => "Alertes CVE",
            Self::Bases => "Bases locales",
            Self::Rules => "Règles",
            Self::Plugins => "Plugins",
            Self::Settings => "Paramètres",
        }
    }

    fn icon(self) -> IconName {
        match self {
            Self::Projects => IconName::Folder,
            Self::Dashboard => IconName::Home,
            Self::Analysis => IconName::Play,
            Self::Cartography => IconName::Map,
            Self::Vulnerabilities => IconName::Shield,
            Self::Secrets => IconName::Key,
            Self::Dependencies => IconName::Package,
            Self::AccessControl => IconName::User,
            Self::Llm => IconName::Cpu,
            Self::Asvs => IconName::ShieldCheck,
            Self::Dast => IconName::Globe,
            Self::Alerts => IconName::Bell,
            Self::Bases => IconName::Database,
            Self::Rules => IconName::Sliders,
            Self::Plugins => IconName::Puzzle,
            Self::Settings => IconName::Settings,
        }
    }

    /// Entrées qui portent sur le projet sélectionné et son dernier audit.
    fn needs_report(self) -> bool {
        matches!(
            self,
            Self::Analysis
                | Self::Cartography
                | Self::Vulnerabilities
                | Self::Secrets
                | Self::Dependencies
                | Self::AccessControl
                | Self::Llm
                | Self::Asvs
                | Self::Dast
        )
    }

    fn focus(self) -> Option<SecurityFocus> {
        match self {
            Self::Cartography => Some(SecurityFocus::Cartography),
            Self::Secrets => Some(SecurityFocus::Secrets),
            Self::AccessControl => Some(SecurityFocus::AccessControl),
            Self::Llm => Some(SecurityFocus::Llm),
            Self::Asvs => Some(SecurityFocus::Asvs),
            Self::Vulnerabilities => Some(SecurityFocus::Findings),
            Self::Dast => Some(SecurityFocus::Dast),
            _ => None,
        }
    }
}

const GROUPS: [(&str, &[Nav]); 3] = [
    (
        "Espace projet",
        &[
            Nav::Projects,
            Nav::Dashboard,
            Nav::Analysis,
            Nav::Cartography,
        ],
    ),
    (
        "Cybersécurité",
        &[
            Nav::Vulnerabilities,
            Nav::Secrets,
            Nav::Dependencies,
            Nav::AccessControl,
            Nav::Llm,
            Nav::Asvs,
            Nav::Dast,
            Nav::Alerts,
        ],
    ),
    (
        "Configuration",
        &[Nav::Bases, Nav::Rules, Nav::Plugins, Nav::Settings],
    ),
];

/// Pastille à droite d'une entrée.
enum Badge {
    Count(usize, gpui::Hsla),
    Icon(IconName, gpui::Hsla),
}

impl VigieApp {
    /// L'entrée `nav` correspond-elle à l'écran affiché ?
    fn nav_active(&self, nav: Nav) -> bool {
        let analysis = self.screen == Screen::Analysis;
        let view = self.workspace_view;
        match nav {
            Nav::Projects => self.screen == Screen::Home,
            Nav::Dashboard => matches!(self.screen, Screen::Dashboard | Screen::Project),
            Nav::Analysis => {
                analysis
                    && !(view == WorkspaceView::Dependencies
                        || view == WorkspaceView::Security
                            && self.security_focus != SecurityFocus::All)
            }
            Nav::Dependencies => analysis && view == WorkspaceView::Dependencies,
            Nav::Vulnerabilities
            | Nav::Cartography
            | Nav::Secrets
            | Nav::AccessControl
            | Nav::Llm
            | Nav::Asvs
            | Nav::Dast => {
                analysis
                    && view == WorkspaceView::Security
                    && Some(self.security_focus) == nav.focus()
            }
            Nav::Alerts => self.screen == Screen::Alerts,
            Nav::Rules => self.screen == Screen::Rules,
            Nav::Bases => {
                self.screen == Screen::Settings && self.settings.tab == SettingsTab::Bases
            }
            Nav::Plugins => {
                self.screen == Screen::Settings && self.settings.tab == SettingsTab::Plugins
            }
            Nav::Settings => {
                self.screen == Screen::Settings
                    && !matches!(self.settings.tab, SettingsTab::Bases | SettingsTab::Plugins)
            }
        }
    }

    pub(super) fn navigate(&mut self, nav: Nav, window: &mut Window, cx: &mut Context<Self>) {
        self.project_menu_open = false;
        if nav.needs_report() && self.report().is_none() {
            // Pas encore d'audit : la page du projet propose de le lancer.
            self.screen = Screen::Project;
            cx.notify();
            return;
        }
        match nav {
            Nav::Projects => self.go_home(cx),
            Nav::Dashboard => self.open_dashboard(cx),
            Nav::Analysis => {
                self.screen = Screen::Analysis;
                self.security_focus = SecurityFocus::All;
                if self.workspace_view == WorkspaceView::Dependencies {
                    self.set_workspace_view(WorkspaceView::General, window, cx);
                } else if self.workspace_view == WorkspaceView::Security {
                    self.set_workspace_view(WorkspaceView::Security, window, cx);
                }
            }
            Nav::Dependencies => {
                self.screen = Screen::Analysis;
                self.set_workspace_view(WorkspaceView::Dependencies, window, cx);
            }
            Nav::Vulnerabilities
            | Nav::Cartography
            | Nav::Secrets
            | Nav::AccessControl
            | Nav::Llm
            | Nav::Asvs
            | Nav::Dast => {
                if nav == Nav::Dast {
                    self.ensure_dast_form(window, cx);
                }
                self.screen = Screen::Analysis;
                self.security_focus = nav.focus().unwrap_or_default();
                self.set_workspace_view(WorkspaceView::Security, window, cx);
            }
            Nav::Alerts => self.open_alerts(cx),
            Nav::Rules => self.open_rules(cx),
            Nav::Bases | Nav::Plugins | Nav::Settings => {
                self.open_settings(cx);
                self.settings.tab = match nav {
                    Nav::Bases => SettingsTab::Bases,
                    Nav::Plugins => SettingsTab::Plugins,
                    _ if matches!(self.settings.tab, SettingsTab::Bases | SettingsTab::Plugins) => {
                        SettingsTab::Appearance
                    }
                    _ => self.settings.tab,
                };
            }
        }
        cx.notify();
    }

    fn nav_badge(&self, nav: Nav, theme: Theme) -> Option<Badge> {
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
                super::shell::BasesStatus::Verified { .. } => {
                    Badge::Icon(IconName::CheckCircle, theme.success)
                }
                super::shell::BasesStatus::Checking => {
                    Badge::Icon(IconName::Hourglass, theme.ink_soft)
                }
                super::shell::BasesStatus::Missing => {
                    Badge::Icon(IconName::AlertTriangle, theme.warning)
                }
                super::shell::BasesStatus::Failed(_) => {
                    Badge::Icon(IconName::XCircle, theme.danger)
                }
            }),
            _ => None,
        }
    }

    pub(super) fn render_sidebar(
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
                        store::set_setting(super::shell::SIDEBAR_COLLAPSED, app.sidebar_collapsed);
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

fn nav_row(
    nav: Nav,
    active: bool,
    badge: Option<Badge>,
    collapsed: bool,
    theme: Theme,
    on_click: impl Fn(&gpui::ClickEvent, &mut Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    let label = nav.label();
    div()
        .id(SharedString::new_static(label))
        .relative()
        .flex()
        .items_center()
        .gap(metrics::SPACE_3)
        .h(metrics::NAV_H)
        .px(metrics::SPACE_3)
        .rounded(metrics::RADIUS)
        .cursor_pointer()
        .when(collapsed, |this| this.justify_center().px(px(0.)))
        .when(active, |this| {
            this.bg(theme.bg_active)
                .text_color(theme.ink)
                .font_weight(FontWeight::SEMIBOLD)
                // Indicateur vertical turquoise.
                .child(
                    div()
                        .absolute()
                        .left(px(0.))
                        .top(px(8.))
                        .bottom(px(8.))
                        .w(px(3.))
                        .rounded_full()
                        .bg(theme.accent),
                )
        })
        .when(!active, |this| {
            this.text_color(theme.ink_muted)
                .hover(move |s| s.bg(theme.bg_hover).text_color(theme.ink))
        })
        .when(collapsed, |this| {
            this.tooltip(move |_, cx| Tooltip::view(label, cx))
        })
        .on_click(on_click)
        .child(
            Icon::new(
                nav.icon(),
                if active {
                    theme.accent
                } else {
                    theme.ink_muted
                },
            )
            .size(metrics::ICON_LG),
        )
        .when(!collapsed, |this| {
            this.child(div().flex_1().min_w_0().truncate().child(label))
                .children(badge.map(|badge| {
                    match badge {
                        Badge::Count(n, color) => div()
                            .min_w(px(22.))
                            .px(metrics::SPACE_2)
                            .py(px(1.))
                            .rounded_full()
                            .bg(alpha(color, 0.18))
                            .text_color(color)
                            .text_size(metrics::TEXT_XS)
                            .font_weight(FontWeight::SEMIBOLD)
                            .flex()
                            .justify_center()
                            .child(n.to_string())
                            .into_any_element(),
                        Badge::Icon(icon, color) => Icon::new(icon, color)
                            .size(metrics::ICON)
                            .into_any_element(),
                    }
                }))
        })
}

fn section_label(text: &'static str, theme: Theme) -> impl IntoElement {
    div()
        .px(metrics::SPACE_3)
        .pt(metrics::SPACE_2)
        .pb(metrics::SPACE_1)
        .text_size(metrics::TEXT_XS)
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(theme.ink_soft)
        .child(text.to_uppercase())
}
