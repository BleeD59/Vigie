//! Cadre commun à tous les écrans : en-tête (garanties de Vigie, projet
//! sélectionné, actions) et barre de statut (dernier audit, bases locales).
//!
//! Tout ce qui est affiché vient de l'état réel : une information absente est
//! masquée, une signature n'est dite vérifiée qu'après une vérification réussie
//! pendant cette session.

use gpui::{AnyElement, FontWeight, SharedString, div, prelude::*, px};
use vigie_engine::kb::{self, BaseState, Bases};
use vigie_engine::util::date;

use super::app::VigieApp;
use super::components::{Button, ButtonVariant, Icon, IconName, Tooltip};
use crate::theme::{Theme, alpha, fonts, metrics};

/// Réglage : menu latéral réduit.
pub(super) const SIDEBAR_COLLAPSED: &str = "sidebar_collapsed";

/// Bases locales, revérifiées (signature minisign et SHA-256 de chaque
/// fichier) en arrière-plan au démarrage et après chaque changement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum BasesStatus {
    Checking,
    /// Version active vérifiée ; date de la base OSV.
    Verified {
        version: String,
        date: Option<u64>,
    },
    /// Aucune version installée.
    Missing,
    /// Vérification refusée : la base ne doit pas être considérée comme sûre.
    Failed(String),
}

fn verify_installed_bases() -> BasesStatus {
    let store = match vigie_update::store::Store::user() {
        Ok(store) => store,
        Err(e) => return BasesStatus::Failed(e),
    };
    let Some(version) = store.current() else {
        return BasesStatus::Missing;
    };
    match store.verify_installed(&version) {
        Ok(_) => {
            let freshness = vigie_engine::config::DEFAULT_FRESHNESS_DAYS;
            let osv =
                Bases::installed().state(kb::OSV_BASE, kb::OSV_FILE, freshness, date::unix_now());
            let date = match osv {
                BaseState::Present { date, .. } => Some(date),
                BaseState::Missing { .. } => None,
            };
            BasesStatus::Verified { version, date }
        }
        Err(e) => BasesStatus::Failed(e),
    }
}

impl VigieApp {
    /// Revérifie les bases installées hors du fil de l'interface.
    pub(super) fn verify_bases(&mut self, cx: &mut Context<Self>) {
        self.bases_status = BasesStatus::Checking;
        cx.spawn(async move |this, cx| {
            let status = cx
                .background_executor()
                .spawn(async move { verify_installed_bases() })
                .await;
            this.update(cx, |app, cx| {
                app.bases_status = status;
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Une opération réseau explicitement lancée est en cours.
    pub(super) fn network_busy(&self) -> Option<SharedString> {
        self.network_activity.clone().or_else(|| {
            self.new_project
                .as_ref()
                .filter(|modal| modal.is_cloning())
                .map(|_| "Clonage du dépôt".into())
        })
    }

    /// « Actualiser » : met une copie clonée par Vigie au niveau du dépôt
    /// distant (réseau, sur clic), puis relance l'audit.
    pub(super) fn refresh_clone(&mut self, cx: &mut Context<Self>) {
        let Some(project) = self.project() else {
            return;
        };
        if project.remote.is_none() || self.network_activity.is_some() {
            return;
        }
        let path = project.path.clone();
        let ix = self.selected_project;
        self.network_activity = Some("Mise à jour du dépôt".into());
        self.settings.message = None;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { crate::engine::workspace::update_clone(&path) })
                .await;
            this.update(cx, |app, cx| {
                app.network_activity = None;
                match result {
                    Ok(commit) => {
                        app.last_refresh =
                            Some(format!("Dépôt mis à jour : commit {commit}").into());
                        app.analyze_project_at(ix, false, cx);
                    }
                    Err(e) => app.last_refresh = Some(e.into()),
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    pub(super) fn render_header(&self, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        let project = self.project();
        let analyzing = project.is_some_and(|p| self.is_analyzing(&p.path));
        let network = self.network_busy();

        let guarantees = div()
            .flex()
            .items_center()
            .gap(metrics::SPACE_2)
            .child(match &network {
                Some(activity) => guarantee(
                    IconName::Globe,
                    format!("En ligne : {activity}"),
                    "Opération réseau lancée par vous, seule exception au fonctionnement hors ligne.",
                    theme.warning,
                    theme,
                ),
                None => guarantee(
                    IconName::CheckCircle,
                    "Hors ligne".into(),
                    "Analyse faite sur cette machine, sans aucun accès réseau.",
                    theme.accent,
                    theme,
                ),
            })
            .child(guarantee(
                IconName::Layers,
                "Sans IA".into(),
                "Analyse déterministe : règles et bases locales, aucun modèle d'IA.",
                theme.ink_muted,
                theme,
            ))
            .child(guarantee(
                IconName::ShieldCheck,
                "Sans télémétrie".into(),
                "Aucune donnée d'usage n'est envoyée.",
                theme.ink_muted,
                theme,
            ));

        let selector = div()
            .id("project-selector")
            .flex_1()
            .min_w_0()
            .max_w(px(620.))
            .flex()
            .items_center()
            .gap(metrics::SPACE_3)
            .h(px(54.))
            .px(metrics::SPACE_4)
            .rounded(metrics::RADIUS_LG)
            .bg(theme.bg_surface)
            .border_1()
            .border_color(if self.project_menu_open {
                theme.accent
            } else {
                theme.border
            })
            .cursor_pointer()
            .hover(move |style| style.border_color(alpha(theme.accent, 0.6)))
            .on_click(cx.listener(|app, _, _, cx| {
                app.project_menu_open = !app.project_menu_open;
                cx.notify();
            }))
            .child(Icon::new(IconName::Folder, theme.accent).size(px(22.)))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .flex()
                            .items_baseline()
                            .gap(metrics::SPACE_2)
                            .text_size(metrics::TEXT_MD)
                            .child(div().text_color(theme.ink_muted).child("Projet :"))
                            .child(div().truncate().font_weight(FontWeight::SEMIBOLD).child(
                                project.map_or_else(
                                    || SharedString::from("aucun projet"),
                                    |p| p.name.clone(),
                                ),
                            )),
                    )
                    .child(
                        div()
                            .truncate()
                            .font_family(fonts::MONO)
                            .text_size(metrics::TEXT_XS)
                            .text_color(theme.ink_soft)
                            .child(project.map_or_else(
                                || "Ajoutez un dossier ou un dépôt Git".to_owned(),
                                |p| match &p.remote {
                                    Some(remote) => format!("{remote} · copie locale"),
                                    None => p.path.display().to_string(),
                                },
                            )),
                    ),
            )
            .child(Icon::new(IconName::ChevronDown, theme.ink_muted).size(metrics::ICON));

        let remote = project.is_some_and(|p| p.remote.is_some());
        let refresh = div()
            .id("refresh-project")
            .flex_none()
            .size(metrics::BUTTON_H)
            .flex()
            .items_center()
            .justify_center()
            .rounded(metrics::RADIUS)
            .bg(theme.bg_surface)
            .border_1()
            .border_color(theme.border)
            .when(remote && network.is_none(), |this| {
                this.cursor_pointer()
                    .hover(move |style| style.bg(theme.bg_hover))
                    .on_click(cx.listener(|app, _, _, cx| app.refresh_clone(cx)))
            })
            .when(!remote || network.is_some(), |this| this.opacity(0.45))
            .tooltip(move |_, cx| {
                Tooltip::view(
                    if remote {
                        "Actualiser : récupère le dernier commit du dépôt distant (accès réseau), \
                         puis relance l'audit."
                    } else {
                        "Projet local : ses fichiers sont lus directement, rien à actualiser."
                    },
                    cx,
                )
            })
            .child(Icon::new(IconName::Refresh, theme.ink).size(metrics::ICON_LG));

        let launch = Button::new(
            "launch-audit",
            if analyzing {
                "Audit en cours…"
            } else {
                "Lancer un audit"
            },
            theme,
        )
        .icon(IconName::Play)
        .variant(ButtonVariant::Primary)
        .large()
        .disabled(project.is_none() || analyzing)
        .on_click(cx.listener(|app, _, _, cx| {
            let ix = app.selected_project;
            app.analyze_project_at(ix, true, cx);
        }));

        div()
            .flex_none()
            .flex()
            .flex_col()
            .gap(metrics::SPACE_2)
            .px(metrics::SPACE_6)
            .pt(metrics::SPACE_2)
            .pb(metrics::SPACE_3)
            .border_b_1()
            .border_color(theme.border_soft)
            .child(div().flex().justify_end().child(guarantees))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(metrics::SPACE_3)
                    .child(selector)
                    .child(div().flex_1())
                    .child(refresh)
                    .child(launch),
            )
            .children(self.last_refresh.clone().map(|text| {
                div()
                    .text_size(metrics::TEXT_SM)
                    .text_color(theme.ink_muted)
                    .child(text)
            }))
            .into_any_element()
    }

    /// Liste déroulante des projets sous le sélecteur de l'en-tête.
    pub(super) fn render_project_menu(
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
                .child(super::components::GradeText::new(project.grade(), theme))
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
                        .tooltip(|_, cx| {
                            Tooltip::view("Retirer de Vigie (le dossier reste sur le disque)", cx)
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

    pub(super) fn render_app_status_bar(&self, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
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

fn guarantee(
    icon: IconName,
    label: String,
    tooltip: &'static str,
    color: gpui::Hsla,
    theme: Theme,
) -> impl IntoElement {
    div()
        .id(SharedString::from(format!("guarantee-{label}")))
        .flex()
        .items_center()
        .gap(metrics::SPACE_1)
        .px(metrics::SPACE_3)
        .py(px(5.))
        .rounded_full()
        .bg(theme.bg_surface)
        .border_1()
        .border_color(theme.border_soft)
        .text_size(metrics::TEXT_SM)
        .text_color(theme.ink)
        .tooltip(move |_, cx| Tooltip::view(tooltip, cx))
        .child(Icon::new(icon, color).size(metrics::ICON))
        .child(label)
}

fn status_item(icon: IconName, text: SharedString, color: gpui::Hsla, theme: Theme) -> AnyElement {
    div()
        .flex()
        .items_center()
        .gap(metrics::SPACE_2)
        .min_w_0()
        .text_color(theme.ink_muted)
        .child(Icon::new(icon, color).size(metrics::ICON))
        .child(div().truncate().child(text))
        .into_any_element()
}

/// « 2,4 s », « 2 min 34 s ».
pub(super) fn duration_label(seconds: f32) -> String {
    if seconds < 60. {
        format!("{seconds:.1} s").replace('.', ",")
    } else {
        let total = seconds.round() as u32;
        format!("{} min {:02} s", total / 60, total % 60)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn durations_read_naturally() {
        assert_eq!(super::duration_label(2.44), "2,4 s");
        assert_eq!(super::duration_label(154.), "2 min 34 s");
    }
}
