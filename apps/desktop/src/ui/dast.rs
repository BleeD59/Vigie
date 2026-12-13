//! Écran « Tests dynamiques » (phase 5, DAST) : lance Nuclei ou OWASP ZAP sur
//! une application de test, avec les garde-fous de `vigie scan --dast-target` :
//!
//! - cible `http`/`https` sans identifiants, autorisée seulement sur la
//!   machine locale ou si son origine figure dans `dast_allowed_targets`
//!   (`plugins.toml` de l'utilisateur) — `dast::authorize` ;
//! - confirmation explicite : l'utilisateur tape le nom d'hôte de la cible ;
//! - outils installés par l'utilisateur, jamais téléchargés par Vigie.
//!
//! Les résultats entrent dans le rapport d'audit lancé juste après (phase
//! « Tests dynamiques ») ; un audit ordinaire suivant ne les reprend pas.

use gpui::{Entity, FontWeight, Subscription, Window, div, prelude::*, px};
use vigie_engine::plugins::{self, PluginsConfig, dast};

use super::app::VigieApp;
use super::components::{Button, ButtonVariant, Icon, IconName, TextInput};
use crate::theme::{Theme, alpha, fonts, metrics};

/// Champs du formulaire, créés à la première ouverture de l'écran.
pub(super) struct DastForm {
    url: Entity<TextInput>,
    confirm: Entity<TextInput>,
    /// Outils choisis (identifiants `nuclei`, `zap`).
    selected: Vec<String>,
    _subscriptions: [Subscription; 2],
}

/// État d'un outil DAST sur cette machine.
struct ToolRow {
    id: &'static str,
    purpose: &'static str,
    /// Chemin du binaire, ou raison de son absence.
    state: Result<String, String>,
}

fn tool_rows(cfg: &PluginsConfig) -> Vec<ToolRow> {
    dast::TOOLS
        .iter()
        .map(|tool| ToolRow {
            id: tool.id,
            purpose: tool.purpose,
            state: plugins::resolve(tool, cfg.tool(tool.id), None)
                .map(|bin| bin.display().to_string()),
        })
        .collect()
}

impl VigieApp {
    /// Crée le formulaire au besoin (appelé à l'ouverture de l'écran).
    pub(super) fn ensure_dast_form(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.dast_form.is_some() {
            return;
        }
        let url = cx.new(|cx| TextInput::new("http://localhost:3000", cx));
        let confirm = cx.new(|cx| TextInput::new("nom d'hôte de la cible", cx));
        let _ = window;
        // Chaque frappe redessine le formulaire (validation de la cible).
        let subscriptions = [
            cx.observe(&url, |_, _, cx| cx.notify()),
            cx.observe(&confirm, |_, _, cx| cx.notify()),
        ];
        let (cfg, _) = PluginsConfig::load_user();
        let selected = tool_rows(&cfg)
            .into_iter()
            .filter(|t| t.state.is_ok())
            .map(|t| t.id.to_owned())
            .take(1)
            .collect();
        self.dast_form = Some(DastForm {
            url,
            confirm,
            selected,
            _subscriptions: subscriptions,
        });
    }

    fn launch_dast(&mut self, target: dast::Target, cx: &mut Context<Self>) {
        let Some(form) = &self.dast_form else {
            return;
        };
        self.pending_dast = Some(crate::engine::DastRun {
            target,
            tools: form.selected.clone(),
        });
        let ix = self.selected_project;
        self.analyze_project_at(ix, false, cx);
    }

    pub(super) fn render_dast_panel(&self, theme: Theme, cx: &mut Context<Self>) -> gpui::Div {
        let (cfg, cfg_error) = PluginsConfig::load_user();
        let tools = tool_rows(&cfg);
        let mut panel = div()
            .flex()
            .flex_col()
            .gap(metrics::SPACE_3)
            .p(metrics::SPACE_5)
            .rounded(metrics::RADIUS_LG)
            .bg(theme.bg_surface)
            .border_1()
            .border_color(alpha(theme.warning, 0.5))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(metrics::SPACE_2)
                    .text_size(metrics::TEXT_LG)
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(Icon::new(IconName::AlertTriangle, theme.warning).size(px(20.)))
                    .child("Lancer des tests dynamiques"),
            )
            .child(text(
                "Les tests dynamiques envoient de vraies requêtes d'attaque à l'application \
                 ciblée. N'utilisez cette fonction que sur une application de test qui vous \
                 appartient, lancée sur cette machine ou explicitement autorisée.",
                theme.ink,
            ))
            .child(text(
                if cfg.dast_allowed_targets.is_empty() {
                    "Cibles autorisées : machine locale uniquement (localhost, 127.0.0.1, ::1). \
                     Pour une autre origine, ajoutez-la à dast_allowed_targets dans plugins.toml."
                        .to_owned()
                } else {
                    format!(
                        "Cibles autorisées : machine locale et {}.",
                        cfg.dast_allowed_targets.join(", ")
                    )
                },
                theme.ink_muted,
            ))
            .children(cfg_error.map(|e| text(format!("plugins.toml : {e}"), theme.danger)));

        let Some(form) = &self.dast_form else {
            return panel.child(text("Ouverture du formulaire…", theme.ink_soft));
        };

        // Outils : cases à cocher, seulement pour les outils installés.
        let mut tool_list = div().flex().flex_col().gap(metrics::SPACE_2);
        for tool in &tools {
            let installed = tool.state.is_ok();
            let checked = form.selected.iter().any(|s| s == tool.id);
            let id = tool.id;
            tool_list = tool_list.child(
                div()
                    .id(gpui::SharedString::from(format!("dast-tool-{id}")))
                    .flex()
                    .items_center()
                    .gap(metrics::SPACE_3)
                    .when(installed, |this| {
                        this.cursor_pointer()
                            .on_click(cx.listener(move |app, _, _, cx| {
                                if let Some(form) = app.dast_form.as_mut() {
                                    if let Some(pos) = form.selected.iter().position(|s| s == id) {
                                        form.selected.remove(pos);
                                    } else {
                                        form.selected.push(id.to_owned());
                                    }
                                }
                                cx.notify();
                            }))
                    })
                    .child(
                        Icon::new(
                            if checked {
                                IconName::CheckCircle
                            } else {
                                IconName::Circle
                            },
                            if checked {
                                theme.accent
                            } else {
                                theme.ink_soft
                            },
                        )
                        .size(metrics::ICON),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .font_weight(FontWeight::MEDIUM)
                                    .child(format!("{} — {}", tool.id, tool.purpose)),
                            )
                            .child(
                                div()
                                    .font_family(fonts::MONO)
                                    .text_size(metrics::TEXT_XS)
                                    .text_color(if installed {
                                        theme.ink_soft
                                    } else {
                                        theme.warning
                                    })
                                    .child(match &tool.state {
                                        Ok(path) => format!("installé : {path}"),
                                        Err(e) => format!("non disponible : {e}"),
                                    }),
                            ),
                    ),
            );
        }
        panel = panel.child(label("Outils", theme)).child(tool_list);

        // Cible et confirmation.
        let url = form.url.read(cx).text().trim().to_owned();
        let authorized =
            (!url.is_empty()).then(|| dast::authorize(&url, &cfg.dast_allowed_targets));
        panel = panel
            .child(label("URL de l'application à tester", theme))
            .child(field(form.url.clone(), theme))
            .children(authorized.as_ref().map(|result| match result {
                Ok(target) => text(
                    format!("Cible autorisée : {}", target.origin),
                    theme.success,
                ),
                Err(e) => text(e.clone(), theme.danger),
            }));

        let target = authorized.and_then(Result::ok);
        let confirmed = target.as_ref().is_some_and(|t| {
            form.confirm
                .read(cx)
                .text()
                .trim()
                .eq_ignore_ascii_case(&t.host)
        });
        if let Some(t) = &target {
            panel = panel
                .child(label(
                    &format!("Tapez « {} » pour confirmer", t.host),
                    theme,
                ))
                .child(field(form.confirm.clone(), theme));
        }

        let analyzing = self.project().is_some_and(|p| self.is_analyzing(&p.path));
        let ready = confirmed && !form.selected.is_empty() && !analyzing;
        let reason = if form.selected.is_empty() {
            "Choisissez au moins un outil installé."
        } else if target.is_none() {
            "Saisissez une cible autorisée."
        } else if !confirmed {
            "Confirmez en tapant le nom d'hôte de la cible."
        } else if analyzing {
            "Un audit est déjà en cours."
        } else {
            "Relance l'audit du projet avec les tests dynamiques."
        };
        panel.child(
            div()
                .flex()
                .items_center()
                .gap(metrics::SPACE_3)
                .child(
                    Button::new("dast-launch", "Lancer l'audit avec tests dynamiques", theme)
                        .icon(IconName::Play)
                        .variant(ButtonVariant::Primary)
                        .large()
                        .disabled(!ready)
                        .tooltip(reason)
                        .on_click(cx.listener(move |app, _, _, cx| {
                            if let Some(target) = target.clone() {
                                app.launch_dast(target, cx);
                            }
                        })),
                )
                .child(text(reason, theme.ink_soft)),
        )
    }
}

fn text(content: impl Into<gpui::SharedString>, color: gpui::Hsla) -> gpui::Div {
    div()
        .text_size(metrics::TEXT_SM)
        .text_color(color)
        .child(content.into())
}

fn label(content: &str, theme: Theme) -> gpui::Div {
    div()
        .pt(metrics::SPACE_1)
        .text_size(metrics::TEXT_XS)
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(theme.ink_soft)
        .child(content.to_uppercase())
}

/// Champ de saisie (le composant porte déjà sa bordure).
fn field(input: Entity<TextInput>, _theme: Theme) -> gpui::Div {
    div().max_w(px(520.)).font_family(fonts::MONO).child(input)
}
