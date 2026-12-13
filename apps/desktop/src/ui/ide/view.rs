//! Vue de l'éditeur : explorateur, onglets, barre d'état, problèmes.

use super::*;

impl VigieApp {
    pub(in crate::ui) fn render_explorer(
        &self,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let Some(ide) = self.ide() else {
            return div().into_any_element();
        };
        let rows = ide.rows(self.report());
        // Fichier actif mis en vue après une ouverture ou un changement d'onglet.
        if ide.reveal.replace(false)
            && let Some(active) = ide.active_file()
            && let Some(ix) = rows
                .iter()
                .position(|row| row.path == active.relative.as_ref())
        {
            ide.scroll.scroll_to_item(ix, ScrollStrategy::Center);
        }
        let empty = match (ide.tree.is_empty(), ide.only_problems) {
            (true, _) => Some("Dossier vide ou introuvable."),
            (false, true) if rows.is_empty() => Some("Aucun problème ouvert dans ce projet."),
            _ => None,
        };

        div()
            .w(EXPLORER_WIDTH)
            .flex_none()
            .h_full()
            .flex()
            .flex_col()
            .border_r_1()
            .border_color(theme.border_soft)
            .child(
                div()
                    .flex_none()
                    .flex()
                    .items_center()
                    .gap(metrics::SPACE_2)
                    .pl(metrics::SPACE_3)
                    .pr(metrics::SPACE_1)
                    .h(metrics::CONTROL_H + metrics::SPACE_2)
                    .border_b_1()
                    .border_color(theme.border_soft)
                    .child(
                        div()
                            .flex_1()
                            .text_size(metrics::TEXT_XS)
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme.ink_soft)
                            .child("Explorateur"),
                    )
                    .child(explorer_filter(ide.only_problems, theme, cx))
                    .child(
                        Button::new("explorer-collapse", "Replier", theme)
                            .variant(ButtonVariant::Ghost)
                            .on_click(cx.listener(|app, _, _, cx| app.collapse_all(cx))),
                    ),
            )
            .children(empty.map(|text| {
                div()
                    .px(metrics::SPACE_3)
                    .py(metrics::SPACE_2)
                    .text_size(metrics::TEXT_SM)
                    .text_color(theme.ink_soft)
                    .child(text)
            }))
            .child(
                uniform_list(
                    "explorer",
                    rows.len(),
                    cx.processor(|app, range: Range<usize>, _, cx| app.explorer_items(range, cx)),
                )
                .track_scroll(&ide.scroll)
                .flex_1()
                .min_h_0()
                .py(metrics::SPACE_1),
            )
            .into_any_element()
    }

    /// Lignes `range` de l'explorateur (seules les lignes visibles sont construites).
    pub(in crate::ui) fn explorer_items(
        &mut self,
        range: Range<usize>,
        cx: &mut Context<Self>,
    ) -> Vec<AnyElement> {
        let theme = Theme::current();
        let Some(ide) = self.ide() else {
            return Vec::new();
        };
        let rows = ide.rows(self.report());
        let active = ide.active_file().map(|tab| tab.relative.clone());
        range
            .filter_map(|ix| {
                let row = rows.get(ix)?;
                let active = active.as_ref().is_some_and(|a| a.as_ref() == row.path);
                Some(explorer_row(ix, row, active, theme, cx))
            })
            .collect()
    }

    pub(in crate::ui) fn render_tabs(
        &self,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let Some(ide) = self.ide() else {
            return div().into_any_element();
        };
        let tabs = ide
            .tabs
            .iter()
            .enumerate()
            .map(|(ix, tab)| {
                let active = ide.active == Some(ix);
                let dirty = tab.editor.read(cx).is_dirty();
                let name = tab
                    .relative
                    .rsplit('/')
                    .next()
                    .unwrap_or(&tab.relative)
                    .to_owned();
                let group = SharedString::from(format!("tab-{ix}"));
                div()
                    .id(("ide-tab", ix))
                    .group(group.clone())
                    .flex()
                    .flex_none()
                    .items_center()
                    .gap(metrics::SPACE_2)
                    .h_full()
                    .pl(metrics::SPACE_3)
                    .pr(metrics::SPACE_2)
                    .border_r_1()
                    .border_color(theme.border_soft)
                    .cursor_pointer()
                    .text_size(metrics::TEXT_SM)
                    .when(active, |this| {
                        this.bg(theme.code_bg)
                            .font_weight(FontWeight::MEDIUM)
                            .border_b_2()
                            .border_color(theme.accent)
                    })
                    .when(!active, |this| {
                        this.text_color(theme.ink_muted)
                            .hover(|style| style.bg(theme.bg_hover))
                    })
                    .on_click(
                        cx.listener(move |app, _, window, cx| app.activate_tab(ix, window, cx)),
                    )
                    .child(div().font_family(fonts::MONO).child(name))
                    .child(
                        div()
                            .id(("ide-tab-close", ix))
                            .flex_none()
                            .w(metrics::ICON)
                            .flex()
                            .justify_center()
                            .rounded(metrics::RADIUS)
                            .hover(|style| style.bg(theme.border_soft))
                            .on_click(cx.listener(move |app, _, window, cx| {
                                cx.stop_propagation();
                                app.request_close_tab(ix, window, cx);
                            }))
                            .child(if dirty {
                                // Point « modifié », remplacé par la croix au survol.
                                div()
                                    .size(DIRTY_DOT)
                                    .rounded_full()
                                    .bg(theme.ink_muted)
                                    .group_hover(group.clone(), |style| style.opacity(0.))
                                    .into_any_element()
                            } else {
                                Icon::new(IconName::Close, theme.ink_soft)
                                    .size(metrics::ICON_SM)
                                    .into_any_element()
                            }),
                    )
            })
            .collect::<Vec<_>>();

        div()
            .id("ide-tabs")
            .flex_none()
            .h(metrics::CONTROL_H + metrics::SPACE_2)
            .flex()
            .overflow_x_scroll()
            .bg(theme.bg_surface)
            .border_b_1()
            .border_color(theme.border_soft)
            .children(tabs)
            .into_any_element()
    }

    pub(in crate::ui) fn render_editor(&self, theme: Theme) -> impl IntoElement + use<> {
        let content = match self.ide().and_then(Ide::active_file) {
            Some(tab) => tab.editor.clone().into_any_element(),
            None => div()
                .size_full()
                .flex()
                .items_center()
                .justify_center()
                .text_color(theme.ink_muted)
                .child("Ouvrez un fichier dans l'explorateur.")
                .into_any_element(),
        };
        div().flex_1().min_h_0().bg(theme.code_bg).child(content)
    }

    pub(in crate::ui) fn render_status_bar(
        &self,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let ide = self.ide();
        let notice = ide.and_then(|ide| ide.notice.as_ref());
        let tab = ide.and_then(Ide::active_file);

        let mut left = div()
            .flex_1()
            .min_w_0()
            .flex()
            .items_center()
            .gap(metrics::SPACE_3);
        // Position du curseur : dessinée par l'éditeur lui-même (voir CodeArea).
        let dirty = tab.is_some_and(|tab| tab.editor.read(cx).is_dirty());
        if let Some(notice) = notice {
            left = left.child(
                div()
                    .min_w_0()
                    .truncate()
                    .text_color(if notice.error {
                        theme.danger
                    } else {
                        theme.success
                    })
                    .child(notice.text.clone()),
            );
        }

        div()
            .flex_none()
            .flex()
            .items_center()
            .gap(metrics::SPACE_3)
            .h(metrics::CONTROL_H + metrics::SPACE_2)
            .px(metrics::SPACE_3)
            .bg(theme.bg_surface)
            .border_t_1()
            .border_color(theme.border_soft)
            .text_size(metrics::TEXT_SM)
            .text_color(theme.ink_muted)
            .child(left)
            .when(tab.is_some(), |this| {
                this.child(
                    div()
                        .flex_none()
                        .text_color(theme.ink_soft)
                        .child("⌘S enregistrer · ⌘Z annuler · ⌘/ commenter"),
                )
                .child(
                    Button::new("ide-save", "Enregistrer", theme)
                        .variant(if dirty {
                            ButtonVariant::Default
                        } else {
                            ButtonVariant::Ghost
                        })
                        .on_click(cx.listener(|app, _, _, cx| app.save_active_file(cx))),
                )
            })
    }

    /// Problèmes du fichier ouvert ; un clic place le curseur sur la ligne.
    pub(in crate::ui) fn render_problems(
        &self,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let tab = self.ide().and_then(Ide::active_file);
        let mut diagnostics: Vec<Diagnostic> = tab
            .map(|tab| tab.editor.read(cx).diagnostics().to_vec())
            .unwrap_or_default();
        diagnostics.sort_by_key(|d| (d.row, d.severity));
        let editor = tab.map(|tab| tab.editor.clone());
        let title = match tab {
            Some(tab) => format!(
                "Problèmes · {} · {}",
                tab.relative,
                count_label(diagnostics.len() as u32, "problème", "problèmes")
            ),
            None => "Problèmes".to_owned(),
        };

        let rows = diagnostics
            .into_iter()
            .enumerate()
            .map(|(ix, diagnostic)| {
                let editor = editor.clone();
                let line = diagnostic.row + 1;
                div()
                    .id(("ide-problem", ix))
                    .flex()
                    .items_center()
                    .gap(metrics::SPACE_3)
                    .px(metrics::SPACE_3)
                    .py(metrics::SPACE_1)
                    .cursor_pointer()
                    .hover(|style| style.bg(theme.bg_hover))
                    .on_click(cx.listener(move |_, _, window, cx| {
                        if let Some(editor) = &editor {
                            editor.update(cx, |area, cx| area.go_to_line(line, cx));
                            let handle = editor.read(cx).focus_handle(cx);
                            window.focus(&handle, cx);
                        }
                    }))
                    .child(
                        div()
                            .w(SEVERITY_WIDTH)
                            .flex_none()
                            .child(SeverityLabel::new(diagnostic.severity, theme)),
                    )
                    .child(
                        div()
                            .w(LINE_LABEL_WIDTH)
                            .flex_none()
                            .font_family(fonts::MONO)
                            .text_size(metrics::TEXT_SM)
                            .text_color(theme.ink_soft)
                            .child(format!("L{line}")),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_size(metrics::TEXT_SM)
                            .child(diagnostic.message),
                    )
            })
            .collect::<Vec<_>>();
        let empty = rows.is_empty();

        div()
            .flex_none()
            .h(PROBLEMS_HEIGHT)
            .flex()
            .flex_col()
            .border_t_1()
            .border_color(theme.border_soft)
            .child(
                div()
                    .flex_none()
                    .px(metrics::SPACE_3)
                    .py(metrics::SPACE_2)
                    .text_size(metrics::TEXT_XS)
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(theme.ink_soft)
                    .child(title),
            )
            .child(
                div()
                    .id("ide-problems")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .children(rows)
                    .when(empty && tab.is_some(), |this| {
                        this.child(
                            div()
                                .px(metrics::SPACE_3)
                                .text_size(metrics::TEXT_SM)
                                .text_color(theme.ink_muted)
                                .child(
                                    "Aucun problème relevé dans ce fichier à la dernière analyse.",
                                ),
                        )
                    }),
            )
    }
}
