//! Actions de l'éditeur : dossiers, onglets, enregistrement.

use super::*;

impl VigieApp {
    pub(in crate::ui) fn toggle_dir(&mut self, path: String, cx: &mut Context<Self>) {
        if let Some(ide) = self.ide_mut() {
            if !ide.expanded.remove(&path) {
                ide.expanded.insert(path);
            }
            ide.invalidate();
        }
        cx.notify();
    }

    /// « Problèmes » : seuls les fichiers qui ont des problèmes, dossiers ouverts.
    pub(in crate::ui) fn set_only_problems(&mut self, only: bool, cx: &mut Context<Self>) {
        let counts = issue_counts(self.report());
        let Some(ide) = self.ide_mut() else { return };
        if only {
            let dirs: Vec<String> = counts
                .into_keys()
                .filter(|path| tree_contains_dir(&ide.tree, path))
                .collect();
            ide.expanded.extend(dirs);
        }
        ide.only_problems = only;
        ide.invalidate();
        ide.reveal.set(true);
        cx.notify();
    }

    pub(in crate::ui) fn collapse_all(&mut self, cx: &mut Context<Self>) {
        if let Some(ide) = self.ide_mut() {
            ide.expanded.clear();
            ide.invalidate();
        }
        cx.notify();
    }

    pub(in crate::ui) fn activate_tab(
        &mut self,
        ix: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(ide) = self.ide_mut() else { return };
        if ix < ide.tabs.len() {
            ide.active = Some(ix);
            ide.notice = None;
            ide.reveal.set(true);
            let editor = ide.tabs[ix].editor.clone();
            let handle = editor.read(cx).focus_handle(cx);
            window.focus(&handle, cx);
        }
        cx.notify();
    }

    pub(in crate::ui) fn request_close_tab(
        &mut self,
        ix: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(tab) = self.ide().and_then(|ide| ide.tabs.get(ix)) else {
            return;
        };
        if !tab.editor.read(cx).is_dirty() {
            return self.close_tab(&tab.relative.clone(), cx);
        }
        let relative = tab.relative.clone();
        let answer = window.prompt(
            PromptLevel::Warning,
            &format!("Fermer « {relative} » sans enregistrer ?"),
            Some("Les modifications non enregistrées seront perdues."),
            &[
                PromptButton::ok("Fermer sans enregistrer"),
                PromptButton::cancel("Annuler"),
            ],
            cx,
        );
        cx.spawn(async move |this, cx| {
            if answer.await == Ok(0) {
                this.update(cx, |app, cx| app.close_tab(&relative, cx)).ok();
            }
        })
        .detach();
    }

    pub(in crate::ui) fn close_tab(&mut self, relative: &str, cx: &mut Context<Self>) {
        let Some(ide) = self.ide_mut() else { return };
        let Some(ix) = ide.tabs.iter().position(|tab| tab.relative == relative) else {
            return;
        };
        ide.tabs.remove(ix);
        ide.active = match ide.active {
            _ if ide.tabs.is_empty() => None,
            Some(active) if active > ix => Some(active - 1),
            Some(active) if active == ix => Some(ix.min(ide.tabs.len() - 1)),
            other => other,
        };
        cx.notify();
    }

    /// Enregistre l'onglet sur le disque, s'il n'a pas changé entre-temps.
    pub(in crate::ui) fn save_ide_file(&mut self, relative: &str, cx: &mut Context<Self>) {
        let Some(ide) = self.ide_mut() else { return };
        let Some(tab) = ide.tabs.iter_mut().find(|tab| tab.relative == relative) else {
            return;
        };
        let text = tab.editor.read(cx).text().to_owned();
        let content = if tab.crlf {
            text.replace('\n', "\r\n")
        } else {
            text.clone()
        };
        let result = match std::fs::read_to_string(&tab.absolute) {
            Ok(current) if current != tab.disk => Err(
                "Le fichier a changé sur le disque depuis son ouverture. Fermez l'onglet puis \
                 rouvrez-le."
                    .to_owned(),
            ),
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
                Err(format!("Lecture impossible : {err}"))
            }
            _ => std::fs::write(&tab.absolute, &content)
                .map_err(|err| format!("Écriture impossible : {err}")),
        };
        let notice = match result {
            Ok(()) => {
                tab.disk = content;
                tab.editor.update(cx, |area, cx| area.mark_saved(cx));
                Notice {
                    text: format!(
                        "{relative} enregistré. Relancez l'analyse pour mettre la note à jour."
                    )
                    .into(),
                    error: false,
                }
            }
            Err(message) => Notice {
                text: message.into(),
                error: true,
            },
        };
        let saved = !notice.error;
        ide.notice = Some(notice);

        // L'extrait de la fiche reprend le nouveau contenu.
        if saved
            && let Some(source) = self
                .projects
                .get_mut(self.selected_project)
                .and_then(|project| project.report.as_mut())
                .and_then(|report| report.sources.iter_mut().find(|s| s.path == relative))
        {
            source.lines = text
                .lines()
                .map(|line| SharedString::from(line.to_owned()))
                .collect();
        }
        cx.notify();
    }

    pub(in crate::ui) fn save_active_file(&mut self, cx: &mut Context<Self>) {
        if let Some(relative) = self
            .ide()
            .and_then(Ide::active_file)
            .map(|tab| tab.relative.clone())
        {
            self.save_ide_file(&relative, cx);
        }
    }

    /// Après une analyse : arbre relu et marqueurs mis à jour (onglets non modifiés).
    pub(in crate::ui) fn refresh_ide(&mut self, root: &Path, cx: &mut Context<Self>) {
        let report = self
            .projects
            .iter()
            .find(|project| project.path == root)
            .and_then(|project| project.report.as_ref());
        let Some(ide) = self.ides.get_mut(root) else {
            return;
        };
        ide.tree = build_tree(&crate::engine::collect::project_files(root));
        ide.invalidate();
        for tab in &ide.tabs {
            let diagnostics = diagnostics_for(report, &tab.relative);
            tab.editor.update(cx, |area, cx| {
                if !area.is_dirty() {
                    area.set_diagnostics(diagnostics, cx);
                }
            });
        }
        ide.notice = None;
    }

    pub(in crate::ui) fn forget_ide(&mut self, root: &Path) {
        self.ides.remove(root);
    }

    /// Crée l'état de l'IDE du projet courant avant son premier affichage.
    pub(in crate::ui) fn ensure_ide(&mut self) {
        self.ide_mut();
    }

    pub(in crate::ui) fn render_ide(&self, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        if self.ide().is_none() {
            return div().into_any_element();
        }
        let height = (self.viewport_height - IDE_CHROME).max(IDE_MIN_HEIGHT);
        surface(theme)
            .flex_none()
            .h(height)
            .flex()
            .child(self.render_explorer(theme, cx))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .flex()
                    .flex_col()
                    .child(self.render_tabs(theme, cx))
                    .child(self.render_editor(theme))
                    .child(self.render_status_bar(theme, cx))
                    .child(self.render_problems(theme, cx)),
            )
            .into_any_element()
    }
}
