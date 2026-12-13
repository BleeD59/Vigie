//! Vue « Code » de l'écran d'analyse : explorateur du projet, onglets, éditeur
//! avec les problèmes dans la marge, barre d'état et liste des problèmes du fichier.
//!
//! Les fichiers sont lus et réécrits sur le disque ; rien n'est envoyé.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use gpui::{
    AnyElement, Entity, Focusable, FontWeight, PromptButton, PromptLevel, ScrollStrategy,
    SharedString, Subscription, UniformListScrollHandle, Window, div, prelude::*, px, uniform_list,
};

use super::app::{VigieApp, WorkspaceView};
use super::components::{
    Button, ButtonVariant, CodeArea, CodeAreaEvent, Diagnostic, Icon, IconName, SeverityLabel,
};
use super::home::{count_label, surface};
use crate::model::{AnalysisReport, Severity};
use crate::theme::{Theme, fonts, metrics};

mod actions;

mod view;

mod explorer;
pub(in crate::ui) use explorer::*;

const EXPLORER_WIDTH: gpui::Pixels = px(260.);
const PROBLEMS_HEIGHT: gpui::Pixels = px(168.);
/// Retrait par niveau de l'explorateur.
const TREE_INDENT: gpui::Pixels = px(16.);
/// Marge gauche du premier niveau.
const TREE_LEFT: gpui::Pixels = px(8.);
const CHEVRON_WIDTH: gpui::Pixels = px(16.);
const CHEVRON_ICON: gpui::Pixels = px(12.);
/// Guide d'indentation vertical, sous le chevron du dossier parent.
const GUIDE_WIDTH: gpui::Pixels = px(1.);
const SEVERITY_WIDTH: gpui::Pixels = px(88.);
/// Point « modifié » d'un onglet.
const DIRTY_DOT: gpui::Pixels = px(8.);
const LINE_LABEL_WIDTH: gpui::Pixels = px(56.);
/// Place prise au-dessus de l'IDE (titre, marges de l'écran).
const IDE_CHROME: gpui::Pixels = px(120.);
const IDE_MIN_HEIGHT: gpui::Pixels = px(480.);
/// Au-delà, le fichier n'est pas ouvert dans l'éditeur.
const MAX_OPEN_BYTES: u64 = 2 * 1024 * 1024;
/// Problèmes du dépôt entier, sans fichier à ouvrir.
const GIT_PSEUDO_FILE: &str = "Historique Git";

/// État de l'IDE d'un projet (gardé quand on change de projet).
pub(super) struct Ide {
    tree: Vec<TreeNode>,
    expanded: HashSet<String>,
    /// Explorateur limité aux fichiers qui ont des problèmes.
    only_problems: bool,
    /// Change avec l'arbre, les dossiers ouverts ou le filtre : invalide `rows`.
    generation: u64,
    /// Lignes visibles de l'explorateur, recalculées seulement quand l'arbre,
    /// les dossiers ouverts, le filtre ou les corrections changent (pas à
    /// chaque frappe dans l'éditeur, qui redessine toute la fenêtre).
    rows: RefCell<Option<(u64, Rc<Vec<ExplorerRow>>)>>,
    scroll: UniformListScrollHandle,
    /// Faire défiler l'explorateur jusqu'au fichier actif au prochain rendu.
    reveal: Cell<bool>,
    tabs: Vec<OpenFile>,
    active: Option<usize>,
    notice: Option<Notice>,
}

/// Ligne visible de l'explorateur.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ExplorerRow {
    /// Chemin du nœud (le plus profond pour une chaîne de dossiers compactée).
    path: String,
    /// Nom affiché : `src/main/java` pour des dossiers à enfant unique.
    label: String,
    depth: usize,
    is_dir: bool,
    open: bool,
    /// Problèmes ouverts et gravité la plus forte.
    count: Option<(usize, Severity)>,
}

struct Notice {
    text: SharedString,
    error: bool,
}

struct OpenFile {
    relative: SharedString,
    absolute: PathBuf,
    editor: Entity<CodeArea>,
    /// Contenu sur le disque à l'ouverture ou au dernier enregistrement.
    disk: String,
    crlf: bool,
    _subscription: Subscription,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct TreeNode {
    name: String,
    path: String,
    children: Vec<TreeNode>,
    is_dir: bool,
}

impl Ide {
    fn new(root: &Path, report: Option<&AnalysisReport>) -> Self {
        let tree = build_tree(&crate::engine::collect::project_files(root));
        // Dossiers ouverts au départ : ceux qui mènent à un problème.
        let expanded = issue_counts(report)
            .into_keys()
            .filter(|path| tree_contains_dir(&tree, path))
            .collect();
        Self {
            tree,
            expanded,
            only_problems: false,
            generation: 0,
            rows: RefCell::new(None),
            scroll: UniformListScrollHandle::new(),
            reveal: Cell::new(false),
            tabs: Vec::new(),
            active: None,
            notice: None,
        }
    }

    fn active_file(&self) -> Option<&OpenFile> {
        self.tabs.get(self.active?)
    }

    /// L'arbre, les dossiers ouverts ou le filtre ont changé.
    fn invalidate(&mut self) {
        self.generation += 1;
    }

    /// Lignes visibles, depuis le cache tant que rien n'a changé.
    fn rows(&self, report: Option<&AnalysisReport>) -> Rc<Vec<ExplorerRow>> {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        self.generation.hash(&mut hasher);
        if let Some(report) = report {
            report.summary.analyzed_at_unix.hash(&mut hasher);
            report.resolved_indices().hash(&mut hasher);
        }
        let key = hasher.finish();
        if let Some((cached, rows)) = &*self.rows.borrow()
            && *cached == key
        {
            return rows.clone();
        }
        let rows = Rc::new(explorer_rows(
            &self.tree,
            &self.expanded,
            &issue_counts(report),
            self.only_problems,
        ));
        *self.rows.borrow_mut() = Some((key, rows.clone()));
        rows
    }
}

impl VigieApp {
    fn ide_mut(&mut self) -> Option<&mut Ide> {
        let path = self.project()?.path.clone();
        if !self.ides.contains_key(&path) {
            let ide = Ide::new(&path, self.report());
            self.ides.insert(path.clone(), ide);
        }
        self.ides.get_mut(&path)
    }

    fn ide(&self) -> Option<&Ide> {
        self.ides.get(&self.project()?.path)
    }

    pub(super) fn set_workspace_view(
        &mut self,
        view: WorkspaceView,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.workspace_view = view;
        // Un clic sur l'onglet Patterns ramène à la grille.
        if view == WorkspaceView::Patterns {
            self.open_pattern = None;
        }
        // L'onglet Versioning relit le dépôt (branche, changements, commits).
        if view == WorkspaceView::Versioning {
            self.refresh_repo(cx);
        }
        // Un clic sur l'onglet Plan l'affiche en entier (sans filtre de catégorie).
        if view == WorkspaceView::List {
            self.category_filter = None;
        }
        if view == WorkspaceView::Code {
            let first_issue = self.ide_mut().is_some_and(|ide| ide.tabs.is_empty());
            if first_issue {
                // Premier passage : ouvre le fichier du problème le plus grave.
                let target = self.selected_issue_index().and_then(|ix| {
                    let issue = self.report()?.issues.get(ix)?;
                    (issue.file != GIT_PSEUDO_FILE).then(|| (issue.file.to_string(), issue.line))
                });
                if let Some((file, line)) = target {
                    self.open_in_ide(&file, line, window, cx);
                }
            } else if let Some(file) = self.ide().and_then(Ide::active_file) {
                let handle = file.editor.read(cx).focus_handle(cx);
                window.focus(&handle, cx);
            }
        }
        cx.notify();
    }

    /// Ouvre `relative` (ou passe à son onglet) et place le curseur sur `line`.
    pub(super) fn open_in_ide(
        &mut self,
        relative: &str,
        line: Option<u32>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.workspace_view = WorkspaceView::Code;
        let Some(root) = self.project().map(|p| p.path.clone()) else {
            return;
        };
        let diagnostics = diagnostics_for(self.report(), relative);
        let existing = self
            .ide_mut()
            .and_then(|ide| ide.tabs.iter().position(|tab| tab.relative == relative));

        let ix = match existing {
            Some(ix) => ix,
            None => {
                let absolute = root.join(relative);
                let raw = match read_text(&absolute) {
                    Ok(raw) => raw,
                    Err(message) => {
                        if let Some(ide) = self.ide_mut() {
                            ide.notice = Some(Notice {
                                text: message.into(),
                                error: true,
                            });
                        }
                        cx.notify();
                        return;
                    }
                };
                let editor = cx.new(|cx| {
                    let mut area = CodeArea::new(&raw, relative, cx);
                    area.set_diagnostics(diagnostics, cx);
                    area
                });
                let subscription = cx.subscribe(&editor, {
                    let relative = SharedString::from(relative.to_owned());
                    // L'éditeur se redessine seul. L'app ne se redessine que si ce
                    // qu'elle affiche change : l'état « modifié » (onglet, bouton
                    // Enregistrer) ou le nombre de lignes (numéros du panneau Problèmes).
                    let seen = std::cell::Cell::new((false, 0usize));
                    move |app, editor, event, cx| match event {
                        CodeAreaEvent::Save => app.save_ide_file(&relative, cx),
                        CodeAreaEvent::Edited => {
                            let area = editor.read(cx);
                            let now = (area.is_dirty(), area.line_count());
                            if seen.replace(now) != now {
                                cx.notify();
                            }
                        }
                        CodeAreaEvent::CursorMoved => {}
                    }
                });
                let Some(ide) = self.ide_mut() else { return };
                ide.tabs.push(OpenFile {
                    relative: relative.to_owned().into(),
                    absolute,
                    editor,
                    crlf: raw.contains("\r\n"),
                    disk: raw,
                    _subscription: subscription,
                });
                ide.tabs.len() - 1
            }
        };

        let Some(ide) = self.ide_mut() else { return };
        ide.active = Some(ix);
        ide.notice = None;
        // Ouvre les dossiers qui mènent au fichier.
        let mut prefix = String::new();
        for part in relative
            .split('/')
            .collect::<Vec<_>>()
            .iter()
            .rev()
            .skip(1)
            .rev()
        {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(part);
            ide.expanded.insert(prefix.clone());
        }
        ide.invalidate();
        ide.reveal.set(true);
        let editor = ide.tabs[ix].editor.clone();
        if let Some(line) = line {
            editor.update(cx, |area, cx| area.go_to_line(line as usize, cx));
        }
        let handle = editor.read(cx).focus_handle(cx);
        window.focus(&handle, cx);
        cx.notify();
    }
}

#[cfg(test)]
mod tests;
