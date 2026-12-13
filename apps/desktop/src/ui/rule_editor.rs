//! Page d'une règle, à la place de la liste de l'écran Règles : aperçu par
//! défaut (pourquoi, comment corriger, source, tests), « Modifier » pour
//! l'éditer. Une règle officielle modifiée devient votre version locale, qui
//! la remplace dans vos analyses ; les règles personnelles (onglet « Mes
//! règles ») se créent et se modifient de la même façon. Tout reste sur cette
//! machine.

use std::collections::HashSet;

use gpui::{
    AnyElement, Entity, Focusable, FontWeight, SharedString, Subscription, div, prelude::*, px,
};

use super::app::VigieApp;
use super::components::{
    Button, ButtonVariant, CodeArea, CodeAreaEvent, Icon, IconName, SeverityLabel,
};
use super::home::surface;
use crate::engine::rule_check::{self, RuleCheck, TEMPLATE};
use crate::model::{rule_text, rule_title};
use crate::store::{self, CustomRule};
use crate::theme::{Theme, fonts, metrics};

mod widgets;
pub(in crate::ui) use widgets::*;

mod view;

/// Largeur du panneau de vérification : fixe, pour que ses textes se replient
/// à une largeur connue.
const CHECK_PANEL_WIDTH: gpui::Pixels = px(320.);
const CHECK_TEXT_WIDTH: gpui::Pixels = px(288.);
/// Colonne de l'aperçu : largeur fixe, même raison.
const PREVIEW_WIDTH: gpui::Pixels = px(600.);
const EDITOR_HEIGHT: gpui::Pixels = px(520.);
/// Largeur du panneau latéral de la page d'une règle.
const DRAWER_WIDTH: gpui::Pixels = px(700.);

/// Quelle règle la page montre.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PageKind {
    New,
    /// Règle personnelle.
    Custom {
        id: String,
    },
    /// Règle officielle ; `overridden` : votre version la remplace.
    Official {
        id: String,
        editable: bool,
        overridden: bool,
    },
}

/// Page ouverte sur une règle.
pub(super) struct RuleEditor {
    kind: PageKind,
    /// Mode édition ; sinon aperçu.
    editing: bool,
    /// Source affichée en aperçu (et rétablie par « Annuler »).
    original: String,
    source: Entity<CodeArea>,
    check: RuleCheck,
    /// Identifiants pris par d'autres règles.
    taken: HashSet<String>,
    _subscription: Subscription,
}

impl VigieApp {
    /// Relit les règles personnelles (à l'ouverture de l'écran Règles).
    pub(super) fn reload_custom_rules(&mut self) {
        self.custom_rules = store::custom_rules();
    }

    pub(super) fn show_custom_rules(&mut self, cx: &mut Context<Self>) {
        self.custom_rules_tab = true;
        cx.notify();
    }

    /// « Nouvelle règle » : la page s'ouvre en édition, sur le modèle.
    pub(super) fn open_new_rule(&mut self, window: &mut gpui::Window, cx: &mut Context<Self>) {
        self.open_page(PageKind::New, TEMPLATE.to_owned(), true, window, cx);
    }

    /// Page d'une règle du catalogue ou de « Mes règles », en aperçu.
    pub(super) fn open_rule_page(
        &mut self,
        id: &str,
        window: &mut gpui::Window,
        cx: &mut Context<Self>,
    ) {
        let custom = self.custom_rules.iter().find(|r| r.id == id).cloned();
        let official = self
            .rules
            .as_ref()
            .and_then(|catalog| catalog.rules.iter().find(|r| r.id.as_ref() == id))
            .cloned();
        let (kind, text) = match (official, custom) {
            (Some(official), custom) => (
                PageKind::Official {
                    id: id.to_owned(),
                    // Une règle écrite en Rust n'a pas de source `.herald`.
                    editable: vigie_engine::dsl::parse_meta(&official.source).is_ok(),
                    overridden: custom.is_some(),
                },
                custom.map_or_else(|| official.source.to_string(), |c| c.source),
            ),
            (None, Some(custom)) => (PageKind::Custom { id: id.to_owned() }, custom.source),
            (None, None) => return,
        };
        self.open_page(kind, text, false, window, cx);
    }

    fn open_page(
        &mut self,
        kind: PageKind,
        text: String,
        editing: bool,
        window: &mut gpui::Window,
        cx: &mut Context<Self>,
    ) {
        let own_id = match &kind {
            PageKind::New => None,
            PageKind::Custom { id } | PageKind::Official { id, .. } => Some(id.clone()),
        };
        let mut taken: HashSet<String> = match &self.rules {
            Some(catalog) => catalog.rules.iter().map(|r| r.id.to_string()).collect(),
            None => vigie_engine::dsl::builtin_rules()
                .into_iter()
                .map(|r| r.id)
                .chain(vigie_engine::rules::extra_rules().into_iter().map(|r| r.id))
                .collect(),
        };
        taken.extend(self.custom_rules.iter().map(|r| r.id.clone()));
        if let Some(id) = &own_id {
            taken.remove(id);
        }
        let check = rule_check::check(&text, |id| taken.contains(id));
        let (source, subscription) = self.source_area(&text, cx);
        if editing {
            let handle = source.read(cx).focus_handle(cx);
            window.focus(&handle, cx);
        }
        self.rule_editor = Some(RuleEditor {
            kind,
            editing,
            original: text,
            source,
            check,
            taken,
            _subscription: subscription,
        });
        cx.notify();
    }

    /// Zone d'édition de la source ; chaque frappe revérifie la règle.
    fn source_area(
        &mut self,
        text: &str,
        cx: &mut Context<Self>,
    ) -> (Entity<CodeArea>, Subscription) {
        let source = cx.new(|cx| CodeArea::new(text, "regle.herald", cx));
        let subscription = cx.subscribe(&source, |app, source, event, cx| match event {
            CodeAreaEvent::Edited => {
                let text = source.read(cx).text().to_owned();
                if let Some(editor) = &mut app.rule_editor {
                    editor.check = rule_check::check(&text, |id| editor.taken.contains(id));
                    cx.notify();
                }
            }
            CodeAreaEvent::Save => app.save_rule_editor(cx),
            CodeAreaEvent::CursorMoved => {}
        });
        (source, subscription)
    }

    fn close_rule_editor(&mut self, cx: &mut Context<Self>) {
        self.rule_editor = None;
        cx.notify();
    }

    fn edit_rule(&mut self, window: &mut gpui::Window, cx: &mut Context<Self>) {
        if let Some(editor) = &mut self.rule_editor {
            editor.editing = true;
            let handle = editor.source.read(cx).focus_handle(cx);
            window.focus(&handle, cx);
            cx.notify();
        }
    }

    /// « Annuler » : une nouvelle règle ferme la page ; sinon retour à l'aperçu,
    /// source d'origine rétablie.
    fn cancel_rule_edit(&mut self, cx: &mut Context<Self>) {
        let Some(editor) = &self.rule_editor else {
            return;
        };
        if editor.kind == PageKind::New {
            self.close_rule_editor(cx);
            return;
        }
        let original = editor.original.clone();
        self.reset_source(original, cx);
    }

    /// Remplace la source de la page et repasse en aperçu.
    fn reset_source(&mut self, text: String, cx: &mut Context<Self>) {
        let (source, subscription) = self.source_area(&text, cx);
        if let Some(editor) = &mut self.rule_editor {
            editor.check = rule_check::check(&text, |id| editor.taken.contains(id));
            editor.source = source;
            editor._subscription = subscription;
            editor.original = text;
            editor.editing = false;
        }
        cx.notify();
    }

    /// Enregistre la règle (si elle se lit et que son identifiant est libre),
    /// puis repasse en aperçu.
    fn save_rule_editor(&mut self, cx: &mut Context<Self>) {
        let Some(editor) = &self.rule_editor else {
            return;
        };
        if !editor.editing {
            return;
        }
        let Ok(summary) = &editor.check.summary else {
            return;
        };
        let id = summary.id.clone();
        let source = editor.source.read(cx).text().to_owned();
        let previous = match &editor.kind {
            PageKind::New => None,
            PageKind::Custom { id } => Some(id.clone()),
            PageKind::Official { id, overridden, .. } => overridden.then(|| id.clone()),
        };
        store::save_custom_rule(previous.as_deref(), &id, &source);
        self.reload_custom_rules();
        let is_official = self
            .rules
            .as_ref()
            .is_some_and(|catalog| catalog.rules.iter().any(|r| r.id.as_ref() == id));
        if let Some(editor) = &mut self.rule_editor {
            editor.kind = if is_official {
                PageKind::Official {
                    id: id.clone(),
                    editable: true,
                    overridden: true,
                }
            } else {
                PageKind::Custom { id: id.clone() }
            };
            editor.taken.remove(&id);
            editor.original = source;
            editor.editing = false;
        }
        cx.notify();
    }

    fn delete_rule_editor(&mut self, cx: &mut Context<Self>) {
        let Some(PageKind::Custom { id }) = self.rule_editor.as_ref().map(|e| e.kind.clone())
        else {
            return;
        };
        store::delete_custom_rule(&id);
        self.rule_editor = None;
        self.reload_custom_rules();
        cx.notify();
    }

    /// « Revenir à la version officielle » : votre version est supprimée.
    fn revert_to_official(&mut self, cx: &mut Context<Self>) {
        let Some(PageKind::Official { id, editable, .. }) =
            self.rule_editor.as_ref().map(|e| e.kind.clone())
        else {
            return;
        };
        store::delete_custom_rule(&id);
        self.reload_custom_rules();
        let official = self
            .rules
            .as_ref()
            .and_then(|catalog| catalog.rules.iter().find(|r| r.id.as_ref() == id))
            .map(|r| r.source.to_string())
            .unwrap_or_default();
        if let Some(editor) = &mut self.rule_editor {
            editor.kind = PageKind::Official {
                id,
                editable,
                overridden: false,
            };
        }
        self.reset_source(official, cx);
    }

    fn set_custom_rule_enabled(&mut self, id: String, enabled: bool, cx: &mut Context<Self>) {
        store::set_custom_rule_enabled(&id, enabled);
        self.reload_custom_rules();
        cx.notify();
    }
}

impl VigieApp {}
