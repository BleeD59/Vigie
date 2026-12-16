//! Interface GPUI : la vue racine [`VigieApp`] et ses écrans.

mod alerts;
mod analysis;
mod analysis_run;
mod app;
mod automation;
mod bases;
mod components;
mod dashboard;
mod dast;
mod dependencies;
mod dependency_modal;
mod false_positive_modal;
mod fix_prompt;
mod general;
mod home;
mod ide;
mod new_project;
mod overview;
mod patterns;
mod plan;
mod plugins;
mod project_settings;
mod refresh;
mod resource_monitor;
mod rule_editor;
mod rules;
mod security;
mod settings;
mod shell;
mod sidebar;
mod versioning;
// Version locale : ni compte, ni quota, ni mise à jour intégrée.
#[path = "local.rs"]
mod service;

pub use app::VigieApp;
pub use components::bind_input_keys;
