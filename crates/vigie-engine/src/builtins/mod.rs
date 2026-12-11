//! Built-in rule *mechanisms* routed by the `.herald` DSL:
//! - `security`/`codesmell` analyzers (FnRule `check` functions)
//! - metric counters (`codesmell::metrics`, `max_file_lines`, `long_line`)
//!
//! Rule *declarations* live in crates/vigie-engine/rules/*.herald.

pub mod architecture;
pub mod codesmell;
pub mod devops;
pub mod git;
pub mod performance;
pub mod security;
pub mod testing;
