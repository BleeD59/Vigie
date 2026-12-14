//! Interprète abstrait pour Go (net/http, Gin, Echo, Fiber).

mod builtins;
mod call;
mod cond;
mod control;
mod expr;
mod guard;
mod interp;
mod sinks;
mod sources;
mod stmt;
mod summarize;

pub(super) use interp::analyze;
pub(super) use summarize::summarize_file;

#[cfg(test)]
mod tests;
