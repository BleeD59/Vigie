//! Interprète abstrait pour Java (servlets, Spring, JAX-RS).

mod builtins;
mod call;
mod cond;
mod config;
mod control;
mod expr;
mod guard;
mod interp;
mod sinks;
mod stmt;
mod summarize;

pub(super) use interp::analyze;
pub(super) use summarize::summarize_file;

#[cfg(test)]
mod tests;
