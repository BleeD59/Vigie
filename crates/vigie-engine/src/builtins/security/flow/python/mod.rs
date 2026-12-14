//! Interprète abstrait pour Python.

mod call;
mod cond;
mod containers;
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
