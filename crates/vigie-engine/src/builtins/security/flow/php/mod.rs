//! Interprète abstrait pour PHP (scripts, WordPress, Laravel, Symfony).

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
mod text;
mod validators;

pub(super) use interp::analyze;
pub(super) use summarize::summarize_file;

#[cfg(test)]
mod tests;
