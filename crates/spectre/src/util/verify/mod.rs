//! Layer 1 verification utilities composed on top of `core::verify` and `core::machine`.
//!
//! - [`graph`]: phase-graph extraction and diagram export (re-exported as `spectre::graph`).
//! - `rules`: Layer 1 derived `RuleSet` helpers plus `ensure` (re-exported as `spectre::verify::rules::ensure`).
//! - `lints`: built-in graph diagnostic lints on `RuleSet`.

pub mod graph;
mod lints;
pub(crate) mod rules;
