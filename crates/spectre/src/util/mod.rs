//! Utility helpers, derived verification rules, built-in lints, and preset configurations.
//!
//! Everything in `util/` composes on top of Spectre's core primitives (`Machine`,
//! `System`, `Network`, and Layer 0 `RuleSet` primitives):
//!
//! - [`network`]: preset [`crate::Network`] fault profiles (`clean`, `flaky`, `chaos`).
//! - `util/concurrency.rs` (`verify` feature, exposed at `spectre::concurrency`): lock-order
//!   cycle checking (`check_lock_order`).
//! - `util/rules.rs` (`verify` feature): Layer 1 derived rules on `RuleSet` plus
//!   `verify::rules::ensure`.
//! - `util/lints.rs` (`verify` feature): built-in graph diagnostic lints on `RuleSet`.

pub mod network;

#[cfg(feature = "verify")]
mod lints;
#[cfg(feature = "verify")]
pub(crate) mod rules;
