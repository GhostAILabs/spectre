//! Utility helpers, derived verification rules, built-in lints, and preset configurations.
//!
//! Everything in `util` composes on top of Spectre's core primitives (`Machine`,
//! `System`, `Network`, and Layer 0 `RuleSet` primitives).
//!
//! - [`network`]: preset [`crate::Network`] fault profiles (`clean`, `flaky`, `chaos`).
//! - [`concurrency`] (`verify` feature): lock-order cycle checking (`check_lock_order`).
//! - [`ensure`] (`verify` feature): concise `bool -> Result<(), E>` helper for rule closures.
//! - Layer 1 derived rules and built-in graph diagnostic lints are implemented directly
//!   on [`crate::verify::RuleSet`] from this module so fluent chaining requires no extra imports.

pub mod network;

#[cfg(feature = "verify")]
pub mod concurrency;
#[cfg(feature = "verify")]
mod lints;
#[cfg(feature = "verify")]
mod rules;

#[cfg(feature = "verify")]
pub use rules::ensure;
