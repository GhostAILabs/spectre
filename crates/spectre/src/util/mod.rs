//! Layer 1 utilities composed strictly on top of `core/`.
//!
//! Mirrors the `core/` subsystem structure:
//! - [`network`]: preset [`crate::Network`] fault profiles (`clean`, `flaky`, `chaos`).
//! - `driver`: [`crate::driver::FnDriver`] / [`crate::driver::fn_driver`] and
//!   [`crate::driver::ReconcileDriver`] (re-exported in `spectre::driver`).
//! - `concurrency` (`verify` feature): lock-order cycle checking (re-exported as `spectre::concurrency`).
//! - `verify` (`verify` feature): Layer 1 derived `RuleSet` rules, built-in lints, and
//!   `PhaseGraph` (re-exported as `spectre::graph`).

#[cfg(feature = "verify")]
#[doc(hidden)]
pub mod concurrency;
pub(crate) mod driver;
pub mod network;

#[cfg(feature = "verify")]
pub(crate) mod verify;
