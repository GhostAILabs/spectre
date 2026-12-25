//! Layer 1 utilities composed strictly on top of `core/`.
//!
//! Mirrors the `core/` subsystem structure:
//! - [`network`]: preset [`crate::Network`] fault profiles (`clean`, `flaky`, `chaos`).
//! - `driver`: [`crate::driver::FnDriver`] / [`crate::driver::fn_driver`] and
//!   [`crate::driver::ReconcileDriver`] (re-exported in `spectre::driver`).
//! - `smt` (`smt` feature): external `Z3` / `Cvc5` backends (re-exported in
//!   `spectre::smt::backend`).
//! - `interop` (`interop` feature): cross-language `spectre-worker/v1` RPC hub
//!   (re-exported as `spectre::interop`).
//! - `verify` (`verify` feature): Layer 1 derived `RuleSet` rules, built-in lints, and
//!   `PhaseGraph` (re-exported as `spectre::graph`).

#[cfg(feature = "verify")]
pub(crate) mod concurrency;
pub(crate) mod driver;
#[cfg(feature = "interop")]
pub(crate) mod interop;
pub mod network;
#[cfg(feature = "smt")]
pub(crate) mod smt;

#[cfg(feature = "verify")]
pub(crate) mod verify;
