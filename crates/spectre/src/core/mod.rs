//! Layer 0 irreducible primitives.
//!
//! Every module under `core/` is part of Spectre's minimal, orthogonal core:
//! - [`machine`]: [`Machine`], [`HasPhase`], [`MachinePhase`].
//! - [`event_space`]: [`EventSpace`] finite event enumeration.
//! - [`driver`]: [`Driver`], [`Actor`], [`StepOutcome`], [`DriverError`].
//! - [`system`]: [`System`], [`Network`], [`Envelope`], [`NodeState`].
//! - `verify` (`verify` feature): [`Proof`], Layer 0 [`RuleSet`] primitives, engine, and reports.
//! - `smt` (`smt` feature): symbolic inductive prover (`SmtProof::for_machine`, backends, types).

pub mod driver;
pub mod event_space;
pub mod machine;
pub(crate) mod sampling;
pub mod system;

#[cfg(feature = "smt")]
pub mod smt;
#[cfg(feature = "verify")]
pub mod verify;
