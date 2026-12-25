//! Symbolic inductive safety prover over large or unbounded integer domains.
//!
//! Unlike explicit-state BFS (which explores concrete states one by one),
//! [`SmtProof`] proves state invariants by **mathematical induction**:
//!
//! - **Base case:** `Init(s) ⇒ Bounds(s) ∧ Inv(s)`
//! - **Inductive step (for every transition):** `Bounds(s) ∧ Inv(s) ∧ Guard(s) ⇒ Bounds(next(s)) ∧ Inv(next(s))`
//!
//! This allows proving safety over huge or unbounded integer domains such as
//! `0 <= orders <= 1_000_000_000` in microseconds without enumerating a billion
//! states.
//!
//! # 3-Stage Solver Pipeline
//!
//! 1. **Boundary & heuristic refuter** (pure Rust): tests boundary values
//!    extracted from variable bounds and AST constants plus deterministic
//!    SplitMix64 probes to catch counterexamples in microseconds.
//! 2. **Sound interval & guard-refinement prover** (pure Rust): refines
//!    per-variable integer intervals from `init`, `invariant`, `guard`, and
//!    `ite` branch conditions, then evaluates next-state invariants with sound
//!    interval arithmetic.
//! 3. **External SMT-LIB2 subprocess** ([`backend::Z3`], [`backend::Cvc5`], or a
//!    custom [`SmtBackend`] using [`backend::solve_via_smtlib_command`]): invoked
//!    only when Stage 1 did not refute and Stage 2 was inconclusive, under a strict
//!    wall-clock deadline ([`SmtConfig::timeout_ms`]).
//!
//! # Performance Disclaimer
//!
//! SMT solving is NP-hard and can blow up in runtime on non-linear (`QF_NIA`)
//! or deeply branching formulas. Always set a bounded [`SmtConfig::timeout_ms`]
//! and fall back to `VerifyConfig::fuzz(...)` when a query returns
//! [`SmtOutcome::Unknown`].

pub mod backend;
mod expr;
mod interval;
mod probe;
mod proof;
mod smtlib;
mod types;

pub use backend::SmtBackend;
pub use proof::{SmtConfig, SmtOutcome, SmtProof, SmtReport};
pub use types::{
    Bool, Enum, I32, I64, Int, SmtEnum, SmtEvent, SmtField, SmtFieldSpec, SmtProofBuilder,
    SmtState, Step, Symbolic, SymbolicEvent, U32, U64, run, when, when_with,
};

#[cfg(feature = "derive")]
pub use spectre_macros::{SmtEnum, SmtEvent, SmtState};

/// Internal SMT IR primitives used by derive macros, FFI bindings, and solver soundness tests,
/// re-exported as `spectre::__private`.
///
/// Not part of the public API — construct SMT proofs exclusively via [`SmtProof::for_machine`].
#[doc(hidden)]
pub(crate) mod internal {
    use super::backend::SmtBackend;
    pub use super::expr::{SymBool, SymInt};
    use super::proof::{SmtConfig, SmtProof, SmtReport};

    #[derive(Clone, Debug)]
    pub struct RawSmtProof(SmtProof);

    impl RawSmtProof {
        pub fn new() -> Self {
            Self(SmtProof::new())
        }

        pub fn var(self, name: impl Into<String>, lo: i128, hi: i128) -> Self {
            Self(self.0.var(name, lo, hi))
        }

        pub fn unbounded_var(self, name: impl Into<String>) -> Self {
            Self(self.0.unbounded_var(name))
        }

        pub fn bool_var(self, name: impl Into<String>) -> Self {
            Self(self.0.bool_var(name))
        }

        pub fn init(self, cond: SymBool) -> Self {
            Self(self.0.init(cond))
        }

        pub fn assume(self, name: impl Into<String>, cond: SymBool) -> Self {
            Self(self.0.assume(name, cond))
        }

        pub fn invariant(self, name: impl Into<String>, cond: SymBool) -> Self {
            Self(self.0.invariant(name, cond))
        }

        pub fn transition<S: Into<String>>(
            self,
            name: impl Into<String>,
            guard: SymBool,
            updates: impl IntoIterator<Item = (S, SymInt)>,
        ) -> Self {
            Self(self.0.transition(name, guard, updates))
        }

        pub fn transition_with_params<P: Into<String>, S: Into<String>>(
            self,
            name: impl Into<String>,
            params: impl IntoIterator<Item = (P, Option<(i128, i128)>)>,
            guard: SymBool,
            updates: impl IntoIterator<Item = (S, SymInt)>,
        ) -> Self {
            Self(self.0.transition_with_params(name, params, guard, updates))
        }

        pub fn transition_always<S: Into<String>>(
            self,
            name: impl Into<String>,
            updates: impl IntoIterator<Item = (S, SymInt)>,
        ) -> Self {
            Self(self.0.transition_always(name, updates))
        }

        pub fn to_smtlib2_base(&self) -> String {
            self.0.to_smtlib2_base()
        }

        pub fn to_smtlib2_step(&self, transition_idx: usize) -> String {
            self.0.to_smtlib2_step(transition_idx)
        }

        pub fn verify<B: SmtBackend + Default>(&self) -> SmtReport {
            self.0.verify::<B>()
        }

        pub fn verify_with<B: SmtBackend>(&self, backend: &B, config: SmtConfig) -> SmtReport {
            self.0.verify_with(backend, config)
        }
    }

    impl Default for RawSmtProof {
        fn default() -> Self {
            Self::new()
        }
    }
}
