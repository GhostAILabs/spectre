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
#[cfg(feature = "verify")]
mod conformance;
mod expr;
mod interval;
mod probe;
mod proof;
mod smtlib;

pub use backend::SmtBackend;
#[cfg(feature = "verify")]
#[doc(hidden)]
pub use conformance::ConformanceChecker;
#[cfg(feature = "verify")]
pub use conformance::{ConformanceMismatch, ConformanceReport};
pub use expr::{SymBool, SymInt};
pub use proof::{SmtConfig, SmtOutcome, SmtProof, SmtReport};
