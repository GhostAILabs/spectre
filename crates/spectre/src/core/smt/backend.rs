//! Pluggable solver backends for [`SmtProof`].
//!
//! Spectre ships with three built-in backends:
//!
//! - [`BuiltIn`]: pure-Rust, zero-dependency boundary refuter and interval-refinement
//!   prover. Proves per-variable bounds and guard-protected updates in microseconds
//!   without spawning any subprocess.
//! - [`Z3`]: runs the fast pure-Rust stages first, then discharges remaining relational
//!   or non-linear obligations via `z3 -in -smt2`.
//! - [`Cvc5`]: runs the fast pure-Rust stages first, then discharges remaining relational
//!   or non-linear obligations via `cvc5 --lang smt2 --produce-models`.
//!
//! Custom SMT-LIB2 solvers (such as `yices-smt2`) can be integrated in a
//! few lines by implementing [`SmtBackend`] and delegating to
//! [`solve_via_smtlib_command`].

use super::proof::{SmtConfig, SmtProof, SmtReport};

#[cfg(feature = "smt-install")]
pub use crate::util::smt::SmtBackendError;
pub use crate::util::smt::{Cvc5, Z3};

/// Internal descriptor passed from [`solve_via_smtlib_command`] or
/// [`solve_via_incremental_smtlib_command`] into the verification pipeline.
#[derive(Clone, Copy, Debug)]
pub(super) struct ExternalSolverSpec<'a> {
    pub(super) name: &'static str,
    pub(super) bin: &'a str,
    pub(super) args: &'a [&'a str],
    pub(super) incremental: bool,
}

/// Pluggable solver backend for [`super::SmtProofBuilder::verify`] and [`super::SmtProofBuilder::verify_with`].
pub trait SmtBackend {
    /// Human-readable backend identifier (for example `"built-in"` or `"z3"`).
    fn name(&self) -> &'static str;

    /// Verify all inductive proof obligations in `verifier` under `config`.
    fn solve(&self, verifier: &SmtProof, config: &SmtConfig) -> SmtReport;
}

/// Pure-Rust, zero-dependency solver backend.
///
/// Runs Stage 1 (boundary & SplitMix64 concrete refutation) and Stage 2
/// (sound interval & guard refinement) without spawning any external process.
/// Proves per-variable bounds and guard-protected updates in microseconds;
/// returns [`super::SmtOutcome::Unknown`] for relational invariants (such as
/// `x + y == 10`) that require an SMT solver such as [`Z3`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BuiltIn;

impl SmtBackend for BuiltIn {
    fn name(&self) -> &'static str {
        "built-in"
    }

    fn solve(&self, verifier: &SmtProof, config: &SmtConfig) -> SmtReport {
        verifier.run_pipeline(config, None)
    }
}

/// Run the inductive verification pipeline using an external SMT-LIB2 solver
/// command for obligations that Stage 1 and Stage 2 leave unresolved.
///
/// This helper lets custom [`SmtBackend`] implementations integrate any
/// SMT-LIB2 compliant solver in a few lines:
///
/// ```no_run
/// use spectre::smt::backend::{SmtBackend, solve_via_smtlib_command};
/// use spectre::smt::{SmtConfig, SmtReport, SmtProof};
///
/// #[derive(Default)]
/// struct Yices;
///
/// impl SmtBackend for Yices {
///     fn name(&self) -> &'static str {
///         "yices"
///     }
///
///     fn solve(&self, verifier: &SmtProof, config: &SmtConfig) -> SmtReport {
///         solve_via_smtlib_command(self.name(), "yices-smt2", &[], verifier, config)
///     }
/// }
/// ```
pub fn solve_via_smtlib_command(
    name: &'static str,
    bin: &str,
    args: &[&str],
    verifier: &SmtProof,
    config: &SmtConfig,
) -> SmtReport {
    verifier.run_pipeline(
        config,
        Some(ExternalSolverSpec {
            name,
            bin,
            args,
            incremental: false,
        }),
    )
}

/// Run the inductive verification pipeline using a persistent incremental
/// SMT-LIB2 solver subprocess (`(push 1) ... (check-sat) (get-value ...) (pop 1)`)
/// when multiple obligations require external solving.
///
/// The solver command must accept interactive SMT-LIB2 commands over stdin and
/// support `(push 1)` / `(pop 1)` / `(get-value ...)` (for example `z3 -in -smt2`
/// or `cvc5 --lang smt2 --produce-models --incremental`).
pub fn solve_via_incremental_smtlib_command(
    name: &'static str,
    bin: &str,
    args: &[&str],
    verifier: &SmtProof,
    config: &SmtConfig,
) -> SmtReport {
    verifier.run_pipeline(
        config,
        Some(ExternalSolverSpec {
            name,
            bin,
            args,
            incremental: true,
        }),
    )
}
