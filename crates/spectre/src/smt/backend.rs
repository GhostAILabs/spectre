//! Pluggable solver backends for [`SmtProof`].
//!
//! Spectre ships with two built-in backends:
//!
//! - [`BuiltIn`]: pure-Rust, zero-dependency boundary refuter and interval-refinement
//!   prover. Proves per-variable bounds and guard-protected updates in microseconds
//!   without spawning any subprocess.
//! - [`Z3`]: runs the fast pure-Rust stages first, then discharges remaining relational
//!   or non-linear obligations via `z3 -in -smt2`.
//!
//! Custom SMT-LIB2 solvers (such as `yices-smt2` or `cvc5`) can be integrated in a
//! few lines by implementing [`SmtBackend`] and delegating to
//! [`solve_via_smtlib_command`].

use super::proof::{SmtConfig, SmtProof, SmtReport};

/// Internal descriptor passed from [`solve_via_smtlib_command`] into the
/// verification pipeline.
#[derive(Clone, Copy, Debug)]
pub(super) struct ExternalSolverSpec<'a> {
    pub(super) name: &'static str,
    pub(super) bin: &'a str,
    pub(super) args: &'a [&'a str],
}

/// Pluggable solver backend for [`SmtProof::verify`] and [`SmtProof::verify_with`].
pub trait SmtBackend {
    /// Human-readable backend identifier (for example `"built-in"` or `"z3"`).
    fn name(&self) -> &'static str;

    /// Verify all inductive proof obligations in `proof` under `config`.
    fn solve(&self, proof: &SmtProof, config: &SmtConfig) -> SmtReport;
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

    fn solve(&self, proof: &SmtProof, config: &SmtConfig) -> SmtReport {
        proof.run_pipeline(config, None)
    }
}

/// External Z3 solver backend (`z3 -in -smt2`).
///
/// Runs the fast pure-Rust Stage 1 (boundary refutation) and Stage 2
/// (interval refinement) passes first, then discharges any remaining
/// relational or non-linear obligations via a Z3 subprocess under
/// [`SmtConfig::timeout_ms`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Z3 {
    bin: String,
}

impl Default for Z3 {
    fn default() -> Self {
        Self {
            bin: "z3".to_string(),
        }
    }
}

impl Z3 {
    /// Create a [`Z3`] backend targeting a custom `z3` executable path.
    #[must_use]
    pub fn with_binary(bin: impl Into<String>) -> Self {
        Self { bin: bin.into() }
    }

    /// Return the configured `z3` executable name or path.
    #[must_use]
    pub fn binary(&self) -> &str {
        &self.bin
    }
}

impl SmtBackend for Z3 {
    fn name(&self) -> &'static str {
        "z3"
    }

    fn solve(&self, proof: &SmtProof, config: &SmtConfig) -> SmtReport {
        solve_via_smtlib_command(self.name(), &self.bin, &["-in", "-smt2"], proof, config)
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
/// use spectre::smt::{SmtConfig, SmtProof, SmtReport};
///
/// #[derive(Default)]
/// struct Yices;
///
/// impl SmtBackend for Yices {
///     fn name(&self) -> &'static str {
///         "yices"
///     }
///
///     fn solve(&self, proof: &SmtProof, config: &SmtConfig) -> SmtReport {
///         solve_via_smtlib_command(self.name(), "yices-smt2", &[], proof, config)
///     }
/// }
/// ```
pub fn solve_via_smtlib_command(
    name: &'static str,
    bin: &str,
    args: &[&str],
    proof: &SmtProof,
    config: &SmtConfig,
) -> SmtReport {
    proof.run_pipeline(config, Some(ExternalSolverSpec { name, bin, args }))
}
