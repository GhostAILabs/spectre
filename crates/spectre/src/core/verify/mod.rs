//! State-space verification for [`crate::Machine`] implementations.
//!
//! Define invariants, pre-conditions, and post-conditions in a [`RuleSet`],
//! pair them with an initial state and event generator in a [`Proof`], and prove
//! properties with [`Proof::verify`] (plus [`VerifyResultExt::assert_ok`]) or
//! replay traces with [`Proof::replay`]. Lower-level multi-seed and parallel engine
//! primitives and trace shrinkers live in [`engine`].
//!
//! Verification strategies are configured via [`VerifyConfig`] and [`Mode`]:
//! - [`Mode::Auto`] runs bounded BFS up to [`DEFAULT_AUTO_MAX_STATES`] and
//!   automatically falls back to deterministic random-walk fuzzing if the
//!   state space does not saturate.
//! - [`Mode::Exhaustive`] runs BFS only up to a configured state cap.
//! - [`Mode::Fuzz`] runs deterministic random-walk fuzzing directly.
//!
//! Counterexamples are automatically minimized with [`engine::shrink_trace`] and
//! can be asserted ergonomically with [`VerifyResultExt::assert_ok`] /
//! [`VerifyResultExt::assert_ok_bounded`].

pub mod engine;
mod proof;
mod report;
pub mod rules;

use crate::MachinePhase;

use engine::fxhash::FxHashSet;
use rules::RunDiagnostics;

/// Result returned by verification entry points: either a passing [`VerifyReport`]
/// or a boxed, minimized counterexample [`Violation`].
pub type VerifyResult<M> = Result<VerifyReport<M>, Box<Violation<M>>>;

pub(crate) type SeededRunResult<M> = Result<
    (VerifyReport<M>, FxHashSet<MachinePhase<M>>, RunDiagnostics),
    (usize, Box<Violation<M>>),
>;

pub use crate::{PendingEffects, StepOutcome};
pub use proof::{Proof, ReplayOutcome};
pub(crate) use report::PhaseRuleScope;
pub use report::{
    FuzzRepro, LintWarning, TraceStep, VerifyReport, VerifyResultExt, Violation, ViolationKind,
    render_scope_summary_v1,
};
pub use rules::RuleSet;

/// Default BFS state cap used by [`Mode::Auto`].
pub const DEFAULT_AUTO_MAX_STATES: usize = 10_000;
/// Default fuzzing iterations used by [`Mode::Auto`] fallback.
pub const DEFAULT_FUZZ_ITERATIONS: usize = 500;
/// Default max transition steps per fuzzing iteration used by [`Mode::Auto`] fallback.
pub const DEFAULT_FUZZ_MAX_STEPS: usize = 64;
/// Default deterministic PRNG seed used by [`Mode::Auto`] fallback.
pub const DEFAULT_FUZZ_SEED: u64 = 0x5EED_C0DE;

/// Search strategy for [`Proof::verify`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    /// Saturate reachable states via BFS up to [`DEFAULT_AUTO_MAX_STATES`] (`10_000`),
    /// automatically falling back to deterministic random-walk fuzzing if the
    /// state space does not saturate.
    #[default]
    Auto,
    /// Breadth-first search only up to `max_states` unique states (no fuzzing).
    #[non_exhaustive]
    Exhaustive {
        /// Maximum number of unique states to explore via BFS.
        max_states: usize,
    },
    /// Deterministic random-walk fuzzing only (skips BFS; for huge state spaces).
    #[non_exhaustive]
    Fuzz {
        /// Number of random-walk iterations to execute.
        iterations: usize,
        /// Maximum number of transition steps per iteration.
        max_steps: usize,
        /// Deterministic PRNG seed for reproducible fuzzing.
        rng_seed: u64,
    },
}

/// Configuration for [`Proof::verify`].
///
/// # Example
///
/// ```
/// use spectre::verify::{Mode, VerifyConfig};
///
/// let bfs = VerifyConfig::exhaustive(10_000).with_max_depth(32);
/// assert!(matches!(bfs.mode, Mode::Exhaustive { max_states: 10_000, .. }));
/// assert_eq!(bfs.max_depth, Some(32));
///
/// let fuzz = VerifyConfig::fuzz(500, 64, 0xDEAD_BEEF);
/// assert!(matches!(
///     fuzz.mode,
///     Mode::Fuzz { iterations: 500, max_steps: 64, rng_seed: 0xDEAD_BEEF, .. }
/// ));
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VerifyConfig {
    /// Search strategy (`Mode::Auto` by default).
    pub mode: Mode,
    /// Optional maximum BFS trace depth (applies to [`Mode::Auto`] and [`Mode::Exhaustive`]).
    pub max_depth: Option<usize>,
}

impl From<Mode> for VerifyConfig {
    fn from(mode: Mode) -> Self {
        Self {
            mode,
            max_depth: None,
        }
    }
}

/// A plain `usize` is an exhaustive BFS state cap. Unlike [`VerifyConfig::exhaustive`], the
/// conversion never panics: a cap of `0` explores nothing and yields a non-exhaustive report
/// with zero states, which `assert_ok()` rejects.
impl From<usize> for VerifyConfig {
    fn from(max_states: usize) -> Self {
        Mode::Exhaustive { max_states }.into()
    }
}

impl VerifyConfig {
    /// Create a [`Mode::Auto`] configuration (bounded BFS with automatic fuzz fallback).
    #[must_use]
    pub const fn auto() -> Self {
        Self {
            mode: Mode::Auto,
            max_depth: None,
        }
    }

    /// Create a BFS-only ([`Mode::Exhaustive`]) configuration with the given state cap.
    ///
    /// # Panics
    ///
    /// Panics if `max_states == 0`.
    #[must_use]
    pub const fn exhaustive(max_states: usize) -> Self {
        assert!(
            max_states > 0,
            "VerifyConfig::exhaustive requires max_states > 0"
        );
        Self {
            mode: Mode::Exhaustive { max_states },
            max_depth: None,
        }
    }

    /// Create a fuzz-only ([`Mode::Fuzz`]) configuration.
    ///
    /// # Panics
    ///
    /// Panics if `iterations == 0` or `max_steps == 0`.
    #[must_use]
    pub const fn fuzz(iterations: usize, max_steps: usize, rng_seed: u64) -> Self {
        assert!(iterations > 0, "VerifyConfig::fuzz requires iterations > 0");
        assert!(max_steps > 0, "VerifyConfig::fuzz requires max_steps > 0");
        Self {
            mode: Mode::Fuzz {
                iterations,
                max_steps,
                rng_seed,
            },
            max_depth: None,
        }
    }

    /// Set an optional maximum BFS search depth.
    #[must_use]
    pub const fn with_max_depth(mut self, max_depth: usize) -> Self {
        self.max_depth = Some(max_depth);
        self
    }
}
