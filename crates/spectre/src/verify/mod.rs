mod bfs;
mod fuzz;
mod parallel;
mod report;
mod rules;
mod shrink;

use core::hash::Hash;

use crate::Machine;
use crate::fxhash::FxHashSet;

use bfs::BfsConfig;
use fuzz::FuzzOptions;

pub(crate) type SeededRunResult<M> =
    Result<(VerifyReport, FxHashSet<<M as Machine>::Phase>), (usize, Violation<M>)>;

pub use parallel::{
    ParallelInvariant, ParallelInvariantFn, ParallelPostCondition, ParallelPostConditionFn,
    ParallelPreCondition, ParallelPreConditionFn, ParallelRuleSet, verify_parallel,
    verify_parallel_from_seeds,
};
pub use report::{VerifyReport, Violation, ViolationKind};
pub use rules::{
    Invariant, InvariantFn, PostCondition, PostConditionFn, PreCondition, PreConditionFn, RuleSet,
    StepOutput, ensure,
};
pub use shrink::shrink_trace;

/// Default BFS state cap used by [`Mode::Auto`].
pub const DEFAULT_AUTO_MAX_STATES: usize = 10_000;
/// Default fuzzing iterations used by [`Mode::Auto`] fallback.
pub const DEFAULT_FUZZ_ITERATIONS: usize = 200;
/// Default max transition steps per fuzzing iteration used by [`Mode::Auto`] fallback.
pub const DEFAULT_FUZZ_MAX_STEPS: usize = 64;
/// Default deterministic PRNG seed used by [`Mode::Auto`] fallback.
pub const DEFAULT_FUZZ_SEED: u64 = 0x5EED_C0DE;

/// Search strategy for [`verify`] and [`verify_from_seeds`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    /// Saturate reachable states via BFS up to [`DEFAULT_AUTO_MAX_STATES`] (`10_000`),
    /// automatically falling back to deterministic coverage-guided fuzzing if the
    /// state space does not saturate.
    #[default]
    Auto,
    /// Breadth-first search only up to `max_states` unique states (no fuzzing).
    Exhaustive { max_states: usize },
    /// Deterministic coverage-guided fuzzing only (skips BFS; for huge state spaces).
    Fuzz {
        iterations: usize,
        max_steps: usize,
        rng_seed: u64,
    },
}

/// Configuration for [`verify`] and [`verify_from_seeds`].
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

impl VerifyConfig {
    /// Create a BFS-only ([`Mode::Exhaustive`]) configuration with the given state cap.
    #[must_use]
    pub const fn exhaustive(max_states: usize) -> Self {
        Self {
            mode: Mode::Exhaustive { max_states },
            max_depth: None,
        }
    }

    /// Create a fuzz-only ([`Mode::Fuzz`]) configuration.
    #[must_use]
    pub const fn fuzz(iterations: usize, max_steps: usize, rng_seed: u64) -> Self {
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

/// Verify a [`Machine`] starting from a single initial state `init`.
///
/// Behavior is governed by `config.mode`:
/// - [`Mode::Auto`]: runs bounded BFS up to `10_000` states (and `config.max_depth` if set),
///   falling back to deterministic coverage-guided fuzzing if BFS does not saturate.
/// - [`Mode::Exhaustive`]: runs BFS only up to `max_states` (no fuzzing).
/// - [`Mode::Fuzz`]: runs deterministic coverage-guided fuzzing only (skips BFS).
///
/// Any violation is automatically shrunk before being returned.
pub fn verify<M, F>(
    init: &M::State,
    ctx: &M::Ctx,
    rules: &RuleSet<M>,
    events: F,
    config: VerifyConfig,
) -> Result<VerifyReport, Violation<M>>
where
    M: Machine,
    M::State: Hash,
    F: Fn(&M::State) -> Vec<M::Event>,
{
    verify_from_seeds(core::slice::from_ref(init), ctx, rules, events, config)
}

/// Verify a [`Machine`] starting from one or more initial `seeds`.
///
/// Any violation is shrunk against its originating seed before being returned.
pub fn verify_from_seeds<M, F>(
    seeds: &[M::State],
    ctx: &M::Ctx,
    rules: &RuleSet<M>,
    events: F,
    config: VerifyConfig,
) -> Result<VerifyReport, Violation<M>>
where
    M: Machine,
    M::State: Hash,
    F: Fn(&M::State) -> Vec<M::Event>,
{
    match config.mode {
        Mode::Exhaustive { max_states } => {
            let bfs_cfg = BfsConfig {
                max_states,
                max_depth: config.max_depth,
            };
            match bfs::verify_bfs_seeds(seeds, ctx, rules, &events, bfs_cfg) {
                Ok((report, _phases)) => Ok(report),
                Err((seed_idx, violation)) => {
                    let shrunk = shrink_trace(rules, &seeds[seed_idx], &violation.trace, ctx)
                        .unwrap_or(violation);
                    Err(shrunk)
                }
            }
        }
        Mode::Fuzz {
            iterations,
            max_steps,
            rng_seed,
        } => {
            let fuzz_opts = FuzzOptions {
                iterations,
                max_steps,
                rng_seed,
            };
            match fuzz::verify_fuzz_seeds(seeds, ctx, rules, &events, fuzz_opts) {
                Ok((report, _phases)) => Ok(report),
                Err((seed_idx, violation)) => {
                    let shrunk = shrink_trace(rules, &seeds[seed_idx], &violation.trace, ctx)
                        .unwrap_or(violation);
                    Err(shrunk)
                }
            }
        }
        Mode::Auto => {
            let bfs_cfg = BfsConfig {
                max_states: DEFAULT_AUTO_MAX_STATES,
                max_depth: config.max_depth,
            };
            let (bfs_report, bfs_phases) =
                match bfs::verify_bfs_seeds(seeds, ctx, rules, &events, bfs_cfg) {
                    Ok(res) => res,
                    Err((seed_idx, violation)) => {
                        let shrunk = shrink_trace(rules, &seeds[seed_idx], &violation.trace, ctx)
                            .unwrap_or(violation);
                        return Err(shrunk);
                    }
                };

            if bfs_report.exhaustive || seeds.is_empty() {
                return Ok(bfs_report);
            }

            let (fuzz_report, fuzz_phases) =
                match fuzz::verify_fuzz_seeds(seeds, ctx, rules, &events, FuzzOptions::default()) {
                    Ok(res) => res,
                    Err((seed_idx, violation)) => {
                        let shrunk = shrink_trace(rules, &seeds[seed_idx], &violation.trace, ctx)
                            .unwrap_or(violation);
                        return Err(shrunk);
                    }
                };

            let phases_covered = bfs_phases.union(&fuzz_phases).count();
            Ok(VerifyReport {
                states_explored: bfs_report.states_explored + fuzz_report.states_explored,
                transitions_checked: bfs_report.transitions_checked
                    + fuzz_report.transitions_checked,
                phases_covered,
                exhaustive: false,
            })
        }
    }
}
