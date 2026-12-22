pub mod concurrency;
pub mod export;
pub mod world;

mod bfs;
mod fuzz;
mod report;
mod rules;
mod shrink;

use core::hash::Hash;
use std::collections::HashSet;

use crate::Machine;

pub(crate) type SeededRunResult<M> =
    Result<(VerifyReport, HashSet<<M as Machine>::Phase>), (usize, Violation<M>)>;

pub use bfs::{BfsConfig, verify_bfs};
pub use fuzz::{FuzzConfig, verify_fuzz};
pub use report::{VerifyReport, Violation, ViolationKind};
pub use rules::{
    Invariant, InvariantFn, PostCondition, PostConditionFn, PreCondition, PreConditionFn, RuleSet,
    StepOutput, ensure,
};
pub use shrink::shrink_trace;

/// Configuration for deterministic coverage-guided fuzzing used by [`VerifyConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuzzOptions {
    /// Number of coverage-guided fuzzing iterations.
    pub iterations: usize,
    /// Maximum number of transition steps per fuzzing iteration.
    pub max_steps: usize,
    /// Deterministic PRNG seed for coverage-guided fuzzing.
    pub rng_seed: u64,
}

impl Default for FuzzOptions {
    fn default() -> Self {
        Self {
            iterations: 200,
            max_steps: 64,
            rng_seed: 0x5EED_C0DE,
        }
    }
}

impl FuzzOptions {
    /// Create fuzzing options with the given iteration count and max steps per iteration.
    #[must_use]
    pub const fn new(iterations: usize, max_steps: usize) -> Self {
        Self {
            iterations,
            max_steps,
            rng_seed: 0x5EED_C0DE,
        }
    }

    /// Set the deterministic PRNG seed.
    #[must_use]
    pub const fn with_rng_seed(mut self, rng_seed: u64) -> Self {
        self.rng_seed = rng_seed;
        self
    }
}

/// Unified configuration for [`verify`] and [`verify_from_seeds`].
///
/// Runs bounded BFS first, and if BFS reaches its bound and `fuzz` is `Some(...)`,
/// seamlessly continues with deterministic coverage-guided fuzzing and automatic
/// counterexample shrinking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyConfig {
    /// Maximum number of unique states to visit during bounded BFS.
    pub max_states: usize,
    /// Optional maximum trace depth to explore during bounded BFS.
    pub max_depth: Option<usize>,
    /// Optional coverage-guided fuzzing configuration (`None` disables fuzzing).
    pub fuzz: Option<FuzzOptions>,
}

impl Default for VerifyConfig {
    fn default() -> Self {
        Self {
            max_states: 5_000,
            max_depth: None,
            fuzz: Some(FuzzOptions::default()),
        }
    }
}

impl VerifyConfig {
    /// Create an exhaustive-only BFS configuration (`fuzz: None`).
    #[must_use]
    pub const fn exhaustive(max_states: usize) -> Self {
        Self {
            max_states,
            max_depth: None,
            fuzz: None,
        }
    }

    /// Set the maximum number of unique states explored during BFS.
    #[must_use]
    pub const fn with_max_states(mut self, max_states: usize) -> Self {
        self.max_states = max_states;
        self
    }

    /// Set an optional maximum BFS search depth.
    #[must_use]
    pub const fn with_max_depth(mut self, max_depth: usize) -> Self {
        self.max_depth = Some(max_depth);
        self
    }

    /// Enable coverage-guided fuzzing with the given [`FuzzOptions`].
    #[must_use]
    pub const fn with_fuzz(mut self, fuzz: FuzzOptions) -> Self {
        self.fuzz = Some(fuzz);
        self
    }

    /// Disable coverage-guided fuzzing (BFS-only).
    #[must_use]
    pub const fn without_fuzz(mut self) -> Self {
        self.fuzz = None;
        self
    }
}

/// Verify a [`Machine`] starting from a single initial state `init`.
///
/// 1. Runs bounded BFS up to `config.max_states` / `config.max_depth`.
/// 2. If a violation is found, shrinks the counterexample and returns immediately.
/// 3. If BFS exhausts the reachable state space or `config.fuzz_iterations == 0`, returns immediately.
/// 4. Otherwise runs deterministic coverage-guided fuzzing from `init`, shrinks any violation,
///    and returns merged exploration counts and phase coverage.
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
/// 1. Runs bounded BFS starting from all `seeds` (up to `config.max_states` / `config.max_depth`).
/// 2. If a violation is found, shrinks the counterexample against its originating seed and returns immediately.
/// 3. If BFS exhausts the reachable state space or `config.fuzz_iterations == 0`, returns immediately.
/// 4. Otherwise runs deterministic coverage-guided fuzzing seeded from `seeds`, shrinks any violation,
///    and returns merged exploration counts and phase coverage.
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
    let bfs_cfg = BfsConfig {
        max_states: config.max_states,
        max_depth: config.max_depth,
    };
    let (bfs_report, bfs_phases) = match bfs::verify_bfs_seeds(seeds, ctx, rules, &events, bfs_cfg)
    {
        Ok(res) => res,
        Err((seed_idx, violation)) => {
            let shrunk =
                shrink_trace(rules, &seeds[seed_idx], &violation.trace, ctx).unwrap_or(violation);
            return Err(shrunk);
        }
    };

    if bfs_report.exhaustive || seeds.is_empty() {
        return Ok(bfs_report);
    }

    let Some(fuzz_opts) = config.fuzz else {
        return Ok(bfs_report);
    };

    let fuzz_cfg = FuzzConfig {
        seed: fuzz_opts.rng_seed,
        iterations: fuzz_opts.iterations,
        max_steps: fuzz_opts.max_steps,
    };
    let (fuzz_report, fuzz_phases) =
        match fuzz::verify_fuzz_seeds(seeds, ctx, rules, &events, fuzz_cfg) {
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
        transitions_checked: bfs_report.transitions_checked + fuzz_report.transitions_checked,
        phases_covered,
        exhaustive: false,
    })
}

/// Configuration for hybrid verification (Phase 1: bounded BFS, Phase 2: seeded fuzzing).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HybridConfig {
    pub bfs: BfsConfig,
    pub fuzz: FuzzConfig,
}

/// Run hybrid verification:
/// 1. Bounded BFS (`verify_bfs`)
/// 2. If BFS does not exhaust the state space, seeded coverage-guided fuzzing (`verify_fuzz`)
/// 3. Automatic trace shrinking (`shrink_trace`) if a violation is found
pub fn verify_hybrid<M, F>(
    rules: &RuleSet<M>,
    init: M::State,
    events: F,
    ctx: &M::Ctx,
    config: HybridConfig,
) -> Result<VerifyReport, Violation<M>>
where
    M: Machine,
    M::State: Hash,
    F: Fn(&M::State) -> Vec<M::Event>,
{
    let cfg = VerifyConfig {
        max_states: config.bfs.max_states,
        max_depth: config.bfs.max_depth,
        fuzz: Some(FuzzOptions {
            iterations: config.fuzz.iterations,
            max_steps: config.fuzz.max_steps,
            rng_seed: config.fuzz.seed,
        }),
    };
    verify(&init, ctx, rules, events, cfg)
}
