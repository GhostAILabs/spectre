pub mod lock_order;

mod bfs;
mod fuzz;
mod report;
mod rules;
mod shrink;

use core::hash::Hash;
use std::collections::HashSet;

use crate::Machine;

use bfs::BfsConfig;

pub(crate) type SeededRunResult<M> =
    Result<(VerifyReport, HashSet<<M as Machine>::Phase>), (usize, Violation<M>)>;

pub use fuzz::FuzzOptions;
pub use report::{VerifyReport, Violation, ViolationKind};
pub use rules::{
    Invariant, InvariantFn, PostCondition, PostConditionFn, PreCondition, PreConditionFn, RuleSet,
    StepOutput, ensure,
};
pub use shrink::shrink_trace;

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
    /// Create a BFS-only configuration (`fuzz: None`) with the given state cap.
    #[must_use]
    pub const fn bfs(max_states: usize) -> Self {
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
/// 3. If BFS exhausts the reachable state space or `config.fuzz` is `None`, returns immediately.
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
/// 3. If BFS exhausts the reachable state space or `config.fuzz` is `None`, returns immediately.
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

    let (fuzz_report, fuzz_phases) =
        match fuzz::verify_fuzz_seeds(seeds, ctx, rules, &events, fuzz_opts) {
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
