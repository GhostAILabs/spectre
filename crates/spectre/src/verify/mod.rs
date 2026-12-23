//! State-space verification for [`Machine`] implementations.
//!
//! Define invariants, pre-conditions, and post-conditions in a [`RuleSet`],
//! then verify reachable states with [`verify`], [`verify_from_seeds`],
//! [`verify_parallel`], or the reusable [`Model`] and interactive [`Runner`]
//! wrappers.
//!
//! Verification strategies are configured via [`VerifyConfig`] and [`Mode`]:
//! - [`Mode::Auto`] runs bounded BFS up to [`DEFAULT_AUTO_MAX_STATES`] and
//!   automatically falls back to deterministic random-walk fuzzing if the
//!   state space does not saturate.
//! - [`Mode::Exhaustive`] runs BFS only up to a configured state cap.
//! - [`Mode::Fuzz`] runs deterministic random-walk fuzzing directly.
//!
//! Counterexamples are automatically minimized with [`shrink_trace`] and can be
//! asserted ergonomically with [`assert_verified!`].

#![allow(clippy::result_large_err)]

pub(crate) mod engine;
mod model;
mod report;
pub mod rules;

use core::hash::Hash;

use crate::{Machine, MachinePhase};

use engine::bfs::{BfsConfig, verify_bfs_seeds, verify_bfs_seeds_with_key};
use engine::fuzz::{FuzzOptions, verify_fuzz_seeds};
use engine::fxhash::FxHashSet;
use engine::parallel::{verify_bfs_parallel_seeds, verify_fuzz_parallel_seeds};
use report::build_trace_steps;
use rules::RunDiagnostics;

/// Result returned by verification entry points: either a passing [`VerifyReport`]
/// or a minimized counterexample [`Violation`].
pub type VerifyResult<M> = Result<VerifyReport<M>, Violation<M>>;

pub(crate) type SeededRunResult<M> =
    Result<(VerifyReport<M>, FxHashSet<MachinePhase<M>>, RunDiagnostics), (usize, Violation<M>)>;

pub use crate::assert_verified;
pub use engine::shrink::{shrink_trace, shrink_trace_with_events};
pub use model::{KeyedModel, Model, Runner, StepOutcome};
pub use report::{LintWarning, TraceStep, VerifyReport, Violation, ViolationKind};
pub use rules::{RuleOutcome, RuleSet, ensure};

/// Default BFS state cap used by [`Mode::Auto`].
pub const DEFAULT_AUTO_MAX_STATES: usize = 10_000;
/// Default fuzzing iterations used by [`Mode::Auto`] fallback.
pub const DEFAULT_FUZZ_ITERATIONS: usize = 500;
/// Default max transition steps per fuzzing iteration used by [`Mode::Auto`] fallback.
pub const DEFAULT_FUZZ_MAX_STEPS: usize = 64;
/// Default deterministic PRNG seed used by [`Mode::Auto`] fallback.
pub const DEFAULT_FUZZ_SEED: u64 = 0x5EED_C0DE;

/// Search strategy for [`verify`] and [`verify_from_seeds`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    /// Saturate reachable states via BFS up to [`DEFAULT_AUTO_MAX_STATES`] (`10_000`),
    /// automatically falling back to deterministic random-walk fuzzing if the
    /// state space does not saturate.
    #[default]
    Auto,
    /// Breadth-first search only up to `max_states` unique states (no fuzzing).
    Exhaustive { max_states: usize },
    /// Deterministic random-walk fuzzing only (skips BFS; for huge state spaces).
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

/// Resolved execution plan derived from [`VerifyConfig`], eliminating ambiguous
/// or half-ignored mode combinations during dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VerifyPlan {
    Exhaustive {
        max_states: usize,
        max_depth: Option<usize>,
    },
    Fuzz {
        iterations: usize,
        max_steps: usize,
        seed: u64,
    },
    Auto {
        bfs_max_states: usize,
        bfs_max_depth: Option<usize>,
        fuzz_iterations: usize,
        fuzz_max_steps: usize,
        fuzz_seed: u64,
    },
}

impl From<VerifyConfig> for VerifyPlan {
    fn from(config: VerifyConfig) -> Self {
        match config.mode {
            Mode::Exhaustive { max_states } => Self::Exhaustive {
                max_states,
                max_depth: config.max_depth,
            },
            Mode::Fuzz {
                iterations,
                max_steps,
                rng_seed,
            } => Self::Fuzz {
                iterations,
                max_steps,
                seed: rng_seed,
            },
            Mode::Auto => Self::Auto {
                bfs_max_states: DEFAULT_AUTO_MAX_STATES,
                bfs_max_depth: config.max_depth,
                fuzz_iterations: DEFAULT_FUZZ_ITERATIONS,
                fuzz_max_steps: DEFAULT_FUZZ_MAX_STEPS,
                fuzz_seed: DEFAULT_FUZZ_SEED,
            },
        }
    }
}

fn dispatch_verify_mode<M: Machine>(
    seeds_empty: bool,
    rules: &RuleSet<M>,
    config: VerifyConfig,
    run_bfs: impl FnOnce(BfsConfig) -> SeededRunResult<M>,
    run_fuzz: impl FnOnce(FuzzOptions) -> SeededRunResult<M>,
    shrink: impl Fn(usize, Violation<M>) -> Violation<M>,
) -> Result<VerifyReport<M>, Violation<M>> {
    let (mut report, diag) = match VerifyPlan::from(config) {
        VerifyPlan::Exhaustive {
            max_states,
            max_depth,
        } => {
            let bfs_cfg = BfsConfig {
                max_states,
                max_depth,
            };
            match run_bfs(bfs_cfg) {
                Ok((report, _phases, diag)) => (report, diag),
                Err((seed_idx, violation)) => return Err(shrink(seed_idx, violation)),
            }
        }
        VerifyPlan::Fuzz {
            iterations,
            max_steps,
            seed,
        } => {
            let fuzz_opts = FuzzOptions {
                iterations,
                max_steps,
                rng_seed: seed,
            };
            match run_fuzz(fuzz_opts) {
                Ok((mut report, _phases, diag)) => {
                    if rules.checks_dead_ends() {
                        report.lints.push(LintWarning {
                            rule: "warn_dead_ends".to_owned(),
                            message: "warn_dead_ends skipped in fuzz mode (dead-end detection requires BFS)"
                                .to_owned(),
                        });
                    }
                    (report, diag)
                }
                Err((seed_idx, violation)) => return Err(shrink(seed_idx, violation)),
            }
        }
        VerifyPlan::Auto {
            bfs_max_states,
            bfs_max_depth,
            fuzz_iterations,
            fuzz_max_steps,
            fuzz_seed,
        } => {
            let bfs_cfg = BfsConfig {
                max_states: bfs_max_states,
                max_depth: bfs_max_depth,
            };
            let (bfs_report, mut bfs_phases, mut bfs_diag) = match run_bfs(bfs_cfg) {
                Ok(res) => res,
                Err((seed_idx, violation)) => return Err(shrink(seed_idx, violation)),
            };

            if bfs_report.exhaustive || seeds_empty {
                (bfs_report, bfs_diag)
            } else {
                let fuzz_opts = FuzzOptions {
                    iterations: fuzz_iterations,
                    max_steps: fuzz_max_steps,
                    rng_seed: fuzz_seed,
                };
                let (fuzz_report, fuzz_phases, fuzz_diag) = match run_fuzz(fuzz_opts) {
                    Ok(res) => res,
                    Err((seed_idx, violation)) => return Err(shrink(seed_idx, violation)),
                };

                bfs_phases.extend(fuzz_phases);
                bfs_diag.merge(fuzz_diag);
                let reached_phases: Vec<MachinePhase<M>> = bfs_phases.into_iter().collect();
                let mut maxima = bfs_report.maxima;
                for (name, val) in fuzz_report.maxima {
                    maxima
                        .entry(name)
                        .and_modify(|v| *v = (*v).max(val))
                        .or_insert(val);
                }
                let combined = VerifyReport {
                    states_explored: bfs_report.states_explored + fuzz_report.states_explored,
                    transitions_checked: bfs_report.transitions_checked
                        + fuzz_report.transitions_checked,
                    phases_covered: reached_phases.len(),
                    exhaustive: false,
                    used_state_key: bfs_report.used_state_key,
                    reached_phases,
                    dead_end_states: bfs_report.dead_end_states,
                    max_branching: bfs_report.max_branching.max(fuzz_report.max_branching),
                    counters: bfs_report.counters,
                    maxima,
                    lints: bfs_report.lints,
                    violation: None,
                };
                (combined, bfs_diag)
            }
        }
    };

    if report.is_ok() {
        rules.run_lints(&mut report, &diag);
    }
    Ok(report)
}

fn finalize_violation<M, F>(
    rules: &RuleSet<M>,
    seed: &M::State,
    seed_idx: usize,
    ctx: &M::Ctx,
    events: &F,
    violation: Violation<M>,
) -> Violation<M>
where
    M: Machine,
    F: Fn(&M::State) -> Vec<M::Event>,
{
    let orig_len = violation.trace.len();
    let fuzz_repro = violation.fuzz_repro;
    let mut shrunk = if violation.kind == ViolationKind::Liveness {
        violation
    } else {
        shrink_trace_with_events(rules, seed, &violation.trace, ctx, events).unwrap_or(violation)
    };
    shrunk.seed_index = seed_idx;
    shrunk.fuzz_repro = fuzz_repro;
    if shrunk.trace.len() < orig_len {
        shrunk.shrunk_from = Some(orig_len);
    }
    shrunk.steps = build_trace_steps::<M>(seed, ctx, &shrunk.trace, shrunk.kind);
    shrunk
}

/// Verify a [`Machine`] starting from a single initial state `init`.
///
/// Behavior is governed by `config.mode`:
/// - [`Mode::Auto`]: runs bounded BFS up to `10_000` states (and `config.max_depth` if set),
///   falling back to deterministic random-walk fuzzing if BFS does not saturate.
/// - [`Mode::Exhaustive`]: runs BFS only up to `max_states` (no fuzzing).
/// - [`Mode::Fuzz`]: runs deterministic random-walk fuzzing only (skips BFS).
///
/// Any violation is automatically shrunk before being returned.
pub fn verify<M, F>(
    init: &M::State,
    ctx: &M::Ctx,
    rules: &RuleSet<M>,
    events: F,
    config: VerifyConfig,
) -> Result<VerifyReport<M>, Violation<M>>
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
) -> Result<VerifyReport<M>, Violation<M>>
where
    M: Machine,
    M::State: Hash,
    F: Fn(&M::State) -> Vec<M::Event>,
{
    dispatch_verify_mode(
        seeds.is_empty(),
        rules,
        config,
        |bfs_cfg| verify_bfs_seeds(seeds, ctx, rules, &events, bfs_cfg),
        |fuzz_opts| verify_fuzz_seeds(seeds, ctx, rules, &events, fuzz_opts),
        |seed_idx, violation| {
            finalize_violation(rules, &seeds[seed_idx], seed_idx, ctx, &events, violation)
        },
    )
}

/// Verify a [`Machine`] starting from a single initial state `init`, deduplicating
/// visited BFS states by `state_key(&state)` instead of hashing the full `M::State`.
///
/// Transitions, [`RuleSet`] checks (invariants, phase-scoped rules, liveness), and
/// counterexample shrinking still operate on the full `M::State`. Only abstract
/// fields that do not affect verified transitions or rules.
pub fn verify_with_key<M, F, K, KF>(
    init: &M::State,
    ctx: &M::Ctx,
    rules: &RuleSet<M>,
    events: F,
    config: VerifyConfig,
    state_key: KF,
) -> Result<VerifyReport<M>, Violation<M>>
where
    M: Machine,
    F: Fn(&M::State) -> Vec<M::Event>,
    K: Eq + Hash,
    KF: Fn(&M::State) -> K,
{
    verify_from_seeds_with_key(
        core::slice::from_ref(init),
        ctx,
        rules,
        events,
        config,
        state_key,
    )
}

/// Verify a [`Machine`] starting from one or more initial `seeds`, deduplicating
/// visited BFS states by `state_key(&state)` instead of hashing the full `M::State`.
///
/// Any violation is shrunk against its originating seed before being returned.
pub fn verify_from_seeds_with_key<M, F, K, KF>(
    seeds: &[M::State],
    ctx: &M::Ctx,
    rules: &RuleSet<M>,
    events: F,
    config: VerifyConfig,
    state_key: KF,
) -> Result<VerifyReport<M>, Violation<M>>
where
    M: Machine,
    F: Fn(&M::State) -> Vec<M::Event>,
    K: Eq + Hash,
    KF: Fn(&M::State) -> K,
{
    dispatch_verify_mode(
        seeds.is_empty(),
        rules,
        config,
        |bfs_cfg| verify_bfs_seeds_with_key(seeds, ctx, rules, &events, bfs_cfg, &state_key),
        |fuzz_opts| verify_fuzz_seeds(seeds, ctx, rules, &events, fuzz_opts),
        |seed_idx, violation| {
            finalize_violation(rules, &seeds[seed_idx], seed_idx, ctx, &events, violation)
        },
    )
}

/// Multi-threaded verification of a [`Machine`] starting from a single initial state `init`.
///
/// Uses sharded, level-synchronous parallel frontier expansion for BFS (`Mode::Exhaustive` /
/// `Mode::Auto`) and partitioned multi-worker exploration for fuzzing (`Mode::Fuzz` /
/// `Mode::Auto` fallback). Any violation is automatically shrunk before being returned.
pub fn verify_parallel<M, F>(
    init: &M::State,
    ctx: &M::Ctx,
    rules: &RuleSet<M>,
    events: F,
    config: VerifyConfig,
) -> Result<VerifyReport<M>, Violation<M>>
where
    M: Machine,
    M::State: Hash + Send + Sync,
    M::Event: Send + Sync,
    M::Ctx: Sync,
    MachinePhase<M>: Send + Sync,
    F: Fn(&M::State) -> Vec<M::Event> + Sync,
{
    verify_parallel_from_seeds(core::slice::from_ref(init), ctx, rules, events, config)
}

/// Multi-threaded verification of a [`Machine`] starting from one or more initial `seeds`.
///
/// Any violation is shrunk against its originating seed before being returned.
pub fn verify_parallel_from_seeds<M, F>(
    seeds: &[M::State],
    ctx: &M::Ctx,
    rules: &RuleSet<M>,
    events: F,
    config: VerifyConfig,
) -> Result<VerifyReport<M>, Violation<M>>
where
    M: Machine,
    M::State: Hash + Send + Sync,
    M::Event: Send + Sync,
    M::Ctx: Sync,
    MachinePhase<M>: Send + Sync,
    F: Fn(&M::State) -> Vec<M::Event> + Sync,
{
    dispatch_verify_mode(
        seeds.is_empty(),
        rules,
        config,
        |bfs_cfg| verify_bfs_parallel_seeds(seeds, ctx, rules, &events, bfs_cfg),
        |fuzz_opts| verify_fuzz_parallel_seeds(seeds, ctx, rules, &events, fuzz_opts),
        |seed_idx, violation| {
            finalize_violation(rules, &seeds[seed_idx], seed_idx, ctx, &events, violation)
        },
    )
}
