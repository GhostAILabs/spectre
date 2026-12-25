//! Low-level verification engine primitives and counterexample trace shrinking.
//!
//! [`super::Proof`] is the one canonical verification API.
//! This module publicly exposes only the trace shrinkers (`shrink_trace`,
//! `shrink_trace_with_events`); the multi-seed engine entry points are
//! `#[doc(hidden)]` plumbing for the language bindings, exempt from semver.

pub(crate) mod bfs;
pub(crate) mod fuzz;
pub(crate) mod fxhash;
pub(crate) mod parallel;
pub(crate) mod shrink;

use core::hash::Hash;

use crate::{HasPhase, Machine, MachinePhase};

use super::report::build_trace_steps;
use super::{
    DEFAULT_AUTO_MAX_STATES, DEFAULT_FUZZ_ITERATIONS, DEFAULT_FUZZ_MAX_STEPS, DEFAULT_FUZZ_SEED,
    LintWarning, Mode, RuleSet, SeededRunResult, VerifyConfig, VerifyReport, VerifyResult,
    Violation, ViolationKind,
};
use bfs::{BfsConfig, verify_bfs_seeds, verify_bfs_seeds_with_key};
use fuzz::{FuzzOptions, verify_fuzz_seeds};
use fxhash::FxHashSet;
use parallel::{verify_bfs_parallel_seeds, verify_fuzz_parallel_seeds};

pub use shrink::{shrink_trace, shrink_trace_with_events};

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
    seeds: &[M::State],
    rules: &RuleSet<M>,
    config: VerifyConfig,
    run_bfs: impl FnOnce(BfsConfig) -> SeededRunResult<M>,
    run_fuzz: impl FnOnce(FuzzOptions, FxHashSet<MachinePhase<M>>) -> SeededRunResult<M>,
    shrink: impl Fn(usize, Box<Violation<M>>) -> Box<Violation<M>>,
) -> VerifyResult<M> {
    if let Mode::Fuzz {
        iterations,
        max_steps,
        ..
    } = config.mode
    {
        // `Mode::Fuzz { .. }` literals bypass the `VerifyConfig::fuzz` constructor checks.
        assert!(iterations > 0, "Mode::Fuzz requires iterations > 0");
        assert!(max_steps > 0, "Mode::Fuzz requires max_steps > 0");
    }
    if seeds.is_empty() {
        // Nothing was explored: never claim an exhaustive proof (`assert_ok` rejects 0 states).
        let mut report = VerifyReport {
            assumptions: rules.assumption_names(),
            fuzz_only: matches!(config.mode, Mode::Fuzz { .. }),
            ..VerifyReport::default()
        };
        // Still lint: no rule was triggered and reachability was not checked.
        rules.run_lints(&mut report, &Default::default());
        return Ok(report);
    }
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
            match run_fuzz(fuzz_opts, FxHashSet::default()) {
                Ok((report, _phases, diag)) => (report, diag),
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
            let (bfs_report, bfs_phases, mut bfs_diag) = match run_bfs(bfs_cfg) {
                Ok(res) => res,
                Err((seed_idx, violation)) => return Err(shrink(seed_idx, violation)),
            };

            if bfs_report.exhaustive {
                (bfs_report, bfs_diag)
            } else {
                let fuzz_opts = FuzzOptions {
                    iterations: fuzz_iterations,
                    max_steps: fuzz_max_steps,
                    rng_seed: fuzz_seed,
                };
                let (fuzz_report, fuzz_phases, fuzz_diag) = match run_fuzz(fuzz_opts, bfs_phases) {
                    Ok(res) => res,
                    Err((seed_idx, mut violation)) => {
                        violation.states_explored = bfs_report.states_explored;
                        violation.transitions_explored += bfs_report.transitions_explored;
                        return Err(shrink(seed_idx, violation));
                    }
                };

                bfs_diag.merge(fuzz_diag);
                let reached_phases: Vec<MachinePhase<M>> = fuzz_phases.into_iter().collect();
                let mut maxima = bfs_report.maxima;
                for (name, val) in fuzz_report.maxima {
                    maxima
                        .entry(name)
                        .and_modify(|v| *v = (*v).max(val))
                        .or_insert(val);
                }
                let mut counters = bfs_report.counters;
                for (name, val) in fuzz_report.counters {
                    let total = counters.entry(name).or_insert(0);
                    *total = total.saturating_add(val);
                }
                let combined = VerifyReport {
                    // Unique BFS states only: fuzz walks revisit states, so their step
                    // count is reported via `transitions_explored` instead.
                    states_explored: bfs_report.states_explored,
                    transitions_explored: bfs_report.transitions_explored
                        + fuzz_report.transitions_explored,
                    phases_reached: reached_phases.len(),
                    exhaustive: false,
                    used_state_key: bfs_report.used_state_key,
                    reached_phases,
                    dead_end_states: bfs_report.dead_end_states,
                    max_branching: bfs_report.max_branching.max(fuzz_report.max_branching),
                    counters,
                    maxima,
                    assumptions: rules.assumption_names(),
                    lints: bfs_report.lints,
                    violation: None,
                    fuzz_only: false,
                };
                (combined, bfs_diag)
            }
        }
    };

    report.assumptions = rules.assumption_names();
    if report.violation.is_none() {
        if report.transitions_explored == 0 && !seeds.iter().all(HasPhase::is_terminal) {
            report.lints.push(LintWarning {
                rule: "empty_exploration".to_owned(),
                message: "0 transitions explored — check that your events generator returns events for the initial state"
                    .to_owned(),
            });
        }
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
    violation: Box<Violation<M>>,
) -> Box<Violation<M>>
where
    M: Machine,
    F: Fn(&M::State) -> Vec<M::Event>,
{
    let orig_len = violation.trace.len();
    let fuzz_repro = violation.fuzz_repro;
    let states_explored = violation.states_explored;
    let transitions_explored = violation.transitions_explored;
    let phases_reached = violation.phases_reached;
    let reached_phases = violation.reached_phases.clone();
    let mut shrunk = if violation.kind == ViolationKind::Reachability {
        violation
    } else {
        shrink_trace_with_events(rules, seed, &violation.trace, ctx, events)
            .map(Box::new)
            .unwrap_or(violation)
    };
    shrunk.seed_index = seed_idx;
    shrunk.fuzz_repro = fuzz_repro;
    shrunk.states_explored = states_explored;
    shrunk.transitions_explored = transitions_explored;
    shrunk.phases_reached = phases_reached;
    shrunk.reached_phases = reached_phases;
    shrunk.assumptions = rules.assumption_names();
    if shrunk.trace.len() < orig_len {
        shrunk.shrunk_from = Some(orig_len);
    }
    shrunk.steps = build_trace_steps::<M>(seed, ctx, &shrunk.trace, shrunk.kind);
    shrunk
}

/// Verify a [`Machine`] starting from one or more initial `seeds`.
///
/// Behavior is governed by `config.mode`:
/// - [`Mode::Auto`]: runs bounded BFS up to `10_000` states (and `config.max_depth` if set),
///   falling back to deterministic random-walk fuzzing if BFS does not saturate.
/// - [`Mode::Exhaustive`]: runs BFS only up to `max_states` (no fuzzing).
/// - [`Mode::Fuzz`]: runs deterministic random-walk fuzzing only (skips BFS).
///
/// Any violation is shrunk against its originating seed before being returned.
#[doc(hidden)]
pub fn verify<M, F>(
    seeds: &[M::State],
    ctx: &M::Ctx,
    rules: &RuleSet<M>,
    events: F,
    config: VerifyConfig,
) -> VerifyResult<M>
where
    M: Machine,
    M::State: Hash,
    F: Fn(&M::State) -> Vec<M::Event>,
{
    dispatch_verify_mode(
        seeds,
        rules,
        config,
        |bfs_cfg| verify_bfs_seeds(seeds, ctx, rules, &events, bfs_cfg),
        |fuzz_opts, init_phases| {
            verify_fuzz_seeds(seeds, ctx, rules, &events, fuzz_opts, init_phases)
        },
        |seed_idx, violation| {
            finalize_violation(rules, &seeds[seed_idx], seed_idx, ctx, &events, violation)
        },
    )
}

/// Verify a [`Machine`] starting from one or more initial `seeds`, deduplicating
/// visited BFS states by `state_key(&state)` instead of hashing the full `M::State`.
///
/// Transitions, [`RuleSet`] checks (invariants, phase-scoped rules, reachability), and
/// counterexample shrinking still operate on the full `M::State`. Only abstract
/// fields that do not affect verified transitions or rules.
#[doc(hidden)]
pub fn verify_with_key<M, F, K, KF>(
    seeds: &[M::State],
    ctx: &M::Ctx,
    rules: &RuleSet<M>,
    events: F,
    config: VerifyConfig,
    state_key: KF,
) -> VerifyResult<M>
where
    M: Machine,
    M::Event: PartialEq,
    M::Effect: PartialEq,
    F: Fn(&M::State) -> Vec<M::Event>,
    K: Eq + Hash,
    KF: Fn(&M::State) -> K,
{
    dispatch_verify_mode(
        seeds,
        rules,
        config,
        |bfs_cfg| verify_bfs_seeds_with_key(seeds, ctx, rules, &events, bfs_cfg, &state_key),
        |fuzz_opts, init_phases| {
            verify_fuzz_seeds(seeds, ctx, rules, &events, fuzz_opts, init_phases)
        },
        |seed_idx, violation| {
            finalize_violation(rules, &seeds[seed_idx], seed_idx, ctx, &events, violation)
        },
    )
}

/// Multi-threaded verification of a [`Machine`] starting from one or more initial `seeds`.
///
/// Uses sharded, level-synchronous parallel frontier expansion for BFS (`Mode::Exhaustive` /
/// `Mode::Auto`) and partitioned multi-worker exploration for fuzzing (`Mode::Fuzz` /
/// `Mode::Auto` fallback). Any violation is shrunk against its originating seed before
/// being returned.
#[doc(hidden)]
pub fn verify_parallel<M, F>(
    seeds: &[M::State],
    ctx: &M::Ctx,
    rules: &RuleSet<M>,
    events: F,
    config: VerifyConfig,
) -> VerifyResult<M>
where
    M: Machine,
    M::State: Hash + Send + Sync,
    M::Event: Send + Sync,
    M::Ctx: Sync,
    MachinePhase<M>: Send + Sync,
    F: Fn(&M::State) -> Vec<M::Event> + Sync,
{
    dispatch_verify_mode(
        seeds,
        rules,
        config,
        |bfs_cfg| verify_bfs_parallel_seeds(seeds, ctx, rules, &events, bfs_cfg),
        |fuzz_opts, init_phases| {
            verify_fuzz_parallel_seeds(seeds, ctx, rules, &events, fuzz_opts, init_phases)
        },
        |seed_idx, violation| {
            finalize_violation(rules, &seeds[seed_idx], seed_idx, ctx, &events, violation)
        },
    )
}
