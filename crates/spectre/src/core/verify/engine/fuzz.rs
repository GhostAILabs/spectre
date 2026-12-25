use crate::{HasPhase, Machine, MachinePhase};

use super::super::report::{FuzzRepro, VerifyReport, Violation};
use super::super::rules::{RuleSet, RunDiagnostics};
use super::super::{
    DEFAULT_FUZZ_ITERATIONS, DEFAULT_FUZZ_MAX_STEPS, DEFAULT_FUZZ_SEED, SeededRunResult,
};
use super::fxhash::{FxHashMap, FxHashSet};

const SPLITMIX_GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;

/// Configuration for deterministic fuzzing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FuzzOptions {
    /// Number of fuzzing iterations.
    pub(crate) iterations: usize,
    /// Maximum number of transition steps per fuzzing iteration.
    pub(crate) max_steps: usize,
    /// Deterministic PRNG seed for fuzzing.
    pub(crate) rng_seed: u64,
}

impl Default for FuzzOptions {
    fn default() -> Self {
        Self {
            iterations: DEFAULT_FUZZ_ITERATIONS,
            max_steps: DEFAULT_FUZZ_MAX_STEPS,
            rng_seed: DEFAULT_FUZZ_SEED,
        }
    }
}

/// Deterministic SplitMix64 PRNG.
pub(crate) struct SplitMix64(u64);

impl SplitMix64 {
    pub(crate) fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub(crate) fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(SPLITMIX_GAMMA);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub(crate) fn gen_index(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }
}

/// Derive a deterministic per-iteration SplitMix64 seed from `(base_seed, iteration)`.
///
/// Shared by single-threaded and parallel fuzzers so iteration `i` always executes
/// the exact same random event trajectory regardless of thread count.
#[inline]
pub(crate) fn iteration_seed(base_seed: u64, iteration: usize) -> u64 {
    let mut z = base_seed.wrapping_add((iteration as u64).wrapping_mul(SPLITMIX_GAMMA));
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

pub(crate) type FuzzIterationResult<M> = Result<(usize, usize, usize), (usize, Box<Violation<M>>)>;

/// Execute a single deterministic fuzzing iteration `iter_idx`.
///
/// Returns `Ok((states_explored, transitions_explored, max_branching))` or
/// `Err((seed_idx, violation))`.
#[inline]
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_fuzz_iteration<M, F>(
    seeds: &[M::State],
    ctx: &M::Ctx,
    rules: &RuleSet<M>,
    events: &F,
    config: FuzzOptions,
    iter_idx: usize,
    phases: &mut FxHashSet<MachinePhase<M>>,
    trace: &mut Vec<M::Event>,
    local_dead_events: &mut FxHashMap<String, bool>,
    local_phase_hits: &mut [bool],
    local_counters: &mut [u64],
    local_maxima: &mut [u64],
) -> FuzzIterationResult<M>
where
    M: Machine,
    F: Fn(&M::State) -> Vec<M::Event>,
{
    let mut rng = SplitMix64::new(iteration_seed(config.rng_seed, iter_idx));
    let seed_idx = iter_idx % seeds.len();
    let mut state = seeds[seed_idx].clone();
    trace.clear();

    let track_dead_events = rules.tracks_dead_events();
    let track_vacuity = !local_phase_hits.is_empty();
    let track_counters = !local_counters.is_empty();
    let track_maxima = !local_maxima.is_empty();
    let mut states_explored = 0usize;
    let mut transitions_explored = 0usize;
    let mut max_branching = 0usize;

    for _ in 0..config.max_steps {
        let mut candidates = events(&state);
        if rules.has_assumptions() {
            candidates.retain(|ev| rules.check_assumptions(&state, ev));
        }
        if candidates.len() > max_branching {
            max_branching = candidates.len();
        }
        if candidates.is_empty() {
            break;
        }

        let idx = M::select_fuzz_event(&state, ctx, &candidates, rng.next_u64());
        let event = candidates.swap_remove(idx.min(candidates.len() - 1));

        let (next, effects) = match rules.check_step(&state, &event, ctx) {
            Ok(Some(res)) => res,
            Ok(None) => {
                if track_dead_events {
                    rules.record_dead_event_local(local_dead_events, &event, false);
                }
                continue;
            }
            Err(mut violation) => {
                trace.push(event);
                violation.trace = core::mem::take(trace);
                violation.seed_index = seed_idx;
                violation.fuzz_repro = Some(FuzzRepro {
                    runs: config.iterations,
                    max_steps: config.max_steps,
                    seed: config.rng_seed,
                });
                violation.states_explored = states_explored;
                violation.transitions_explored = transitions_explored;
                violation.phases_reached = phases.len();
                return Err((seed_idx, violation));
            }
        };

        if track_vacuity {
            rules.record_transition_vacuity(local_phase_hits, &state, &next);
            rules.record_state_vacuity(local_phase_hits, &next);
        }
        if track_counters {
            rules.record_transition_counters(local_counters, &state, &event, &next, &effects);
        }
        if track_maxima {
            rules.record_state_maxima(local_maxima, &next);
        }
        if track_dead_events {
            rules.record_dead_event_local(
                local_dead_events,
                &event,
                next != state || !effects.is_empty(),
            );
        }

        transitions_explored += 1;
        states_explored += 1;
        phases.insert(HasPhase::phase(&next));
        trace.push(event);
        state = next;

        if HasPhase::is_terminal(&state) && rng.gen_index(4) != 0 {
            break;
        }
    }

    Ok((states_explored, transitions_explored, max_branching))
}

/// Multi-seed deterministic fuzzing helper returning reached phases
/// on success, or `(seed_index, violation)` on failure.
pub(crate) fn verify_fuzz_seeds<M, F>(
    seeds: &[M::State],
    ctx: &M::Ctx,
    rules: &RuleSet<M>,
    events: F,
    config: FuzzOptions,
    mut phases: FxHashSet<MachinePhase<M>>,
) -> SeededRunResult<M>
where
    M: Machine,
    F: Fn(&M::State) -> Vec<M::Event>,
{
    if seeds.is_empty() {
        return Ok((
            VerifyReport {
                fuzz_only: true,
                ..VerifyReport::default()
            },
            phases,
            RunDiagnostics::default(),
        ));
    }

    for (seed_idx, seed) in seeds.iter().enumerate() {
        if let Err(mut violation) = rules.check_invariants(seed) {
            violation.seed_index = seed_idx;
            violation.reached_phases = phases.into_iter().collect();
            violation.phases_reached = violation.reached_phases.len();
            violation.fuzz_repro = Some(FuzzRepro {
                runs: config.iterations,
                max_steps: config.max_steps,
                seed: config.rng_seed,
            });
            return Err((seed_idx, violation));
        }
    }

    let mut local_counters = vec![0u64; rules.transition_counters.len()];
    let mut local_maxima = vec![0u64; rules.state_maxima.len()];
    let mut local_phase_hits = rules.init_phase_hits();
    let track_maxima = rules.has_state_maxima();
    let track_vacuity = rules.tracks_vacuity();
    for seed in seeds {
        phases.insert(HasPhase::phase(seed));
        if track_maxima {
            rules.record_state_maxima(&mut local_maxima, seed);
        }
        if track_vacuity {
            rules.record_state_vacuity(&mut local_phase_hits, seed);
        }
    }

    let mut trace: Vec<M::Event> = Vec::with_capacity(config.max_steps);
    let mut local_states = 0usize;
    let mut transitions_explored = 0usize;
    let mut max_branching = 0usize;
    let mut local_dead_events: FxHashMap<String, bool> = FxHashMap::default();

    for iter_idx in 0..config.iterations {
        let (st, tr, mb) = match run_fuzz_iteration(
            seeds,
            ctx,
            rules,
            &events,
            config,
            iter_idx,
            &mut phases,
            &mut trace,
            &mut local_dead_events,
            &mut local_phase_hits,
            &mut local_counters,
            &mut local_maxima,
        ) {
            Ok(stats) => stats,
            Err((seed_idx, mut violation)) => {
                violation.states_explored += seeds.len() + local_states;
                violation.transitions_explored += transitions_explored;
                violation.reached_phases = phases.into_iter().collect();
                violation.phases_reached = violation.reached_phases.len();
                return Err((seed_idx, violation));
            }
        };
        local_states += st;
        transitions_explored += tr;
        if mb > max_branching {
            max_branching = mb;
        }
    }

    let reached_phases: Vec<MachinePhase<M>> = phases.iter().cloned().collect();
    let report = VerifyReport {
        states_explored: seeds.len() + local_states,
        transitions_explored,
        phases_reached: reached_phases.len(),
        exhaustive: false,
        used_state_key: false,
        reached_phases,
        dead_end_states: 0,
        max_branching,
        counters: rules.build_counters_map(&local_counters),
        maxima: rules.build_maxima_map(&local_maxima),
        assumptions: rules.assumption_names(),
        lints: Vec::new(),
        violation: None,
        fuzz_only: true,
    };
    let diag = RunDiagnostics {
        phase_rule_hits: local_phase_hits,
        dead_events: local_dead_events,
    };
    Ok((report, phases, diag))
}
