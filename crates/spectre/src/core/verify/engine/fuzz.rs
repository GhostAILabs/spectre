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

/// Mutable per-worker fuzzing accumulators threaded through [`run_fuzz_iteration`].
pub(crate) struct FuzzAcc<M: Machine> {
    pub(crate) phases: FxHashSet<MachinePhase<M>>,
    pub(crate) trace: Vec<M::Event>,
    pub(crate) dead_events: FxHashMap<String, bool>,
    pub(crate) phase_hits: Vec<bool>,
    pub(crate) counters: Vec<u64>,
    pub(crate) maxima: Vec<u64>,
}

impl<M: Machine> FuzzAcc<M> {
    pub(crate) fn new(rules: &RuleSet<M>, phases: FxHashSet<MachinePhase<M>>) -> Self {
        Self {
            phases,
            trace: Vec::new(),
            dead_events: FxHashMap::default(),
            phase_hits: rules.init_phase_hits(),
            counters: vec![0u64; rules.transition_counters.len()],
            maxima: vec![0u64; rules.state_maxima.len()],
        }
    }
}

/// Execute a single deterministic fuzzing iteration `iter_idx`.
///
/// Returns `Ok((states_explored, transitions_explored, max_branching))` or
/// `Err((seed_idx, violation))`.
#[inline]
pub(crate) fn run_fuzz_iteration<M, F>(
    seeds: &[M::State],
    ctx: &M::Ctx,
    rules: &RuleSet<M>,
    events: &F,
    config: FuzzOptions,
    iter_idx: usize,
    acc: &mut FuzzAcc<M>,
) -> FuzzIterationResult<M>
where
    M: Machine,
    F: Fn(&M::State) -> Vec<M::Event>,
{
    let FuzzAcc {
        phases,
        trace,
        dead_events: local_dead_events,
        phase_hits: local_phase_hits,
        counters: local_counters,
        maxima: local_maxima,
    } = acc;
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
    phases: FxHashSet<MachinePhase<M>>,
) -> SeededRunResult<M>
where
    M: Machine,
    F: Fn(&M::State) -> Vec<M::Event>,
{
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

    let mut acc = FuzzAcc::new(rules, phases);
    let track_maxima = rules.has_state_maxima();
    let track_vacuity = rules.tracks_vacuity();
    for seed in seeds {
        acc.phases.insert(HasPhase::phase(seed));
        if track_maxima {
            rules.record_state_maxima(&mut acc.maxima, seed);
        }
        if track_vacuity {
            rules.record_state_vacuity(&mut acc.phase_hits, seed);
        }
    }

    let mut local_states = 0usize;
    let mut transitions_explored = 0usize;
    let mut max_branching = 0usize;

    for iter_idx in 0..config.iterations {
        let (st, tr, mb) =
            match run_fuzz_iteration(seeds, ctx, rules, &events, config, iter_idx, &mut acc) {
                Ok(stats) => stats,
                Err((seed_idx, mut violation)) => {
                    violation.states_explored += seeds.len() + local_states;
                    violation.transitions_explored += transitions_explored;
                    violation.reached_phases = acc.phases.into_iter().collect();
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

    let reached_phases: Vec<MachinePhase<M>> = acc.phases.iter().cloned().collect();
    let report = VerifyReport {
        states_explored: seeds.len() + local_states,
        transitions_explored,
        phases_reached: reached_phases.len(),
        exhaustive: false,
        used_state_key: false,
        reached_phases,
        dead_end_states: 0,
        max_branching,
        counters: rules.build_counters_map(&acc.counters),
        maxima: rules.build_maxima_map(&acc.maxima),
        assumptions: rules.assumption_names(),
        lints: Vec::new(),
        violation: None,
        fuzz_only: true,
        scope: Default::default(),
    };
    let diag = RunDiagnostics {
        phase_rule_hits: acc.phase_hits,
        dead_events: acc.dead_events,
    };
    Ok((report, acc.phases, diag))
}

#[cfg(test)]
mod tests {
    use super::{SplitMix64, iteration_seed};

    #[test]
    fn splitmix64_and_iteration_seed_match_reference() {
        let mut rng = SplitMix64::new(0);
        let first = rng.next_u64();
        let second = rng.next_u64();
        assert_eq!(first, 0xe220_a839_7b1d_cdaf);
        assert_eq!(second, 0x6e78_9e6a_a1b9_65f4);
        assert_eq!(iteration_seed(0, 1), first);
        assert_eq!(iteration_seed(0, 2), second);

        let mut rng_idx = SplitMix64::new(42);
        let mut seen = [false; 7];
        for _ in 0..64 {
            let idx = rng_idx.gen_index(7);
            assert!(idx < 7);
            seen[idx] = true;
        }
        assert!(seen.iter().all(|&v| v), "gen_index should cover 0..7");
    }
}
