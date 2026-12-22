use crate::Machine;

use super::super::report::{VerifyReport, Violation};
use super::super::rules::{RuleSet, StepOutput};
use super::super::{
    DEFAULT_FUZZ_ITERATIONS, DEFAULT_FUZZ_MAX_STEPS, DEFAULT_FUZZ_SEED, SeededRunResult,
};
use super::fxhash::FxHashSet;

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

/// Execute a single deterministic fuzzing iteration `iter_idx`.
///
/// Returns `Ok((states_explored, transitions_checked))` or `Err((seed_idx, violation))`.
#[inline]
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_fuzz_iteration<M, F, S>(
    seeds: &[M::State],
    ctx: &M::Ctx,
    check_step: &S,
    events: &F,
    config: FuzzOptions,
    iter_idx: usize,
    phases: &mut FxHashSet<M::Phase>,
    trace: &mut Vec<M::Event>,
) -> Result<(usize, usize), (usize, Violation<M>)>
where
    M: Machine,
    F: Fn(&M::State) -> Vec<M::Event>,
    S: Fn(&M::State, &M::Event, &M::Ctx) -> Result<StepOutput<M>, Violation<M>>,
{
    let mut rng = SplitMix64::new(iteration_seed(config.rng_seed, iter_idx));
    let seed_idx = iter_idx % seeds.len();
    let mut state = seeds[seed_idx].clone();
    trace.clear();

    let mut states_explored = 0usize;
    let mut transitions_checked = 0usize;

    for _ in 0..config.max_steps {
        let mut candidates = events(&state);
        if candidates.is_empty() {
            break;
        }

        let event = candidates.swap_remove(rng.gen_index(candidates.len()));

        let (next, _effects) = match check_step(&state, &event, ctx) {
            Ok(res) => res,
            Err(mut violation) => {
                trace.push(event);
                violation.trace = core::mem::take(trace);
                violation.seed_index = seed_idx;
                violation.fuzz_repro = Some((config.iterations, config.max_steps, config.rng_seed));
                return Err((seed_idx, violation));
            }
        };

        transitions_checked += 1;
        states_explored += 1;
        phases.insert(M::phase(&next));
        trace.push(event);
        state = next;

        if M::is_terminal(&state) && rng.gen_index(4) != 0 {
            break;
        }
    }

    Ok((states_explored, transitions_checked))
}

/// Multi-seed deterministic fuzzing helper returning reached phases
/// on success, or `(seed_index, violation)` on failure.
pub(crate) fn verify_fuzz_seeds<M, F>(
    seeds: &[M::State],
    ctx: &M::Ctx,
    rules: &RuleSet<M>,
    events: F,
    config: FuzzOptions,
) -> SeededRunResult<M>
where
    M: Machine,
    F: Fn(&M::State) -> Vec<M::Event>,
{
    if seeds.is_empty() {
        return Ok((VerifyReport::default(), FxHashSet::default()));
    }

    for (seed_idx, seed) in seeds.iter().enumerate() {
        if let Err(mut violation) = rules.check_invariants(seed) {
            violation.seed_index = seed_idx;
            violation.fuzz_repro = Some((config.iterations, config.max_steps, config.rng_seed));
            return Err((seed_idx, violation));
        }
    }

    let mut phases: FxHashSet<M::Phase> = FxHashSet::default();
    for seed in seeds {
        phases.insert(M::phase(seed));
    }

    let mut trace: Vec<M::Event> = Vec::with_capacity(config.max_steps);
    let mut local_states = 0usize;
    let mut transitions_checked = 0usize;

    let check_step =
        |state: &M::State, event: &M::Event, c: &M::Ctx| rules.check_step(state, event, c);

    for iter_idx in 0..config.iterations {
        let (st, tr) = run_fuzz_iteration(
            seeds,
            ctx,
            &check_step,
            &events,
            config,
            iter_idx,
            &mut phases,
            &mut trace,
        )?;
        local_states += st;
        transitions_checked += tr;
    }

    let reached_phases: Vec<M::Phase> = phases.iter().cloned().collect();
    let report = VerifyReport {
        states_explored: seeds.len() + local_states,
        transitions_checked,
        phases_covered: reached_phases.len(),
        exhaustive: false,
        reached_phases,
        dead_end_states: 0,
        lints: Vec::new(),
        violation: None,
    };
    Ok((report, phases))
}
