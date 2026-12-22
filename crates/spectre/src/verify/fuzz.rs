use std::collections::{HashSet, VecDeque};

use crate::Machine;

use super::SeededRunResult;
use super::report::{VerifyReport, Violation};
use super::rules::RuleSet;

const MAX_CORPUS_SIZE: usize = 1024;

/// Configuration for deterministic seeded coverage-guided fuzzing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuzzConfig {
    /// Deterministic PRNG seed.
    pub seed: u64,
    /// Number of fuzzing runs to execute.
    pub iterations: usize,
    /// Maximum number of steps per run.
    pub max_steps: usize,
}

impl Default for FuzzConfig {
    fn default() -> Self {
        Self {
            seed: 0x5EED_CAFE_BABE_1234,
            iterations: 1_000,
            max_steps: 32,
        }
    }
}

/// Deterministic SplitMix64 PRNG.
struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_index(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }
}

/// Run deterministic, seeded, coverage-guided fuzzing against `rules`.
///
/// Tracks `(phase, next_phase)` edge coverage and prioritizes states that
/// discover novel phases or phase transitions.
pub fn verify_fuzz<M, F>(
    rules: &RuleSet<M>,
    init: M::State,
    events: F,
    ctx: &M::Ctx,
    config: FuzzConfig,
) -> Result<VerifyReport, Violation<M>>
where
    M: Machine,
    F: Fn(&M::State) -> Vec<M::Event>,
{
    verify_fuzz_seeds(core::slice::from_ref(&init), ctx, rules, events, config)
        .map(|(report, _)| report)
        .map_err(|(_, violation)| violation)
}

/// Multi-seed deterministic coverage-guided fuzzing helper returning reached phases
/// on success, or `(seed_index, violation)` on failure.
pub(crate) fn verify_fuzz_seeds<M, F>(
    seeds: &[M::State],
    ctx: &M::Ctx,
    rules: &RuleSet<M>,
    events: F,
    config: FuzzConfig,
) -> SeededRunResult<M>
where
    M: Machine,
    F: Fn(&M::State) -> Vec<M::Event>,
{
    if seeds.is_empty() {
        return Ok((
            VerifyReport {
                states_explored: 0,
                transitions_checked: 0,
                phases_covered: 0,
                exhaustive: false,
            },
            HashSet::new(),
        ));
    }

    for (seed_idx, seed) in seeds.iter().enumerate() {
        if let Err(violation) = rules.check_invariants(seed) {
            return Err((seed_idx, violation));
        }
    }

    let mut rng = SplitMix64::new(config.seed);
    let mut phases: HashSet<M::Phase> = HashSet::new();
    let mut edges: HashSet<(M::Phase, M::Phase)> = HashSet::new();
    let mut corpus: Vec<(usize, M::State, Vec<M::Event>)> = Vec::with_capacity(seeds.len());
    for (seed_idx, seed) in seeds.iter().enumerate() {
        phases.insert(M::phase(seed));
        corpus.push((seed_idx, seed.clone(), Vec::new()));
    }
    let mut priority: VecDeque<usize> = VecDeque::new();

    let mut states_explored = seeds.len();
    let mut transitions_checked = 0usize;

    for _ in 0..config.iterations {
        let (seed_idx, mut state, mut trace) = if let Some(idx) = priority.pop_front() {
            corpus[idx].clone()
        } else if rng.gen_index(5) == 0 {
            let s_idx = rng.gen_index(seeds.len());
            (s_idx, seeds[s_idx].clone(), Vec::new())
        } else {
            let idx = rng.gen_index(corpus.len());
            corpus[idx].clone()
        };

        for _ in 0..config.max_steps {
            let candidates = events(&state);
            if candidates.is_empty() {
                break;
            }

            let event = candidates[rng.gen_index(candidates.len())].clone();
            let prev_phase = M::phase(&state);

            let (next, _effects) = match rules.check_step(&state, &event, ctx) {
                Ok(res) => res,
                Err(mut violation) => {
                    trace.push(event);
                    violation.trace = trace;
                    return Err((seed_idx, violation));
                }
            };

            transitions_checked += 1;
            states_explored += 1;

            let next_phase = M::phase(&next);
            let new_phase = phases.insert(next_phase.clone());
            let new_edge = edges.insert((prev_phase, next_phase));

            trace.push(event);
            state = next;

            if (new_phase || new_edge) && !M::is_terminal(&state) && corpus.len() < MAX_CORPUS_SIZE
            {
                let idx = corpus.len();
                corpus.push((seed_idx, state.clone(), trace.clone()));
                for _ in 0..4 {
                    priority.push_back(idx);
                }
            }

            if M::is_terminal(&state) && rng.gen_index(4) != 0 {
                break;
            }
        }
    }

    let report = VerifyReport {
        states_explored,
        transitions_checked,
        phases_covered: phases.len(),
        exhaustive: false,
    };
    Ok((report, phases))
}
