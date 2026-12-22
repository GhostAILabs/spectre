use std::collections::VecDeque;

use crate::Machine;
use crate::fxhash::FxHashSet;

use super::SeededRunResult;
use super::report::VerifyReport;
use super::rules::RuleSet;

pub(crate) const MAX_CORPUS_SIZE: usize = 1024;

/// Configuration for deterministic coverage-guided fuzzing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FuzzOptions {
    /// Number of coverage-guided fuzzing iterations.
    pub(crate) iterations: usize,
    /// Maximum number of transition steps per fuzzing iteration.
    pub(crate) max_steps: usize,
    /// Deterministic PRNG seed for coverage-guided fuzzing.
    pub(crate) rng_seed: u64,
}

impl Default for FuzzOptions {
    fn default() -> Self {
        Self {
            iterations: super::DEFAULT_FUZZ_ITERATIONS,
            max_steps: super::DEFAULT_FUZZ_MAX_STEPS,
            rng_seed: super::DEFAULT_FUZZ_SEED,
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
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub(crate) fn gen_index(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }
}

/// Multi-seed deterministic coverage-guided fuzzing helper returning reached phases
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
        return Ok((
            VerifyReport {
                states_explored: 0,
                transitions_checked: 0,
                phases_covered: 0,
                exhaustive: false,
            },
            FxHashSet::default(),
        ));
    }

    for (seed_idx, seed) in seeds.iter().enumerate() {
        if let Err(mut violation) = rules.check_invariants(seed) {
            violation.seed_index = seed_idx;
            return Err((seed_idx, violation));
        }
    }

    let mut rng = SplitMix64::new(config.rng_seed);
    let mut phases: FxHashSet<M::Phase> = FxHashSet::default();
    let mut edges: FxHashSet<(M::Phase, M::Phase)> = FxHashSet::default();
    let mut corpus: Vec<(usize, M::State, Vec<M::Event>)> = Vec::with_capacity(seeds.len());
    for (seed_idx, seed) in seeds.iter().enumerate() {
        phases.insert(M::phase(seed));
        corpus.push((seed_idx, seed.clone(), Vec::new()));
    }
    let mut priority: VecDeque<usize> = VecDeque::new();
    let mut trace: Vec<M::Event> = Vec::with_capacity(config.max_steps);

    let mut states_explored = seeds.len();
    let mut transitions_checked = 0usize;

    for _ in 0..config.iterations {
        trace.clear();
        let (seed_idx, mut state) = if let Some(idx) = priority.pop_front() {
            let (s_idx, ref st, ref tr) = corpus[idx];
            trace.extend_from_slice(tr);
            (s_idx, st.clone())
        } else if rng.gen_index(5) == 0 {
            let s_idx = rng.gen_index(seeds.len());
            (s_idx, seeds[s_idx].clone())
        } else {
            let idx = rng.gen_index(corpus.len());
            let (s_idx, ref st, ref tr) = corpus[idx];
            trace.extend_from_slice(tr);
            (s_idx, st.clone())
        };

        let mut state_phase = M::phase(&state);

        for _ in 0..config.max_steps {
            let mut candidates = events(&state);
            if candidates.is_empty() {
                break;
            }

            let event = candidates.swap_remove(rng.gen_index(candidates.len()));

            let (next, _effects) = match rules.check_step(&state, &event, ctx) {
                Ok(res) => res,
                Err(mut violation) => {
                    trace.push(event);
                    violation.trace = trace;
                    violation.seed_index = seed_idx;
                    return Err((seed_idx, violation));
                }
            };

            transitions_checked += 1;
            states_explored += 1;

            let next_phase = M::phase(&next);
            let new_phase = phases.insert(next_phase.clone());
            let prev_phase = core::mem::replace(&mut state_phase, next_phase.clone());
            let new_edge = if corpus.len() < MAX_CORPUS_SIZE {
                edges.insert((prev_phase, next_phase))
            } else {
                false
            };

            trace.push(event);
            state = next;

            let terminal = M::is_terminal(&state);
            if (new_phase || new_edge) && !terminal && corpus.len() < MAX_CORPUS_SIZE {
                let idx = corpus.len();
                corpus.push((seed_idx, state.clone(), trace.clone()));
                for _ in 0..4 {
                    priority.push_back(idx);
                }
            }

            if terminal && rng.gen_index(4) != 0 {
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
