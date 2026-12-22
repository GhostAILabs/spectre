use core::hash::Hash;
use std::collections::{HashSet, VecDeque};

use crate::Machine;

use super::SeededRunResult;
use super::report::{VerifyReport, Violation};
use super::rules::RuleSet;

/// Configuration for bounded breadth-first search verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BfsConfig {
    /// Maximum number of unique states to visit.
    pub max_states: usize,
    /// Optional maximum trace depth to explore.
    pub max_depth: Option<usize>,
}

impl Default for BfsConfig {
    fn default() -> Self {
        Self {
            max_states: 10_000,
            max_depth: None,
        }
    }
}

impl BfsConfig {
    /// Create a BFS configuration with the given state limit and no depth cap.
    #[must_use]
    pub fn new(max_states: usize) -> Self {
        Self {
            max_states,
            max_depth: None,
        }
    }

    /// Set an optional maximum search depth.
    #[must_use]
    pub fn with_max_depth(mut self, max_depth: usize) -> Self {
        self.max_depth = Some(max_depth);
        self
    }
}

/// Explore reachable states from `init` using bounded breadth-first search.
///
/// Guarantees that any returned [`Violation`] carries a shortest counterexample trace.
pub fn verify_bfs<M, F>(
    rules: &RuleSet<M>,
    init: M::State,
    events: F,
    ctx: &M::Ctx,
    config: BfsConfig,
) -> Result<VerifyReport, Violation<M>>
where
    M: Machine,
    M::State: Hash,
    F: Fn(&M::State) -> Vec<M::Event>,
{
    verify_bfs_seeds(core::slice::from_ref(&init), ctx, rules, events, config)
        .map(|(report, _)| report)
        .map_err(|(_, violation)| violation)
}

/// Multi-seed bounded BFS helper returning the set of reached phases on success,
/// or `(seed_index, violation)` on failure so callers can shrink against the exact seed.
pub(crate) fn verify_bfs_seeds<M, F>(
    seeds: &[M::State],
    ctx: &M::Ctx,
    rules: &RuleSet<M>,
    events: F,
    config: BfsConfig,
) -> SeededRunResult<M>
where
    M: Machine,
    M::State: Hash,
    F: Fn(&M::State) -> Vec<M::Event>,
{
    if seeds.is_empty() {
        return Ok((
            VerifyReport {
                states_explored: 0,
                transitions_checked: 0,
                phases_covered: 0,
                exhaustive: true,
            },
            HashSet::new(),
        ));
    }

    for (seed_idx, seed) in seeds.iter().enumerate() {
        if let Err(violation) = rules.check_invariants(seed) {
            return Err((seed_idx, violation));
        }
    }

    if config.max_states == 0 {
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

    let mut visited: HashSet<M::State> = HashSet::new();
    let mut phases: HashSet<M::Phase> = HashSet::new();
    let mut queue: VecDeque<(usize, M::State, Vec<M::Event>)> = VecDeque::new();
    let mut exhaustive = true;

    for (seed_idx, seed) in seeds.iter().enumerate() {
        if !visited.contains(seed) {
            if visited.len() >= config.max_states {
                exhaustive = false;
            } else {
                visited.insert(seed.clone());
                phases.insert(M::phase(seed));
                queue.push_back((seed_idx, seed.clone(), Vec::new()));
            }
        }
    }

    let mut states_explored = 0usize;
    let mut transitions_checked = 0usize;

    while let Some((seed_idx, state, trace)) = queue.pop_front() {
        states_explored += 1;

        if config.max_depth.is_some_and(|limit| trace.len() >= limit) {
            if !events(&state).is_empty() {
                exhaustive = false;
            }
            continue;
        }

        for event in events(&state) {
            let (next, _effects) = match rules.check_step(&state, &event, ctx) {
                Ok(res) => res,
                Err(mut violation) => {
                    let mut full_trace = trace.clone();
                    full_trace.push(event);
                    violation.trace = full_trace;
                    return Err((seed_idx, violation));
                }
            };
            transitions_checked += 1;
            phases.insert(M::phase(&next));

            if !visited.contains(&next) {
                if visited.len() >= config.max_states {
                    exhaustive = false;
                } else {
                    visited.insert(next.clone());
                    let mut next_trace = trace.clone();
                    next_trace.push(event);
                    queue.push_back((seed_idx, next, next_trace));
                }
            }
        }
    }

    let report = VerifyReport {
        states_explored,
        transitions_checked,
        phases_covered: phases.len(),
        exhaustive,
    };
    Ok((report, phases))
}
