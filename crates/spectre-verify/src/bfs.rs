use core::hash::Hash;
use std::collections::{HashSet, VecDeque};

use spectre_core::Machine;

use crate::report::{VerifyReport, Violation};
use crate::rules::RuleSet;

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
    rules.check_invariants(&init)?;

    if config.max_states == 0 {
        return Ok(VerifyReport {
            states_explored: 0,
            transitions_checked: 0,
            phases_covered: 0,
            exhaustive: false,
        });
    }

    let mut visited: HashSet<M::State> = HashSet::new();
    let mut phases: HashSet<M::Phase> = HashSet::new();
    let mut queue: VecDeque<(M::State, Vec<M::Event>)> = VecDeque::new();

    visited.insert(init.clone());
    phases.insert(M::phase(&init));
    queue.push_back((init, Vec::new()));

    let mut states_explored = 0usize;
    let mut transitions_checked = 0usize;
    let mut exhaustive = true;

    while let Some((state, trace)) = queue.pop_front() {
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
                    return Err(violation);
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
                    queue.push_back((next, next_trace));
                }
            }
        }
    }

    Ok(VerifyReport {
        states_explored,
        transitions_checked,
        phases_covered: phases.len(),
        exhaustive,
    })
}
