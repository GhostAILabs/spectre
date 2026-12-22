use core::hash::Hash;
use std::collections::VecDeque;

use crate::Machine;

use super::super::SeededRunResult;
use super::super::report::VerifyReport;
use super::super::rules::RuleSet;
use super::fxhash::FxHashSet;

/// Configuration for bounded breadth-first search verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BfsConfig {
    /// Maximum number of unique states to visit.
    pub(crate) max_states: usize,
    /// Optional maximum trace depth to explore.
    pub(crate) max_depth: Option<usize>,
}

/// Compact parent-pointer node stored in the BFS arena so the happy path avoids
/// cloning `Vec<M::Event>` traces for every queued state.
pub(crate) struct BfsNode<E> {
    pub(crate) seed_idx: usize,
    pub(crate) depth: usize,
    pub(crate) parent: Option<(usize, E)>,
}

pub(crate) fn reconstruct_trace<E: Clone>(
    nodes: &[BfsNode<E>],
    mut idx: usize,
    last_event: E,
) -> Vec<E> {
    let mut trace = Vec::with_capacity(nodes[idx].depth + 1);
    trace.push(last_event);
    while let Some((parent_idx, ref event)) = nodes[idx].parent {
        trace.push(event.clone());
        idx = parent_idx;
    }
    trace.reverse();
    trace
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
                exhaustive: true,
                ..VerifyReport::default()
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

    if config.max_states == 0 {
        return Ok((VerifyReport::default(), FxHashSet::default()));
    }

    let initial_cap = config.max_states.min(4096);
    let mut visited: FxHashSet<M::State> =
        FxHashSet::with_capacity_and_hasher(initial_cap, Default::default());
    let mut phases: FxHashSet<M::Phase> = FxHashSet::default();
    let mut nodes: Vec<BfsNode<M::Event>> = Vec::with_capacity(initial_cap);
    let mut queue: VecDeque<(usize, M::State)> = VecDeque::with_capacity(initial_cap.min(1024));
    let mut exhaustive = true;

    for (seed_idx, seed) in seeds.iter().enumerate() {
        if visited.len() < config.max_states {
            if visited.insert(seed.clone()) {
                phases.insert(M::phase(seed));
                let node_idx = nodes.len();
                nodes.push(BfsNode {
                    seed_idx,
                    depth: 0,
                    parent: None,
                });
                queue.push_back((node_idx, seed.clone()));
            }
        } else if !visited.contains(seed) {
            exhaustive = false;
        }
    }

    let mut states_explored = 0usize;
    let mut transitions_checked = 0usize;
    let mut dead_end_states = 0usize;

    while let Some((node_idx, state)) = queue.pop_front() {
        states_explored += 1;
        let node_seed_idx = nodes[node_idx].seed_idx;
        let node_depth = nodes[node_idx].depth;

        if config.max_depth.is_some_and(|limit| node_depth >= limit) {
            if !events(&state).is_empty() {
                exhaustive = false;
            }
            continue;
        }

        let is_terminal = M::is_terminal(&state);
        let mut has_progress = false;

        for event in events(&state) {
            let (next, _effects) = match rules.check_step(&state, &event, ctx) {
                Ok(res) => res,
                Err(mut violation) => {
                    violation.trace = reconstruct_trace(&nodes, node_idx, event);
                    violation.seed_index = node_seed_idx;
                    return Err((node_seed_idx, violation));
                }
            };
            transitions_checked += 1;
            if next != state {
                has_progress = true;
            }

            if visited.len() < config.max_states {
                if visited.insert(next.clone()) {
                    phases.insert(M::phase(&next));
                    let next_idx = nodes.len();
                    nodes.push(BfsNode {
                        seed_idx: node_seed_idx,
                        depth: node_depth + 1,
                        parent: Some((node_idx, event)),
                    });
                    queue.push_back((next_idx, next));
                }
            } else if !visited.contains(&next) {
                phases.insert(M::phase(&next));
                exhaustive = false;
            }
        }

        if !is_terminal && !has_progress {
            dead_end_states += 1;
        }
    }

    let reached_phases: Vec<M::Phase> = phases.iter().cloned().collect();
    let report = VerifyReport {
        states_explored,
        transitions_checked,
        phases_covered: reached_phases.len(),
        exhaustive,
        reached_phases,
        dead_end_states,
        lints: Vec::new(),
        violation: None,
    };
    Ok((report, phases))
}
