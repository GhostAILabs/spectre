use core::hash::Hash;
use std::collections::VecDeque;

use crate::Machine;

use super::super::SeededRunResult;
use super::super::report::{VerifyReport, Violation, ViolationKind};
use super::super::rules::RuleSet;
use super::fxhash::{FxHashMap, FxHashSet};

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

pub(crate) fn reconstruct_trace_to_node<E: Clone>(nodes: &[BfsNode<E>], mut idx: usize) -> Vec<E> {
    let mut trace = Vec::with_capacity(nodes[idx].depth);
    while let Some((parent_idx, ref event)) = nodes[idx].parent {
        trace.push(event.clone());
        idx = parent_idx;
    }
    trace.reverse();
    trace
}

pub(crate) fn replay_state<M: Machine>(
    seed: &M::State,
    ctx: &M::Ctx,
    trace: &[M::Event],
) -> M::State {
    let mut state = seed.clone();
    for event in trace {
        let (next, _effects) = M::transition(&state, event, ctx);
        state = next;
    }
    state
}

pub(crate) fn compute_can_reach(
    num_nodes: usize,
    rev_edges: &[Vec<usize>],
    terminal_nodes: &[usize],
) -> Vec<bool> {
    let mut can_reach = vec![false; num_nodes];
    let mut queue = VecDeque::with_capacity(terminal_nodes.len());
    for &idx in terminal_nodes {
        if !can_reach[idx] {
            can_reach[idx] = true;
            queue.push_back(idx);
        }
    }
    while let Some(dst) = queue.pop_front() {
        for &src in &rev_edges[dst] {
            if !can_reach[src] {
                can_reach[src] = true;
                queue.push_back(src);
            }
        }
    }
    can_reach
}

pub(crate) fn find_non_reaching_state(
    num_nodes: usize,
    rev_edges: &[Vec<usize>],
    terminal_nodes: &[usize],
) -> Option<usize> {
    compute_can_reach(num_nodes, rev_edges, terminal_nodes)
        .into_iter()
        .position(|ok| !ok)
}

pub(crate) fn make_liveness_violation<M: Machine>(
    seed_idx: usize,
    trace: Vec<M::Event>,
    state: M::State,
) -> Violation<M> {
    Violation {
        kind: ViolationKind::Liveness,
        rule: "can_always_reach_terminal".to_owned(),
        message: "state cannot reach any terminal state (livelock or dead-end cycle)".to_owned(),
        trace,
        state: Box::new(state),
        seed_index: seed_idx,
        steps: Vec::new(),
        shrunk_from: None,
        fuzz_repro: None,
    }
}

/// Zero-overhead visited table: uses a plain `FxHashSet` unless liveness checking
/// requires mapping each visited state to its node identifier.
pub(crate) enum VisitedTable<S, Id> {
    Set(FxHashSet<S>),
    Map(FxHashMap<S, Id>),
}

impl<S, Id> VisitedTable<S, Id> {
    pub(crate) fn with_capacity(cap: usize, track_ids: bool) -> Self {
        if track_ids {
            Self::Map(FxHashMap::with_capacity_and_hasher(cap, Default::default()))
        } else {
            Self::Set(FxHashSet::with_capacity_and_hasher(cap, Default::default()))
        }
    }

    pub(crate) fn len(&self) -> usize {
        match self {
            Self::Set(set) => set.len(),
            Self::Map(map) => map.len(),
        }
    }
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

    let check_liveness = rules.check_can_always_reach_terminal;
    let initial_cap = config.max_states.min(4096);
    let mut visited: VisitedTable<M::State, usize> =
        VisitedTable::with_capacity(initial_cap, check_liveness);
    let mut phases: FxHashSet<M::Phase> = FxHashSet::default();
    let mut nodes: Vec<BfsNode<M::Event>> = Vec::with_capacity(initial_cap);
    let mut queue: VecDeque<(usize, M::State)> = VecDeque::with_capacity(initial_cap.min(1024));
    let mut rev_edges: Vec<Vec<usize>> = if check_liveness {
        Vec::with_capacity(initial_cap)
    } else {
        Vec::new()
    };
    let mut terminal_nodes: Vec<usize> = Vec::new();
    let mut exhaustive = true;

    for (seed_idx, seed) in seeds.iter().enumerate() {
        match &mut visited {
            VisitedTable::Set(set) => {
                if set.len() < config.max_states {
                    if set.insert(seed.clone()) {
                        phases.insert(M::phase(seed));
                        let node_idx = nodes.len();
                        nodes.push(BfsNode {
                            seed_idx,
                            depth: 0,
                            parent: None,
                        });
                        queue.push_back((node_idx, seed.clone()));
                    }
                } else if !set.contains(seed) {
                    exhaustive = false;
                }
            }
            VisitedTable::Map(map) => {
                if !map.contains_key(seed) {
                    if map.len() < config.max_states {
                        let node_idx = nodes.len();
                        map.insert(seed.clone(), node_idx);
                        phases.insert(M::phase(seed));
                        nodes.push(BfsNode {
                            seed_idx,
                            depth: 0,
                            parent: None,
                        });
                        rev_edges.push(Vec::new());
                        if M::is_terminal(seed) {
                            terminal_nodes.push(node_idx);
                        }
                        queue.push_back((node_idx, seed.clone()));
                    } else {
                        exhaustive = false;
                    }
                }
            }
        }
    }

    let mut states_explored = 0usize;
    let mut transitions_checked = 0usize;
    let mut dead_end_states = 0usize;
    let mut max_branching = 0usize;
    let track_dead_events = rules.tracks_dead_events();
    let mut local_dead_events: FxHashMap<String, bool> = FxHashMap::default();

    while let Some((node_idx, state)) = queue.pop_front() {
        states_explored += 1;
        let node_seed_idx = nodes[node_idx].seed_idx;
        let node_depth = nodes[node_idx].depth;

        if config.max_depth.is_some_and(|limit| node_depth >= limit) {
            let state_events = events(&state);
            if state_events.len() > max_branching {
                max_branching = state_events.len();
            }
            if !state_events.is_empty() {
                exhaustive = false;
            }
            continue;
        }

        let is_terminal = M::is_terminal(&state);
        let mut has_progress = false;
        let state_events = events(&state);
        if state_events.len() > max_branching {
            max_branching = state_events.len();
        }

        for event in state_events {
            let (next, effects) = match rules.check_step(&state, &event, ctx) {
                Ok(res) => res,
                Err(mut violation) => {
                    violation.trace = reconstruct_trace(&nodes, node_idx, event);
                    violation.seed_index = node_seed_idx;
                    return Err((node_seed_idx, violation));
                }
            };
            transitions_checked += 1;
            let state_changed = next != state;
            if state_changed {
                has_progress = true;
            }
            if track_dead_events {
                rules.record_dead_event_local(
                    &mut local_dead_events,
                    &event,
                    state_changed || !effects.is_empty(),
                );
            }

            match &mut visited {
                VisitedTable::Set(set) => {
                    if set.len() < config.max_states {
                        if set.insert(next.clone()) {
                            phases.insert(M::phase(&next));
                            let next_idx = nodes.len();
                            nodes.push(BfsNode {
                                seed_idx: node_seed_idx,
                                depth: node_depth + 1,
                                parent: Some((node_idx, event)),
                            });
                            queue.push_back((next_idx, next));
                        }
                    } else if !set.contains(&next) {
                        phases.insert(M::phase(&next));
                        exhaustive = false;
                    }
                }
                VisitedTable::Map(map) => {
                    if let Some(&dst_idx) = map.get(&next) {
                        if dst_idx != node_idx {
                            rev_edges[dst_idx].push(node_idx);
                        }
                    } else if map.len() < config.max_states {
                        let next_idx = nodes.len();
                        map.insert(next.clone(), next_idx);
                        phases.insert(M::phase(&next));
                        nodes.push(BfsNode {
                            seed_idx: node_seed_idx,
                            depth: node_depth + 1,
                            parent: Some((node_idx, event)),
                        });
                        rev_edges.push(vec![node_idx]);
                        if M::is_terminal(&next) {
                            terminal_nodes.push(next_idx);
                        }
                        queue.push_back((next_idx, next));
                    } else {
                        phases.insert(M::phase(&next));
                        exhaustive = false;
                    }
                }
            }
        }

        if !is_terminal && !has_progress {
            dead_end_states += 1;
        }
    }

    if check_liveness
        && exhaustive
        && let Some(bad_idx) = find_non_reaching_state(nodes.len(), &rev_edges, &terminal_nodes)
    {
        let seed_idx = nodes[bad_idx].seed_idx;
        let trace = reconstruct_trace_to_node(&nodes, bad_idx);
        let bad_state = replay_state::<M>(&seeds[seed_idx], ctx, &trace);
        return Err((
            seed_idx,
            make_liveness_violation(seed_idx, trace, bad_state),
        ));
    }

    if track_dead_events {
        rules.merge_dead_events(local_dead_events);
    }

    let reached_phases: Vec<M::Phase> = phases.iter().cloned().collect();
    let report = VerifyReport {
        states_explored,
        transitions_checked,
        phases_covered: reached_phases.len(),
        exhaustive,
        reached_phases,
        dead_end_states,
        max_branching,
        lints: Vec::new(),
        violation: None,
    };
    Ok((report, phases))
}

/// Multi-seed bounded BFS helper deduplicating visited states by `state_key(&state)`
/// instead of hashing the full `M::State`.
///
/// Transitions, rules, liveness checks, and counterexample trace reconstruction still
/// operate on the full `M::State`.
pub(crate) fn verify_bfs_seeds_with_key<M, F, K, KF>(
    seeds: &[M::State],
    ctx: &M::Ctx,
    rules: &RuleSet<M>,
    events: F,
    config: BfsConfig,
    state_key: KF,
) -> SeededRunResult<M>
where
    M: Machine,
    F: Fn(&M::State) -> Vec<M::Event>,
    K: Eq + Hash,
    KF: Fn(&M::State) -> K,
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

    let check_liveness = rules.check_can_always_reach_terminal;
    let initial_cap = config.max_states.min(4096);
    let mut visited: VisitedTable<K, usize> =
        VisitedTable::with_capacity(initial_cap, check_liveness);
    let mut phases: FxHashSet<M::Phase> = FxHashSet::default();
    let mut nodes: Vec<BfsNode<M::Event>> = Vec::with_capacity(initial_cap);
    let mut queue: VecDeque<(usize, M::State)> = VecDeque::with_capacity(initial_cap.min(1024));
    let mut rev_edges: Vec<Vec<usize>> = if check_liveness {
        Vec::with_capacity(initial_cap)
    } else {
        Vec::new()
    };
    let mut terminal_nodes: Vec<usize> = Vec::new();
    let mut exhaustive = true;

    for (seed_idx, seed) in seeds.iter().enumerate() {
        let key = state_key(seed);
        match &mut visited {
            VisitedTable::Set(set) => {
                if set.len() < config.max_states {
                    if set.insert(key) {
                        phases.insert(M::phase(seed));
                        let node_idx = nodes.len();
                        nodes.push(BfsNode {
                            seed_idx,
                            depth: 0,
                            parent: None,
                        });
                        queue.push_back((node_idx, seed.clone()));
                    }
                } else if !set.contains(&key) {
                    exhaustive = false;
                }
            }
            VisitedTable::Map(map) => {
                if !map.contains_key(&key) {
                    if map.len() < config.max_states {
                        let node_idx = nodes.len();
                        map.insert(key, node_idx);
                        phases.insert(M::phase(seed));
                        nodes.push(BfsNode {
                            seed_idx,
                            depth: 0,
                            parent: None,
                        });
                        rev_edges.push(Vec::new());
                        if M::is_terminal(seed) {
                            terminal_nodes.push(node_idx);
                        }
                        queue.push_back((node_idx, seed.clone()));
                    } else {
                        exhaustive = false;
                    }
                }
            }
        }
    }

    let mut states_explored = 0usize;
    let mut transitions_checked = 0usize;
    let mut dead_end_states = 0usize;
    let mut max_branching = 0usize;
    let track_dead_events = rules.tracks_dead_events();
    let mut local_dead_events: FxHashMap<String, bool> = FxHashMap::default();

    while let Some((node_idx, state)) = queue.pop_front() {
        states_explored += 1;
        let node_seed_idx = nodes[node_idx].seed_idx;
        let node_depth = nodes[node_idx].depth;

        if config.max_depth.is_some_and(|limit| node_depth >= limit) {
            let state_events = events(&state);
            if state_events.len() > max_branching {
                max_branching = state_events.len();
            }
            if !state_events.is_empty() {
                exhaustive = false;
            }
            continue;
        }

        let is_terminal = M::is_terminal(&state);
        let mut has_progress = false;
        let state_events = events(&state);
        if state_events.len() > max_branching {
            max_branching = state_events.len();
        }

        for event in state_events {
            let (next, effects) = match rules.check_step(&state, &event, ctx) {
                Ok(res) => res,
                Err(mut violation) => {
                    violation.trace = reconstruct_trace(&nodes, node_idx, event);
                    violation.seed_index = node_seed_idx;
                    return Err((node_seed_idx, violation));
                }
            };
            transitions_checked += 1;
            let state_changed = next != state;
            if state_changed {
                has_progress = true;
            }
            if track_dead_events {
                rules.record_dead_event_local(
                    &mut local_dead_events,
                    &event,
                    state_changed || !effects.is_empty(),
                );
            }

            let next_key = state_key(&next);
            match &mut visited {
                VisitedTable::Set(set) => {
                    if set.len() < config.max_states {
                        if set.insert(next_key) {
                            phases.insert(M::phase(&next));
                            let next_idx = nodes.len();
                            nodes.push(BfsNode {
                                seed_idx: node_seed_idx,
                                depth: node_depth + 1,
                                parent: Some((node_idx, event)),
                            });
                            queue.push_back((next_idx, next));
                        }
                    } else if !set.contains(&next_key) {
                        phases.insert(M::phase(&next));
                        exhaustive = false;
                    }
                }
                VisitedTable::Map(map) => {
                    if let Some(&dst_idx) = map.get(&next_key) {
                        if dst_idx != node_idx {
                            rev_edges[dst_idx].push(node_idx);
                        }
                    } else if map.len() < config.max_states {
                        let next_idx = nodes.len();
                        map.insert(next_key, next_idx);
                        phases.insert(M::phase(&next));
                        nodes.push(BfsNode {
                            seed_idx: node_seed_idx,
                            depth: node_depth + 1,
                            parent: Some((node_idx, event)),
                        });
                        rev_edges.push(vec![node_idx]);
                        if M::is_terminal(&next) {
                            terminal_nodes.push(next_idx);
                        }
                        queue.push_back((next_idx, next));
                    } else {
                        phases.insert(M::phase(&next));
                        exhaustive = false;
                    }
                }
            }
        }

        if !is_terminal && !has_progress {
            dead_end_states += 1;
        }
    }

    if check_liveness
        && exhaustive
        && let Some(bad_idx) = find_non_reaching_state(nodes.len(), &rev_edges, &terminal_nodes)
    {
        let seed_idx = nodes[bad_idx].seed_idx;
        let trace = reconstruct_trace_to_node(&nodes, bad_idx);
        let bad_state = replay_state::<M>(&seeds[seed_idx], ctx, &trace);
        return Err((
            seed_idx,
            make_liveness_violation(seed_idx, trace, bad_state),
        ));
    }

    if track_dead_events {
        rules.merge_dead_events(local_dead_events);
    }

    let reached_phases: Vec<M::Phase> = phases.iter().cloned().collect();
    let report = VerifyReport {
        states_explored,
        transitions_checked,
        phases_covered: reached_phases.len(),
        exhaustive,
        reached_phases,
        dead_end_states,
        max_branching,
        lints: Vec::new(),
        violation: None,
    };
    Ok((report, phases))
}
