use core::hash::Hash;
use std::collections::VecDeque;

use crate::{HasPhase, Machine, MachinePhase};

use super::super::SeededRunResult;
use super::super::report::{LintWarning, VerifyReport, Violation, ViolationKind};
use super::super::rules::{RuleSet, RunDiagnostics};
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
        if let Some((next, _effects)) = M::transition(&state, event, ctx) {
            state = next;
        }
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
    rule: &str,
    seed_idx: usize,
    trace: Vec<M::Event>,
    state: M::State,
) -> Box<Violation<M>> {
    let message = if rule == "can_always_reach_terminal" {
        "state cannot reach any terminal state (livelock or dead-end cycle)".to_owned()
    } else {
        format!("state cannot reach any `{rule}` target state (livelock or dead-end cycle)")
    };
    Box::new(Violation {
        kind: ViolationKind::Liveness,
        rule: rule.to_owned(),
        message,
        trace,
        state: Box::new(state),
        seed_index: seed_idx,
        steps: Vec::new(),
        shrunk_from: None,
        fuzz_repro: None,
    })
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
            RunDiagnostics::default(),
        ));
    }

    for (seed_idx, seed) in seeds.iter().enumerate() {
        if let Err(mut violation) = rules.check_invariants(seed) {
            violation.seed_index = seed_idx;
            return Err((seed_idx, violation));
        }
    }

    if config.max_states == 0 {
        return Ok((
            VerifyReport::default(),
            FxHashSet::default(),
            RunDiagnostics::default(),
        ));
    }

    let check_liveness = rules.has_liveness_targets();
    let initial_cap = config.max_states.min(4096);
    let mut visited: VisitedTable<M::State, usize> =
        VisitedTable::with_capacity(initial_cap, check_liveness);
    let mut phases: FxHashSet<MachinePhase<M>> = FxHashSet::default();
    let mut nodes: Vec<BfsNode<M::Event>> = Vec::with_capacity(initial_cap);
    let mut queue: VecDeque<(usize, M::State)> = VecDeque::with_capacity(initial_cap.min(1024));
    let mut rev_edges: Vec<Vec<usize>> = if check_liveness {
        Vec::with_capacity(initial_cap)
    } else {
        Vec::new()
    };
    let mut target_nodes: Vec<Vec<usize>> = vec![Vec::new(); rules.liveness_targets.len()];
    let mut exhaustive = true;

    for (seed_idx, seed) in seeds.iter().enumerate() {
        match &mut visited {
            VisitedTable::Set(set) => {
                if set.len() < config.max_states {
                    if set.insert(seed.clone()) {
                        phases.insert(HasPhase::phase(seed));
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
                        phases.insert(HasPhase::phase(seed));
                        nodes.push(BfsNode {
                            seed_idx,
                            depth: 0,
                            parent: None,
                        });
                        rev_edges.push(Vec::new());
                        for (t_idx, (_, pred)) in rules.liveness_targets.iter().enumerate() {
                            if pred(seed) {
                                target_nodes[t_idx].push(node_idx);
                            }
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
    let track_vacuity = rules.tracks_vacuity();
    let track_counters = rules.has_transition_counters();
    let track_maxima = rules.has_state_maxima();
    let mut local_dead_events: FxHashMap<String, bool> = FxHashMap::default();
    let mut local_phase_hits = rules.init_phase_hits();
    let mut local_counters = vec![0u64; rules.transition_counters.len()];
    let mut local_maxima = vec![0u64; rules.state_maxima.len()];

    while let Some((node_idx, state)) = queue.pop_front() {
        states_explored += 1;
        if track_maxima {
            rules.record_state_maxima(&mut local_maxima, &state);
        }
        if track_vacuity {
            rules.record_state_vacuity(&mut local_phase_hits, &state);
        }
        let node_seed_idx = nodes[node_idx].seed_idx;
        let node_depth = nodes[node_idx].depth;

        if config.max_depth.is_some_and(|limit| node_depth >= limit) {
            let state_events = events(&state);
            if state_events.len() > max_branching {
                max_branching = state_events.len();
            }
            if state_events.is_empty() {
                if !HasPhase::is_terminal(&state) {
                    dead_end_states += 1;
                }
            } else {
                exhaustive = false;
            }
            continue;
        }

        let is_terminal = HasPhase::is_terminal(&state);
        let mut has_progress = false;
        let state_events = events(&state);
        if state_events.len() > max_branching {
            max_branching = state_events.len();
        }

        for event in state_events {
            let (next, effects) = match rules.check_step(&state, &event, ctx) {
                Ok(Some(res)) => res,
                Ok(None) => {
                    if track_dead_events {
                        rules.record_dead_event_local(&mut local_dead_events, &event, false);
                    }
                    continue;
                }
                Err(mut violation) => {
                    violation.trace = reconstruct_trace(&nodes, node_idx, event);
                    violation.seed_index = node_seed_idx;
                    return Err((node_seed_idx, violation));
                }
            };
            transitions_checked += 1;
            if track_vacuity {
                rules.record_transition_vacuity(&mut local_phase_hits, &state, &next);
            }
            if track_counters {
                rules.record_transition_counters(
                    &mut local_counters,
                    &state,
                    &event,
                    &next,
                    &effects,
                );
            }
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
                            phases.insert(HasPhase::phase(&next));
                            let next_idx = nodes.len();
                            nodes.push(BfsNode {
                                seed_idx: node_seed_idx,
                                depth: node_depth + 1,
                                parent: Some((node_idx, event)),
                            });
                            queue.push_back((next_idx, next));
                        }
                    } else if !set.contains(&next) {
                        phases.insert(HasPhase::phase(&next));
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
                        phases.insert(HasPhase::phase(&next));
                        nodes.push(BfsNode {
                            seed_idx: node_seed_idx,
                            depth: node_depth + 1,
                            parent: Some((node_idx, event)),
                        });
                        rev_edges.push(vec![node_idx]);
                        for (t_idx, (_, pred)) in rules.liveness_targets.iter().enumerate() {
                            if pred(&next) {
                                target_nodes[t_idx].push(next_idx);
                            }
                        }
                        queue.push_back((next_idx, next));
                    } else {
                        phases.insert(HasPhase::phase(&next));
                        exhaustive = false;
                    }
                }
            }
        }

        if !is_terminal && !has_progress {
            dead_end_states += 1;
        }
    }

    if check_liveness && exhaustive {
        for (t_idx, (rule_name, _)) in rules.liveness_targets.iter().enumerate() {
            if let Some(bad_idx) =
                find_non_reaching_state(nodes.len(), &rev_edges, &target_nodes[t_idx])
            {
                let seed_idx = nodes[bad_idx].seed_idx;
                let trace = reconstruct_trace_to_node(&nodes, bad_idx);
                let bad_state = replay_state::<M>(&seeds[seed_idx], ctx, &trace);
                return Err((
                    seed_idx,
                    make_liveness_violation(rule_name, seed_idx, trace, bad_state),
                ));
            }
        }
    }

    let reached_phases: Vec<MachinePhase<M>> = phases.iter().cloned().collect();
    let report = VerifyReport {
        states_explored,
        transitions_checked,
        phases_covered: reached_phases.len(),
        exhaustive,
        used_state_key: false,
        reached_phases,
        dead_end_states,
        max_branching,
        counters: rules.build_counters_map(&local_counters),
        maxima: rules.build_maxima_map(&local_maxima),
        lints: Vec::new(),
        violation: None,
    };
    let diag = RunDiagnostics {
        phase_rule_hits: local_phase_hits,
        dead_events: local_dead_events,
    };
    Ok((report, phases, diag))
}

type StepCheckResult<M> =
    Result<Option<(<M as Machine>::State, Vec<<M as Machine>::Effect>)>, Box<Violation<M>>>;

enum CongruenceOutcome<M: Machine> {
    Congruent,
    Violation(M::Event, Box<Violation<M>>),
    Mismatch(String),
}

fn check_key_behavioral_congruence<M, F, K, KF>(
    rep: &M::State,
    other: &M::State,
    ctx: &M::Ctx,
    rules: &RuleSet<M>,
    events: &F,
    state_key: &KF,
) -> CongruenceOutcome<M>
where
    M: Machine,
    F: Fn(&M::State) -> Vec<M::Event>,
    K: Eq + Hash,
    KF: Fn(&M::State) -> K,
{
    let compare_pair = |idx: usize,
                        rep_res: StepCheckResult<M>,
                        other_res: StepCheckResult<M>|
     -> Option<String> {
        match (rep_res, other_res) {
            (Ok(None), Ok(None)) => None,
            (Ok(Some(_)), Ok(None)) | (Ok(None), Ok(Some(_))) => Some(format!(
                "state_key abstraction collided two distinct concrete states with the same key that disagree on 1-step behavior (event #{idx}: one state accepted the event while the other returned None); verification result may be unsound — refine state_key to distinguish these states"
            )),
            (Ok(Some((rep_next, rep_fx))), Ok(Some((other_next, other_fx)))) => {
                if state_key(&rep_next) != state_key(&other_next) {
                    return Some(format!(
                        "state_key abstraction collided two distinct concrete states with the same key that disagree on 1-step behavior (event #{idx}: transitions produced different next state_key values); verification result may be unsound — refine state_key to distinguish these states"
                    ));
                }
                if rep_fx.len() != other_fx.len() {
                    return Some(format!(
                        "state_key abstraction collided two distinct concrete states with the same key that disagree on 1-step behavior (event #{idx}: transitions emitted different effect counts, {} vs {}); verification result may be unsound — refine state_key to distinguish these states",
                        rep_fx.len(),
                        other_fx.len()
                    ));
                }
                None
            }
            (Err(_), Ok(_)) | (Ok(_), Err(_)) => Some(format!(
                "state_key abstraction collided two distinct concrete states with the same key that disagree on 1-step behavior (event #{idx}: one state triggered a rule violation while the other did not); verification result may be unsound — refine state_key to distinguish these states"
            )),
            (Err(_), Err(_)) => None,
        }
    };

    for (idx, ev) in events(other).into_iter().enumerate() {
        let other_res = rules.check_step(other, &ev, ctx);
        if let Err(violation) = other_res {
            return CongruenceOutcome::Violation(ev, violation);
        }
        let rep_res = rules.check_step(rep, &ev, ctx);
        if let Some(msg) = compare_pair(idx, rep_res, other_res) {
            return CongruenceOutcome::Mismatch(msg);
        }
    }

    for (idx, ev) in events(rep).into_iter().enumerate() {
        let rep_res = rules.check_step(rep, &ev, ctx);
        let other_res = rules.check_step(other, &ev, ctx);
        if let Some(msg) = compare_pair(idx, rep_res, other_res) {
            return CongruenceOutcome::Mismatch(msg);
        }
    }

    CongruenceOutcome::Congruent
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
                used_state_key: true,
                ..VerifyReport::default()
            },
            FxHashSet::default(),
            RunDiagnostics::default(),
        ));
    }

    for (seed_idx, seed) in seeds.iter().enumerate() {
        if let Err(mut violation) = rules.check_invariants(seed) {
            violation.seed_index = seed_idx;
            return Err((seed_idx, violation));
        }
    }

    if config.max_states == 0 {
        return Ok((
            VerifyReport {
                used_state_key: true,
                ..VerifyReport::default()
            },
            FxHashSet::default(),
            RunDiagnostics::default(),
        ));
    }

    let check_liveness = rules.has_liveness_targets();
    let track_dead_events = rules.tracks_dead_events();
    let track_vacuity = rules.tracks_vacuity();
    let track_counters = rules.has_transition_counters();
    let track_maxima = rules.has_state_maxima();
    let initial_cap = config.max_states.min(4096);
    let mut visited: FxHashMap<K, usize> =
        FxHashMap::with_capacity_and_hasher(initial_cap, Default::default());
    let mut node_reps: Vec<M::State> = Vec::with_capacity(initial_cap);
    let mut congruence_checked: Vec<bool> = Vec::with_capacity(initial_cap);
    let mut phases: FxHashSet<MachinePhase<M>> = FxHashSet::default();
    let mut nodes: Vec<BfsNode<M::Event>> = Vec::with_capacity(initial_cap);
    let mut queue: VecDeque<(usize, M::State)> = VecDeque::with_capacity(initial_cap.min(1024));
    let mut rev_edges: Vec<Vec<usize>> = if check_liveness {
        Vec::with_capacity(initial_cap)
    } else {
        Vec::new()
    };
    let mut target_nodes: Vec<Vec<usize>> = vec![Vec::new(); rules.liveness_targets.len()];
    let mut node_target_masks: Vec<Vec<bool>> = if check_liveness {
        Vec::with_capacity(initial_cap)
    } else {
        Vec::new()
    };
    let mut liveness_key_mismatches = vec![false; rules.liveness_targets.len()];
    let mut phase_key_mismatch = false;
    let mut terminal_key_mismatch = false;
    let mut behavioral_mismatch_msg: Option<String> = None;
    let mut local_maxima = vec![0u64; rules.state_maxima.len()];
    let mut exhaustive = true;

    for (seed_idx, seed) in seeds.iter().enumerate() {
        if track_maxima {
            rules.record_state_maxima(&mut local_maxima, seed);
        }
        let key = state_key(seed);
        let seed_phase = HasPhase::phase(seed);
        let seed_terminal = HasPhase::is_terminal(seed);
        if let Some(&dst_idx) = visited.get(&key) {
            let rep = &node_reps[dst_idx];
            if seed_phase != HasPhase::phase(rep) {
                phase_key_mismatch = true;
            }
            if seed_terminal != HasPhase::is_terminal(rep) {
                terminal_key_mismatch = true;
            }
            if check_liveness {
                for (t_idx, (_, pred)) in rules.liveness_targets.iter().enumerate() {
                    if !liveness_key_mismatches[t_idx]
                        && pred(seed) != node_target_masks[dst_idx][t_idx]
                    {
                        liveness_key_mismatches[t_idx] = true;
                    }
                }
            }
            if !congruence_checked[dst_idx] && seed != rep {
                congruence_checked[dst_idx] = true;
                match check_key_behavioral_congruence(rep, seed, ctx, rules, &events, &state_key) {
                    CongruenceOutcome::Congruent => {}
                    CongruenceOutcome::Violation(ev, mut violation) => {
                        violation.trace = vec![ev];
                        violation.seed_index = seed_idx;
                        return Err((seed_idx, violation));
                    }
                    CongruenceOutcome::Mismatch(msg) => {
                        if behavioral_mismatch_msg.is_none() {
                            behavioral_mismatch_msg = Some(msg);
                        }
                    }
                }
            }
        } else if visited.len() < config.max_states {
            let node_idx = nodes.len();
            visited.insert(key, node_idx);
            phases.insert(seed_phase);
            node_reps.push(seed.clone());
            congruence_checked.push(false);
            nodes.push(BfsNode {
                seed_idx,
                depth: 0,
                parent: None,
            });
            if check_liveness {
                rev_edges.push(Vec::new());
                let mut mask = Vec::with_capacity(rules.liveness_targets.len());
                for (t_idx, (_, pred)) in rules.liveness_targets.iter().enumerate() {
                    let is_target = pred(seed);
                    mask.push(is_target);
                    if is_target {
                        target_nodes[t_idx].push(node_idx);
                    }
                }
                node_target_masks.push(mask);
            }
            queue.push_back((node_idx, seed.clone()));
        } else {
            exhaustive = false;
        }
    }

    let mut states_explored = 0usize;
    let mut transitions_checked = 0usize;
    let mut dead_end_states = 0usize;
    let mut max_branching = 0usize;
    let mut local_dead_events: FxHashMap<String, bool> = FxHashMap::default();
    let mut local_phase_hits = rules.init_phase_hits();
    let mut local_counters = vec![0u64; rules.transition_counters.len()];

    while let Some((node_idx, state)) = queue.pop_front() {
        states_explored += 1;
        if track_maxima {
            rules.record_state_maxima(&mut local_maxima, &state);
        }
        if track_vacuity {
            rules.record_state_vacuity(&mut local_phase_hits, &state);
        }
        let node_seed_idx = nodes[node_idx].seed_idx;
        let node_depth = nodes[node_idx].depth;

        if config.max_depth.is_some_and(|limit| node_depth >= limit) {
            let state_events = events(&state);
            if state_events.len() > max_branching {
                max_branching = state_events.len();
            }
            if state_events.is_empty() {
                if !HasPhase::is_terminal(&state) {
                    dead_end_states += 1;
                }
            } else {
                exhaustive = false;
            }
            continue;
        }

        let is_terminal = HasPhase::is_terminal(&state);
        let mut has_progress = false;
        let state_events = events(&state);
        if state_events.len() > max_branching {
            max_branching = state_events.len();
        }

        for event in state_events {
            let (next, effects) = match rules.check_step(&state, &event, ctx) {
                Ok(Some(res)) => res,
                Ok(None) => {
                    if track_dead_events {
                        rules.record_dead_event_local(&mut local_dead_events, &event, false);
                    }
                    continue;
                }
                Err(mut violation) => {
                    violation.trace = reconstruct_trace(&nodes, node_idx, event);
                    violation.seed_index = node_seed_idx;
                    return Err((node_seed_idx, violation));
                }
            };
            transitions_checked += 1;
            if track_maxima {
                rules.record_state_maxima(&mut local_maxima, &next);
            }
            if track_vacuity {
                rules.record_transition_vacuity(&mut local_phase_hits, &state, &next);
            }
            if track_counters {
                rules.record_transition_counters(
                    &mut local_counters,
                    &state,
                    &event,
                    &next,
                    &effects,
                );
            }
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
            let next_phase = HasPhase::phase(&next);
            let next_terminal = HasPhase::is_terminal(&next);
            if let Some(&dst_idx) = visited.get(&next_key) {
                let rep = &node_reps[dst_idx];
                if next_phase != HasPhase::phase(rep) {
                    phase_key_mismatch = true;
                }
                if next_terminal != HasPhase::is_terminal(rep) {
                    terminal_key_mismatch = true;
                }
                if check_liveness {
                    for (t_idx, (_, pred)) in rules.liveness_targets.iter().enumerate() {
                        if !liveness_key_mismatches[t_idx]
                            && pred(&next) != node_target_masks[dst_idx][t_idx]
                        {
                            liveness_key_mismatches[t_idx] = true;
                        }
                    }
                    if dst_idx != node_idx {
                        rev_edges[dst_idx].push(node_idx);
                    }
                }
                if !congruence_checked[dst_idx] && next != *rep {
                    congruence_checked[dst_idx] = true;
                    match check_key_behavioral_congruence(
                        rep, &next, ctx, rules, &events, &state_key,
                    ) {
                        CongruenceOutcome::Congruent => {}
                        CongruenceOutcome::Violation(ev, mut violation) => {
                            let mut trace = reconstruct_trace(&nodes, node_idx, event);
                            trace.push(ev);
                            violation.trace = trace;
                            violation.seed_index = node_seed_idx;
                            return Err((node_seed_idx, violation));
                        }
                        CongruenceOutcome::Mismatch(msg) => {
                            if behavioral_mismatch_msg.is_none() {
                                behavioral_mismatch_msg = Some(msg);
                            }
                        }
                    }
                }
            } else if visited.len() < config.max_states {
                let next_idx = nodes.len();
                visited.insert(next_key, next_idx);
                phases.insert(next_phase);
                node_reps.push(next.clone());
                congruence_checked.push(false);
                nodes.push(BfsNode {
                    seed_idx: node_seed_idx,
                    depth: node_depth + 1,
                    parent: Some((node_idx, event)),
                });
                if check_liveness {
                    rev_edges.push(vec![node_idx]);
                    let mut mask = Vec::with_capacity(rules.liveness_targets.len());
                    for (t_idx, (_, pred)) in rules.liveness_targets.iter().enumerate() {
                        let is_target = pred(&next);
                        mask.push(is_target);
                        if is_target {
                            target_nodes[t_idx].push(next_idx);
                        }
                    }
                    node_target_masks.push(mask);
                }
                queue.push_back((next_idx, next));
            } else {
                phases.insert(next_phase);
                exhaustive = false;
            }
        }

        if !is_terminal && !has_progress {
            dead_end_states += 1;
        }
    }

    if check_liveness && exhaustive {
        for (t_idx, (rule_name, _)) in rules.liveness_targets.iter().enumerate() {
            if let Some(bad_idx) =
                find_non_reaching_state(nodes.len(), &rev_edges, &target_nodes[t_idx])
            {
                let seed_idx = nodes[bad_idx].seed_idx;
                let trace = reconstruct_trace_to_node(&nodes, bad_idx);
                let bad_state = replay_state::<M>(&seeds[seed_idx], ctx, &trace);
                return Err((
                    seed_idx,
                    make_liveness_violation(rule_name, seed_idx, trace, bad_state),
                ));
            }
        }
    }

    let mut lints = Vec::new();
    if phase_key_mismatch {
        lints.push(LintWarning {
            rule: "state_key_soundness".to_owned(),
            message: "state_key abstraction collided states with different phases; verification result may be unsound — include phase in state_key".to_owned(),
        });
    }
    if terminal_key_mismatch {
        lints.push(LintWarning {
            rule: "state_key_soundness".to_owned(),
            message: "state_key abstraction collided terminal and non-terminal states; verification result may be unsound — preserve terminal status in state_key".to_owned(),
        });
    }
    if let Some(msg) = behavioral_mismatch_msg {
        lints.push(LintWarning {
            rule: "state_key_soundness".to_owned(),
            message: msg,
        });
    }
    for (t_idx, (rule_name, _)) in rules.liveness_targets.iter().enumerate() {
        if liveness_key_mismatches[t_idx] {
            lints.push(LintWarning {
                rule: rule_name.clone().into_owned(),
                message: format!(
                    "state_key abstraction collided states that disagree on liveness target `{rule_name}`; liveness result may be unsound — refine state_key to preserve target predicate"
                ),
            });
        }
    }

    let reached_phases: Vec<MachinePhase<M>> = phases.iter().cloned().collect();
    let report = VerifyReport {
        states_explored,
        transitions_checked,
        phases_covered: reached_phases.len(),
        exhaustive,
        used_state_key: true,
        reached_phases,
        dead_end_states,
        max_branching,
        counters: rules.build_counters_map(&local_counters),
        maxima: rules.build_maxima_map(&local_maxima),
        lints,
        violation: None,
    };
    let diag = RunDiagnostics {
        phase_rule_hits: local_phase_hits,
        dead_events: local_dead_events,
    };
    Ok((report, phases, diag))
}
