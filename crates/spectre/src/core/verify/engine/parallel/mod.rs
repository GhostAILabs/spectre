mod fuzz;
mod reachability;
mod worker;

use core::hash::{Hash, Hasher};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;

use crate::{HasPhase, Machine, MachinePhase};

use super::super::SeededRunResult;
use super::super::report::{FuzzRepro, VerifyReport, Violation, ViolationKind};
use super::super::rules::{RuleSet, RunDiagnostics};
use super::bfs::{
    BfsConfig, BfsNode, VisitedTable, find_non_reaching_state, make_reachability_violation,
    reconstruct_trace, reconstruct_trace_to_node, replay_state,
};
use super::fxhash::{FxHashMap, FxHashSet, FxHasher};

use reachability::{ShardedReachabilityGraph, check_sharded_reachability};
use worker::{BfsWorkerOutput, ParallelSharedState, WaveBarrier, run_parallel_worker};

pub(crate) use fuzz::verify_fuzz_parallel_seeds;

const PARALLEL_MIN_FRONTIER: usize = 128;

#[cfg(test)]
static PARALLEL_HANDOFF_COUNT: AtomicUsize = AtomicUsize::new(0);

fn worker_count() -> usize {
    thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .max(1)
}

#[inline]
fn shard_index<T: Hash>(value: &T, num_shards: usize) -> usize {
    let mut hasher = FxHasher::default();
    value.hash(&mut hasher);
    let h = hasher.finish();
    ((h ^ (h >> 32)) as usize) % num_shards
}

/// Parent link for a sharded BFS node, bridging either into the inline prefix arena
/// (for levels expanded before parallel handoff) or into another shard's node arena.
enum ShardedParent<E> {
    Prefix(usize),
    Shard(usize, usize, E),
}

/// Parent-pointer node stored per-shard so trace reconstruction across shards
/// requires zero synchronization during the BFS hot path.
struct ShardedNode<E> {
    seed_idx: usize,
    depth: usize,
    parent: ShardedParent<E>,
}

/// Canonical node identifier across the inline prefix arena and sharded worker arenas,
/// used only when reachability checking is enabled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NodeRef {
    Prefix(usize),
    Shard(usize, usize),
}

fn reconstruct_sharded_trace<E: Clone>(
    prefix_nodes: &[BfsNode<E>],
    all_nodes: &[Vec<ShardedNode<E>>],
    mut shard: usize,
    mut idx: usize,
    last_event: E,
) -> Vec<E> {
    let mut trace = Vec::with_capacity(all_nodes[shard][idx].depth + 1);
    trace.push(last_event);
    loop {
        match all_nodes[shard][idx].parent {
            ShardedParent::Shard(parent_shard, parent_idx, ref event) => {
                trace.push(event.clone());
                shard = parent_shard;
                idx = parent_idx;
            }
            ShardedParent::Prefix(mut prefix_idx) => {
                while let Some((parent_idx, ref event)) = prefix_nodes[prefix_idx].parent {
                    trace.push(event.clone());
                    prefix_idx = parent_idx;
                }
                break;
            }
        }
    }
    trace.reverse();
    trace
}

fn reconstruct_sharded_trace_to_node<E: Clone>(
    prefix_nodes: &[BfsNode<E>],
    all_nodes: &[Vec<ShardedNode<E>>],
    mut shard: usize,
    mut idx: usize,
) -> Vec<E> {
    let mut trace = Vec::with_capacity(all_nodes[shard][idx].depth);
    loop {
        match all_nodes[shard][idx].parent {
            ShardedParent::Shard(parent_shard, parent_idx, ref event) => {
                trace.push(event.clone());
                shard = parent_shard;
                idx = parent_idx;
            }
            ShardedParent::Prefix(mut prefix_idx) => {
                while let Some((parent_idx, ref event)) = prefix_nodes[prefix_idx].parent {
                    trace.push(event.clone());
                    prefix_idx = parent_idx;
                }
                break;
            }
        }
    }
    trace.reverse();
    trace
}

/// Worker-local violation payload sent across thread boundaries without requiring
/// `M::Effect: Send` (detailed `TraceStep` replay happens on the coordinator thread
/// after shrinking).
struct RawViolation<M: Machine> {
    kind: ViolationKind,
    rule: String,
    message: String,
    trace: Vec<M::Event>,
    state: Box<M::State>,
    seed_index: usize,
    fuzz_repro: Option<FuzzRepro>,
    states_explored: usize,
    transitions_explored: usize,
    phases_reached: usize,
}

impl<M: Machine> RawViolation<M> {
    fn from_violation(v: Violation<M>) -> Self {
        Self {
            kind: v.kind,
            rule: v.rule,
            message: v.message,
            trace: v.trace,
            state: v.state,
            seed_index: v.seed_index,
            fuzz_repro: v.fuzz_repro,
            states_explored: v.states_explored,
            transitions_explored: v.transitions_explored,
            phases_reached: v.phases_reached,
        }
    }

    fn into_violation(self) -> Box<Violation<M>> {
        Box::new(Violation {
            kind: self.kind,
            rule: self.rule,
            message: self.message,
            trace: self.trace,
            state: self.state,
            seed_index: self.seed_index,
            steps: Vec::new(),
            shrunk_from: None,
            fuzz_repro: self.fuzz_repro,
            states_explored: self.states_explored,
            transitions_explored: self.transitions_explored,
            phases_reached: self.phases_reached,
            reached_phases: Vec::new(),
            assumptions: Vec::new(),
        })
    }
}

struct TrackingFlags {
    check_reachability: bool,
    track_dead_events: bool,
    track_vacuity: bool,
    track_counters: bool,
    track_maxima: bool,
}

impl TrackingFlags {
    fn from_rules<M: Machine>(rules: &RuleSet<M>) -> Self {
        Self {
            check_reachability: rules.has_reachability_targets(),
            track_dead_events: rules.tracks_dead_events(),
            track_vacuity: rules.tracks_vacuity(),
            track_counters: rules.has_transition_counters(),
            track_maxima: rules.has_state_maxima(),
        }
    }
}

struct PrefixBfsContext<'a, M: Machine, F> {
    seeds: &'a [M::State],
    ctx: &'a M::Ctx,
    rules: &'a RuleSet<M>,
    events: &'a F,
    config: BfsConfig,
    flags: &'a TrackingFlags,
    max_threads: usize,
}

struct PrefixBfsState<M: Machine> {
    visited: VisitedTable<M::State, usize>,
    phases: FxHashSet<MachinePhase<M>>,
    nodes: Vec<BfsNode<M::Event>>,
    rev_edges: Vec<Vec<usize>>,
    targets: Vec<Vec<usize>>,
    frontier: Vec<(usize, M::State)>,
    exhaustive: bool,
    states_explored: usize,
    transitions_explored: usize,
    dead_end_states: usize,
    max_branching: usize,
    dead_events: FxHashMap<String, bool>,
    phase_hits: Vec<bool>,
    counters: Vec<u64>,
    maxima: Vec<u64>,
    current_depth: usize,
}

fn run_inline_prefix_bfs<M, F>(
    run: &PrefixBfsContext<'_, M, F>,
) -> Result<PrefixBfsState<M>, (usize, Box<Violation<M>>)>
where
    M: Machine,
    M::State: Hash,
    F: Fn(&M::State) -> Vec<M::Event>,
{
    let PrefixBfsContext {
        seeds,
        ctx,
        rules,
        events,
        config,
        flags,
        max_threads,
    } = *run;

    let initial_cap = config.max_states.min(4096);
    let mut visited: VisitedTable<M::State, usize> =
        VisitedTable::with_capacity(initial_cap, flags.check_reachability);
    let mut phases: FxHashSet<MachinePhase<M>> = FxHashSet::default();
    let mut nodes: Vec<BfsNode<M::Event>> = Vec::with_capacity(initial_cap.min(1024));
    let mut rev_edges: Vec<Vec<usize>> = if flags.check_reachability {
        Vec::with_capacity(initial_cap.min(1024))
    } else {
        Vec::new()
    };
    let mut targets: Vec<Vec<usize>> = vec![Vec::new(); rules.reachability_targets.len()];
    let mut frontier: Vec<(usize, M::State)> = Vec::with_capacity(initial_cap.min(512));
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
                        frontier.push((node_idx, seed.clone()));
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
                        for (t_idx, (_, pred)) in rules.reachability_targets.iter().enumerate() {
                            if pred(seed) {
                                targets[t_idx].push(node_idx);
                            }
                        }
                        frontier.push((node_idx, seed.clone()));
                    } else {
                        exhaustive = false;
                    }
                }
            }
        }
    }

    let mut states_explored = 0usize;
    let mut transitions_explored = 0usize;
    let mut dead_end_states = 0usize;
    let mut max_branching = 0usize;
    let mut dead_events: FxHashMap<String, bool> = FxHashMap::default();
    let mut phase_hits = rules.init_phase_hits();
    let mut counters = vec![0u64; rules.transition_counters.len()];
    let mut maxima = vec![0u64; rules.state_maxima.len()];
    let mut current_depth = 0usize;

    // Expand early / narrow BFS waves inline on the current thread so small machines
    // and early levels never pay thread-spawn overhead.
    while !frontier.is_empty() && (max_threads <= 1 || frontier.len() < PARALLEL_MIN_FRONTIER) {
        if config.max_depth.is_some_and(|limit| current_depth >= limit) {
            states_explored += frontier.len();
            for (_, state) in &frontier {
                if flags.track_maxima {
                    rules.record_state_maxima(&mut maxima, state);
                }
                if flags.track_vacuity {
                    rules.record_state_vacuity(&mut phase_hits, state);
                }
                let mut state_events = events(state);
                if rules.has_assumptions() {
                    state_events.retain(|ev| rules.check_assumptions(state, ev));
                }
                let n = state_events.len();
                if n > max_branching {
                    max_branching = n;
                }
                if n == 0 {
                    if !HasPhase::is_terminal(state) {
                        dead_end_states += 1;
                    }
                } else {
                    exhaustive = false;
                }
            }
            frontier.clear();
            break;
        }

        let mut next_frontier = Vec::new();
        for (node_idx, state) in frontier.drain(..) {
            states_explored += 1;
            if flags.track_maxima {
                rules.record_state_maxima(&mut maxima, &state);
            }
            if flags.track_vacuity {
                rules.record_state_vacuity(&mut phase_hits, &state);
            }
            let node_seed_idx = nodes[node_idx].seed_idx;
            let is_terminal = HasPhase::is_terminal(&state);
            let mut has_progress = false;

            let mut state_events = events(&state);
            if rules.has_assumptions() {
                state_events.retain(|ev| rules.check_assumptions(&state, ev));
            }
            if state_events.len() > max_branching {
                max_branching = state_events.len();
            }
            for event in state_events {
                let (next, effects) = match rules.check_step(&state, &event, ctx) {
                    Ok(Some(res)) => res,
                    Ok(None) => {
                        if flags.track_dead_events {
                            rules.record_dead_event_local(&mut dead_events, &event, false);
                        }
                        continue;
                    }
                    Err(mut violation) => {
                        violation.trace = reconstruct_trace(&nodes, node_idx, event);
                        violation.seed_index = node_seed_idx;
                        violation.states_explored = states_explored;
                        violation.transitions_explored = transitions_explored;
                        violation.reached_phases = phases.into_iter().collect();
                        violation.phases_reached = violation.reached_phases.len();
                        return Err((node_seed_idx, violation));
                    }
                };
                transitions_explored += 1;
                if flags.track_vacuity {
                    rules.record_transition_vacuity(&mut phase_hits, &state, &next);
                }
                if flags.track_counters {
                    rules.record_transition_counters(
                        &mut counters,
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
                if flags.track_dead_events {
                    rules.record_dead_event_local(
                        &mut dead_events,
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
                                    depth: current_depth + 1,
                                    parent: Some((node_idx, event)),
                                });
                                next_frontier.push((next_idx, next));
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
                                depth: current_depth + 1,
                                parent: Some((node_idx, event)),
                            });
                            rev_edges.push(vec![node_idx]);
                            for (t_idx, (_, pred)) in rules.reachability_targets.iter().enumerate()
                            {
                                if pred(&next) {
                                    targets[t_idx].push(next_idx);
                                }
                            }
                            next_frontier.push((next_idx, next));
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

        frontier = next_frontier;
        current_depth += 1;
    }

    Ok(PrefixBfsState {
        visited,
        phases,
        nodes,
        rev_edges,
        targets,
        frontier,
        exhaustive,
        states_explored,
        transitions_explored,
        dead_end_states,
        max_branching,
        dead_events,
        phase_hits,
        counters,
        maxima,
        current_depth,
    })
}

fn finalize_inline_prefix_bfs<M: Machine>(
    seeds: &[M::State],
    ctx: &M::Ctx,
    rules: &RuleSet<M>,
    prefix: PrefixBfsState<M>,
    check_reachability: bool,
) -> SeededRunResult<M> {
    if check_reachability && prefix.exhaustive {
        for (t_idx, (rule_name, _)) in rules.reachability_targets.iter().enumerate() {
            if let Some(bad_idx) = find_non_reaching_state(
                prefix.nodes.len(),
                &prefix.rev_edges,
                &prefix.targets[t_idx],
            ) {
                let seed_idx = prefix.nodes[bad_idx].seed_idx;
                let trace = reconstruct_trace_to_node(&prefix.nodes, bad_idx);
                let bad_state = replay_state::<M>(&seeds[seed_idx], ctx, &trace);
                let mut violation =
                    make_reachability_violation(rule_name, seed_idx, trace, bad_state);
                violation.states_explored = prefix.states_explored;
                violation.transitions_explored = prefix.transitions_explored;
                violation.reached_phases = prefix.phases.into_iter().collect();
                violation.phases_reached = violation.reached_phases.len();
                return Err((seed_idx, violation));
            }
        }
    }

    let reached_phases: Vec<MachinePhase<M>> = prefix.phases.iter().cloned().collect();
    Ok((
        VerifyReport {
            states_explored: prefix.states_explored,
            transitions_explored: prefix.transitions_explored,
            phases_reached: reached_phases.len(),
            exhaustive: prefix.exhaustive,
            used_state_key: false,
            reached_phases,
            dead_end_states: prefix.dead_end_states,
            max_branching: prefix.max_branching,
            counters: rules.build_counters_map(&prefix.counters),
            maxima: rules.build_maxima_map(&prefix.maxima),
            assumptions: rules.assumption_names(),
            lints: Vec::new(),
            violation: None,
            fuzz_only: false,
        },
        prefix.phases,
        RunDiagnostics {
            phase_rule_hits: prefix.phase_hits,
            dead_events: prefix.dead_events,
        },
    ))
}

type ShardedFrontierSeeds<S> = Vec<Vec<(usize, usize, S)>>;
type ShardedPrefix<S> = (Vec<VisitedTable<S, NodeRef>>, ShardedFrontierSeeds<S>);

fn partition_prefix_into_shards<M: Machine>(
    visited: VisitedTable<M::State, usize>,
    frontier: Vec<(usize, M::State)>,
    prefix_nodes: &[BfsNode<M::Event>],
    workers: usize,
    shard_cap: usize,
    check_reachability: bool,
) -> ShardedPrefix<M::State>
where
    M::State: Hash,
{
    let mut visited_shards: Vec<VisitedTable<M::State, NodeRef>> = (0..workers)
        .map(|_| VisitedTable::with_capacity(shard_cap, check_reachability))
        .collect();
    match visited {
        VisitedTable::Set(set) => {
            for state in set {
                let s = shard_index(&state, workers);
                if let VisitedTable::Set(shard_set) = &mut visited_shards[s] {
                    shard_set.insert(state);
                }
            }
        }
        VisitedTable::Map(map) => {
            for (state, prefix_idx) in map {
                let s = shard_index(&state, workers);
                if let VisitedTable::Map(shard_map) = &mut visited_shards[s] {
                    shard_map.insert(state, NodeRef::Prefix(prefix_idx));
                }
            }
        }
    }

    let mut frontier_shards: ShardedFrontierSeeds<M::State> =
        (0..workers).map(|_| Vec::new()).collect();
    for (prefix_idx, state) in frontier {
        let s = shard_index(&state, workers);
        let seed_idx = prefix_nodes[prefix_idx].seed_idx;
        frontier_shards[s].push((prefix_idx, seed_idx, state));
    }

    (visited_shards, frontier_shards)
}

fn build_parallel_violation<M: Machine>(
    outputs: Vec<BfsWorkerOutput<M>>,
    first: (usize, usize, M::Event, RawViolation<M>),
    mut prefix: PrefixBfsState<M>,
) -> (usize, Box<Violation<M>>) {
    let (shard_id, node_idx, event, raw_violation) = first;
    let mut all_nodes: Vec<Vec<ShardedNode<M::Event>>> =
        outputs.iter().map(|_| Vec::new()).collect();
    let mut total_states = prefix.states_explored;
    let mut total_transitions = prefix.transitions_explored;

    for (id, out) in outputs.into_iter().enumerate() {
        total_states += out.states_explored;
        total_transitions += out.transitions_explored;
        prefix.phases.extend(out.phases);
        all_nodes[id] = out.nodes;
    }

    let mut violation = raw_violation.into_violation();
    let seed_idx = all_nodes[shard_id][node_idx].seed_idx;
    violation.trace =
        reconstruct_sharded_trace(&prefix.nodes, &all_nodes, shard_id, node_idx, event);
    violation.seed_index = seed_idx;
    violation.states_explored = total_states;
    violation.transitions_explored = total_transitions;
    violation.reached_phases = prefix.phases.into_iter().collect();
    violation.phases_reached = violation.reached_phases.len();
    (seed_idx, violation)
}

struct MergeContext<'a, M: Machine> {
    seeds: &'a [M::State],
    ctx: &'a M::Ctx,
    rules: &'a RuleSet<M>,
    check_reachability: bool,
    is_exhaustive: bool,
}

fn merge_parallel_outputs_and_finalize<M: Machine>(
    merge: &MergeContext<'_, M>,
    mut prefix: PrefixBfsState<M>,
    outputs: Vec<BfsWorkerOutput<M>>,
) -> SeededRunResult<M> {
    let MergeContext {
        seeds,
        ctx,
        rules,
        check_reachability,
        is_exhaustive,
    } = *merge;

    let mut diag = RunDiagnostics {
        phase_rule_hits: prefix.phase_hits,
        dead_events: prefix.dead_events,
    };
    let collect_reachability_graph = check_reachability && is_exhaustive;
    let mut all_nodes: Vec<Vec<ShardedNode<M::Event>>> = if collect_reachability_graph {
        Vec::with_capacity(outputs.len())
    } else {
        Vec::new()
    };
    let mut all_edges: Vec<Vec<(usize, usize, NodeRef)>> = if collect_reachability_graph {
        Vec::with_capacity(outputs.len())
    } else {
        Vec::new()
    };
    let mut all_targets: Vec<Vec<Vec<usize>>> = if collect_reachability_graph {
        Vec::with_capacity(outputs.len())
    } else {
        Vec::new()
    };

    let extra_phase_hint: usize = outputs.iter().map(|out| out.phases.len()).sum();
    prefix.phases.reserve(extra_phase_hint);

    for out in outputs {
        prefix.states_explored += out.states_explored;
        prefix.transitions_explored += out.transitions_explored;
        prefix.dead_end_states += out.dead_end_states;
        if out.max_branching > prefix.max_branching {
            prefix.max_branching = out.max_branching;
        }
        for (acc, val) in prefix.counters.iter_mut().zip(out.counters) {
            *acc += val;
        }
        for (acc, val) in prefix.maxima.iter_mut().zip(out.maxima) {
            if val > *acc {
                *acc = val;
            }
        }
        diag.merge(RunDiagnostics {
            phase_rule_hits: out.phase_hits,
            dead_events: out.dead_events,
        });
        prefix.phases.extend(out.phases);
        if collect_reachability_graph {
            all_nodes.push(out.nodes);
            all_edges.push(out.edges);
            all_targets.push(out.target_nodes);
        }
    }

    if collect_reachability_graph {
        if let Err((seed_idx, mut violation)) = check_sharded_reachability(
            seeds,
            ctx,
            rules,
            ShardedReachabilityGraph {
                prefix_nodes: &prefix.nodes,
                rev_edges: prefix.rev_edges,
                prefix_targets: prefix.targets,
                all_nodes: &all_nodes,
                all_edges: &all_edges,
                all_targets: &all_targets,
            },
        ) {
            violation.states_explored = prefix.states_explored;
            violation.transitions_explored = prefix.transitions_explored;
            violation.reached_phases = prefix.phases.into_iter().collect();
            violation.phases_reached = violation.reached_phases.len();
            return Err((seed_idx, violation));
        }
    }

    let reached_phases: Vec<MachinePhase<M>> = prefix.phases.iter().cloned().collect();
    let report = VerifyReport {
        states_explored: prefix.states_explored,
        transitions_explored: prefix.transitions_explored,
        phases_reached: reached_phases.len(),
        exhaustive: is_exhaustive,
        used_state_key: false,
        reached_phases,
        dead_end_states: prefix.dead_end_states,
        max_branching: prefix.max_branching,
        counters: rules.build_counters_map(&prefix.counters),
        maxima: rules.build_maxima_map(&prefix.maxima),
        assumptions: rules.assumption_names(),
        lints: Vec::new(),
        violation: None,
        fuzz_only: false,
    };
    Ok((report, prefix.phases, diag))
}

pub(crate) fn verify_bfs_parallel_seeds<M, F>(
    seeds: &[M::State],
    ctx: &M::Ctx,
    rules: &RuleSet<M>,
    events: &F,
    config: BfsConfig,
) -> SeededRunResult<M>
where
    M: Machine,
    M::State: Hash + Send + Sync,
    M::Event: Send + Sync,
    M::Ctx: Sync,
    MachinePhase<M>: Send + Sync,
    F: Fn(&M::State) -> Vec<M::Event> + Sync,
{
    for (seed_idx, seed) in seeds.iter().enumerate() {
        if let Err(mut violation) = rules.check_invariants(seed) {
            violation.seed_index = seed_idx;
            return Err((seed_idx, violation));
        }
    }

    if config.max_states == 0 {
        return Ok((
            VerifyReport {
                assumptions: rules.assumption_names(),
                ..VerifyReport::default()
            },
            FxHashSet::default(),
            RunDiagnostics::default(),
        ));
    }

    let flags = TrackingFlags::from_rules(rules);
    let max_threads = worker_count();
    let mut prefix = run_inline_prefix_bfs(&PrefixBfsContext {
        seeds,
        ctx,
        rules,
        events,
        config,
        flags: &flags,
        max_threads,
    })?;

    if prefix.frontier.is_empty() {
        return finalize_inline_prefix_bfs(seeds, ctx, rules, prefix, flags.check_reachability);
    }

    // Frontier reached PARALLEL_MIN_FRONTIER: hand off to sharded parallel BFS.
    #[cfg(test)]
    PARALLEL_HANDOFF_COUNT.fetch_add(1, Ordering::Relaxed);
    let workers = (config.max_states / PARALLEL_MIN_FRONTIER).clamp(2, max_threads);
    let visited_count = prefix.visited.len();
    let handoff_frontier_count = prefix.frontier.len();
    let handoff_depth = prefix.current_depth;
    let shard_cap = (config.max_states / workers).clamp(64, 4096);

    let visited = core::mem::replace(
        &mut prefix.visited,
        VisitedTable::with_capacity(0, flags.check_reachability),
    );
    let frontier = core::mem::take(&mut prefix.frontier);
    let (visited_shards, frontier_shards) = partition_prefix_into_shards::<M>(
        visited,
        frontier,
        &prefix.nodes,
        workers,
        shard_cap,
        flags.check_reachability,
    );

    let shared = ParallelSharedState {
        ctx,
        rules,
        events,
        config,
        flags: &flags,
        workers,
        shard_cap,
        handoff_depth,
        inboxes: (0..workers).map(|_| Mutex::new(Vec::new())).collect(),
        barrier: WaveBarrier::new(workers),
        violation_found: AtomicBool::new(false),
        panicked: AtomicBool::new(false),
        panic_payload: Mutex::new(None),
        exhaustive: AtomicBool::new(prefix.exhaustive),
        total_visited: AtomicUsize::new(visited_count),
        level_counts: [AtomicUsize::new(0), AtomicUsize::new(0)],
    };
    shared.level_counts[handoff_depth & 1].store(handoff_frontier_count, Ordering::Relaxed);

    let shared_ref = &shared;
    let mut outputs: Vec<BfsWorkerOutput<M>> = thread::scope(|scope| {
        let handles: Vec<_> = visited_shards
            .into_iter()
            .zip(frontier_shards)
            .enumerate()
            .map(|(worker_id, (my_visited, my_frontier_seeds))| {
                scope.spawn(move || {
                    run_parallel_worker(worker_id, my_visited, my_frontier_seeds, shared_ref)
                })
            })
            .collect();

        handles
            .into_iter()
            .map(|handle| match handle.join() {
                Ok(out) => out,
                Err(payload) => std::panic::resume_unwind(payload),
            })
            .collect()
    });

    if let Some(payload) = shared
        .panic_payload
        .into_inner()
        .unwrap_or_else(|e| e.into_inner())
    {
        std::panic::resume_unwind(payload);
    }

    if let Some(first_shard) = outputs.iter().position(|out| out.violation.is_some()) {
        if let Some((node_idx, event, raw_violation)) = outputs[first_shard].violation.take() {
            return Err(build_parallel_violation(
                outputs,
                (first_shard, node_idx, event, raw_violation),
                prefix,
            ));
        }
    }

    let is_exhaustive = shared.exhaustive.load(Ordering::Relaxed);
    merge_parallel_outputs_and_finalize(
        &MergeContext {
            seeds,
            ctx,
            rules,
            check_reachability: flags.check_reachability,
            is_exhaustive,
        },
        prefix,
        outputs,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    struct WideState(u16);

    impl HasPhase for WideState {
        type Phase = u8;
        fn phase(&self) -> u8 {
            if self.0 == 0 { 0 } else { 1 }
        }
    }

    struct WideMachine;

    impl Machine for WideMachine {
        type State = WideState;
        type Event = u16;
        type Effect = ();
        type Ctx = ();

        fn transition(
            s: &Self::State,
            e: &Self::Event,
            _: &Self::Ctx,
        ) -> Option<(Self::State, Vec<()>)> {
            if s.0 == 0 && *e > 0 {
                Some((WideState(*e), Vec::new()))
            } else {
                None
            }
        }
    }

    #[test]
    fn wide_frontier_triggers_sharded_parallel_handoff() {
        let width = (PARALLEL_MIN_FRONTIER + 32) as u16;
        let before = PARALLEL_HANDOFF_COUNT.load(Ordering::Relaxed);
        let rules = RuleSet::<WideMachine>::new();
        let events = move |s: &WideState| {
            if s.0 == 0 {
                (1..=width).collect()
            } else {
                Vec::new()
            }
        };
        let (report, _, _) = verify_bfs_parallel_seeds(
            &[WideState(0)],
            &(),
            &rules,
            &events,
            BfsConfig {
                max_states: 1024,
                max_depth: None,
            },
        )
        .expect("wide machine should pass verification");
        assert_eq!(report.states_explored, usize::from(width) + 1);
        assert!(report.exhaustive);
        if worker_count() > 1 {
            let after = PARALLEL_HANDOFF_COUNT.load(Ordering::Relaxed);
            assert!(
                after > before,
                "expected sharded parallel handoff when worker_count() > 1 (before={before}, after={after})"
            );
        }
    }

    #[test]
    fn worker_count_and_shard_index_behave_correctly() {
        let expected_workers = thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1)
            .max(1);
        assert_eq!(worker_count(), expected_workers);
        assert!(worker_count() >= 1);

        let num_shards = 8;
        let mut counts = vec![0usize; num_shards];
        for i in 0..256u64 {
            let s = shard_index(&i, num_shards);
            assert!(s < num_shards);
            counts[s] += 1;
        }
        assert!(
            counts.iter().all(|&c| c > 0),
            "expected all shards to receive keys, got {counts:?}"
        );

        // Verify exact XOR folding of high and low 32 bits in shard_index.
        let key: u64 = 0xDEAD_BEEF_CAFE_BABE;
        let mut hasher = FxHasher::default();
        key.hash(&mut hasher);
        let h = hasher.finish();
        let expected_shard = ((h ^ (h >> 32)) as usize) % 97;
        assert_eq!(shard_index(&key, 97), expected_shard);
    }
}
