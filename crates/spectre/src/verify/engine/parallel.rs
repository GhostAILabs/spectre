use core::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};
use std::thread;

use crate::{HasPhase, Machine, MachinePhase};

use super::super::SeededRunResult;
use super::super::report::{FuzzRepro, VerifyReport, Violation, ViolationKind};
use super::super::rules::{RuleSet, RunDiagnostics};
use super::bfs::{
    BfsConfig, BfsNode, VisitedTable, compute_can_reach, find_non_reaching_state,
    make_liveness_violation, reconstruct_trace, reconstruct_trace_to_node, replay_state,
};
use super::fuzz::{FuzzOptions, run_fuzz_iteration};
use super::fxhash::{FxHashMap, FxHashSet, FxHasher};

const PARALLEL_MIN_FRONTIER: usize = 128;
const PARALLEL_MIN_FUZZ_ITERS: usize = 64;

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
/// used only when liveness checking is enabled.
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

struct BarrierState {
    count: usize,
    generation: usize,
    poisoned: bool,
}

/// Panic-safe reusable barrier for level-synchronous parallel BFS waves.
///
/// Unlike [`std::sync::Barrier`], any worker that exits early or unwinds poisons
/// the barrier via [`WaveGuard`], waking all waiting peers immediately instead of
/// deadlocking.
struct WaveBarrier {
    total: usize,
    state: Mutex<BarrierState>,
    cvar: Condvar,
}

impl WaveBarrier {
    fn new(total: usize) -> Self {
        debug_assert!(total > 0, "WaveBarrier requires at least one participant");
        Self {
            total,
            state: Mutex::new(BarrierState {
                count: 0,
                generation: 0,
                poisoned: false,
            }),
            cvar: Condvar::new(),
        }
    }

    /// Wait until all workers arrive at this wave boundary.
    ///
    /// Returns `true` if all workers arrived cleanly, or `false` immediately if
    /// any worker has poisoned/cancelled the barrier.
    fn wait(&self) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.poisoned {
            return false;
        }
        let generation = state.generation;
        state.count += 1;
        if state.count >= self.total {
            state.count = 0;
            state.generation = generation.wrapping_add(1);
            self.cvar.notify_all();
            true
        } else {
            while !state.poisoned && state.generation == generation {
                state = self.cvar.wait(state).unwrap_or_else(|e| e.into_inner());
            }
            !state.poisoned
        }
    }

    /// Poison the barrier and immediately wake all waiting workers.
    fn poison(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !state.poisoned {
            state.poisoned = true;
            self.cvar.notify_all();
        }
    }

    fn guard(&self) -> WaveGuard<'_> {
        WaveGuard {
            barrier: self,
            armed: true,
        }
    }
}

/// RAII guard that poisons a [`WaveBarrier`] on drop unless explicitly disarmed.
struct WaveGuard<'a> {
    barrier: &'a WaveBarrier,
    armed: bool,
}

impl WaveGuard<'_> {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for WaveGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.barrier.poison();
        }
    }
}

fn record_panic(
    panic_payload: &Mutex<Option<Box<dyn std::any::Any + Send>>>,
    panicked: &AtomicBool,
    abort: &AtomicBool,
    barrier: &WaveBarrier,
    payload: Box<dyn std::any::Any + Send>,
) {
    let mut slot = panic_payload.lock().unwrap_or_else(|e| e.into_inner());
    if slot.is_none() {
        *slot = Some(payload);
    }
    drop(slot);
    panicked.store(true, Ordering::Release);
    abort.store(true, Ordering::Release);
    barrier.poison();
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
        })
    }
}

struct BfsWorkerOutput<M: Machine> {
    states_explored: usize,
    transitions_checked: usize,
    dead_end_states: usize,
    max_branching: usize,
    counters: Vec<u64>,
    maxima: Vec<u64>,
    dead_events: FxHashMap<String, bool>,
    phase_hits: Vec<bool>,
    phases: FxHashSet<MachinePhase<M>>,
    nodes: Vec<ShardedNode<M::Event>>,
    edges: Vec<(usize, usize, NodeRef)>,
    target_nodes: Vec<Vec<usize>>,
    violation: Option<(usize, M::Event, RawViolation<M>)>,
}

type InboxBatch<M> = Vec<(
    usize,
    usize,
    usize,
    <M as Machine>::Event,
    <M as Machine>::State,
)>;

struct TrackingFlags {
    check_liveness: bool,
    track_dead_events: bool,
    track_vacuity: bool,
    track_counters: bool,
    track_maxima: bool,
}

impl TrackingFlags {
    fn from_rules<M: Machine>(rules: &RuleSet<M>) -> Self {
        Self {
            check_liveness: rules.has_liveness_targets(),
            track_dead_events: rules.tracks_dead_events(),
            track_vacuity: rules.tracks_vacuity(),
            track_counters: rules.has_transition_counters(),
            track_maxima: rules.has_state_maxima(),
        }
    }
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
    transitions_checked: usize,
    dead_end_states: usize,
    max_branching: usize,
    dead_events: FxHashMap<String, bool>,
    phase_hits: Vec<bool>,
    counters: Vec<u64>,
    maxima: Vec<u64>,
    current_depth: usize,
}

#[allow(clippy::too_many_arguments)]
fn run_inline_prefix_bfs<M, F>(
    seeds: &[M::State],
    ctx: &M::Ctx,
    rules: &RuleSet<M>,
    events: &F,
    config: BfsConfig,
    flags: &TrackingFlags,
    max_threads: usize,
) -> Result<PrefixBfsState<M>, (usize, Box<Violation<M>>)>
where
    M: Machine,
    M::State: Hash,
    F: Fn(&M::State) -> Vec<M::Event>,
{
    let initial_cap = config.max_states.min(4096);
    let mut visited: VisitedTable<M::State, usize> =
        VisitedTable::with_capacity(initial_cap, flags.check_liveness);
    let mut phases: FxHashSet<MachinePhase<M>> = FxHashSet::default();
    let mut nodes: Vec<BfsNode<M::Event>> = Vec::with_capacity(initial_cap.min(1024));
    let mut rev_edges: Vec<Vec<usize>> = if flags.check_liveness {
        Vec::with_capacity(initial_cap.min(1024))
    } else {
        Vec::new()
    };
    let mut targets: Vec<Vec<usize>> = vec![Vec::new(); rules.liveness_targets.len()];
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
                        for (t_idx, (_, pred)) in rules.liveness_targets.iter().enumerate() {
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
    let mut transitions_checked = 0usize;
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
        states_explored += frontier.len();

        if config.max_depth.is_some_and(|limit| current_depth >= limit) {
            for (_, state) in &frontier {
                if flags.track_maxima {
                    rules.record_state_maxima(&mut maxima, state);
                }
                if flags.track_vacuity {
                    rules.record_state_vacuity(&mut phase_hits, state);
                }
                let n = events(state).len();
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
            if flags.track_maxima {
                rules.record_state_maxima(&mut maxima, &state);
            }
            if flags.track_vacuity {
                rules.record_state_vacuity(&mut phase_hits, &state);
            }
            let node_seed_idx = nodes[node_idx].seed_idx;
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
                        if flags.track_dead_events {
                            rules.record_dead_event_local(&mut dead_events, &event, false);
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
                            for (t_idx, (_, pred)) in rules.liveness_targets.iter().enumerate() {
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
        transitions_checked,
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
    check_liveness: bool,
) -> SeededRunResult<M> {
    if check_liveness && prefix.exhaustive {
        for (t_idx, (rule_name, _)) in rules.liveness_targets.iter().enumerate() {
            if let Some(bad_idx) = find_non_reaching_state(
                prefix.nodes.len(),
                &prefix.rev_edges,
                &prefix.targets[t_idx],
            ) {
                let seed_idx = prefix.nodes[bad_idx].seed_idx;
                let trace = reconstruct_trace_to_node(&prefix.nodes, bad_idx);
                let bad_state = replay_state::<M>(&seeds[seed_idx], ctx, &trace);
                return Err((
                    seed_idx,
                    make_liveness_violation(rule_name, seed_idx, trace, bad_state),
                ));
            }
        }
    }

    let reached_phases: Vec<MachinePhase<M>> = prefix.phases.iter().cloned().collect();
    Ok((
        VerifyReport {
            states_explored: prefix.states_explored,
            transitions_checked: prefix.transitions_checked,
            phases_covered: reached_phases.len(),
            exhaustive: prefix.exhaustive,
            used_state_key: false,
            reached_phases,
            dead_end_states: prefix.dead_end_states,
            max_branching: prefix.max_branching,
            counters: rules.build_counters_map(&prefix.counters),
            maxima: rules.build_maxima_map(&prefix.maxima),
            lints: Vec::new(),
            violation: None,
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
    check_liveness: bool,
) -> ShardedPrefix<M::State>
where
    M::State: Hash,
{
    let mut visited_shards: Vec<VisitedTable<M::State, NodeRef>> = (0..workers)
        .map(|_| VisitedTable::with_capacity(shard_cap, check_liveness))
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

struct ParallelSharedState<'a, M: Machine, F> {
    ctx: &'a M::Ctx,
    rules: &'a RuleSet<M>,
    events: &'a F,
    config: BfsConfig,
    flags: &'a TrackingFlags,
    workers: usize,
    shard_cap: usize,
    handoff_depth: usize,
    inboxes: Vec<Mutex<InboxBatch<M>>>,
    barrier: WaveBarrier,
    violation_found: AtomicBool,
    panicked: AtomicBool,
    panic_payload: Mutex<Option<Box<dyn std::any::Any + Send>>>,
    exhaustive: AtomicBool,
    total_visited: AtomicUsize,
    level_counts: [AtomicUsize; 2],
}

struct WorkerLocalState<M: Machine> {
    visited: VisitedTable<M::State, NodeRef>,
    phases: FxHashSet<MachinePhase<M>>,
    nodes: Vec<ShardedNode<M::Event>>,
    edges: Vec<(usize, usize, NodeRef)>,
    target_nodes: Vec<Vec<usize>>,
    frontier: Vec<(usize, M::State)>,
    outboxes: Vec<InboxBatch<M>>,
    incoming: InboxBatch<M>,
    local_new: InboxBatch<M>,
    states_explored: usize,
    transitions_checked: usize,
    dead_end_states: usize,
    max_branching: usize,
    dead_events: FxHashMap<String, bool>,
    phase_hits: Vec<bool>,
    counters: Vec<u64>,
    maxima: Vec<u64>,
    violation: Option<(usize, M::Event, RawViolation<M>)>,
}

impl<M: Machine> WorkerLocalState<M> {
    fn new(
        visited: VisitedTable<M::State, NodeRef>,
        frontier_seeds: Vec<(usize, usize, M::State)>,
        rules: &RuleSet<M>,
        workers: usize,
        shard_cap: usize,
        handoff_depth: usize,
    ) -> Self {
        let mut nodes: Vec<ShardedNode<M::Event>> = Vec::with_capacity(shard_cap);
        let mut frontier: Vec<(usize, M::State)> = Vec::with_capacity(frontier_seeds.len().max(64));

        for (prefix_idx, seed_idx, state) in frontier_seeds {
            let node_idx = nodes.len();
            nodes.push(ShardedNode {
                seed_idx,
                depth: handoff_depth,
                parent: ShardedParent::Prefix(prefix_idx),
            });
            frontier.push((node_idx, state));
        }

        Self {
            visited,
            phases: FxHashSet::default(),
            nodes,
            edges: Vec::new(),
            target_nodes: vec![Vec::new(); rules.liveness_targets.len()],
            frontier,
            outboxes: (0..workers).map(|_| Vec::new()).collect(),
            incoming: Vec::new(),
            local_new: Vec::new(),
            states_explored: 0,
            transitions_checked: 0,
            dead_end_states: 0,
            max_branching: 0,
            dead_events: FxHashMap::default(),
            phase_hits: rules.init_phase_hits(),
            counters: vec![0u64; rules.transition_counters.len()],
            maxima: vec![0u64; rules.state_maxima.len()],
            violation: None,
        }
    }

    fn into_output(self) -> BfsWorkerOutput<M> {
        BfsWorkerOutput {
            states_explored: self.states_explored,
            transitions_checked: self.transitions_checked,
            dead_end_states: self.dead_end_states,
            max_branching: self.max_branching,
            counters: self.counters,
            maxima: self.maxima,
            dead_events: self.dead_events,
            phase_hits: self.phase_hits,
            phases: self.phases,
            nodes: self.nodes,
            edges: self.edges,
            target_nodes: self.target_nodes,
            violation: self.violation,
        }
    }
}

fn check_worker_max_depth<M, F>(
    local: &mut WorkerLocalState<M>,
    shared: &ParallelSharedState<'_, M, F>,
) where
    M: Machine,
    F: Fn(&M::State) -> Vec<M::Event> + Sync,
{
    local.states_explored += local.frontier.len();
    let depth_check = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut has_more = false;
        for (_, state) in &local.frontier {
            if shared.flags.track_maxima {
                shared.rules.record_state_maxima(&mut local.maxima, state);
            }
            if shared.flags.track_vacuity {
                shared
                    .rules
                    .record_state_vacuity(&mut local.phase_hits, state);
            }
            let n = (shared.events)(state).len();
            if n > local.max_branching {
                local.max_branching = n;
            }
            if n == 0 {
                if !HasPhase::is_terminal(state) {
                    local.dead_end_states += 1;
                }
            } else {
                has_more = true;
            }
        }
        has_more
    }));
    match depth_check {
        Ok(true) => shared.exhaustive.store(false, Ordering::Relaxed),
        Ok(false) => {}
        Err(payload) => {
            record_panic(
                &shared.panic_payload,
                &shared.panicked,
                &shared.violation_found,
                &shared.barrier,
                payload,
            );
        }
    }
}

fn expand_worker_frontier<M, F>(
    worker_id: usize,
    local: &mut WorkerLocalState<M>,
    shared: &ParallelSharedState<'_, M, F>,
) where
    M: Machine,
    M::State: Hash,
    F: Fn(&M::State) -> Vec<M::Event> + Sync,
{
    // Phase 1: expand owned frontier slice lock-free and hash-partition outputs.
    local.states_explored += local.frontier.len();
    let phase1 = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        for (node_idx, state) in local.frontier.drain(..) {
            if shared.violation_found.load(Ordering::Relaxed)
                || shared.panicked.load(Ordering::Relaxed)
            {
                break;
            }
            if shared.flags.track_maxima {
                shared.rules.record_state_maxima(&mut local.maxima, &state);
            }
            if shared.flags.track_vacuity {
                shared
                    .rules
                    .record_state_vacuity(&mut local.phase_hits, &state);
            }
            let node_seed_idx = local.nodes[node_idx].seed_idx;
            let is_terminal = HasPhase::is_terminal(&state);
            let mut has_progress = false;
            let state_events = (shared.events)(&state);
            if state_events.len() > local.max_branching {
                local.max_branching = state_events.len();
            }
            for event in state_events {
                if shared.panicked.load(Ordering::Relaxed) {
                    break;
                }
                let (next, effects) = match shared.rules.check_step(&state, &event, shared.ctx) {
                    Ok(Some(res)) => res,
                    Ok(None) => {
                        if shared.flags.track_dead_events {
                            shared.rules.record_dead_event_local(
                                &mut local.dead_events,
                                &event,
                                false,
                            );
                        }
                        continue;
                    }
                    Err(violation) => {
                        shared.violation_found.store(true, Ordering::Release);
                        local.violation =
                            Some((node_idx, event, RawViolation::from_violation(*violation)));
                        break;
                    }
                };
                local.transitions_checked += 1;
                if shared.flags.track_vacuity {
                    shared
                        .rules
                        .record_transition_vacuity(&mut local.phase_hits, &state, &next);
                }
                if shared.flags.track_counters {
                    shared.rules.record_transition_counters(
                        &mut local.counters,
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
                if shared.flags.track_dead_events {
                    shared.rules.record_dead_event_local(
                        &mut local.dead_events,
                        &event,
                        state_changed || !effects.is_empty(),
                    );
                }
                let target = shard_index(&next, shared.workers);
                local.outboxes[target].push((worker_id, node_idx, node_seed_idx, event, next));
            }
            if local.violation.is_some() {
                break;
            }
            if !shared.panicked.load(Ordering::Relaxed) && !is_terminal && !has_progress {
                local.dead_end_states += 1;
            }
        }
    }));

    if let Err(payload) = phase1 {
        record_panic(
            &shared.panic_payload,
            &shared.panicked,
            &shared.violation_found,
            &shared.barrier,
            payload,
        );
    }

    if !shared.violation_found.load(Ordering::Relaxed) && !shared.panicked.load(Ordering::Relaxed) {
        for (target, batch) in local.outboxes.iter_mut().enumerate() {
            if !batch.is_empty() {
                shared.inboxes[target]
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .extend(batch.drain(..));
            }
        }
    } else {
        for batch in &mut local.outboxes {
            batch.clear();
        }
    }
}

fn deduplicate_worker_inbox<M, F>(
    worker_id: usize,
    depth: usize,
    local: &mut WorkerLocalState<M>,
    shared: &ParallelSharedState<'_, M, F>,
) where
    M: Machine,
    M::State: Hash,
    F: Fn(&M::State) -> Vec<M::Event> + Sync,
{
    // Phase 2: drain own inbox and deduplicate into owned shard lock-free.
    local.incoming.clear();
    core::mem::swap(
        &mut local.incoming,
        &mut *shared.inboxes[worker_id]
            .lock()
            .unwrap_or_else(|e| e.into_inner()),
    );

    let phase2 = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        local.local_new.clear();
        let base_node_idx = local.nodes.len();
        // `total_visited` is monotonically non-decreasing, so this shard
        // can never be granted more than `max_possible` new states this wave.
        let max_possible = shared
            .config
            .max_states
            .saturating_sub(shared.total_visited.load(Ordering::Relaxed));

        // Step 1: Deduplicate this shard's inbox locally against `local.visited`
        // (up to `max_possible`) so we know the exact number of unique new
        // states before claiming slots from `total_visited`.
        for (parent_shard, parent_idx, seed_idx, event, next) in local.incoming.drain(..) {
            if shared.panicked.load(Ordering::Relaxed) {
                break;
            }
            match &mut local.visited {
                VisitedTable::Set(set) => {
                    if set.contains(&next) {
                        continue;
                    }
                    if local.local_new.len() >= max_possible {
                        local.phases.insert(HasPhase::phase(&next));
                        shared.exhaustive.store(false, Ordering::Relaxed);
                        continue;
                    }
                    set.insert(next.clone());
                }
                VisitedTable::Map(map) => {
                    if let Some(&dst_ref) = map.get(&next) {
                        local.edges.push((parent_shard, parent_idx, dst_ref));
                        continue;
                    }
                    if local.local_new.len() >= max_possible {
                        local.phases.insert(HasPhase::phase(&next));
                        shared.exhaustive.store(false, Ordering::Relaxed);
                        continue;
                    }
                    let dst_ref = NodeRef::Shard(worker_id, base_node_idx + local.local_new.len());
                    map.insert(next.clone(), dst_ref);
                    local.edges.push((parent_shard, parent_idx, dst_ref));
                }
            }
            local
                .local_new
                .push((parent_shard, parent_idx, seed_idx, event, next));
        }

        if shared.panicked.load(Ordering::Relaxed) || local.local_new.is_empty() {
            return;
        }

        // Step 2: Claim the exact number of slots needed with a single
        // saturating CAS so no worker ever speculatively holds unused budget
        // that could cause another shard to falsely truncate at `max_states`.
        let need = local.local_new.len();
        let allowed = {
            let mut cur = shared.total_visited.load(Ordering::Relaxed);
            loop {
                if cur >= shared.config.max_states {
                    break 0;
                }
                let claim = need.min(shared.config.max_states - cur);
                match shared.total_visited.compare_exchange_weak(
                    cur,
                    cur + claim,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => break claim,
                    Err(observed) => cur = observed,
                }
            }
        };

        // Step 3: If `max_states` was reached, roll back excess states from
        // `local.visited`, record their phases (matching sequential BFS), and
        // mark the run non-exhaustive.
        if allowed < need {
            shared.exhaustive.store(false, Ordering::Relaxed);
            for (_, _, _, _, dropped) in local.local_new.drain(allowed..) {
                match &mut local.visited {
                    VisitedTable::Set(set) => {
                        set.remove(&dropped);
                    }
                    VisitedTable::Map(map) => {
                        map.remove(&dropped);
                    }
                }
                local.phases.insert(HasPhase::phase(&dropped));
            }
        }

        // Step 4: Admit the claimed states into the shard arena and next wave.
        for (parent_shard, parent_idx, seed_idx, event, next) in local.local_new.drain(..) {
            let next_idx = local.nodes.len();
            if matches!(local.visited, VisitedTable::Map(_)) {
                for (t_idx, (_, pred)) in shared.rules.liveness_targets.iter().enumerate() {
                    if pred(&next) {
                        local.target_nodes[t_idx].push(next_idx);
                    }
                }
            }
            local.phases.insert(HasPhase::phase(&next));
            local.nodes.push(ShardedNode {
                seed_idx,
                depth: depth + 1,
                parent: ShardedParent::Shard(parent_shard, parent_idx, event),
            });
            local.frontier.push((next_idx, next));
        }
    }));

    if let Err(payload) = phase2 {
        record_panic(
            &shared.panic_payload,
            &shared.panicked,
            &shared.violation_found,
            &shared.barrier,
            payload,
        );
    }
}

fn run_parallel_worker<M, F>(
    worker_id: usize,
    my_visited: VisitedTable<M::State, NodeRef>,
    my_frontier_seeds: Vec<(usize, usize, M::State)>,
    shared: &ParallelSharedState<'_, M, F>,
) -> BfsWorkerOutput<M>
where
    M: Machine,
    M::State: Hash,
    F: Fn(&M::State) -> Vec<M::Event> + Sync,
{
    let mut wave_guard = shared.barrier.guard();
    let mut local = WorkerLocalState::new(
        my_visited,
        my_frontier_seeds,
        shared.rules,
        shared.workers,
        shared.shard_cap,
        shared.handoff_depth,
    );
    let mut depth = shared.handoff_depth;

    loop {
        if shared.level_counts[depth & 1].load(Ordering::Acquire) == 0 {
            break;
        }

        if shared.config.max_depth.is_some_and(|limit| depth >= limit) {
            check_worker_max_depth(&mut local, shared);
            break;
        }

        expand_worker_frontier(worker_id, &mut local, shared);

        // Synchronize end of Phase 1 before draining inboxes.
        if !shared.barrier.wait() {
            break;
        }

        if shared.violation_found.load(Ordering::Acquire) || shared.panicked.load(Ordering::Acquire)
        {
            break;
        }

        // Reset the consumed level counter once all workers have passed Barrier 1.
        if worker_id == 0 {
            shared.level_counts[depth & 1].store(0, Ordering::Relaxed);
        }

        deduplicate_worker_inbox(worker_id, depth, &mut local, shared);

        if !shared.panicked.load(Ordering::Relaxed) && !local.frontier.is_empty() {
            shared.level_counts[(depth + 1) & 1].fetch_add(local.frontier.len(), Ordering::Release);
        }

        // Synchronize end of Phase 2 so level_counts[(depth + 1) & 1] is final.
        if !shared.barrier.wait() {
            break;
        }

        if shared.panicked.load(Ordering::Acquire) {
            break;
        }
        depth += 1;
    }

    wave_guard.disarm();
    local.into_output()
}

fn select_parallel_violation<M: Machine>(
    outputs: Vec<BfsWorkerOutput<M>>,
    prefix_nodes: &[BfsNode<M::Event>],
) -> (usize, Box<Violation<M>>) {
    let mut all_nodes: Vec<Vec<ShardedNode<M::Event>>> =
        outputs.iter().map(|_| Vec::new()).collect();
    let mut first_violation: Option<(usize, usize, M::Event, RawViolation<M>)> = None;

    for (shard_id, out) in outputs.into_iter().enumerate() {
        all_nodes[shard_id] = out.nodes;
        if first_violation.is_none() {
            if let Some((node_idx, event, violation)) = out.violation {
                first_violation = Some((shard_id, node_idx, event, violation));
            }
        }
    }

    let (shard_id, node_idx, event, raw_violation) =
        first_violation.expect("violation checked above");
    let mut violation = raw_violation.into_violation();
    let seed_idx = all_nodes[shard_id][node_idx].seed_idx;
    violation.trace =
        reconstruct_sharded_trace(prefix_nodes, &all_nodes, shard_id, node_idx, event);
    violation.seed_index = seed_idx;
    (seed_idx, violation)
}

#[allow(clippy::too_many_arguments)]
fn check_sharded_liveness<M: Machine>(
    seeds: &[M::State],
    ctx: &M::Ctx,
    rules: &RuleSet<M>,
    prefix_nodes: &[BfsNode<M::Event>],
    mut rev_edges: Vec<Vec<usize>>,
    mut prefix_targets: Vec<Vec<usize>>,
    all_nodes: &[Vec<ShardedNode<M::Event>>],
    all_edges: &[Vec<(usize, usize, NodeRef)>],
    all_targets: &[Vec<Vec<usize>>],
) -> Result<(), (usize, Box<Violation<M>>)> {
    let mut global_depth: Vec<usize> = prefix_nodes.iter().map(|n| n.depth).collect();
    let mut global_origin: Vec<NodeRef> = (0..prefix_nodes.len()).map(NodeRef::Prefix).collect();
    let mut shard_to_global: Vec<Vec<usize>> = Vec::with_capacity(all_nodes.len());

    for (shard_id, shard_nodes) in all_nodes.iter().enumerate() {
        let mut mapping = Vec::with_capacity(shard_nodes.len());
        for (local_idx, node) in shard_nodes.iter().enumerate() {
            match node.parent {
                ShardedParent::Prefix(prefix_idx) => mapping.push(prefix_idx),
                ShardedParent::Shard(_, _, _) => {
                    let gid = global_depth.len();
                    global_depth.push(node.depth);
                    global_origin.push(NodeRef::Shard(shard_id, local_idx));
                    mapping.push(gid);
                }
            }
        }
        shard_to_global.push(mapping);
    }

    let total_nodes = global_depth.len();
    rev_edges.resize_with(total_nodes, Vec::new);

    for shard_edges in all_edges {
        for &(parent_shard, parent_idx, dst_ref) in shard_edges {
            let src_gid = shard_to_global[parent_shard][parent_idx];
            let dst_gid = match dst_ref {
                NodeRef::Prefix(p) => p,
                NodeRef::Shard(s, i) => shard_to_global[s][i],
            };
            if src_gid != dst_gid {
                rev_edges[dst_gid].push(src_gid);
            }
        }
    }

    for (t_idx, (rule_name, _)) in rules.liveness_targets.iter().enumerate() {
        let mut target_gids = core::mem::take(&mut prefix_targets[t_idx]);
        for (shard_id, shard_targets) in all_targets.iter().enumerate() {
            for &local_idx in &shard_targets[t_idx] {
                target_gids.push(shard_to_global[shard_id][local_idx]);
            }
        }

        let can_reach = compute_can_reach(total_nodes, &rev_edges, &target_gids);
        if let Some(bad_gid) = can_reach
            .iter()
            .enumerate()
            .filter(|&(_, &ok)| !ok)
            .min_by_key(|&(gid, _)| (global_depth[gid], gid))
            .map(|(gid, _)| gid)
        {
            let (seed_idx, trace) = match global_origin[bad_gid] {
                NodeRef::Prefix(p) => (
                    prefix_nodes[p].seed_idx,
                    reconstruct_trace_to_node(prefix_nodes, p),
                ),
                NodeRef::Shard(s, i) => (
                    all_nodes[s][i].seed_idx,
                    reconstruct_sharded_trace_to_node(prefix_nodes, all_nodes, s, i),
                ),
            };
            let bad_state = replay_state::<M>(&seeds[seed_idx], ctx, &trace);
            return Err((
                seed_idx,
                make_liveness_violation(rule_name, seed_idx, trace, bad_state),
            ));
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn merge_parallel_outputs_and_finalize<M: Machine>(
    seeds: &[M::State],
    ctx: &M::Ctx,
    rules: &RuleSet<M>,
    mut prefix: PrefixBfsState<M>,
    outputs: Vec<BfsWorkerOutput<M>>,
    check_liveness: bool,
    is_exhaustive: bool,
) -> SeededRunResult<M> {
    let mut diag = RunDiagnostics {
        phase_rule_hits: prefix.phase_hits,
        dead_events: prefix.dead_events,
    };
    let collect_liveness_graph = check_liveness && is_exhaustive;
    let mut all_nodes: Vec<Vec<ShardedNode<M::Event>>> = if collect_liveness_graph {
        Vec::with_capacity(outputs.len())
    } else {
        Vec::new()
    };
    let mut all_edges: Vec<Vec<(usize, usize, NodeRef)>> = if collect_liveness_graph {
        Vec::with_capacity(outputs.len())
    } else {
        Vec::new()
    };
    let mut all_targets: Vec<Vec<Vec<usize>>> = if collect_liveness_graph {
        Vec::with_capacity(outputs.len())
    } else {
        Vec::new()
    };

    let extra_phase_hint: usize = outputs.iter().map(|out| out.phases.len()).sum();
    prefix.phases.reserve(extra_phase_hint);

    for out in outputs {
        prefix.states_explored += out.states_explored;
        prefix.transitions_checked += out.transitions_checked;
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
        if collect_liveness_graph {
            all_nodes.push(out.nodes);
            all_edges.push(out.edges);
            all_targets.push(out.target_nodes);
        }
    }

    if collect_liveness_graph {
        check_sharded_liveness(
            seeds,
            ctx,
            rules,
            &prefix.nodes,
            prefix.rev_edges,
            prefix.targets,
            &all_nodes,
            &all_edges,
            &all_targets,
        )?;
    }

    let reached_phases: Vec<MachinePhase<M>> = prefix.phases.iter().cloned().collect();
    let report = VerifyReport {
        states_explored: prefix.states_explored,
        transitions_checked: prefix.transitions_checked,
        phases_covered: reached_phases.len(),
        exhaustive: is_exhaustive,
        used_state_key: false,
        reached_phases,
        dead_end_states: prefix.dead_end_states,
        max_branching: prefix.max_branching,
        counters: rules.build_counters_map(&prefix.counters),
        maxima: rules.build_maxima_map(&prefix.maxima),
        lints: Vec::new(),
        violation: None,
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

    let flags = TrackingFlags::from_rules(rules);
    let max_threads = worker_count();
    let mut prefix = run_inline_prefix_bfs(seeds, ctx, rules, events, config, &flags, max_threads)?;

    if prefix.frontier.is_empty() {
        return finalize_inline_prefix_bfs(seeds, ctx, rules, prefix, flags.check_liveness);
    }

    // Frontier reached PARALLEL_MIN_FRONTIER: hand off to sharded parallel BFS.
    let workers = (config.max_states / PARALLEL_MIN_FRONTIER).clamp(2, max_threads);
    let visited_count = prefix.visited.len();
    let handoff_frontier_count = prefix.frontier.len();
    let handoff_depth = prefix.current_depth;
    let shard_cap = (config.max_states / workers).clamp(64, 4096);

    let visited = core::mem::replace(
        &mut prefix.visited,
        VisitedTable::with_capacity(0, flags.check_liveness),
    );
    let frontier = core::mem::take(&mut prefix.frontier);
    let (visited_shards, frontier_shards) = partition_prefix_into_shards::<M>(
        visited,
        frontier,
        &prefix.nodes,
        workers,
        shard_cap,
        flags.check_liveness,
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
    let outputs: Vec<BfsWorkerOutput<M>> = thread::scope(|scope| {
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
            .map(|handle| handle.join().expect("parallel BFS worker panicked"))
            .collect()
    });

    if let Some(payload) = shared
        .panic_payload
        .into_inner()
        .unwrap_or_else(|e| e.into_inner())
    {
        std::panic::resume_unwind(payload);
    }

    if outputs.iter().any(|out| out.violation.is_some()) {
        return Err(select_parallel_violation(outputs, &prefix.nodes));
    }

    let is_exhaustive = shared.exhaustive.load(Ordering::Relaxed);
    merge_parallel_outputs_and_finalize(
        seeds,
        ctx,
        rules,
        prefix,
        outputs,
        flags.check_liveness,
        is_exhaustive,
    )
}

pub(crate) fn verify_fuzz_parallel_seeds<M, F>(
    seeds: &[M::State],
    ctx: &M::Ctx,
    rules: &RuleSet<M>,
    events: &F,
    config: FuzzOptions,
) -> SeededRunResult<M>
where
    M: Machine,
    M::State: Send + Sync,
    M::Event: Send + Sync,
    M::Ctx: Sync,
    MachinePhase<M>: Send + Sync,
    F: Fn(&M::State) -> Vec<M::Event> + Sync,
{
    if seeds.is_empty() {
        return Ok((
            VerifyReport::default(),
            FxHashSet::default(),
            RunDiagnostics::default(),
        ));
    }

    for (seed_idx, seed) in seeds.iter().enumerate() {
        if let Err(mut violation) = rules.check_invariants(seed) {
            violation.seed_index = seed_idx;
            violation.fuzz_repro = Some(FuzzRepro {
                runs: config.iterations,
                max_steps: config.max_steps,
                seed: config.rng_seed,
            });
            return Err((seed_idx, violation));
        }
    }

    let mut phases: FxHashSet<MachinePhase<M>> = FxHashSet::default();
    let mut seed_maxima = vec![0u64; rules.state_maxima.len()];
    let mut seed_phase_hits = rules.init_phase_hits();
    let track_maxima = rules.has_state_maxima();
    let track_vacuity = rules.tracks_vacuity();
    for seed in seeds {
        phases.insert(HasPhase::phase(seed));
        if track_maxima {
            rules.record_state_maxima(&mut seed_maxima, seed);
        }
        if track_vacuity {
            rules.record_state_vacuity(&mut seed_phase_hits, seed);
        }
    }

    if config.iterations == 0 {
        let reached_phases: Vec<MachinePhase<M>> = phases.iter().cloned().collect();
        return Ok((
            VerifyReport {
                states_explored: seeds.len(),
                transitions_checked: 0,
                phases_covered: reached_phases.len(),
                exhaustive: false,
                used_state_key: false,
                reached_phases,
                dead_end_states: 0,
                max_branching: 0,
                counters: rules.build_counters_map(&vec![0u64; rules.transition_counters.len()]),
                maxima: rules.build_maxima_map(&seed_maxima),
                lints: Vec::new(),
                violation: None,
            },
            phases,
            RunDiagnostics {
                phase_rule_hits: seed_phase_hits,
                dead_events: FxHashMap::default(),
            },
        ));
    }

    let max_threads = worker_count();

    if config.iterations < PARALLEL_MIN_FUZZ_ITERS || max_threads <= 1 {
        let mut trace: Vec<M::Event> = Vec::with_capacity(config.max_steps);
        let mut local_states = 0usize;
        let mut local_transitions = 0usize;
        let mut local_max_branching = 0usize;
        let mut local_dead_events: FxHashMap<String, bool> = FxHashMap::default();
        let mut local_phase_hits = seed_phase_hits;
        let mut local_counters = vec![0u64; rules.transition_counters.len()];
        let mut local_maxima = seed_maxima;
        for iter_idx in 0..config.iterations {
            let (st, tr, mb) = run_fuzz_iteration(
                seeds,
                ctx,
                rules,
                events,
                config,
                iter_idx,
                &mut phases,
                &mut trace,
                &mut local_dead_events,
                &mut local_phase_hits,
                &mut local_counters,
                &mut local_maxima,
            )?;
            local_states += st;
            local_transitions += tr;
            if mb > local_max_branching {
                local_max_branching = mb;
            }
        }
        let reached_phases: Vec<MachinePhase<M>> = phases.iter().cloned().collect();
        let report = VerifyReport {
            states_explored: seeds.len() + local_states,
            transitions_checked: local_transitions,
            phases_covered: reached_phases.len(),
            exhaustive: false,
            used_state_key: false,
            reached_phases,
            dead_end_states: 0,
            max_branching: local_max_branching,
            counters: rules.build_counters_map(&local_counters),
            maxima: rules.build_maxima_map(&local_maxima),
            lints: Vec::new(),
            violation: None,
        };
        return Ok((
            report,
            phases,
            RunDiagnostics {
                phase_rule_hits: local_phase_hits,
                dead_events: local_dead_events,
            },
        ));
    }

    let workers = (config.iterations / 32).clamp(1, max_threads);
    let earliest_fail = AtomicUsize::new(usize::MAX);
    let best_failure: Mutex<Option<(usize, usize, RawViolation<M>)>> = Mutex::new(None);
    let earliest_ref = &earliest_fail;
    let best_ref = &best_failure;

    struct FuzzWorkerOutput<P> {
        states: usize,
        transitions: usize,
        max_branching: usize,
        counters: Vec<u64>,
        maxima: Vec<u64>,
        phases: FxHashSet<P>,
        dead_events: FxHashMap<String, bool>,
        phase_hits: Vec<bool>,
    }

    let worker_stats: Vec<FuzzWorkerOutput<MachinePhase<M>>> = thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|worker_id| {
                scope.spawn(move || {
                    let mut local_phases: FxHashSet<MachinePhase<M>> = FxHashSet::default();
                    let mut trace: Vec<M::Event> = Vec::with_capacity(config.max_steps);
                    let mut local_states = 0usize;
                    let mut local_transitions = 0usize;
                    let mut local_max_branching = 0usize;
                    let mut local_dead_events: FxHashMap<String, bool> = FxHashMap::default();
                    let mut local_phase_hits = rules.init_phase_hits();
                    let mut local_counters = vec![0u64; rules.transition_counters.len()];
                    let mut local_maxima = vec![0u64; rules.state_maxima.len()];

                    for iter_idx in (worker_id..config.iterations).step_by(workers) {
                        if iter_idx >= earliest_ref.load(Ordering::Acquire) {
                            break;
                        }
                        match run_fuzz_iteration(
                            seeds,
                            ctx,
                            rules,
                            events,
                            config,
                            iter_idx,
                            &mut local_phases,
                            &mut trace,
                            &mut local_dead_events,
                            &mut local_phase_hits,
                            &mut local_counters,
                            &mut local_maxima,
                        ) {
                            Ok((st, tr, mb)) => {
                                local_states += st;
                                local_transitions += tr;
                                if mb > local_max_branching {
                                    local_max_branching = mb;
                                }
                            }
                            Err((seed_idx, violation)) => {
                                earliest_ref.fetch_min(iter_idx, Ordering::AcqRel);
                                let mut slot = best_ref.lock().unwrap_or_else(|e| e.into_inner());
                                if slot
                                    .as_ref()
                                    .is_none_or(|(best_idx, _, _)| iter_idx < *best_idx)
                                {
                                    *slot = Some((
                                        iter_idx,
                                        seed_idx,
                                        RawViolation::from_violation(*violation),
                                    ));
                                }
                                break;
                            }
                        }
                    }

                    FuzzWorkerOutput {
                        states: local_states,
                        transitions: local_transitions,
                        max_branching: local_max_branching,
                        counters: local_counters,
                        maxima: local_maxima,
                        phases: local_phases,
                        dead_events: local_dead_events,
                        phase_hits: local_phase_hits,
                    }
                })
            })
            .collect();

        handles
            .into_iter()
            .map(|handle| handle.join().expect("parallel fuzz worker panicked"))
            .collect()
    });

    if let Some((_iter_idx, seed_idx, raw_violation)) =
        best_failure.into_inner().unwrap_or_else(|e| e.into_inner())
    {
        return Err((seed_idx, raw_violation.into_violation()));
    }

    let mut states_explored = seeds.len();
    let mut transitions_checked = 0usize;
    let mut max_branching = 0usize;
    let mut total_counters = vec![0u64; rules.transition_counters.len()];
    let mut total_maxima = seed_maxima;
    let mut diag = RunDiagnostics {
        phase_rule_hits: seed_phase_hits,
        dead_events: FxHashMap::default(),
    };

    for out in worker_stats {
        states_explored += out.states;
        transitions_checked += out.transitions;
        if out.max_branching > max_branching {
            max_branching = out.max_branching;
        }
        for (acc, val) in total_counters.iter_mut().zip(out.counters) {
            *acc += val;
        }
        for (acc, val) in total_maxima.iter_mut().zip(out.maxima) {
            if val > *acc {
                *acc = val;
            }
        }
        phases.extend(out.phases);
        diag.merge(RunDiagnostics {
            phase_rule_hits: out.phase_hits,
            dead_events: out.dead_events,
        });
    }

    let reached_phases: Vec<MachinePhase<M>> = phases.iter().cloned().collect();
    let report = VerifyReport {
        states_explored,
        transitions_checked,
        phases_covered: reached_phases.len(),
        exhaustive: false,
        used_state_key: false,
        reached_phases,
        dead_end_states: 0,
        max_branching,
        counters: rules.build_counters_map(&total_counters),
        maxima: rules.build_maxima_map(&total_maxima),
        lints: Vec::new(),
        violation: None,
    };
    Ok((report, phases, diag))
}
