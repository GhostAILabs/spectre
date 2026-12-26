use core::hash::Hash;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};

use crate::{HasPhase, Machine, MachinePhase};

use super::super::super::rules::RuleSet;
use super::super::bfs::{BfsConfig, VisitedTable};
use super::super::fxhash::{FxHashMap, FxHashSet};
use super::{NodeRef, RawViolation, ShardedNode, ShardedParent, TrackingFlags, shard_index};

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
pub(super) struct WaveBarrier {
    total: usize,
    state: Mutex<BarrierState>,
    cvar: Condvar,
}

impl WaveBarrier {
    pub(super) fn new(total: usize) -> Self {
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

pub(super) struct BfsWorkerOutput<M: Machine> {
    pub(super) states_explored: usize,
    pub(super) transitions_explored: usize,
    pub(super) dead_end_states: usize,
    pub(super) max_branching: usize,
    pub(super) counters: Vec<u64>,
    pub(super) maxima: Vec<u64>,
    pub(super) dead_events: FxHashMap<String, bool>,
    pub(super) phase_hits: Vec<bool>,
    pub(super) phases: FxHashSet<MachinePhase<M>>,
    pub(super) nodes: Vec<ShardedNode<M::Event>>,
    pub(super) edges: Vec<(usize, usize, NodeRef)>,
    pub(super) target_nodes: Vec<Vec<usize>>,
    pub(super) violation: Option<(usize, M::Event, RawViolation<M>)>,
}

pub(super) type InboxBatch<M> = Vec<(
    usize,
    usize,
    usize,
    <M as Machine>::Event,
    <M as Machine>::State,
)>;

pub(super) struct ParallelSharedState<'a, M: Machine, F> {
    pub(super) ctx: &'a M::Ctx,
    pub(super) rules: &'a RuleSet<M>,
    pub(super) events: &'a F,
    pub(super) config: BfsConfig,
    pub(super) flags: &'a TrackingFlags,
    pub(super) workers: usize,
    pub(super) shard_cap: usize,
    pub(super) handoff_depth: usize,
    pub(super) inboxes: Vec<Mutex<InboxBatch<M>>>,
    pub(super) barrier: WaveBarrier,
    pub(super) violation_found: AtomicBool,
    pub(super) panicked: AtomicBool,
    pub(super) panic_payload: Mutex<Option<Box<dyn std::any::Any + Send>>>,
    pub(super) exhaustive: AtomicBool,
    pub(super) total_visited: AtomicUsize,
    pub(super) level_counts: [AtomicUsize; 2],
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
    transitions_explored: usize,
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
            target_nodes: vec![Vec::new(); rules.reachability_targets.len()],
            frontier,
            outboxes: (0..workers).map(|_| Vec::new()).collect(),
            incoming: Vec::new(),
            local_new: Vec::new(),
            states_explored: 0,
            transitions_explored: 0,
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
            transitions_explored: self.transitions_explored,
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
            let mut state_events = (shared.events)(state);
            if shared.rules.has_assumptions() {
                state_events.retain(|ev| shared.rules.check_assumptions(state, ev));
            }
            let n = state_events.len();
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
    let phase1 = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        for (node_idx, state) in local.frontier.drain(..) {
            if shared.violation_found.load(Ordering::Relaxed)
                || shared.panicked.load(Ordering::Relaxed)
            {
                break;
            }
            local.states_explored += 1;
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
            let mut state_events = (shared.events)(&state);
            if shared.rules.has_assumptions() {
                state_events.retain(|ev| shared.rules.check_assumptions(&state, ev));
            }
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
                local.transitions_explored += 1;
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
                for (t_idx, (_, pred)) in shared.rules.reachability_targets.iter().enumerate() {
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

pub(super) fn run_parallel_worker<M, F>(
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

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::thread;

    use super::WaveBarrier;

    #[test]
    fn wave_guard_drop_poisons_barrier_and_wakes_waiter() {
        let barrier = Arc::new(WaveBarrier::new(2));
        let b_clone = Arc::clone(&barrier);
        let waiter = thread::spawn(move || b_clone.wait());

        {
            let _guard = barrier.guard();
            // Dropping armed guard poisons the barrier and wakes the waiting peer.
        }

        assert!(
            !waiter.join().expect("waiter thread should not panic"),
            "waiter must observe poisoned barrier and return false"
        );
        // Subsequent waits also immediately observe poisoned state.
        assert!(!barrier.wait());
    }
}
