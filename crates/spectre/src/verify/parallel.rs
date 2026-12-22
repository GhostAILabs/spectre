use core::hash::{Hash, Hasher};
use std::borrow::Cow;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Barrier, Mutex};
use std::thread;

use crate::Machine;
use crate::fxhash::{FxHashSet, FxHasher};

use super::bfs::{BfsConfig, BfsNode, reconstruct_trace};
use super::fuzz::{FuzzOptions, MAX_CORPUS_SIZE, SplitMix64};
use super::report::{VerifyReport, Violation, ViolationKind};
use super::rules::{StepOutput, ensure};
use super::shrink::shrink_trace_with;
use super::{DEFAULT_AUTO_MAX_STATES, Mode, SeededRunResult, VerifyConfig};

const PARALLEL_MIN_FRONTIER: usize = 128;
const PARALLEL_MIN_FUZZ_ITERS: usize = 64;
const SPLITMIX_GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;

/// Thread-safe boxed closure type for a state invariant check.
type ParallelInvariantFn<M> =
    Box<dyn Fn(&<M as Machine>::State) -> Result<(), String> + Send + Sync>;

/// Thread-safe boxed closure type for a transition pre-condition check.
type ParallelPreConditionFn<M> =
    Box<dyn Fn(&<M as Machine>::State, &<M as Machine>::Event) -> Result<(), String> + Send + Sync>;

/// Thread-safe boxed closure type for a transition post-condition check.
type ParallelPostConditionFn<M> = Box<
    dyn Fn(
            &<M as Machine>::State,
            &<M as Machine>::Event,
            &<M as Machine>::State,
            &[<M as Machine>::Effect],
        ) -> Result<(), String>
        + Send
        + Sync,
>;

/// Thread-safe state invariant that must hold for every reachable state.
struct ParallelInvariant<M: Machine> {
    name: Cow<'static, str>,
    check: ParallelInvariantFn<M>,
}

/// Thread-safe pre-condition checked before a transition is executed.
struct ParallelPreCondition<M: Machine> {
    name: Cow<'static, str>,
    check: ParallelPreConditionFn<M>,
}

/// Thread-safe post-condition checked after a transition produces `(next_state, effects)`.
struct ParallelPostCondition<M: Machine> {
    name: Cow<'static, str>,
    check: ParallelPostConditionFn<M>,
}

/// Thread-safe collection of invariants, pre-conditions, and post-conditions for
/// multi-threaded verification with [`verify_parallel`].
pub struct ParallelRuleSet<M: Machine> {
    invariants: Vec<ParallelInvariant<M>>,
    pre_conditions: Vec<ParallelPreCondition<M>>,
    post_conditions: Vec<ParallelPostCondition<M>>,
}

impl<M: Machine> Default for ParallelRuleSet<M> {
    fn default() -> Self {
        Self::new()
    }
}

impl<M: Machine> ParallelRuleSet<M> {
    /// Create an empty thread-safe rule set.
    #[must_use]
    pub fn new() -> Self {
        Self {
            invariants: Vec::new(),
            pre_conditions: Vec::new(),
            post_conditions: Vec::new(),
        }
    }

    /// Add a state invariant.
    #[must_use]
    pub fn invariant<F, E>(mut self, name: impl Into<Cow<'static, str>>, check: F) -> Self
    where
        F: Fn(&M::State) -> Result<(), E> + Send + Sync + 'static,
        E: Into<String>,
    {
        self.invariants.push(ParallelInvariant {
            name: name.into(),
            check: Box::new(move |state| check(state).map_err(Into::into)),
        });
        self
    }

    /// Add a transition pre-condition.
    #[must_use]
    pub fn pre<F, E>(mut self, name: impl Into<Cow<'static, str>>, check: F) -> Self
    where
        F: Fn(&M::State, &M::Event) -> Result<(), E> + Send + Sync + 'static,
        E: Into<String>,
    {
        self.pre_conditions.push(ParallelPreCondition {
            name: name.into(),
            check: Box::new(move |state, event| check(state, event).map_err(Into::into)),
        });
        self
    }

    /// Add a transition pre-condition (alias for [`Self::pre`]).
    #[must_use]
    pub fn pre_condition<F, E>(self, name: impl Into<Cow<'static, str>>, check: F) -> Self
    where
        F: Fn(&M::State, &M::Event) -> Result<(), E> + Send + Sync + 'static,
        E: Into<String>,
    {
        self.pre(name, check)
    }

    /// Add a transition post-condition.
    #[must_use]
    pub fn post<F, E>(mut self, name: impl Into<Cow<'static, str>>, check: F) -> Self
    where
        F: Fn(&M::State, &M::Event, &M::State, &[M::Effect]) -> Result<(), E>
            + Send
            + Sync
            + 'static,
        E: Into<String>,
    {
        self.post_conditions.push(ParallelPostCondition {
            name: name.into(),
            check: Box::new(move |prev, event, next, effects| {
                check(prev, event, next, effects).map_err(Into::into)
            }),
        });
        self
    }

    /// Add a transition post-condition (alias for [`Self::post`]).
    #[must_use]
    pub fn post_condition<F, E>(self, name: impl Into<Cow<'static, str>>, check: F) -> Self
    where
        F: Fn(&M::State, &M::Event, &M::State, &[M::Effect]) -> Result<(), E>
            + Send
            + Sync
            + 'static,
        E: Into<String>,
    {
        self.post(name, check)
    }

    /// Add a post-condition enforcing that terminal states cannot mutate or emit effects.
    #[must_use]
    pub fn terminal_immutable(self) -> Self {
        self.post("terminal_immutable", |old, _ev, next, fx| {
            ensure(
                !M::is_terminal(old) || (next == old && fx.is_empty()),
                "terminal state mutated or emitted effects",
            )
        })
    }

    /// Add a state invariant forbidding the machine from reaching `phase`.
    #[must_use]
    pub fn forbid_phase(self, name: impl Into<Cow<'static, str>>, phase: M::Phase) -> Self
    where
        M::Phase: Send + Sync + 'static,
    {
        self.invariant(name, move |state| {
            ensure(M::phase(state) != phase, "reached forbidden phase")
        })
    }

    /// Add a post-condition enforcing that every phase transition `(old_phase, next_phase)`
    /// satisfies `allow`.
    #[must_use]
    pub fn allow_phase_transitions<F>(self, name: impl Into<Cow<'static, str>>, allow: F) -> Self
    where
        F: Fn(M::Phase, M::Phase) -> bool + Send + Sync + 'static,
    {
        self.post(name, move |old, _ev, next, _fx| {
            ensure(
                allow(M::phase(old), M::phase(next)),
                "disallowed phase transition",
            )
        })
    }

    /// Check all state invariants on `state`.
    pub fn check_invariants(&self, state: &M::State) -> Result<(), Violation<M>> {
        for inv in &self.invariants {
            if let Err(message) = (inv.check)(state) {
                return Err(Violation {
                    kind: ViolationKind::Invariant,
                    rule: inv.name.clone().into_owned(),
                    message,
                    trace: Vec::new(),
                    state: Box::new(state.clone()),
                    seed_index: 0,
                });
            }
        }
        Ok(())
    }

    /// Execute one transition and verify pre-conditions, post-conditions, and invariants.
    pub fn check_step(
        &self,
        state: &M::State,
        event: &M::Event,
        ctx: &M::Ctx,
    ) -> Result<StepOutput<M>, Violation<M>> {
        for pre in &self.pre_conditions {
            if let Err(message) = (pre.check)(state, event) {
                return Err(Violation {
                    kind: ViolationKind::PreCondition,
                    rule: pre.name.clone().into_owned(),
                    message,
                    trace: vec![event.clone()],
                    state: Box::new(state.clone()),
                    seed_index: 0,
                });
            }
        }

        let (next, effects) = M::transition(state, event, ctx);

        for post in &self.post_conditions {
            if let Err(message) = (post.check)(state, event, &next, &effects) {
                return Err(Violation {
                    kind: ViolationKind::PostCondition,
                    rule: post.name.clone().into_owned(),
                    message,
                    trace: vec![event.clone()],
                    state: Box::new(next),
                    seed_index: 0,
                });
            }
        }

        if let Err(mut violation) = self.check_invariants(&next) {
            violation.trace = vec![event.clone()];
            return Err(violation);
        }

        Ok((next, effects))
    }

    /// Replay `trace` from `init`, checking invariants and every step.
    ///
    /// On failure, returns the [`Violation`] with the exact prefix trace that triggered it.
    pub fn check_trace(
        &self,
        init: &M::State,
        trace: &[M::Event],
        ctx: &M::Ctx,
    ) -> Result<M::State, Violation<M>> {
        self.check_invariants(init)?;

        let mut state = init.clone();
        for (idx, event) in trace.iter().enumerate() {
            match self.check_step(&state, event, ctx) {
                Ok((next, _)) => state = next,
                Err(mut violation) => {
                    violation.trace = trace[..=idx].to_vec();
                    return Err(violation);
                }
            }
        }

        Ok(state)
    }
}

/// Multi-threaded verification of a [`Machine`] starting from a single initial state `init`.
///
/// Uses sharded, level-synchronous parallel frontier expansion for BFS (`Mode::Exhaustive` /
/// `Mode::Auto`) and partitioned multi-worker exploration for fuzzing (`Mode::Fuzz` /
/// `Mode::Auto` fallback). Any violation is automatically shrunk before being returned.
pub fn verify_parallel<M, F>(
    init: &M::State,
    ctx: &M::Ctx,
    rules: &ParallelRuleSet<M>,
    events: F,
    config: VerifyConfig,
) -> Result<VerifyReport, Violation<M>>
where
    M: Machine,
    M::State: Hash + Send + Sync,
    M::Event: Send + Sync,
    M::Ctx: Sync,
    M::Phase: Send + Sync,
    F: Fn(&M::State) -> Vec<M::Event> + Sync,
{
    verify_parallel_from_seeds(core::slice::from_ref(init), ctx, rules, events, config)
}

/// Multi-threaded verification of a [`Machine`] starting from one or more initial `seeds`.
///
/// Any violation is shrunk against its originating seed before being returned.
pub fn verify_parallel_from_seeds<M, F>(
    seeds: &[M::State],
    ctx: &M::Ctx,
    rules: &ParallelRuleSet<M>,
    events: F,
    config: VerifyConfig,
) -> Result<VerifyReport, Violation<M>>
where
    M: Machine,
    M::State: Hash + Send + Sync,
    M::Event: Send + Sync,
    M::Ctx: Sync,
    M::Phase: Send + Sync,
    F: Fn(&M::State) -> Vec<M::Event> + Sync,
{
    let shrink = |seed_idx: usize, violation: Violation<M>| {
        let mut shrunk = shrink_trace_with(
            |state, trace, c| rules.check_trace(state, trace, c),
            &seeds[seed_idx],
            &violation.trace,
            ctx,
        )
        .unwrap_or(violation);
        shrunk.seed_index = seed_idx;
        shrunk
    };

    match config.mode {
        Mode::Exhaustive { max_states } => {
            let bfs_cfg = BfsConfig {
                max_states,
                max_depth: config.max_depth,
            };
            match verify_bfs_parallel_seeds(seeds, ctx, rules, &events, bfs_cfg) {
                Ok((report, _phases)) => Ok(report),
                Err((seed_idx, violation)) => Err(shrink(seed_idx, violation)),
            }
        }
        Mode::Fuzz {
            iterations,
            max_steps,
            rng_seed,
        } => {
            let fuzz_opts = FuzzOptions {
                iterations,
                max_steps,
                rng_seed,
            };
            match verify_fuzz_parallel_seeds(seeds, ctx, rules, &events, fuzz_opts) {
                Ok((report, _phases)) => Ok(report),
                Err((seed_idx, violation)) => Err(shrink(seed_idx, violation)),
            }
        }
        Mode::Auto => {
            let bfs_cfg = BfsConfig {
                max_states: DEFAULT_AUTO_MAX_STATES,
                max_depth: config.max_depth,
            };
            let (bfs_report, bfs_phases) =
                match verify_bfs_parallel_seeds(seeds, ctx, rules, &events, bfs_cfg) {
                    Ok(res) => res,
                    Err((seed_idx, violation)) => return Err(shrink(seed_idx, violation)),
                };

            if bfs_report.exhaustive || seeds.is_empty() {
                return Ok(bfs_report);
            }

            let (fuzz_report, fuzz_phases) = match verify_fuzz_parallel_seeds(
                seeds,
                ctx,
                rules,
                &events,
                FuzzOptions::default(),
            ) {
                Ok(res) => res,
                Err((seed_idx, violation)) => return Err(shrink(seed_idx, violation)),
            };

            let phases_covered = bfs_phases.union(&fuzz_phases).count();
            Ok(VerifyReport {
                states_explored: bfs_report.states_explored + fuzz_report.states_explored,
                transitions_checked: bfs_report.transitions_checked
                    + fuzz_report.transitions_checked,
                phases_covered,
                exhaustive: false,
            })
        }
    }
}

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

struct BfsWorkerOutput<M: Machine> {
    states_explored: usize,
    transitions_checked: usize,
    phases: FxHashSet<M::Phase>,
    nodes: Vec<ShardedNode<M::Event>>,
    violation: Option<(usize, M::Event, Violation<M>)>,
}

type InboxBatch<M> = Vec<(
    usize,
    usize,
    usize,
    <M as Machine>::Event,
    <M as Machine>::State,
)>;

fn verify_bfs_parallel_seeds<M, F>(
    seeds: &[M::State],
    ctx: &M::Ctx,
    rules: &ParallelRuleSet<M>,
    events: &F,
    config: BfsConfig,
) -> SeededRunResult<M>
where
    M: Machine,
    M::State: Hash + Send + Sync,
    M::Event: Send + Sync,
    M::Ctx: Sync,
    M::Phase: Send + Sync,
    F: Fn(&M::State) -> Vec<M::Event> + Sync,
{
    if seeds.is_empty() {
        return Ok((
            VerifyReport {
                states_explored: 0,
                transitions_checked: 0,
                phases_covered: 0,
                exhaustive: true,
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

    let max_threads = worker_count();
    let initial_cap = config.max_states.min(4096);
    let mut visited: FxHashSet<M::State> =
        FxHashSet::with_capacity_and_hasher(initial_cap, Default::default());
    let mut phases: FxHashSet<M::Phase> = FxHashSet::default();
    let mut prefix_nodes: Vec<BfsNode<M::Event>> = Vec::with_capacity(initial_cap.min(1024));
    let mut frontier: Vec<(usize, M::State)> = Vec::with_capacity(initial_cap.min(512));
    let mut exhaustive_inline = true;

    for (seed_idx, seed) in seeds.iter().enumerate() {
        if visited.len() < config.max_states {
            if visited.insert(seed.clone()) {
                phases.insert(M::phase(seed));
                let node_idx = prefix_nodes.len();
                prefix_nodes.push(BfsNode {
                    seed_idx,
                    depth: 0,
                    parent: None,
                });
                frontier.push((node_idx, seed.clone()));
            }
        } else if !visited.contains(seed) {
            exhaustive_inline = false;
        }
    }

    let mut states_explored = 0usize;
    let mut transitions_checked = 0usize;
    let mut current_depth = 0usize;

    // Expand early / narrow BFS waves inline on the current thread so small machines
    // and early levels never pay thread-spawn overhead.
    while !frontier.is_empty() && (max_threads <= 1 || frontier.len() < PARALLEL_MIN_FRONTIER) {
        states_explored += frontier.len();

        if config.max_depth.is_some_and(|limit| current_depth >= limit) {
            if frontier.iter().any(|(_, state)| !events(state).is_empty()) {
                exhaustive_inline = false;
            }
            frontier.clear();
            break;
        }

        let mut next_frontier = Vec::new();
        for (node_idx, state) in frontier.drain(..) {
            let node_seed_idx = prefix_nodes[node_idx].seed_idx;
            for event in events(&state) {
                let (next, _effects) = match rules.check_step(&state, &event, ctx) {
                    Ok(res) => res,
                    Err(mut violation) => {
                        violation.trace = reconstruct_trace(&prefix_nodes, node_idx, event);
                        violation.seed_index = node_seed_idx;
                        return Err((node_seed_idx, violation));
                    }
                };
                transitions_checked += 1;

                if visited.len() < config.max_states {
                    if visited.insert(next.clone()) {
                        phases.insert(M::phase(&next));
                        let next_idx = prefix_nodes.len();
                        prefix_nodes.push(BfsNode {
                            seed_idx: node_seed_idx,
                            depth: current_depth + 1,
                            parent: Some((node_idx, event)),
                        });
                        next_frontier.push((next_idx, next));
                    }
                } else if !visited.contains(&next) {
                    phases.insert(M::phase(&next));
                    exhaustive_inline = false;
                }
            }
        }

        frontier = next_frontier;
        current_depth += 1;
    }

    if frontier.is_empty() {
        return Ok((
            VerifyReport {
                states_explored,
                transitions_checked,
                phases_covered: phases.len(),
                exhaustive: exhaustive_inline,
            },
            phases,
        ));
    }

    // Frontier reached PARALLEL_MIN_FRONTIER: hand off to sharded parallel BFS.
    let workers = (config.max_states / PARALLEL_MIN_FRONTIER).clamp(2, max_threads);
    let visited_count = visited.len();
    let handoff_frontier_count = frontier.len();
    let handoff_depth = current_depth;

    let shard_cap = (config.max_states / workers).clamp(64, 4096);
    let mut visited_shards: Vec<FxHashSet<M::State>> = (0..workers)
        .map(|_| FxHashSet::with_capacity_and_hasher(shard_cap, Default::default()))
        .collect();
    for state in visited {
        let s = shard_index(&state, workers);
        visited_shards[s].insert(state);
    }

    let mut frontier_shards: Vec<Vec<(usize, usize, M::State)>> =
        (0..workers).map(|_| Vec::new()).collect();
    for (prefix_idx, state) in frontier {
        let s = shard_index(&state, workers);
        let seed_idx = prefix_nodes[prefix_idx].seed_idx;
        frontier_shards[s].push((prefix_idx, seed_idx, state));
    }

    let inboxes: Vec<Mutex<InboxBatch<M>>> = (0..workers).map(|_| Mutex::new(Vec::new())).collect();
    let barrier = Barrier::new(workers);
    let violation_found = AtomicBool::new(false);
    let exhaustive = AtomicBool::new(exhaustive_inline);
    let total_visited = AtomicUsize::new(visited_count);
    let level_counts = [AtomicUsize::new(0), AtomicUsize::new(0)];
    level_counts[handoff_depth & 1].store(handoff_frontier_count, Ordering::Relaxed);

    let outputs: Vec<BfsWorkerOutput<M>> = thread::scope(|scope| {
        let handles: Vec<_> = visited_shards
            .into_iter()
            .zip(frontier_shards)
            .enumerate()
            .map(|(worker_id, (mut my_visited, my_frontier_seeds))| {
                let inboxes_ref = &inboxes;
                let barrier_ref = &barrier;
                let violation_ref = &violation_found;
                let exhaustive_ref = &exhaustive;
                let total_visited_ref = &total_visited;
                let level_counts_ref = &level_counts;

                scope.spawn(move || {
                    let mut my_phases: FxHashSet<M::Phase> = FxHashSet::default();
                    let mut nodes: Vec<ShardedNode<M::Event>> = Vec::with_capacity(shard_cap);
                    let mut my_frontier: Vec<(usize, M::State)> =
                        Vec::with_capacity(my_frontier_seeds.len().max(64));

                    for (prefix_idx, seed_idx, state) in my_frontier_seeds {
                        let node_idx = nodes.len();
                        nodes.push(ShardedNode {
                            seed_idx,
                            depth: handoff_depth,
                            parent: ShardedParent::Prefix(prefix_idx),
                        });
                        my_frontier.push((node_idx, state));
                    }

                    let mut outboxes: Vec<InboxBatch<M>> =
                        (0..workers).map(|_| Vec::new()).collect();
                    let mut incoming: InboxBatch<M> = Vec::new();
                    let mut local_states_explored = 0usize;
                    let mut local_transitions_checked = 0usize;
                    let mut depth = handoff_depth;
                    let mut my_violation: Option<(usize, M::Event, Violation<M>)> = None;

                    loop {
                        if level_counts_ref[depth & 1].load(Ordering::Acquire) == 0 {
                            break;
                        }

                        if config.max_depth.is_some_and(|limit| depth >= limit) {
                            local_states_explored += my_frontier.len();
                            if my_frontier
                                .iter()
                                .any(|(_, state)| !events(state).is_empty())
                            {
                                exhaustive_ref.store(false, Ordering::Relaxed);
                            }
                            break;
                        }

                        // Phase 1: expand owned frontier slice lock-free and hash-partition outputs.
                        local_states_explored += my_frontier.len();
                        for (node_idx, state) in my_frontier.drain(..) {
                            if violation_ref.load(Ordering::Relaxed) {
                                break;
                            }
                            let node_seed_idx = nodes[node_idx].seed_idx;
                            for event in events(&state) {
                                let (next, _effects) = match rules.check_step(&state, &event, ctx) {
                                    Ok(res) => res,
                                    Err(violation) => {
                                        violation_ref.store(true, Ordering::Release);
                                        my_violation = Some((node_idx, event, violation));
                                        break;
                                    }
                                };
                                local_transitions_checked += 1;
                                let target = shard_index(&next, workers);
                                outboxes[target].push((
                                    worker_id,
                                    node_idx,
                                    node_seed_idx,
                                    event,
                                    next,
                                ));
                            }
                            if my_violation.is_some() {
                                break;
                            }
                        }

                        if !violation_ref.load(Ordering::Relaxed) {
                            for (target, batch) in outboxes.iter_mut().enumerate() {
                                if !batch.is_empty() {
                                    inboxes_ref[target]
                                        .lock()
                                        .expect("parallel BFS inbox poisoned")
                                        .extend(batch.drain(..));
                                }
                            }
                        } else {
                            for batch in &mut outboxes {
                                batch.clear();
                            }
                        }

                        // Synchronize end of Phase 1 before draining inboxes.
                        barrier_ref.wait();

                        if violation_ref.load(Ordering::Acquire) {
                            break;
                        }

                        // Reset the consumed level counter once all workers have passed Barrier 1.
                        if worker_id == 0 {
                            level_counts_ref[depth & 1].store(0, Ordering::Relaxed);
                        }

                        // Phase 2: drain own inbox and deduplicate into owned shard lock-free.
                        incoming.clear();
                        core::mem::swap(
                            &mut incoming,
                            &mut *inboxes_ref[worker_id]
                                .lock()
                                .expect("parallel BFS inbox poisoned"),
                        );

                        let mut local_quota = 0usize;
                        for (parent_shard, parent_idx, seed_idx, event, next) in incoming.drain(..)
                        {
                            if my_visited.contains(&next) {
                                continue;
                            }

                            if local_quota == 0 {
                                local_quota = loop {
                                    let cur = total_visited_ref.load(Ordering::Relaxed);
                                    if cur >= config.max_states {
                                        break 0;
                                    }
                                    let want =
                                        ((config.max_states - cur) / (workers * 2)).clamp(1, 64);
                                    if total_visited_ref
                                        .compare_exchange_weak(
                                            cur,
                                            cur + want,
                                            Ordering::Relaxed,
                                            Ordering::Relaxed,
                                        )
                                        .is_ok()
                                    {
                                        break want;
                                    }
                                };
                            }

                            if local_quota > 0 {
                                local_quota -= 1;
                                my_visited.insert(next.clone());
                                my_phases.insert(M::phase(&next));
                                let next_idx = nodes.len();
                                nodes.push(ShardedNode {
                                    seed_idx,
                                    depth: depth + 1,
                                    parent: ShardedParent::Shard(parent_shard, parent_idx, event),
                                });
                                my_frontier.push((next_idx, next));
                            } else {
                                my_phases.insert(M::phase(&next));
                                exhaustive_ref.store(false, Ordering::Relaxed);
                            }
                        }

                        if local_quota > 0 {
                            total_visited_ref.fetch_sub(local_quota, Ordering::Relaxed);
                        }

                        if !my_frontier.is_empty() {
                            level_counts_ref[(depth + 1) & 1]
                                .fetch_add(my_frontier.len(), Ordering::Release);
                        }

                        // Synchronize end of Phase 2 so level_counts[(depth + 1) & 1] is final.
                        barrier_ref.wait();
                        depth += 1;
                    }

                    BfsWorkerOutput {
                        states_explored: local_states_explored,
                        transitions_checked: local_transitions_checked,
                        phases: my_phases,
                        nodes,
                        violation: my_violation,
                    }
                })
            })
            .collect();

        handles
            .into_iter()
            .map(|handle| handle.join().expect("parallel BFS worker panicked"))
            .collect()
    });

    if outputs.iter().any(|out| out.violation.is_some()) {
        let mut all_nodes: Vec<Vec<ShardedNode<M::Event>>> =
            outputs.iter().map(|_| Vec::new()).collect();
        let mut first_violation: Option<(usize, usize, M::Event, Violation<M>)> = None;

        for (shard_id, out) in outputs.into_iter().enumerate() {
            all_nodes[shard_id] = out.nodes;
            if first_violation.is_none()
                && let Some((node_idx, event, violation)) = out.violation
            {
                first_violation = Some((shard_id, node_idx, event, violation));
            }
        }

        let (shard_id, node_idx, event, mut violation) =
            first_violation.expect("violation checked above");
        let seed_idx = all_nodes[shard_id][node_idx].seed_idx;
        violation.trace =
            reconstruct_sharded_trace(&prefix_nodes, &all_nodes, shard_id, node_idx, event);
        violation.seed_index = seed_idx;
        return Err((seed_idx, violation));
    }

    let extra_phase_hint: usize = outputs.iter().map(|out| out.phases.len()).sum();
    phases.reserve(extra_phase_hint);

    for out in outputs {
        states_explored += out.states_explored;
        transitions_checked += out.transitions_checked;
        phases.extend(out.phases);
    }

    let report = VerifyReport {
        states_explored,
        transitions_checked,
        phases_covered: phases.len(),
        exhaustive: exhaustive.load(Ordering::Relaxed),
    };
    Ok((report, phases))
}

type FuzzWorkerResult<M> =
    Result<(usize, usize, FxHashSet<<M as Machine>::Phase>), (usize, Violation<M>)>;

#[allow(clippy::too_many_arguments)]
fn run_fuzz_worker<M, F>(
    seeds: &[M::State],
    ctx: &M::Ctx,
    rules: &ParallelRuleSet<M>,
    events: &F,
    iterations: usize,
    max_steps: usize,
    rng_seed: u64,
    violation_found: &AtomicBool,
) -> FuzzWorkerResult<M>
where
    M: Machine,
    F: Fn(&M::State) -> Vec<M::Event>,
{
    let mut rng = SplitMix64::new(rng_seed);
    let mut phases: FxHashSet<M::Phase> = FxHashSet::default();
    let mut edges: FxHashSet<(M::Phase, M::Phase)> = FxHashSet::default();
    let mut corpus: Vec<(usize, M::State, Vec<M::Event>)> = Vec::with_capacity(seeds.len());
    for (seed_idx, seed) in seeds.iter().enumerate() {
        phases.insert(M::phase(seed));
        corpus.push((seed_idx, seed.clone(), Vec::new()));
    }
    let mut priority: VecDeque<usize> = VecDeque::new();
    let mut trace: Vec<M::Event> = Vec::with_capacity(max_steps);

    let mut states_explored = 0usize;
    let mut transitions_checked = 0usize;

    for _ in 0..iterations {
        if violation_found.load(Ordering::Relaxed) {
            break;
        }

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

        for _ in 0..max_steps {
            let mut candidates = events(&state);
            if candidates.is_empty() {
                break;
            }

            let event = candidates.swap_remove(rng.gen_index(candidates.len()));

            let (next, _effects) = match rules.check_step(&state, &event, ctx) {
                Ok(res) => res,
                Err(mut violation) => {
                    violation_found.store(true, Ordering::Relaxed);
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

    Ok((states_explored, transitions_checked, phases))
}

fn verify_fuzz_parallel_seeds<M, F>(
    seeds: &[M::State],
    ctx: &M::Ctx,
    rules: &ParallelRuleSet<M>,
    events: &F,
    config: FuzzOptions,
) -> SeededRunResult<M>
where
    M: Machine,
    M::State: Send + Sync,
    M::Event: Send + Sync,
    M::Ctx: Sync,
    M::Phase: Send + Sync,
    F: Fn(&M::State) -> Vec<M::Event> + Sync,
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

    let mut phases: FxHashSet<M::Phase> = FxHashSet::default();
    for seed in seeds {
        phases.insert(M::phase(seed));
    }

    if config.iterations == 0 {
        return Ok((
            VerifyReport {
                states_explored: seeds.len(),
                transitions_checked: 0,
                phases_covered: phases.len(),
                exhaustive: false,
            },
            phases,
        ));
    }

    let max_threads = worker_count();
    let violation_found = AtomicBool::new(false);

    if config.iterations < PARALLEL_MIN_FUZZ_ITERS || max_threads <= 1 {
        let (local_states, local_transitions, local_phases) = run_fuzz_worker(
            seeds,
            ctx,
            rules,
            events,
            config.iterations,
            config.max_steps,
            config.rng_seed,
            &violation_found,
        )?;
        phases.extend(local_phases);
        let report = VerifyReport {
            states_explored: seeds.len() + local_states,
            transitions_checked: local_transitions,
            phases_covered: phases.len(),
            exhaustive: false,
        };
        return Ok((report, phases));
    }

    let workers = (config.iterations / 32).clamp(1, max_threads);
    let base_iters = config.iterations / workers;
    let rem_iters = config.iterations % workers;
    let violation_ref = &violation_found;

    let results: Vec<FuzzWorkerResult<M>> = thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|worker_id| {
                let iters = base_iters + usize::from(worker_id < rem_iters);
                let worker_seed = config
                    .rng_seed
                    .wrapping_add((worker_id as u64).wrapping_mul(SPLITMIX_GAMMA));
                scope.spawn(move || {
                    run_fuzz_worker(
                        seeds,
                        ctx,
                        rules,
                        events,
                        iters,
                        config.max_steps,
                        worker_seed,
                        violation_ref,
                    )
                })
            })
            .collect();

        handles
            .into_iter()
            .map(|handle| handle.join().expect("parallel fuzz worker panicked"))
            .collect()
    });

    let mut states_explored = seeds.len();
    let mut transitions_checked = 0usize;

    for res in results {
        let (local_states, local_transitions, local_phases) = res?;
        states_explored += local_states;
        transitions_checked += local_transitions;
        phases.extend(local_phases);
    }

    let report = VerifyReport {
        states_explored,
        transitions_checked,
        phases_covered: phases.len(),
        exhaustive: false,
    };
    Ok((report, phases))
}
