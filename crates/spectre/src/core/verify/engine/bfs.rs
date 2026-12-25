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
        states_explored: 0,
        transitions_explored: 0,
        phases_reached: 0,
        reached_phases: Vec::new(),
        assumptions: Vec::new(),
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

struct BfsState<M: Machine> {
    max_states: usize,
    check_liveness: bool,
    track_maxima: bool,
    phases: FxHashSet<MachinePhase<M>>,
    nodes: Vec<BfsNode<M::Event>>,
    queue: VecDeque<(usize, M::State)>,
    rev_edges: Vec<Vec<usize>>,
    target_nodes: Vec<Vec<usize>>,
    local_maxima: Vec<u64>,
    exhaustive: bool,
}

impl<M: Machine> BfsState<M> {
    fn new(config: BfsConfig, rules: &RuleSet<M>) -> Self {
        let check_liveness = rules.has_liveness_targets();
        let initial_cap = config.max_states.min(4096);
        Self {
            max_states: config.max_states,
            check_liveness,
            track_maxima: rules.has_state_maxima(),
            phases: FxHashSet::default(),
            nodes: Vec::with_capacity(initial_cap),
            queue: VecDeque::with_capacity(initial_cap.min(1024)),
            rev_edges: if check_liveness {
                Vec::with_capacity(initial_cap)
            } else {
                Vec::new()
            },
            target_nodes: vec![Vec::new(); rules.liveness_targets.len()],
            local_maxima: vec![0u64; rules.state_maxima.len()],
            exhaustive: true,
        }
    }

    #[inline]
    fn push_new_node(
        &mut self,
        state: M::State,
        phase: MachinePhase<M>,
        node: BfsNode<M::Event>,
        parent_rev_edge: Option<usize>,
        rules: &RuleSet<M>,
    ) -> usize {
        let idx = self.nodes.len();
        self.phases.insert(phase);
        self.nodes.push(node);
        if self.check_liveness {
            self.rev_edges.push(match parent_rev_edge {
                Some(parent) => vec![parent],
                None => Vec::new(),
            });
            for (t_idx, (_, pred)) in rules.liveness_targets.iter().enumerate() {
                if pred(&state) {
                    self.target_nodes[t_idx].push(idx);
                }
            }
        }
        self.queue.push_back((idx, state));
        idx
    }
}

trait BfsDeduper<M: Machine> {
    const USED_STATE_KEY: bool;

    fn visit_seed(
        &mut self,
        seed_idx: usize,
        seed: &M::State,
        rules: &RuleSet<M>,
        bfs: &mut BfsState<M>,
    ) -> Result<(), (usize, Box<Violation<M>>)>;

    fn visit_next(
        &mut self,
        node_idx: usize,
        event: M::Event,
        next: M::State,
        rules: &RuleSet<M>,
        bfs: &mut BfsState<M>,
    ) -> Result<(), (usize, Box<Violation<M>>)>;

    fn into_lints(self, rules: &RuleSet<M>) -> Vec<LintWarning>;
}

struct DirectDeduper<M: Machine> {
    visited: VisitedTable<M::State, usize>,
}

impl<M: Machine> DirectDeduper<M>
where
    M::State: Hash,
{
    fn new(initial_cap: usize, check_liveness: bool) -> Self {
        Self {
            visited: VisitedTable::with_capacity(initial_cap, check_liveness),
        }
    }
}

impl<M: Machine> BfsDeduper<M> for DirectDeduper<M>
where
    M::State: Hash,
{
    const USED_STATE_KEY: bool = false;

    #[inline]
    fn visit_seed(
        &mut self,
        seed_idx: usize,
        seed: &M::State,
        rules: &RuleSet<M>,
        bfs: &mut BfsState<M>,
    ) -> Result<(), (usize, Box<Violation<M>>)> {
        match &mut self.visited {
            VisitedTable::Set(set) => {
                if set.len() < bfs.max_states {
                    if set.insert(seed.clone()) {
                        bfs.push_new_node(
                            seed.clone(),
                            HasPhase::phase(seed),
                            BfsNode {
                                seed_idx,
                                depth: 0,
                                parent: None,
                            },
                            None,
                            rules,
                        );
                    }
                } else if !set.contains(seed) {
                    bfs.exhaustive = false;
                }
            }
            VisitedTable::Map(map) => {
                if !map.contains_key(seed) {
                    if map.len() < bfs.max_states {
                        let node_idx = bfs.nodes.len();
                        map.insert(seed.clone(), node_idx);
                        bfs.push_new_node(
                            seed.clone(),
                            HasPhase::phase(seed),
                            BfsNode {
                                seed_idx,
                                depth: 0,
                                parent: None,
                            },
                            None,
                            rules,
                        );
                    } else {
                        bfs.exhaustive = false;
                    }
                }
            }
        }
        Ok(())
    }

    #[inline]
    fn visit_next(
        &mut self,
        node_idx: usize,
        event: M::Event,
        next: M::State,
        rules: &RuleSet<M>,
        bfs: &mut BfsState<M>,
    ) -> Result<(), (usize, Box<Violation<M>>)> {
        let node_seed_idx = bfs.nodes[node_idx].seed_idx;
        let node_depth = bfs.nodes[node_idx].depth;
        match &mut self.visited {
            VisitedTable::Set(set) => {
                if set.len() < bfs.max_states {
                    if set.insert(next.clone()) {
                        let phase = HasPhase::phase(&next);
                        bfs.push_new_node(
                            next,
                            phase,
                            BfsNode {
                                seed_idx: node_seed_idx,
                                depth: node_depth + 1,
                                parent: Some((node_idx, event)),
                            },
                            Some(node_idx),
                            rules,
                        );
                    }
                } else if !set.contains(&next) {
                    bfs.phases.insert(HasPhase::phase(&next));
                    bfs.exhaustive = false;
                }
            }
            VisitedTable::Map(map) => {
                if let Some(&dst_idx) = map.get(&next) {
                    if dst_idx != node_idx {
                        bfs.rev_edges[dst_idx].push(node_idx);
                    }
                } else if map.len() < bfs.max_states {
                    let next_idx = bfs.nodes.len();
                    let phase = HasPhase::phase(&next);
                    map.insert(next.clone(), next_idx);
                    bfs.push_new_node(
                        next,
                        phase,
                        BfsNode {
                            seed_idx: node_seed_idx,
                            depth: node_depth + 1,
                            parent: Some((node_idx, event)),
                        },
                        Some(node_idx),
                        rules,
                    );
                } else {
                    bfs.phases.insert(HasPhase::phase(&next));
                    bfs.exhaustive = false;
                }
            }
        }
        Ok(())
    }

    fn into_lints(self, _rules: &RuleSet<M>) -> Vec<LintWarning> {
        Vec::new()
    }
}

struct KeyedDeduper<'a, M: Machine, F, K, KF> {
    visited: FxHashMap<K, usize>,
    node_reps: Vec<M::State>,
    node_target_masks: Vec<Vec<bool>>,
    liveness_key_mismatches: Vec<bool>,
    phase_key_mismatch: bool,
    terminal_key_mismatch: bool,
    behavioral_mismatch_msg: Option<String>,
    ctx: &'a M::Ctx,
    events: &'a F,
    state_key: &'a KF,
}

impl<'a, M, F, K, KF> KeyedDeduper<'a, M, F, K, KF>
where
    M: Machine,
    M::Event: core::fmt::Debug,
    M::Effect: core::fmt::Debug,
    F: Fn(&M::State) -> Vec<M::Event>,
    K: Eq + Hash,
    KF: Fn(&M::State) -> K,
{
    fn new(
        initial_cap: usize,
        rules: &RuleSet<M>,
        ctx: &'a M::Ctx,
        events: &'a F,
        state_key: &'a KF,
    ) -> Self {
        let check_liveness = rules.has_liveness_targets();
        Self {
            visited: FxHashMap::with_capacity_and_hasher(initial_cap, Default::default()),
            node_reps: Vec::with_capacity(initial_cap),
            node_target_masks: if check_liveness {
                Vec::with_capacity(initial_cap)
            } else {
                Vec::new()
            },
            liveness_key_mismatches: vec![false; rules.liveness_targets.len()],
            phase_key_mismatch: false,
            terminal_key_mismatch: false,
            behavioral_mismatch_msg: None,
            ctx,
            events,
            state_key,
        }
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn record_collision(
        &mut self,
        dst_idx: usize,
        candidate: &M::State,
        candidate_phase: &MachinePhase<M>,
        candidate_terminal: bool,
        seed_idx: usize,
        rules: &RuleSet<M>,
        check_liveness: bool,
        make_trace: impl FnOnce(M::Event) -> Vec<M::Event>,
    ) -> Result<(), (usize, Box<Violation<M>>)> {
        let rep = &self.node_reps[dst_idx];
        if *candidate_phase != HasPhase::phase(rep) {
            self.phase_key_mismatch = true;
        }
        if candidate_terminal != HasPhase::is_terminal(rep) {
            self.terminal_key_mismatch = true;
        }
        if check_liveness {
            for (t_idx, (_, pred)) in rules.liveness_targets.iter().enumerate() {
                if !self.liveness_key_mismatches[t_idx]
                    && pred(candidate) != self.node_target_masks[dst_idx][t_idx]
                {
                    self.liveness_key_mismatches[t_idx] = true;
                }
            }
        }
        if *candidate != *rep {
            match check_key_behavioral_congruence(
                rep,
                candidate,
                self.ctx,
                rules,
                self.events,
                self.state_key,
            ) {
                CongruenceOutcome::Congruent => {}
                CongruenceOutcome::Violation(ev, mut violation) => {
                    violation.trace = make_trace(ev);
                    violation.seed_index = seed_idx;
                    return Err((seed_idx, violation));
                }
                CongruenceOutcome::Mismatch(msg) => {
                    if self.behavioral_mismatch_msg.is_none() {
                        self.behavioral_mismatch_msg = Some(msg);
                    }
                }
            }
        }
        Ok(())
    }

    #[inline]
    fn record_new_rep(&mut self, state: &M::State, rules: &RuleSet<M>, check_liveness: bool) {
        self.node_reps.push(state.clone());
        if check_liveness {
            let mut mask = Vec::with_capacity(rules.liveness_targets.len());
            for (_, pred) in &rules.liveness_targets {
                mask.push(pred(state));
            }
            self.node_target_masks.push(mask);
        }
    }
}

impl<M, F, K, KF> BfsDeduper<M> for KeyedDeduper<'_, M, F, K, KF>
where
    M: Machine,
    M::Event: core::fmt::Debug,
    M::Effect: core::fmt::Debug,
    F: Fn(&M::State) -> Vec<M::Event>,
    K: Eq + Hash,
    KF: Fn(&M::State) -> K,
{
    const USED_STATE_KEY: bool = true;

    #[inline]
    fn visit_seed(
        &mut self,
        seed_idx: usize,
        seed: &M::State,
        rules: &RuleSet<M>,
        bfs: &mut BfsState<M>,
    ) -> Result<(), (usize, Box<Violation<M>>)> {
        if bfs.track_maxima {
            rules.record_state_maxima(&mut bfs.local_maxima, seed);
        }
        let key = (self.state_key)(seed);
        let seed_phase = HasPhase::phase(seed);
        let seed_terminal = HasPhase::is_terminal(seed);
        if let Some(&dst_idx) = self.visited.get(&key) {
            self.record_collision(
                dst_idx,
                seed,
                &seed_phase,
                seed_terminal,
                seed_idx,
                rules,
                bfs.check_liveness,
                |ev| vec![ev],
            )?;
        } else if self.visited.len() < bfs.max_states {
            let node_idx = bfs.nodes.len();
            self.visited.insert(key, node_idx);
            self.record_new_rep(seed, rules, bfs.check_liveness);
            bfs.push_new_node(
                seed.clone(),
                seed_phase,
                BfsNode {
                    seed_idx,
                    depth: 0,
                    parent: None,
                },
                None,
                rules,
            );
        } else {
            bfs.exhaustive = false;
        }
        Ok(())
    }

    #[inline]
    fn visit_next(
        &mut self,
        node_idx: usize,
        event: M::Event,
        next: M::State,
        rules: &RuleSet<M>,
        bfs: &mut BfsState<M>,
    ) -> Result<(), (usize, Box<Violation<M>>)> {
        let node_seed_idx = bfs.nodes[node_idx].seed_idx;
        let node_depth = bfs.nodes[node_idx].depth;
        if bfs.track_maxima {
            rules.record_state_maxima(&mut bfs.local_maxima, &next);
        }
        let next_key = (self.state_key)(&next);
        let next_phase = HasPhase::phase(&next);
        let next_terminal = HasPhase::is_terminal(&next);
        if let Some(&dst_idx) = self.visited.get(&next_key) {
            if bfs.check_liveness && dst_idx != node_idx {
                bfs.rev_edges[dst_idx].push(node_idx);
            }
            let nodes = &bfs.nodes;
            self.record_collision(
                dst_idx,
                &next,
                &next_phase,
                next_terminal,
                node_seed_idx,
                rules,
                bfs.check_liveness,
                |ev| {
                    let mut trace = reconstruct_trace(nodes, node_idx, event);
                    trace.push(ev);
                    trace
                },
            )?;
        } else if self.visited.len() < bfs.max_states {
            let next_idx = bfs.nodes.len();
            self.visited.insert(next_key, next_idx);
            self.record_new_rep(&next, rules, bfs.check_liveness);
            bfs.push_new_node(
                next,
                next_phase,
                BfsNode {
                    seed_idx: node_seed_idx,
                    depth: node_depth + 1,
                    parent: Some((node_idx, event)),
                },
                Some(node_idx),
                rules,
            );
        } else {
            bfs.phases.insert(next_phase);
            bfs.exhaustive = false;
        }
        Ok(())
    }

    fn into_lints(self, rules: &RuleSet<M>) -> Vec<LintWarning> {
        let mut lints = Vec::new();
        if self.phase_key_mismatch {
            lints.push(LintWarning {
                rule: "state_key_soundness".to_owned(),
                message: "state_key abstraction collided states with different phases; verification result may be unsound — include phase in state_key".to_owned(),
            });
        }
        if self.terminal_key_mismatch {
            lints.push(LintWarning {
                rule: "state_key_soundness".to_owned(),
                message: "state_key abstraction collided terminal and non-terminal states; verification result may be unsound — preserve terminal status in state_key".to_owned(),
            });
        }
        if let Some(msg) = self.behavioral_mismatch_msg {
            lints.push(LintWarning {
                rule: "state_key_soundness".to_owned(),
                message: msg,
            });
        }
        for (t_idx, (rule_name, _)) in rules.liveness_targets.iter().enumerate() {
            if self.liveness_key_mismatches[t_idx] {
                lints.push(LintWarning {
                    rule: rule_name.clone().into_owned(),
                    message: format!(
                        "state_key abstraction collided states that disagree on liveness target `{rule_name}`; liveness result may be unsound — refine state_key to preserve target predicate"
                    ),
                });
            }
        }
        lints
    }
}

fn verify_bfs_core<M, F, D>(
    seeds: &[M::State],
    ctx: &M::Ctx,
    rules: &RuleSet<M>,
    events: &F,
    config: BfsConfig,
    mut deduper: D,
) -> SeededRunResult<M>
where
    M: Machine,
    F: Fn(&M::State) -> Vec<M::Event>,
    D: BfsDeduper<M>,
{
    let mut bfs = BfsState::new(config, rules);

    for (seed_idx, seed) in seeds.iter().enumerate() {
        deduper.visit_seed(seed_idx, seed, rules, &mut bfs)?;
    }

    let mut states_explored = 0usize;
    let mut transitions_explored = 0usize;
    let mut dead_end_states = 0usize;
    let mut max_branching = 0usize;
    let track_dead_events = rules.tracks_dead_events();
    let track_vacuity = rules.tracks_vacuity();
    let track_counters = rules.has_transition_counters();
    let mut local_dead_events: FxHashMap<String, bool> = FxHashMap::default();
    let mut local_phase_hits = rules.init_phase_hits();
    let mut local_counters = vec![0u64; rules.transition_counters.len()];

    while let Some((node_idx, state)) = bfs.queue.pop_front() {
        states_explored += 1;
        if bfs.track_maxima {
            rules.record_state_maxima(&mut bfs.local_maxima, &state);
        }
        if track_vacuity {
            rules.record_state_vacuity(&mut local_phase_hits, &state);
        }
        let node_seed_idx = bfs.nodes[node_idx].seed_idx;
        let node_depth = bfs.nodes[node_idx].depth;

        if config.max_depth.is_some_and(|limit| node_depth >= limit) {
            let mut state_events = events(&state);
            if rules.has_assumptions() {
                state_events.retain(|ev| rules.check_assumptions(&state, ev));
            }
            if state_events.len() > max_branching {
                max_branching = state_events.len();
            }
            if state_events.is_empty() {
                if !HasPhase::is_terminal(&state) {
                    dead_end_states += 1;
                }
            } else {
                bfs.exhaustive = false;
            }
            continue;
        }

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
                    if track_dead_events {
                        rules.record_dead_event_local(&mut local_dead_events, &event, false);
                    }
                    continue;
                }
                Err(mut violation) => {
                    violation.trace = reconstruct_trace(&bfs.nodes, node_idx, event);
                    violation.seed_index = node_seed_idx;
                    violation.states_explored = states_explored;
                    violation.transitions_explored = transitions_explored;
                    violation.reached_phases = bfs.phases.into_iter().collect();
                    violation.phases_reached = violation.reached_phases.len();
                    return Err((node_seed_idx, violation));
                }
            };
            transitions_explored += 1;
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

            if let Err((seed_idx, mut violation)) =
                deduper.visit_next(node_idx, event, next, rules, &mut bfs)
            {
                violation.states_explored = states_explored;
                violation.transitions_explored = transitions_explored;
                violation.reached_phases = bfs.phases.into_iter().collect();
                violation.phases_reached = violation.reached_phases.len();
                return Err((seed_idx, violation));
            }
        }

        if !is_terminal && !has_progress {
            dead_end_states += 1;
        }
    }

    if bfs.check_liveness && bfs.exhaustive {
        for (t_idx, (rule_name, _)) in rules.liveness_targets.iter().enumerate() {
            if let Some(bad_idx) =
                find_non_reaching_state(bfs.nodes.len(), &bfs.rev_edges, &bfs.target_nodes[t_idx])
            {
                let seed_idx = bfs.nodes[bad_idx].seed_idx;
                let trace = reconstruct_trace_to_node(&bfs.nodes, bad_idx);
                let bad_state = replay_state::<M>(&seeds[seed_idx], ctx, &trace);
                let mut violation = make_liveness_violation(rule_name, seed_idx, trace, bad_state);
                violation.states_explored = states_explored;
                violation.transitions_explored = transitions_explored;
                violation.reached_phases = bfs.phases.into_iter().collect();
                violation.phases_reached = violation.reached_phases.len();
                return Err((seed_idx, violation));
            }
        }
    }

    let lints = deduper.into_lints(rules);
    let reached_phases: Vec<MachinePhase<M>> = bfs.phases.iter().cloned().collect();
    let report = VerifyReport {
        states_explored,
        transitions_explored,
        phases_reached: reached_phases.len(),
        exhaustive: bfs.exhaustive,
        used_state_key: D::USED_STATE_KEY,
        reached_phases,
        dead_end_states,
        max_branching,
        counters: rules.build_counters_map(&local_counters),
        maxima: rules.build_maxima_map(&bfs.local_maxima),
        assumptions: rules.assumption_names(),
        lints,
        violation: None,
        fuzz_only: false,
    };
    let diag = RunDiagnostics {
        phase_rule_hits: local_phase_hits,
        dead_events: local_dead_events,
    };
    Ok((report, bfs.phases, diag))
}

fn validate_bfs_preamble<M: Machine>(
    seeds: &[M::State],
    rules: &RuleSet<M>,
    config: BfsConfig,
    used_state_key: bool,
) -> Option<SeededRunResult<M>> {
    if seeds.is_empty() {
        return Some(Ok((
            VerifyReport {
                exhaustive: true,
                used_state_key,
                assumptions: rules.assumption_names(),
                ..VerifyReport::default()
            },
            FxHashSet::default(),
            RunDiagnostics::default(),
        )));
    }

    for (seed_idx, seed) in seeds.iter().enumerate() {
        if let Err(mut violation) = rules.check_invariants(seed) {
            violation.seed_index = seed_idx;
            return Some(Err((seed_idx, violation)));
        }
    }

    if config.max_states == 0 {
        return Some(Ok((
            VerifyReport {
                used_state_key,
                assumptions: rules.assumption_names(),
                ..VerifyReport::default()
            },
            FxHashSet::default(),
            RunDiagnostics::default(),
        )));
    }

    None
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
    if let Some(early) = validate_bfs_preamble(seeds, rules, config, false) {
        return early;
    }

    let deduper = DirectDeduper::new(config.max_states.min(4096), rules.has_liveness_targets());
    verify_bfs_core(seeds, ctx, rules, &events, config, deduper)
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
    M::Event: core::fmt::Debug,
    M::Effect: core::fmt::Debug,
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
                if !rep_fx.is_empty() && format!("{rep_fx:?}") != format!("{other_fx:?}") {
                    return Some(format!(
                        "state_key abstraction collided two distinct concrete states with the same key that disagree on 1-step behavior (event #{idx}: transitions emitted different effects, {rep_fx:?} vs {other_fx:?}); verification result may be unsound — refine state_key to distinguish these states"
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

    let mut other_events = events(other);
    let mut rep_events = events(rep);
    if rules.has_assumptions() {
        other_events.retain(|ev| rules.check_assumptions(other, ev));
        rep_events.retain(|ev| rules.check_assumptions(rep, ev));
    }

    let mut other_event_set: Vec<String> = other_events.iter().map(|e| format!("{e:?}")).collect();
    other_event_set.sort_unstable();
    other_event_set.dedup();
    let mut rep_event_set: Vec<String> = rep_events.iter().map(|e| format!("{e:?}")).collect();
    rep_event_set.sort_unstable();
    rep_event_set.dedup();

    for (idx, ev) in other_events.into_iter().enumerate() {
        let other_res = rules.check_step(other, &ev, ctx);
        if let Err(violation) = other_res {
            return CongruenceOutcome::Violation(ev, violation);
        }
        let rep_res = rules.check_step(rep, &ev, ctx);
        if let Some(msg) = compare_pair(idx, rep_res, other_res) {
            return CongruenceOutcome::Mismatch(msg);
        }
    }

    if rep_event_set != other_event_set {
        return CongruenceOutcome::Mismatch(format!(
            "state_key abstraction collided two distinct concrete states with the same key that disagree on 1-step behavior (colliding states enable different event sets: {rep_event_set:?} vs {other_event_set:?}); verification result may be unsound — refine state_key to distinguish these states"
        ));
    }

    for (idx, ev) in rep_events.into_iter().enumerate() {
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
    M::Event: core::fmt::Debug,
    M::Effect: core::fmt::Debug,
    F: Fn(&M::State) -> Vec<M::Event>,
    K: Eq + Hash,
    KF: Fn(&M::State) -> K,
{
    if let Some(early) = validate_bfs_preamble(seeds, rules, config, true) {
        return early;
    }

    let deduper = KeyedDeduper::new(config.max_states.min(4096), rules, ctx, &events, &state_key);
    verify_bfs_core(seeds, ctx, rules, &events, config, deduper)
}
