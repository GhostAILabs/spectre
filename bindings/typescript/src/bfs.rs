//! Batched breadth-first exploration driven through JS batch callbacks.

use std::collections::VecDeque;

use napi::{Env, JsFunction, JsObject, JsTypedArray, Result, TypedArrayType};
use spectre::verify::engine::shrink_trace_with_events;
use spectre::verify::{RuleSet, VerifyReport as SpectreVerifyReport, Violation, ViolationKind};

use crate::report::build_trace_steps_js;
use crate::runtime::{
    call_all_assumptions, call_events, call_is_terminal, call_phase, take_runtime_error,
};
use crate::{BFS_BATCH_SIZE, JsEvent, JsMachine, JsPhase, JsState};

struct DenseSet {
    bits: Vec<u64>,
    len: usize,
}

impl DenseSet {
    fn with_capacity(cap: usize) -> Self {
        Self {
            bits: vec![0; cap.div_ceil(64)],
            len: 0,
        }
    }

    #[inline]
    fn contains(&self, id: u32) -> bool {
        let idx = id as usize;
        let word = idx >> 6;
        word < self.bits.len() && (self.bits[word] & (1u64 << (idx & 63))) != 0
    }

    #[inline]
    fn insert(&mut self, id: u32) -> bool {
        let idx = id as usize;
        let word = idx >> 6;
        if word >= self.bits.len() {
            self.bits.resize(word + 1, 0);
        }
        let mask = 1u64 << (idx & 63);
        if (self.bits[word] & mask) != 0 {
            return false;
        }
        self.bits[word] |= mask;
        self.len += 1;
        true
    }

    #[inline]
    fn len(&self) -> usize {
        self.len
    }
}

struct BfsNode {
    seed_idx: usize,
    depth: usize,
    parent: Option<(usize, JsEvent)>,
}

fn reconstruct_trace(nodes: &[BfsNode], mut idx: usize, last_event: JsEvent) -> Vec<JsEvent> {
    let mut trace = Vec::with_capacity(nodes[idx].depth + 1);
    trace.push(last_event);
    while let Some((parent_idx, event)) = nodes[idx].parent {
        trace.push(event);
        idx = parent_idx;
    }
    trace.reverse();
    trace
}

fn parse_violation_kind(kind: &str) -> ViolationKind {
    match kind {
        "pre" | "PreCondition" => ViolationKind::PreCondition,
        "post" | "PostCondition" => ViolationKind::PostCondition,
        "liveness" | "Liveness" => ViolationKind::Liveness,
        _ => ViolationKind::Invariant,
    }
}

pub(crate) fn run_batched_bfs(
    env: Env,
    seeds: &[JsState],
    rules: &RuleSet<JsMachine>,
    assumption_names: &[String],
    expand_batch: &JsFunction,
    max_states: usize,
    max_depth: Option<usize>,
) -> Result<spectre::verify::VerifyResult<JsMachine>> {
    if seeds.is_empty() {
        let mut report = SpectreVerifyReport::default();
        report.exhaustive = true;
        report.assumptions = assumption_names.to_vec();
        return Ok(Ok(report));
    }

    for (seed_idx, seed) in seeds.iter().enumerate() {
        if let Err(mut violation) = rules.check_invariants(seed) {
            if let Some(err) = take_runtime_error() {
                return Err(err);
            }
            violation.seed_index = seed_idx;
            return Ok(Err(violation));
        }
    }

    if max_states == 0 {
        let mut report = SpectreVerifyReport::default();
        report.assumptions = assumption_names.to_vec();
        return Ok(Ok(report));
    }

    let initial_cap = max_states.min(4096);
    let mut visited = DenseSet::with_capacity(initial_cap);
    let mut phases = DenseSet::with_capacity(64);
    let mut reached_phases: Vec<JsPhase> = Vec::with_capacity(16);
    let mut nodes: Vec<BfsNode> = Vec::with_capacity(initial_cap);
    let mut queue: VecDeque<(usize, JsState)> = VecDeque::with_capacity(initial_cap.min(1024));
    let mut exhaustive = true;

    for (seed_idx, seed) in seeds.iter().enumerate() {
        if visited.len() < max_states {
            if visited.insert(seed.0) {
                let p = call_phase(seed);
                if let Some(err) = take_runtime_error() {
                    return Err(err);
                }
                if phases.insert(p.0) {
                    reached_phases.push(p);
                }
                let node_idx = nodes.len();
                nodes.push(BfsNode {
                    seed_idx,
                    depth: 0,
                    parent: None,
                });
                queue.push_back((node_idx, *seed));
            }
        } else if !visited.contains(seed.0) {
            exhaustive = false;
        }
    }

    let mut states_explored = 0usize;
    let mut transitions_explored = 0usize;
    let mut dead_end_states = 0usize;
    let mut max_branching = 0usize;
    let mut batch_nodes: Vec<usize> = Vec::with_capacity(BFS_BATCH_SIZE);
    let mut batch_state_ids: Vec<u32> = Vec::with_capacity(BFS_BATCH_SIZE);
    let mut batch_has_progress: Vec<bool> = Vec::with_capacity(BFS_BATCH_SIZE);
    let mut batch_event_counts: Vec<usize> = Vec::with_capacity(BFS_BATCH_SIZE);

    while !queue.is_empty() {
        // Handle any front states already at max_depth.
        if let Some(limit) = max_depth {
            let mut handled_at_limit = false;
            while let Some(&(node_idx, state)) = queue.front() {
                if nodes[node_idx].depth < limit {
                    break;
                }
                queue.pop_front();
                handled_at_limit = true;
                states_explored += 1;
                let mut evs = call_events(&state);
                if let Some(err) = take_runtime_error() {
                    return Err(err);
                }
                if !assumption_names.is_empty() {
                    evs.retain(|ev| call_all_assumptions(assumption_names, &state, ev));
                    if let Some(err) = take_runtime_error() {
                        return Err(err);
                    }
                }
                if evs.len() > max_branching {
                    max_branching = evs.len();
                }
                if evs.is_empty() {
                    let is_term = call_is_terminal(&state);
                    if let Some(err) = take_runtime_error() {
                        return Err(err);
                    }
                    if !is_term {
                        dead_end_states += 1;
                    }
                } else {
                    exhaustive = false;
                }
            }
            if handled_at_limit {
                continue;
            }
        }

        batch_nodes.clear();
        batch_state_ids.clear();
        while batch_nodes.len() < BFS_BATCH_SIZE {
            let Some(&(node_idx, state)) = queue.front() else {
                break;
            };
            if max_depth.is_some_and(|limit| nodes[node_idx].depth >= limit) {
                break;
            }
            queue.pop_front();
            batch_nodes.push(node_idx);
            batch_state_ids.push(state.0);
        }

        if batch_nodes.is_empty() {
            continue;
        }

        let mut bytes = Vec::with_capacity(batch_state_ids.len() * 4);
        for &id in &batch_state_ids {
            bytes.extend_from_slice(&id.to_ne_bytes());
        }
        let ab = env.create_arraybuffer_with_data(bytes)?;
        let js_ids = ab
            .into_raw()
            .into_typedarray(TypedArrayType::Uint32, batch_state_ids.len(), 0)?
            .into_unknown();

        let out = expand_batch.call(None, &[js_ids])?;

        if out.is_typedarray()? {
            states_explored += batch_nodes.len();
            batch_has_progress.clear();
            batch_has_progress.resize(batch_nodes.len(), false);
            batch_event_counts.clear();
            batch_event_counts.resize(batch_nodes.len(), 0);
            let ta = JsTypedArray::try_from(out)?;
            let ta_val = ta.into_value()?;
            let data: &[u32] = ta_val.as_ref();

            for &[batch_idx_u32, event_id_u32, next_id_u32, next_phase_id] in
                data.as_chunks::<4>().0
            {
                let batch_idx = batch_idx_u32 as usize;
                let event_id = JsEvent(event_id_u32);
                let next_id = JsState(next_id_u32);
                transitions_explored += 1;
                batch_event_counts[batch_idx] += 1;
                if next_id_u32 != batch_state_ids[batch_idx] {
                    batch_has_progress[batch_idx] = true;
                }

                let parent_node_idx = batch_nodes[batch_idx];
                let parent_seed_idx = nodes[parent_node_idx].seed_idx;
                let parent_depth = nodes[parent_node_idx].depth;

                if visited.len() < max_states {
                    if visited.insert(next_id.0) {
                        if phases.insert(next_phase_id) {
                            reached_phases.push(JsPhase(next_phase_id));
                        }
                        let next_idx = nodes.len();
                        nodes.push(BfsNode {
                            seed_idx: parent_seed_idx,
                            depth: parent_depth + 1,
                            parent: Some((parent_node_idx, event_id)),
                        });
                        queue.push_back((next_idx, next_id));
                    }
                } else if !visited.contains(next_id.0) {
                    if phases.insert(next_phase_id) {
                        reached_phases.push(JsPhase(next_phase_id));
                    }
                    exhaustive = false;
                }
            }

            for &count in &batch_event_counts {
                if count > max_branching {
                    max_branching = count;
                }
            }

            for (i, &has_progress) in batch_has_progress.iter().enumerate() {
                if !has_progress {
                    let is_term = call_is_terminal(&JsState(batch_state_ids[i]));
                    if let Some(err) = take_runtime_error() {
                        return Err(err);
                    }
                    if !is_term {
                        dead_end_states += 1;
                    }
                }
            }
        } else {
            let obj: JsObject = out.coerce_to_object()?;
            let batch_idx = obj.get_named_property::<u32>("batchIdx")? as usize;
            let event_id = JsEvent(obj.get_named_property::<u32>("eventId")?);
            let kind_str: String = obj.get_named_property("kind")?;
            let rule: String = obj.get_named_property("rule")?;
            let message: String = obj.get_named_property("message")?;
            let batch_transitions = obj.get_named_property::<u32>("batchTransitions")? as usize;
            let batch_phases: Vec<u32> = obj.get_named_property("batchPhases")?;
            for p_id in batch_phases {
                if phases.insert(p_id) {
                    reached_phases.push(JsPhase(p_id));
                }
            }

            let parent_node_idx = batch_nodes[batch_idx];
            let seed_idx = nodes[parent_node_idx].seed_idx;
            let trace = reconstruct_trace(&nodes, parent_node_idx, event_id);
            let orig_len = trace.len();
            let mut raw_violation = Violation::<JsMachine>::new(
                parse_violation_kind(&kind_str),
                rule,
                message,
                trace.clone(),
                JsState(batch_state_ids[batch_idx]),
            );
            raw_violation.seed_index = seed_idx;
            let mut shrunk =
                shrink_trace_with_events(rules, &seeds[seed_idx], &trace, &(), call_events)
                    .unwrap_or(raw_violation);
            shrunk.seed_index = seed_idx;
            if shrunk.trace.len() < orig_len {
                shrunk.shrunk_from = Some(orig_len);
            }
            shrunk.states_explored = states_explored + batch_idx + 1;
            shrunk.transitions_explored = transitions_explored + batch_transitions;
            shrunk.phases_reached = reached_phases.len();
            shrunk.reached_phases = reached_phases;
            shrunk.steps = build_trace_steps_js(&seeds[seed_idx], &shrunk.trace, shrunk.kind);
            if let Some(err) = take_runtime_error() {
                return Err(err);
            }
            return Ok(Err(Box::new(shrunk)));
        }
    }

    let mut lints = Vec::new();
    if !seeds.is_empty() && transitions_explored == 0 {
        let mut all_terminal = true;
        for seed in seeds {
            let is_term = call_is_terminal(seed);
            if let Some(err) = take_runtime_error() {
                return Err(err);
            }
            if !is_term {
                all_terminal = false;
                break;
            }
        }
        if !all_terminal {
            lints.push(spectre::verify::LintWarning::new(
                "empty_exploration",
                "0 transitions explored — check that your events generator returns events for the initial state",
            ));
        }
    }

    let mut report = SpectreVerifyReport::default();
    report.states_explored = states_explored;
    report.transitions_explored = transitions_explored;
    report.phases_reached = reached_phases.len();
    report.exhaustive = exhaustive;
    report.reached_phases = reached_phases;
    report.dead_end_states = dead_end_states;
    report.max_branching = max_branching;
    report.assumptions = assumption_names.to_vec();
    report.lints = lints;
    Ok(Ok(report))
}
