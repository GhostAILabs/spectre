use std::collections::VecDeque;

use pyo3::prelude::*;
use pyo3::types::{PyList, PyString, PyTuple};
use spectre::verify::{
    VerifyReport as SpectreVerifyReport, Violation as SpectreViolation, ViolationKind,
};

use crate::convert::{DenseSet, InternedVal, PyMachine, PyVerifyContext, get_batch_helpers};
use crate::rules::{NamedRule, PostRule, interpret_rule_result};

const BFS_BATCH_SIZE: usize = 256;

pub(super) struct BfsFailure {
    pub(super) seed_idx: usize,
    pub(super) violation: SpectreViolation<PyMachine>,
    pub(super) states_explored: usize,
    pub(super) transitions_explored: usize,
    pub(super) phases_reached: usize,
}

struct BfsNode {
    seed_idx: usize,
    depth: usize,
    parent: Option<(usize, InternedVal)>,
}

fn reconstruct_trace(
    nodes: &[BfsNode],
    mut idx: usize,
    last_event: InternedVal,
) -> Vec<InternedVal> {
    let mut trace = Vec::with_capacity(nodes[idx].depth + 1);
    trace.push(last_event);
    while let Some((parent_idx, event)) = nodes[idx].parent {
        trace.push(event);
        idx = parent_idx;
    }
    trace.reverse();
    trace
}

fn parse_violation_kind_py(kind: &str) -> ViolationKind {
    match kind {
        "pre" | "pre_condition" => ViolationKind::PreCondition,
        "post" | "post_condition" => ViolationKind::PostCondition,
        "liveness" => ViolationKind::Liveness,
        _ => ViolationKind::Invariant,
    }
}

fn make_py_rule_list<'py>(py: Python<'py>, rules: &[NamedRule]) -> PyResult<Bound<'py, PyList>> {
    let list = PyList::empty(py);
    for r in rules {
        let pair = PyTuple::new(
            py,
            [
                PyString::new(py, &r.name).into_any(),
                r.callback.bind(py).clone(),
            ],
        )?;
        list.append(pair)?;
    }
    Ok(list)
}

fn make_py_post_rule_list<'py>(
    py: Python<'py>,
    rules: &[PostRule],
) -> PyResult<Bound<'py, PyList>> {
    let list = PyList::empty(py);
    for r in rules {
        let triple = PyTuple::new(
            py,
            [
                PyString::new(py, &r.name).into_any(),
                r.callback.bind(py).clone(),
                r.accepted_only.into_pyobject(py)?.to_owned().into_any(),
            ],
        )?;
        list.append(triple)?;
    }
    Ok(list)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_batched_bfs_py(
    py: Python<'_>,
    ctx: &mut PyVerifyContext,
    seeds: &[InternedVal],
    events_fn: &Bound<'_, PyAny>,
    transition_fn: &Bound<'_, PyAny>,
    phase_fn: &Bound<'_, PyAny>,
    assume_rules: &[NamedRule],
    inv_rules: &[NamedRule],
    pre_rules: &[NamedRule],
    post_rules: &[PostRule],
    max_states: usize,
    max_depth: Option<usize>,
) -> PyResult<Result<SpectreVerifyReport<PyMachine>, BfsFailure>> {
    let assumption_names: Vec<String> = assume_rules.iter().map(|r| r.name.clone()).collect();
    if seeds.is_empty() {
        let mut report = SpectreVerifyReport::default();
        report.exhaustive = true;
        report.assumptions = assumption_names;
        return Ok(Ok(report));
    }

    // Check invariants on all seeds first (matching crates/spectre/src/verify/bfs.rs).
    for (seed_idx, &seed) in seeds.iter().enumerate() {
        let py_seed = ctx.id_to_py[seed.0].bind(py);
        for rule in inv_rules {
            let out = rule.callback.bind(py).call1((py_seed,))?;
            if let Err(message) = interpret_rule_result(&rule.name, &out)? {
                let mut violation = SpectreViolation::new(
                    ViolationKind::Invariant,
                    rule.name.clone(),
                    message,
                    Vec::new(),
                    seed,
                );
                violation.seed_index = seed_idx;
                return Ok(Err(BfsFailure {
                    seed_idx,
                    violation,
                    states_explored: 0,
                    transitions_explored: 0,
                    phases_reached: 0,
                }));
            }
        }
    }

    if max_states == 0 {
        let mut report = SpectreVerifyReport::default();
        report.assumptions = assumption_names;
        return Ok(Ok(report));
    }

    let helpers = get_batch_helpers(py)?;
    let has_rules = !assume_rules.is_empty()
        || !inv_rules.is_empty()
        || !pre_rules.is_empty()
        || !post_rules.is_empty();
    let py_assume = if has_rules {
        Some(make_py_rule_list(py, assume_rules)?)
    } else {
        None
    };
    let py_pre = if has_rules {
        Some(make_py_rule_list(py, pre_rules)?)
    } else {
        None
    };
    let py_post = if has_rules {
        Some(make_py_post_rule_list(py, post_rules)?)
    } else {
        None
    };
    let py_inv = if has_rules {
        Some(make_py_rule_list(py, inv_rules)?)
    } else {
        None
    };

    let initial_cap = max_states.min(4096);
    let mut visited = DenseSet::with_capacity(initial_cap);
    let mut nodes: Vec<BfsNode> = Vec::with_capacity(initial_cap);
    let mut queue: VecDeque<(usize, InternedVal)> = VecDeque::with_capacity(initial_cap.min(1024));
    let mut exhaustive = true;

    let mut seed_phase_ids: Vec<InternedVal> = Vec::with_capacity(seeds.len());
    for (seed_idx, &seed) in seeds.iter().enumerate() {
        if visited.len() < max_states {
            if visited.insert(seed.0) {
                seed_phase_ids.push(seed);
                let node_idx = nodes.len();
                nodes.push(BfsNode {
                    seed_idx,
                    depth: 0,
                    parent: None,
                });
                queue.push_back((node_idx, seed));
            }
        } else if !visited.contains(seed.0) {
            exhaustive = false;
        }
    }

    if !seed_phase_ids.is_empty() {
        let py_states = PyList::new(
            py,
            seed_phase_ids.iter().map(|s| ctx.id_to_py[s.0].bind(py)),
        )?;
        let py_phases = helpers.eval_phases.bind(py).call1((py_states, phase_fn))?;
        let phase_list = py_phases.cast::<PyList>()?;
        for (&sid, py_phase) in seed_phase_ids.iter().zip(phase_list.iter()) {
            let phase_id = if py_phase.is(ctx.id_to_py[sid.0].bind(py)) {
                sid
            } else {
                ctx.intern_py(py, &py_phase)?
            };
            ctx.record_phase(phase_id);
        }
    }

    let mut states_explored = 0usize;
    let mut transitions_explored = 0usize;
    let mut dead_end_states = 0usize;
    let mut max_branching = 0usize;
    let mut batch_nodes: Vec<usize> = Vec::with_capacity(BFS_BATCH_SIZE);
    let mut batch_state_ids: Vec<InternedVal> = Vec::with_capacity(BFS_BATCH_SIZE);
    let mut new_phase_ids: Vec<InternedVal> = Vec::with_capacity(BFS_BATCH_SIZE * 2);

    while !queue.is_empty() {
        if let Some(limit) = max_depth {
            let mut handled_at_limit = false;
            while let Some(&(node_idx, state)) = queue.front() {
                if nodes[node_idx].depth < limit {
                    break;
                }
                queue.pop_front();
                handled_at_limit = true;
                states_explored += 1;
                let py_state = ctx.id_to_py[state.0].bind(py);
                let iterable = events_fn.call1((py_state,))?;
                let mut ev_count = 0usize;
                for item in iterable.try_iter()? {
                    let ev = item?;
                    let mut assumed = true;
                    for rule in assume_rules {
                        let out = rule.callback.bind(py).call1((py_state, &ev))?;
                        if interpret_rule_result(&rule.name, &out)?.is_err() {
                            assumed = false;
                            break;
                        }
                    }
                    if assumed {
                        ev_count += 1;
                    }
                }
                if ev_count > max_branching {
                    max_branching = ev_count;
                }
                if ev_count == 0 {
                    let is_term = match ctx.is_terminal {
                        Some(ref cb) => cb.bind(py).call1((py_state,))?.is_truthy()?,
                        None => false,
                    };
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
            batch_state_ids.push(state);
        }

        if batch_nodes.is_empty() {
            continue;
        }

        let py_batch = PyList::new(
            py,
            batch_state_ids.iter().map(|s| ctx.id_to_py[s.0].bind(py)),
        )?;
        let py_batch_keys = PyList::new(
            py,
            batch_state_ids
                .iter()
                .map(|s| PyString::new(py, &ctx.id_to_key[s.0])),
        )?;

        let (idxs_obj, evs_obj, nxts_obj) = if !has_rules {
            let res = helpers.expand_fast.bind(py).call1((
                py_batch,
                py_batch_keys,
                events_fn,
                transition_fn,
                helpers.check_unmutated.bind(py),
            ))?;
            let tuple = res.cast::<PyTuple>()?;
            (tuple.get_item(0)?, tuple.get_item(1)?, tuple.get_item(2)?)
        } else {
            let res = helpers.expand_rules.bind(py).call1((
                py_batch,
                py_batch_keys,
                events_fn,
                transition_fn,
                helpers.check_unmutated.bind(py),
                py_assume.as_ref().unwrap(),
                py_pre.as_ref().unwrap(),
                py_post.as_ref().unwrap(),
                py_inv.as_ref().unwrap(),
            ))?;
            let tuple = res.cast::<PyTuple>()?;
            let ok: bool = tuple.get_item(0)?.extract()?;
            if !ok {
                let batch_idx: usize = tuple.get_item(1)?.extract()?;
                let ev_py = tuple.get_item(2)?;
                let kind_str: String = tuple.get_item(3)?.extract()?;
                let rule_name: String = tuple.get_item(4)?.extract()?;
                let message: String = tuple.get_item(5)?.extract()?;
                let batch_transitions: usize = tuple.get_item(6)?.extract()?;
                let event_id = ctx.intern_py(py, &ev_py)?;
                let parent_node_idx = batch_nodes[batch_idx];
                let seed_idx = nodes[parent_node_idx].seed_idx;
                let trace = reconstruct_trace(&nodes, parent_node_idx, event_id);
                let mut violation = SpectreViolation::new(
                    parse_violation_kind_py(&kind_str),
                    rule_name,
                    message,
                    trace,
                    batch_state_ids[batch_idx],
                );
                violation.seed_index = seed_idx;
                return Ok(Err(BfsFailure {
                    seed_idx,
                    violation,
                    states_explored: states_explored + batch_idx + 1,
                    transitions_explored: transitions_explored + batch_transitions,
                    phases_reached: ctx.observed_phases.len(),
                }));
            }
            (tuple.get_item(1)?, tuple.get_item(2)?, tuple.get_item(3)?)
        };

        states_explored += batch_nodes.len();
        let counts_list = idxs_obj.cast::<PyList>()?;
        let evs_list = evs_obj.cast::<PyList>()?;
        let nxts_list = nxts_obj.cast::<PyList>()?;
        let n_trans = nxts_list.len();
        transitions_explored += n_trans;
        new_phase_ids.clear();

        let mut offset = 0usize;
        for (batch_idx, count_obj) in counts_list.iter().enumerate() {
            let count: usize = count_obj.extract()?;
            if count > max_branching {
                max_branching = count;
            }
            let parent_node_idx = batch_nodes[batch_idx];
            let state_id = batch_state_ids[batch_idx];
            let parent_seed_idx = nodes[parent_node_idx].seed_idx;
            let parent_depth = nodes[parent_node_idx].depth;
            let mut has_progress = false;

            for i in offset..(offset + count) {
                let nxt_py = nxts_list.get_item(i)?;
                let next_id = ctx.intern_py(py, &nxt_py)?;
                if next_id != state_id {
                    has_progress = true;
                }

                if visited.len() < max_states {
                    if visited.insert(next_id.0) {
                        let ev_py = evs_list.get_item(i)?;
                        let event_id = ctx.intern_py(py, &ev_py)?;
                        new_phase_ids.push(next_id);
                        let next_idx = nodes.len();
                        nodes.push(BfsNode {
                            seed_idx: parent_seed_idx,
                            depth: parent_depth + 1,
                            parent: Some((parent_node_idx, event_id)),
                        });
                        queue.push_back((next_idx, next_id));
                    }
                } else if !visited.contains(next_id.0) {
                    new_phase_ids.push(next_id);
                    exhaustive = false;
                }
            }

            if !has_progress {
                let is_term = match ctx.is_terminal {
                    Some(ref cb) => cb
                        .bind(py)
                        .call1((ctx.id_to_py[state_id.0].bind(py),))?
                        .is_truthy()?,
                    None => false,
                };
                if !is_term {
                    dead_end_states += 1;
                }
            }
            offset += count;
        }

        if !new_phase_ids.is_empty() {
            let py_new_states =
                PyList::new(py, new_phase_ids.iter().map(|s| ctx.id_to_py[s.0].bind(py)))?;
            let py_phases = helpers
                .eval_phases
                .bind(py)
                .call1((py_new_states, phase_fn))?;
            let phase_list = py_phases.cast::<PyList>()?;
            for (&sid, py_phase) in new_phase_ids.iter().zip(phase_list.iter()) {
                let phase_id = if py_phase.is(ctx.id_to_py[sid.0].bind(py)) {
                    sid
                } else {
                    ctx.intern_py(py, &py_phase)?
                };
                ctx.record_phase(phase_id);
            }
        }
    }

    let mut lints = Vec::new();
    if !seeds.is_empty() && transitions_explored == 0 {
        let all_terminal = match ctx.is_terminal {
            Some(ref cb) => {
                let mut all = true;
                for &sid in seeds {
                    if !cb
                        .bind(py)
                        .call1((ctx.id_to_py[sid.0].bind(py),))?
                        .is_truthy()?
                    {
                        all = false;
                        break;
                    }
                }
                all
            }
            None => false,
        };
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
    report.phases_reached = ctx.observed_phases.len();
    report.reached_phases = ctx.observed_phase_order.clone();
    report.exhaustive = exhaustive;
    report.dead_end_states = dead_end_states;
    report.max_branching = max_branching;
    report.assumptions = assumption_names;
    report.lints = lints;
    Ok(Ok(report))
}
