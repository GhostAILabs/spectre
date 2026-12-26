use std::collections::{BTreeMap, BTreeSet, VecDeque};

use pyo3::exceptions::{PyKeyError, PyRuntimeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyByteArray, PyBytes, PyDict, PyList, PyString, PyTuple};
use spectre::graph::PhaseGraph as SpectrePhaseGraph;
use spectre::verify::engine::{
    shrink_trace_with_events, verify as spectre_verify_from_seeds,
    verify_with_key as spectre_verify_from_seeds_with_key,
};
use spectre::verify::{
    LintWarning as SpectreLintWarning, VerifyConfig, VerifyReport as SpectreVerifyReport,
    Violation as SpectreViolation, ViolationKind,
};

use crate::convert::{
    ACTIVE_CTX, ContextGuard, DenseSet, InternedVal, PyMachine, PyVerifyContext, ensure_callable,
    get_batch_helpers, make_events_callback, make_state_key_callback,
};
use crate::report::{
    PyPhaseGraph, PyVerifyReport, build_py_trace_steps, finalize_verify_result, parse_fuzz_option,
};
use crate::rules::{
    EffectRequiresRule, NamedRule, PhaseRule, PostRule, PyAllowPhaseTransitionsRule,
    PyForbidPhaseRule, PyNeverRule, TransitionRule, build_ruleset, clone_effect_requires_rules,
    clone_named_rules, clone_phase_rules, clone_post_rules, clone_transition_rules,
    intern_phase_rules, intern_transition_rules, interpret_rule_result, parse_allowed_phases,
    validate_phase,
};
use crate::runner::{PyActorCore, check_py_invariants, next_runner_id};

const BFS_BATCH_SIZE: usize = 256;

struct BfsFailure {
    seed_idx: usize,
    violation: SpectreViolation<PyMachine>,
    states_explored: usize,
    transitions_explored: usize,
    phases_reached: usize,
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
        "reachability" => ViolationKind::Reachability,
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
fn run_batched_bfs_py(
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

/// `(event name, changed state or emitted effects)` for every event transitioned
/// under the active verification context, across all engine phases.
fn event_activity() -> Vec<(String, bool)> {
    ACTIVE_CTX.with(|slot| {
        slot.borrow().as_ref().map_or_else(Vec::new, |ctx| {
            ctx.event_activity
                .iter()
                .map(|(id, active)| (format!("{:?}", InternedVal(*id)), *active))
                .collect()
        })
    })
}

#[allow(clippy::too_many_arguments)]
fn verify_impl(
    py: Python<'_>,
    init: Option<Bound<'_, PyAny>>,
    seeds: Option<Bound<'_, PyAny>>,
    transition: Bound<'_, PyAny>,
    events: Bound<'_, PyAny>,
    phase: Bound<'_, PyAny>,
    is_terminal: Option<Bound<'_, PyAny>>,
    assume_rules: Vec<NamedRule>,
    inv_rules: Vec<NamedRule>,
    pre_rules: Vec<NamedRule>,
    post_rules: Vec<PostRule>,
    in_phase_rules: Vec<PhaseRule>,
    on_enter_rules: Vec<PhaseRule>,
    on_exit_rules: Vec<PhaseRule>,
    on_transition_rules: Vec<TransitionRule>,
    forbid_transition_rules: Vec<(Py<PyAny>, Py<PyAny>)>,
    no_effects_in_rules: Vec<Py<PyAny>>,
    forbid_effect_in_rules: Vec<PhaseRule>,
    effect_requires_rules: Vec<EffectRequiresRule>,
    terminal_immutable: bool,
    can_always_reach_terminal: bool,
    can_always_reach_rules: Vec<NamedRule>,
    count_transitions_rules: Vec<NamedRule>,
    track_max_rules: Vec<NamedRule>,
    max_states: usize,
    max_depth: Option<usize>,
    fuzz: Option<Bound<'_, PyAny>>,
    require_phases: Option<Py<PyList>>,
    warn_dead_ends: bool,
    warn_vacuous_rules: bool,
    warn_high_branching: Option<usize>,
    warn_dead_events: bool,
    expected_dead_events: Option<Vec<Py<PyAny>>>,
    lint_rules: Vec<NamedRule>,
    state_key: Option<Py<PyAny>>,
    fuzz_network: Option<spectre::Network>,
) -> PyResult<Py<PyVerifyReport>> {
    ensure_callable(&events, "events")?;
    let fuzz_opts = parse_fuzz_option(fuzz)?;
    if let Some(f) = fuzz_opts {
        if f.iterations == 0 {
            return Err(PyValueError::new_err("fuzz iterations must be >= 1"));
        }
        if f.max_steps == 0 {
            return Err(PyValueError::new_err("fuzz max_steps must be >= 1"));
        }
    }

    let mut ctx = PyVerifyContext::new(py, transition.clone(), phase.clone(), is_terminal)?;
    ctx.fuzz_network = fuzz_network;

    let mut seed_states = Vec::new();
    if let Some(init_obj) = init
        && !init_obj.is_none()
    {
        seed_states.push(ctx.intern_py(py, &init_obj)?);
    }
    if let Some(seeds_obj) = seeds
        && !seeds_obj.is_none()
    {
        for item in seeds_obj.try_iter()? {
            seed_states.push(ctx.intern_py(py, &item?)?);
        }
    }
    if seed_states.is_empty() {
        return Err(PyValueError::new_err(
            "verify() requires `init`, non-empty `seeds`, or both",
        ));
    }

    let in_phase_interned = intern_phase_rules(py, &mut ctx, in_phase_rules)?;
    let on_enter_interned = intern_phase_rules(py, &mut ctx, on_enter_rules)?;
    let on_exit_interned = intern_phase_rules(py, &mut ctx, on_exit_rules)?;
    let on_transition_interned = intern_transition_rules(py, &mut ctx, on_transition_rules)?;
    let forbid_transition_interned: Vec<(InternedVal, InternedVal)> = forbid_transition_rules
        .into_iter()
        .map(|(from_p, to_p)| {
            Ok((
                ctx.intern_py(py, from_p.bind(py))?,
                ctx.intern_py(py, to_p.bind(py))?,
            ))
        })
        .collect::<PyResult<_>>()?;
    let no_effects_in_interned: Vec<InternedVal> = no_effects_in_rules
        .into_iter()
        .map(|p| ctx.intern_py(py, p.bind(py)))
        .collect::<PyResult<_>>()?;
    let forbid_effect_in_interned = intern_phase_rules(py, &mut ctx, forbid_effect_in_rules)?;
    let use_rust_bfs = can_always_reach_terminal
        || terminal_immutable
        || !can_always_reach_rules.is_empty()
        || !count_transitions_rules.is_empty()
        || !track_max_rules.is_empty()
        || !in_phase_interned.is_empty()
        || !on_enter_interned.is_empty()
        || !on_exit_interned.is_empty()
        || !on_transition_interned.is_empty()
        || !forbid_transition_interned.is_empty()
        || !no_effects_in_interned.is_empty()
        || !forbid_effect_in_interned.is_empty()
        || !effect_requires_rules.is_empty()
        || warn_vacuous_rules
        || warn_high_branching.is_some()
        || warn_dead_events
        || state_key.is_some();

    let assumption_names: Vec<String> = assume_rules.iter().map(|r| r.name.clone()).collect();
    const MAX_PY_LABEL_DEPTH: usize = 32;
    const MAX_PY_LABEL_BYTES: usize = 1024;
    const MAX_PY_LABEL_NODES: usize = 128;
    struct PyLabelBudget {
        nodes_left: usize,
        bytes_left: usize,
        truncated: bool,
    }
    impl PyLabelBudget {
        fn new() -> Self {
            Self {
                nodes_left: MAX_PY_LABEL_NODES,
                bytes_left: MAX_PY_LABEL_BYTES,
                truncated: false,
            }
        }
        fn consume_node(&mut self) -> bool {
            if self.truncated {
                return false;
            }
            if self.nodes_left == 0 || self.bytes_left == 0 {
                self.truncated = true;
                return false;
            }
            self.nodes_left -= 1;
            true
        }
        fn push_str(&mut self, out: &mut String, s: &str) {
            if self.truncated {
                return;
            }
            if s.len() <= self.bytes_left {
                out.push_str(s);
                self.bytes_left -= s.len();
            } else {
                let mut cut = self.bytes_left.min(s.len());
                while cut > 0 && !s.is_char_boundary(cut) {
                    cut -= 1;
                }
                out.push_str(&s[..cut]);
                self.bytes_left = 0;
                self.truncated = true;
            }
        }
    }
    fn write_py_label_into(
        py: Python<'_>,
        obj: &Bound<'_, PyAny>,
        out: &mut String,
        seen: &mut std::collections::HashSet<usize>,
        depth: usize,
        quote_strings: bool,
        budget: &mut PyLabelBudget,
    ) {
        if !budget.consume_node() {
            return;
        }
        if let Ok(s) = obj.extract::<String>() {
            if quote_strings {
                let quoted = format!("{s:?}");
                budget.push_str(out, &quoted);
            } else {
                budget.push_str(out, &s);
            }
            return;
        }
        if obj.is_none() {
            budget.push_str(out, "None");
            return;
        }
        if let Ok(b) = obj.extract::<bool>() {
            budget.push_str(out, if b { "True" } else { "False" });
            return;
        }
        if let Ok(i) = obj.extract::<i128>() {
            let formatted = i.to_string();
            budget.push_str(out, &formatted);
            return;
        }
        if depth >= MAX_PY_LABEL_DEPTH {
            budget.push_str(out, "<max_depth>");
            return;
        }
        let ptr = obj.as_ptr() as usize;
        if let Ok(tuple) = obj.cast::<pyo3::types::PyTuple>() {
            if !seen.insert(ptr) {
                budget.push_str(out, "<cycle>");
                return;
            }
            budget.push_str(out, "(");
            for (idx, item) in tuple.iter().enumerate() {
                if budget.truncated {
                    break;
                }
                if idx > 0 {
                    budget.push_str(out, ", ");
                }
                write_py_label_into(py, &item, out, seen, depth + 1, true, budget);
            }
            if !budget.truncated {
                if tuple.len() == 1 {
                    budget.push_str(out, ",");
                }
                budget.push_str(out, ")");
            }
            seen.remove(&ptr);
            return;
        }
        if let Ok(list) = obj.cast::<pyo3::types::PyList>() {
            if !seen.insert(ptr) {
                budget.push_str(out, "<cycle>");
                return;
            }
            budget.push_str(out, "[");
            for (idx, item) in list.iter().enumerate() {
                if budget.truncated {
                    break;
                }
                if idx > 0 {
                    budget.push_str(out, ", ");
                }
                write_py_label_into(py, &item, out, seen, depth + 1, true, budget);
            }
            if !budget.truncated {
                budget.push_str(out, "]");
            }
            seen.remove(&ptr);
            return;
        }
        if let Ok(dict) = obj.cast::<pyo3::types::PyDict>() {
            if !seen.insert(ptr) {
                budget.push_str(out, "<cycle>");
                return;
            }
            let mut entries: Vec<(String, String)> =
                Vec::with_capacity(dict.len().min(MAX_PY_LABEL_NODES));
            for (k, v) in dict.iter() {
                if budget.truncated {
                    break;
                }
                let mut k_buf = String::new();
                write_py_label_into(py, &k, &mut k_buf, seen, depth + 1, true, budget);
                if budget.truncated {
                    break;
                }
                let mut v_buf = String::new();
                write_py_label_into(py, &v, &mut v_buf, seen, depth + 1, true, budget);
                if budget.truncated {
                    break;
                }
                entries.push((k_buf, v_buf));
            }
            if budget.truncated {
                use std::fmt::Write as _;
                let _ = write!(out, "{{<dict len={}>}}", dict.len());
            } else {
                entries.sort();
                out.push('{');
                for (idx, (k, v)) in entries.iter().enumerate() {
                    if idx > 0 {
                        out.push_str(", ");
                    }
                    out.push_str(k);
                    out.push_str(": ");
                    out.push_str(v);
                }
                out.push('}');
            }
            seen.remove(&ptr);
            return;
        }
        if let Ok(enum_mod) = py.import("enum")
            && let Ok(enum_cls) = enum_mod.getattr("Enum")
            && obj.is_instance(&enum_cls).unwrap_or(false)
            && let Ok(name) = obj.getattr("name").and_then(|n| n.extract::<String>())
        {
            let type_name = obj
                .get_type()
                .qualname()
                .and_then(|q| q.extract::<String>())
                .unwrap_or_default();
            if type_name.is_empty() {
                budget.push_str(out, &name);
            } else {
                let formatted = format!("{type_name}.{name}");
                budget.push_str(out, &formatted);
            }
            return;
        }
        let uses_default_repr = py
            .import("builtins")
            .and_then(|b| b.getattr("object"))
            .and_then(|o| o.getattr("__repr__"))
            .and_then(|obj_repr| {
                let ty_repr = obj.get_type().getattr("__repr__")?;
                Ok(ty_repr.is(&obj_repr))
            })
            .unwrap_or(true);
        if !uses_default_repr
            && let Ok(r) = obj.repr()
            && let Ok(raw) = r.extract::<String>()
        {
            let stripped = raw
                .strip_prefix('\'')
                .and_then(|s| s.strip_suffix('\''))
                .or_else(|| raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
                .unwrap_or(&raw);
            budget.push_str(out, stripped);
            return;
        }
        let fallback = obj
            .get_type()
            .qualname()
            .and_then(|q| q.extract::<String>())
            .unwrap_or_else(|_| "<phase>".to_owned());
        budget.push_str(out, &fallback);
    }
    fn format_py_label(py: Python<'_>, obj: &Bound<'_, PyAny>) -> String {
        let mut out = String::new();
        let mut seen = std::collections::HashSet::new();
        let mut budget = PyLabelBudget::new();
        write_py_label_into(py, obj, &mut out, &mut seen, 0, false, &mut budget);
        if budget.truncated {
            out.push_str("...");
        }
        out
    }
    let py_phase_label =
        |val: InternedVal| -> String { format_py_label(py, ctx.get_py(py, val).bind(py)) };
    let finite_events = events.cast::<PyStaticEvents>().ok().map(|s| {
        s.borrow()
            .events
            .bind(py)
            .iter()
            .map(|ev| format_py_label(py, &ev))
            .collect::<Vec<String>>()
    });
    let mut scope_reachability: Vec<String> = can_always_reach_rules
        .iter()
        .map(|r| r.name.clone())
        .collect();
    if can_always_reach_terminal {
        scope_reachability.push("can_always_reach_terminal".to_owned());
    }
    let mut scope_transitions: Vec<String> = pre_rules.iter().map(|r| r.name.clone()).collect();
    scope_transitions.extend(post_rules.iter().map(|r| r.name.clone()));
    scope_transitions.extend(effect_requires_rules.iter().map(|r| r.name.clone()));
    if terminal_immutable {
        scope_transitions.push("terminal_immutable".to_owned());
    }
    let mut scope_phase_rules = Vec::new();
    for r in &in_phase_interned {
        scope_phase_rules.push(format!("{}:{}", py_phase_label(r.phase), r.name));
    }
    for r in &on_enter_interned {
        scope_phase_rules.push(format!("enter({}):{}", py_phase_label(r.phase), r.name));
    }
    for r in &on_exit_interned {
        scope_phase_rules.push(format!("exit({}):{}", py_phase_label(r.phase), r.name));
    }
    for r in &on_transition_interned {
        scope_phase_rules.push(format!(
            "{}->{}:{}",
            py_phase_label(r.from_phase),
            py_phase_label(r.to_phase),
            r.name
        ));
    }
    for &(from, to) in &forbid_transition_interned {
        scope_phase_rules.push(format!(
            "{}->{}:forbid_transition",
            py_phase_label(from),
            py_phase_label(to)
        ));
    }
    for &phase_val in &no_effects_in_interned {
        scope_phase_rules.push(format!("{}:no_effects_in", py_phase_label(phase_val)));
    }
    for r in &forbid_effect_in_interned {
        scope_phase_rules.push(format!(
            "forbid_effect({}):{}",
            py_phase_label(r.phase),
            r.name
        ));
    }
    let mut scope_meta = crate::report::PyScopeMeta {
        max_states,
        max_depth: if max_states == 0 { None } else { max_depth },
        max_steps: None,
        finite_events,
        invariants: inv_rules.iter().map(|r| r.name.clone()).collect(),
        reachability: scope_reachability,
        transitions: scope_transitions,
        phase_rules: scope_phase_rules,
    };

    // Pure fuzz mode (max_states == 0 with fuzz enabled) skips BFS entirely.
    if let Some(f) = fuzz_opts
        && max_states == 0
    {
        scope_meta.max_steps = Some(f.max_steps);
        let guard = ContextGuard::install(ctx)?;
        let rules = build_ruleset(
            assume_rules,
            inv_rules,
            pre_rules,
            post_rules,
            in_phase_interned,
            on_enter_interned,
            on_exit_interned,
            on_transition_interned,
            forbid_transition_interned,
            no_effects_in_interned,
            forbid_effect_in_interned,
            effect_requires_rules,
            terminal_immutable,
            can_always_reach_terminal,
            can_always_reach_rules,
            count_transitions_rules,
            track_max_rules,
            warn_vacuous_rules,
            warn_high_branching,
            warn_dead_events,
        );
        let events_cb = make_events_callback(events.unbind());
        let result = spectre_verify_from_seeds(
            &seed_states,
            &(),
            &rules,
            &events_cb,
            VerifyConfig::fuzz(f.iterations, f.max_steps, f.rng_seed),
        );
        let ctx = guard
            .take_ctx()
            .ok_or_else(|| PyRuntimeError::new_err("Internal spectre context missing"))?;
        return finalize_verify_result(
            py,
            ctx,
            result,
            None,
            assumption_names,
            require_phases,
            warn_dead_ends,
            expected_dead_events,
            lint_rules,
            scope_meta,
        );
    }

    // Delegate phase-scoped rules, reachability, and stat trackers directly into Rust's `RuleSet` + `verify_from_seeds`.
    if use_rust_bfs {
        if max_states == 0 {
            let mut report = SpectreVerifyReport::default();
            report.assumptions = assumption_names.clone();
            if can_always_reach_terminal {
                report.lints.push(SpectreLintWarning::new(
                    "can_always_reach_terminal",
                    "skipped because exploration was not exhaustive",
                ));
            }
            for rule in &can_always_reach_rules {
                report.lints.push(SpectreLintWarning::new(
                    rule.name.clone(),
                    "skipped because exploration was not exhaustive",
                ));
            }
            return finalize_verify_result(
                py,
                ctx,
                Ok(report),
                None,
                assumption_names,
                require_phases,
                warn_dead_ends,
                expected_dead_events,
                lint_rules,
                scope_meta,
            );
        }

        let guard = ContextGuard::install(ctx)?;
        let rules = build_ruleset(
            assume_rules,
            inv_rules,
            pre_rules,
            post_rules,
            in_phase_interned,
            on_enter_interned,
            on_exit_interned,
            on_transition_interned,
            forbid_transition_interned,
            no_effects_in_interned,
            forbid_effect_in_interned,
            effect_requires_rules,
            terminal_immutable,
            can_always_reach_terminal,
            can_always_reach_rules,
            count_transitions_rules,
            track_max_rules,
            warn_vacuous_rules,
            warn_high_branching,
            warn_dead_events,
        );
        let mut bfs_cfg = VerifyConfig::exhaustive(max_states);
        if let Some(limit) = max_depth {
            bfs_cfg = bfs_cfg.with_max_depth(limit);
        }
        let events_cb = make_events_callback(events.unbind());
        let bfs_res = if let Some(sk_fn) = state_key {
            let sk_cb = make_state_key_callback(sk_fn);
            spectre_verify_from_seeds_with_key(
                &seed_states,
                &(),
                &rules,
                &events_cb,
                bfs_cfg,
                sk_cb,
            )
        } else {
            spectre_verify_from_seeds(&seed_states, &(), &rules, &events_cb, bfs_cfg)
        };
        let result = match bfs_res {
            Ok(bfs_report) if bfs_report.exhaustive || fuzz_opts.is_none() => Ok(bfs_report),
            Ok(bfs_report) => {
                let f = fuzz_opts.unwrap();
                scope_meta.max_steps = Some(f.max_steps);
                let fuzz_res = spectre_verify_from_seeds(
                    &seed_states,
                    &(),
                    &rules,
                    &events_cb,
                    VerifyConfig::fuzz(f.iterations, f.max_steps, f.rng_seed),
                );
                bfs_report.merge_auto(fuzz_res, event_activity)
            }
            Err(violation) => Err(violation),
        };
        let ctx = guard
            .take_ctx()
            .ok_or_else(|| PyRuntimeError::new_err("Internal spectre context missing"))?;
        return finalize_verify_result(
            py,
            ctx,
            result,
            None,
            assumption_names,
            require_phases,
            warn_dead_ends,
            expected_dead_events,
            lint_rules,
            scope_meta,
        );
    }

    let bfs_res = run_batched_bfs_py(
        py,
        &mut ctx,
        &seed_states,
        &events,
        &transition,
        &phase,
        &assume_rules,
        &inv_rules,
        &pre_rules,
        &post_rules,
        max_states,
        max_depth,
    )?;

    match bfs_res {
        Ok(bfs_report) if bfs_report.exhaustive || fuzz_opts.is_none() => finalize_verify_result(
            py,
            ctx,
            Ok(bfs_report),
            None,
            assumption_names,
            require_phases,
            warn_dead_ends,
            expected_dead_events,
            lint_rules,
            scope_meta,
        ),
        Ok(bfs_report) => {
            let f = fuzz_opts.unwrap();
            scope_meta.max_steps = Some(f.max_steps);
            let rules = build_ruleset(
                assume_rules,
                inv_rules,
                pre_rules,
                post_rules,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                false,
                false,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                false,
                None,
                false,
            );
            let guard = ContextGuard::install(ctx)?;
            let events_cb = make_events_callback(events.unbind());
            let fuzz_res = spectre_verify_from_seeds(
                &seed_states,
                &(),
                &rules,
                &events_cb,
                VerifyConfig::fuzz(f.iterations, f.max_steps, f.rng_seed),
            );
            let ctx = guard
                .take_ctx()
                .ok_or_else(|| PyRuntimeError::new_err("Internal spectre context missing"))?;
            let result = bfs_report.merge_auto(fuzz_res, event_activity);
            finalize_verify_result(
                py,
                ctx,
                result,
                None,
                assumption_names,
                require_phases,
                warn_dead_ends,
                expected_dead_events,
                lint_rules,
                scope_meta,
            )
        }
        Err(failure) => {
            let partial_stats = Some((
                failure.states_explored,
                failure.transitions_explored,
                failure.phases_reached,
            ));
            let seed_idx = failure.seed_idx;
            let raw_violation = failure.violation;
            let shrunk_res = if raw_violation.trace.is_empty() {
                Err(Box::new(raw_violation))
            } else {
                let orig_len = raw_violation.trace.len();
                let rules = build_ruleset(
                    clone_named_rules(py, &assume_rules),
                    clone_named_rules(py, &inv_rules),
                    clone_named_rules(py, &pre_rules),
                    clone_post_rules(py, &post_rules),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    false,
                    false,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    false,
                    None,
                    false,
                );
                let guard = ContextGuard::install(ctx)?;
                let events_cb = make_events_callback(events.unbind());
                let mut shrunk = shrink_trace_with_events(
                    &rules,
                    &seed_states[seed_idx],
                    &raw_violation.trace,
                    &(),
                    &events_cb,
                )
                .unwrap_or(raw_violation);
                shrunk.seed_index = seed_idx;
                if shrunk.trace.len() < orig_len {
                    shrunk.shrunk_from = Some(orig_len);
                }
                shrunk.steps =
                    build_py_trace_steps(&seed_states[seed_idx], &shrunk.trace, shrunk.kind);
                ctx = guard
                    .take_ctx()
                    .ok_or_else(|| PyRuntimeError::new_err("Internal spectre context missing"))?;
                Err(Box::new(shrunk))
            };
            finalize_verify_result(
                py,
                ctx,
                shrunk_res,
                partial_stats,
                assumption_names,
                require_phases,
                warn_dead_ends,
                expected_dead_events,
                lint_rules,
                scope_meta,
            )
        }
    }
}

#[pyclass]
struct PyDefaultPhase;

#[pymethods]
impl PyDefaultPhase {
    #[pyo3(signature = (_state))]
    fn __call__(&self, _state: &Bound<'_, PyAny>) -> &'static str {
        "default"
    }
}

#[pyclass]
struct PyTerminalSet {
    phase_fn: Py<PyAny>,
    terminals: Vec<Py<PyAny>>,
}

#[pymethods]
impl PyTerminalSet {
    #[pyo3(signature = (state))]
    fn __call__(&self, py: Python<'_>, state: &Bound<'_, PyAny>) -> PyResult<bool> {
        let p = self.phase_fn.bind(py).call1((state,))?;
        for term in &self.terminals {
            if p.eq(term.bind(py))? {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

#[pyclass]
struct PyCtxTransition {
    transition: Py<PyAny>,
    ctx: Py<PyAny>,
}

#[pymethods]
impl PyCtxTransition {
    #[pyo3(signature = (state, event))]
    fn __call__(
        &self,
        py: Python<'_>,
        state: &Bound<'_, PyAny>,
        event: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyAny>> {
        self.transition
            .bind(py)
            .call1((state, event, self.ctx.bind(py)))
            .map(Bound::unbind)
    }
}

#[pyclass]
struct PyPhaseDispatcher {
    handlers: Py<PyDict>,
    phase: Py<PyAny>,
    is_terminal: Option<Py<PyAny>>,
    ctx: Option<Py<PyAny>>,
}

#[pymethods]
impl PyPhaseDispatcher {
    #[pyo3(signature = (state, event))]
    fn __call__(
        &self,
        py: Python<'_>,
        state: &Bound<'_, PyAny>,
        event: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let p = self.phase.bind(py).call1((state,))?;
        if let Some(handler) = self.handlers.bind(py).get_item(&p)? {
            return match self.ctx {
                Some(ref ctx) => handler
                    .call1((state, event, ctx.bind(py)))
                    .map(Bound::unbind),
                None => handler.call1((state, event)).map(Bound::unbind),
            };
        }
        if let Some(ref is_term) = self.is_terminal
            && is_term.bind(py).call1((state,))?.is_truthy()?
        {
            let empty = PyList::empty(py).into_any().unbind();
            let tuple = PyTuple::new(py, [state.clone().unbind(), empty])?;
            return Ok(tuple.into_any().unbind());
        }
        let p_repr: String = p.repr()?.extract()?;
        Err(PyKeyError::new_err(format!(
            "no transition handler registered for non-terminal phase {p_repr}"
        )))
    }
}

pub(crate) fn resolve_transition_arg<'py>(
    py: Python<'py>,
    transition: Option<Bound<'py, PyAny>>,
    transitions: Option<Bound<'py, PyAny>>,
    phase: &Bound<'py, PyAny>,
    is_terminal: Option<&Bound<'py, PyAny>>,
    ctx: Option<&Bound<'py, PyAny>>,
) -> PyResult<Bound<'py, PyAny>> {
    let transition = transition.filter(|t| !t.is_none());
    let transitions = transitions.filter(|t| !t.is_none());
    let ctx_py = ctx.filter(|c| !c.is_none()).map(|c| c.clone().unbind());
    match (transition, transitions) {
        (Some(_), Some(_)) => Err(PyValueError::new_err(
            "pass either `transition` or `transitions`, not both",
        )),
        (None, None) => Err(PyValueError::new_err(
            "pass either `transition` or `transitions`",
        )),
        (Some(t), None) => {
            ensure_callable(&t, "transition")?;
            if let Some(ctx_obj) = ctx_py {
                let wrapped = Py::new(
                    py,
                    PyCtxTransition {
                        transition: t.unbind(),
                        ctx: ctx_obj,
                    },
                )?;
                Ok(wrapped.into_bound(py).into_any())
            } else {
                Ok(t)
            }
        }
        (None, Some(map)) => {
            ensure_callable(phase, "phase")?;
            let is_term_py = match is_terminal {
                Some(cb) if !cb.is_none() => {
                    ensure_callable(cb, "terminal")?;
                    Some(cb.clone().unbind())
                }
                _ => None,
            };
            let handlers = PyDict::new(py);
            if let Ok(dict) = map.cast::<PyDict>() {
                for (k, v) in dict.iter() {
                    if !v.is_callable() {
                        let k_repr: String = k.repr()?.extract()?;
                        return Err(PyTypeError::new_err(format!(
                            "transitions[{k_repr}] must be callable"
                        )));
                    }
                    handlers.set_item(k, v)?;
                }
            } else {
                let map_abc = py.import("collections.abc")?.getattr("Mapping")?;
                if !map.is_instance(&map_abc)? {
                    return Err(PyTypeError::new_err(
                        "transitions must be a mapping of phase -> callable",
                    ));
                }
                for item in map.call_method0("items")?.try_iter()? {
                    let pair = item?;
                    let k = pair.get_item(0)?;
                    let v = pair.get_item(1)?;
                    if !v.is_callable() {
                        let k_repr: String = k.repr()?.extract()?;
                        return Err(PyTypeError::new_err(format!(
                            "transitions[{k_repr}] must be callable"
                        )));
                    }
                    handlers.set_item(k, v)?;
                }
            }
            let dispatcher = Py::new(
                py,
                PyPhaseDispatcher {
                    handlers: handlers.unbind(),
                    phase: phase.clone().unbind(),
                    is_terminal: is_term_py,
                    ctx: ctx_py,
                },
            )?;
            Ok(dispatcher.into_bound(py).into_any())
        }
    }
}

#[pyclass]
struct PyStaticEvents {
    events: Py<PyList>,
}

#[pymethods]
impl PyStaticEvents {
    #[pyo3(signature = (_state))]
    fn __call__(&self, py: Python<'_>, _state: &Bound<'_, PyAny>) -> Py<PyList> {
        self.events.clone_ref(py)
    }
}

fn normalize_events_arg(py: Python<'_>, events: Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
    if events.is_callable() {
        return Ok(events.unbind());
    }
    if events.is_instance_of::<PyString>()
        || events.is_instance_of::<PyBytes>()
        || events.is_instance_of::<PyByteArray>()
    {
        return Err(PyTypeError::new_err(
            "events must be a callable or a sequence of events",
        ));
    }
    let is_seq = events.is_instance_of::<PyList>() || events.is_instance_of::<PyTuple>() || {
        let seq_abc = py.import("collections.abc")?.getattr("Sequence")?;
        events.is_instance(&seq_abc)?
    };
    if !is_seq {
        return Err(PyTypeError::new_err(
            "events must be a callable or a sequence of events",
        ));
    }
    let mut items = Vec::new();
    for item in events.try_iter()? {
        items.push(item?.unbind());
    }
    let list = PyList::new(py, items)?.unbind();
    Ok(Py::new(py, PyStaticEvents { events: list })?.into_any())
}

#[pyclass(name = "Machine")]
pub struct PyModel {
    init: Py<PyAny>,
    ctx: Option<Py<PyAny>>,
    transition: Py<PyAny>,
    events: Py<PyAny>,
    phase: Py<PyAny>,
    allowed_phases: Option<Vec<Py<PyAny>>>,
    terminal: Option<Py<PyAny>>,
    assumptions: Vec<NamedRule>,
    invariants: Vec<NamedRule>,
    pre: Vec<NamedRule>,
    post: Vec<PostRule>,
    lints: Vec<NamedRule>,
    in_phase: Vec<PhaseRule>,
    on_enter: Vec<PhaseRule>,
    on_exit: Vec<PhaseRule>,
    on_transition: Vec<TransitionRule>,
    forbid_transition: Vec<(Py<PyAny>, Py<PyAny>)>,
    no_effects_in: Vec<Py<PyAny>>,
    forbid_effect_in: Vec<PhaseRule>,
    effect_requires: Vec<EffectRequiresRule>,
    terminal_immutable: bool,
    can_always_reach_terminal: bool,
    can_always_reach: Vec<NamedRule>,
    count_transitions: Vec<NamedRule>,
    track_max: Vec<NamedRule>,
    require_phases: Option<Vec<Py<PyAny>>>,
    warn_vacuous_rules: bool,
    warn_high_branching: Option<usize>,
    warn_dead_events: bool,
    expected_dead_events: Option<Vec<Py<PyAny>>>,
    warn_dead_ends: bool,
    state_key: Option<Py<PyAny>>,
    fuzz_network: Option<spectre::Network>,
}

#[pymethods]
impl PyModel {
    #[new]
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        init,
        transition=None,
        events=None,
        *,
        phase=None,
        phases=None,
        terminal=None,
        ctx=None,
        state_key=None,
        transitions=None,
    ))]
    fn new(
        py: Python<'_>,
        init: Bound<'_, PyAny>,
        transition: Option<Bound<'_, PyAny>>,
        events: Option<Bound<'_, PyAny>>,
        phase: Option<Bound<'_, PyAny>>,
        phases: Option<Bound<'_, PyAny>>,
        terminal: Option<Bound<'_, PyAny>>,
        ctx: Option<Bound<'_, PyAny>>,
        state_key: Option<Bound<'_, PyAny>>,
        transitions: Option<Bound<'_, PyAny>>,
    ) -> PyResult<Self> {
        let events = events
            .filter(|e| !e.is_none())
            .ok_or_else(|| PyTypeError::new_err("Machine() missing required argument: 'events'"))?;
        let has_explicit_phase = phase.as_ref().is_some_and(|p| !p.is_none());
        let phase_bound = match phase.filter(|p| !p.is_none()) {
            Some(p) => {
                ensure_callable(&p, "phase")?;
                p
            }
            None => {
                if transitions.as_ref().is_some_and(|t| !t.is_none()) {
                    return Err(PyValueError::new_err(
                        "`phase` callable is required when using `transitions`",
                    ));
                }
                if phases.as_ref().is_some_and(|p| !p.is_none()) {
                    return Err(PyValueError::new_err(
                        "`phase` callable is required when using `phases`",
                    ));
                }
                Py::new(py, PyDefaultPhase)?.into_bound(py).into_any()
            }
        };
        let allowed_phases = parse_allowed_phases(phases)?;
        if let Some(ref tr_obj) = transitions
            && !tr_obj.is_none()
            && let Ok(dict) = tr_obj.cast::<PyDict>()
        {
            for (k, _) in dict.iter() {
                validate_phase(py, allowed_phases.as_deref(), &k)?;
            }
        }
        let terminal_bound = match terminal.filter(|t| !t.is_none()) {
            Some(t) => {
                if t.is_callable() {
                    Some(t)
                } else if t.is_instance_of::<PyString>()
                    || t.is_instance_of::<PyBytes>()
                    || t.is_instance_of::<PyByteArray>()
                {
                    return Err(PyTypeError::new_err(
                        "terminal must be a callable (state) -> bool or an iterable of terminal phases",
                    ));
                } else if let Ok(iter) = t.try_iter() {
                    if !has_explicit_phase {
                        return Err(PyValueError::new_err(
                            "`phase` callable is required when passing a collection of terminal phases",
                        ));
                    }
                    let mut term_phases = Vec::new();
                    for item in iter {
                        let p = item?;
                        validate_phase(py, allowed_phases.as_deref(), &p)?;
                        term_phases.push(p.unbind());
                    }
                    let checker = Py::new(
                        py,
                        PyTerminalSet {
                            phase_fn: phase_bound.clone().unbind(),
                            terminals: term_phases,
                        },
                    )?;
                    Some(checker.into_bound(py).into_any())
                } else {
                    return Err(PyTypeError::new_err(
                        "terminal must be a callable (state) -> bool or an iterable of terminal phases",
                    ));
                }
            }
            None => None,
        };
        let transition_bound = resolve_transition_arg(
            py,
            transition,
            transitions,
            &phase_bound,
            terminal_bound.as_ref(),
            ctx.as_ref(),
        )?;
        let events_cb = normalize_events_arg(py, events)?;
        let resolved_state_key = match state_key.filter(|sk| !sk.is_none()) {
            Some(sk) => {
                ensure_callable(&sk, "state_key")?;
                Some(sk.unbind())
            }
            None => None,
        };
        let ctx_py = ctx.filter(|c| !c.is_none()).map(Bound::unbind);

        Ok(Self {
            init: init.unbind(),
            ctx: ctx_py,
            transition: transition_bound.unbind(),
            events: events_cb,
            phase: phase_bound.unbind(),
            allowed_phases,
            terminal: terminal_bound.map(Bound::unbind),
            assumptions: Vec::new(),
            invariants: Vec::new(),
            pre: Vec::new(),
            post: Vec::new(),
            lints: Vec::new(),
            in_phase: Vec::new(),
            on_enter: Vec::new(),
            on_exit: Vec::new(),
            on_transition: Vec::new(),
            forbid_transition: Vec::new(),
            no_effects_in: Vec::new(),
            forbid_effect_in: Vec::new(),
            effect_requires: Vec::new(),
            terminal_immutable: false,
            can_always_reach_terminal: false,
            can_always_reach: Vec::new(),
            count_transitions: Vec::new(),
            track_max: Vec::new(),
            require_phases: None,
            warn_vacuous_rules: false,
            warn_high_branching: None,
            warn_dead_events: false,
            expected_dead_events: None,
            warn_dead_ends: false,
            state_key: resolved_state_key,
            fuzz_network: None,
        })
    }

    // ---- Layer 0 Primitives (8) ----

    fn assume<'py>(
        mut slf: PyRefMut<'py, Self>,
        name: String,
        pred: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        ensure_callable(&pred, "assume")?;
        slf.assumptions.push(NamedRule {
            name,
            callback: pred.unbind(),
        });
        Ok(slf)
    }

    fn invariant<'py>(
        mut slf: PyRefMut<'py, Self>,
        name: String,
        check: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        ensure_callable(&check, "invariant")?;
        slf.invariants.push(NamedRule {
            name,
            callback: check.unbind(),
        });
        Ok(slf)
    }

    fn pre<'py>(
        mut slf: PyRefMut<'py, Self>,
        name: String,
        check: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        ensure_callable(&check, "pre")?;
        slf.pre.push(NamedRule {
            name,
            callback: check.unbind(),
        });
        Ok(slf)
    }

    fn post<'py>(
        mut slf: PyRefMut<'py, Self>,
        name: String,
        check: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        ensure_callable(&check, "post")?;
        slf.post.push(PostRule {
            name,
            callback: check.unbind(),
            accepted_only: false,
        });
        Ok(slf)
    }

    fn post_accepted<'py>(
        mut slf: PyRefMut<'py, Self>,
        name: String,
        check: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        ensure_callable(&check, "post_accepted")?;
        slf.post.push(PostRule {
            name,
            callback: check.unbind(),
            accepted_only: true,
        });
        Ok(slf)
    }

    fn can_always_reach<'py>(
        mut slf: PyRefMut<'py, Self>,
        name: String,
        pred: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        ensure_callable(&pred, "can_always_reach")?;
        slf.can_always_reach.push(NamedRule {
            name,
            callback: pred.unbind(),
        });
        Ok(slf)
    }

    fn count_transitions<'py>(
        mut slf: PyRefMut<'py, Self>,
        name: String,
        pred: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        ensure_callable(&pred, "count_transitions")?;
        if slf.count_transitions.iter().any(|r| r.name == name) {
            return Err(PyValueError::new_err(format!(
                "duplicate transition counter name: `{name}`"
            )));
        }
        slf.count_transitions.push(NamedRule {
            name,
            callback: pred.unbind(),
        });
        Ok(slf)
    }

    fn track_max<'py>(
        mut slf: PyRefMut<'py, Self>,
        name: String,
        value: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        ensure_callable(&value, "track_max")?;
        if slf.track_max.iter().any(|r| r.name == name) {
            return Err(PyValueError::new_err(format!(
                "duplicate state maximum tracker name: `{name}`"
            )));
        }
        slf.track_max.push(NamedRule {
            name,
            callback: value.unbind(),
        });
        Ok(slf)
    }

    fn lint<'py>(
        mut slf: PyRefMut<'py, Self>,
        name: String,
        check: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        ensure_callable(&check, "lint")?;
        slf.lints.push(NamedRule {
            name,
            callback: check.unbind(),
        });
        Ok(slf)
    }

    // ---- Layer 1 Helpers (18) ----

    fn never<'py>(
        mut slf: PyRefMut<'py, Self>,
        name: String,
        pred: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        ensure_callable(&pred, "never")?;
        let py = slf.py();
        let cb = Py::new(
            py,
            PyNeverRule {
                pred: pred.unbind(),
            },
        )?
        .into_any();
        slf.invariants.push(NamedRule { name, callback: cb });
        Ok(slf)
    }

    fn in_phase<'py>(
        mut slf: PyRefMut<'py, Self>,
        phase: Bound<'py, PyAny>,
        name: String,
        pred: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        ensure_callable(&pred, "in_phase")?;
        let py = slf.py();
        validate_phase(py, slf.allowed_phases.as_deref(), &phase)?;
        slf.in_phase.push(PhaseRule {
            phase: phase.unbind(),
            name,
            callback: pred.unbind(),
        });
        Ok(slf)
    }

    fn on_enter<'py>(
        mut slf: PyRefMut<'py, Self>,
        phase: Bound<'py, PyAny>,
        name: String,
        pred: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        ensure_callable(&pred, "on_enter")?;
        let py = slf.py();
        validate_phase(py, slf.allowed_phases.as_deref(), &phase)?;
        slf.on_enter.push(PhaseRule {
            phase: phase.unbind(),
            name,
            callback: pred.unbind(),
        });
        Ok(slf)
    }

    fn on_exit<'py>(
        mut slf: PyRefMut<'py, Self>,
        phase: Bound<'py, PyAny>,
        name: String,
        pred: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        ensure_callable(&pred, "on_exit")?;
        let py = slf.py();
        validate_phase(py, slf.allowed_phases.as_deref(), &phase)?;
        slf.on_exit.push(PhaseRule {
            phase: phase.unbind(),
            name,
            callback: pred.unbind(),
        });
        Ok(slf)
    }

    fn on_transition<'py>(
        mut slf: PyRefMut<'py, Self>,
        from_phase: Bound<'py, PyAny>,
        to_phase: Bound<'py, PyAny>,
        name: String,
        pred: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        ensure_callable(&pred, "on_transition")?;
        let py = slf.py();
        validate_phase(py, slf.allowed_phases.as_deref(), &from_phase)?;
        validate_phase(py, slf.allowed_phases.as_deref(), &to_phase)?;
        slf.on_transition.push(TransitionRule {
            from_phase: from_phase.unbind(),
            to_phase: to_phase.unbind(),
            name,
            callback: pred.unbind(),
        });
        Ok(slf)
    }

    fn forbid_phase<'py>(
        mut slf: PyRefMut<'py, Self>,
        phase: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        let py = slf.py();
        validate_phase(py, slf.allowed_phases.as_deref(), &phase)?;
        let label = phase.str()?.to_string_lossy().into_owned();
        let name = format!("forbid_phase({label})");
        let message = format!("reached forbidden phase {label}");
        let phase_fn = slf.phase.clone_ref(py);
        let cb = Py::new(
            py,
            PyForbidPhaseRule {
                phase_fn,
                forbidden: phase.unbind(),
                message,
            },
        )?
        .into_any();
        slf.invariants.push(NamedRule { name, callback: cb });
        Ok(slf)
    }

    fn forbid_transition<'py>(
        mut slf: PyRefMut<'py, Self>,
        from_phase: Bound<'py, PyAny>,
        to_phase: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        let py = slf.py();
        validate_phase(py, slf.allowed_phases.as_deref(), &from_phase)?;
        validate_phase(py, slf.allowed_phases.as_deref(), &to_phase)?;
        slf.forbid_transition
            .push((from_phase.unbind(), to_phase.unbind()));
        Ok(slf)
    }

    fn no_effects_in<'py>(
        mut slf: PyRefMut<'py, Self>,
        phase: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        let py = slf.py();
        validate_phase(py, slf.allowed_phases.as_deref(), &phase)?;
        slf.no_effects_in.push(phase.unbind());
        Ok(slf)
    }

    fn forbid_effect_in<'py>(
        mut slf: PyRefMut<'py, Self>,
        phase: Bound<'py, PyAny>,
        name: String,
        is_effect: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        ensure_callable(&is_effect, "forbid_effect_in")?;
        let py = slf.py();
        validate_phase(py, slf.allowed_phases.as_deref(), &phase)?;
        slf.forbid_effect_in.push(PhaseRule {
            phase: phase.unbind(),
            name,
            callback: is_effect.unbind(),
        });
        Ok(slf)
    }

    fn effect_requires<'py>(
        mut slf: PyRefMut<'py, Self>,
        name: String,
        is_effect: Bound<'py, PyAny>,
        allowed_when: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        ensure_callable(&is_effect, "effect_requires")?;
        ensure_callable(&allowed_when, "effect_requires")?;
        slf.effect_requires.push(EffectRequiresRule {
            name,
            is_effect: is_effect.unbind(),
            allowed_when: allowed_when.unbind(),
        });
        Ok(slf)
    }

    fn allow_phase_transitions<'py>(
        mut slf: PyRefMut<'py, Self>,
        allowed: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        let py = slf.py();
        let phase_fn = slf.phase.clone_ref(py);
        let rule_obj = if allowed.is_callable() {
            Py::new(
                py,
                PyAllowPhaseTransitionsRule {
                    phase_fn,
                    allowed_cb: Some(allowed.unbind()),
                    allowed_pairs: Vec::new(),
                },
            )?
            .into_any()
        } else if let Ok(dict) = allowed.cast::<PyDict>() {
            let mut pairs = Vec::new();
            for (from_p, to_iter) in dict.iter() {
                validate_phase(py, slf.allowed_phases.as_deref(), &from_p)?;
                for to_item in to_iter.try_iter()? {
                    let to_p = to_item?;
                    validate_phase(py, slf.allowed_phases.as_deref(), &to_p)?;
                    pairs.push((from_p.clone().unbind(), to_p.unbind()));
                }
            }
            Py::new(
                py,
                PyAllowPhaseTransitionsRule {
                    phase_fn,
                    allowed_cb: None,
                    allowed_pairs: pairs,
                },
            )?
            .into_any()
        } else {
            let map_abc = py.import("collections.abc")?.getattr("Mapping")?;
            let mut pairs = Vec::new();
            if allowed.is_instance(&map_abc)? {
                for item in allowed.call_method0("items")?.try_iter()? {
                    let pair = item?;
                    let from_p = pair.get_item(0)?;
                    let to_iter = pair.get_item(1)?;
                    validate_phase(py, slf.allowed_phases.as_deref(), &from_p)?;
                    for to_item in to_iter.try_iter()? {
                        let to_p = to_item?;
                        validate_phase(py, slf.allowed_phases.as_deref(), &to_p)?;
                        pairs.push((from_p.clone().unbind(), to_p.unbind()));
                    }
                }
            } else {
                for item in allowed.try_iter()? {
                    let pair = item?;
                    let tuple = pair.cast::<PyTuple>().map_err(|_| {
                        PyTypeError::new_err(
                            "allow_phase_transitions expects a callable, mapping of phase -> iterable[phase], or iterable of (from_phase, to_phase) 2-tuples",
                        )
                    })?;
                    if tuple.len() != 2 {
                        return Err(PyTypeError::new_err(
                            "allow_phase_transitions entries must be (from_phase, to_phase) 2-tuples",
                        ));
                    }
                    let from_p = tuple.get_item(0)?;
                    let to_p = tuple.get_item(1)?;
                    validate_phase(py, slf.allowed_phases.as_deref(), &from_p)?;
                    validate_phase(py, slf.allowed_phases.as_deref(), &to_p)?;
                    pairs.push((from_p.unbind(), to_p.unbind()));
                }
            }
            Py::new(
                py,
                PyAllowPhaseTransitionsRule {
                    phase_fn,
                    allowed_cb: None,
                    allowed_pairs: pairs,
                },
            )?
            .into_any()
        };
        slf.post.push(PostRule {
            name: "allow_phase_transitions".to_owned(),
            callback: rule_obj,
            accepted_only: false,
        });
        Ok(slf)
    }

    fn can_always_reach_terminal<'py>(mut slf: PyRefMut<'py, Self>) -> PyRefMut<'py, Self> {
        slf.can_always_reach_terminal = true;
        slf
    }

    fn terminal_immutable<'py>(mut slf: PyRefMut<'py, Self>) -> PyRefMut<'py, Self> {
        slf.terminal_immutable = true;
        slf
    }

    fn require_phases<'py>(
        mut slf: PyRefMut<'py, Self>,
        phases: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        let py = slf.py();
        let mut out = Vec::new();
        for item in phases.try_iter()? {
            let p = item?;
            validate_phase(py, slf.allowed_phases.as_deref(), &p)?;
            out.push(p.unbind());
        }
        slf.require_phases = Some(out);
        Ok(slf)
    }

    fn warn_vacuous_rules<'py>(mut slf: PyRefMut<'py, Self>) -> PyRefMut<'py, Self> {
        slf.warn_vacuous_rules = true;
        slf
    }

    fn warn_high_branching<'py>(
        mut slf: PyRefMut<'py, Self>,
        max_branching: usize,
    ) -> PyRefMut<'py, Self> {
        slf.warn_high_branching = Some(max_branching);
        slf
    }

    #[pyo3(signature = (events=None))]
    fn warn_dead_events<'py>(
        mut slf: PyRefMut<'py, Self>,
        events: Option<Bound<'py, PyAny>>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        slf.warn_dead_events = true;
        if let Some(ev_obj) = events.filter(|e| !e.is_none()) {
            if ev_obj.is_instance_of::<PyString>()
                || ev_obj.is_instance_of::<PyBytes>()
                || ev_obj.is_instance_of::<PyByteArray>()
            {
                return Err(PyTypeError::new_err(
                    "warn_dead_events `events` must be an iterable of events, not str/bytes",
                ));
            }
            let mut expected = Vec::new();
            for item in ev_obj.try_iter()? {
                expected.push(item?.unbind());
            }
            slf.expected_dead_events = Some(expected);
        }
        Ok(slf)
    }

    fn warn_dead_ends<'py>(mut slf: PyRefMut<'py, Self>) -> PyRefMut<'py, Self> {
        slf.warn_dead_ends = true;
        slf
    }

    fn state_key<'py>(
        mut slf: PyRefMut<'py, Self>,
        state_key: Bound<'py, PyAny>,
    ) -> PyResult<PyRefMut<'py, Self>> {
        ensure_callable(&state_key, "state_key")?;
        slf.state_key = Some(state_key.unbind());
        Ok(slf)
    }

    #[pyo3(signature = (drop_rate, duplicate_rate, reorder, crash_rate, partition_rate, max_in_flight, max_faults=None))]
    #[allow(clippy::too_many_arguments)]
    fn _set_fuzz_network(
        &mut self,
        drop_rate: f64,
        duplicate_rate: f64,
        reorder: bool,
        crash_rate: f64,
        partition_rate: f64,
        max_in_flight: usize,
        max_faults: Option<usize>,
    ) -> PyResult<()> {
        for (name, rate) in [
            ("drop", drop_rate),
            ("duplicate", duplicate_rate),
            ("crash", crash_rate),
            ("partition", partition_rate),
        ] {
            if !rate.is_finite() || !(0.0..=1.0).contains(&rate) {
                return Err(PyValueError::new_err(format!(
                    "Network.{name} rate must be finite and in 0.0..=1.0, got {rate}"
                )));
            }
        }
        let mut net = spectre::Network::new()
            .drop(drop_rate)
            .duplicate(duplicate_rate)
            .reorder(reorder)
            .crash(crash_rate)
            .partition(partition_rate)
            .max_in_flight(max_in_flight);
        if let Some(limit) = max_faults {
            net = net.max_faults(limit);
        }
        self.fuzz_network = Some(net);
        Ok(())
    }

    // ---- Verification & Runtime Methods ----

    #[pyo3(signature = (max_states=10_000, *, max_depth=None, fuzz=None, seeds=None))]
    fn verify(
        &self,
        py: Python<'_>,
        max_states: usize,
        max_depth: Option<usize>,
        fuzz: Option<Bound<'_, PyAny>>,
        seeds: Option<Bound<'_, PyAny>>,
    ) -> PyResult<Py<PyVerifyReport>> {
        let req_phases = match self.require_phases {
            Some(ref saved) => {
                let list = PyList::new(py, saved.iter().map(|p| p.clone_ref(py)))?.unbind();
                Some(list)
            }
            None => None,
        };
        let (init_arg, seeds_arg) = match seeds.filter(|s| !s.is_none()) {
            Some(s) => (None, Some(s)),
            None => (Some(self.init.bind(py).clone()), None),
        };
        verify_impl(
            py,
            init_arg,
            seeds_arg,
            self.transition.bind(py).clone(),
            self.events.bind(py).clone(),
            self.phase.bind(py).clone(),
            self.terminal.as_ref().map(|cb| cb.bind(py).clone()),
            clone_named_rules(py, &self.assumptions),
            clone_named_rules(py, &self.invariants),
            clone_named_rules(py, &self.pre),
            clone_post_rules(py, &self.post),
            clone_phase_rules(py, &self.in_phase),
            clone_phase_rules(py, &self.on_enter),
            clone_phase_rules(py, &self.on_exit),
            clone_transition_rules(py, &self.on_transition),
            self.forbid_transition
                .iter()
                .map(|(f, t)| (f.clone_ref(py), t.clone_ref(py)))
                .collect(),
            self.no_effects_in.iter().map(|p| p.clone_ref(py)).collect(),
            clone_phase_rules(py, &self.forbid_effect_in),
            clone_effect_requires_rules(py, &self.effect_requires),
            self.terminal_immutable,
            self.can_always_reach_terminal,
            clone_named_rules(py, &self.can_always_reach),
            clone_named_rules(py, &self.count_transitions),
            clone_named_rules(py, &self.track_max),
            max_states,
            max_depth,
            fuzz,
            req_phases,
            self.warn_dead_ends,
            self.warn_vacuous_rules,
            self.warn_high_branching,
            self.warn_dead_events,
            self.expected_dead_events
                .as_ref()
                .map(|evs| evs.iter().map(|e| e.clone_ref(py)).collect()),
            clone_named_rules(py, &self.lints),
            self.state_key.as_ref().map(|f| f.clone_ref(py)),
            self.fuzz_network,
        )
    }

    #[pyo3(signature = (max_states=10_000))]
    fn graph(&self, py: Python<'_>, max_states: usize) -> PyResult<PyPhaseGraph> {
        let mut ctx = PyVerifyContext::new(
            py,
            self.transition.bind(py).clone(),
            self.phase.bind(py).clone(),
            self.terminal.as_ref().map(|cb| cb.bind(py).clone()),
        )?;
        let init_state = ctx.intern_py(py, self.init.bind(py))?;
        let guard = ContextGuard::install(ctx)?;
        let events_cb = make_events_callback(self.events.clone_ref(py));
        let raw_graph = if let Some(ref sk) = self.state_key {
            let key_cb = make_state_key_callback(sk.clone_ref(py));
            SpectrePhaseGraph::from_machine_with_key::<PyMachine, _, InternedVal, _>(
                &init_state,
                &(),
                &events_cb,
                max_states,
                key_cb,
            )
        } else {
            SpectrePhaseGraph::from_machine::<PyMachine, _>(
                &init_state,
                &(),
                &events_cb,
                max_states,
            )
        };
        let mut ctx = guard
            .take_ctx()
            .ok_or_else(|| PyRuntimeError::new_err("Internal spectre context missing"))?;
        if let Some(err) = ctx.py_err.take() {
            return Err(err);
        }

        let phase_label = |id: InternedVal| -> PyResult<String> {
            Ok(ctx
                .get_py(py, id)
                .bind(py)
                .str()?
                .to_string_lossy()
                .into_owned())
        };

        let init_py = ctx.get_py(py, raw_graph.initial);
        let init_str = phase_label(raw_graph.initial)?;

        let py_phases = PyList::empty(py);
        let mut str_phases = BTreeSet::new();
        for &p in &raw_graph.phases {
            py_phases.append(ctx.get_py(py, p))?;
            str_phases.insert(phase_label(p)?);
        }

        let py_terminals = PyList::empty(py);
        let mut str_terminals = BTreeSet::new();
        for &t in &raw_graph.terminals {
            py_terminals.append(ctx.get_py(py, t))?;
            str_terminals.insert(phase_label(t)?);
        }

        let py_edges = PyDict::new(py);
        let mut str_edges: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
        for ((from_id, to_id), labels) in &raw_graph.edges {
            let from_py = ctx.get_py(py, *from_id);
            let to_py = ctx.get_py(py, *to_id);
            let key_tuple = PyTuple::new(py, [from_py, to_py])?;
            let labels_list = PyList::new(py, labels.iter().cloned())?;
            py_edges.set_item(key_tuple, labels_list)?;
            str_edges
                .entry((phase_label(*from_id)?, phase_label(*to_id)?))
                .or_default()
                .extend(labels.iter().cloned());
        }

        let inner = SpectrePhaseGraph {
            initial: init_str,
            phases: str_phases,
            terminals: str_terminals,
            edges: str_edges,
        };

        Ok(PyPhaseGraph {
            initial: init_py,
            phases: py_phases.unbind(),
            terminals: py_terminals.unbind(),
            edges: py_edges.unbind(),
            inner,
        })
    }

    #[pyo3(signature = (init=None, *, history_limit=1024, check_rules=false))]
    fn _create_actor_core(
        &self,
        py: Python<'_>,
        init: Option<Bound<'_, PyAny>>,
        history_limit: usize,
        check_rules: bool,
    ) -> PyResult<PyActorCore> {
        let init_state = init
            .filter(|i| !i.is_none())
            .unwrap_or_else(|| self.init.bind(py).clone());
        if check_rules {
            check_py_invariants(
                py,
                &self.invariants,
                &self.in_phase,
                &self.phase,
                &init_state,
                &[],
                None,
            )?;
        }
        Ok(PyActorCore {
            state: init_state.unbind(),
            trace: Vec::new(),
            history_limit,
            revision: 0,
            runner_id: next_runner_id(),
            check_rules,
            transition: self.transition.clone_ref(py),
            phase: self.phase.clone_ref(py),
            is_terminal: self.terminal.as_ref().map(|cb| cb.clone_ref(py)),
            invariants: clone_named_rules(py, &self.invariants),
            pre: clone_named_rules(py, &self.pre),
            post: clone_post_rules(py, &self.post),
            in_phase: clone_phase_rules(py, &self.in_phase),
            on_enter: clone_phase_rules(py, &self.on_enter),
            on_exit: clone_phase_rules(py, &self.on_exit),
            on_transition: clone_transition_rules(py, &self.on_transition),
            forbid_transition: self
                .forbid_transition
                .iter()
                .map(|(f, t)| (f.clone_ref(py), t.clone_ref(py)))
                .collect(),
            no_effects_in: self.no_effects_in.iter().map(|p| p.clone_ref(py)).collect(),
            forbid_effect_in: clone_phase_rules(py, &self.forbid_effect_in),
            effect_requires: clone_effect_requires_rules(py, &self.effect_requires),
            terminal_immutable: self.terminal_immutable,
        })
    }

    #[getter]
    fn init(&self, py: Python<'_>) -> Py<PyAny> {
        self.init.clone_ref(py)
    }

    #[getter]
    fn ctx(&self, py: Python<'_>) -> Option<Py<PyAny>> {
        self.ctx.as_ref().map(|c| c.clone_ref(py))
    }

    #[getter]
    fn transition(&self, py: Python<'_>) -> Py<PyAny> {
        self.transition.clone_ref(py)
    }

    #[getter]
    fn events(&self, py: Python<'_>) -> Py<PyAny> {
        self.events.clone_ref(py)
    }

    #[getter]
    fn phase(&self, py: Python<'_>) -> Py<PyAny> {
        self.phase.clone_ref(py)
    }

    #[getter]
    fn terminal(&self, py: Python<'_>) -> Option<Py<PyAny>> {
        self.terminal.as_ref().map(|f| f.clone_ref(py))
    }

    #[pyo3(signature = (driver=None, *, init=None, history_limit=1024, check_rules=false, max_effect_steps = 1000))]
    fn actor(
        slf: PyRef<'_, Self>,
        py: Python<'_>,
        driver: Option<Bound<'_, PyAny>>,
        init: Option<Bound<'_, PyAny>>,
        history_limit: usize,
        check_rules: bool,
        max_effect_steps: usize,
    ) -> PyResult<Py<PyAny>> {
        let spectre_mod = py.import("spectre")?;
        let actor_cls = spectre_mod.getattr("Actor")?;
        let kwargs = PyDict::new(py);
        if let Some(init_obj) = init {
            kwargs.set_item("init", init_obj)?;
        }
        kwargs.set_item("history_limit", history_limit)?;
        kwargs.set_item("check_rules", check_rules)?;
        kwargs.set_item("max_effect_steps", max_effect_steps)?;
        let driver_arg: Py<PyAny> = match driver {
            Some(d) => d.unbind(),
            None => py.None(),
        };
        Ok(actor_cls
            .call((slf.into_pyobject(py)?, driver_arg), Some(&kwargs))?
            .unbind())
    }

    #[pyo3(signature = (trace, *, init=None))]
    fn replay(
        &self,
        py: Python<'_>,
        trace: Bound<'_, PyAny>,
        init: Option<Bound<'_, PyAny>>,
    ) -> PyResult<(Py<PyAny>, Py<PyList>)> {
        let mut core = self._create_actor_core(py, init, 1024, true)?;
        let mut all_effects = Vec::new();
        for item in trace.try_iter()? {
            let event = item?;
            let (_accepted, _next, step_effects) = core.step_inner(py, &event)?;
            all_effects.extend(step_effects);
        }
        let effects_list = PyList::new(py, all_effects)?.unbind();
        Ok((core.state, effects_list))
    }
}
