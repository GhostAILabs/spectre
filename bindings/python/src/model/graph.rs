use std::collections::{BTreeMap, BTreeSet};

use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList, PyTuple};
use spectre::graph::PhaseGraph as SpectrePhaseGraph;

use crate::convert::{
    ContextGuard, InternedVal, PyMachine, PyVerifyContext, make_events_callback,
    make_state_key_callback,
};
use crate::report::PyPhaseGraph;

use super::PyModel;

/// Explore the machine and build its phase graph (backs `Machine.graph`).
pub(super) fn build_phase_graph(
    py: Python<'_>,
    model: &PyModel,
    max_states: usize,
) -> PyResult<PyPhaseGraph> {
    let mut ctx = PyVerifyContext::new(
        py,
        model.transition.bind(py).clone(),
        model.phase.bind(py).clone(),
        model.terminal.as_ref().map(|cb| cb.bind(py).clone()),
    )?;
    let init_state = ctx.intern_py(py, model.init.bind(py))?;
    let guard = ContextGuard::install(ctx)?;
    let events_cb = make_events_callback(model.events.clone_ref(py));
    let raw_graph = if let Some(ref sk) = model.state_key {
        let key_cb = make_state_key_callback(sk.clone_ref(py));
        SpectrePhaseGraph::from_machine_with_key::<PyMachine, _, InternedVal, _>(
            &init_state,
            &(),
            &events_cb,
            max_states,
            key_cb,
        )
    } else {
        SpectrePhaseGraph::from_machine::<PyMachine, _>(&init_state, &(), &events_cb, max_states)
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
