use std::cell::Cell;

use pyo3::exceptions::{PyRuntimeError, PyTypeError};
use pyo3::prelude::*;
use spectre::concurrency::check_lock_order as spectre_check_lock_order;

use crate::convert::{
    ACTIVE_CTX, ContextGuard, InternedVal, PyMachine, PyVerifyContext, ensure_callable,
    make_events_callback, record_py_err,
};
use crate::model::resolve_transition_arg;

#[pyclass(name = "LockOrderReport")]
pub(crate) struct PyLockOrderReport {
    #[pyo3(get)]
    ok: bool,
    #[pyo3(get)]
    cycle: Option<Vec<String>>,
    #[pyo3(get)]
    states_explored: usize,
    #[pyo3(get)]
    is_exhaustive: bool,
}

#[pymethods]
impl PyLockOrderReport {
    fn __repr__(&self) -> String {
        format!(
            "LockOrderReport(ok={}, cycle={:?}, states_explored={}, is_exhaustive={})",
            if self.ok { "True" } else { "False" },
            self.cycle,
            self.states_explored,
            if self.is_exhaustive { "True" } else { "False" },
        )
    }

    fn __str__(&self) -> String {
        let mode = if self.is_exhaustive {
            "exhaustive"
        } else {
            "truncated"
        };
        if self.ok {
            format!(
                "PASS ({mode}): {} states explored, acyclic",
                self.states_explored
            )
        } else if let Some(ref cycle) = self.cycle {
            format!(
                "FAIL ({mode}): lock cycle {} ({} states explored)",
                cycle.join(" -> "),
                self.states_explored
            )
        } else {
            format!(
                "FAIL ({mode}): lock cycle detected ({} states explored)",
                self.states_explored
            )
        }
    }
}

/// Check lock acquisition ordering by walking reachable transitions via bounded BFS,
/// building the directed resource lock-order graph (`held -> requested`), and checking
/// for cycles. Returns a [`LockOrderReport`] indicating whether the graph is acyclic,
/// any detected cycle path, the number of states explored, and whether BFS was exhaustive.
#[pyfunction]
#[allow(clippy::too_many_arguments)]
#[pyo3(signature = (
    init,
    transition=None,
    events=None,
    phase=None,
    held=None,
    requested=None,
    *,
    transitions=None,
    is_terminal=None,
    max_states=10_000,
))]
pub(crate) fn check_lock_order(
    py: Python<'_>,
    init: Bound<'_, PyAny>,
    transition: Option<Bound<'_, PyAny>>,
    events: Option<Bound<'_, PyAny>>,
    phase: Option<Bound<'_, PyAny>>,
    held: Option<Bound<'_, PyAny>>,
    requested: Option<Bound<'_, PyAny>>,
    transitions: Option<Bound<'_, PyAny>>,
    is_terminal: Option<Bound<'_, PyAny>>,
    max_states: usize,
) -> PyResult<PyLockOrderReport> {
    let events = events.filter(|e| !e.is_none()).ok_or_else(|| {
        PyTypeError::new_err("check_lock_order() missing required argument: 'events'")
    })?;
    let phase = phase.filter(|p| !p.is_none()).ok_or_else(|| {
        PyTypeError::new_err("check_lock_order() missing required argument: 'phase'")
    })?;
    let held = held.filter(|h| !h.is_none()).ok_or_else(|| {
        PyTypeError::new_err("check_lock_order() missing required argument: 'held'")
    })?;
    let requested = requested.filter(|r| !r.is_none()).ok_or_else(|| {
        PyTypeError::new_err("check_lock_order() missing required argument: 'requested'")
    })?;
    let transition = resolve_transition_arg(
        py,
        transition,
        transitions,
        &phase,
        is_terminal.as_ref(),
        None,
    )?;
    ensure_callable(&events, "events")?;
    ensure_callable(&held, "held")?;
    ensure_callable(&requested, "requested")?;

    let mut ctx = PyVerifyContext::new(py, transition, phase, None)?;
    let init_state = ctx.intern_py(py, &init)?;
    let guard = ContextGuard::install(ctx)?;

    let events_cb = make_events_callback(events.unbind());
    let held_fn = held.unbind();
    let req_fn = requested.unbind();

    let make_resource_cb = |cb: Py<PyAny>| {
        move |state: &InternedVal, event: &InternedVal| -> Vec<String> {
            Python::attach(|py| {
                let Some((py_state, py_event)) = ACTIVE_CTX.with(|slot| {
                    let borrow = slot.borrow();
                    let ctx = borrow.as_ref()?;
                    if ctx.py_err.is_some() {
                        return None;
                    }
                    Some((ctx.get_py(py, *state), ctx.get_py(py, *event)))
                }) else {
                    return Vec::new();
                };
                let res = (|| -> PyResult<Vec<String>> {
                    let iterable = cb.bind(py).call1((py_state, py_event))?;
                    let mut out = Vec::new();
                    for item in iterable.try_iter()? {
                        out.push(item?.extract::<String>()?);
                    }
                    Ok(out)
                })();
                match res {
                    Ok(list) => list,
                    Err(err) => {
                        record_py_err(err);
                        Vec::new()
                    }
                }
            })
        }
    };

    let explored = Cell::new(0usize);
    let report = spectre_check_lock_order::<PyMachine, String, _, _, _>(
        &init_state,
        &(),
        |state| {
            explored.set(explored.get() + 1);
            events_cb(state)
        },
        make_resource_cb(held_fn),
        make_resource_cb(req_fn),
        max_states,
    );

    let mut ctx = guard
        .take_ctx()
        .ok_or_else(|| PyRuntimeError::new_err("Internal spectre context missing"))?;
    if let Some(err) = ctx.py_err.take() {
        return Err(err);
    }

    match report.cycle {
        None => Ok(PyLockOrderReport {
            ok: true,
            cycle: None,
            states_explored: report.states_explored(),
            is_exhaustive: report.is_exhaustive(),
        }),
        Some(cycle) => Ok(PyLockOrderReport {
            ok: false,
            cycle: Some(cycle.path),
            states_explored: explored.get(),
            is_exhaustive: false,
        }),
    }
}
