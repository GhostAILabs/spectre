use pyo3::exceptions::{PyKeyError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyByteArray, PyBytes, PyDict, PyList, PyString, PyTuple};

use crate::convert::ensure_callable;
use crate::rules::{PyAllowPhaseTransitionsRule, validate_phase};

#[pyclass]
pub(super) struct PyDefaultPhase;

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

pub(super) fn normalize_events_arg(
    py: Python<'_>,
    events: Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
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

/// Normalize the `terminal` constructor argument into a `(state) -> bool` callable.
pub(super) fn resolve_terminal_arg<'py>(
    py: Python<'py>,
    terminal: Option<Bound<'py, PyAny>>,
    phase: &Bound<'py, PyAny>,
    has_explicit_phase: bool,
    allowed_phases: Option<&[Py<PyAny>]>,
) -> PyResult<Option<Bound<'py, PyAny>>> {
    let Some(t) = terminal.filter(|t| !t.is_none()) else {
        return Ok(None);
    };
    if t.is_callable() {
        return Ok(Some(t));
    }
    let is_str_like = t.is_instance_of::<PyString>()
        || t.is_instance_of::<PyBytes>()
        || t.is_instance_of::<PyByteArray>();
    let Some(iter) = (!is_str_like).then(|| t.try_iter().ok()).flatten() else {
        return Err(PyTypeError::new_err(
            "terminal must be a callable (state) -> bool or an iterable of terminal phases",
        ));
    };
    if !has_explicit_phase {
        return Err(PyValueError::new_err(
            "`phase` callable is required when passing a collection of terminal phases",
        ));
    }
    let mut terminals = Vec::new();
    for item in iter {
        let p = item?;
        validate_phase(py, allowed_phases, &p)?;
        terminals.push(p.unbind());
    }
    let checker = Py::new(
        py,
        PyTerminalSet {
            phase_fn: phase.clone().unbind(),
            terminals,
        },
    )?;
    Ok(Some(checker.into_bound(py).into_any()))
}

/// Build the post-rule object behind `Machine.allow_phase_transitions` from a callable, a
/// mapping of `phase -> iterable[phase]`, or an iterable of `(from_phase, to_phase)` 2-tuples.
pub(super) fn build_allow_phase_transitions_rule(
    py: Python<'_>,
    phase_fn: Py<PyAny>,
    allowed_phases: Option<&[Py<PyAny>]>,
    allowed: Bound<'_, PyAny>,
) -> PyResult<Py<PyAny>> {
    let mut pairs = Vec::new();
    let mut push_targets = |from_p: Bound<'_, PyAny>, to_iter: Bound<'_, PyAny>| -> PyResult<()> {
        validate_phase(py, allowed_phases, &from_p)?;
        for to_item in to_iter.try_iter()? {
            let to_p = to_item?;
            validate_phase(py, allowed_phases, &to_p)?;
            pairs.push((from_p.clone().unbind(), to_p.unbind()));
        }
        Ok(())
    };
    let mut allowed_cb = None;
    if allowed.is_callable() {
        allowed_cb = Some(allowed.unbind());
    } else if let Ok(dict) = allowed.cast::<PyDict>() {
        for (from_p, to_iter) in dict.iter() {
            push_targets(from_p, to_iter)?;
        }
    } else if allowed.is_instance(&py.import("collections.abc")?.getattr("Mapping")?)? {
        for item in allowed.call_method0("items")?.try_iter()? {
            let pair = item?;
            push_targets(pair.get_item(0)?, pair.get_item(1)?)?;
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
            validate_phase(py, allowed_phases, &from_p)?;
            validate_phase(py, allowed_phases, &to_p)?;
            pairs.push((from_p.unbind(), to_p.unbind()));
        }
    }
    let rule = PyAllowPhaseTransitionsRule {
        phase_fn,
        allowed_cb,
        allowed_pairs: pairs,
    };
    Ok(Py::new(py, rule)?.into_any())
}
