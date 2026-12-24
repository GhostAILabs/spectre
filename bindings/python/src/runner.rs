use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

use pyo3::exceptions::{PyAssertionError, PyIndexError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyList, PyTuple};

use crate::convert::{snapshot_state_key, verify_state_unmutated};
use crate::rules::{
    EffectRequiresRule, NamedRule, PhaseRule, PostRule, TransitionRule, interpret_rule_result,
};

static NEXT_RUNNER_ID: AtomicU64 = AtomicU64::new(1);

pub(crate) fn next_runner_id() -> u64 {
    NEXT_RUNNER_ID.fetch_add(1, Ordering::Relaxed)
}

fn format_runner_violation(
    py: Python<'_>,
    kind: &str,
    rule: &str,
    message: &str,
    trace: &[Py<PyAny>],
    failing_event: Option<&Bound<'_, PyAny>>,
) -> PyResult<String> {
    let total = trace.len() + usize::from(failing_event.is_some());
    let mut out = format!("FAIL [{kind}] {rule}: {message}");
    if total == 0 {
        out.push_str("\n  trace: (initial state, 0 steps)");
    } else {
        let step_word = if total == 1 { "step" } else { "steps" };
        let _ = write!(out, "\n  trace ({total} {step_word}):");
        for (idx, item) in trace.iter().enumerate() {
            let item_repr: String = item.bind(py).repr()?.extract()?;
            let _ = write!(out, "\n    {}. {item_repr}", idx + 1);
        }
        if let Some(ev) = failing_event {
            let ev_repr: String = ev.repr()?.extract()?;
            let _ = write!(out, "\n    {total}. {ev_repr}");
        }
    }
    Ok(out)
}

pub(crate) fn check_py_invariants(
    py: Python<'_>,
    invariants: &[NamedRule],
    in_phase: &[PhaseRule],
    phase_fn: &Py<PyAny>,
    state: &Bound<'_, PyAny>,
    trace: &[Py<PyAny>],
    failing_event: Option<&Bound<'_, PyAny>>,
) -> PyResult<()> {
    for rule in invariants {
        let res = rule.callback.bind(py).call1((state,))?;
        if let Err(msg) = interpret_rule_result(&rule.name, &res)? {
            let formatted =
                format_runner_violation(py, "invariant", &rule.name, &msg, trace, failing_event)?;
            return Err(PyAssertionError::new_err(formatted));
        }
    }
    if !in_phase.is_empty() {
        let state_phase = phase_fn.bind(py).call1((state,))?;
        for rule in in_phase {
            if state_phase.eq(rule.phase.bind(py))? {
                let res = rule.callback.bind(py).call1((state,))?;
                if let Err(msg) = interpret_rule_result(&rule.name, &res)? {
                    let formatted = format_runner_violation(
                        py,
                        "invariant",
                        &rule.name,
                        &msg,
                        trace,
                        failing_event,
                    )?;
                    return Err(PyAssertionError::new_err(formatted));
                }
            }
        }
    }
    Ok(())
}

/// Result of applying a single event to an `Actor` via `actor.step(event)`.
///
/// Explicitly distinguishes an accepted transition (`accepted=True`, even when
/// `effects` is empty) from a rejected transition (`accepted=False`, where
/// `transition` returned `None` and `state` was left untouched).
#[pyclass(name = "StepOutcome")]
pub struct PyStepOutcome {
    pub(crate) accepted: bool,
    pub(crate) state: Py<PyAny>,
    pub(crate) effects: Py<PyList>,
}

#[pymethods]
impl PyStepOutcome {
    #[new]
    fn new(accepted: bool, state: Py<PyAny>, effects: Py<PyList>) -> Self {
        Self {
            accepted,
            state,
            effects,
        }
    }

    #[getter]
    fn accepted(&self) -> bool {
        self.accepted
    }

    #[getter]
    fn state(&self, py: Python<'_>) -> Py<PyAny> {
        self.state.clone_ref(py)
    }

    #[getter]
    fn effects(&self, py: Python<'_>) -> Py<PyList> {
        self.effects.clone_ref(py)
    }

    fn __eq__(&self, py: Python<'_>, other: &Bound<'_, PyAny>) -> PyResult<bool> {
        let Ok(other) = other.extract::<PyRef<'_, PyStepOutcome>>() else {
            return Ok(false);
        };
        Ok(self.accepted == other.accepted
            && self.state.bind(py).eq(other.state.bind(py))?
            && self.effects.bind(py).eq(other.effects.bind(py))?)
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let st_repr: String = self.state.bind(py).repr()?.extract()?;
        let fx_repr: String = self.effects.bind(py).repr()?.extract()?;
        Ok(format!(
            "StepOutcome(accepted={}, state={st_repr}, effects={fx_repr})",
            if self.accepted { "True" } else { "False" }
        ))
    }
}

/// Result of a non-mutating `Actor.preview(event)` evaluation.
///
/// Execute external I/O for `preview.effects`, then pass this handle to
/// `actor.commit(preview)` so the actor verifies the preview is not stale,
/// advances its state, and records `preview.event` in `actor.trace`.
///
/// Supports 2-tuple unpacking (`next_state, effects = actor.preview(event)`)
/// as well as attribute access (`preview.accepted`, `preview.next`,
/// `preview.effects`, `preview.event`, `preview.revision`).
#[pyclass(name = "Preview")]
pub struct PyPreview {
    pub(crate) accepted: bool,
    pub(crate) event: Py<PyAny>,
    pub(crate) next: Py<PyAny>,
    pub(crate) effects: Py<PyList>,
    pub(crate) revision: u64,
    pub(crate) runner_id: u64,
}

#[pymethods]
impl PyPreview {
    #[getter]
    fn accepted(&self) -> bool {
        self.accepted
    }

    #[getter]
    fn event(&self, py: Python<'_>) -> Py<PyAny> {
        self.event.clone_ref(py)
    }

    #[getter]
    fn next(&self, py: Python<'_>) -> Py<PyAny> {
        self.next.clone_ref(py)
    }

    #[getter]
    fn effects(&self, py: Python<'_>) -> Py<PyList> {
        self.effects.clone_ref(py)
    }

    #[getter]
    fn revision(&self) -> u64 {
        self.revision
    }

    fn __len__(&self) -> usize {
        2
    }

    fn __getitem__(&self, py: Python<'_>, idx: isize) -> PyResult<Py<PyAny>> {
        match idx {
            0 | -2 => Ok(self.next.clone_ref(py)),
            1 | -1 => Ok(self.effects.clone_ref(py).into_any()),
            _ => Err(PyIndexError::new_err("Preview index out of range")),
        }
    }

    fn __iter__(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let tuple = PyTuple::new(
            py,
            [self.next.bind(py).as_any(), self.effects.bind(py).as_any()],
        )?;
        Ok(tuple.call_method0("__iter__")?.unbind())
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let ev_repr: String = self.event.bind(py).repr()?.extract()?;
        let nxt_repr: String = self.next.bind(py).repr()?.extract()?;
        let fx_repr: String = self.effects.bind(py).repr()?.extract()?;
        Ok(format!(
            "Preview(accepted={}, event={ev_repr}, next={nxt_repr}, effects={fx_repr}, revision={})",
            if self.accepted { "True" } else { "False" },
            self.revision
        ))
    }
}

/// Internal rule-checked transition core backing `spectre.Actor` when created from a `Machine`.
#[pyclass(name = "_ActorCore")]
pub struct PyActorCore {
    pub(crate) state: Py<PyAny>,
    pub(crate) trace: Vec<Py<PyAny>>,
    pub(crate) history_limit: usize,
    pub(crate) revision: u64,
    pub(crate) runner_id: u64,
    pub(crate) check_rules: bool,
    pub(crate) transition: Py<PyAny>,
    pub(crate) phase: Py<PyAny>,
    pub(crate) is_terminal: Option<Py<PyAny>>,
    pub(crate) invariants: Vec<NamedRule>,
    pub(crate) pre: Vec<NamedRule>,
    pub(crate) post: Vec<PostRule>,
    pub(crate) in_phase: Vec<PhaseRule>,
    pub(crate) on_enter: Vec<PhaseRule>,
    pub(crate) on_exit: Vec<PhaseRule>,
    pub(crate) on_transition: Vec<TransitionRule>,
    pub(crate) forbid_transition: Vec<(Py<PyAny>, Py<PyAny>)>,
    pub(crate) no_effects_in: Vec<Py<PyAny>>,
    pub(crate) forbid_effect_in: Vec<PhaseRule>,
    pub(crate) effect_requires: Vec<EffectRequiresRule>,
    pub(crate) terminal_immutable: bool,
}

impl PyActorCore {
    pub(crate) fn preview_inner(
        &self,
        py: Python<'_>,
        event: &Bound<'_, PyAny>,
    ) -> PyResult<(bool, Py<PyAny>, Vec<Py<PyAny>>)> {
        let cur_state = self.state.bind(py);
        if self.check_rules {
            for rule in &self.pre {
                let res = rule.callback.bind(py).call1((cur_state, event))?;
                if let Err(msg) = interpret_rule_result(&rule.name, &res)? {
                    let formatted = format_runner_violation(
                        py,
                        "pre",
                        &rule.name,
                        &msg,
                        &self.trace,
                        Some(event),
                    )?;
                    return Err(PyAssertionError::new_err(formatted));
                }
            }
        }

        let before_key = snapshot_state_key(py, cur_state)?;
        let res = self.transition.bind(py).call1((cur_state, event))?;
        verify_state_unmutated(py, cur_state, before_key.as_deref())?;
        let (next_state, effects_vec, rejected) = if res.is_none() {
            (cur_state.clone(), Vec::new(), true)
        } else {
            let tuple = res.cast::<PyTuple>().map_err(|_| {
                PyTypeError::new_err(
                    "transition(state, event) must return a (next_state, effects) 2-tuple or None",
                )
            })?;
            if tuple.len() != 2 {
                return Err(PyTypeError::new_err(
                    "transition(state, event) must return a (next_state, effects) 2-tuple or None",
                ));
            }
            let next_state = tuple.get_item(0)?;
            let effects_obj = tuple.get_item(1)?;
            let mut effects_vec = Vec::new();
            for item in effects_obj.try_iter()? {
                effects_vec.push(item?.unbind());
            }
            (next_state, effects_vec, false)
        };

        if !self.check_rules {
            return Ok((!rejected, next_state.unbind(), effects_vec));
        }

        let effects_list = PyList::new(py, effects_vec.iter().map(|e| e.clone_ref(py)))?;

        for rule in &self.post {
            if rule.accepted_only && rejected {
                continue;
            }
            let res =
                rule.callback
                    .bind(py)
                    .call1((cur_state, event, &next_state, &effects_list))?;
            if let Err(msg) = interpret_rule_result(&rule.name, &res)? {
                let formatted = format_runner_violation(
                    py,
                    "post",
                    &rule.name,
                    &msg,
                    &self.trace,
                    Some(event),
                )?;
                return Err(PyAssertionError::new_err(formatted));
            }
        }

        if !self.on_enter.is_empty()
            || !self.on_exit.is_empty()
            || !self.on_transition.is_empty()
            || !self.forbid_transition.is_empty()
            || !self.no_effects_in.is_empty()
            || !self.forbid_effect_in.is_empty()
        {
            let prev_phase = self.phase.bind(py).call1((cur_state,))?;
            let next_phase = self.phase.bind(py).call1((&next_state,))?;
            for rule in &self.on_enter {
                let target = rule.phase.bind(py);
                if !prev_phase.eq(target)? && next_phase.eq(target)? {
                    let res = rule.callback.bind(py).call1((
                        cur_state,
                        event,
                        &next_state,
                        &effects_list,
                    ))?;
                    if let Err(msg) = interpret_rule_result(&rule.name, &res)? {
                        let formatted = format_runner_violation(
                            py,
                            "post",
                            &rule.name,
                            &msg,
                            &self.trace,
                            Some(event),
                        )?;
                        return Err(PyAssertionError::new_err(formatted));
                    }
                }
            }
            for rule in &self.on_exit {
                let target = rule.phase.bind(py);
                if prev_phase.eq(target)? && !next_phase.eq(target)? {
                    let res = rule.callback.bind(py).call1((
                        cur_state,
                        event,
                        &next_state,
                        &effects_list,
                    ))?;
                    if let Err(msg) = interpret_rule_result(&rule.name, &res)? {
                        let formatted = format_runner_violation(
                            py,
                            "post",
                            &rule.name,
                            &msg,
                            &self.trace,
                            Some(event),
                        )?;
                        return Err(PyAssertionError::new_err(formatted));
                    }
                }
            }
            for rule in &self.on_transition {
                if prev_phase.eq(rule.from_phase.bind(py))?
                    && next_phase.eq(rule.to_phase.bind(py))?
                {
                    let res = rule.callback.bind(py).call1((
                        cur_state,
                        event,
                        &next_state,
                        &effects_list,
                    ))?;
                    if let Err(msg) = interpret_rule_result(&rule.name, &res)? {
                        let formatted = format_runner_violation(
                            py,
                            "post",
                            &rule.name,
                            &msg,
                            &self.trace,
                            Some(event),
                        )?;
                        return Err(PyAssertionError::new_err(formatted));
                    }
                }
            }
            for (from_p, to_p) in &self.forbid_transition {
                if prev_phase.eq(from_p.bind(py))? && next_phase.eq(to_p.bind(py))? {
                    let from_repr = from_p.bind(py).repr()?.to_string_lossy().into_owned();
                    let to_repr = to_p.bind(py).repr()?.to_string_lossy().into_owned();
                    let name = format!("forbid_transition({from_repr} -> {to_repr})");
                    let msg = format!("forbidden transition {from_repr} -> {to_repr}");
                    let formatted =
                        format_runner_violation(py, "post", &name, &msg, &self.trace, Some(event))?;
                    return Err(PyAssertionError::new_err(formatted));
                }
            }
            for target_p in &self.no_effects_in {
                if prev_phase.eq(target_p.bind(py))? && !effects_vec.is_empty() {
                    let repr = target_p.bind(py).repr()?.to_string_lossy().into_owned();
                    let name = format!("no_effects_in({repr})");
                    let msg = format!("emitted effect(s) while in phase {repr}");
                    let formatted =
                        format_runner_violation(py, "post", &name, &msg, &self.trace, Some(event))?;
                    return Err(PyAssertionError::new_err(formatted));
                }
            }
            for rule in &self.forbid_effect_in {
                if prev_phase.eq(rule.phase.bind(py))? {
                    let pred = rule.callback.bind(py);
                    for fx in &effects_vec {
                        if pred.call1((fx.bind(py),))?.is_truthy()? {
                            let formatted = format_runner_violation(
                                py,
                                "post",
                                &rule.name,
                                &format!("Rule `{}` returned False", rule.name),
                                &self.trace,
                                Some(event),
                            )?;
                            return Err(PyAssertionError::new_err(formatted));
                        }
                    }
                }
            }
        }

        for rule in &self.effect_requires {
            let is_effect = rule.is_effect.bind(py);
            let mut matched = false;
            for fx in &effects_vec {
                if is_effect.call1((fx.bind(py),))?.is_truthy()? {
                    matched = true;
                    break;
                }
            }
            if matched {
                let res = rule
                    .allowed_when
                    .bind(py)
                    .call1((cur_state, event, &next_state))?;
                if let Err(msg) = interpret_rule_result(&rule.name, &res)? {
                    let formatted = format_runner_violation(
                        py,
                        "post",
                        &rule.name,
                        &msg,
                        &self.trace,
                        Some(event),
                    )?;
                    return Err(PyAssertionError::new_err(formatted));
                }
            }
        }

        if self.terminal_immutable
            && let Some(ref is_term) = self.is_terminal
            && is_term.bind(py).call1((cur_state,))?.is_truthy()?
            && (!next_state.eq(cur_state)? || !effects_vec.is_empty())
        {
            let formatted = format_runner_violation(
                py,
                "post",
                "terminal_immutable",
                "terminal state mutated or emitted effects",
                &self.trace,
                Some(event),
            )?;
            return Err(PyAssertionError::new_err(formatted));
        }

        if !rejected {
            check_py_invariants(
                py,
                &self.invariants,
                &self.in_phase,
                &self.phase,
                &next_state,
                &self.trace,
                Some(event),
            )?;
        }

        Ok((!rejected, next_state.unbind(), effects_vec))
    }

    fn record_event(&mut self, event: Py<PyAny>) {
        if self.history_limit > 0 {
            if self.trace.len() >= self.history_limit {
                let excess = self.trace.len() - self.history_limit + 1;
                self.trace.drain(..excess);
            }
            self.trace.push(event);
        }
    }

    pub(crate) fn step_inner(
        &mut self,
        py: Python<'_>,
        event: &Bound<'_, PyAny>,
    ) -> PyResult<(bool, Py<PyAny>, Vec<Py<PyAny>>)> {
        let (accepted, next_py, effects_vec) = self.preview_inner(py, event)?;
        self.state = next_py.clone_ref(py);
        self.revision = self.revision.wrapping_add(1);
        self.record_event(event.clone().unbind());
        Ok((accepted, next_py, effects_vec))
    }
}

#[pymethods]
impl PyActorCore {
    #[getter]
    fn state(&self, py: Python<'_>) -> Py<PyAny> {
        self.state.clone_ref(py)
    }

    #[getter]
    fn phase(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        Ok(self.phase.bind(py).call1((self.state.bind(py),))?.unbind())
    }

    #[getter]
    fn trace(&self, py: Python<'_>) -> PyResult<Py<PyList>> {
        Ok(PyList::new(py, self.trace.iter().map(|e| e.clone_ref(py)))?.unbind())
    }

    fn preview(&self, py: Python<'_>, event: Bound<'_, PyAny>) -> PyResult<PyPreview> {
        let (accepted, next_state, effects) = self.preview_inner(py, &event)?;
        let effects_list = PyList::new(py, effects)?.unbind();
        Ok(PyPreview {
            accepted,
            event: event.unbind(),
            next: next_state,
            effects: effects_list,
            revision: self.revision,
            runner_id: self.runner_id,
        })
    }

    fn commit(&mut self, py: Python<'_>, preview: &PyPreview) -> PyResult<()> {
        if preview.runner_id != self.runner_id {
            return Err(PyValueError::new_err(format!(
                "cannot commit Preview from a different Actor (preview actor_id {}, actor_id {})",
                preview.runner_id, self.runner_id
            )));
        }
        if preview.revision != self.revision {
            return Err(PyValueError::new_err(format!(
                "cannot commit stale Preview (preview revision {}, actor revision {})",
                preview.revision, self.revision
            )));
        }
        self.state = preview.next.clone_ref(py);
        self.revision = self.revision.wrapping_add(1);
        self.record_event(preview.event.clone_ref(py));
        Ok(())
    }

    fn rollback(&mut self, prev_state: Py<PyAny>) {
        self.state = prev_state;
        self.trace.clear();
        self.revision = self.revision.wrapping_add(1);
    }

    fn validate(&self, py: Python<'_>, state: Bound<'_, PyAny>) -> PyResult<()> {
        check_py_invariants(
            py,
            &self.invariants,
            &self.in_phase,
            &self.phase,
            &state,
            &self.trace,
            None,
        )
    }

    fn step(&mut self, py: Python<'_>, event: Bound<'_, PyAny>) -> PyResult<PyStepOutcome> {
        let (accepted, next_state, effects) = self.step_inner(py, &event)?;
        let effects_list = PyList::new(py, effects)?.unbind();
        Ok(PyStepOutcome {
            accepted,
            state: next_state,
            effects: effects_list,
        })
    }
}
