use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyByteArray, PyBytes, PyDict, PyList, PyString};

use crate::convert::ensure_callable;
use crate::report::{PyPhaseGraph, PyVerifyReport};
use crate::rules::{
    EffectRequiresRule, NamedRule, PhaseRule, PostRule, PyForbidPhaseRule, PyNeverRule,
    TransitionRule, clone_effect_requires_rules, clone_named_rules, clone_phase_rules,
    clone_post_rules, clone_transition_rules, parse_allowed_phases, validate_phase,
};
use crate::runner::{PyActorCore, check_py_invariants, next_runner_id};

mod args;
mod bfs;
mod graph;
mod verify;

pub(crate) use args::resolve_transition_arg;
use args::{
    PyDefaultPhase, build_allow_phase_transitions_rule, normalize_events_arg, resolve_terminal_arg,
};
use verify::verify_impl;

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
        let terminal_bound = resolve_terminal_arg(
            py,
            terminal,
            &phase_bound,
            has_explicit_phase,
            allowed_phases.as_deref(),
        )?;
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
        let rule_obj = build_allow_phase_transitions_rule(
            py,
            phase_fn,
            slf.allowed_phases.as_deref(),
            allowed,
        )?;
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
        graph::build_phase_graph(py, self, max_states)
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
