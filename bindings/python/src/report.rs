use pyo3::exceptions::{PyAssertionError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyDict, PyList};
use spectre::graph::PhaseGraph as SpectrePhaseGraph;
use spectre::verify::{
    DEFAULT_FUZZ_ITERATIONS, DEFAULT_FUZZ_MAX_STEPS, DEFAULT_FUZZ_SEED,
    LintWarning as SpectreLintWarning, TraceStep as SpectreTraceStep,
    VerifyReport as SpectreVerifyReport, Violation as SpectreViolation, ViolationKind,
};
use spectre::{HasPhase, Machine};

use crate::convert::{InternedVal, PyMachine, PyVerifyContext};
use crate::rules::{NamedRule, interpret_rule_result};

fn violation_kind_str(kind: ViolationKind) -> &'static str {
    match kind {
        ViolationKind::Invariant => "invariant",
        ViolationKind::PreCondition => "pre",
        ViolationKind::PostCondition => "post",
        ViolationKind::Reachability => "reachability",
        other => other.as_str(),
    }
}

/// Pre-formatted string wrapper whose `Debug` impl prints Python `repr()` verbatim,
/// enabling direct delegation to `spectre::verify::VerifyReport` formatters in Rust.
#[derive(Clone, PartialEq, Eq, Hash)]
struct ReprVal(String);

impl std::fmt::Debug for ReprVal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Pre-formatted Python state paired with its formatted phase for `PyFormattedMachine`.
#[derive(Clone, PartialEq, Eq, Hash)]
struct ReprState {
    repr: String,
    phase_repr: String,
}

impl std::fmt::Debug for ReprState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.repr)
    }
}

impl HasPhase for ReprState {
    type Phase = ReprVal;

    fn phase(&self) -> Self::Phase {
        ReprVal(self.phase_repr.clone())
    }
}

/// Zero-overhead formatting adapter allowing `PyVerifyReport` and `PyViolation` to
/// delegate `format_pretty`, `format_compact`, and `format_json` directly to `crates/spectre`.
struct PyFormattedMachine;

impl Machine for PyFormattedMachine {
    type State = ReprState;
    type Event = ReprVal;
    type Effect = ReprVal;
    type Ctx = ();

    fn transition(
        _state: &Self::State,
        _event: &Self::Event,
        _ctx: &Self::Ctx,
    ) -> Option<(Self::State, Vec<Self::Effect>)> {
        None
    }
}

fn repr_val(py: Python<'_>, ctx: &PyVerifyContext, val: InternedVal) -> PyResult<ReprVal> {
    let py_obj = ctx.get_py(py, val);
    let repr: String = py_obj.bind(py).repr()?.extract()?;
    Ok(ReprVal(repr))
}

fn repr_state(py: Python<'_>, ctx: &PyVerifyContext, val: InternedVal) -> PyResult<ReprState> {
    let py_obj = ctx.get_py(py, val);
    let bound = py_obj.bind(py);
    let repr: String = bound.repr()?.extract()?;
    let py_phase = ctx.phase.bind(py).call1((bound,))?;
    let phase_repr: String = py_phase.repr()?.extract()?;
    Ok(ReprState { repr, phase_repr })
}

pub(crate) fn build_py_trace_steps(
    seed: &InternedVal,
    trace: &[InternedVal],
    kind: ViolationKind,
) -> Vec<SpectreTraceStep<PyMachine>> {
    let mut steps = Vec::with_capacity(trace.len());
    let mut current = *seed;
    let last_idx = trace.len().saturating_sub(1);
    for (idx, event) in trace.iter().enumerate() {
        let is_blocked_pre = idx == last_idx && kind == ViolationKind::PreCondition;
        if is_blocked_pre {
            steps.push(SpectreTraceStep::new(
                idx + 1,
                *event,
                current,
                current,
                Vec::new(),
            ));
        } else {
            let (next, effects) = PyMachine::transition(&current, event, &())
                .unwrap_or_else(|| (current, Vec::new()));
            steps.push(SpectreTraceStep::new(
                idx + 1,
                *event,
                current,
                next,
                effects,
            ));
            current = next;
        }
    }
    steps
}

/// A single replayed transition step in a counterexample trajectory.
#[pyclass(name = "TraceStep")]
pub struct PyTraceStep {
    #[pyo3(get)]
    pub step: usize,
    #[pyo3(get)]
    pub event: Py<PyAny>,
    #[pyo3(get)]
    pub prev_state: Py<PyAny>,
    #[pyo3(get)]
    pub next_state: Py<PyAny>,
    #[pyo3(get)]
    pub effects: Py<PyList>,
}

#[pymethods]
impl PyTraceStep {
    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let ev: String = self.event.bind(py).repr()?.extract()?;
        let prev: String = self.prev_state.bind(py).repr()?.extract()?;
        let next: String = self.next_state.bind(py).repr()?.extract()?;
        let fx: String = self.effects.bind(py).repr()?.extract()?;
        Ok(format!(
            "TraceStep(step={}, event={}, prev_state={}, next_state={}, effects={})",
            self.step, ev, prev, next, fx
        ))
    }
}

/// Advisory warning emitted by a post-verification lint hook.
#[pyclass(name = "LintWarning")]
pub struct PyLintWarning {
    #[pyo3(get)]
    pub rule: String,
    #[pyo3(get)]
    pub message: String,
}

#[pymethods]
impl PyLintWarning {
    fn __str__(&self) -> String {
        format!("warning [lint] {}: {}", self.rule, self.message)
    }

    fn __repr__(&self) -> String {
        format!(
            "LintWarning(rule={:?}, message={:?})",
            self.rule, self.message
        )
    }

    fn __eq__(&self, other: &Bound<'_, PyAny>) -> bool {
        other
            .extract::<PyRef<'_, PyLintWarning>>()
            .is_ok_and(|o| self.rule == o.rule && self.message == o.message)
    }
}

/// Counterexample produced when a verification rule fails.
#[pyclass(name = "Violation")]
pub struct PyViolation {
    #[pyo3(get)]
    pub kind: String,
    #[pyo3(get)]
    pub rule: String,
    #[pyo3(get)]
    pub message: String,
    #[pyo3(get)]
    pub trace: Py<PyList>,
    #[pyo3(get)]
    pub seed_index: usize,
    #[pyo3(get)]
    pub steps: Py<PyList>,
    #[pyo3(get)]
    pub shrunk_from: Option<usize>,
    #[pyo3(get)]
    pub fuzz_repro: Option<(usize, usize, u64)>,
    inner: SpectreViolation<PyFormattedMachine>,
}

#[pymethods]
impl PyViolation {
    fn format_pretty(&self) -> String {
        self.inner.format_pretty()
    }

    fn format_compact(&self) -> String {
        self.inner.format_compact()
    }

    fn format_json(&self) -> String {
        self.inner.format_json()
    }

    fn __str__(&self) -> String {
        self.inner.format_pretty()
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let trace_repr: String = self.trace.bind(py).repr()?.extract()?;
        Ok(format!(
            "Violation(kind={:?}, rule={:?}, message={:?}, trace={}, seed_index={}, shrunk_from={:?}, fuzz_repro={:?})",
            self.kind,
            self.rule,
            self.message,
            trace_repr,
            self.seed_index,
            self.shrunk_from,
            self.fuzz_repro
        ))
    }
}

/// Configuration for deterministic random-walk fuzzing passed to [`verify`].
#[pyclass(name = "FuzzOptions", from_py_object)]
#[derive(Clone, Copy)]
pub struct PyFuzzOptions {
    #[pyo3(get, set)]
    pub iterations: usize,
    #[pyo3(get, set)]
    pub max_steps: usize,
    #[pyo3(get, set)]
    pub rng_seed: u64,
}

#[pymethods]
impl PyFuzzOptions {
    #[new]
    #[pyo3(signature = (*, iterations=500, max_steps=64, rng_seed=0x5EED_C0DE))]
    fn new(iterations: usize, max_steps: usize, rng_seed: u64) -> PyResult<Self> {
        if iterations == 0 {
            return Err(PyValueError::new_err("iterations must be >= 1"));
        }
        if max_steps == 0 {
            return Err(PyValueError::new_err("max_steps must be >= 1"));
        }
        Ok(Self {
            iterations,
            max_steps,
            rng_seed,
        })
    }

    fn __repr__(&self) -> String {
        format!(
            "FuzzOptions(iterations={}, max_steps={}, rng_seed={})",
            self.iterations, self.max_steps, self.rng_seed
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct FuzzParams {
    pub(crate) iterations: usize,
    pub(crate) max_steps: usize,
    pub(crate) rng_seed: u64,
}

impl Default for FuzzParams {
    fn default() -> Self {
        Self {
            iterations: DEFAULT_FUZZ_ITERATIONS,
            max_steps: DEFAULT_FUZZ_MAX_STEPS,
            rng_seed: DEFAULT_FUZZ_SEED,
        }
    }
}

pub(crate) fn parse_fuzz_option(fuzz: Option<Bound<'_, PyAny>>) -> PyResult<Option<FuzzParams>> {
    let Some(obj) = fuzz else {
        return Ok(None);
    };
    if obj.is_none() {
        return Ok(None);
    }
    if let Ok(b) = obj.cast::<PyBool>() {
        return if b.is_true() {
            Ok(Some(FuzzParams::default()))
        } else {
            Ok(None)
        };
    }
    if let Ok(opts) = obj.extract::<PyRef<'_, PyFuzzOptions>>() {
        return Ok(Some(FuzzParams {
            iterations: opts.iterations,
            max_steps: opts.max_steps,
            rng_seed: opts.rng_seed,
        }));
    }
    Err(PyTypeError::new_err(
        "fuzz must be False, True, None, or FuzzOptions",
    ))
}

pub(crate) struct PyScopeMeta {
    pub(crate) max_states: usize,
    pub(crate) max_depth: Option<usize>,
    pub(crate) max_steps: Option<usize>,
    pub(crate) finite_events: Option<Vec<String>>,
    pub(crate) invariants: Vec<String>,
    pub(crate) reachability: Vec<String>,
    pub(crate) transitions: Vec<String>,
    pub(crate) phase_rules: Vec<String>,
}

/// Summary returned by [`verify`].
#[pyclass(name = "VerifyReport")]
pub struct PyVerifyReport {
    #[pyo3(get)]
    pub ok: bool,
    #[pyo3(get)]
    pub states_explored: usize,
    #[pyo3(get)]
    pub transitions_explored: usize,
    #[pyo3(get)]
    pub phases_reached: usize,
    #[pyo3(get)]
    pub exhaustive: bool,
    #[pyo3(get)]
    pub violation: Option<Py<PyViolation>>,
    #[pyo3(get)]
    pub lints: Py<PyList>,
    #[pyo3(get)]
    pub reached_phases: Py<PyList>,
    #[pyo3(get)]
    pub dead_end_states: usize,
    #[pyo3(get)]
    pub max_branching: usize,
    #[pyo3(get)]
    pub counters: Py<PyDict>,
    #[pyo3(get)]
    pub maxima: Py<PyDict>,
    #[pyo3(get)]
    pub assumptions: Py<PyList>,
    inner: SpectreVerifyReport<PyFormattedMachine>,
    scope_summary_text: String,
}

fn compute_missing_phases<'py>(
    py: Python<'py>,
    reached: &Bound<'py, PyList>,
    expected: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyList>> {
    let missing = PyList::empty(py);
    for item in expected.try_iter()? {
        let item = item?;
        let mut is_reached = false;
        for r in reached.iter() {
            if item.eq(&r)? {
                is_reached = true;
                break;
            }
        }
        if !is_reached {
            let mut already_missing = false;
            for m in missing.iter() {
                if item.eq(&m)? {
                    already_missing = true;
                    break;
                }
            }
            if !already_missing {
                missing.append(item)?;
            }
        }
    }
    Ok(missing)
}

#[pymethods]
impl PyVerifyReport {
    fn has_lints(&self) -> bool {
        self.inner.has_lints()
    }

    fn missing_phases<'py>(
        &self,
        py: Python<'py>,
        expected: Bound<'py, PyAny>,
    ) -> PyResult<Py<PyList>> {
        let reached = self.reached_phases.bind(py);
        Ok(compute_missing_phases(py, reached, &expected)?.unbind())
    }

    fn format_pretty(&self) -> String {
        self.inner.format_pretty()
    }

    fn format_compact(&self) -> String {
        self.inner.format_compact()
    }

    fn format_json(&self) -> String {
        self.inner.format_json()
    }

    fn scope_summary(&self) -> String {
        self.scope_summary_text.clone()
    }

    #[pyo3(signature = (*, exhaustive = true, allow_lints = false))]
    fn assert_ok<'py>(
        slf: Bound<'py, Self>,
        exhaustive: bool,
        allow_lints: bool,
    ) -> PyResult<Bound<'py, Self>> {
        {
            let py = slf.py();
            let report = slf.borrow();
            if !report.ok {
                return Err(PyAssertionError::new_err(report.format_pretty()));
            }
            if report.states_explored == 0 {
                return Err(PyAssertionError::new_err(
                    "Spectre: verification explored 0 states (no initial seeds or max_states == 0)",
                ));
            }
            if exhaustive && !report.exhaustive {
                return Err(PyAssertionError::new_err(format!(
                    "Spectre: exhaustive verification required (no violation found, but exploration did not saturate):\n{}",
                    report.format_pretty()
                )));
            }
            let lint_count = report.lints.bind(py).len();
            if !allow_lints && lint_count > 0 {
                return Err(PyAssertionError::new_err(format!(
                    "Spectre: verification produced {lint_count} lint warning(s):\n{}",
                    report.format_pretty()
                )));
            }
        }
        Ok(slf)
    }

    fn __str__(&self) -> String {
        self.format_pretty()
    }

    fn __repr__(&self) -> String {
        format!(
            "VerifyReport(ok={}, states_explored={}, transitions_explored={}, phases_reached={}, exhaustive={}, dead_end_states={}, max_branching={}, lints={}, violation={})",
            self.ok,
            self.states_explored,
            self.transitions_explored,
            self.phases_reached,
            self.exhaustive,
            self.dead_end_states,
            self.max_branching,
            self.inner.lints.len(),
            if self.violation.is_some() {
                "Violation(...)"
            } else {
                "None"
            }
        )
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn finalize_verify_result(
    py: Python<'_>,
    mut ctx: PyVerifyContext,
    result: spectre::verify::VerifyResult<PyMachine>,
    partial_stats: Option<(usize, usize, usize)>,
    assumption_names: Vec<String>,
    require_phases: Option<Py<PyList>>,
    warn_dead_ends: bool,
    expected_dead_events: Option<Vec<Py<PyAny>>>,
    lint_rules: Vec<NamedRule>,
    scope_meta: PyScopeMeta,
) -> PyResult<Py<PyVerifyReport>> {
    if let Some(err) = ctx.py_err.take() {
        return Err(err);
    }

    let py_reached_phases = PyList::new(
        py,
        ctx.observed_phase_order.iter().map(|p| ctx.get_py(py, *p)),
    )?;

    match result {
        Ok(report) => {
            let py_counters = PyDict::new(py);
            for (k, v) in &report.counters {
                py_counters.set_item(k, *v)?;
            }
            let py_maxima = PyDict::new(py);
            for (k, v) in &report.maxima {
                py_maxima.set_item(k, *v)?;
            }
            let mut inner = SpectreVerifyReport::<PyFormattedMachine>::default();
            inner.states_explored = report.states_explored;
            inner.transitions_explored = report.transitions_explored;
            inner.phases_reached = report.phases_reached;
            inner.exhaustive = report.exhaustive;
            let assumptions = if report.assumptions.is_empty() {
                assumption_names
            } else {
                report.assumptions
            };
            let py_assumptions = PyList::new(py, &assumptions)?;
            let scope_summary_text = spectre::verify::render_scope_summary_v1(
                scope_meta.max_states,
                scope_meta.max_depth,
                scope_meta.max_steps,
                report.exhaustive,
                report.used_state_key,
                scope_meta.finite_events.as_deref(),
                &scope_meta.invariants,
                &scope_meta.reachability,
                &scope_meta.transitions,
                &scope_meta.phase_rules,
                &assumptions,
            );
            inner.used_state_key = report.used_state_key;
            inner.dead_end_states = report.dead_end_states;
            inner.max_branching = report.max_branching;
            inner.counters = report.counters;
            inner.maxima = report.maxima;
            inner.assumptions = assumptions;
            let py_report = Py::new(
                py,
                PyVerifyReport {
                    ok: true,
                    states_explored: report.states_explored,
                    transitions_explored: report.transitions_explored,
                    phases_reached: report.phases_reached,
                    exhaustive: report.exhaustive,
                    violation: None,
                    lints: PyList::empty(py).unbind(),
                    reached_phases: py_reached_phases.unbind(),
                    dead_end_states: report.dead_end_states,
                    max_branching: report.max_branching,
                    counters: py_counters.unbind(),
                    maxima: py_maxima.unbind(),
                    assumptions: py_assumptions.unbind(),
                    inner,
                    scope_summary_text,
                },
            )?;

            // Run post-verification lints on passing runs, preserving any lints
            // already emitted by Rust's `RuleSet::run_lints` (e.g. skipped reachability).
            let mut warnings: Vec<SpectreLintWarning> = report.lints;
            if let Some(expected) = require_phases {
                let missing = {
                    let borrowed = py_report.borrow(py);
                    compute_missing_phases(
                        py,
                        borrowed.reached_phases.bind(py),
                        expected.bind(py).as_any(),
                    )?
                };
                if !missing.is_empty() {
                    let missing_repr: String = missing.repr()?.extract()?;
                    warnings.push(SpectreLintWarning::new(
                        "require_phases",
                        format!("phase(s) not reached: {missing_repr}"),
                    ));
                }
            }
            if warn_dead_ends && report.dead_end_states > 0 {
                warnings.push(SpectreLintWarning::new(
                    "warn_dead_ends",
                    format!(
                        "{} non-terminal dead-end state(s) with no progress transitions",
                        report.dead_end_states
                    ),
                ));
            }
            if let Some(expected_events) = expected_dead_events {
                let mut never_generated = Vec::new();
                for ev in expected_events {
                    let ev_bound = ev.bind(py);
                    let id = ctx.intern_py(py, ev_bound)?;
                    if !ctx.observed_events.contains(id.0) {
                        let ev_repr: String = ev_bound.repr()?.extract()?;
                        never_generated.push(ev_repr);
                    }
                }
                if !never_generated.is_empty() {
                    warnings.push(SpectreLintWarning::new(
                        "dead_events",
                        format!(
                            "{} expected event(s) were never generated: {}",
                            never_generated.len(),
                            never_generated.join(", ")
                        ),
                    ));
                }
            }
            for rule in &lint_rules {
                let out = rule.callback.bind(py).call1((py_report.bind(py),))?;
                if let Err(message) = interpret_rule_result(&rule.name, &out)? {
                    warnings.push(SpectreLintWarning::new(rule.name.clone(), message));
                }
            }

            if !warnings.is_empty() {
                let py_lints = PyList::empty(py);
                for w in &warnings {
                    py_lints.append(Py::new(
                        py,
                        PyLintWarning {
                            rule: w.rule.clone(),
                            message: w.message.clone(),
                        },
                    )?)?;
                }
                let mut report_mut = py_report.borrow_mut(py);
                report_mut.inner.lints = warnings;
                report_mut.lints = py_lints.unbind();
            }

            Ok(py_report)
        }
        Err(violation) => {
            let py_trace = PyList::empty(py);
            let mut fmt_trace = Vec::with_capacity(violation.trace.len());
            for ev in &violation.trace {
                py_trace.append(ctx.get_py(py, *ev))?;
                fmt_trace.push(repr_val(py, &ctx, *ev)?);
            }

            let py_steps = PyList::empty(py);
            let mut fmt_steps = Vec::with_capacity(violation.steps.len());
            for s in &violation.steps {
                let py_effects = PyList::empty(py);
                let mut fmt_effects = Vec::with_capacity(s.effects.len());
                for fx in &s.effects {
                    py_effects.append(ctx.get_py(py, *fx))?;
                    fmt_effects.push(repr_val(py, &ctx, *fx)?);
                }
                py_steps.append(Py::new(
                    py,
                    PyTraceStep {
                        step: s.step,
                        event: ctx.get_py(py, s.event),
                        prev_state: ctx.get_py(py, s.prev_state),
                        next_state: ctx.get_py(py, s.next_state),
                        effects: py_effects.unbind(),
                    },
                )?)?;
                fmt_steps.push(SpectreTraceStep::new(
                    s.step,
                    repr_val(py, &ctx, s.event)?,
                    repr_state(py, &ctx, s.prev_state)?,
                    repr_state(py, &ctx, s.next_state)?,
                    fmt_effects,
                ));
            }

            let fmt_state = repr_state(py, &ctx, *violation.state)?;
            let mut fmt_violation = SpectreViolation::<PyFormattedMachine>::new(
                violation.kind,
                violation.rule.clone(),
                violation.message.clone(),
                fmt_trace,
                fmt_state,
            );
            fmt_violation.seed_index = violation.seed_index;
            fmt_violation.steps = fmt_steps;
            fmt_violation.shrunk_from = violation.shrunk_from;
            fmt_violation.fuzz_repro = violation.fuzz_repro;

            let used_state_key = violation.used_state_key();
            let scope_exhaustive = violation.kind == ViolationKind::Reachability;
            let py_violation = Py::new(
                py,
                PyViolation {
                    kind: violation_kind_str(violation.kind).to_owned(),
                    rule: violation.rule,
                    message: violation.message,
                    trace: py_trace.unbind(),
                    seed_index: violation.seed_index,
                    steps: py_steps.unbind(),
                    shrunk_from: violation.shrunk_from,
                    fuzz_repro: violation.fuzz_repro.map(|r| (r.runs, r.max_steps, r.seed)),
                    inner: fmt_violation.clone(),
                },
            )?;
            let (states_explored, transitions_explored, phases_reached) =
                partial_stats.unwrap_or((
                    violation.states_explored,
                    violation.transitions_explored,
                    violation.phases_reached,
                ));
            let py_assumptions = PyList::new(py, &assumption_names)?;
            let scope_summary_text = spectre::verify::render_scope_summary_v1(
                scope_meta.max_states,
                scope_meta.max_depth,
                scope_meta.max_steps,
                scope_exhaustive,
                used_state_key,
                scope_meta.finite_events.as_deref(),
                &scope_meta.invariants,
                &scope_meta.reachability,
                &scope_meta.transitions,
                &scope_meta.phase_rules,
                &assumption_names,
            );
            let mut inner = SpectreVerifyReport::<PyFormattedMachine>::default();
            inner.states_explored = states_explored;
            inner.transitions_explored = transitions_explored;
            inner.phases_reached = phases_reached;
            inner.used_state_key = used_state_key;
            inner.assumptions = assumption_names;
            inner.violation = Some(fmt_violation);
            Py::new(
                py,
                PyVerifyReport {
                    ok: false,
                    states_explored,
                    transitions_explored,
                    phases_reached,
                    exhaustive: false,
                    violation: Some(py_violation),
                    lints: PyList::empty(py).unbind(),
                    reached_phases: py_reached_phases.unbind(),
                    dead_end_states: 0,
                    max_branching: 0,
                    counters: PyDict::new(py).unbind(),
                    maxima: PyDict::new(py).unbind(),
                    assumptions: py_assumptions.unbind(),
                    inner,
                    scope_summary_text,
                },
            )
        }
    }
}

/// Directed graph of coarse machine phases extracted via bounded BFS.
#[pyclass(name = "PhaseGraph")]
pub struct PyPhaseGraph {
    #[pyo3(get)]
    pub initial: Py<PyAny>,
    #[pyo3(get)]
    pub phases: Py<PyList>,
    #[pyo3(get)]
    pub terminals: Py<PyList>,
    #[pyo3(get)]
    pub edges: Py<PyDict>,
    pub(crate) inner: SpectrePhaseGraph<String>,
}

#[pymethods]
impl PyPhaseGraph {
    fn to_mermaid(&self) -> String {
        self.inner.to_mermaid()
    }

    fn to_dot(&self) -> String {
        self.inner.to_dot()
    }

    fn to_latex(&self) -> String {
        self.inner.to_latex()
    }

    fn __str__(&self) -> String {
        self.inner.to_mermaid()
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let init_repr: String = self.initial.bind(py).repr()?.extract()?;
        Ok(format!(
            "PhaseGraph(initial={init_repr}, phases={}, terminals={}, edges={})",
            self.phases.bind(py).len(),
            self.terminals.bind(py).len(),
            self.edges.bind(py).len(),
        ))
    }
}
