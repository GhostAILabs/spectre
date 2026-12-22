//! In-process Python bindings for [`spectre::verify`].

use std::cell::RefCell;

use pyo3::exceptions::{PyRuntimeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyDict, PyList, PyString, PyTuple};
use spectre::Machine;
use spectre::concurrency::check_lock_order as spectre_check_lock_order;
use spectre::verify::{
    DEFAULT_AUTO_MAX_STATES, DEFAULT_FUZZ_ITERATIONS, DEFAULT_FUZZ_MAX_STEPS, DEFAULT_FUZZ_SEED,
    Mode, RuleSet, VerifyConfig, VerifyReport as SpectreVerifyReport,
    Violation as SpectreViolation, ViolationKind, verify_from_seeds as spectre_verify_from_seeds,
};

/// Canonical JSON string representing a deterministic, hashable Python value.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct CanonicalJson(String);

struct NamedRule {
    name: String,
    callback: Py<PyAny>,
}

struct PyVerifyContext {
    json_dumps: Py<PyAny>,
    json_loads: Py<PyAny>,
    transition: Py<PyAny>,
    phase: Py<PyAny>,
    is_terminal: Option<Py<PyAny>>,
    py_err: Option<PyErr>,
}

impl PyVerifyContext {
    fn new(
        py: Python<'_>,
        transition: Bound<'_, PyAny>,
        phase: Bound<'_, PyAny>,
        is_terminal: Option<Bound<'_, PyAny>>,
    ) -> PyResult<Self> {
        ensure_callable(&transition, "transition")?;
        ensure_callable(&phase, "phase")?;
        if let Some(ref f) = is_terminal {
            ensure_callable(f, "is_terminal")?;
        }

        let json_mod = py.import("json")?;
        let functools_mod = py.import("functools")?;
        let dumps_fn = json_mod.getattr("dumps")?;
        let loads_fn = json_mod.getattr("loads")?;

        let kwargs = PyDict::new(py);
        kwargs.set_item("sort_keys", true)?;
        kwargs.set_item("separators", (",", ":"))?;
        let json_dumps = functools_mod
            .getattr("partial")?
            .call((dumps_fn,), Some(&kwargs))?;

        Ok(Self {
            json_dumps: json_dumps.unbind(),
            json_loads: loads_fn.unbind(),
            transition: transition.unbind(),
            phase: phase.unbind(),
            is_terminal: is_terminal.map(Bound::unbind),
            py_err: None,
        })
    }

    fn dump_py(&self, py: Python<'_>, obj: &Bound<'_, PyAny>) -> PyResult<CanonicalJson> {
        let s: String = self.json_dumps.bind(py).call1((obj,))?.extract()?;
        Ok(CanonicalJson(s))
    }

    fn load_py<'py>(&self, py: Python<'py>, val: &CanonicalJson) -> PyResult<Bound<'py, PyAny>> {
        self.json_loads.bind(py).call1((&val.0,))
    }
}

thread_local! {
    static ACTIVE_CTX: RefCell<Option<PyVerifyContext>> = const { RefCell::new(None) };
}

/// RAII guard that installs a [`PyVerifyContext`] for the duration of one verification call
/// and guarantees cleanup on normal return or panic.
struct ContextGuard;

impl ContextGuard {
    fn install(ctx: PyVerifyContext) -> PyResult<Self> {
        ACTIVE_CTX.with(|slot| {
            let mut borrow = slot.try_borrow_mut().map_err(|_| {
                PyRuntimeError::new_err("Nested spectre_py verification calls are not supported")
            })?;
            if borrow.is_some() {
                return Err(PyRuntimeError::new_err(
                    "Nested spectre_py verification calls are not supported",
                ));
            }
            *borrow = Some(ctx);
            Ok(Self)
        })
    }

    fn take_ctx(&self) -> Option<PyVerifyContext> {
        ACTIVE_CTX.with(|slot| slot.borrow_mut().take())
    }
}

impl Drop for ContextGuard {
    fn drop(&mut self) {
        ACTIVE_CTX.with(|slot| {
            if let Ok(mut borrow) = slot.try_borrow_mut() {
                *borrow = None;
            }
        });
    }
}

fn has_py_err() -> bool {
    ACTIVE_CTX.with(|slot| {
        slot.borrow()
            .as_ref()
            .is_some_and(|ctx| ctx.py_err.is_some())
    })
}

fn record_py_err(err: PyErr) {
    ACTIVE_CTX.with(|slot| {
        if let Some(ctx) = slot.borrow_mut().as_mut()
            && ctx.py_err.is_none()
        {
            ctx.py_err = Some(err);
        }
    });
}

fn clone_json_helpers(py: Python<'_>) -> Option<(Py<PyAny>, Py<PyAny>)> {
    ACTIVE_CTX.with(|slot| {
        let borrow = slot.borrow();
        let ctx = borrow.as_ref()?;
        if ctx.py_err.is_some() {
            return None;
        }
        Some((ctx.json_dumps.clone_ref(py), ctx.json_loads.clone_ref(py)))
    })
}

fn dump_with(
    py: Python<'_>,
    json_dumps: &Py<PyAny>,
    obj: &Bound<'_, PyAny>,
) -> PyResult<CanonicalJson> {
    let s: String = json_dumps.bind(py).call1((obj,))?.extract()?;
    Ok(CanonicalJson(s))
}

fn load_with<'py>(
    py: Python<'py>,
    json_loads: &Py<PyAny>,
    val: &CanonicalJson,
) -> PyResult<Bound<'py, PyAny>> {
    json_loads.bind(py).call1((&val.0,))
}

/// Spectre [`Machine`] adapter backed by the active thread-local Python callbacks.
struct PyMachine;

impl Machine for PyMachine {
    type State = CanonicalJson;
    type Event = CanonicalJson;
    type Effect = CanonicalJson;
    type Ctx = ();
    type Phase = CanonicalJson;

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        _ctx: &Self::Ctx,
    ) -> (Self::State, Vec<Self::Effect>) {
        Python::attach(|py| {
            let Some((json_dumps, json_loads, transition_fn)) = ACTIVE_CTX.with(|slot| {
                let borrow = slot.borrow();
                let ctx = borrow.as_ref()?;
                if ctx.py_err.is_some() {
                    return None;
                }
                Some((
                    ctx.json_dumps.clone_ref(py),
                    ctx.json_loads.clone_ref(py),
                    ctx.transition.clone_ref(py),
                ))
            }) else {
                return (state.clone(), Vec::new());
            };

            let result = (|| -> PyResult<(CanonicalJson, Vec<CanonicalJson>)> {
                let py_state = load_with(py, &json_loads, state)?;
                let py_event = load_with(py, &json_loads, event)?;
                let out = transition_fn.bind(py).call1((py_state, py_event))?;
                let tuple = out.cast::<PyTuple>().map_err(|_| {
                    PyTypeError::new_err(
                        "transition(state, event) must return a (next_state, effects) 2-tuple",
                    )
                })?;
                if tuple.len() != 2 {
                    return Err(PyTypeError::new_err(
                        "transition(state, event) must return a (next_state, effects) 2-tuple",
                    ));
                }
                let next_py = tuple.get_item(0)?;
                let effects_py = tuple.get_item(1)?;
                let next = dump_with(py, &json_dumps, &next_py)?;
                let mut effects = Vec::new();
                for item in effects_py.try_iter()? {
                    effects.push(dump_with(py, &json_dumps, &item?)?);
                }
                Ok((next, effects))
            })();

            match result {
                Ok(pair) => pair,
                Err(err) => {
                    record_py_err(err);
                    (state.clone(), Vec::new())
                }
            }
        })
    }

    fn phase(state: &Self::State) -> Self::Phase {
        Python::attach(|py| {
            let Some((json_dumps, json_loads, phase_fn)) = ACTIVE_CTX.with(|slot| {
                let borrow = slot.borrow();
                let ctx = borrow.as_ref()?;
                if ctx.py_err.is_some() {
                    return None;
                }
                Some((
                    ctx.json_dumps.clone_ref(py),
                    ctx.json_loads.clone_ref(py),
                    ctx.phase.clone_ref(py),
                ))
            }) else {
                return CanonicalJson("null".to_owned());
            };

            let result = (|| -> PyResult<CanonicalJson> {
                let py_state = load_with(py, &json_loads, state)?;
                let py_phase = phase_fn.bind(py).call1((py_state,))?;
                dump_with(py, &json_dumps, &py_phase)
            })();

            match result {
                Ok(p) => p,
                Err(err) => {
                    record_py_err(err);
                    CanonicalJson("null".to_owned())
                }
            }
        })
    }

    fn is_terminal(state: &Self::State) -> bool {
        Python::attach(|py| {
            let Some((json_loads, is_terminal_fn)) = ACTIVE_CTX.with(|slot| {
                let borrow = slot.borrow();
                let ctx = borrow.as_ref()?;
                if ctx.py_err.is_some() {
                    return None;
                }
                let cb = ctx.is_terminal.as_ref()?;
                Some((ctx.json_loads.clone_ref(py), cb.clone_ref(py)))
            }) else {
                return false;
            };

            let result = (|| -> PyResult<bool> {
                let py_state = load_with(py, &json_loads, state)?;
                is_terminal_fn.bind(py).call1((py_state,))?.is_truthy()
            })();

            match result {
                Ok(flag) => flag,
                Err(err) => {
                    record_py_err(err);
                    false
                }
            }
        })
    }
}

fn ensure_callable(obj: &Bound<'_, PyAny>, name: &str) -> PyResult<()> {
    if !obj.is_callable() {
        return Err(PyTypeError::new_err(format!("{name} must be callable")));
    }
    Ok(())
}

fn default_rule_name(cb: &Bound<'_, PyAny>, prefix: &str, idx: usize) -> String {
    if let Ok(name_attr) = cb.getattr("__name__")
        && let Ok(s) = name_attr.extract::<String>()
        && !s.is_empty()
        && s != "<lambda>"
    {
        return s;
    }
    format!("{prefix}_{idx}")
}

fn parse_rules(obj: Option<Bound<'_, PyAny>>, prefix: &str) -> PyResult<Vec<NamedRule>> {
    let Some(obj) = obj else {
        return Ok(Vec::new());
    };
    if obj.is_none() {
        return Ok(Vec::new());
    }

    if let Ok(dict) = obj.cast::<PyDict>() {
        let mut rules = Vec::with_capacity(dict.len());
        for (k, v) in dict.iter() {
            let name: String = k.extract().map_err(|_| {
                PyTypeError::new_err(format!("{prefix} dictionary keys must be strings"))
            })?;
            ensure_callable(&v, &format!("{prefix}[{name:?}]"))?;
            rules.push(NamedRule {
                name,
                callback: v.unbind(),
            });
        }
        return Ok(rules);
    }

    if obj.is_callable() {
        let name = default_rule_name(&obj, prefix, 0);
        return Ok(vec![NamedRule {
            name,
            callback: obj.unbind(),
        }]);
    }

    let mut rules = Vec::new();
    for (idx, item) in obj.try_iter()?.enumerate() {
        let item = item?;
        if let Ok(tuple) = item.cast::<PyTuple>()
            && tuple.len() == 2
        {
            let name: String = tuple.get_item(0)?.extract().map_err(|_| {
                PyTypeError::new_err(format!("{prefix} tuple entries must be (str, callable)"))
            })?;
            let cb = tuple.get_item(1)?;
            ensure_callable(&cb, &format!("{prefix}[{idx}]"))?;
            rules.push(NamedRule {
                name,
                callback: cb.unbind(),
            });
        } else if item.is_callable() {
            let name = default_rule_name(&item, prefix, idx);
            rules.push(NamedRule {
                name,
                callback: item.unbind(),
            });
        } else {
            return Err(PyTypeError::new_err(format!(
                "{prefix} entries must be callables or (name, callable) pairs"
            )));
        }
    }
    Ok(rules)
}

fn interpret_rule_result(
    rule_name: &str,
    result: &Bound<'_, PyAny>,
) -> PyResult<Result<(), String>> {
    if result.is_none() {
        return Ok(Ok(()));
    }
    if let Ok(b) = result.cast::<PyBool>() {
        return if b.is_true() {
            Ok(Ok(()))
        } else {
            Ok(Err(format!("Rule `{rule_name}` returned False")))
        };
    }
    if let Ok(s) = result.cast::<PyString>() {
        let msg: String = s.extract()?;
        return if msg.is_empty() {
            Ok(Err(format!("Rule `{rule_name}` failed")))
        } else {
            Ok(Err(msg))
        };
    }
    Err(PyTypeError::new_err(format!(
        "Rule `{rule_name}` must return bool, None, or str, got {}",
        result.get_type().name()?
    )))
}

fn build_ruleset(
    inv_rules: Vec<NamedRule>,
    pre_rules: Vec<NamedRule>,
    post_rules: Vec<NamedRule>,
) -> RuleSet<PyMachine> {
    let mut rules = RuleSet::new();

    for rule in inv_rules {
        let rule_name = rule.name.clone();
        let cb = rule.callback;
        rules = rules.invariant(rule.name, move |state: &CanonicalJson| {
            if has_py_err() {
                return Err("__py_exception__".to_owned());
            }
            Python::attach(|py| {
                let Some((_, json_loads)) = clone_json_helpers(py) else {
                    return Ok(());
                };
                let res = (|| -> PyResult<Result<(), String>> {
                    let py_state = load_with(py, &json_loads, state)?;
                    let out = cb.bind(py).call1((py_state,))?;
                    interpret_rule_result(&rule_name, &out)
                })();
                match res {
                    Ok(rule_res) => rule_res,
                    Err(err) => {
                        record_py_err(err);
                        Err("__py_exception__".to_owned())
                    }
                }
            })
        });
    }

    for rule in pre_rules {
        let rule_name = rule.name.clone();
        let cb = rule.callback;
        rules = rules.pre(
            rule.name,
            move |state: &CanonicalJson, event: &CanonicalJson| {
                if has_py_err() {
                    return Err("__py_exception__".to_owned());
                }
                Python::attach(|py| {
                    let Some((_, json_loads)) = clone_json_helpers(py) else {
                        return Ok(());
                    };
                    let res = (|| -> PyResult<Result<(), String>> {
                        let py_state = load_with(py, &json_loads, state)?;
                        let py_event = load_with(py, &json_loads, event)?;
                        let out = cb.bind(py).call1((py_state, py_event))?;
                        interpret_rule_result(&rule_name, &out)
                    })();
                    match res {
                        Ok(rule_res) => rule_res,
                        Err(err) => {
                            record_py_err(err);
                            Err("__py_exception__".to_owned())
                        }
                    }
                })
            },
        );
    }

    for rule in post_rules {
        let rule_name = rule.name.clone();
        let cb = rule.callback;
        rules = rules.post(
            rule.name,
            move |prev: &CanonicalJson,
                  event: &CanonicalJson,
                  next: &CanonicalJson,
                  effects: &[CanonicalJson]| {
                if has_py_err() {
                    return Err("__py_exception__".to_owned());
                }
                Python::attach(|py| {
                    let Some((_, json_loads)) = clone_json_helpers(py) else {
                        return Ok(());
                    };
                    let res = (|| -> PyResult<Result<(), String>> {
                        let py_prev = load_with(py, &json_loads, prev)?;
                        let py_event = load_with(py, &json_loads, event)?;
                        let py_next = load_with(py, &json_loads, next)?;
                        let py_effects = PyList::empty(py);
                        for eff in effects {
                            py_effects.append(load_with(py, &json_loads, eff)?)?;
                        }
                        let out = cb
                            .bind(py)
                            .call1((py_prev, py_event, py_next, py_effects))?;
                        interpret_rule_result(&rule_name, &out)
                    })();
                    match res {
                        Ok(rule_res) => rule_res,
                        Err(err) => {
                            record_py_err(err);
                            Err("__py_exception__".to_owned())
                        }
                    }
                })
            },
        );
    }

    rules
}

fn make_events_callback(events_fn: Py<PyAny>) -> impl Fn(&CanonicalJson) -> Vec<CanonicalJson> {
    move |state: &CanonicalJson| {
        Python::attach(|py| {
            let Some((json_dumps, json_loads)) = clone_json_helpers(py) else {
                return Vec::new();
            };
            let res = (|| -> PyResult<Vec<CanonicalJson>> {
                let py_state = load_with(py, &json_loads, state)?;
                let iterable = events_fn.bind(py).call1((py_state,))?;
                let mut out = Vec::new();
                for item in iterable.try_iter()? {
                    out.push(dump_with(py, &json_dumps, &item?)?);
                }
                Ok(out)
            })();
            match res {
                Ok(evs) => evs,
                Err(err) => {
                    record_py_err(err);
                    Vec::new()
                }
            }
        })
    }
}

fn violation_kind_str(kind: ViolationKind) -> &'static str {
    match kind {
        ViolationKind::Invariant => "invariant",
        ViolationKind::PreCondition => "pre_condition",
        ViolationKind::PostCondition => "post_condition",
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
}

#[pymethods]
impl PyViolation {
    fn __str__(&self, py: Python<'_>) -> PyResult<String> {
        let trace_list = self.trace.bind(py);
        let len = trace_list.len();
        let mut out = format!("FAIL [{}] {}: {}", self.kind, self.rule, self.message);
        if len == 0 {
            out.push_str("\n  trace: (initial state, 0 steps)");
        } else {
            let step_word = if len == 1 { "step" } else { "steps" };
            out.push_str(&format!("\n  trace ({len} {step_word}):"));
            for (idx, item) in trace_list.iter().enumerate() {
                let item_repr: String = item.repr()?.extract()?;
                out.push_str(&format!("\n    {}. {item_repr}", idx + 1));
            }
        }
        Ok(out)
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let trace_repr: String = self.trace.bind(py).repr()?.extract()?;
        Ok(format!(
            "Violation(kind={:?}, rule={:?}, message={:?}, trace={})",
            self.kind, self.rule, self.message, trace_repr
        ))
    }
}

/// Configuration for deterministic coverage-guided fuzzing passed to [`verify`].
#[pyclass(name = "FuzzOptions")]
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
    #[pyo3(signature = (*, iterations=200, max_steps=64, rng_seed=0x5EED_C0DE))]
    fn new(iterations: usize, max_steps: usize, rng_seed: u64) -> Self {
        Self {
            iterations,
            max_steps,
            rng_seed,
        }
    }

    fn __repr__(&self) -> String {
        format!(
            "FuzzOptions(iterations={}, max_steps={}, rng_seed={})",
            self.iterations, self.max_steps, self.rng_seed
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct FuzzParams {
    iterations: usize,
    max_steps: usize,
    rng_seed: u64,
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

fn parse_fuzz_option(fuzz: Option<Bound<'_, PyAny>>) -> PyResult<Option<FuzzParams>> {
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
    if let Ok(dict) = obj.cast::<PyDict>() {
        let mut opts = FuzzParams::default();
        for (k, v) in dict.iter() {
            let key: String = k
                .extract()
                .map_err(|_| PyTypeError::new_err("fuzz dict keys must be strings"))?;
            match key.as_str() {
                "iterations" => opts.iterations = v.extract()?,
                "max_steps" => opts.max_steps = v.extract()?,
                "rng_seed" => opts.rng_seed = v.extract()?,
                other => {
                    return Err(PyValueError::new_err(format!(
                        "Unknown fuzz option key: {other:?} (expected 'iterations', 'max_steps', or 'rng_seed')"
                    )));
                }
            }
        }
        return Ok(Some(opts));
    }
    Err(PyTypeError::new_err(
        "fuzz must be bool, None, FuzzOptions, or a dict with keys 'iterations', 'max_steps', 'rng_seed'",
    ))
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
}

#[pymethods]
impl PyVerifyReport {
    fn __str__(&self, py: Python<'_>) -> PyResult<String> {
        if self.ok {
            let mode = if self.exhaustive {
                "exhaustive"
            } else {
                "bounded"
            };
            return Ok(format!(
                "PASS ({mode}): {} states, {} transitions, {} phases",
                self.states_explored, self.transitions_explored, self.phases_reached
            ));
        }
        if let Some(ref v) = self.violation {
            return v.borrow(py).__str__(py);
        }
        Ok("FAIL: verification failed".to_owned())
    }

    fn __repr__(&self) -> String {
        format!(
            "VerifyReport(ok={}, states_explored={}, transitions_explored={}, phases_reached={}, exhaustive={}, violation={})",
            self.ok,
            self.states_explored,
            self.transitions_explored,
            self.phases_reached,
            self.exhaustive,
            if self.violation.is_some() {
                "Violation(...)"
            } else {
                "None"
            }
        )
    }
}

fn finalize_verify_result(
    py: Python<'_>,
    mut ctx: PyVerifyContext,
    result: Result<spectre::verify::VerifyReport, SpectreViolation<PyMachine>>,
) -> PyResult<PyVerifyReport> {
    if let Some(err) = ctx.py_err.take() {
        return Err(err);
    }

    match result {
        Ok(report) => Ok(PyVerifyReport {
            ok: true,
            states_explored: report.states_explored,
            transitions_explored: report.transitions_checked,
            phases_reached: report.phases_covered,
            exhaustive: report.exhaustive,
            violation: None,
        }),
        Err(violation) => {
            let py_trace = PyList::empty(py);
            for ev in &violation.trace {
                py_trace.append(ctx.load_py(py, ev)?)?;
            }
            let py_violation = Py::new(
                py,
                PyViolation {
                    kind: violation_kind_str(violation.kind).to_owned(),
                    rule: violation.rule,
                    message: violation.message,
                    trace: py_trace.unbind(),
                },
            )?;
            Ok(PyVerifyReport {
                ok: false,
                states_explored: 0,
                transitions_explored: 0,
                phases_reached: 0,
                exhaustive: false,
                violation: Some(py_violation),
            })
        }
    }
}

fn default_fuzz_arg() -> Py<PyAny> {
    Python::attach(|py| PyBool::new(py, true).to_owned().into_any().unbind())
}

/// Verify a state machine from `init` and/or `seeds` using bounded BFS followed
/// automatically by deterministic coverage-guided fuzzing (when `fuzz` is enabled
/// and BFS hits its state/depth bound) and counterexample shrinking.
#[pyfunction]
#[allow(clippy::too_many_arguments)]
#[pyo3(signature = (
    init=None,
    *,
    seeds=None,
    transition,
    events,
    phase,
    invariants=None,
    pre=None,
    post=None,
    is_terminal=None,
    max_states=10_000,
    max_depth=None,
    fuzz=default_fuzz_arg(),
))]
fn verify(
    py: Python<'_>,
    init: Option<Bound<'_, PyAny>>,
    seeds: Option<Bound<'_, PyAny>>,
    transition: Bound<'_, PyAny>,
    events: Bound<'_, PyAny>,
    phase: Bound<'_, PyAny>,
    invariants: Option<Bound<'_, PyAny>>,
    pre: Option<Bound<'_, PyAny>>,
    post: Option<Bound<'_, PyAny>>,
    is_terminal: Option<Bound<'_, PyAny>>,
    max_states: usize,
    max_depth: Option<usize>,
    fuzz: Py<PyAny>,
) -> PyResult<PyVerifyReport> {
    ensure_callable(&events, "events")?;
    let fuzz_opts = parse_fuzz_option(Some(fuzz.into_bound(py)))?;
    let inv_rules = parse_rules(invariants, "invariants")?;
    let pre_rules = parse_rules(pre, "pre")?;
    let post_rules = parse_rules(post, "post")?;
    let rules = build_ruleset(inv_rules, pre_rules, post_rules);

    let ctx = PyVerifyContext::new(py, transition, phase, is_terminal)?;

    let mut seed_states = Vec::new();
    if let Some(init_obj) = init
        && !init_obj.is_none()
    {
        seed_states.push(ctx.dump_py(py, &init_obj)?);
    }
    if let Some(seeds_obj) = seeds
        && !seeds_obj.is_none()
    {
        for item in seeds_obj.try_iter()? {
            seed_states.push(ctx.dump_py(py, &item?)?);
        }
    }
    if seed_states.is_empty() {
        return Err(PyValueError::new_err(
            "verify() requires `init`, non-empty `seeds`, or both",
        ));
    }

    let guard = ContextGuard::install(ctx)?;
    let events_cb = make_events_callback(events.unbind());
    let result = match fuzz_opts {
        None => spectre_verify_from_seeds(
            &seed_states,
            &(),
            &rules,
            &events_cb,
            VerifyConfig {
                mode: Mode::Exhaustive { max_states },
                max_depth,
            },
        ),
        Some(f) if max_states == 0 => spectre_verify_from_seeds(
            &seed_states,
            &(),
            &rules,
            &events_cb,
            VerifyConfig::fuzz(f.iterations, f.max_steps, f.rng_seed),
        ),
        Some(f) if max_states == DEFAULT_AUTO_MAX_STATES && f == FuzzParams::default() => {
            spectre_verify_from_seeds(
                &seed_states,
                &(),
                &rules,
                &events_cb,
                VerifyConfig {
                    mode: Mode::Auto,
                    max_depth,
                },
            )
        }
        Some(f) => {
            match spectre_verify_from_seeds(
                &seed_states,
                &(),
                &rules,
                &events_cb,
                VerifyConfig {
                    mode: Mode::Exhaustive { max_states },
                    max_depth,
                },
            ) {
                Ok(bfs_report) if bfs_report.exhaustive => Ok(bfs_report),
                Ok(bfs_report) => spectre_verify_from_seeds(
                    &seed_states,
                    &(),
                    &rules,
                    &events_cb,
                    VerifyConfig::fuzz(f.iterations, f.max_steps, f.rng_seed),
                )
                .map(|fuzz_report| SpectreVerifyReport {
                    states_explored: bfs_report.states_explored + fuzz_report.states_explored,
                    transitions_checked: bfs_report.transitions_checked
                        + fuzz_report.transitions_checked,
                    phases_covered: bfs_report.phases_covered.max(fuzz_report.phases_covered),
                    exhaustive: false,
                }),
                Err(violation) => Err(violation),
            }
        }
    };

    let ctx = guard
        .take_ctx()
        .ok_or_else(|| PyRuntimeError::new_err("Internal spectre_py context missing"))?;
    finalize_verify_result(py, ctx, result)
}

/// Check lock acquisition ordering by walking reachable transitions via bounded BFS,
/// building the directed resource lock-order graph (`held -> requested`), and checking
/// for cycles. Returns `None` when acyclic, or the exact cycle path as `list[str]`.
#[pyfunction]
#[allow(clippy::too_many_arguments)]
#[pyo3(signature = (
    init,
    transition,
    events,
    phase,
    held,
    requested,
    *,
    max_states=10_000,
))]
fn check_lock_order(
    py: Python<'_>,
    init: Bound<'_, PyAny>,
    transition: Bound<'_, PyAny>,
    events: Bound<'_, PyAny>,
    phase: Bound<'_, PyAny>,
    held: Bound<'_, PyAny>,
    requested: Bound<'_, PyAny>,
    max_states: usize,
) -> PyResult<Option<Vec<String>>> {
    ensure_callable(&events, "events")?;
    ensure_callable(&held, "held")?;
    ensure_callable(&requested, "requested")?;

    let ctx = PyVerifyContext::new(py, transition, phase, None)?;
    let init_state = ctx.dump_py(py, &init)?;
    let guard = ContextGuard::install(ctx)?;

    let events_cb = make_events_callback(events.unbind());
    let held_fn = held.unbind();
    let req_fn = requested.unbind();

    let make_resource_cb = |cb: Py<PyAny>| {
        move |state: &CanonicalJson, event: &CanonicalJson| -> Vec<String> {
            Python::attach(|py| {
                let Some((_, json_loads)) = clone_json_helpers(py) else {
                    return Vec::new();
                };
                let res = (|| -> PyResult<Vec<String>> {
                    let py_state = load_with(py, &json_loads, state)?;
                    let py_event = load_with(py, &json_loads, event)?;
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

    let result = spectre_check_lock_order::<PyMachine, String, _, _, _>(
        &init_state,
        &(),
        events_cb,
        make_resource_cb(held_fn),
        make_resource_cb(req_fn),
        max_states,
    );

    let mut ctx = guard
        .take_ctx()
        .ok_or_else(|| PyRuntimeError::new_err("Internal spectre_py context missing"))?;
    if let Some(err) = ctx.py_err.take() {
        return Err(err);
    }

    match result {
        Ok(_graph) => Ok(None),
        Err(cycle) => Ok(Some(cycle.path)),
    }
}

/// Native Python extension module exposing `spectre::verify` in-process.
#[pymodule]
fn spectre_py(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyFuzzOptions>()?;
    m.add_class::<PyVerifyReport>()?;
    m.add_class::<PyViolation>()?;
    m.add_function(wrap_pyfunction!(verify, m)?)?;
    m.add_function(wrap_pyfunction!(check_lock_order, m)?)?;
    Ok(())
}
