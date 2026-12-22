//! In-process Python bindings for [`spectre::verify`].

use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt::Write as _;

use pyo3::exceptions::{PyRuntimeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyDict, PyFloat, PyInt, PyList, PyString, PyTuple};
use spectre::Machine;
use spectre::concurrency::check_lock_order as spectre_check_lock_order;
use spectre::verify::{
    DEFAULT_AUTO_MAX_STATES, DEFAULT_FUZZ_ITERATIONS, DEFAULT_FUZZ_MAX_STEPS, DEFAULT_FUZZ_SEED,
    Mode, RuleSet, VerifyConfig, VerifyReport as SpectreVerifyReport,
    Violation as SpectreViolation, ViolationKind, verify_from_seeds as spectre_verify_from_seeds,
};

/// Interned identifier for a canonicalized Python value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct InternedVal(usize);

fn write_json_str(s: &str, out: &mut String) {
    out.push('"');
    if !s.bytes().any(|b| b == b'"' || b == b'\\' || b < 0x20) {
        out.push_str(s);
        out.push('"');
        return;
    }
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Write a deterministic canonical JSON representation of `obj` directly into `out`,
/// avoiding per-call Python `json.dumps` FFI overhead for common native Python types.
fn canonicalize_py(
    py: Python<'_>,
    obj: &Bound<'_, PyAny>,
    out: &mut String,
    json_dumps: &Py<PyAny>,
) -> PyResult<()> {
    if obj.is_none() {
        out.push_str("null");
        return Ok(());
    }
    if let Ok(b) = obj.cast::<PyBool>() {
        out.push_str(if b.is_true() { "true" } else { "false" });
        return Ok(());
    }
    if obj.is_instance_of::<PyInt>() {
        if let Ok(v) = obj.extract::<i64>() {
            let _ = write!(out, "{v}");
        } else {
            let s = obj.str()?;
            out.push_str(&s.to_cow()?);
        }
        return Ok(());
    }
    if let Ok(f) = obj.cast::<PyFloat>() {
        let v = f.value();
        if v == 0.0 {
            out.push_str("0.0");
        } else if v.is_finite() {
            let _ = write!(out, "{v:?}");
        } else if v.is_nan() {
            out.push_str("NaN");
        } else if v.is_sign_positive() {
            out.push_str("Infinity");
        } else {
            out.push_str("-Infinity");
        }
        return Ok(());
    }
    if let Ok(s) = obj.cast::<PyString>() {
        write_json_str(&s.to_cow()?, out);
        return Ok(());
    }
    if let Ok(list) = obj.cast::<PyList>() {
        out.push('[');
        for (idx, item) in list.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            canonicalize_py(py, &item, out, json_dumps)?;
        }
        out.push(']');
        return Ok(());
    }
    if let Ok(tuple) = obj.cast::<PyTuple>() {
        out.push('[');
        for (idx, item) in tuple.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            canonicalize_py(py, &item, out, json_dumps)?;
        }
        out.push(']');
        return Ok(());
    }
    if let Ok(dict) = obj.cast::<PyDict>() {
        let mut entries = Vec::with_capacity(dict.len());
        let mut all_str_keys = true;
        for (k, v) in dict.iter() {
            if let Ok(ks) = k.cast::<PyString>() {
                entries.push((ks.to_cow()?.into_owned(), v));
            } else {
                all_str_keys = false;
                break;
            }
        }
        if all_str_keys {
            entries.sort_by(|(a, _), (b, _)| a.cmp(b));
            out.push('{');
            for (idx, (k, v)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_json_str(k, out);
                out.push(':');
                canonicalize_py(py, v, out, json_dumps)?;
            }
            out.push('}');
            return Ok(());
        }
    }

    let dumped: String = json_dumps.bind(py).call1((obj,))?.extract()?;
    out.push_str(&dumped);
    Ok(())
}

struct NamedRule {
    name: String,
    callback: Py<PyAny>,
}

struct PyVerifyContext {
    json_dumps: Py<PyAny>,
    transition: Py<PyAny>,
    phase: Py<PyAny>,
    is_terminal: Option<Py<PyAny>>,
    key_to_id: HashMap<String, usize>,
    id_to_py: Vec<Py<PyAny>>,
    scratch: String,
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

        let kwargs = PyDict::new(py);
        kwargs.set_item("sort_keys", true)?;
        kwargs.set_item("separators", (",", ":"))?;
        let json_dumps = functools_mod
            .getattr("partial")?
            .call((dumps_fn,), Some(&kwargs))?;

        Ok(Self {
            json_dumps: json_dumps.unbind(),
            transition: transition.unbind(),
            phase: phase.unbind(),
            is_terminal: is_terminal.map(Bound::unbind),
            key_to_id: HashMap::new(),
            id_to_py: Vec::new(),
            scratch: String::with_capacity(128),
            py_err: None,
        })
    }

    fn intern_py(&mut self, py: Python<'_>, obj: &Bound<'_, PyAny>) -> PyResult<InternedVal> {
        self.scratch.clear();
        canonicalize_py(py, obj, &mut self.scratch, &self.json_dumps)?;
        if let Some(&id) = self.key_to_id.get(&self.scratch) {
            return Ok(InternedVal(id));
        }
        let id = self.id_to_py.len();
        self.key_to_id.insert(self.scratch.clone(), id);
        self.id_to_py.push(obj.clone().unbind());
        Ok(InternedVal(id))
    }

    fn get_py(&self, py: Python<'_>, val: InternedVal) -> Py<PyAny> {
        self.id_to_py[val.0].clone_ref(py)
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

fn lookup_py(py: Python<'_>, val: InternedVal) -> Option<Py<PyAny>> {
    ACTIVE_CTX.with(|slot| {
        let borrow = slot.borrow();
        let ctx = borrow.as_ref()?;
        if ctx.py_err.is_some() {
            return None;
        }
        Some(ctx.get_py(py, val))
    })
}

fn intern_in_active_ctx(py: Python<'_>, obj: &Bound<'_, PyAny>) -> PyResult<InternedVal> {
    ACTIVE_CTX.with(|slot| {
        let mut borrow = slot.borrow_mut();
        let ctx = borrow
            .as_mut()
            .ok_or_else(|| PyRuntimeError::new_err("Internal spectre_py context missing"))?;
        ctx.intern_py(py, obj)
    })
}

/// Spectre [`Machine`] adapter backed by the active thread-local Python callbacks.
struct PyMachine;

impl Machine for PyMachine {
    type State = InternedVal;
    type Event = InternedVal;
    type Effect = InternedVal;
    type Ctx = ();
    type Phase = InternedVal;

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        _ctx: &Self::Ctx,
    ) -> (Self::State, Vec<Self::Effect>) {
        Python::attach(|py| {
            let Some((transition_fn, py_state, py_event)) = ACTIVE_CTX.with(|slot| {
                let borrow = slot.borrow();
                let ctx = borrow.as_ref()?;
                if ctx.py_err.is_some() {
                    return None;
                }
                Some((
                    ctx.transition.clone_ref(py),
                    ctx.get_py(py, *state),
                    ctx.get_py(py, *event),
                ))
            }) else {
                return (*state, Vec::new());
            };

            let result = (|| -> PyResult<(InternedVal, Vec<InternedVal>)> {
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
                ACTIVE_CTX.with(|slot| {
                    let mut borrow = slot.borrow_mut();
                    let ctx = borrow.as_mut().ok_or_else(|| {
                        PyRuntimeError::new_err("Internal spectre_py context missing")
                    })?;
                    let next = ctx.intern_py(py, &next_py)?;
                    let mut effects = Vec::new();
                    for item in effects_py.try_iter()? {
                        effects.push(ctx.intern_py(py, &item?)?);
                    }
                    Ok((next, effects))
                })
            })();

            match result {
                Ok(pair) => pair,
                Err(err) => {
                    record_py_err(err);
                    (*state, Vec::new())
                }
            }
        })
    }

    fn phase(state: &Self::State) -> Self::Phase {
        Python::attach(|py| {
            let Some((phase_fn, py_state)) = ACTIVE_CTX.with(|slot| {
                let borrow = slot.borrow();
                let ctx = borrow.as_ref()?;
                if ctx.py_err.is_some() {
                    return None;
                }
                Some((ctx.phase.clone_ref(py), ctx.get_py(py, *state)))
            }) else {
                return InternedVal(0);
            };

            let result = (|| -> PyResult<InternedVal> {
                let py_phase = phase_fn.bind(py).call1((py_state,))?;
                intern_in_active_ctx(py, &py_phase)
            })();

            match result {
                Ok(p) => p,
                Err(err) => {
                    record_py_err(err);
                    InternedVal(0)
                }
            }
        })
    }

    fn is_terminal(state: &Self::State) -> bool {
        Python::attach(|py| {
            let Some((is_terminal_fn, py_state)) = ACTIVE_CTX.with(|slot| {
                let borrow = slot.borrow();
                let ctx = borrow.as_ref()?;
                if ctx.py_err.is_some() {
                    return None;
                }
                let cb = ctx.is_terminal.as_ref()?;
                Some((cb.clone_ref(py), ctx.get_py(py, *state)))
            }) else {
                return false;
            };

            let result =
                (|| -> PyResult<bool> { is_terminal_fn.bind(py).call1((py_state,))?.is_truthy() })(
                );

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
        rules = rules.invariant(rule.name, move |state: &InternedVal| {
            if has_py_err() {
                return Err("__py_exception__".to_owned());
            }
            Python::attach(|py| {
                let Some(py_state) = lookup_py(py, *state) else {
                    return Ok(());
                };
                let res = (|| -> PyResult<Result<(), String>> {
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
            move |state: &InternedVal, event: &InternedVal| {
                if has_py_err() {
                    return Err("__py_exception__".to_owned());
                }
                Python::attach(|py| {
                    let Some((py_state, py_event)) = ACTIVE_CTX.with(|slot| {
                        let borrow = slot.borrow();
                        let ctx = borrow.as_ref()?;
                        if ctx.py_err.is_some() {
                            return None;
                        }
                        Some((ctx.get_py(py, *state), ctx.get_py(py, *event)))
                    }) else {
                        return Ok(());
                    };
                    let res = (|| -> PyResult<Result<(), String>> {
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
            move |prev: &InternedVal,
                  event: &InternedVal,
                  next: &InternedVal,
                  effects: &[InternedVal]| {
                if has_py_err() {
                    return Err("__py_exception__".to_owned());
                }
                Python::attach(|py| {
                    let Some((py_prev, py_event, py_next, py_effects_vec)) =
                        ACTIVE_CTX.with(|slot| {
                            let borrow = slot.borrow();
                            let ctx = borrow.as_ref()?;
                            if ctx.py_err.is_some() {
                                return None;
                            }
                            let fx: Vec<Py<PyAny>> =
                                effects.iter().map(|eff| ctx.get_py(py, *eff)).collect();
                            Some((
                                ctx.get_py(py, *prev),
                                ctx.get_py(py, *event),
                                ctx.get_py(py, *next),
                                fx,
                            ))
                        })
                    else {
                        return Ok(());
                    };
                    let res = (|| -> PyResult<Result<(), String>> {
                        let py_effects = PyList::new(py, py_effects_vec)?;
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

fn make_events_callback(events_fn: Py<PyAny>) -> impl Fn(&InternedVal) -> Vec<InternedVal> {
    move |state: &InternedVal| {
        Python::attach(|py| {
            let Some(py_state) = lookup_py(py, *state) else {
                return Vec::new();
            };
            let res = (|| -> PyResult<Vec<InternedVal>> {
                let iterable = events_fn.bind(py).call1((py_state,))?;
                ACTIVE_CTX.with(|slot| {
                    let mut borrow = slot.borrow_mut();
                    let ctx = borrow.as_mut().ok_or_else(|| {
                        PyRuntimeError::new_err("Internal spectre_py context missing")
                    })?;
                    let mut out = Vec::new();
                    for item in iterable.try_iter()? {
                        out.push(ctx.intern_py(py, &item?)?);
                    }
                    Ok(out)
                })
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
                py_trace.append(ctx.get_py(py, *ev))?;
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

    let mut ctx = PyVerifyContext::new(py, transition, phase, is_terminal)?;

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
