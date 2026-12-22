//! In-process Python bindings for [`spectre::verify`].

use std::cell::RefCell;

use pyo3::exceptions::{PyRuntimeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyDict, PyList, PyString, PyTuple};
use spectre::Machine;
use spectre::verify::concurrency::check_deadlock_free as spectre_check_deadlock_free;
use spectre::verify::{
    FuzzOptions, InvariantFn, PostConditionFn, PreConditionFn, RuleSet, VerifyConfig,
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
    invariants: Vec<NamedRule>,
    pre: Vec<NamedRule>,
    post: Vec<NamedRule>,
    py_err: Option<PyErr>,
}

impl PyVerifyContext {
    #[allow(clippy::too_many_arguments)]
    fn new(
        py: Python<'_>,
        transition: Bound<'_, PyAny>,
        phase: Bound<'_, PyAny>,
        is_terminal: Option<Bound<'_, PyAny>>,
        invariants: Vec<NamedRule>,
        pre: Vec<NamedRule>,
        post: Vec<NamedRule>,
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
            invariants,
            pre,
            post,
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

fn eval_invariant_idx(idx: usize, state: &CanonicalJson) -> Result<(), &'static str> {
    if has_py_err() {
        return Err("__py_exception__");
    }
    Python::attach(|py| {
        let Some((json_loads, name, cb)) = ACTIVE_CTX.with(|slot| {
            let borrow = slot.borrow();
            let ctx = borrow.as_ref()?;
            let rule = ctx.invariants.get(idx)?;
            Some((
                ctx.json_loads.clone_ref(py),
                rule.name.clone(),
                rule.callback.clone_ref(py),
            ))
        }) else {
            return Ok(());
        };

        let res = (|| -> PyResult<Result<(), String>> {
            let py_state = load_with(py, &json_loads, state)?;
            let out = cb.bind(py).call1((py_state,))?;
            interpret_rule_result(&name, &out)
        })();

        match res {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err("py_rule_failed"),
            Err(err) => {
                record_py_err(err);
                Err("__py_exception__")
            }
        }
    })
}

fn eval_pre_idx(
    idx: usize,
    state: &CanonicalJson,
    event: &CanonicalJson,
) -> Result<(), &'static str> {
    if has_py_err() {
        return Err("__py_exception__");
    }
    Python::attach(|py| {
        let Some((json_loads, name, cb)) = ACTIVE_CTX.with(|slot| {
            let borrow = slot.borrow();
            let ctx = borrow.as_ref()?;
            let rule = ctx.pre.get(idx)?;
            Some((
                ctx.json_loads.clone_ref(py),
                rule.name.clone(),
                rule.callback.clone_ref(py),
            ))
        }) else {
            return Ok(());
        };

        let res = (|| -> PyResult<Result<(), String>> {
            let py_state = load_with(py, &json_loads, state)?;
            let py_event = load_with(py, &json_loads, event)?;
            let out = cb.bind(py).call1((py_state, py_event))?;
            interpret_rule_result(&name, &out)
        })();

        match res {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err("py_rule_failed"),
            Err(err) => {
                record_py_err(err);
                Err("__py_exception__")
            }
        }
    })
}

fn eval_post_idx(
    idx: usize,
    prev: &CanonicalJson,
    event: &CanonicalJson,
    next: &CanonicalJson,
    effects: &[CanonicalJson],
) -> Result<(), &'static str> {
    if has_py_err() {
        return Err("__py_exception__");
    }
    Python::attach(|py| {
        let Some((json_loads, name, cb)) = ACTIVE_CTX.with(|slot| {
            let borrow = slot.borrow();
            let ctx = borrow.as_ref()?;
            let rule = ctx.post.get(idx)?;
            Some((
                ctx.json_loads.clone_ref(py),
                rule.name.clone(),
                rule.callback.clone_ref(py),
            ))
        }) else {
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
            interpret_rule_result(&name, &out)
        })();

        match res {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err("py_rule_failed"),
            Err(err) => {
                record_py_err(err);
                Err("__py_exception__")
            }
        }
    })
}

const MAX_STATIC_SLOTS: usize = 32;

macro_rules! define_rule_slots {
    ($($idx:literal => ($inv:ident, $pre:ident, $post:ident, $name:literal)),* $(,)?) => {
        const SLOT_NAMES: [&str; MAX_STATIC_SLOTS] = [$($name),*];

        $(
            fn $inv(state: &CanonicalJson) -> Result<(), &'static str> {
                eval_invariant_idx($idx, state)
            }
            fn $pre(state: &CanonicalJson, event: &CanonicalJson, _ctx: &()) -> Result<(), &'static str> {
                eval_pre_idx($idx, state, event)
            }
            fn $post(
                prev: &CanonicalJson,
                event: &CanonicalJson,
                next: &CanonicalJson,
                effects: &[CanonicalJson],
            ) -> Result<(), &'static str> {
                eval_post_idx($idx, prev, event, next, effects)
            }
        )*

        const INV_SLOTS: [InvariantFn<PyMachine>; MAX_STATIC_SLOTS] = [$($inv),*];
        const PRE_SLOTS: [PreConditionFn<PyMachine>; MAX_STATIC_SLOTS] = [$($pre),*];
        const POST_SLOTS: [PostConditionFn<PyMachine>; MAX_STATIC_SLOTS] = [$($post),*];
    };
}

define_rule_slots!(
    0  => (inv_0,  pre_0,  post_0,  "0"),
    1  => (inv_1,  pre_1,  post_1,  "1"),
    2  => (inv_2,  pre_2,  post_2,  "2"),
    3  => (inv_3,  pre_3,  post_3,  "3"),
    4  => (inv_4,  pre_4,  post_4,  "4"),
    5  => (inv_5,  pre_5,  post_5,  "5"),
    6  => (inv_6,  pre_6,  post_6,  "6"),
    7  => (inv_7,  pre_7,  post_7,  "7"),
    8  => (inv_8,  pre_8,  post_8,  "8"),
    9  => (inv_9,  pre_9,  post_9,  "9"),
    10 => (inv_10, pre_10, post_10, "10"),
    11 => (inv_11, pre_11, post_11, "11"),
    12 => (inv_12, pre_12, post_12, "12"),
    13 => (inv_13, pre_13, post_13, "13"),
    14 => (inv_14, pre_14, post_14, "14"),
    15 => (inv_15, pre_15, post_15, "15"),
    16 => (inv_16, pre_16, post_16, "16"),
    17 => (inv_17, pre_17, post_17, "17"),
    18 => (inv_18, pre_18, post_18, "18"),
    19 => (inv_19, pre_19, post_19, "19"),
    20 => (inv_20, pre_20, post_20, "20"),
    21 => (inv_21, pre_21, post_21, "21"),
    22 => (inv_22, pre_22, post_22, "22"),
    23 => (inv_23, pre_23, post_23, "23"),
    24 => (inv_24, pre_24, post_24, "24"),
    25 => (inv_25, pre_25, post_25, "25"),
    26 => (inv_26, pre_26, post_26, "26"),
    27 => (inv_27, pre_27, post_27, "27"),
    28 => (inv_28, pre_28, post_28, "28"),
    29 => (inv_29, pre_29, post_29, "29"),
    30 => (inv_30, pre_30, post_30, "30"),
    31 => (inv_31, pre_31, post_31, "31"),
);

fn inv_overflow(state: &CanonicalJson) -> Result<(), &'static str> {
    let total = ACTIVE_CTX.with(|slot| slot.borrow().as_ref().map_or(0, |c| c.invariants.len()));
    for idx in MAX_STATIC_SLOTS..total {
        eval_invariant_idx(idx, state)?;
    }
    Ok(())
}

fn pre_overflow(
    state: &CanonicalJson,
    event: &CanonicalJson,
    _ctx: &(),
) -> Result<(), &'static str> {
    let total = ACTIVE_CTX.with(|slot| slot.borrow().as_ref().map_or(0, |c| c.pre.len()));
    for idx in MAX_STATIC_SLOTS..total {
        eval_pre_idx(idx, state, event)?;
    }
    Ok(())
}

fn post_overflow(
    prev: &CanonicalJson,
    event: &CanonicalJson,
    next: &CanonicalJson,
    effects: &[CanonicalJson],
) -> Result<(), &'static str> {
    let total = ACTIVE_CTX.with(|slot| slot.borrow().as_ref().map_or(0, |c| c.post.len()));
    for idx in MAX_STATIC_SLOTS..total {
        eval_post_idx(idx, prev, event, next, effects)?;
    }
    Ok(())
}

fn build_ruleset(inv_count: usize, pre_count: usize, post_count: usize) -> RuleSet<PyMachine> {
    let mut rules = RuleSet::new();
    for idx in 0..inv_count.min(MAX_STATIC_SLOTS) {
        rules = rules.invariant(SLOT_NAMES[idx], INV_SLOTS[idx]);
    }
    if inv_count > MAX_STATIC_SLOTS {
        rules = rules.invariant("overflow", inv_overflow);
    }

    for idx in 0..pre_count.min(MAX_STATIC_SLOTS) {
        rules = rules.pre(SLOT_NAMES[idx], PRE_SLOTS[idx]);
    }
    if pre_count > MAX_STATIC_SLOTS {
        rules = rules.pre("overflow", pre_overflow);
    }

    for idx in 0..post_count.min(MAX_STATIC_SLOTS) {
        rules = rules.post(SLOT_NAMES[idx], POST_SLOTS[idx]);
    }
    if post_count > MAX_STATIC_SLOTS {
        rules = rules.post("overflow", post_overflow);
    }

    rules
}

/// Replay the final (shrunk) violation once to obtain the exact Python rule name and message.
fn resolve_violation_details(
    py: Python<'_>,
    ctx: &PyVerifyContext,
    seeds: &[CanonicalJson],
    violation: &SpectreViolation<PyMachine>,
) -> PyResult<(String, String)> {
    let slot_idx = violation.rule.parse::<usize>().ok();

    match violation.kind {
        ViolationKind::Invariant => {
            let indices: Box<dyn Iterator<Item = usize>> = match slot_idx {
                Some(i) => Box::new(std::iter::once(i)),
                None => Box::new(MAX_STATIC_SLOTS..ctx.invariants.len()),
            };
            let py_state = ctx.load_py(py, &violation.state)?;
            for idx in indices {
                if let Some(rule) = ctx.invariants.get(idx) {
                    let out = rule.callback.bind(py).call1((&py_state,))?;
                    if let Err(msg) = interpret_rule_result(&rule.name, &out)? {
                        return Ok((rule.name.clone(), msg));
                    }
                }
            }
            Ok((violation.rule.to_owned(), violation.message.to_owned()))
        }
        ViolationKind::PreCondition => {
            if let Some((last_event, prefix)) = violation.trace.split_last() {
                for seed in seeds {
                    let mut state = seed.clone();
                    for ev in prefix {
                        state = run_single_transition(py, ctx, &state, ev)?.0;
                    }
                    let py_state = ctx.load_py(py, &state)?;
                    let py_event = ctx.load_py(py, last_event)?;
                    let indices: Box<dyn Iterator<Item = usize>> = match slot_idx {
                        Some(i) => Box::new(std::iter::once(i)),
                        None => Box::new(MAX_STATIC_SLOTS..ctx.pre.len()),
                    };
                    for idx in indices {
                        if let Some(rule) = ctx.pre.get(idx) {
                            let out = rule.callback.bind(py).call1((&py_state, &py_event))?;
                            if let Err(msg) = interpret_rule_result(&rule.name, &out)? {
                                return Ok((rule.name.clone(), msg));
                            }
                        }
                    }
                }
            }
            Ok((violation.rule.to_owned(), violation.message.to_owned()))
        }
        ViolationKind::PostCondition => {
            if let Some((last_event, prefix)) = violation.trace.split_last() {
                for seed in seeds {
                    let mut state = seed.clone();
                    for ev in prefix {
                        state = run_single_transition(py, ctx, &state, ev)?.0;
                    }
                    let (next, effects) = run_single_transition(py, ctx, &state, last_event)?;
                    let py_prev = ctx.load_py(py, &state)?;
                    let py_event = ctx.load_py(py, last_event)?;
                    let py_next = ctx.load_py(py, &next)?;
                    let py_effects = PyList::empty(py);
                    for eff in &effects {
                        py_effects.append(ctx.load_py(py, eff)?)?;
                    }
                    let indices: Box<dyn Iterator<Item = usize>> = match slot_idx {
                        Some(i) => Box::new(std::iter::once(i)),
                        None => Box::new(MAX_STATIC_SLOTS..ctx.post.len()),
                    };
                    for idx in indices {
                        if let Some(rule) = ctx.post.get(idx) {
                            let out = rule.callback.bind(py).call1((
                                &py_prev,
                                &py_event,
                                &py_next,
                                &py_effects,
                            ))?;
                            if let Err(msg) = interpret_rule_result(&rule.name, &out)? {
                                return Ok((rule.name.clone(), msg));
                            }
                        }
                    }
                }
            }
            Ok((violation.rule.to_owned(), violation.message.to_owned()))
        }
    }
}

fn run_single_transition(
    py: Python<'_>,
    ctx: &PyVerifyContext,
    state: &CanonicalJson,
    event: &CanonicalJson,
) -> PyResult<(CanonicalJson, Vec<CanonicalJson>)> {
    let py_state = ctx.load_py(py, state)?;
    let py_event = ctx.load_py(py, event)?;
    let out = ctx.transition.bind(py).call1((py_state, py_event))?;
    let tuple = out.cast::<PyTuple>().map_err(|_| {
        PyTypeError::new_err("transition(state, event) must return a (next_state, effects) 2-tuple")
    })?;
    let next = ctx.dump_py(py, &tuple.get_item(0)?)?;
    let mut effects = Vec::new();
    for item in tuple.get_item(1)?.try_iter()? {
        effects.push(ctx.dump_py(py, &item?)?);
    }
    Ok((next, effects))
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

fn parse_fuzz_option(fuzz: Option<Bound<'_, PyAny>>) -> PyResult<Option<FuzzOptions>> {
    let Some(obj) = fuzz else {
        return Ok(None);
    };
    if obj.is_none() {
        return Ok(None);
    }
    if let Ok(b) = obj.cast::<PyBool>() {
        return if b.is_true() {
            Ok(Some(FuzzOptions::default()))
        } else {
            Ok(None)
        };
    }
    if let Ok(opts) = obj.extract::<PyRef<'_, PyFuzzOptions>>() {
        return Ok(Some(FuzzOptions {
            iterations: opts.iterations,
            max_steps: opts.max_steps,
            rng_seed: opts.rng_seed,
        }));
    }
    if let Ok(dict) = obj.cast::<PyDict>() {
        let mut opts = FuzzOptions::default();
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
    seeds: &[CanonicalJson],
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
            let (rule, message) = resolve_violation_details(py, &ctx, seeds, &violation)?;
            let py_trace = PyList::empty(py);
            for ev in &violation.trace {
                py_trace.append(ctx.load_py(py, ev)?)?;
            }
            let py_violation = Py::new(
                py,
                PyViolation {
                    kind: violation_kind_str(violation.kind).to_owned(),
                    rule,
                    message,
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
    max_states=5_000,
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
    let rules = build_ruleset(inv_rules.len(), pre_rules.len(), post_rules.len());

    let ctx = PyVerifyContext::new(
        py,
        transition,
        phase,
        is_terminal,
        inv_rules,
        pre_rules,
        post_rules,
    )?;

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
    let config = VerifyConfig {
        max_states,
        max_depth,
        fuzz: fuzz_opts,
    };
    let result = spectre_verify_from_seeds(&seed_states, &(), &rules, events_cb, config);

    let ctx = guard
        .take_ctx()
        .ok_or_else(|| PyRuntimeError::new_err("Internal spectre_py context missing"))?;
    finalize_verify_result(py, ctx, &seed_states, result)
}

/// Check deadlock freedom by walking reachable transitions via bounded BFS,
/// building the directed resource wait-graph (`held -> requested`), and checking
/// for cycles. Returns `None` when deadlock-free, or the exact cycle path as `list[str]`.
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
fn check_deadlock_free(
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

    let ctx = PyVerifyContext::new(
        py,
        transition,
        phase,
        None,
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )?;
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

    let result = spectre_check_deadlock_free::<PyMachine, String, _, _, _>(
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
    m.add_function(wrap_pyfunction!(check_deadlock_free, m)?)?;
    Ok(())
}
