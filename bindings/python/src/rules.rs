use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyInt, PyList, PyString};
use spectre::verify::RuleSet;

use crate::convert::{
    ACTIVE_CTX, InternedVal, PyMachine, PyVerifyContext, has_py_err, lookup_py, record_py_err,
};

pub(crate) struct NamedRule {
    pub(crate) name: String,
    pub(crate) callback: Py<PyAny>,
}

pub(crate) struct PostRule {
    pub(crate) name: String,
    pub(crate) callback: Py<PyAny>,
    pub(crate) accepted_only: bool,
}

pub(crate) fn clone_post_rules(py: Python<'_>, rules: &[PostRule]) -> Vec<PostRule> {
    rules
        .iter()
        .map(|r| PostRule {
            name: r.name.clone(),
            callback: r.callback.clone_ref(py),
            accepted_only: r.accepted_only,
        })
        .collect()
}

pub(crate) struct PhaseRule {
    pub(crate) phase: Py<PyAny>,
    pub(crate) name: String,
    pub(crate) callback: Py<PyAny>,
}

pub(crate) struct TransitionRule {
    pub(crate) from_phase: Py<PyAny>,
    pub(crate) to_phase: Py<PyAny>,
    pub(crate) name: String,
    pub(crate) callback: Py<PyAny>,
}

pub(crate) struct InternedPhaseRule {
    pub(crate) phase: InternedVal,
    pub(crate) name: String,
    pub(crate) callback: Py<PyAny>,
}

pub(crate) struct InternedTransitionRule {
    pub(crate) from_phase: InternedVal,
    pub(crate) to_phase: InternedVal,
    pub(crate) name: String,
    pub(crate) callback: Py<PyAny>,
}

pub(crate) struct EffectRequiresRule {
    pub(crate) name: String,
    pub(crate) is_effect: Py<PyAny>,
    pub(crate) allowed_when: Py<PyAny>,
}

pub(crate) fn interpret_rule_result(
    rule_name: &str,
    result: &Bound<'_, PyAny>,
) -> PyResult<Result<(), String>> {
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
        "Rule `{rule_name}` must return bool or str, got {}",
        result.get_type().name()?
    )))
}

pub(crate) fn parse_allowed_phases(
    phases: Option<Bound<'_, PyAny>>,
) -> PyResult<Option<Vec<Py<PyAny>>>> {
    let Some(obj) = phases else {
        return Ok(None);
    };
    if obj.is_none() {
        return Ok(None);
    }
    if obj.is_instance_of::<PyString>() || obj.is_instance_of::<pyo3::types::PyBytes>() {
        return Err(PyTypeError::new_err(
            "phases must be an iterable of phases, not str or bytes",
        ));
    }
    let mut out = Vec::new();
    for item in obj.try_iter()? {
        out.push(item?.unbind());
    }
    Ok(Some(out))
}

pub(crate) fn validate_phase(
    py: Python<'_>,
    allowed: Option<&[Py<PyAny>]>,
    phase: &Bound<'_, PyAny>,
) -> PyResult<()> {
    let Some(allowed) = allowed else {
        return Ok(());
    };
    for candidate in allowed {
        if candidate.bind(py).eq(phase)? {
            return Ok(());
        }
    }
    let label = phase.str()?.to_string_lossy().into_owned();
    Err(PyValueError::new_err(format!("unknown phase '{label}'")))
}

fn make_py_inv_closure(
    rule_name: String,
    cb: Py<PyAny>,
) -> impl Fn(&InternedVal) -> Result<(), String> + Send + Sync + 'static {
    move |state: &InternedVal| {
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
    }
}

fn make_py_post_closure(
    rule_name: String,
    cb: Py<PyAny>,
) -> impl Fn(&InternedVal, &InternedVal, &InternedVal, &[InternedVal]) -> Result<(), String>
+ Send
+ Sync
+ 'static {
    move |prev: &InternedVal, event: &InternedVal, next: &InternedVal, effects: &[InternedVal]| {
        if has_py_err() {
            return Err("__py_exception__".to_owned());
        }
        Python::attach(|py| {
            let Some((py_prev, py_event, py_next, py_effects_vec)) = ACTIVE_CTX.with(|slot| {
                let borrow = slot.borrow();
                let ctx = borrow.as_ref()?;
                if ctx.py_err.is_some() {
                    return None;
                }
                let fx: Vec<Py<PyAny>> = effects.iter().map(|eff| ctx.get_py(py, *eff)).collect();
                Some((
                    ctx.get_py(py, *prev),
                    ctx.get_py(py, *event),
                    ctx.get_py(py, *next),
                    fx,
                ))
            }) else {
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
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_ruleset(
    assume_rules: Vec<NamedRule>,
    inv_rules: Vec<NamedRule>,
    pre_rules: Vec<NamedRule>,
    post_rules: Vec<PostRule>,
    in_phase_rules: Vec<InternedPhaseRule>,
    on_enter_rules: Vec<InternedPhaseRule>,
    on_exit_rules: Vec<InternedPhaseRule>,
    on_transition_rules: Vec<InternedTransitionRule>,
    forbid_transition_rules: Vec<(InternedVal, InternedVal)>,
    no_effects_in_rules: Vec<InternedVal>,
    forbid_effect_in_rules: Vec<InternedPhaseRule>,
    effect_requires_rules: Vec<EffectRequiresRule>,
    terminal_immutable: bool,
    can_always_reach_terminal: bool,
    can_always_reach_rules: Vec<NamedRule>,
    count_transitions_rules: Vec<NamedRule>,
    track_max_rules: Vec<NamedRule>,
    warn_vacuous_rules: bool,
    warn_high_branching: Option<usize>,
    warn_dead_events: bool,
) -> RuleSet<PyMachine> {
    let mut rules = RuleSet::new();

    for rule in assume_rules {
        let rule_name = rule.name.clone();
        let cb = rule.callback;
        rules = rules.assume(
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

    for rule in inv_rules {
        let rule_name = rule.name.clone();
        rules = rules.invariant(rule.name, make_py_inv_closure(rule_name, rule.callback));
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
        let cb = make_py_post_closure(rule_name, rule.callback);
        rules = if rule.accepted_only {
            rules.post_accepted(rule.name, cb)
        } else {
            rules.post(rule.name, cb)
        };
    }

    for rule in in_phase_rules {
        let rule_name = rule.name.clone();
        rules = rules.in_phase(
            rule.phase,
            rule.name,
            make_py_inv_closure(rule_name, rule.callback),
        );
    }

    for rule in on_enter_rules {
        let rule_name = rule.name.clone();
        rules = rules.on_enter(
            rule.phase,
            rule.name,
            make_py_post_closure(rule_name, rule.callback),
        );
    }

    for rule in on_exit_rules {
        let rule_name = rule.name.clone();
        rules = rules.on_exit(
            rule.phase,
            rule.name,
            make_py_post_closure(rule_name, rule.callback),
        );
    }

    for rule in on_transition_rules {
        let rule_name = rule.name.clone();
        rules = rules.on_transition(
            rule.from_phase,
            rule.to_phase,
            rule.name,
            make_py_post_closure(rule_name, rule.callback),
        );
    }

    for (from_phase, to_phase) in forbid_transition_rules {
        rules = rules.forbid_transition(from_phase, to_phase);
    }

    for phase in no_effects_in_rules {
        rules = rules.no_effects_in(phase);
    }

    for rule in forbid_effect_in_rules {
        let cb = rule.callback;
        rules = rules.forbid_effect_in(rule.phase, rule.name, move |fx: &InternedVal| {
            if has_py_err() {
                return false;
            }
            Python::attach(|py| {
                let Some(py_fx) = lookup_py(py, *fx) else {
                    return false;
                };
                let res = (|| -> PyResult<bool> { cb.bind(py).call1((py_fx,))?.is_truthy() })();
                match res {
                    Ok(v) => v,
                    Err(err) => {
                        record_py_err(err);
                        false
                    }
                }
            })
        });
    }

    for rule in effect_requires_rules {
        let is_effect_cb = rule.is_effect;
        let allowed_when_cb = rule.allowed_when;
        let rule_name = rule.name.clone();
        rules = rules.effect_requires(
            rule.name,
            move |fx: &InternedVal| {
                if has_py_err() {
                    return false;
                }
                Python::attach(|py| {
                    let Some(py_fx) = lookup_py(py, *fx) else {
                        return false;
                    };
                    let res = (|| -> PyResult<bool> {
                        is_effect_cb.bind(py).call1((py_fx,))?.is_truthy()
                    })();
                    match res {
                        Ok(v) => v,
                        Err(err) => {
                            record_py_err(err);
                            false
                        }
                    }
                })
            },
            move |prev: &InternedVal, event: &InternedVal, next: &InternedVal| {
                if has_py_err() {
                    return Err("__py_exception__".to_owned());
                }
                Python::attach(|py| {
                    let Some((py_prev, py_event, py_next)) = ACTIVE_CTX.with(|slot| {
                        let borrow = slot.borrow();
                        let ctx = borrow.as_ref()?;
                        if ctx.py_err.is_some() {
                            return None;
                        }
                        Some((
                            ctx.get_py(py, *prev),
                            ctx.get_py(py, *event),
                            ctx.get_py(py, *next),
                        ))
                    }) else {
                        return Ok(());
                    };
                    let res = (|| -> PyResult<Result<(), String>> {
                        let out = allowed_when_cb
                            .bind(py)
                            .call1((py_prev, py_event, py_next))?;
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

    if terminal_immutable {
        rules = rules.terminal_immutable();
    }

    if can_always_reach_terminal {
        rules = rules.can_always_reach_terminal();
    }

    for rule in can_always_reach_rules {
        let cb = rule.callback;
        rules = rules.can_always_reach(rule.name, move |state: &InternedVal| {
            if has_py_err() {
                return true;
            }
            Python::attach(|py| {
                let Some(py_state) = lookup_py(py, *state) else {
                    return true;
                };
                let res = (|| -> PyResult<bool> { cb.bind(py).call1((py_state,))?.is_truthy() })();
                match res {
                    Ok(v) => v,
                    Err(err) => {
                        record_py_err(err);
                        true
                    }
                }
            })
        });
    }

    for rule in count_transitions_rules {
        let cb = rule.callback;
        rules = rules.count_transitions(
            rule.name,
            move |prev: &InternedVal,
                  event: &InternedVal,
                  next: &InternedVal,
                  effects: &[InternedVal]| {
                if has_py_err() {
                    return false;
                }
                Python::attach(|py| {
                    let Some((py_prev, py_event, py_next, py_effects)) = ACTIVE_CTX.with(|slot| {
                        let borrow = slot.borrow();
                        let ctx = borrow.as_ref()?;
                        if ctx.py_err.is_some() {
                            return None;
                        }
                        let fx: Vec<Py<PyAny>> =
                            effects.iter().map(|id| ctx.get_py(py, *id)).collect();
                        Some((
                            ctx.get_py(py, *prev),
                            ctx.get_py(py, *event),
                            ctx.get_py(py, *next),
                            fx,
                        ))
                    }) else {
                        return false;
                    };
                    let res = (|| -> PyResult<bool> {
                        let fx_list = PyList::new(py, py_effects)?;
                        cb.bind(py)
                            .call1((py_prev, py_event, py_next, fx_list))?
                            .is_truthy()
                    })();
                    match res {
                        Ok(v) => v,
                        Err(err) => {
                            record_py_err(err);
                            false
                        }
                    }
                })
            },
        );
    }

    for rule in track_max_rules {
        let rule_name = rule.name.clone();
        let cb = rule.callback;
        rules = rules.track_max(rule.name, move |state: &InternedVal| {
            if has_py_err() {
                return 0;
            }
            Python::attach(|py| {
                let Some(py_state) = lookup_py(py, *state) else {
                    return 0;
                };
                let res = (|| -> PyResult<u64> {
                    let out = cb.bind(py).call1((py_state,))?;
                    if out.is_instance_of::<PyBool>() || !out.is_instance_of::<PyInt>() {
                        return Err(PyValueError::new_err(format!(
                            "track_max `{rule_name}` must return a non-negative int, got {}",
                            out.get_type().name()?
                        )));
                    }
                    out.extract::<u64>().map_err(|_| {
                        PyValueError::new_err(format!(
                            "track_max `{rule_name}` must return a non-negative int within u64 range"
                        ))
                    })
                })();
                match res {
                    Ok(v) => v,
                    Err(err) => {
                        record_py_err(err);
                        0
                    }
                }
            })
        });
    }

    if warn_vacuous_rules {
        rules = rules.warn_vacuous_rules();
    }

    if let Some(limit) = warn_high_branching {
        rules = rules.warn_high_branching(limit);
    }

    if warn_dead_events {
        rules = rules.warn_dead_events();
    }

    rules
}

pub(crate) fn clone_named_rules(py: Python<'_>, rules: &[NamedRule]) -> Vec<NamedRule> {
    rules
        .iter()
        .map(|r| NamedRule {
            name: r.name.clone(),
            callback: r.callback.clone_ref(py),
        })
        .collect()
}

pub(crate) fn clone_phase_rules(py: Python<'_>, rules: &[PhaseRule]) -> Vec<PhaseRule> {
    rules
        .iter()
        .map(|r| PhaseRule {
            phase: r.phase.clone_ref(py),
            name: r.name.clone(),
            callback: r.callback.clone_ref(py),
        })
        .collect()
}

pub(crate) fn clone_transition_rules(
    py: Python<'_>,
    rules: &[TransitionRule],
) -> Vec<TransitionRule> {
    rules
        .iter()
        .map(|r| TransitionRule {
            from_phase: r.from_phase.clone_ref(py),
            to_phase: r.to_phase.clone_ref(py),
            name: r.name.clone(),
            callback: r.callback.clone_ref(py),
        })
        .collect()
}

pub(crate) fn clone_effect_requires_rules(
    py: Python<'_>,
    rules: &[EffectRequiresRule],
) -> Vec<EffectRequiresRule> {
    rules
        .iter()
        .map(|r| EffectRequiresRule {
            name: r.name.clone(),
            is_effect: r.is_effect.clone_ref(py),
            allowed_when: r.allowed_when.clone_ref(py),
        })
        .collect()
}

pub(crate) fn intern_phase_rules(
    py: Python<'_>,
    ctx: &mut PyVerifyContext,
    rules: Vec<PhaseRule>,
) -> PyResult<Vec<InternedPhaseRule>> {
    rules
        .into_iter()
        .map(|r| {
            let phase_id = ctx.intern_py(py, r.phase.bind(py))?;
            Ok(InternedPhaseRule {
                phase: phase_id,
                name: r.name,
                callback: r.callback,
            })
        })
        .collect()
}

pub(crate) fn intern_transition_rules(
    py: Python<'_>,
    ctx: &mut PyVerifyContext,
    rules: Vec<TransitionRule>,
) -> PyResult<Vec<InternedTransitionRule>> {
    rules
        .into_iter()
        .map(|r| {
            let from_phase = ctx.intern_py(py, r.from_phase.bind(py))?;
            let to_phase = ctx.intern_py(py, r.to_phase.bind(py))?;
            Ok(InternedTransitionRule {
                from_phase,
                to_phase,
                name: r.name,
                callback: r.callback,
            })
        })
        .collect()
}

/// Verify a state machine from `init` and/or `seeds` using bounded BFS followed
/// automatically by deterministic random-walk fuzzing (when `fuzz` is enabled
/// and BFS hits its state/depth bound) and counterexample shrinking.

#[pyclass]
pub(crate) struct PyNeverRule {
    pub(crate) pred: Py<PyAny>,
}

#[pymethods]
impl PyNeverRule {
    #[pyo3(signature = (state))]
    fn __call__(&self, py: Python<'_>, state: &Bound<'_, PyAny>) -> PyResult<bool> {
        Ok(!self.pred.bind(py).call1((state,))?.is_truthy()?)
    }
}

#[pyclass]
pub(crate) struct PyForbidPhaseRule {
    pub(crate) phase_fn: Py<PyAny>,
    pub(crate) forbidden: Py<PyAny>,
    pub(crate) message: String,
}

#[pymethods]
impl PyForbidPhaseRule {
    #[pyo3(signature = (state))]
    fn __call__(&self, py: Python<'_>, state: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let p = self.phase_fn.bind(py).call1((state,))?;
        if p.eq(self.forbidden.bind(py))? {
            Ok(PyString::new(py, &self.message).into_any().unbind())
        } else {
            Ok(PyBool::new(py, true).to_owned().into_any().unbind())
        }
    }
}

#[pyclass]
pub(crate) struct PyAllowPhaseTransitionsRule {
    pub(crate) phase_fn: Py<PyAny>,
    pub(crate) allowed_cb: Option<Py<PyAny>>,
    pub(crate) allowed_pairs: Vec<(Py<PyAny>, Py<PyAny>)>,
}

#[pymethods]
impl PyAllowPhaseTransitionsRule {
    #[pyo3(signature = (prev, _event, next, _effects))]
    fn __call__(
        &self,
        py: Python<'_>,
        prev: &Bound<'_, PyAny>,
        _event: &Bound<'_, PyAny>,
        next: &Bound<'_, PyAny>,
        _effects: &Bound<'_, PyAny>,
    ) -> PyResult<Py<PyAny>> {
        let p_old = self.phase_fn.bind(py).call1((prev,))?;
        let p_new = self.phase_fn.bind(py).call1((next,))?;
        let ok = if let Some(ref cb) = self.allowed_cb {
            cb.bind(py).call1((&p_old, &p_new))?.is_truthy()?
        } else {
            let mut found = false;
            for (from_p, to_p) in &self.allowed_pairs {
                if p_old.eq(from_p.bind(py))? && p_new.eq(to_p.bind(py))? {
                    found = true;
                    break;
                }
            }
            found
        };
        if ok {
            Ok(PyBool::new(py, true).to_owned().into_any().unbind())
        } else {
            let old_repr: String = p_old.repr()?.extract()?;
            let new_repr: String = p_new.repr()?.extract()?;
            let msg = format!("disallowed phase transition {old_repr} -> {new_repr}");
            Ok(PyString::new(py, &msg).into_any().unbind())
        }
    }
}
