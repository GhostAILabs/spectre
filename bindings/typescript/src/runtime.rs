//! Thread-local JS callback runtime and the `call_*` trampolines used by the Rust engine.

use std::cell::RefCell;

use napi::{Env, Error, JsFunction, JsObject, JsUnknown, Result, Status, ValueType};
use spectre::system::{Network as SpectreNetwork, SystemEventKind};

use crate::{JS_ERROR_MSG, JsEffect, JsEvent, JsPhase, JsState};

pub(crate) struct Runtime {
    pub(crate) env: Env,
    pub(crate) transition: JsFunction,
    pub(crate) events: JsFunction,
    pub(crate) phase: JsFunction,
    pub(crate) describe: Option<JsFunction>,
    pub(crate) is_terminal: Option<JsFunction>,
    pub(crate) state_key: Option<JsFunction>,
    pub(crate) classify_event: Option<JsFunction>,
    pub(crate) fuzz_network: Option<SpectreNetwork>,
    pub(crate) held: Option<JsFunction>,
    pub(crate) requested: Option<JsFunction>,
    pub(crate) assumptions: Vec<JsFunction>,
    pub(crate) invariants: Vec<JsFunction>,
    pub(crate) pre: Vec<JsFunction>,
    pub(crate) post: Vec<JsFunction>,
    pub(crate) effect_preds: Vec<JsFunction>,
    pub(crate) effect_allowed: Vec<JsFunction>,
    pub(crate) can_always_reach: Vec<JsFunction>,
    pub(crate) count_transitions: Vec<JsFunction>,
    pub(crate) track_max: Vec<JsFunction>,
    pub(crate) error: Option<Error>,
}

thread_local! {
    pub(crate) static RUNTIME: RefCell<Option<Runtime>> = const { RefCell::new(None) };
}

pub(crate) struct RuntimeGuard;

impl RuntimeGuard {
    pub(crate) fn install(rt: Runtime) -> Result<Self> {
        RUNTIME.with(|cell| {
            let mut slot = cell.borrow_mut();
            if slot.is_some() {
                return Err(Error::from_reason(
                    "nested spectre verification calls are not supported",
                ));
            }
            *slot = Some(rt);
            Ok(Self)
        })
    }
}

impl Drop for RuntimeGuard {
    fn drop(&mut self) {
        RUNTIME.with(|cell| {
            *cell.borrow_mut() = None;
        });
    }
}

pub(crate) fn take_runtime_error() -> Option<Error> {
    RUNTIME.with(|cell| cell.borrow_mut().as_mut().and_then(|rt| rt.error.take()))
}

fn js_unknown_to_u32_vec(val: JsUnknown, label: &str) -> Result<Vec<u32>> {
    if !val.is_array()? {
        return Err(Error::new(
            Status::InvalidArg,
            format!("{label} callback must return an array of integer ids"),
        ));
    }
    let arr: JsObject = val.coerce_to_object()?;
    let len = arr.get_array_length()?;
    let mut out = Vec::with_capacity(len as usize);
    for idx in 0..len {
        let elem: JsUnknown = arr.get_element(idx)?;
        if elem.get_type()? != ValueType::Number {
            return Err(Error::new(
                Status::InvalidArg,
                format!("{label} callback array element {idx} must be a number"),
            ));
        }
        out.push(elem.coerce_to_number()?.get_uint32()?);
    }
    Ok(out)
}

fn js_unknown_to_string_vec(val: JsUnknown, label: &str) -> Result<Vec<String>> {
    if !val.is_array()? {
        return Err(Error::new(
            Status::InvalidArg,
            format!("{label} callback must return an array of strings"),
        ));
    }
    let arr: JsObject = val.coerce_to_object()?;
    let len = arr.get_array_length()?;
    let mut out = Vec::with_capacity(len as usize);
    for idx in 0..len {
        let elem: JsUnknown = arr.get_element(idx)?;
        if elem.get_type()? != ValueType::String {
            return Err(Error::new(
                Status::InvalidArg,
                format!("{label} callback array element {idx} must be a string"),
            ));
        }
        out.push(elem.coerce_to_string()?.into_utf8()?.into_owned()?);
    }
    Ok(out)
}

pub(crate) fn eval_rule_result(res: JsUnknown, rule_name: &str) -> Result<Option<String>> {
    match res.get_type()? {
        ValueType::Boolean => {
            if res.coerce_to_bool()?.get_value()? {
                Ok(None)
            } else {
                Ok(Some(format!("{rule_name} violated")))
            }
        }
        ValueType::String => {
            let msg = res.coerce_to_string()?.into_utf8()?.into_owned()?;
            if msg.is_empty() {
                Ok(Some(format!("{rule_name} violated")))
            } else {
                Ok(Some(msg))
            }
        }
        other => Err(Error::new(
            Status::InvalidArg,
            format!("rule `{rule_name}` must return boolean or string (got {other:?})"),
        )),
    }
}

pub(crate) fn call_classify_event(event: JsEvent) -> SystemEventKind {
    RUNTIME.with(|cell| {
        let mut borrow = cell.borrow_mut();
        let Some(rt) = borrow.as_mut() else {
            return SystemEventKind::Normal;
        };
        if rt.error.is_some() {
            return SystemEventKind::Normal;
        }
        let Some(func) = rt.classify_event.as_ref() else {
            return SystemEventKind::Normal;
        };
        let result = (|| -> Result<u32> {
            let arg = rt.env.create_uint32(event.0)?;
            let out: JsUnknown = func.call(None, &[arg])?;
            out.coerce_to_number()?.get_uint32()
        })();
        match result {
            Ok(1) => SystemEventKind::Drop,
            Ok(2) => SystemEventKind::Duplicate,
            Ok(3) => SystemEventKind::Crash,
            Ok(4) => SystemEventKind::Partition,
            Ok(_) => SystemEventKind::Normal,
            Err(err) => {
                rt.error = Some(err);
                SystemEventKind::Normal
            }
        }
    })
}

pub(crate) fn call_describe(kind: u32, id: u32) -> String {
    RUNTIME.with(|cell| {
        let mut borrow = cell.borrow_mut();
        let Some(rt) = borrow.as_mut() else {
            return format!("#{id}");
        };
        if rt.error.is_some() {
            return format!("#{id}");
        }
        let Some(func) = rt.describe.as_ref() else {
            return format!("#{id}");
        };
        let res = (|| -> Result<String> {
            let js_kind = rt.env.create_uint32(kind)?.into_unknown();
            let js_id = rt.env.create_uint32(id)?.into_unknown();
            let out = func.call(None, &[js_kind, js_id])?;
            out.coerce_to_string()?.into_utf8()?.into_owned()
        })();
        match res {
            Ok(s) => s,
            Err(err) => {
                rt.error = Some(err);
                format!("#{id}")
            }
        }
    })
}

pub(crate) fn call_transition(
    state: &JsState,
    event: &JsEvent,
) -> Option<(JsState, Vec<JsEffect>)> {
    RUNTIME.with(|cell| {
        let mut borrow = cell.borrow_mut();
        let rt = borrow.as_mut()?;
        if rt.error.is_some() {
            return None;
        }

        let res = (|| -> Result<Option<(JsState, Vec<JsEffect>)>> {
            let js_state = rt.env.create_uint32(state.0)?.into_unknown();
            let js_event = rt.env.create_uint32(event.0)?.into_unknown();
            let out = rt.transition.call(None, &[js_state, js_event])?;
            if out.get_type()? == ValueType::Null {
                return Ok(None);
            }
            if !out.is_array()? {
                return Err(Error::new(
                    Status::InvalidArg,
                    "transition callback must return [nextState, effects] or null",
                ));
            }
            let tuple: JsObject = out.coerce_to_object()?;
            let len = tuple.get_array_length()?;
            if len < 2 {
                return Err(Error::new(
                    Status::InvalidArg,
                    "transition callback must return a 2-tuple [nextState, effects] or null",
                ));
            }
            let next_raw: JsUnknown = tuple.get_element(0)?;
            if next_raw.get_type()? != ValueType::Number {
                return Err(Error::new(
                    Status::InvalidArg,
                    "transition nextState id must be a number",
                ));
            }
            let next_state = JsState(next_raw.coerce_to_number()?.get_uint32()?);
            let effects_raw: JsUnknown = tuple.get_element(1)?;
            let effects = js_unknown_to_u32_vec(effects_raw, "transition effects")?
                .into_iter()
                .map(JsEffect)
                .collect();
            Ok(Some((next_state, effects)))
        })();

        match res {
            Ok(pair) => pair,
            Err(err) => {
                rt.error = Some(err);
                None
            }
        }
    })
}

pub(crate) fn call_events(state: &JsState) -> Vec<JsEvent> {
    RUNTIME.with(|cell| {
        let mut borrow = cell.borrow_mut();
        let Some(rt) = borrow.as_mut() else {
            return Vec::new();
        };
        if rt.error.is_some() {
            return Vec::new();
        }

        let res = (|| -> Result<Vec<JsEvent>> {
            let js_state = rt.env.create_uint32(state.0)?.into_unknown();
            let out = rt.events.call(None, &[js_state])?;
            Ok(js_unknown_to_u32_vec(out, "events")?
                .into_iter()
                .map(JsEvent)
                .collect())
        })();

        match res {
            Ok(events) => events,
            Err(err) => {
                rt.error = Some(err);
                Vec::new()
            }
        }
    })
}

pub(crate) fn call_phase(state: &JsState) -> JsPhase {
    RUNTIME.with(|cell| {
        let mut borrow = cell.borrow_mut();
        let Some(rt) = borrow.as_mut() else {
            return JsPhase(0);
        };
        if rt.error.is_some() {
            return JsPhase(0);
        }

        let res = (|| -> Result<JsPhase> {
            let js_state = rt.env.create_uint32(state.0)?.into_unknown();
            let out = rt.phase.call(None, &[js_state])?;
            if out.get_type()? != ValueType::Number {
                return Err(Error::new(
                    Status::InvalidArg,
                    "phase callback must return an integer id",
                ));
            }
            Ok(JsPhase(out.coerce_to_number()?.get_uint32()?))
        })();

        match res {
            Ok(phase) => phase,
            Err(err) => {
                rt.error = Some(err);
                JsPhase(0)
            }
        }
    })
}

pub(crate) fn call_state_key(state: &JsState) -> u32 {
    RUNTIME.with(|cell| {
        let mut borrow = cell.borrow_mut();
        let Some(rt) = borrow.as_mut() else {
            return state.0;
        };
        if rt.error.is_some() {
            return state.0;
        }
        let Some(ref sk_fn) = rt.state_key else {
            return state.0;
        };

        let res = (|| -> Result<u32> {
            let js_state = rt.env.create_uint32(state.0)?.into_unknown();
            let out = sk_fn.call(None, &[js_state])?;
            if out.get_type()? != ValueType::Number {
                return Err(Error::new(
                    Status::InvalidArg,
                    "stateKey callback must return an integer id",
                ));
            }
            out.coerce_to_number()?.get_uint32()
        })();

        match res {
            Ok(id) => id,
            Err(err) => {
                rt.error = Some(err);
                state.0
            }
        }
    })
}

pub(crate) fn call_is_terminal(state: &JsState) -> bool {
    RUNTIME.with(|cell| {
        let mut borrow = cell.borrow_mut();
        let Some(rt) = borrow.as_mut() else {
            return false;
        };
        if rt.error.is_some() {
            return true;
        }
        let Some(func) = rt.is_terminal.as_ref() else {
            return false;
        };

        let res = (|| -> Result<bool> {
            let js_state = rt.env.create_uint32(state.0)?.into_unknown();
            let out = func.call(None, &[js_state])?;
            out.coerce_to_bool()?.get_value()
        })();

        match res {
            Ok(flag) => flag,
            Err(err) => {
                rt.error = Some(err);
                true
            }
        }
    })
}

pub(crate) fn call_resource_fn(state: &JsState, event: &JsEvent, is_held: bool) -> Vec<String> {
    RUNTIME.with(|cell| {
        let mut borrow = cell.borrow_mut();
        let Some(rt) = borrow.as_mut() else {
            return Vec::new();
        };
        if rt.error.is_some() {
            return Vec::new();
        }
        let label = if is_held { "held" } else { "requested" };
        let Some(func) = (if is_held {
            rt.held.as_ref()
        } else {
            rt.requested.as_ref()
        }) else {
            return Vec::new();
        };

        let res = (|| -> Result<Vec<String>> {
            let js_state = rt.env.create_uint32(state.0)?.into_unknown();
            let js_event = rt.env.create_uint32(event.0)?.into_unknown();
            let out = func.call(None, &[js_state, js_event])?;
            js_unknown_to_string_vec(out, label)
        })();

        match res {
            Ok(items) => items,
            Err(err) => {
                rt.error = Some(err);
                Vec::new()
            }
        }
    })
}

pub(crate) fn call_invariant(
    idx: usize,
    rule_name: &str,
    state: &JsState,
) -> std::result::Result<(), String> {
    RUNTIME.with(|cell| {
        let mut borrow = cell.borrow_mut();
        let Some(rt) = borrow.as_mut() else {
            return Ok(());
        };
        if rt.error.is_some() {
            return Err(JS_ERROR_MSG.to_owned());
        }
        let res = (|| -> Result<Option<String>> {
            let js_state = rt.env.create_uint32(state.0)?.into_unknown();
            let out = rt.invariants[idx].call(None, &[js_state])?;
            eval_rule_result(out, rule_name)
        })();
        match res {
            Ok(None) => Ok(()),
            Ok(Some(msg)) => Err(msg),
            Err(err) => {
                rt.error = Some(err);
                Err(JS_ERROR_MSG.to_owned())
            }
        }
    })
}

pub(crate) fn call_assumption(
    idx: usize,
    rule_name: &str,
    state: &JsState,
    event: &JsEvent,
) -> bool {
    RUNTIME.with(|cell| {
        let mut borrow = cell.borrow_mut();
        let Some(rt) = borrow.as_mut() else {
            return true;
        };
        if rt.error.is_some() {
            return false;
        }
        let res = (|| -> Result<Option<String>> {
            let js_state = rt.env.create_uint32(state.0)?.into_unknown();
            let js_event = rt.env.create_uint32(event.0)?.into_unknown();
            let out = rt.assumptions[idx].call(None, &[js_state, js_event])?;
            eval_rule_result(out, rule_name)
        })();
        match res {
            Ok(None) => true,
            Ok(Some(_)) => false,
            Err(err) => {
                rt.error = Some(err);
                false
            }
        }
    })
}

pub(crate) fn call_all_assumptions(
    assumption_names: &[String],
    state: &JsState,
    event: &JsEvent,
) -> bool {
    for (idx, name) in assumption_names.iter().enumerate() {
        if !call_assumption(idx, name, state, event) {
            return false;
        }
    }
    true
}

pub(crate) fn call_pre(
    idx: usize,
    rule_name: &str,
    state: &JsState,
    event: &JsEvent,
) -> std::result::Result<(), String> {
    RUNTIME.with(|cell| {
        let mut borrow = cell.borrow_mut();
        let Some(rt) = borrow.as_mut() else {
            return Ok(());
        };
        if rt.error.is_some() {
            return Err(JS_ERROR_MSG.to_owned());
        }
        let res = (|| -> Result<Option<String>> {
            let js_state = rt.env.create_uint32(state.0)?.into_unknown();
            let js_event = rt.env.create_uint32(event.0)?.into_unknown();
            let out = rt.pre[idx].call(None, &[js_state, js_event])?;
            eval_rule_result(out, rule_name)
        })();
        match res {
            Ok(None) => Ok(()),
            Ok(Some(msg)) => Err(msg),
            Err(err) => {
                rt.error = Some(err);
                Err(JS_ERROR_MSG.to_owned())
            }
        }
    })
}

pub(crate) fn call_post(
    idx: usize,
    rule_name: &str,
    prev: &JsState,
    event: &JsEvent,
    next: &JsState,
    effects: &[JsEffect],
) -> std::result::Result<(), String> {
    RUNTIME.with(|cell| {
        let mut borrow = cell.borrow_mut();
        let Some(rt) = borrow.as_mut() else {
            return Ok(());
        };
        if rt.error.is_some() {
            return Err(JS_ERROR_MSG.to_owned());
        }
        let res = (|| -> Result<Option<String>> {
            let js_prev = rt.env.create_uint32(prev.0)?.into_unknown();
            let js_event = rt.env.create_uint32(event.0)?.into_unknown();
            let js_next = rt.env.create_uint32(next.0)?.into_unknown();
            let mut js_effects = rt.env.create_array_with_length(effects.len())?;
            for (fx_idx, fx) in effects.iter().enumerate() {
                js_effects.set_element(fx_idx as u32, rt.env.create_uint32(fx.0)?)?;
            }
            let out = rt.post[idx].call(
                None,
                &[js_prev, js_event, js_next, js_effects.into_unknown()],
            )?;
            eval_rule_result(out, rule_name)
        })();
        match res {
            Ok(None) => Ok(()),
            Ok(Some(msg)) => Err(msg),
            Err(err) => {
                rt.error = Some(err);
                Err(JS_ERROR_MSG.to_owned())
            }
        }
    })
}

pub(crate) fn call_effect_pred(idx: usize, fx: &JsEffect) -> bool {
    RUNTIME.with(|cell| {
        let mut borrow = cell.borrow_mut();
        let Some(rt) = borrow.as_mut() else {
            return false;
        };
        if rt.error.is_some() {
            return false;
        }
        let res = (|| -> Result<bool> {
            let js_fx = rt.env.create_uint32(fx.0)?.into_unknown();
            let out = rt.effect_preds[idx].call(None, &[js_fx])?;
            out.coerce_to_bool()?.get_value()
        })();
        match res {
            Ok(v) => v,
            Err(err) => {
                rt.error = Some(err);
                false
            }
        }
    })
}

pub(crate) fn call_effect_allowed(
    idx: usize,
    rule_name: &str,
    prev: &JsState,
    event: &JsEvent,
    next: &JsState,
) -> std::result::Result<(), String> {
    RUNTIME.with(|cell| {
        let mut borrow = cell.borrow_mut();
        let Some(rt) = borrow.as_mut() else {
            return Ok(());
        };
        if rt.error.is_some() {
            return Err(JS_ERROR_MSG.to_owned());
        }
        let res = (|| -> Result<Option<String>> {
            let js_prev = rt.env.create_uint32(prev.0)?.into_unknown();
            let js_event = rt.env.create_uint32(event.0)?.into_unknown();
            let js_next = rt.env.create_uint32(next.0)?.into_unknown();
            let out = rt.effect_allowed[idx].call(None, &[js_prev, js_event, js_next])?;
            eval_rule_result(out, rule_name)
        })();
        match res {
            Ok(None) => Ok(()),
            Ok(Some(msg)) => Err(msg),
            Err(err) => {
                rt.error = Some(err);
                Err(JS_ERROR_MSG.to_owned())
            }
        }
    })
}

pub(crate) fn call_can_always_reach(idx: usize, state: &JsState) -> bool {
    RUNTIME.with(|cell| {
        let mut borrow = cell.borrow_mut();
        let Some(rt) = borrow.as_mut() else {
            return true;
        };
        if rt.error.is_some() {
            return true;
        }
        let res = (|| -> Result<bool> {
            let js_state = rt.env.create_uint32(state.0)?.into_unknown();
            let out = rt.can_always_reach[idx].call(None, &[js_state])?;
            out.coerce_to_bool()?.get_value()
        })();
        match res {
            Ok(v) => v,
            Err(err) => {
                rt.error = Some(err);
                true
            }
        }
    })
}

pub(crate) fn call_count_transitions(
    idx: usize,
    prev: &JsState,
    event: &JsEvent,
    next: &JsState,
    effects: &[JsEffect],
) -> bool {
    RUNTIME.with(|cell| {
        let mut borrow = cell.borrow_mut();
        let Some(rt) = borrow.as_mut() else {
            return false;
        };
        if rt.error.is_some() {
            return false;
        }
        let res = (|| -> Result<bool> {
            let js_prev = rt.env.create_uint32(prev.0)?.into_unknown();
            let js_event = rt.env.create_uint32(event.0)?.into_unknown();
            let js_next = rt.env.create_uint32(next.0)?.into_unknown();
            let mut js_effects = rt.env.create_array_with_length(effects.len())?;
            for (fx_idx, fx) in effects.iter().enumerate() {
                js_effects.set_element(fx_idx as u32, rt.env.create_uint32(fx.0)?)?;
            }
            let out = rt.count_transitions[idx].call(
                None,
                &[js_prev, js_event, js_next, js_effects.into_unknown()],
            )?;
            out.coerce_to_bool()?.get_value()
        })();
        match res {
            Ok(v) => v,
            Err(err) => {
                rt.error = Some(err);
                false
            }
        }
    })
}

pub(crate) fn call_track_max(idx: usize, rule_name: &str, state: &JsState) -> u64 {
    const MAX_SAFE_INT: f64 = 9_007_199_254_740_991.0;
    RUNTIME.with(|cell| {
        let mut borrow = cell.borrow_mut();
        let Some(rt) = borrow.as_mut() else {
            return 0;
        };
        if rt.error.is_some() {
            return 0;
        }
        let res = (|| -> Result<u64> {
            let js_state = rt.env.create_uint32(state.0)?.into_unknown();
            let out = rt.track_max[idx].call(None, &[js_state])?;
            if out.get_type()? != ValueType::Number {
                return Err(Error::new(
                    Status::InvalidArg,
                    format!("trackMax `{rule_name}` must return a non-negative safe integer"),
                ));
            }
            let val = out.coerce_to_number()?.get_double()?;
            if !val.is_finite() || val < 0.0 || val.fract() != 0.0 || val > MAX_SAFE_INT {
                return Err(Error::new(
                    Status::InvalidArg,
                    format!(
                        "trackMax `{rule_name}` must return a non-negative safe integer (got {val})"
                    ),
                ));
            }
            Ok(val as u64)
        })();
        match res {
            Ok(v) => v,
            Err(err) => {
                rt.error = Some(err);
                0
            }
        }
    })
}
