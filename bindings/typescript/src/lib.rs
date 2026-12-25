#![forbid(unsafe_code)]
#![deny(clippy::all)]

mod smt;

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use napi::{
    Env, Error, JsFunction, JsObject, JsTypedArray, JsUnknown, Result, Status, TypedArrayType,
    ValueType,
};
use napi_derive::napi;
use spectre::__private::select_weighted_event;
use spectre::concurrency::check_lock_order as spectre_check_lock_order;
use spectre::graph::{DEFAULT_MAX_STATES as DEFAULT_GRAPH_MAX_STATES, PhaseGraph};
use spectre::system::{Network as SpectreNetwork, SystemEventKind};
use spectre::verify::engine::{
    shrink_trace_with_events, verify as spectre_verify_from_seeds,
    verify_with_key as spectre_verify_from_seeds_with_key,
};
use spectre::verify::{
    DEFAULT_AUTO_MAX_STATES, DEFAULT_FUZZ_ITERATIONS, DEFAULT_FUZZ_MAX_STEPS, DEFAULT_FUZZ_SEED,
    LintWarning, RuleSet, TraceStep, VerifyConfig, VerifyReport as SpectreVerifyReport, Violation,
    ViolationKind,
};
use spectre::{HasPhase, Machine};

const JS_ERROR_MSG: &str = "js_callback_error";
const BFS_BATCH_SIZE: usize = 256;

const KIND_STATE: u32 = 0;
const KIND_EVENT: u32 = 1;
const KIND_EFFECT: u32 = 2;
const KIND_PHASE: u32 = 3;

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct JsState(u32);

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct JsEvent(u32);

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct JsEffect(u32);

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct JsPhase(u32);

impl std::fmt::Debug for JsState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&call_describe(KIND_STATE, self.0))
    }
}

impl std::fmt::Debug for JsEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&call_describe(KIND_EVENT, self.0))
    }
}

impl std::fmt::Debug for JsEffect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&call_describe(KIND_EFFECT, self.0))
    }
}

impl std::fmt::Debug for JsPhase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&call_describe(KIND_PHASE, self.0))
    }
}

impl HasPhase for JsState {
    type Phase = JsPhase;

    fn phase(&self) -> Self::Phase {
        call_phase(self)
    }

    fn is_terminal(&self) -> bool {
        call_is_terminal(self)
    }
}

struct JsMachine;

impl Machine for JsMachine {
    type State = JsState;
    type Event = JsEvent;
    type Effect = JsEffect;
    type Ctx = ();

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        _ctx: &Self::Ctx,
    ) -> Option<(Self::State, Vec<Self::Effect>)> {
        call_transition(state, event)
    }

    fn select_fuzz_event(
        _state: &Self::State,
        _ctx: &Self::Ctx,
        candidates: &[Self::Event],
        rand: u64,
    ) -> usize {
        if candidates.len() <= 1 {
            return 0;
        }
        let network = RUNTIME.with(|cell| cell.borrow().as_ref().and_then(|rt| rt.fuzz_network));
        let Some(network) = network else {
            return (rand as usize) % candidates.len();
        };
        let kinds: Vec<SystemEventKind> = candidates
            .iter()
            .map(|&ev| call_classify_event(ev))
            .collect();
        select_weighted_event(&network, &kinds, |k| *k, rand)
    }
}

/// Compact bitset for dense sequential `u32` IDs assigned by the JS interner.
struct DenseSet {
    bits: Vec<u64>,
    len: usize,
}

impl DenseSet {
    fn with_capacity(cap: usize) -> Self {
        Self {
            bits: vec![0; cap.div_ceil(64)],
            len: 0,
        }
    }

    #[inline]
    fn contains(&self, id: u32) -> bool {
        let idx = id as usize;
        let word = idx >> 6;
        word < self.bits.len() && (self.bits[word] & (1u64 << (idx & 63))) != 0
    }

    #[inline]
    fn insert(&mut self, id: u32) -> bool {
        let idx = id as usize;
        let word = idx >> 6;
        if word >= self.bits.len() {
            self.bits.resize(word + 1, 0);
        }
        let mask = 1u64 << (idx & 63);
        if (self.bits[word] & mask) != 0 {
            return false;
        }
        self.bits[word] |= mask;
        self.len += 1;
        true
    }

    #[inline]
    fn len(&self) -> usize {
        self.len
    }
}

struct BfsNode {
    seed_idx: usize,
    depth: usize,
    parent: Option<(usize, JsEvent)>,
}

fn reconstruct_trace(nodes: &[BfsNode], mut idx: usize, last_event: JsEvent) -> Vec<JsEvent> {
    let mut trace = Vec::with_capacity(nodes[idx].depth + 1);
    trace.push(last_event);
    while let Some((parent_idx, event)) = nodes[idx].parent {
        trace.push(event);
        idx = parent_idx;
    }
    trace.reverse();
    trace
}

fn build_trace_steps_js(
    initial_state: &JsState,
    trace: &[JsEvent],
    kind: ViolationKind,
) -> Vec<TraceStep<JsMachine>> {
    let mut steps = Vec::with_capacity(trace.len());
    let mut current = *initial_state;
    let last_idx = trace.len().saturating_sub(1);

    for (idx, &event) in trace.iter().enumerate() {
        let is_blocked_pre = idx == last_idx && kind == ViolationKind::PreCondition;
        if is_blocked_pre {
            steps.push(TraceStep::new(idx + 1, event, current, current, Vec::new()));
        } else {
            let (next, effects) =
                call_transition(&current, &event).unwrap_or_else(|| (current, Vec::new()));
            steps.push(TraceStep::new(idx + 1, event, current, next, effects));
            current = next;
        }
    }

    steps
}

fn parse_violation_kind(kind: &str) -> ViolationKind {
    match kind {
        "pre" | "PreCondition" => ViolationKind::PreCondition,
        "post" | "PostCondition" => ViolationKind::PostCondition,
        "reachability" | "Reachability" => ViolationKind::Reachability,
        _ => ViolationKind::Invariant,
    }
}

struct Runtime {
    env: Env,
    transition: JsFunction,
    events: JsFunction,
    phase: JsFunction,
    describe: Option<JsFunction>,
    is_terminal: Option<JsFunction>,
    state_key: Option<JsFunction>,
    classify_event: Option<JsFunction>,
    fuzz_network: Option<SpectreNetwork>,
    held: Option<JsFunction>,
    requested: Option<JsFunction>,
    assumptions: Vec<JsFunction>,
    invariants: Vec<JsFunction>,
    pre: Vec<JsFunction>,
    post: Vec<JsFunction>,
    effect_preds: Vec<JsFunction>,
    effect_allowed: Vec<JsFunction>,
    can_always_reach: Vec<JsFunction>,
    count_transitions: Vec<JsFunction>,
    track_max: Vec<JsFunction>,
    /// Per event id: whether any transition on it changed state or emitted effects.
    event_activity: HashMap<u32, bool>,
    error: Option<Error>,
}

thread_local! {
    static RUNTIME: RefCell<Option<Runtime>> = const { RefCell::new(None) };
}

struct RuntimeGuard;

impl RuntimeGuard {
    fn install(rt: Runtime) -> Result<Self> {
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

fn take_runtime_error() -> Option<Error> {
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

fn eval_rule_result(res: JsUnknown, rule_name: &str) -> Result<Option<String>> {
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

fn call_classify_event(event: JsEvent) -> SystemEventKind {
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

fn call_describe(kind: u32, id: u32) -> String {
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

fn call_transition(state: &JsState, event: &JsEvent) -> Option<(JsState, Vec<JsEffect>)> {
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
            Ok(pair) => {
                let active = pair
                    .as_ref()
                    .is_some_and(|(next, effects)| next != state || !effects.is_empty());
                *rt.event_activity.entry(event.0).or_insert(false) |= active;
                pair
            }
            Err(err) => {
                rt.error = Some(err);
                None
            }
        }
    })
}

fn call_events(state: &JsState) -> Vec<JsEvent> {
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

fn call_phase(state: &JsState) -> JsPhase {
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

fn call_state_key(state: &JsState) -> u32 {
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

fn call_is_terminal(state: &JsState) -> bool {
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

fn call_resource_fn(state: &JsState, event: &JsEvent, is_held: bool) -> Vec<String> {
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

fn call_invariant(idx: usize, rule_name: &str, state: &JsState) -> std::result::Result<(), String> {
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

fn call_assumption(idx: usize, rule_name: &str, state: &JsState, event: &JsEvent) -> bool {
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

fn call_all_assumptions(assumption_names: &[String], state: &JsState, event: &JsEvent) -> bool {
    for (idx, name) in assumption_names.iter().enumerate() {
        if !call_assumption(idx, name, state, event) {
            return false;
        }
    }
    true
}

fn call_pre(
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

fn call_post(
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

fn call_effect_pred(idx: usize, fx: &JsEffect) -> bool {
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

fn call_effect_allowed(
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

fn call_can_always_reach(idx: usize, state: &JsState) -> bool {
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

fn call_count_transitions(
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

fn call_track_max(idx: usize, rule_name: &str, state: &JsState) -> u64 {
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

struct RuleCallbacks {
    assumptions: Vec<JsFunction>,
    invariants: Vec<JsFunction>,
    pre: Vec<JsFunction>,
    post: Vec<JsFunction>,
    effect_preds: Vec<JsFunction>,
    effect_allowed: Vec<JsFunction>,
    can_always_reach: Vec<JsFunction>,
    count_transitions: Vec<JsFunction>,
    track_max: Vec<JsFunction>,
}

#[allow(clippy::too_many_arguments)]
fn build_ruleset(
    assumptions: Option<Vec<JsRuleEntry>>,
    invariants: Option<Vec<JsRuleEntry>>,
    pre: Option<Vec<JsRuleEntry>>,
    post: Option<Vec<JsPostRuleEntry>>,
    in_phase: Option<Vec<JsPhaseRuleEntry>>,
    on_enter: Option<Vec<JsPhaseRuleEntry>>,
    on_exit: Option<Vec<JsPhaseRuleEntry>>,
    on_transition: Option<Vec<JsTransitionRuleEntry>>,
    forbid_effect_in: Option<Vec<JsPhaseRuleEntry>>,
    effect_requires: Option<Vec<JsEffectRequiresEntry>>,
    terminal_immutable: bool,
    can_always_reach_terminal: bool,
    can_always_reach: Option<Vec<JsRuleEntry>>,
    count_transitions: Option<Vec<JsRuleEntry>>,
    track_max: Option<Vec<JsRuleEntry>>,
    warn_vacuous_rules: bool,
    warn_high_branching: Option<usize>,
    warn_dead_events: bool,
) -> Result<(RuleSet<JsMachine>, RuleCallbacks)> {
    let mut rules = RuleSet::new();
    let mut assumption_fns = Vec::new();
    let mut inv_fns = Vec::new();
    let mut pre_fns = Vec::new();
    let mut post_fns = Vec::new();
    let mut effect_preds = Vec::new();
    let mut effect_allowed = Vec::new();
    let mut can_always_reach_fns = Vec::new();
    let mut count_transitions_fns = Vec::new();
    let mut track_max_fns = Vec::new();

    for entry in assumptions.unwrap_or_default() {
        let idx = assumption_fns.len();
        let rule_name = entry.name.clone();
        assumption_fns.push(entry.check);
        rules = rules.assume(entry.name, move |state: &JsState, event: &JsEvent| {
            call_assumption(idx, &rule_name, state, event)
        });
    }

    for entry in invariants.unwrap_or_default() {
        let idx = inv_fns.len();
        let rule_name = entry.name.clone();
        inv_fns.push(entry.check);
        rules = rules.invariant(entry.name, move |state: &JsState| {
            call_invariant(idx, &rule_name, state)
        });
    }

    for entry in pre.unwrap_or_default() {
        let idx = pre_fns.len();
        let rule_name = entry.name.clone();
        pre_fns.push(entry.check);
        rules = rules.pre(entry.name, move |state: &JsState, event: &JsEvent| {
            call_pre(idx, &rule_name, state, event)
        });
    }

    for entry in post.unwrap_or_default() {
        let idx = post_fns.len();
        let rule_name = entry.name.clone();
        let accepted_only = entry.accepted_only == Some(true);
        post_fns.push(entry.check);
        let cb = move |prev: &JsState, event: &JsEvent, next: &JsState, effects: &[JsEffect]| {
            call_post(idx, &rule_name, prev, event, next, effects)
        };
        rules = if accepted_only {
            rules.post_accepted(entry.name, cb)
        } else {
            rules.post(entry.name, cb)
        };
    }

    for entry in in_phase.unwrap_or_default() {
        let idx = inv_fns.len();
        let rule_name = entry.name.clone();
        inv_fns.push(entry.check);
        rules = rules.in_phase(JsPhase(entry.phase), entry.name, move |state: &JsState| {
            call_invariant(idx, &rule_name, state)
        });
    }

    for entry in on_enter.unwrap_or_default() {
        let idx = post_fns.len();
        let rule_name = entry.name.clone();
        post_fns.push(entry.check);
        rules = rules.on_enter(
            JsPhase(entry.phase),
            entry.name,
            move |prev: &JsState, event: &JsEvent, next: &JsState, effects: &[JsEffect]| {
                call_post(idx, &rule_name, prev, event, next, effects)
            },
        );
    }

    for entry in on_exit.unwrap_or_default() {
        let idx = post_fns.len();
        let rule_name = entry.name.clone();
        post_fns.push(entry.check);
        rules = rules.on_exit(
            JsPhase(entry.phase),
            entry.name,
            move |prev: &JsState, event: &JsEvent, next: &JsState, effects: &[JsEffect]| {
                call_post(idx, &rule_name, prev, event, next, effects)
            },
        );
    }

    for entry in on_transition.unwrap_or_default() {
        let idx = post_fns.len();
        let rule_name = entry.name.clone();
        post_fns.push(entry.check);
        rules = rules.on_transition(
            JsPhase(entry.from_phase),
            JsPhase(entry.to_phase),
            entry.name,
            move |prev: &JsState, event: &JsEvent, next: &JsState, effects: &[JsEffect]| {
                call_post(idx, &rule_name, prev, event, next, effects)
            },
        );
    }

    for entry in forbid_effect_in.unwrap_or_default() {
        let idx = effect_preds.len();
        effect_preds.push(entry.check);
        rules = rules.forbid_effect_in(JsPhase(entry.phase), entry.name, move |fx: &JsEffect| {
            call_effect_pred(idx, fx)
        });
    }

    for entry in effect_requires.unwrap_or_default() {
        let pred_idx = effect_preds.len();
        effect_preds.push(entry.is_effect);
        let allowed_idx = effect_allowed.len();
        effect_allowed.push(entry.allowed_when);
        let rule_name = entry.name.clone();
        rules = rules.effect_requires(
            entry.name,
            move |fx: &JsEffect| call_effect_pred(pred_idx, fx),
            move |prev: &JsState, event: &JsEvent, next: &JsState| {
                call_effect_allowed(allowed_idx, &rule_name, prev, event, next)
            },
        );
    }

    if terminal_immutable {
        rules = rules.terminal_immutable();
    }

    if can_always_reach_terminal {
        rules = rules.can_always_reach_terminal();
    }

    for entry in can_always_reach.unwrap_or_default() {
        let idx = can_always_reach_fns.len();
        can_always_reach_fns.push(entry.check);
        rules = rules.can_always_reach(entry.name, move |state: &JsState| {
            call_can_always_reach(idx, state)
        });
    }

    let mut seen_counters = HashSet::new();
    for entry in count_transitions.unwrap_or_default() {
        if !seen_counters.insert(entry.name.clone()) {
            return Err(Error::new(
                Status::InvalidArg,
                format!("duplicate transition counter name: `{}`", entry.name),
            ));
        }
        let idx = count_transitions_fns.len();
        count_transitions_fns.push(entry.check);
        rules = rules.count_transitions(
            entry.name,
            move |prev: &JsState, event: &JsEvent, next: &JsState, effects: &[JsEffect]| {
                call_count_transitions(idx, prev, event, next, effects)
            },
        );
    }

    let mut seen_maxima = HashSet::new();
    for entry in track_max.unwrap_or_default() {
        if !seen_maxima.insert(entry.name.clone()) {
            return Err(Error::new(
                Status::InvalidArg,
                format!("duplicate state maximum tracker name: `{}`", entry.name),
            ));
        }
        let idx = track_max_fns.len();
        let rule_name = entry.name.clone();
        track_max_fns.push(entry.check);
        rules = rules.track_max(entry.name, move |state: &JsState| {
            call_track_max(idx, &rule_name, state)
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

    Ok((
        rules,
        RuleCallbacks {
            assumptions: assumption_fns,
            invariants: inv_fns,
            pre: pre_fns,
            post: post_fns,
            effect_preds,
            effect_allowed,
            can_always_reach: can_always_reach_fns,
            count_transitions: count_transitions_fns,
            track_max: track_max_fns,
        },
    ))
}

fn kind_to_string(kind: ViolationKind) -> String {
    match kind {
        ViolationKind::Invariant => "invariant".to_owned(),
        ViolationKind::PreCondition => "pre".to_owned(),
        ViolationKind::PostCondition => "post".to_owned(),
        ViolationKind::Reachability => "reachability".to_owned(),
        other => other.as_str().to_owned(),
    }
}

fn apply_post_lints(
    env: Env,
    report: &mut SpectreVerifyReport<JsMachine>,
    require_phases: Option<Vec<u32>>,
    warn_dead_ends: Option<bool>,
    lints: Option<Vec<JsRuleEntry>>,
) -> Result<()> {
    if !report.is_ok() {
        return Ok(());
    }

    if let Some(expected_ids) = require_phases {
        let expected: Vec<JsPhase> = expected_ids.into_iter().map(JsPhase).collect();
        let missing = report.missing_phases(&expected);
        if !missing.is_empty() {
            report.lints.push(LintWarning::new(
                "require_phases",
                format!("phase(s) not reached: {missing:?}"),
            ));
            if let Some(err) = take_runtime_error() {
                return Err(err);
            }
        }
    }

    if warn_dead_ends == Some(true) && report.dead_end_states > 0 {
        report.lints.push(LintWarning::new(
            "warn_dead_ends",
            format!(
                "{} non-terminal dead-end state(s) with no progress transitions",
                report.dead_end_states
            ),
        ));
    }

    if let Some(lint_entries) = lints
        && !lint_entries.is_empty()
    {
        let mut js_report = env.create_object()?;
        js_report.set_named_property("ok", true)?;
        js_report.set_named_property("statesExplored", report.states_explored as u32)?;
        js_report.set_named_property("transitionsExplored", report.transitions_explored as u32)?;
        js_report.set_named_property("phasesReached", report.phases_reached as u32)?;
        js_report.set_named_property("exhaustive", report.exhaustive)?;
        js_report.set_named_property("deadEndStates", report.dead_end_states as u32)?;
        js_report.set_named_property("maxBranching", report.max_branching as u32)?;
        let mut js_counters = env.create_object()?;
        for (k, v) in &report.counters {
            js_counters.set_named_property(k, *v as f64)?;
        }
        js_report.set_named_property("counters", js_counters)?;
        let mut js_maxima = env.create_object()?;
        for (k, v) in &report.maxima {
            js_maxima.set_named_property(k, *v as f64)?;
        }
        js_report.set_named_property("maxima", js_maxima)?;
        let mut js_assumptions = env.create_array_with_length(report.assumptions.len())?;
        for (idx, name) in report.assumptions.iter().enumerate() {
            js_assumptions.set_element(idx as u32, env.create_string(name)?)?;
        }
        js_report.set_named_property("assumptions", js_assumptions)?;
        let mut js_phases = env.create_array_with_length(report.reached_phases.len())?;
        for (idx, phase) in report.reached_phases.iter().enumerate() {
            js_phases.set_element(idx as u32, env.create_uint32(phase.0)?)?;
        }
        js_report.set_named_property("reachedPhaseIds", js_phases)?;
        for entry in lint_entries {
            let out = entry.check.call(None, &[&js_report])?;
            if let Some(message) = eval_rule_result(out, &entry.name)? {
                report.lints.push(LintWarning::new(entry.name, message));
            }
        }
    }

    Ok(())
}

fn finalize_verify_result(
    env: Env,
    result: spectre::verify::VerifyResult<JsMachine>,
    assumption_names: Vec<String>,
    require_phases: Option<Vec<u32>>,
    warn_dead_ends: Option<bool>,
    lints: Option<Vec<JsRuleEntry>>,
) -> Result<JsVerifyReport> {
    if let Some(err) = take_runtime_error() {
        return Err(err);
    }

    let mut report = SpectreVerifyReport::from_result(result);
    if report.assumptions.is_empty() {
        report.assumptions = assumption_names;
    }
    apply_post_lints(env, &mut report, require_phases, warn_dead_ends, lints)?;

    let pretty = report.format_pretty();
    let compact = report.format_compact();
    let json = report.format_json();
    if let Some(err) = take_runtime_error() {
        return Err(err);
    }

    let ok = report.is_ok();
    let has_lints = report.has_lints();
    let js_lints = report
        .lints
        .into_iter()
        .map(|w| JsLintWarning {
            rule: w.rule,
            message: w.message,
        })
        .collect();
    let reached_phases = report.reached_phases.into_iter().map(|p| p.0).collect();
    let violation = report.violation.map(|v| JsViolation {
        kind: kind_to_string(v.kind),
        rule: v.rule,
        message: v.message,
        trace: v.trace.into_iter().map(|e| e.0).collect(),
        seed_index: v.seed_index as u32,
        steps: v
            .steps
            .into_iter()
            .map(|s| JsTraceStep {
                step: s.step as u32,
                event: s.event.0,
                prev_state: s.prev_state.0,
                next_state: s.next_state.0,
                effects: s.effects.into_iter().map(|fx| fx.0).collect(),
            })
            .collect(),
        shrunk_from: v.shrunk_from.map(|n| n as u32),
        fuzz_repro: v
            .fuzz_repro
            .map(|r| vec![r.runs as f64, r.max_steps as f64, r.seed as f64]),
    });

    let counters: HashMap<String, f64> = report
        .counters
        .into_iter()
        .map(|(k, v)| (k, v as f64))
        .collect();
    let maxima: HashMap<String, f64> = report
        .maxima
        .into_iter()
        .map(|(k, v)| (k, v as f64))
        .collect();

    Ok(JsVerifyReport {
        ok,
        states_explored: report.states_explored as u32,
        transitions_explored: report.transitions_explored as u32,
        phases_reached: report.phases_reached as u32,
        exhaustive: report.exhaustive,
        violation,
        lints: js_lints,
        reached_phases,
        dead_end_states: report.dead_end_states as u32,
        max_branching: report.max_branching as u32,
        counters,
        maxima,
        assumptions: report.assumptions,
        has_lints,
        pretty,
        compact,
        json,
    })
}

#[napi(object)]
pub struct JsRuleEntry {
    pub name: String,
    pub check: JsFunction,
}

#[napi(object)]
pub struct JsPostRuleEntry {
    pub name: String,
    pub check: JsFunction,
    pub accepted_only: Option<bool>,
}

#[napi(object)]
pub struct JsPhaseRuleEntry {
    pub phase: u32,
    pub name: String,
    pub check: JsFunction,
}

#[napi(object)]
pub struct JsTransitionRuleEntry {
    pub from_phase: u32,
    pub to_phase: u32,
    pub name: String,
    pub check: JsFunction,
}

#[napi(object)]
pub struct JsForbidTransitionEntry {
    pub from_phase: u32,
    pub to_phase: u32,
}

#[napi(object)]
pub struct JsEffectRequiresEntry {
    pub name: String,
    pub is_effect: JsFunction,
    pub allowed_when: JsFunction,
}

#[napi(object)]
pub struct JsFuzzOptions {
    pub iterations: Option<u32>,
    pub max_steps: Option<u32>,
    pub rng_seed: Option<i64>,
}

#[napi(object)]
pub struct JsFuzzNetwork {
    pub drop_rate: f64,
    pub duplicate_rate: f64,
    pub reorder: bool,
    pub crash_rate: f64,
    pub partition_rate: f64,
    pub max_in_flight: u32,
    pub max_faults: Option<u32>,
}

#[napi(object)]
pub struct JsVerifyOptions {
    pub seeds: Vec<u32>,
    pub transition: JsFunction,
    pub events: JsFunction,
    pub phase: JsFunction,
    pub expand_batch: JsFunction,
    pub describe: Option<JsFunction>,
    pub assumptions: Option<Vec<JsRuleEntry>>,
    pub invariants: Option<Vec<JsRuleEntry>>,
    pub pre: Option<Vec<JsRuleEntry>>,
    pub post: Option<Vec<JsPostRuleEntry>>,
    pub in_phase: Option<Vec<JsPhaseRuleEntry>>,
    pub on_enter: Option<Vec<JsPhaseRuleEntry>>,
    pub on_exit: Option<Vec<JsPhaseRuleEntry>>,
    pub on_transition: Option<Vec<JsTransitionRuleEntry>>,
    pub forbid_transition: Option<Vec<JsForbidTransitionEntry>>,
    pub no_effects_in: Option<Vec<u32>>,
    pub forbid_effect_in: Option<Vec<JsPhaseRuleEntry>>,
    pub effect_requires: Option<Vec<JsEffectRequiresEntry>>,
    pub terminal_immutable: Option<bool>,
    pub can_always_reach_terminal: Option<bool>,
    pub can_always_reach: Option<Vec<JsRuleEntry>>,
    pub count_transitions: Option<Vec<JsRuleEntry>>,
    pub track_max: Option<Vec<JsRuleEntry>>,
    pub is_terminal: Option<JsFunction>,
    pub max_states: Option<u32>,
    pub max_depth: Option<u32>,
    pub fuzz: Option<JsFuzzOptions>,
    pub require_phases: Option<Vec<u32>>,
    pub warn_dead_ends: Option<bool>,
    pub warn_vacuous_rules: Option<bool>,
    pub warn_high_branching: Option<u32>,
    pub warn_dead_events: Option<bool>,
    pub lints: Option<Vec<JsRuleEntry>>,
    pub state_key: Option<JsFunction>,
    pub fuzz_network: Option<JsFuzzNetwork>,
    pub classify_event: Option<JsFunction>,
}

#[napi(object)]
pub struct JsLockOrderOptions {
    pub init: u32,
    pub transition: JsFunction,
    pub events: JsFunction,
    pub phase: JsFunction,
    pub held: JsFunction,
    pub requested: JsFunction,
    pub max_states: Option<u32>,
}

#[napi(object)]
pub struct JsTraceStep {
    pub step: u32,
    pub event: u32,
    pub prev_state: u32,
    pub next_state: u32,
    pub effects: Vec<u32>,
}

#[napi(object)]
pub struct JsLintWarning {
    pub rule: String,
    pub message: String,
}

#[napi(object)]
pub struct JsViolation {
    pub kind: String,
    pub rule: String,
    pub message: String,
    pub trace: Vec<u32>,
    pub seed_index: u32,
    pub steps: Vec<JsTraceStep>,
    pub shrunk_from: Option<u32>,
    pub fuzz_repro: Option<Vec<f64>>,
}

#[napi(object)]
pub struct JsVerifyReport {
    pub ok: bool,
    pub states_explored: u32,
    pub transitions_explored: u32,
    pub phases_reached: u32,
    pub exhaustive: bool,
    pub violation: Option<JsViolation>,
    pub lints: Vec<JsLintWarning>,
    pub reached_phases: Vec<u32>,
    pub dead_end_states: u32,
    pub max_branching: u32,
    pub counters: HashMap<String, f64>,
    pub maxima: HashMap<String, f64>,
    pub assumptions: Vec<String>,
    pub has_lints: bool,
    pub pretty: String,
    pub compact: String,
    pub json: String,
}

#[napi(object)]
pub struct JsLockOrderResult {
    pub ok: bool,
    pub edges: Option<Vec<Vec<String>>>,
    pub cycle: Option<Vec<String>>,
    pub states_explored: u32,
    pub is_exhaustive: bool,
}

fn run_batched_bfs(
    env: Env,
    seeds: &[JsState],
    rules: &RuleSet<JsMachine>,
    assumption_names: &[String],
    expand_batch: &JsFunction,
    max_states: usize,
    max_depth: Option<usize>,
) -> Result<spectre::verify::VerifyResult<JsMachine>> {
    if seeds.is_empty() {
        let mut report = SpectreVerifyReport::default();
        report.exhaustive = true;
        report.assumptions = assumption_names.to_vec();
        return Ok(Ok(report));
    }

    for (seed_idx, seed) in seeds.iter().enumerate() {
        if let Err(mut violation) = rules.check_invariants(seed) {
            if let Some(err) = take_runtime_error() {
                return Err(err);
            }
            violation.seed_index = seed_idx;
            return Ok(Err(violation));
        }
    }

    if max_states == 0 {
        let mut report = SpectreVerifyReport::default();
        report.assumptions = assumption_names.to_vec();
        return Ok(Ok(report));
    }

    let initial_cap = max_states.min(4096);
    let mut visited = DenseSet::with_capacity(initial_cap);
    let mut phases = DenseSet::with_capacity(64);
    let mut reached_phases: Vec<JsPhase> = Vec::with_capacity(16);
    let mut nodes: Vec<BfsNode> = Vec::with_capacity(initial_cap);
    let mut queue: VecDeque<(usize, JsState)> = VecDeque::with_capacity(initial_cap.min(1024));
    let mut exhaustive = true;

    for (seed_idx, seed) in seeds.iter().enumerate() {
        if visited.len() < max_states {
            if visited.insert(seed.0) {
                let p = call_phase(seed);
                if let Some(err) = take_runtime_error() {
                    return Err(err);
                }
                if phases.insert(p.0) {
                    reached_phases.push(p);
                }
                let node_idx = nodes.len();
                nodes.push(BfsNode {
                    seed_idx,
                    depth: 0,
                    parent: None,
                });
                queue.push_back((node_idx, *seed));
            }
        } else if !visited.contains(seed.0) {
            exhaustive = false;
        }
    }

    let mut states_explored = 0usize;
    let mut transitions_explored = 0usize;
    let mut dead_end_states = 0usize;
    let mut max_branching = 0usize;
    let mut batch_nodes: Vec<usize> = Vec::with_capacity(BFS_BATCH_SIZE);
    let mut batch_state_ids: Vec<u32> = Vec::with_capacity(BFS_BATCH_SIZE);
    let mut batch_has_progress: Vec<bool> = Vec::with_capacity(BFS_BATCH_SIZE);
    let mut batch_event_counts: Vec<usize> = Vec::with_capacity(BFS_BATCH_SIZE);

    while !queue.is_empty() {
        // Handle any front states already at max_depth.
        if let Some(limit) = max_depth {
            let mut handled_at_limit = false;
            while let Some(&(node_idx, state)) = queue.front() {
                if nodes[node_idx].depth < limit {
                    break;
                }
                queue.pop_front();
                handled_at_limit = true;
                states_explored += 1;
                let mut evs = call_events(&state);
                if let Some(err) = take_runtime_error() {
                    return Err(err);
                }
                if !assumption_names.is_empty() {
                    evs.retain(|ev| call_all_assumptions(assumption_names, &state, ev));
                    if let Some(err) = take_runtime_error() {
                        return Err(err);
                    }
                }
                if evs.len() > max_branching {
                    max_branching = evs.len();
                }
                if evs.is_empty() {
                    let is_term = call_is_terminal(&state);
                    if let Some(err) = take_runtime_error() {
                        return Err(err);
                    }
                    if !is_term {
                        dead_end_states += 1;
                    }
                } else {
                    exhaustive = false;
                }
            }
            if handled_at_limit {
                continue;
            }
        }

        batch_nodes.clear();
        batch_state_ids.clear();
        while batch_nodes.len() < BFS_BATCH_SIZE {
            let Some(&(node_idx, state)) = queue.front() else {
                break;
            };
            if max_depth.is_some_and(|limit| nodes[node_idx].depth >= limit) {
                break;
            }
            queue.pop_front();
            batch_nodes.push(node_idx);
            batch_state_ids.push(state.0);
        }

        if batch_nodes.is_empty() {
            continue;
        }

        let mut bytes = Vec::with_capacity(batch_state_ids.len() * 4);
        for &id in &batch_state_ids {
            bytes.extend_from_slice(&id.to_ne_bytes());
        }
        let ab = env.create_arraybuffer_with_data(bytes)?;
        let js_ids = ab
            .into_raw()
            .into_typedarray(TypedArrayType::Uint32, batch_state_ids.len(), 0)?
            .into_unknown();

        let out = expand_batch.call(None, &[js_ids])?;

        if out.is_typedarray()? {
            states_explored += batch_nodes.len();
            batch_has_progress.clear();
            batch_has_progress.resize(batch_nodes.len(), false);
            batch_event_counts.clear();
            batch_event_counts.resize(batch_nodes.len(), 0);
            let ta = JsTypedArray::try_from(out)?;
            let ta_val = ta.into_value()?;
            let data: &[u32] = ta_val.as_ref();

            for &[batch_idx_u32, event_id_u32, next_id_u32, next_phase_id] in
                data.as_chunks::<4>().0
            {
                let batch_idx = batch_idx_u32 as usize;
                let event_id = JsEvent(event_id_u32);
                let next_id = JsState(next_id_u32);
                transitions_explored += 1;
                batch_event_counts[batch_idx] += 1;
                if next_id_u32 != batch_state_ids[batch_idx] {
                    batch_has_progress[batch_idx] = true;
                }

                let parent_node_idx = batch_nodes[batch_idx];
                let parent_seed_idx = nodes[parent_node_idx].seed_idx;
                let parent_depth = nodes[parent_node_idx].depth;

                if visited.len() < max_states {
                    if visited.insert(next_id.0) {
                        if phases.insert(next_phase_id) {
                            reached_phases.push(JsPhase(next_phase_id));
                        }
                        let next_idx = nodes.len();
                        nodes.push(BfsNode {
                            seed_idx: parent_seed_idx,
                            depth: parent_depth + 1,
                            parent: Some((parent_node_idx, event_id)),
                        });
                        queue.push_back((next_idx, next_id));
                    }
                } else if !visited.contains(next_id.0) {
                    if phases.insert(next_phase_id) {
                        reached_phases.push(JsPhase(next_phase_id));
                    }
                    exhaustive = false;
                }
            }

            for &count in &batch_event_counts {
                if count > max_branching {
                    max_branching = count;
                }
            }

            for (i, &has_progress) in batch_has_progress.iter().enumerate() {
                if !has_progress {
                    let is_term = call_is_terminal(&JsState(batch_state_ids[i]));
                    if let Some(err) = take_runtime_error() {
                        return Err(err);
                    }
                    if !is_term {
                        dead_end_states += 1;
                    }
                }
            }
        } else {
            let obj: JsObject = out.coerce_to_object()?;
            let batch_idx = obj.get_named_property::<u32>("batchIdx")? as usize;
            let event_id = JsEvent(obj.get_named_property::<u32>("eventId")?);
            let kind_str: String = obj.get_named_property("kind")?;
            let rule: String = obj.get_named_property("rule")?;
            let message: String = obj.get_named_property("message")?;
            let batch_transitions = obj.get_named_property::<u32>("batchTransitions")? as usize;
            let batch_phases: Vec<u32> = obj.get_named_property("batchPhases")?;
            for p_id in batch_phases {
                if phases.insert(p_id) {
                    reached_phases.push(JsPhase(p_id));
                }
            }

            let parent_node_idx = batch_nodes[batch_idx];
            let seed_idx = nodes[parent_node_idx].seed_idx;
            let trace = reconstruct_trace(&nodes, parent_node_idx, event_id);
            let orig_len = trace.len();
            let mut raw_violation = Violation::<JsMachine>::new(
                parse_violation_kind(&kind_str),
                rule,
                message,
                trace.clone(),
                JsState(batch_state_ids[batch_idx]),
            );
            raw_violation.seed_index = seed_idx;
            let mut shrunk =
                shrink_trace_with_events(rules, &seeds[seed_idx], &trace, &(), call_events)
                    .unwrap_or(raw_violation);
            shrunk.seed_index = seed_idx;
            if shrunk.trace.len() < orig_len {
                shrunk.shrunk_from = Some(orig_len);
            }
            shrunk.states_explored = states_explored + batch_idx + 1;
            shrunk.transitions_explored = transitions_explored + batch_transitions;
            shrunk.phases_reached = reached_phases.len();
            shrunk.reached_phases = reached_phases;
            shrunk.steps = build_trace_steps_js(&seeds[seed_idx], &shrunk.trace, shrunk.kind);
            if let Some(err) = take_runtime_error() {
                return Err(err);
            }
            return Ok(Err(Box::new(shrunk)));
        }
    }

    let mut lints = Vec::new();
    if !seeds.is_empty() && transitions_explored == 0 {
        let mut all_terminal = true;
        for seed in seeds {
            let is_term = call_is_terminal(seed);
            if let Some(err) = take_runtime_error() {
                return Err(err);
            }
            if !is_term {
                all_terminal = false;
                break;
            }
        }
        if !all_terminal {
            lints.push(spectre::verify::LintWarning::new(
                "empty_exploration",
                "0 transitions explored — check that your events generator returns events for the initial state",
            ));
        }
    }

    let mut report = SpectreVerifyReport::default();
    report.states_explored = states_explored;
    report.transitions_explored = transitions_explored;
    report.phases_reached = reached_phases.len();
    report.exhaustive = exhaustive;
    report.reached_phases = reached_phases;
    report.dead_end_states = dead_end_states;
    report.max_branching = max_branching;
    report.assumptions = assumption_names.to_vec();
    report.lints = lints;
    Ok(Ok(report))
}

/// How [`merge_auto_lints`] treats a lint. Classification matches the built-in
/// message as well as the rule name: lint names are not reserved, so a user rule (for
/// example `can_always_reach("dead_events", ...)`, whose "skipped because exploration
/// was not exhaustive" warning carries the user's name) must not be mistaken for the
/// built-in diagnostic of the same name and dropped.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AutoLintKind {
    /// Built-in `vacuous_rule` / `empty_exploration`: valid only if both phases agree.
    NeverHappened,
    /// Built-in `high_branching`.
    HighBranching,
    /// Built-in `dead_events` activity diagnostic.
    DeadEvents,
    /// The TypeScript `warnDeadEvents(events)` "never generated" lint. It reads the
    /// observed-event set shared by both phases, so the later (fuzz) verdict is final.
    UngeneratedEvents,
    /// Anything else, including user rules that reuse a built-in name.
    Other,
}

fn auto_lint_kind(lint: &LintWarning) -> AutoLintKind {
    let msg = lint.message.as_str();
    match lint.rule.as_str() {
        "vacuous_rule"
            if msg.starts_with("phase-scoped rule `")
                && msg.ends_with("` was never triggered (0 hits)") =>
        {
            AutoLintKind::NeverHappened
        }
        "empty_exploration" if msg.starts_with("0 transitions explored") => {
            AutoLintKind::NeverHappened
        }
        "high_branching" if msg.starts_with("observed max branching factor ") => {
            AutoLintKind::HighBranching
        }
        "dead_events"
            if msg
                .split_once(" dead event(s) never mutated state or emitted effects: ")
                .is_some_and(|(count, _)| count.parse::<usize>().is_ok()) =>
        {
            AutoLintKind::DeadEvents
        }
        "dead_events"
            if lint
                .message
                .starts_with("event(s) never generated during verification: ") =>
        {
            AutoLintKind::UngeneratedEvents
        }
        _ => AutoLintKind::Other,
    }
}

/// Merge the lints of an Auto run's BFS phase with those of its fuzz fallback.
///
/// The Rust engine lints the combined report once; the bindings run the two phases as
/// separate engine calls, so each phase arrives with its own lint list. BFS-only
/// diagnostics (e.g. `state_key_soundness`) must survive the merge, lints both phases
/// emit are reported once, and "never happened" lints are kept only when neither
/// phase saw the thing happen.
fn merge_auto_lints(
    bfs_lints: Vec<LintWarning>,
    fuzz_lints: Vec<LintWarning>,
    bfs_max_branching: usize,
    fuzz_max_branching: usize,
) -> Vec<LintWarning> {
    let mut fuzz_lints: Vec<Option<LintWarning>> = fuzz_lints.into_iter().map(Some).collect();
    let mut take_fuzz = |pred: &dyn Fn(&LintWarning) -> bool| -> Option<LintWarning> {
        fuzz_lints
            .iter_mut()
            .find(|slot| slot.as_ref().is_some_and(pred))
            .and_then(Option::take)
    };
    let mut merged = Vec::new();
    let mut any_dead_lint = false;
    for lint in bfs_lints {
        match auto_lint_kind(&lint) {
            // Valid for the combined run only if the fuzz phase agrees: a phase rule
            // hit (or a transition taken) in either phase clears the warning.
            AutoLintKind::NeverHappened => {
                if take_fuzz(&|w| *w == lint).is_some() {
                    merged.push(lint);
                }
            }
            // Report the phase that observed the larger branching factor.
            AutoLintKind::HighBranching => {
                match take_fuzz(&|w| auto_lint_kind(w) == AutoLintKind::HighBranching) {
                    Some(fuzz_hb) if fuzz_max_branching > bfs_max_branching => {
                        merged.push(fuzz_hb);
                    }
                    _ => merged.push(lint),
                }
            }
            // Recomputed below from the activity both phases recorded together.
            AutoLintKind::DeadEvents => any_dead_lint = true,
            // Superseded by the fuzz phase's verdict, which passes through below.
            AutoLintKind::UngeneratedEvents => {}
            AutoLintKind::Other => {
                let _ = take_fuzz(&|w| *w == lint);
                merged.push(lint);
            }
        }
    }
    merged.extend(
        fuzz_lints
            .into_iter()
            .flatten()
            .filter(|w| auto_lint_kind(w) != AutoLintKind::NeverHappened)
            .filter(|w| {
                let dead = auto_lint_kind(w) == AutoLintKind::DeadEvents;
                any_dead_lint |= dead;
                !dead
            }),
    );
    // An event is dead for the combined run only if no transition on it, in either
    // phase, changed state or emitted effects. If neither phase warned, every event
    // was already active within a single phase.
    if any_dead_lint {
        let dead = combined_dead_events();
        if !dead.is_empty() {
            merged.push(LintWarning::new(
                "dead_events",
                format!(
                    "{} dead event(s) never mutated state or emitted effects: {}",
                    dead.len(),
                    dead.join(", ")
                ),
            ));
        }
    }
    merged
}

/// Sorted names of events whose transitions never changed state or emitted effects
/// across every engine phase run under the active verification context.
fn combined_dead_events() -> Vec<String> {
    let activity: Vec<(u32, bool)> = RUNTIME.with(|cell| {
        cell.borrow()
            .as_ref()
            .map(|rt| rt.event_activity.iter().map(|(k, v)| (*k, *v)).collect())
            .unwrap_or_default()
    });
    let mut by_name: BTreeMap<String, bool> = BTreeMap::new();
    for (id, active) in activity {
        *by_name
            .entry(call_describe(KIND_EVENT, id))
            .or_insert(false) |= active;
    }
    by_name
        .into_iter()
        .filter(|(_name, active)| !active)
        .map(|(name, _active)| name)
        .collect()
}

#[napi]
pub fn verify_raw(env: Env, opts: JsVerifyOptions) -> Result<JsVerifyReport> {
    if opts.seeds.is_empty() {
        return Err(Error::new(
            Status::InvalidArg,
            "verify() requires `init`, non-empty `seeds`, or both",
        ));
    }
    let can_always_reach_terminal = opts.can_always_reach_terminal == Some(true);
    let terminal_immutable = opts.terminal_immutable == Some(true);
    let warn_vacuous_rules = opts.warn_vacuous_rules == Some(true);
    let warn_high_branching = opts.warn_high_branching.map(|v| v as usize);
    let warn_dead_events = opts.warn_dead_events == Some(true);
    let has_phase_rules = opts.in_phase.as_ref().is_some_and(|v| !v.is_empty())
        || opts.on_enter.as_ref().is_some_and(|v| !v.is_empty())
        || opts.on_exit.as_ref().is_some_and(|v| !v.is_empty())
        || opts.on_transition.as_ref().is_some_and(|v| !v.is_empty())
        || opts
            .forbid_transition
            .as_ref()
            .is_some_and(|v| !v.is_empty())
        || opts.no_effects_in.as_ref().is_some_and(|v| !v.is_empty())
        || opts
            .forbid_effect_in
            .as_ref()
            .is_some_and(|v| !v.is_empty())
        || opts.effect_requires.as_ref().is_some_and(|v| !v.is_empty());
    let can_always_reach_names: Vec<String> = opts
        .can_always_reach
        .as_ref()
        .map(|v| v.iter().map(|e| e.name.clone()).collect())
        .unwrap_or_default();
    let has_can_always_reach = !can_always_reach_names.is_empty();
    let has_count_transitions = opts
        .count_transitions
        .as_ref()
        .is_some_and(|v| !v.is_empty());
    let has_track_max = opts.track_max.as_ref().is_some_and(|v| !v.is_empty());
    let has_state_key = opts.state_key.is_some();
    let use_rust_bfs = can_always_reach_terminal
        || terminal_immutable
        || has_can_always_reach
        || has_count_transitions
        || has_track_max
        || has_phase_rules
        || warn_vacuous_rules
        || warn_high_branching.is_some()
        || warn_dead_events
        || has_state_key;

    let assumption_names: Vec<String> = opts
        .assumptions
        .as_ref()
        .map(|v| v.iter().map(|e| e.name.clone()).collect())
        .unwrap_or_default();

    let (mut rules, rule_cbs) = build_ruleset(
        opts.assumptions,
        opts.invariants,
        opts.pre,
        opts.post,
        opts.in_phase,
        opts.on_enter,
        opts.on_exit,
        opts.on_transition,
        opts.forbid_effect_in,
        opts.effect_requires,
        terminal_immutable,
        can_always_reach_terminal,
        opts.can_always_reach,
        opts.count_transitions,
        opts.track_max,
        warn_vacuous_rules,
        warn_high_branching,
        warn_dead_events,
    )?;

    let max_states = opts.max_states.map(|v| v as usize);
    let max_depth = opts.max_depth.map(|v| v as usize);
    let fuzz_opts = opts.fuzz.map(|f| {
        (
            f.iterations
                .map(|v| v as usize)
                .unwrap_or(DEFAULT_FUZZ_ITERATIONS),
            f.max_steps
                .map(|v| v as usize)
                .unwrap_or(DEFAULT_FUZZ_MAX_STEPS),
            f.rng_seed.map(|v| v as u64).unwrap_or(DEFAULT_FUZZ_SEED),
        )
    });
    if let Some((iterations, max_steps, _)) = fuzz_opts {
        if iterations == 0 {
            return Err(Error::from_reason("fuzz.iterations must be >= 1"));
        }
        if max_steps == 0 {
            return Err(Error::from_reason("fuzz.maxSteps must be >= 1"));
        }
    }

    let fuzz_network = match opts.fuzz_network {
        Some(n) => {
            for (name, rate) in [
                ("drop", n.drop_rate),
                ("duplicate", n.duplicate_rate),
                ("crash", n.crash_rate),
                ("partition", n.partition_rate),
            ] {
                if !rate.is_finite() || !(0.0..=1.0).contains(&rate) {
                    return Err(Error::new(
                        Status::InvalidArg,
                        format!("Network.{name} rate must be finite and in 0.0..=1.0, got {rate}"),
                    ));
                }
            }
            let mut net = SpectreNetwork::new()
                .drop(n.drop_rate)
                .duplicate(n.duplicate_rate)
                .reorder(n.reorder)
                .crash(n.crash_rate)
                .partition(n.partition_rate)
                .max_in_flight(n.max_in_flight as usize);
            if let Some(limit) = n.max_faults {
                net = net.max_faults(limit as usize);
            }
            Some(net)
        }
        None => None,
    };

    let seeds: Vec<JsState> = opts.seeds.into_iter().map(JsState).collect();
    let expand_batch = opts.expand_batch;
    let require_phases = opts.require_phases;
    let warn_dead_ends = opts.warn_dead_ends;
    let lints = opts.lints;
    let forbid_transition = opts.forbid_transition;
    let no_effects_in = opts.no_effects_in;
    let _guard = RuntimeGuard::install(Runtime {
        env,
        transition: opts.transition,
        events: opts.events,
        phase: opts.phase,
        describe: opts.describe,
        is_terminal: opts.is_terminal,
        state_key: opts.state_key,
        classify_event: opts.classify_event,
        fuzz_network,
        held: None,
        requested: None,
        assumptions: rule_cbs.assumptions,
        invariants: rule_cbs.invariants,
        pre: rule_cbs.pre,
        post: rule_cbs.post,
        effect_preds: rule_cbs.effect_preds,
        effect_allowed: rule_cbs.effect_allowed,
        can_always_reach: rule_cbs.can_always_reach,
        count_transitions: rule_cbs.count_transitions,
        track_max: rule_cbs.track_max,
        event_activity: HashMap::new(),
        error: None,
    })?;

    for entry in forbid_transition.unwrap_or_default() {
        rules = rules.forbid_transition(JsPhase(entry.from_phase), JsPhase(entry.to_phase));
    }
    for phase in no_effects_in.unwrap_or_default() {
        rules = rules.no_effects_in(JsPhase(phase));
    }

    let run_bfs = |cap: usize| -> Result<spectre::verify::VerifyResult<JsMachine>> {
        if use_rust_bfs {
            if cap == 0 {
                let mut report = SpectreVerifyReport::default();
                report.assumptions = assumption_names.clone();
                if can_always_reach_terminal {
                    report.lints.push(LintWarning::new(
                        "can_always_reach_terminal",
                        "skipped because exploration was not exhaustive",
                    ));
                }
                for name in &can_always_reach_names {
                    report.lints.push(LintWarning::new(
                        name.clone(),
                        "skipped because exploration was not exhaustive",
                    ));
                }
                return Ok(Ok(report));
            }
            let mut bfs_cfg = VerifyConfig::exhaustive(cap);
            if let Some(limit) = max_depth {
                bfs_cfg = bfs_cfg.with_max_depth(limit);
            }
            if has_state_key {
                Ok(spectre_verify_from_seeds_with_key(
                    &seeds,
                    &(),
                    &rules,
                    call_events,
                    bfs_cfg,
                    call_state_key,
                ))
            } else {
                Ok(spectre_verify_from_seeds(
                    &seeds,
                    &(),
                    &rules,
                    call_events,
                    bfs_cfg,
                ))
            }
        } else {
            run_batched_bfs(
                env,
                &seeds,
                &rules,
                &assumption_names,
                &expand_batch,
                cap,
                max_depth,
            )
        }
    };

    let result = match fuzz_opts {
        None => run_bfs(max_states.unwrap_or(DEFAULT_AUTO_MAX_STATES))?,
        Some((iterations, max_steps, rng_seed)) if max_states == Some(0) => {
            spectre_verify_from_seeds(
                &seeds,
                &(),
                &rules,
                call_events,
                VerifyConfig::fuzz(iterations, max_steps, rng_seed),
            )
        }
        Some((iterations, max_steps, rng_seed)) => {
            let cap = max_states.unwrap_or(DEFAULT_AUTO_MAX_STATES);
            match run_bfs(cap)? {
                Ok(bfs_report) if bfs_report.exhaustive => Ok(bfs_report),
                Ok(bfs_report) => {
                    let bfs_phases = bfs_report.reached_phases.clone();
                    spectre_verify_from_seeds(
                        &seeds,
                        &(),
                        &rules,
                        call_events,
                        VerifyConfig::fuzz(iterations, max_steps, rng_seed),
                    )
                    .map(|fuzz_report| {
                        let mut merged_phases = bfs_report.reached_phases;
                        for p in fuzz_report.reached_phases {
                            if !merged_phases.contains(&p) {
                                merged_phases.push(p);
                            }
                        }
                        let max_branching = bfs_report.max_branching.max(fuzz_report.max_branching);
                        let lints = merge_auto_lints(
                            bfs_report.lints,
                            fuzz_report.lints,
                            bfs_report.max_branching,
                            fuzz_report.max_branching,
                        );
                        let mut counters = bfs_report.counters;
                        for (k, v) in fuzz_report.counters {
                            *counters.entry(k).or_insert(0) += v;
                        }
                        let mut maxima = bfs_report.maxima;
                        for (k, v) in fuzz_report.maxima {
                            maxima
                                .entry(k)
                                .and_modify(|cur| *cur = (*cur).max(v))
                                .or_insert(v);
                        }
                        let mut combined = SpectreVerifyReport::default();
                        // Unique BFS states only: fuzz walks revisit states, so their step
                        // count is reported via `transitions_explored` instead.
                        combined.states_explored = bfs_report.states_explored;
                        combined.transitions_explored =
                            bfs_report.transitions_explored + fuzz_report.transitions_explored;
                        combined.phases_reached = merged_phases.len();
                        combined.exhaustive = false;
                        combined.used_state_key = bfs_report.used_state_key;
                        combined.reached_phases = merged_phases;
                        combined.dead_end_states = bfs_report.dead_end_states;
                        combined.max_branching = max_branching;
                        combined.counters = counters;
                        combined.maxima = maxima;
                        combined.assumptions = bfs_report.assumptions;
                        combined.lints = lints;
                        combined
                    })
                    .map_err(|mut violation| {
                        let mut merged_phases = bfs_phases;
                        for p in &violation.reached_phases {
                            if !merged_phases.contains(p) {
                                merged_phases.push(*p);
                            }
                        }
                        violation.states_explored = bfs_report.states_explored;
                        violation.transitions_explored += bfs_report.transitions_explored;
                        violation.phases_reached = merged_phases.len();
                        violation.reached_phases = merged_phases;
                        violation
                    })
                }
                Err(violation) => Err(violation),
            }
        }
    };
    finalize_verify_result(
        env,
        result,
        assumption_names,
        require_phases,
        warn_dead_ends,
        lints,
    )
}

#[napi]
pub fn check_lock_order_raw(env: Env, opts: JsLockOrderOptions) -> Result<JsLockOrderResult> {
    let max_states = opts.max_states.unwrap_or(10_000) as usize;
    let init = JsState(opts.init);

    let _guard = RuntimeGuard::install(Runtime {
        env,
        transition: opts.transition,
        events: opts.events,
        phase: opts.phase,
        describe: None,
        is_terminal: None,
        state_key: None,
        classify_event: None,
        fuzz_network: None,
        held: Some(opts.held),
        requested: Some(opts.requested),
        assumptions: Vec::new(),
        invariants: Vec::new(),
        pre: Vec::new(),
        post: Vec::new(),
        effect_preds: Vec::new(),
        effect_allowed: Vec::new(),
        can_always_reach: Vec::new(),
        count_transitions: Vec::new(),
        track_max: Vec::new(),
        event_activity: HashMap::new(),
        error: None,
    })?;

    let explored = Cell::new(0usize);
    let report = spectre_check_lock_order::<JsMachine, String, _, _, _>(
        &init,
        &(),
        |s| {
            explored.set(explored.get() + 1);
            call_events(s)
        },
        |s, e| call_resource_fn(s, e, true),
        |s, e| call_resource_fn(s, e, false),
        max_states,
    );

    if let Some(err) = take_runtime_error() {
        return Err(err);
    }

    match report.cycle {
        None => {
            let edges = report
                .graph
                .as_ref()
                .map(|graph| {
                    graph
                        .edges()
                        .map(|(held, req)| vec![held.clone(), req.clone()])
                        .collect()
                })
                .unwrap_or_default();
            Ok(JsLockOrderResult {
                ok: true,
                edges: Some(edges),
                cycle: None,
                states_explored: report.states_explored() as u32,
                is_exhaustive: report.is_exhaustive(),
            })
        }
        Some(cycle) => Ok(JsLockOrderResult {
            ok: false,
            edges: None,
            cycle: Some(cycle.path),
            states_explored: explored.get() as u32,
            is_exhaustive: false,
        }),
    }
}

#[napi(object)]
pub struct JsGraphOptions {
    pub init: u32,
    pub transition: JsFunction,
    pub events: JsFunction,
    pub phase: JsFunction,
    pub describe: Option<JsFunction>,
    pub is_terminal: Option<JsFunction>,
    pub state_key: Option<JsFunction>,
    pub max_states: Option<u32>,
}

#[napi(object)]
pub struct JsPhaseGraphEdge {
    pub from: u32,
    pub to: u32,
    pub events: Vec<String>,
}

#[napi(object)]
pub struct JsPhaseGraph {
    pub initial: u32,
    pub phases: Vec<u32>,
    pub terminals: Vec<u32>,
    pub edges: Vec<JsPhaseGraphEdge>,
    pub mermaid: String,
    pub dot: String,
    pub latex: String,
}

#[napi]
pub fn graph_raw(env: Env, opts: JsGraphOptions) -> Result<JsPhaseGraph> {
    let max_states = opts
        .max_states
        .map(|v| v as usize)
        .unwrap_or(DEFAULT_GRAPH_MAX_STATES);
    let init = JsState(opts.init);
    let has_state_key = opts.state_key.is_some();

    let _guard = RuntimeGuard::install(Runtime {
        env,
        transition: opts.transition,
        events: opts.events,
        phase: opts.phase,
        describe: opts.describe,
        is_terminal: opts.is_terminal,
        state_key: opts.state_key,
        classify_event: None,
        fuzz_network: None,
        held: None,
        requested: None,
        assumptions: Vec::new(),
        invariants: Vec::new(),
        pre: Vec::new(),
        post: Vec::new(),
        effect_preds: Vec::new(),
        effect_allowed: Vec::new(),
        can_always_reach: Vec::new(),
        count_transitions: Vec::new(),
        track_max: Vec::new(),
        event_activity: HashMap::new(),
        error: None,
    })?;

    let graph = if has_state_key {
        PhaseGraph::from_machine_with_key::<JsMachine, _, u32, _>(
            &init,
            &(),
            call_events,
            max_states,
            call_state_key,
        )
    } else {
        PhaseGraph::from_machine::<JsMachine, _>(&init, &(), call_events, max_states)
    };

    if let Some(err) = take_runtime_error() {
        return Err(err);
    }

    let mermaid = graph.to_mermaid();
    let dot = graph.to_dot();
    let latex = graph.to_latex();
    if let Some(err) = take_runtime_error() {
        return Err(err);
    }

    Ok(JsPhaseGraph {
        initial: graph.initial.0,
        phases: graph.phases.into_iter().map(|p| p.0).collect(),
        terminals: graph.terminals.into_iter().map(|p| p.0).collect(),
        edges: graph
            .edges
            .into_iter()
            .map(|((from, to), events)| JsPhaseGraphEdge {
                from: from.0,
                to: to.0,
                events: events.into_iter().collect(),
            })
            .collect(),
        mermaid,
        dot,
        latex,
    })
}
