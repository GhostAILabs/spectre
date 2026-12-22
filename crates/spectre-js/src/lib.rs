#![deny(clippy::all)]

use std::cell::RefCell;

use napi::{Env, Error, JsFunction, JsObject, JsUnknown, Result, Status, ValueType};
use napi_derive::napi;
use spectre::Machine;
use spectre::verify::concurrency::check_deadlock_free as spectre_check_deadlock_free;
use spectre::verify::{
    BfsConfig, FuzzConfig, HybridConfig, InvariantFn, PostConditionFn, PreConditionFn, RuleSet,
    ViolationKind, verify_bfs as spectre_verify_bfs, verify_hybrid as spectre_verify_hybrid,
};

const MAX_RULES_PER_KIND: usize = 64;
const JS_VIOLATION_MSG: &str = "js_rule_violation";
const JS_ERROR_MSG: &str = "js_callback_error";

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct JsVal(String);

struct JsMachine;

impl Machine for JsMachine {
    type State = JsVal;
    type Event = JsVal;
    type Effect = JsVal;
    type Ctx = ();
    type Phase = JsVal;

    fn transition(
        state: &Self::State,
        event: &Self::Event,
        _ctx: &Self::Ctx,
    ) -> (Self::State, Vec<Self::Effect>) {
        call_transition(state, event)
    }

    fn phase(state: &Self::State) -> Self::Phase {
        call_phase(state)
    }

    fn is_terminal(state: &Self::State) -> bool {
        call_is_terminal(state)
    }
}

struct HandleScope {
    env: napi::sys::napi_env,
    scope: napi::sys::napi_handle_scope,
}

impl HandleScope {
    fn open(env: Env) -> Result<Self> {
        let raw_env = env.raw();
        let mut scope = std::ptr::null_mut();
        // SAFETY: `raw_env` is a valid N-API environment on the active JS thread.
        let status = unsafe { napi::sys::napi_open_handle_scope(raw_env, &mut scope) };
        if status != napi::sys::Status::napi_ok {
            return Err(Error::new(
                Status::GenericFailure,
                "failed to open N-API handle scope",
            ));
        }
        Ok(Self {
            env: raw_env,
            scope,
        })
    }
}

impl Drop for HandleScope {
    fn drop(&mut self) {
        // SAFETY: `self.scope` was opened on `self.env` and has not been closed yet.
        unsafe {
            let _ = napi::sys::napi_close_handle_scope(self.env, self.scope);
        }
    }
}

struct RuleCallback {
    name: String,
    func: JsFunction,
}

struct FailureDetail {
    rule: String,
    message: String,
}

struct Runtime {
    env: Env,
    transition: JsFunction,
    events: JsFunction,
    phase: JsFunction,
    is_terminal: Option<JsFunction>,
    invariants: Vec<RuleCallback>,
    pre: Vec<RuleCallback>,
    post: Vec<RuleCallback>,
    held: Option<JsFunction>,
    requested: Option<JsFunction>,
    error: Option<Error>,
    last_failure: Option<FailureDetail>,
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

fn take_last_failure() -> Option<FailureDetail> {
    RUNTIME.with(|cell| {
        cell.borrow_mut()
            .as_mut()
            .and_then(|rt| rt.last_failure.take())
    })
}

fn clear_last_failure() {
    RUNTIME.with(|cell| {
        if let Some(rt) = cell.borrow_mut().as_mut() {
            rt.last_failure = None;
        }
    });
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
        ValueType::Undefined | ValueType::Null => Ok(None),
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
            format!(
                "rule `{rule_name}` must return boolean, string, null, or undefined (got {other:?})"
            ),
        )),
    }
}

fn call_transition(state: &JsVal, event: &JsVal) -> (JsVal, Vec<JsVal>) {
    RUNTIME.with(|cell| {
        let mut borrow = cell.borrow_mut();
        let Some(rt) = borrow.as_mut() else {
            return (state.clone(), Vec::new());
        };
        if rt.error.is_some() {
            return (state.clone(), Vec::new());
        }

        let res = (|| -> Result<(JsVal, Vec<JsVal>)> {
            let _scope = HandleScope::open(rt.env)?;
            let js_state = rt.env.create_string(&state.0)?.into_unknown();
            let js_event = rt.env.create_string(&event.0)?.into_unknown();
            let out = rt.transition.call(None, &[js_state, js_event])?;
            if !out.is_array()? {
                return Err(Error::new(
                    Status::InvalidArg,
                    "transition callback must return [nextState, effects]",
                ));
            }
            let tuple: JsObject = out.coerce_to_object()?;
            let len = tuple.get_array_length()?;
            if len < 2 {
                return Err(Error::new(
                    Status::InvalidArg,
                    "transition callback must return a 2-tuple [nextState, effects]",
                ));
            }
            let next_raw: JsUnknown = tuple.get_element(0)?;
            if next_raw.get_type()? != ValueType::String {
                return Err(Error::new(
                    Status::InvalidArg,
                    "transition nextState must be a string",
                ));
            }
            let next_state = JsVal(next_raw.coerce_to_string()?.into_utf8()?.into_owned()?);
            let effects_raw: JsUnknown = tuple.get_element(1)?;
            let effects = js_unknown_to_string_vec(effects_raw, "transition effects")?
                .into_iter()
                .map(JsVal)
                .collect();
            Ok((next_state, effects))
        })();

        match res {
            Ok(pair) => pair,
            Err(err) => {
                rt.error = Some(err);
                (state.clone(), Vec::new())
            }
        }
    })
}

fn call_events(state: &JsVal) -> Vec<JsVal> {
    RUNTIME.with(|cell| {
        let mut borrow = cell.borrow_mut();
        let Some(rt) = borrow.as_mut() else {
            return Vec::new();
        };
        if rt.error.is_some() {
            return Vec::new();
        }

        let res = (|| -> Result<Vec<JsVal>> {
            let _scope = HandleScope::open(rt.env)?;
            let js_state = rt.env.create_string(&state.0)?.into_unknown();
            let out = rt.events.call(None, &[js_state])?;
            Ok(js_unknown_to_string_vec(out, "events")?
                .into_iter()
                .map(JsVal)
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

fn call_phase(state: &JsVal) -> JsVal {
    RUNTIME.with(|cell| {
        let mut borrow = cell.borrow_mut();
        let Some(rt) = borrow.as_mut() else {
            return JsVal(String::new());
        };
        if rt.error.is_some() {
            return JsVal(String::new());
        }

        let res = (|| -> Result<JsVal> {
            let _scope = HandleScope::open(rt.env)?;
            let js_state = rt.env.create_string(&state.0)?.into_unknown();
            let out = rt.phase.call(None, &[js_state])?;
            if out.get_type()? != ValueType::String {
                return Err(Error::new(
                    Status::InvalidArg,
                    "phase callback must return a string",
                ));
            }
            Ok(JsVal(out.coerce_to_string()?.into_utf8()?.into_owned()?))
        })();

        match res {
            Ok(phase) => phase,
            Err(err) => {
                rt.error = Some(err);
                JsVal(String::new())
            }
        }
    })
}

fn call_is_terminal(state: &JsVal) -> bool {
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
            let _scope = HandleScope::open(rt.env)?;
            let js_state = rt.env.create_string(&state.0)?.into_unknown();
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

fn call_resource_fn(state: &JsVal, event: &JsVal, is_held: bool) -> Vec<JsVal> {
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

        let res = (|| -> Result<Vec<JsVal>> {
            let _scope = HandleScope::open(rt.env)?;
            let js_state = rt.env.create_string(&state.0)?.into_unknown();
            let js_event = rt.env.create_string(&event.0)?.into_unknown();
            let out = func.call(None, &[js_state, js_event])?;
            Ok(js_unknown_to_string_vec(out, label)?
                .into_iter()
                .map(JsVal)
                .collect())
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

fn check_invariant_slot<const IDX: usize>(state: &JsVal) -> std::result::Result<(), &'static str> {
    RUNTIME.with(|cell| {
        let mut borrow = cell.borrow_mut();
        let Some(rt) = borrow.as_mut() else {
            return Ok(());
        };
        if rt.error.is_some() {
            return Err(JS_ERROR_MSG);
        }
        let Some(rule) = rt.invariants.get(IDX) else {
            return Ok(());
        };
        let rule_name = rule.name.clone();

        let res = (|| -> Result<Option<String>> {
            let _scope = HandleScope::open(rt.env)?;
            let js_state = rt.env.create_string(&state.0)?.into_unknown();
            let out = rule.func.call(None, &[js_state])?;
            eval_rule_result(out, &rule_name)
        })();

        match res {
            Ok(None) => Ok(()),
            Ok(Some(message)) => {
                rt.last_failure = Some(FailureDetail {
                    rule: rule_name,
                    message,
                });
                Err(JS_VIOLATION_MSG)
            }
            Err(err) => {
                rt.error = Some(err);
                Err(JS_ERROR_MSG)
            }
        }
    })
}

fn check_pre_slot<const IDX: usize>(
    state: &JsVal,
    event: &JsVal,
    _ctx: &(),
) -> std::result::Result<(), &'static str> {
    RUNTIME.with(|cell| {
        let mut borrow = cell.borrow_mut();
        let Some(rt) = borrow.as_mut() else {
            return Ok(());
        };
        if rt.error.is_some() {
            return Err(JS_ERROR_MSG);
        }
        let Some(rule) = rt.pre.get(IDX) else {
            return Ok(());
        };
        let rule_name = rule.name.clone();

        let res = (|| -> Result<Option<String>> {
            let _scope = HandleScope::open(rt.env)?;
            let js_state = rt.env.create_string(&state.0)?.into_unknown();
            let js_event = rt.env.create_string(&event.0)?.into_unknown();
            let out = rule.func.call(None, &[js_state, js_event])?;
            eval_rule_result(out, &rule_name)
        })();

        match res {
            Ok(None) => Ok(()),
            Ok(Some(message)) => {
                rt.last_failure = Some(FailureDetail {
                    rule: rule_name,
                    message,
                });
                Err(JS_VIOLATION_MSG)
            }
            Err(err) => {
                rt.error = Some(err);
                Err(JS_ERROR_MSG)
            }
        }
    })
}

fn check_post_slot<const IDX: usize>(
    prev: &JsVal,
    event: &JsVal,
    next: &JsVal,
    effects: &[JsVal],
) -> std::result::Result<(), &'static str> {
    RUNTIME.with(|cell| {
        let mut borrow = cell.borrow_mut();
        let Some(rt) = borrow.as_mut() else {
            return Ok(());
        };
        if rt.error.is_some() {
            return Err(JS_ERROR_MSG);
        }
        let Some(rule) = rt.post.get(IDX) else {
            return Ok(());
        };
        let rule_name = rule.name.clone();

        let res = (|| -> Result<Option<String>> {
            let _scope = HandleScope::open(rt.env)?;
            let js_prev = rt.env.create_string(&prev.0)?.into_unknown();
            let js_event = rt.env.create_string(&event.0)?.into_unknown();
            let js_next = rt.env.create_string(&next.0)?.into_unknown();
            let mut js_effects = rt.env.create_array_with_length(effects.len())?;
            for (idx, fx) in effects.iter().enumerate() {
                js_effects.set_element(idx as u32, rt.env.create_string(&fx.0)?)?;
            }
            let out = rule.func.call(
                None,
                &[js_prev, js_event, js_next, js_effects.into_unknown()],
            )?;
            eval_rule_result(out, &rule_name)
        })();

        match res {
            Ok(None) => Ok(()),
            Ok(Some(message)) => {
                rt.last_failure = Some(FailureDetail {
                    rule: rule_name,
                    message,
                });
                Err(JS_VIOLATION_MSG)
            }
            Err(err) => {
                rt.error = Some(err);
                Err(JS_ERROR_MSG)
            }
        }
    })
}

macro_rules! rule_slot_table {
    ($fn_name:ident, $ty:ty, $prefix:literal, [$($idx:literal),* $(,)?]) => {
        &[$(
            (concat!($prefix, stringify!($idx)), $fn_name::<$idx> as $ty),
        )*]
    };
}

const INV_SLOTS: &[(&str, InvariantFn<JsMachine>)] = rule_slot_table!(
    check_invariant_slot,
    InvariantFn<JsMachine>,
    "inv_",
    [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47,
        48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63,
    ]
);

const PRE_SLOTS: &[(&str, PreConditionFn<JsMachine>)] = rule_slot_table!(
    check_pre_slot,
    PreConditionFn<JsMachine>,
    "pre_",
    [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47,
        48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63,
    ]
);

const POST_SLOTS: &[(&str, PostConditionFn<JsMachine>)] = rule_slot_table!(
    check_post_slot,
    PostConditionFn<JsMachine>,
    "post_",
    [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47,
        48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63,
    ]
);

fn build_ruleset(inv_len: usize, pre_len: usize, post_len: usize) -> Result<RuleSet<JsMachine>> {
    if inv_len > MAX_RULES_PER_KIND || pre_len > MAX_RULES_PER_KIND || post_len > MAX_RULES_PER_KIND
    {
        return Err(Error::new(
            Status::InvalidArg,
            format!("at most {MAX_RULES_PER_KIND} rules per category are supported"),
        ));
    }

    let mut rules = RuleSet::new();
    for &(name, func) in &INV_SLOTS[..inv_len] {
        rules = rules.invariant(name, func);
    }
    for &(name, func) in &PRE_SLOTS[..pre_len] {
        rules = rules.pre(name, func);
    }
    for &(name, func) in &POST_SLOTS[..post_len] {
        rules = rules.post(name, func);
    }
    Ok(rules)
}

fn kind_to_string(kind: ViolationKind) -> String {
    match kind {
        ViolationKind::Invariant => "Invariant".to_owned(),
        ViolationKind::PreCondition => "PreCondition".to_owned(),
        ViolationKind::PostCondition => "PostCondition".to_owned(),
    }
}

fn to_rule_callbacks(entries: Option<Vec<JsRuleEntry>>) -> Vec<RuleCallback> {
    entries
        .unwrap_or_default()
        .into_iter()
        .map(|entry| RuleCallback {
            name: entry.name,
            func: entry.check,
        })
        .collect()
}

fn finalize_verify_result(
    result: std::result::Result<
        spectre::verify::VerifyReport,
        spectre::verify::Violation<JsMachine>,
    >,
    rules: &RuleSet<JsMachine>,
    init: &JsVal,
) -> Result<JsVerifyReport> {
    if let Some(err) = take_runtime_error() {
        return Err(err);
    }

    match result {
        Ok(report) => Ok(JsVerifyReport {
            ok: true,
            states_explored: report.states_explored as u32,
            transitions_explored: report.transitions_checked as u32,
            phases_reached: report.phases_covered as u32,
            exhaustive: report.exhaustive,
            violation: None,
        }),
        Err(violation) => {
            // Replay the final (possibly shrunk) trace once to capture the exact rule name & message.
            clear_last_failure();
            let _ = rules.check_trace(init, &violation.trace, &());
            if let Some(err) = take_runtime_error() {
                return Err(err);
            }
            let detail = take_last_failure().unwrap_or_else(|| FailureDetail {
                rule: violation.rule.to_owned(),
                message: violation.message.to_owned(),
            });
            Ok(JsVerifyReport {
                ok: false,
                states_explored: 0,
                transitions_explored: 0,
                phases_reached: 0,
                exhaustive: false,
                violation: Some(JsViolation {
                    kind: kind_to_string(violation.kind),
                    rule: detail.rule,
                    message: detail.message,
                    trace: violation.trace.into_iter().map(|v| v.0).collect(),
                }),
            })
        }
    }
}

#[napi(object)]
pub struct JsRuleEntry {
    pub name: String,
    pub check: JsFunction,
}

#[napi(object)]
pub struct JsBfsOptions {
    pub init: String,
    pub transition: JsFunction,
    pub events: JsFunction,
    pub phase: JsFunction,
    pub invariants: Option<Vec<JsRuleEntry>>,
    pub pre: Option<Vec<JsRuleEntry>>,
    pub post: Option<Vec<JsRuleEntry>>,
    pub is_terminal: Option<JsFunction>,
    pub max_states: Option<u32>,
    pub max_depth: Option<u32>,
}

#[napi(object)]
pub struct JsHybridOptions {
    pub init: String,
    pub transition: JsFunction,
    pub events: JsFunction,
    pub phase: JsFunction,
    pub invariants: Option<Vec<JsRuleEntry>>,
    pub pre: Option<Vec<JsRuleEntry>>,
    pub post: Option<Vec<JsRuleEntry>>,
    pub is_terminal: Option<JsFunction>,
    pub max_states: Option<u32>,
    pub max_depth: Option<u32>,
    pub seed: Option<i64>,
    pub iterations: Option<u32>,
    pub max_steps: Option<u32>,
}

#[napi(object)]
pub struct JsDeadlockOptions {
    pub init: String,
    pub transition: JsFunction,
    pub events: JsFunction,
    pub phase: JsFunction,
    pub held: JsFunction,
    pub requested: JsFunction,
    pub max_states: Option<u32>,
}

#[napi(object)]
pub struct JsViolation {
    pub kind: String,
    pub rule: String,
    pub message: String,
    pub trace: Vec<String>,
}

#[napi(object)]
pub struct JsVerifyReport {
    pub ok: bool,
    pub states_explored: u32,
    pub transitions_explored: u32,
    pub phases_reached: u32,
    pub exhaustive: bool,
    pub violation: Option<JsViolation>,
}

#[napi(object)]
pub struct JsDeadlockResult {
    pub ok: bool,
    pub edges: Option<Vec<Vec<String>>>,
    pub cycle: Option<Vec<String>>,
}

#[napi]
pub fn verify_bfs_raw(env: Env, opts: JsBfsOptions) -> Result<JsVerifyReport> {
    let invariants = to_rule_callbacks(opts.invariants);
    let pre = to_rule_callbacks(opts.pre);
    let post = to_rule_callbacks(opts.post);
    let rules = build_ruleset(invariants.len(), pre.len(), post.len())?;

    let mut cfg = BfsConfig::default();
    if let Some(max_states) = opts.max_states {
        cfg.max_states = max_states as usize;
    }
    if let Some(max_depth) = opts.max_depth {
        cfg.max_depth = Some(max_depth as usize);
    }

    let init = JsVal(opts.init);
    let _guard = RuntimeGuard::install(Runtime {
        env,
        transition: opts.transition,
        events: opts.events,
        phase: opts.phase,
        is_terminal: opts.is_terminal,
        invariants,
        pre,
        post,
        held: None,
        requested: None,
        error: None,
        last_failure: None,
    })?;

    let result = spectre_verify_bfs(&rules, init.clone(), call_events, &(), cfg);
    finalize_verify_result(result, &rules, &init)
}

#[napi]
pub fn verify_hybrid_raw(env: Env, opts: JsHybridOptions) -> Result<JsVerifyReport> {
    let invariants = to_rule_callbacks(opts.invariants);
    let pre = to_rule_callbacks(opts.pre);
    let post = to_rule_callbacks(opts.post);
    let rules = build_ruleset(invariants.len(), pre.len(), post.len())?;

    let mut bfs = BfsConfig::default();
    if let Some(max_states) = opts.max_states {
        bfs.max_states = max_states as usize;
    }
    if let Some(max_depth) = opts.max_depth {
        bfs.max_depth = Some(max_depth as usize);
    }

    let mut fuzz = FuzzConfig::default();
    if let Some(seed) = opts.seed {
        fuzz.seed = seed as u64;
    }
    if let Some(iterations) = opts.iterations {
        fuzz.iterations = iterations as usize;
    }
    if let Some(max_steps) = opts.max_steps {
        fuzz.max_steps = max_steps as usize;
    }

    let init = JsVal(opts.init);
    let _guard = RuntimeGuard::install(Runtime {
        env,
        transition: opts.transition,
        events: opts.events,
        phase: opts.phase,
        is_terminal: opts.is_terminal,
        invariants,
        pre,
        post,
        held: None,
        requested: None,
        error: None,
        last_failure: None,
    })?;

    let result = spectre_verify_hybrid(
        &rules,
        init.clone(),
        call_events,
        &(),
        HybridConfig { bfs, fuzz },
    );
    finalize_verify_result(result, &rules, &init)
}

#[napi]
pub fn check_deadlock_free_raw(env: Env, opts: JsDeadlockOptions) -> Result<JsDeadlockResult> {
    let max_states = opts.max_states.unwrap_or(10_000) as usize;
    let init = JsVal(opts.init);

    let _guard = RuntimeGuard::install(Runtime {
        env,
        transition: opts.transition,
        events: opts.events,
        phase: opts.phase,
        is_terminal: None,
        invariants: Vec::new(),
        pre: Vec::new(),
        post: Vec::new(),
        held: Some(opts.held),
        requested: Some(opts.requested),
        error: None,
        last_failure: None,
    })?;

    let result = spectre_check_deadlock_free::<JsMachine, JsVal, _, _, _>(
        &init,
        &(),
        call_events,
        |s, e| call_resource_fn(s, e, true),
        |s, e| call_resource_fn(s, e, false),
        max_states,
    );

    if let Some(err) = take_runtime_error() {
        return Err(err);
    }

    match result {
        Ok(graph) => {
            let edges = graph
                .edges()
                .map(|(held, req)| vec![held.0.clone(), req.0.clone()])
                .collect();
            Ok(JsDeadlockResult {
                ok: true,
                edges: Some(edges),
                cycle: None,
            })
        }
        Err(cycle) => Ok(JsDeadlockResult {
            ok: false,
            edges: None,
            cycle: Some(cycle.path.into_iter().map(|r| r.0).collect()),
        }),
    }
}
