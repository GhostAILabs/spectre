#![forbid(unsafe_code)]
#![deny(clippy::all)]

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;

use napi::{
    Env, Error, JsFunction, JsObject, JsTypedArray, JsUnknown, Result, Status, TypedArrayType,
    ValueType,
};
use napi_derive::napi;
use spectre::Machine;
use spectre::concurrency::check_lock_order as spectre_check_lock_order;
use spectre::verify::{
    DEFAULT_AUTO_MAX_STATES, DEFAULT_FUZZ_ITERATIONS, DEFAULT_FUZZ_MAX_STEPS, DEFAULT_FUZZ_SEED,
    RuleSet, VerifyConfig, VerifyReport as SpectreVerifyReport, Violation, ViolationKind,
    shrink_trace, verify_from_seeds as spectre_verify_from_seeds,
};

const JS_ERROR_MSG: &str = "js_callback_error";
const BFS_BATCH_SIZE: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct JsVal(u32);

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
    parent: Option<(usize, JsVal)>,
}

fn reconstruct_trace(nodes: &[BfsNode], mut idx: usize, last_event: JsVal) -> Vec<JsVal> {
    let mut trace = Vec::with_capacity(nodes[idx].depth + 1);
    trace.push(last_event);
    while let Some((parent_idx, event)) = nodes[idx].parent {
        trace.push(event);
        idx = parent_idx;
    }
    trace.reverse();
    trace
}

fn parse_violation_kind(kind: &str) -> ViolationKind {
    match kind {
        "PreCondition" => ViolationKind::PreCondition,
        "PostCondition" => ViolationKind::PostCondition,
        _ => ViolationKind::Invariant,
    }
}

struct Runtime {
    env: Env,
    transition: JsFunction,
    events: JsFunction,
    phase: JsFunction,
    is_terminal: Option<JsFunction>,
    held: Option<JsFunction>,
    requested: Option<JsFunction>,
    invariants: Vec<JsFunction>,
    pre: Vec<JsFunction>,
    post: Vec<JsFunction>,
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

fn js_unknown_to_u32_vec(val: JsUnknown, label: &str) -> Result<Vec<JsVal>> {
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
        out.push(JsVal(elem.coerce_to_number()?.get_uint32()?));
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
            return (*state, Vec::new());
        };
        if rt.error.is_some() {
            return (*state, Vec::new());
        }

        let res = (|| -> Result<(JsVal, Vec<JsVal>)> {
            let js_state = rt.env.create_uint32(state.0)?.into_unknown();
            let js_event = rt.env.create_uint32(event.0)?.into_unknown();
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
            if next_raw.get_type()? != ValueType::Number {
                return Err(Error::new(
                    Status::InvalidArg,
                    "transition nextState id must be a number",
                ));
            }
            let next_state = JsVal(next_raw.coerce_to_number()?.get_uint32()?);
            let effects_raw: JsUnknown = tuple.get_element(1)?;
            let effects = js_unknown_to_u32_vec(effects_raw, "transition effects")?;
            Ok((next_state, effects))
        })();

        match res {
            Ok(pair) => pair,
            Err(err) => {
                rt.error = Some(err);
                (*state, Vec::new())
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
            let js_state = rt.env.create_uint32(state.0)?.into_unknown();
            let out = rt.events.call(None, &[js_state])?;
            js_unknown_to_u32_vec(out, "events")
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
            return JsVal(0);
        };
        if rt.error.is_some() {
            return JsVal(0);
        }

        let res = (|| -> Result<JsVal> {
            let js_state = rt.env.create_uint32(state.0)?.into_unknown();
            let out = rt.phase.call(None, &[js_state])?;
            if out.get_type()? != ValueType::Number {
                return Err(Error::new(
                    Status::InvalidArg,
                    "phase callback must return an integer id",
                ));
            }
            Ok(JsVal(out.coerce_to_number()?.get_uint32()?))
        })();

        match res {
            Ok(phase) => phase,
            Err(err) => {
                rt.error = Some(err);
                JsVal(0)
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

fn call_resource_fn(state: &JsVal, event: &JsVal, is_held: bool) -> Vec<String> {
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

fn call_invariant(idx: usize, rule_name: &str, state: &JsVal) -> std::result::Result<(), String> {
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

fn call_pre(
    idx: usize,
    rule_name: &str,
    state: &JsVal,
    event: &JsVal,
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
    prev: &JsVal,
    event: &JsVal,
    next: &JsVal,
    effects: &[JsVal],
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

struct RuleCallbacks {
    invariants: Vec<JsFunction>,
    pre: Vec<JsFunction>,
    post: Vec<JsFunction>,
}

fn build_ruleset(
    invariants: Option<Vec<JsRuleEntry>>,
    pre: Option<Vec<JsRuleEntry>>,
    post: Option<Vec<JsRuleEntry>>,
) -> (RuleSet<JsMachine>, RuleCallbacks) {
    let mut rules = RuleSet::new();
    let mut inv_fns = Vec::new();
    let mut pre_fns = Vec::new();
    let mut post_fns = Vec::new();

    for (idx, entry) in invariants.unwrap_or_default().into_iter().enumerate() {
        let rule_name = entry.name.clone();
        inv_fns.push(entry.check);
        rules = rules.invariant(entry.name, move |state: &JsVal| {
            call_invariant(idx, &rule_name, state)
        });
    }

    for (idx, entry) in pre.unwrap_or_default().into_iter().enumerate() {
        let rule_name = entry.name.clone();
        pre_fns.push(entry.check);
        rules = rules.pre(entry.name, move |state: &JsVal, event: &JsVal| {
            call_pre(idx, &rule_name, state, event)
        });
    }

    for (idx, entry) in post.unwrap_or_default().into_iter().enumerate() {
        let rule_name = entry.name.clone();
        post_fns.push(entry.check);
        rules = rules.post(
            entry.name,
            move |prev: &JsVal, event: &JsVal, next: &JsVal, effects: &[JsVal]| {
                call_post(idx, &rule_name, prev, event, next, effects)
            },
        );
    }

    (
        rules,
        RuleCallbacks {
            invariants: inv_fns,
            pre: pre_fns,
            post: post_fns,
        },
    )
}

fn kind_to_string(kind: ViolationKind) -> String {
    match kind {
        ViolationKind::Invariant => "Invariant".to_owned(),
        ViolationKind::PreCondition => "PreCondition".to_owned(),
        ViolationKind::PostCondition => "PostCondition".to_owned(),
    }
}

fn finalize_verify_result(
    result: std::result::Result<
        spectre::verify::VerifyReport<JsMachine>,
        spectre::verify::Violation<JsMachine>,
    >,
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
        Err(violation) => Ok(JsVerifyReport {
            ok: false,
            states_explored: 0,
            transitions_explored: 0,
            phases_reached: 0,
            exhaustive: false,
            violation: Some(JsViolation {
                kind: kind_to_string(violation.kind),
                rule: violation.rule,
                message: violation.message,
                trace: violation.trace.into_iter().map(|v| v.0).collect(),
                seed_index: violation.seed_index as u32,
            }),
        }),
    }
}

#[napi(object)]
pub struct JsRuleEntry {
    pub name: String,
    pub check: JsFunction,
}

#[napi(object)]
pub struct JsFuzzOptions {
    pub iterations: Option<u32>,
    pub max_steps: Option<u32>,
    pub rng_seed: Option<i64>,
}

#[napi(object)]
pub struct JsVerifyOptions {
    pub seeds: Vec<u32>,
    pub transition: JsFunction,
    pub events: JsFunction,
    pub phase: JsFunction,
    pub expand_batch: JsFunction,
    pub invariants: Option<Vec<JsRuleEntry>>,
    pub pre: Option<Vec<JsRuleEntry>>,
    pub post: Option<Vec<JsRuleEntry>>,
    pub is_terminal: Option<JsFunction>,
    pub max_states: Option<u32>,
    pub max_depth: Option<u32>,
    pub fuzz: Option<JsFuzzOptions>,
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
pub struct JsViolation {
    pub kind: String,
    pub rule: String,
    pub message: String,
    pub trace: Vec<u32>,
    pub seed_index: u32,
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
pub struct JsLockOrderResult {
    pub ok: bool,
    pub edges: Option<Vec<Vec<String>>>,
    pub cycle: Option<Vec<String>>,
    pub states_explored: u32,
    pub is_exhaustive: bool,
}

fn run_batched_bfs(
    env: Env,
    seeds: &[JsVal],
    rules: &RuleSet<JsMachine>,
    expand_batch: &JsFunction,
    max_states: usize,
    max_depth: Option<usize>,
) -> Result<std::result::Result<SpectreVerifyReport<JsMachine>, Violation<JsMachine>>> {
    if seeds.is_empty() {
        return Ok(Ok(SpectreVerifyReport {
            exhaustive: true,
            ..SpectreVerifyReport::default()
        }));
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
        return Ok(Ok(SpectreVerifyReport::default()));
    }

    let initial_cap = max_states.min(4096);
    let mut visited = DenseSet::with_capacity(initial_cap);
    let mut phases = DenseSet::with_capacity(64);
    let mut nodes: Vec<BfsNode> = Vec::with_capacity(initial_cap);
    let mut queue: VecDeque<(usize, JsVal)> = VecDeque::with_capacity(initial_cap.min(1024));
    let mut exhaustive = true;

    for (seed_idx, seed) in seeds.iter().enumerate() {
        if visited.len() < max_states {
            if visited.insert(seed.0) {
                let p = call_phase(seed);
                if let Some(err) = take_runtime_error() {
                    return Err(err);
                }
                phases.insert(p.0);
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
    let mut transitions_checked = 0usize;
    let mut batch_nodes: Vec<usize> = Vec::with_capacity(BFS_BATCH_SIZE);
    let mut batch_state_ids: Vec<u32> = Vec::with_capacity(BFS_BATCH_SIZE);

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
                let evs = call_events(&state);
                if let Some(err) = take_runtime_error() {
                    return Err(err);
                }
                if !evs.is_empty() {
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
            let ta = JsTypedArray::try_from(out)?;
            let ta_val = ta.into_value()?;
            let data: &[u32] = ta_val.as_ref();

            for &[batch_idx_u32, event_id_u32, next_id_u32, next_phase_id] in
                data.as_chunks::<4>().0
            {
                let batch_idx = batch_idx_u32 as usize;
                let event_id = JsVal(event_id_u32);
                let next_id = JsVal(next_id_u32);
                transitions_checked += 1;

                let parent_node_idx = batch_nodes[batch_idx];
                let parent_seed_idx = nodes[parent_node_idx].seed_idx;
                let parent_depth = nodes[parent_node_idx].depth;

                if visited.len() < max_states {
                    if visited.insert(next_id.0) {
                        phases.insert(next_phase_id);
                        let next_idx = nodes.len();
                        nodes.push(BfsNode {
                            seed_idx: parent_seed_idx,
                            depth: parent_depth + 1,
                            parent: Some((parent_node_idx, event_id)),
                        });
                        queue.push_back((next_idx, next_id));
                    }
                } else if !visited.contains(next_id.0) {
                    phases.insert(next_phase_id);
                    exhaustive = false;
                }
            }
        } else {
            let obj: JsObject = out.coerce_to_object()?;
            let batch_idx = obj.get_named_property::<u32>("batchIdx")? as usize;
            let event_id = JsVal(obj.get_named_property::<u32>("eventId")?);
            let kind_str: String = obj.get_named_property("kind")?;
            let rule: String = obj.get_named_property("rule")?;
            let message: String = obj.get_named_property("message")?;

            let parent_node_idx = batch_nodes[batch_idx];
            let seed_idx = nodes[parent_node_idx].seed_idx;
            let trace = reconstruct_trace(&nodes, parent_node_idx, event_id);
            let raw_violation = Violation::<JsMachine> {
                kind: parse_violation_kind(&kind_str),
                rule,
                message,
                trace: trace.clone(),
                state: Box::new(JsVal(batch_state_ids[batch_idx])),
                seed_index: seed_idx,
                steps: Vec::new(),
                shrunk_from: None,
                fuzz_repro: None,
            };
            let mut shrunk =
                shrink_trace(rules, &seeds[seed_idx], &trace, &()).unwrap_or(raw_violation);
            shrunk.seed_index = seed_idx;
            if let Some(err) = take_runtime_error() {
                return Err(err);
            }
            return Ok(Err(shrunk));
        }
    }

    Ok(Ok(SpectreVerifyReport {
        states_explored,
        transitions_checked,
        phases_covered: phases.len(),
        exhaustive,
        ..SpectreVerifyReport::default()
    }))
}

#[napi]
pub fn verify_raw(env: Env, opts: JsVerifyOptions) -> Result<JsVerifyReport> {
    if opts.seeds.is_empty() {
        return Err(Error::new(
            Status::InvalidArg,
            "verify() requires `init`, non-empty `seeds`, or both",
        ));
    }
    let (rules, rule_cbs) = build_ruleset(opts.invariants, opts.pre, opts.post);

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

    let seeds: Vec<JsVal> = opts.seeds.into_iter().map(JsVal).collect();
    let expand_batch = opts.expand_batch;
    let _guard = RuntimeGuard::install(Runtime {
        env,
        transition: opts.transition,
        events: opts.events,
        phase: opts.phase,
        is_terminal: opts.is_terminal,
        held: None,
        requested: None,
        invariants: rule_cbs.invariants,
        pre: rule_cbs.pre,
        post: rule_cbs.post,
        error: None,
    })?;

    let result = match fuzz_opts {
        None => run_batched_bfs(
            env,
            &seeds,
            &rules,
            &expand_batch,
            max_states.unwrap_or(DEFAULT_AUTO_MAX_STATES),
            max_depth,
        )?,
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
            match run_batched_bfs(env, &seeds, &rules, &expand_batch, cap, max_depth)? {
                Ok(bfs_report) if bfs_report.exhaustive => Ok(bfs_report),
                Ok(bfs_report) => spectre_verify_from_seeds(
                    &seeds,
                    &(),
                    &rules,
                    call_events,
                    VerifyConfig::fuzz(iterations, max_steps, rng_seed),
                )
                .map(|fuzz_report| SpectreVerifyReport {
                    states_explored: bfs_report.states_explored + fuzz_report.states_explored,
                    transitions_checked: bfs_report.transitions_checked
                        + fuzz_report.transitions_checked,
                    phases_covered: bfs_report.phases_covered.max(fuzz_report.phases_covered),
                    exhaustive: false,
                    ..SpectreVerifyReport::default()
                }),
                Err(violation) => Err(violation),
            }
        }
    };
    finalize_verify_result(result)
}

#[napi]
pub fn check_lock_order_raw(env: Env, opts: JsLockOrderOptions) -> Result<JsLockOrderResult> {
    let max_states = opts.max_states.unwrap_or(10_000) as usize;
    let init = JsVal(opts.init);

    let _guard = RuntimeGuard::install(Runtime {
        env,
        transition: opts.transition,
        events: opts.events,
        phase: opts.phase,
        is_terminal: None,
        held: Some(opts.held),
        requested: Some(opts.requested),
        invariants: Vec::new(),
        pre: Vec::new(),
        post: Vec::new(),
        error: None,
    })?;

    let explored = Cell::new(0usize);
    let result = spectre_check_lock_order::<JsMachine, String, _, _, _>(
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

    match result {
        Ok(graph) => {
            let edges = graph
                .edges()
                .map(|(held, req)| vec![held.clone(), req.clone()])
                .collect();
            Ok(JsLockOrderResult {
                ok: true,
                edges: Some(edges),
                cycle: None,
                states_explored: graph.states_explored() as u32,
                is_exhaustive: graph.is_exhaustive(),
            })
        }
        Err(cycle) => Ok(JsLockOrderResult {
            ok: false,
            edges: None,
            cycle: Some(cycle.path),
            states_explored: explored.get() as u32,
            is_exhaustive: false,
        }),
    }
}
