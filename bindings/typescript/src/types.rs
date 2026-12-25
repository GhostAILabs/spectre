//! N-API option and result object shapes shared by the raw entry points.

use std::collections::HashMap;

use napi::JsFunction;
use napi_derive::napi;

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
